#!/usr/bin/env python3
"""Public fixtures only. Generate, expand, lock the key slot and sign in one boot."""
import argparse
import concurrent.futures
import csv
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import bench as b
from keygen import compile_generators


def run(out, n, seed, mode):
    # Only the deterministic seed selector and the boot controls enter
    # the VM. No host-generated polynomial, signing digest or key.
    name = f"input-{n}-{seed}-{mode}.bin"
    (out / name).write_bytes(bytes([seed]) + bytes(103) + struct.pack("<I", mode))
    elf = f"pipeline-{n}.elf"
    code, static = b.check_elf(out / elf, b.LIMIT, 3072)
    cmd = b.QEMU + ["-kernel", elf, "-device",
                    f"loader,file={name},addr={b.KEY+16*n:#x},force-raw=on"]
    start = time.monotonic()
    proc = subprocess.run(cmd, cwd=out, capture_output=True, timeout=180, check=True)
    elapsed = time.monotonic() - start
    raw = proc.stdout
    (out / f"uart-{n}-{seed}-{mode}.bin").write_bytes(raw)
    if mode >= 4:
        address = {4: b.KEY, 5: b.RAM+b.LIMIT, 6: b.RAM+static-32, 7: b.KEY}[mode]
        fault = struct.pack("<4sII", b"FALT", 0x82, address)
        if mode != 7:
            b.require(raw == fault, f"MPU probe {mode}")
            return
    rows, payloads = [], []
    phases = [(b"KGEN", 4162 if n == 1024 else 2242), (b"EXPD", 16*n+104),
              (b"SIGN", 1280 if n == 1024 else 666)]
    for tag, length in phases:
        if mode == 7 and tag == b"SIGN":
            b.require(raw == fault, "expanded slot was not locked")
            return
        b.require(len(raw) >= 32+length and raw[:4] == tag,
                  f"bad {tag} report {n}/{seed}/{mode}: {raw[:16].hex()}")
        ticks, irq, depth, fill, size, guard, degree = struct.unpack_from("<7I", raw, 4)
        stack = max(depth, fill)
        b.require(n == degree and size == static and guard == b.RAM+static-32,
                  "wrong memory map")
        b.require(ticks and 0 < stack and size+stack < b.LIMIT, "RAM or timer failure")
        b.require(bool(irq) == bool(mode & 1) and (not irq or
                  (depth >= 32 and abs(ticks-25000*irq) <= 25000)), "SysTick mismatch")
        rows.append(dict(degree=n, seed=seed, mode=mode, phase=tag.decode(),
                         ticks=ticks, instructions=ticks*5, virtual_ms=ticks/25000,
                         interrupts=irq, stack_fill=fill, irq_depth=depth,
                         static_bytes=size, total_bytes=size+stack, slot_bytes=16*n,
                         code_bytes=code, boot_host_s=round(elapsed, 4)))
        payloads.append(raw[32:32+length])
        raw = raw[32+length:]
    b.require(not raw, "unexpected UART bytes")
    return rows, payloads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timing", action="store_true",
                        help="use experimental short products in the guest only")
    args = parser.parse_args()
    base = Path.home() / ".local/share/opensk/qemu-slc38ima800a8"
    base.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="pipeline-", dir=base))
    print("Output in", out, flush=True)
    (out / "profile.txt").write_text("experimental_timing\n" if args.timing else "experimental_fixed\n")
    (out / "version.txt").write_bytes(subprocess.check_output([b.QEMU[0], "--version"]))
    with tempfile.TemporaryDirectory() as work:
        compile_generators(Path(work), out, pipeline=True, timing=args.timing)
    for n in (1024, 512):
        for mode in (4, 5, 6, 7):
            run(out, n, 1, mode)
        print(n, "MPU probes passed", flush=True)
    jobs = [(n, i, mode) for n in (1024, 512) for i in range(1, 9)
            for mode in range(4 if i == 1 else 2)]
    pairs = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool, (
        out / "runs.csv"
    ).open("w", newline="") as log:
        writer = None
        pending = [pool.submit(run, out, *job) for job in jobs]
        for (n, seed, mode), task in zip(jobs, pending):
            rows, payloads = task.result()
            if writer is None:
                writer = csv.DictWriter(log, fieldnames=rows[0].keys())
                writer.writeheader()
            writer.writerows(rows)
            log.flush()
            b.require(pairs.setdefault((n, seed), payloads) == payloads, "unstable output")
            print(n, seed, mode, [r["total_bytes"] for r in rows], flush=True)
    for (n, seed), (pair, _, _) in pairs.items():
        (out / f"pair-{n}-{seed}.bin").write_bytes(pair)
    # The host generates comparison data only after all guest boots.
    with tempfile.TemporaryDirectory() as work:
        b.build(Path(work), out, keys=out)
    references = set((out / "host.vectors").read_text().splitlines())
    with (out / "signatures.vectors").open("w") as vectors:
        for n, seed, mode in jobs:
            pair, expanded, sig = pairs[n, seed]
            filename = f"fixture-{n}" if seed == 1 else f"fixture-{n}-{seed}"
            reference = (out / filename).read_bytes()
            pk = pair[-(1+7*n//4):]
            b.require(expanded+pk == reference, "expanded key or signing inputs differ")
            vector = (pk+sig).hex()
            b.require(vector in references, "Q64 replay differs")
            print(vector, file=vectors)
    for name in ("signatures.vectors", "host.vectors"):
        with (out / name).open("rb") as vectors:
            subprocess.run([sys.executable, b.CHECK, "vectors"], stdin=vectors, check=True)
    print(len(jobs), "integrated boots matched the host and passed independent verification")


if __name__ == "__main__":
    main()
