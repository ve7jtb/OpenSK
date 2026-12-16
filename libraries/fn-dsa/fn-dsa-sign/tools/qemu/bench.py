#!/usr/bin/env python3
"""Boot the public fixed-point FN-DSA fixtures on QEMU's MPS2 AN385."""

import argparse
import csv
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SIGN = Path(__file__).resolve().parents[2]
CHECK = SIGN.parents[1] / "opensk/tools/check_fndsa.py"
TARGET = "thumbv7m-none-eabi"
HOST = "+1.99.1"
CROSS = "+nightly-2026-06-03"
RAM = 0x20000000
LIMIT = 20_000
KEY = 0xC0000
QEMU = [
    "qemu-system-arm",
    "-M",
    "mps2-an385",
    "-cpu",
    "cortex-m3",
    "-accel",
    "tcg,thread=single",
    "-icount",
    "shift=3,align=off,sleep=off",
    "-display",
    "none",
    "-serial",
    "stdio",
    "-monitor",
    "none",
    "-nic",
    "none",
    "-no-reboot",
]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def prepare(work):
    # Use the same isolated, locked builds as tools/thumb_bench.sh.
    for name in ("fn-dsa-comm", "fn-dsa-kgen", "fn-dsa-sign"):
        src = SIGN.parent / name
        shutil.copytree(src / "src", work / name / "src")
        shutil.copy(src / "Cargo.toml", work / name)
    crate = work / "fn-dsa-sign"
    shutil.copy(SIGN / "Cargo.lock", crate)
    (crate / "tools/qemu").mkdir(parents=True)
    for name in ("fixture.rs", "qemu/main.rs", "qemu/boot.S", "qemu/memory.x"):
        shutil.copy(SIGN / "tools" / name, crate / "tools" / name)
    with (crate / "Cargo.toml").open("a") as manifest:
        manifest.write("""
[[bin]]
name = "qemu"
path = "tools/qemu/main.rs"
required-features = ["experimental_fixed"]
test = false
""")
    return crate


def build(work, out, keys=None, *, timing=False):
    crate = prepare(work)
    flags = ["--release", "--locked", "--offline"]
    env = dict(
        os.environ,
        FN_DSA_ARM_FIXTURES=str(out),
        FN_DSA_FIXED_VECTORS=str(out / "host.vectors"),
    )
    if keys is not None:
        env["FN_DSA_QEMU_KEYS"] = str(keys)
    subprocess.run(
        [
            "cargo",
            HOST,
            "test",
            *flags,
            "--lib",
            "--features",
            "experimental_fixed",
            "signature_vectors",
        ],
        cwd=crate,
        env=env,
        check=True,
    )
    for n in (512, 1024):
        subprocess.run(
            [
                "cargo",
                CROSS,
                "rustc",
                *flags,
                "-Zbuild-std=core,alloc",
                "--bin",
                "qemu",
                "--target",
                TARGET,
                "--features",
                "experimental_fixed,div_emu,sqrt_emu" + (",experimental_timing" if timing else ""),
                "--",
                "-C",
                f"link-arg=--defsym=degree={n}",
                "-C",
                "link-arg=-Ttools/qemu/memory.x",
            ],
            cwd=crate,
            check=True,
        )
        shutil.copy(crate / "target" / TARGET / "release/qemu", out / f"sign-{n}.elf")


def check_elf(image, limit=LIMIT, reserve=4096):
    # Count all loaded RAM, including alignment and NOLOAD storage.
    # ELF32 little-endian Arm, including every PT_LOAD emitted by the linker.
    data = image.read_bytes()
    require(data[:6] == b"\x7fELF\x01\x01" and data[18:20] == b"\x28\x00", "wrong ELF")
    (start,) = struct.unpack_from("<I", data, 28)
    size, count = struct.unpack_from("<HH", data, 42)
    ram_end = RAM
    code = 0
    for i in range(count):
        kind, _, addr, phys, filesz, memsz, flags, _ = struct.unpack_from(
            "<8I", data, start + i * size
        )
        if kind != 1:
            continue
        require(addr == phys and memsz >= filesz, "unexpected load mapping")
        if addr < KEY:
            require(
                addr + memsz <= KEY and not flags & 2, "code overflow or writable code"
            )
            code += memsz
        else:
            require(
                RAM <= addr
                and addr + memsz <= RAM + limit
                and not flags & 1
                and filesz == 0,
                "unexpected RAM segment",
            )
            ram_end = max(ram_end, addr + memsz)
    require(0 < code and RAM < ram_end <= RAM + limit - reserve, "bad memory layout")
    return code, ram_end - RAM


def boot(out, n, image, mode, prefix="sign"):
    name = f"input-{n}.bin"
    (out / name).write_bytes(image + struct.pack("<I", mode))
    cmd = [
        *QEMU,
        "-kernel",
        f"{prefix}-{n}.elf",
        "-device",
        f"loader,file={name},addr={KEY:#x},force-raw=on",
    ]
    start = time.perf_counter()
    proc = subprocess.run(cmd, cwd=out, capture_output=True, timeout=180, check=False)
    elapsed = time.perf_counter() - start
    require(proc.returncode == 0, proc.stderr.decode(errors="replace"))
    require(proc.stdout, "empty UART output: " + proc.stderr.decode(errors="replace"))
    return proc.stdout, round(elapsed, 4)


def measure(out, n, references):
    sig_size, pk_size, retry_index = {512: (666, 897, 7819), 1024: (1280, 1793, 306)}[n]
    code, static = check_elf(out / f"sign-{n}.elf")
    fixture = (out / f"fixture-{n}").read_bytes()
    require(len(fixture) == 16 * n + 104 + pk_size, "bad fixture size")
    primary, pk = fixture[:-pk_size], fixture[-pk_size:]
    # Mandatory faults: data access violation and valid fault address.
    for mode, addr in [(4, KEY), (5, RAM + LIMIT), (6, RAM + static - 32)]:
        reply, _ = boot(out, n, primary, mode)
        require(
            reply == struct.pack("<4sII", b"FALT", 0x82, addr),
            f"MPU probe {mode} failed: {reply[:12].hex()}",
        )
    print(
        f"FN-DSA-{n} MPU probes passed, code {code}, static incl. guard {static}",
        flush=True,
    )
    for retry, image in enumerate(
        [primary, primary[:-40] + retry_index.to_bytes(40, "little")]
    ):
        # Bind the selected attempt to this seed independently of vector order.
        nonce = hashlib.shake_256(b"FXGS-v01" + image[-40:] + bytes([retry])).digest(40)
        for irq in (0, 1):
            for fill in (0, 1):
                raw, elapsed = boot(out, n, image, irq + 2 * fill)
                require(
                    raw[:4] == b"SIGN" and len(raw) == 32 + sig_size,
                    f"guest error or bad UART length: {len(raw)} {raw[:32].hex()}",
                )
                ticks, interrupts, sampled, touched, reserved, guard, degree = (
                    struct.unpack_from("<7I", raw, 4)
                )
                require(
                    (degree, reserved, guard) == (n, static, RAM + static - 32),
                    "guest and ELF memory layouts differ",
                )
                require(
                    ticks > 0
                    and touched > 0
                    and static + max(touched, sampled) < LIMIT,
                    "stack or RAM limit failed",
                )
                if irq:
                    require(
                        sampled >= 32 and abs(ticks - interrupts * 25_000) <= 25_000,
                        "SysTick did not track the APB timer",
                    )
                else:
                    require(interrupts == sampled == 0, "unexpected SysTick")
                sig = raw[32:]
                vector = pk + sig
                require(
                    sig[1:41] == nonce and vector in references, "Q64 replay mismatch"
                )
                total = static + max(sampled, touched)
                # -icount shift=3 gives 8 virtual ns per instruction.
                # Timer 0 ticks every 40 virtual ns (25 MHz on AN385).
                row = {
                    "degree": n,
                    "accepted_attempt": retry + 1,
                    "systick": irq,
                    "stack_fill": ("a5", "5a")[fill],
                    "timer_ticks": ticks,
                    "estimated_instructions": ticks * 5,
                    "interrupts": interrupts,
                    "code_bytes": code,
                    "key_bytes": n * 16,
                    "static_with_guard": static,
                    "stack_touched": touched,
                    "irq_depth": sampled,
                    "total_ram": total,
                    "headroom": LIMIT - total,
                    "host_seconds": elapsed,
                }
                print(
                    f"{n} accepted={retry + 1} irq={irq} fill={row['stack_fill']} "
                    f"ticks={ticks} interrupts={interrupts} stack={max(touched, sampled)} "
                    f"total={total} host={elapsed}s",
                    flush=True,
                )
                yield row, vector
    # Leave a directly bootable first-attempt, SysTick-on input next to the ELF.
    (out / f"input-{n}.bin").write_bytes(primary + struct.pack("<I", 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, help="new directory for firmware, profiles and vectors"
    )
    parser.add_argument("--timing", action="store_true",
                        help="use experimental short products in the guest only")
    args = parser.parse_args()
    version = subprocess.check_output([QEMU[0], "--version"], text=True).splitlines()[0]
    if args.output:
        out = args.output.expanduser().resolve()
        out.mkdir(mode=0o700, parents=True)
    else:
        base = Path.home() / ".local/share/opensk/qemu-slc38ima800a8"
        base.mkdir(parents=True, exist_ok=True)
        out = Path(tempfile.mkdtemp(prefix="run-", dir=base))
    print(f"{version}\nOutput in {out}", flush=True)
    (out / "qemu-version.txt").write_text(version + "\n")
    with tempfile.TemporaryDirectory(prefix="opensk-m3-") as work:
        build(Path(work), out, timing=args.timing)
    (out / "profile.txt").write_text("experimental_timing\n" if args.timing else "experimental_fixed\n")
    references = set(
        map(bytes.fromhex, (out / "host.vectors").read_text().splitlines())
    )
    writer = None
    with (
        (out / "signatures.vectors").open("w") as vectors,
        (out / "runs.csv").open("w", newline="") as results,
    ):
        for n in (512, 1024):
            for row, vector in measure(out, n, references):
                if writer is None:
                    writer = csv.DictWriter(results, fieldnames=row.keys())
                    writer.writeheader()
                writer.writerow(row)
                print(vector.hex(), file=vectors, flush=True)
                results.flush()
    with (out / "signatures.vectors").open("rb") as vectors:
        subprocess.run([sys.executable, CHECK, "vectors"], stdin=vectors, check=True)
    print("All 16 runs matched Q64 replay and passed independent verification.")


if __name__ == "__main__":
    main()
