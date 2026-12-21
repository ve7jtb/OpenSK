#!/usr/bin/env python3
"""Compare public deterministic FN-DSA key pairs, then sign with the guest keys."""

import csv
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import bench as b


def compile_generators(work, out, pipeline=False, timing=False, paired=False, bounded=False, large_budget=False):
    if large_budget and not bounded:
        raise ValueError("large budget requires bounded keygen")
    if paired and bounded:
        raise ValueError("choose one keygen schedule")
    crate = b.prepare(work)
    shutil.copy(b.SIGN / "tools/qemu/keygen.rs", crate / "tools/qemu")
    with (crate / "Cargo.toml").open("a") as manifest:
        manifest.write("""
[dependencies.fn-dsa-kgen]
path = "../fn-dsa-kgen"

[[bin]]
name = "keygen"
path = "tools/qemu/keygen.rs"
test = false
""")
    cargo = crate / "Cargo.toml"
    cargo.write_text(cargo.read_text().replace(
        "[features]", '[features]\ncompact_bench = ["fn-dsa-kgen/experimental_compact"]\npaired_bench = ["compact_bench"]\nbounded_bench = ["compact_bench"]\npipeline = ["compact_bench"]'
    ))
    for name in (("pipeline",) if pipeline else ("reference", "compact")):
        features = "experimental_fixed,div_emu,sqrt_emu"
        if timing:
            features += ",experimental_timing"
        if name == "compact":
            features += ",compact_bench"
        if pipeline:
            features += ",pipeline"
        if bounded:
            features += ",bounded_bench"
            if large_budget:
                features += ",fn-dsa-kgen/experimental_large_budget"
        if paired:
            features += ",paired_bench"
        layout = "compact" if pipeline else name
        for n in (1024, 512):
            subprocess.run([
                "cargo", b.CROSS, "rustc", "--offline", "--locked", "--release",
                "-Zbuild-std=core,alloc", "--target", b.TARGET, "--bin", "keygen",
                "--features", features, "--", "-C", f"link-arg=--defsym=degree={n}",
                "-C", f"link-arg=--defsym=kg_{layout}=1", "-C", "link-arg=-Ttools/qemu/memory.x",
            ], cwd=crate, check=True)
            shutil.copy(crate / "target" / b.TARGET / "release/keygen", out / f"{name}-{n}.elf")


def measure(out, n, name):
    compact = name == "compact"
    limit = b.LIMIT if compact else 65536
    code, static = b.check_elf(out / f"{name}-{n}.elf", limit, 3072 if compact else 4096)
    length = 4162 if n == 1024 else 2242
    for mode, addr in [(4, b.KEY), (5, b.RAM + limit), (6, b.RAM + static - 32)]:
        raw, _ = b.boot(out, n, bytes(16*n+104), mode, name)
        b.require(raw == struct.pack("<4sII", b"FALT", 0x82, addr), f"MPU {mode}: {raw[:12]!r}")
    for seed in range(1, 9):
        image = bytes(16*n) + bytes([seed]) + bytes(103)
        pair = out / f"pair-{n}-{seed}.bin"
        # Interrupt alignment depends on the rejection history. Seed 1
        # alone can miss the deepest interrupted frame at degree 1024.
        modes = range(4) if seed == 1 else range(2 if compact else 1)
        for mode in modes:
            raw, elapsed = b.boot(out, n, image, mode, name)
            b.require(len(raw) == 32 + length, f"UART {name} {n} {seed}: {raw[:12]!r}")
            tag, ticks, irq, sampled, touched, size, guard, degree = struct.unpack("<4s7I", raw[:32])
            b.require(tag == b"KGEN" and degree == n and ticks and size == static
                      and guard == b.RAM + static - 32, "bad keygen report")
            b.require(bool(irq) == bool(mode & 1) and (not irq or
                      (sampled >= 32 and abs(ticks - irq*25000) <= 25000)), "SysTick")
            stack = max(touched, sampled)
            b.require(0 < stack < limit - static, "stack budget exceeded")
            if compact:
                b.require(static + stack < (18000 if n == 1024 else 10000),
                          "compact keygen RAM regression")
            if not compact and mode == 0:
                pair.write_bytes(raw[32:])
            else:
                b.require(raw[32:] == pair.read_bytes(), "different key pair")
            yield dict(degree=n, generator=name, seed=seed, mode=mode, ticks=ticks,
                       instructions=ticks*5, virtual_ms=ticks/25000, host_s=elapsed,
                       static_bytes=static, stack_fill=touched, irq_depth=sampled,
                       total_bytes=static+stack, code_bytes=code)


def main():
    base = Path.home() / ".local/share/opensk/qemu-slc38ima800a8"
    base.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="keygen-", dir=base))
    print("Output in", out, flush=True)
    (out / "version.txt").write_bytes(subprocess.check_output([b.QEMU[0], "--version"]))
    with tempfile.TemporaryDirectory() as work:
        compile_generators(Path(work), out)
    with (out / "keygen.csv").open("w", newline="") as log:
        writer = None
        for n in (1024, 512):
            for name in ("reference", "compact"):
                for row in measure(out, n, name):
                    if writer is None:
                        writer = csv.DictWriter(log, fieldnames=row.keys())
                        writer.writeheader()
                    writer.writerow(row)
                    log.flush()
                    print(row, flush=True)
    with tempfile.TemporaryDirectory() as work:
        b.build(Path(work), out, keys=out)
    references = set((out / "host.vectors").read_text().splitlines())
    with (out / "signatures.vectors").open("w") as vectors:
        for n in (1024, 512):
            data = (out / f"fixture-{n}").read_bytes()
            image, pk = data[:16*n+104], data[16*n+104:]
            b.require((out / f"pair-{n}-1.bin").read_bytes().endswith(pk), "fixture key")
            b.check_elf(out / f"sign-{n}.elf")
            raw, _ = b.boot(out, n, image, 1)
            b.require(raw[:4] == b"SIGN", "signing failed")
            vector = (pk + raw[32:]).hex()
            b.require(vector in references, "guest signature differs from host replay")
            print(vector, file=vectors)
    for file in ("signatures.vectors", "host.vectors"):
        with (out / file).open("rb") as data:
            subprocess.run([sys.executable, b.CHECK, "vectors"], stdin=data, check=True)


if __name__ == "__main__":
    main()
