"""Replay the entire paired or bounded keygen call across different winning rounds."""
import argparse
import concurrent.futures
from pathlib import Path
import re
import subprocess

import bench
import pipeline
import check_timing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="paired.py output")
    parser.add_argument("plugin", type=Path)
    parser.add_argument("--objdump", default="llvm-objdump")
    parser.add_argument("--bounded", action="store_true", help="compare across retry pairs")
    parser.add_argument("--large-budget", action="store_true", help="audit the larger bounded schedule")
    args = parser.parse_args()
    if args.large_budget:
        args.bounded = True
    root = args.output.resolve()

    for n in (1024, 512):
        check_timing.inspect(root / f"pipeline-{n}.elf", args.objdump, paired=not args.bounded,
                             bounded=args.bounded, large_budget=args.large_budget)

    def replay(n, seed):
        elf = f"pipeline-{n}.elf"
        asm = subprocess.check_output([args.objdump, "-d", "--no-show-raw-insn", elf],
                                      cwd=root, text=True)
        calls = re.findall(r"^\s*([0-9a-f]+):\s+bl\s+0x([0-9a-f]+) <bench>", asm, re.M)
        bench.require(len(calls) == 1, "expected one call to bench")
        pc, entry = calls[0]
        points = f"{entry},{int(pc, 16) + 4:x}"
        name = f"{n}-{seed}-0.bin"
        cmd = bench.QEMU + [
            "-plugin", f"file={args.plugin.resolve()},{points}", "-kernel", elf,
            "-device", f"loader,file=input-{name},addr={bench.KEY+16*n:#x},force-raw=on",
        ]
        result = subprocess.run(cmd, cwd=root, capture_output=True, timeout=420, check=True)
        bench.require(result.stdout == (root / f"uart-{name}").read_bytes(), "UART mismatch")
        traces = re.findall(rb"^trace (.+)$", result.stderr, re.M)
        bench.require(len(traces) == 1, "missing trace")
        print(n, seed, traces[0].decode(), flush=True)
        return traces[0]

    # Seed 33 is outside the primary suite and takes two rounds at 512.
    if not args.bounded:
        pipeline.run(root, 512, 33, 0)
    seeds = (1, 2, 46, 26, 90, 145, 174, 225) if args.bounded else (1, 2)
    small = (1, 33, 181) if args.bounded else (1, 33)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for n, group in [(1024, seeds), (512, small)]:
            jobs = [pool.submit(replay, n, seed) for seed in group]
            bench.require(len({job.result() for job in jobs}) == 1, "keygen trace mismatch")


if __name__ == "__main__":
    main()
