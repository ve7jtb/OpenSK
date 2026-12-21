"""Compare paired or bounded key generation with a completed public timing run."""
import argparse
import concurrent.futures
import csv
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import bench
import keygen
import pipeline


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="pipeline.py --timing output")
    parser.add_argument("--bounded", action="store_true", help="fixed public round budget")
    parser.add_argument("--large-budget", action="store_true", help="use the larger bounded schedule")
    args = parser.parse_args()
    if args.large_budget:
        args.bounded = True
    baseline = args.baseline.resolve()
    out = Path(tempfile.mkdtemp(prefix="bounded-" if args.bounded else "paired-", dir=baseline.parent))
    print("Output in", out, flush=True)
    with tempfile.TemporaryDirectory() as work:
        keygen.compile_generators(Path(work), out, pipeline=True, timing=True,
                                  paired=not args.bounded, bounded=args.bounded,
                                  large_budget=args.large_budget)

    jobs = [(n, i, mode) for n in (1024, 512) for i in (1, 2) for mode in (0, 1)]
    # 46 and 26 win in rounds three and four in the ordinary 1024
    # schedule. Replay missing baselines without writing to the old run.
    reference = out / "reference"
    extra = []
    if args.bounded:
        reference.mkdir()
        for n in (1024, 512):
            image = f"pipeline-{n}.elf"
            shutil.copyfile(baseline / image, reference / image)
        # Exercise the ninth solve (225), late winners and a full 512 batch.
        extra = [(1024, seed, 0) for seed in (46, 26, 90, 145, 174, 225)]
        extra += [(512, 33, 0), (512, 181, 0)]
        jobs.extend(extra)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        refs = [pool.submit(pipeline.run, reference, *job) for job in extra]
        futures = [pool.submit(pipeline.run, out, *job) for job in jobs]
        results = [f.result() for f in futures]
        for f in refs:
            f.result()
    ticks = {}
    with (out / "runs.csv").open("w") as log, (out / "signatures.vectors").open("w") as vectors:
        writer = csv.DictWriter(log, fieldnames=results[0][0][0])
        writer.writeheader()
        for (n, seed, mode), (rows, (pair, expanded, sig)) in zip(jobs, results):
            writer.writerows(rows)
            source = reference if (n, seed, mode) in extra else baseline
            raw = (source / f"uart-{n}-{seed}-{mode}.bin").read_bytes()
            for payload in (pair, expanded, sig):
                bench.require(raw[32:32+len(payload)] == payload, "paired output changed")
                raw = raw[32+len(payload):]
            bench.require(not raw, "unexpected baseline payload")
            print((pair[-(1+7*n//4):] + sig).hex(), file=vectors)
            row = rows[0]
            bench.require(ticks.setdefault((n, mode), row["ticks"]) == row["ticks"],
                          "keygen timing mismatch within interrupt mode")
            print(n, seed, mode, row["virtual_ms"], row["total_bytes"], flush=True)
    with (out / "signatures.vectors").open("rb") as vectors:
        subprocess.run([sys.executable, bench.CHECK, "vectors"], stdin=vectors, check=True)


if __name__ == "__main__":
    main()
