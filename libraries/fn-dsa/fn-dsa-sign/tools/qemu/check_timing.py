#!/usr/bin/env python3
"""Check linked Thumb-2 signing images and summarize public QEMU timing fixtures.

This is an instruction regression check, not a constant-time certification.
"""
import argparse
import csv
import re
import statistics
import subprocess
from pathlib import Path

KERNELS = {
    "short product": "::fixed::timing::wide",
    "high product": "::fixed::timing::high",
    "halfword product": "::fixed::timing::half",
    "Horner": "::scheduled::thumb2::short_horner",
    "Gaussian draw": "::fixed::gaussian::Sampler>::draw::<16, false>",
    "quotient": "::regenerate::fixed_quotient",
}
LONG = {"umull", "smull", "umlal", "smlal", "umaal", "udiv", "sdiv"}


def inspect(image, objdump):
    asm = subprocess.check_output(
        [objdump, "-d", "--demangle", "--no-show-raw-insn", image], text=True
    )
    # A linker alignment halfword after a return can decode as BMI.
    # Bound the kernel branch checks by the ELF function sizes. Keep
    # the full disassembly for the image-wide multiply/divide scan.
    symbols = subprocess.check_output([objdump, "-t", "--demangle", image], text=True)
    ends = {}
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) >= 6 and fields[2] == "F" and fields[3] == ".text":
            start = int(fields[0], 16)
            ends[start] = start + int(fields[4], 16)
    kernels = {}
    body = []
    end = 0
    funcs = {}
    ops = funcs.setdefault("<unlabelled>", [])
    for line in asm.splitlines():
        if label := re.fullmatch(r"([0-9a-f]+) <(.+)>:", line):
            ops = funcs.setdefault(label[2], [])
            start = int(label[1], 16)
            # A local label inside a function does not end that function.
            if start >= end:
                end = ends.get(start, start)
                body = kernels.setdefault(label[2], [])
        elif op := re.match(r"\s*([0-9a-f]+):\s+([a-z0-9]+)", line):
            ops.append(op[2])
            if int(op[1], 16) < end:
                body.append(op[2])
    integrated = image.name.startswith("pipeline-")
    required = KERNELS.copy()
    if integrated:
        required["keygen product"] = "fn_dsa_kgen::mp31::mul32"
        required["Montgomery reduction"] = "fn_dsa_kgen::mp31::mp_mmul"
    for kernel, pattern in required.items():
        matches = [code for name, code in kernels.items() if pattern in name]
        if len(matches) != 1 or not matches[0]:
            raise ValueError(f"{image}: cannot identify {kernel}")
        code = matches[0]
        bad = {op for op in code if any(op.startswith(x) for x in LONG)}
        if pattern.startswith(("::fixed::timing::", "fn_dsa_kgen::mp31::")) or kernel == "Horner":
            bad.update(op for op in code if op.startswith(("it", "cb", "b"))
                       and op not in {"bic", "bfi", "bfc", "bx"})
            if not any(op in ("mul", "muls", "mla") for op in code):
                raise ValueError(f"{image} {kernel}: multiply missing")
        if bad:
            raise ValueError(f"{image} {kernel}: {sorted(bad)}")
        print(image.name, kernel, len(code), "static instructions, check passed")
    # Scan all instructions, including compiler helpers and shared SHAKE.
    # The standalone signer has no key-generation or expansion code.
    # Reject unknown sites, including predicated forms such as UDIVHI.
    excluded = {}
    failures = []
    for name, code in funcs.items():
        for op in code:
            if not op.startswith(tuple(LONG)):
                continue
            if name == "<usize as core::fmt::Display>::fmt":
                scope = "integer formatting"
            elif integrated and name == "fn_dsa_comm::codec::modq_encode":
                scope = "public key encoding"
            elif (integrated and name == "fn_dsa_sign::fixed::expansion::spectrum"
                  and op.startswith("udiv")):
                scope = "public expansion indices"
            else:
                failures.append((name, op))
                continue
            excluded[scope] = excluded.get(scope, 0) + 1
    if failures:
        raise ValueError(f"{image}: {len(failures)} forbidden sites, first {failures[0]}")
    print(image.name, "signing instruction check passed, exclusions:", excluded)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="completed --timing run")
    parser.add_argument("--objdump", default="llvm-objdump")
    args = parser.parse_args()
    root = args.output
    if (root / "profile.txt").read_text().strip() != "experimental_timing":
        raise ValueError("expected the experimental timing profile")
    with (root / "runs.csv").open() as f:
        rows = list(csv.DictReader(f))
    integrated = (root / "pipeline-1024.elf").exists()
    if len(rows) != (108 if integrated else 16):
        raise ValueError("incomplete run")
    for n in [1024, 512]:
        group = [r for r in rows if r["degree"] == str(n)]
        if integrated:
            image = root / f"pipeline-{n}.elf"
            samples = [r for r in group if r["phase"] == "SIGN" and r["mode"] == "0"]
            if len(samples) != 8 or {int(r["seed"]) for r in samples} != set(range(1, 9)):
                raise ValueError("expected eight distinct primary seeds")
            if len({r["ticks"] for r in samples}) != 1:
                raise ValueError(f"cross-seed timing regression for {n}")
            values = [float(r["virtual_ms"]) for r in samples]
            print(n, "median virtual ms", statistics.median(values),
                  "range width", max(values) - min(values))
        else:
            image = root / f"sign-{n}.elf"
            by_attempt = []
            for attempt in ["1", "2"]:
                ticks = [int(r["timer_ticks"]) for r in group
                         if r["systick"] == "0" and r["accepted_attempt"] == attempt]
                if len(ticks) != 2 or ticks[0] != ticks[1]:
                    raise ValueError(f"missing or inconsistent fill runs: {ticks}")
                by_attempt.append(ticks[0])
                print(n, "accepted attempt", attempt, "virtual ms", ticks[0] / 25000)
            if by_attempt[0] != by_attempt[1]:
                raise ValueError(f"fixed-key timing regression for {n}: {by_attempt}")
        inspect(image, args.objdump)


if __name__ == "__main__":
    main()
