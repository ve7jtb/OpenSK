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
    "signature selection": "::compact::scheduled::select",
    "quotient": "::regenerate::fixed_quotient",
}
LONG = {"umull", "smull", "umlal", "smlal", "umaal", "udiv", "sdiv"}


# Pinned integrated Thumb build. The sampler branches on public mode.
# The bounded arm runs two windows, normalizes the result with IT/MOVNE
# and returns. Only the ordinary arm has a refill back edge. Both scan
# tables use fixed accesses. The screen loop has a public trip count.
# The draw mask covers every coefficient, even in an unused solve slot.
GROUPS = {
    "fn_dsa_kgen::gauss::sample_compact": (
        "bne beq bls bl bl bne bl bl bne it blo bl bl bne bl bl bne cbnz b bl bl"
    ),
    # Public window size, fixed lane emission and two table scans.
    "Stream>::keygen_window::<": (
        "cbz beq bne b b bne bls bhi bne " + "bl " * 18 + "b " + "bl " * 17
        + "beq bl bne bl b bl bhi bhi it beq b beq beq bne b bne "
        "b b beq beq bne b bhs bne " + "bl " * 8
    ),
    # Seven fixed shift distances, independent of the private cursor.
    "Stream>::align_window": (
        "bls bhs b bne cbz beq beq bne beq beq bne " + "it beq beq bne " * 5 + "bl bl bl bl"
    ),
    "fn_dsa_kgen::compact::screen_group": "bl beq it bl bl bl bne bl",
    # Length checks, peeled first limb, public digit loops and final reductions.
    "fn_dsa_kgen::zint31::zint_co_lin_mod": (
        "beq bne bne beq beq bne b beq bne cbnz b beq beq beq bne cbnz b beq "
        "beq cbz bne cbnz b beq beq bhs b bne cbz beq beq bl bl bl bl"
    ),
    "fn_dsa_kgen::compact::reciprocal": "",
    "fn_dsa_kgen::compact::draw": "bl bl it beq beq bne cbz beq beq beq itttt itt bl bl",
    "fn_dsa_kgen::compact::select_solution": "it beq beq bne beq beq beq",
    "fn_dsa_kgen::ntru::check_selected": "blo bl bne bl bhi bl bl bl bl",
    # Public stage lengths select adjacent pairs, Montgomery products
    # or converted roots. Also check the predicated operations below.
    "fn_dsa_kgen::poly::mp_NTT": (
        "beq blo b beq it it beq bne beq it blo b beq blo beq it it it bne b "
        "beq blo it it bne bne b bhi beq bhi beq bhi beq bhi bne b bne it beq "
        "it it bne bl bl bl bl"
    ),
    "fn_dsa_kgen::poly::mp_iNTT": (
        "beq blo b beq it it bne bne it beq it it it bne b bne beq ble blo blo "
        "it it it it bne bne b beq b beq bhi it it it it it it beq it it it b "
        "bhi beq bhi beq bhi beq bhi bne b bl bl bhi bl bl bl"
    ),
    # Public transform dimensions and slice bounds. Pin the split
    # butterflies and the separate residue frame on both degrees.
    "fn_dsa_kgen::vect::fft_small": "blo blo blo blo beq beq bne b bl bl bl bl bl bl",
    "fn_dsa_kgen::vect::fft_stages::<false>": (
        "blo blo blo b beq beq beq it blo bhi bhi beq beq it it bne bne b it bhi bhi "
        "cbz bne b bl bl bl bl bl bl"
    ),
    "fn_dsa_kgen::vect::fft_stages::<true>": (
        "blo blo blo b beq beq beq it blo bhi bhi beq beq it it bne bne b it bhi bhi "
        "cbz bne b bl bl bl bl bl bl"
    ),
    # Two IT and one ITT block correct the public root signs. The
    # last butterfly now runs from the caller after this frame returns.
    "fn_dsa_kgen::vect::inverse_stages": (
        "blo blo blo b bls beq ble beq it blo bhi bhi beq it it itt bne bne b it bhs bhi "
        "bhi beq bne b bl bl bl bhi bhi bhi bl bl bl b bl bl b"
    ),
    "fn_dsa_kgen::vect::inverse_last": "blo ble beq beq bne bl bl bl",
    "fn_dsa_kgen::poly::product_residues": (
        "blo beq beq bl blo bhi beq beq it bne bl blo beq beq bne bl bne " + "bl " * 8
    ),
    # Public pair count and bounds, a single fixed modular division
    # (predicated register adds), then the reverse prefix sweep.
    "fn_dsa_kgen::ntru::inverse_pairs": (
        "blo beq beq bhs bne b " + "it " * 8 + "bne beq bls blo bne bl bl bl bl bl"
    ),
    # Public dimension guards, then one counted limb loop.
    "fn_dsa_kgen::poly::add_column": "beq bhi ittt blo bl blo bhs beq bne",
    "fn_dsa_kgen::poly::sub_columns": (
        "beq bls bhi blo bhi it beq b beq bhs bhs b bhs bhs bhs b bhs blo bl bne bne "
        + "bl " * 7
    ),
    # Inlined compact lift. Degree and scratch bounds, fixed depth
    # loop, then the quotient, second draw, recovery and panic stubs.
    "fn_dsa_kgen::compact::solve": (
        "blo bhi bls bl bl bne bhs bne bl blo bl bl bhi bl bl bhi blo bl bl blo "
        "bl bls bl blo bls bl bl bne " + "bl " * 12
    ),
    # Cache creation, restoration and last use depend only on public
    # depth, degree and slice lengths. Pin the loop and bounds checks.
    "fn_dsa_kgen::ntru::prepare_compact": (
        "bhi bhs it blo bhi bne blo bl bhi bls bl bl blo bhi bl it bhi blo blo bl bne "
        + "bl " * 8
    ),
}


def check_group(name, code):
    transfers = [op for op in code if op.startswith(("b", "cb", "it"))
                 and op not in {"bic", "bics", "bfi", "bfc"}]
    if transfers != GROUPS[name].split():
        raise ValueError(f"{name}: review changed control flow {transfers}")
    if name.endswith("::add_column"):
        # Counted register-only carry propagation between fixed loads
        # and strided stores. Only the public length controls the block
        # loop and scalar tail. Pin all nine copies of the carry chain.
        step = ("ldr uxth lsr mul mul mul mul adds adc ldr adds adc adds adc "
                "adds adc lsr orr bic str add").split()
        loop = (["cmp", "blo"] + step * 8 + ["sub", "cmp", "bhs", "cmp", "beq"]
                + step + ["subs", "bne"])
        end = code.index("bne") + 1
        if code[end - len(loop):end] != loop:
            raise ValueError(f"{name}: review signed limb carry chain")
    if name.endswith("::reciprocal"):
        # Two straight-line 32-step carry chains. Check every step,
        # including both halves and the boundaries between steps.
        step = "eor eor adds adcs adc sbcs sbc".split()
        starts = [i for i, op in enumerate(code) if op == "sbcs"]
        if len(starts) != 64 or any(
            code[i:i + 32 * len(step)] != step * 32
            for i in (starts[0] - 5, starts[32] - 5)
        ):
            raise ValueError(f"{name}: review reciprocal carry chain")
    if name.endswith(("::mp_NTT", "::mp_iNTT")):
        expected = ("movlo movlo movhs addmi movmi addmi movmi addmi lsrlo addmi movmi"
                    if name.endswith("::mp_NTT") else
                    "movlo movlo lsrhi movmi addne addmi movmi addne addmi addmi "
                    "movmi addne addmi movmi addne addmi movmi addne addmi")
        if [code[i+1] for i, op in enumerate(code[:-1]) if op == "it"] != expected.split():
            raise ValueError(f"{name}: review predicated NTT operations")
    if name.endswith("::inverse_stages"):
        # The low word must consume the carry set by the high shift.
        shifts = [i for i, op in enumerate(code) if op == "rrx"]
        if len(shifts) != 4 or any(i == 0 or code[i-1] != "asrs" for i in shifts):
            raise ValueError(f"{name}: review inverse shift carry")
    if "::fft_stages::<" in name or name.endswith("::inverse_stages"):
        # Pin the instructions inside IT blocks too. A predicated
        # access can change the address trace without a new branch.
        moves = [code[i + offset] for i, op in enumerate(code)
                 if op in ("it", "itt") for offset in range(1, len(op))
                 if i + offset < len(code)]
        corrections = 4 if name.endswith("::inverse_stages") else 2
        if moves != ["movlo"] + ["movpl"] * corrections + ["movhi"]:
            raise ValueError(f"{name}: review predicated FFT moves")
    if name.endswith("inverse_pairs"):
        conditional = [code[i+1] for i, op in enumerate(code[:-1]) if op == "it"]
        if conditional != ["addmi", "addne"] * 4:
            raise ValueError(f"{name}: review predicated corrections")
    if name.endswith("align_window") and not {"and", "bic", "strh", "str"}.issubset(code):
        raise ValueError(f"{name}: masked shift missing")
    if name.endswith("select_solution") and not {"and", "bic", "str"}.issubset(code):
        raise ValueError(f"{name}: masked solution copy missing")
    if name.endswith("::draw") and not {"and", "bic", "strb"}.issubset(code):
        raise ValueError(f"{name}: masked draw missing")


def check_paired_winner(code):
    # Public length and unrolled tail only. The choice must be masked.
    transfers = [op for op in code if op.startswith(("b", "cb", "it"))
                 and op not in {"bic", "bics", "bfi", "bfc"}]
    if transfers != "it beq beq bne cbz beq beq".split() or not {"and", "bic", "strb"} <= set(code):
        raise ValueError("review paired winner selection")


def check_selection(code):
    # This leaf contains public iterator control flow. Pin the masked
    # copy and its control transfers for the audited Thumb-2 toolchain.
    # A compiler change needs review even if its new shape is safe.
    transfers = [op for op in code if op.startswith(("b", "cb", "it")) and op != "bic"]
    expected = ["b", "beq", "cbz", "beq", "bne", "bne", "it", "bne", "beq", "b", "b", "b"]
    if transfers != expected or " and bic add strb " not in " " + " ".join(code) + " ":
        raise ValueError("signature selection changed, inspect mask and control flow")


def check_slot_scan(code, four):
    # Public width and optional fourth cursor. Include the cold
    # Option::unwrap failure stub on the four-slot specialization.
    transfers = [op for op in code if op.startswith(("b", "cb", "it"))
                 and op not in {"bic", "bics", "bfi", "bfc"}]
    expected = ("bl beq beq bl bl bl bl bl bne b bl bl bl bl" if four
                else "bl beq bl bl bl bl bne b bl")
    if transfers != expected.split():
        raise ValueError(f"review fixed-slot scan {transfers}")


def check_bounded_windows(asm):
    # On this pinned Thumb build the public mode selects two straight
    # window calls before the first return. Reject a refill or a branch
    # to the ordinary arm from within this region.
    sampler = asm.partition(" <fn_dsa_kgen::gauss::sample_compact>:")[2].partition("\n\n")[0]
    body = sampler.partition("::keygen_window::<")[2]
    part, end, _ = body.partition("pc}")
    if not end or part.count("::keygen_window::<") != 1:
        raise ValueError("review bounded parity windows")
    ops = re.findall(r"^\s*[0-9a-f]+:\s+([a-z0-9]+)", part, re.M)
    flow = [op for op in ops if op.startswith(("b", "cb", "it"))
            and op not in {"bic", "bics", "bfi", "bfc"}]
    if flow != ["bne", "bl", "bl", "bne", "it"] or "it movne" not in " ".join(ops):
        raise ValueError("review bounded parity control flow")


def check_crt_accumulator(code):
    # The ADD between ADDS and ADC must preserve carry. The following
    # LSR and ORR restore bit 31 of the low half to the radix-2^31 carry.
    step = ("ldr ldr uxth lsr add mul mul mla mul adds add mul adc lsr bic "
            "orr str add").split()
    loop = (["cmp", "blo"] + step * 8 + ["sub", "cmp", "bhs", "cmp", "beq"]
            + step + ["subs", "bne", "str"])
    if not any(code[i:i + len(loop)] == loop for i, op in enumerate(code) if op == "cmp"):
        raise ValueError("review CRT accumulator carry propagation")


def check_limb_reduction(code):
    # SUBS on the public digit index must supply the flags for BNE.
    loop = ("uxth lsr mul mla mul mul add add subs ldr mvn mul mla "
            "bic sub add and add bne").split()
    if not any(code[i:i + len(loop)] == loop for i, op in enumerate(code) if op == "uxth"):
        raise ValueError("review CRT limb reduction")


def check_centering(code):
    # Only public bounds and the remaining length control the loop.
    # Both digits must load even when the final borrow mask is zero.
    loop = "cmp bhs ldr subs ldr and add sub bic str add lsr bne".split()
    if not any(code[i:i + len(loop)] == loop for i, op in enumerate(code) if op == "cmp"):
        raise ValueError("review masked CRT subtraction")


def check_reconstruction(body, *, separate=False):
    # For both degrees one combined invariant guards encoding, including
    # the dummy key. A separate branch on success previously skipped a
    # load and test here, well before the observable result.
    selected = body.partition("::ntru::check_selected>")[2]
    encode, digest, _ = selected.partition("::keygen_digest>")
    ops = re.findall(r"^\s*[0-9a-f]+:\s+([a-z0-9]+)", encode, re.M)
    transfers = [op for op in ops if op.startswith(("b", "cb", "it"))
                 and op not in {"bic", "bics", "bfi", "bfc"}]
    expected = "beq bl beq bl beq bl bl bls bls bl bne bl bhi bl bhi bne bl"
    if separate:
        # The specialized encoding frame compares a public output length.
        expected = "beq bl beq bl beq bl bl bls ble bl bne bl bhi bl bhi bne bl"
    if not digest or transfers != expected.split() or "orrs" not in ops[:ops.index("beq")]:
        raise ValueError("review bounded reconstruction before digest")


def check_budget_loop(asm, *, large_budget=False):
    # Both specializations are linked into each pinned Thumb image.
    profiles = [
        (512, "true", 4, "bl bl bls bl bl bl bl bl beq it bl bl bl bl beq bl bl bl bl beq "
         "bl beq bl bl bl beq bl bl bl bl beq bl bne b bl beq bne bls bl beq bl"),
        (1024, "false", 3, "bl bl bls bl bl bl bl beq bl bl bl bl beq bl bl bl bl beq "
         "bl bl bl bl beq bl bne b bl blo bne bls bl beq bl"),
    ]
    if large_budget:
        flow = ("bne bl bl bls bl bl bl bl beq bl bl bl bl beq bl bl bl bl beq "
                "bl bl bl bl beq bl bne b bl blo bne bl")
        profiles = [(degree, "false", 3, flow) for degree in (512, 1024)]
    for degree, flag, slots, expected in profiles:
        label = f" <fn_dsa_kgen::compact::fixed_slots::<keygen::Fixture, {degree}, {flag}>>:"
        body = asm.partition(label)[2].partition("\n\n")[0]
        boundary = (f"::compact::finish_bounded::<{degree}>>" if large_budget
                    else "::compact::draw>")
        if body.count("::compact::budget>") != 1 or body.count(boundary) != 1:
            raise ValueError("review bounded keygen boundaries")
        loop = body.partition("::compact::budget>")[2].partition(boundary)[0]
        names = re.findall(r"<fn_dsa_kgen::compact::(screen_slots::<\w+>|solve|save_unless_found)>", loop)
        if names != [f"screen_slots::<{flag}>"] + ["solve", "save_unless_found"] * slots:
            raise ValueError("review bounded keygen slots")
        ops = re.findall(r"^\s*[0-9a-f]+:\s+([a-z0-9]+)", loop, re.M)
        transfers = [op for op in ops if op.startswith(("b", "cb", "it"))
                     and op not in {"bic", "bics", "bfi", "bfc"}]
        if transfers != expected.split():
            raise ValueError(f"review bounded keygen control flow {transfers}")
        if large_budget:
            label = f" <fn_dsa_kgen::compact::finish_bounded::<{degree}>>:"
            body = asm.partition(label)[2].partition("\n\n")[0]
            prefix, draw, rest = body.partition("::compact::draw>")
            checked, check, _ = rest.partition("::ntru::check_selected>")
            if not draw or not check:
                raise ValueError("missing bounded finish checks")
            for region, expected in ((prefix, "bl beq bl"), (checked, "bl bl")):
                ops = re.findall(r"^\s*[0-9a-f]+:\s+([a-z0-9]+)", region, re.M)
                flow = [op for op in ops if op.startswith(("b", "cb", "it"))
                        and op not in {"bic", "bics", "bfi", "bfc"}]
                if flow != expected.split():
                    raise ValueError("review bounded finish before reconstruction")
        check_reconstruction(body, separate=large_budget)


def inspect(image, objdump, *, paired=False, bounded=False, large_budget=False):
    if large_budget and not bounded:
        raise ValueError("large budget requires bounded keygen")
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
        required.update({name: name for name in GROUPS})
        required["keygen product"] = "fn_dsa_kgen::mp31::mul32"
        required["Montgomery reduction"] = "fn_dsa_kgen::mp31::mp_mmul"
        required["CRT normalization"] = "fn_dsa_kgen::zint31::zint_rebuild_CRT"
        required["SHAKE cursor"] = "shake::interleaved::Stream>::conditional_assign"
    if bounded:
        # The bounded path isolates its screen loop and retains the
        # winner after each solve instead of merging a pair at the end.
        del required["fn_dsa_kgen::compact::screen_group"]
        del required["fn_dsa_kgen::compact::select_solution"]
        if not large_budget:
            required["four-slot scan"] = "fn_dsa_kgen::compact::screen_slots::<true>"
        required["three-slot scan"] = "fn_dsa_kgen::compact::screen_slots::<false>"
        check_budget_loop(asm, large_budget=large_budget)
        check_bounded_windows(asm)
    if paired or bounded:
        required["paired winner"] = "fn_dsa_kgen::compact::save_unless_found"
    for kernel, pattern in required.items():
        # The monomorphized window also names its caller in the closure.
        matches = [code for name, code in kernels.items()
                   if (name == pattern if pattern == "fn_dsa_kgen::gauss::sample_compact"
                       else pattern in name)]
        if len(matches) != 1 or not matches[0]:
            raise ValueError(f"{image}: cannot identify {kernel}")
        code = matches[0]
        if kernel in GROUPS:
            check_group(kernel, code)
        if kernel in ("four-slot scan", "three-slot scan"):
            check_slot_scan(code, kernel == "four-slot scan")
        if kernel == "paired winner":
            check_paired_winner(code)
        if kernel == "signature selection":
            check_selection(code)
        bad = {op for op in code if any(op.startswith(x) for x in LONG)}
        # Regression checks for the pinned Thumb build. The CRT routine
        # also branches on public sizes. Catch sign skips observed here.
        if kernel == "CRT normalization":
            if bounded:
                check_crt_accumulator(code)
                check_limb_reduction(code)
                check_centering(code)
            bad.update(op for op in code if op in {"bmi", "bpl"})
        if kernel == "SHAKE cursor":
            branches = [op for op in code if op.startswith(("it", "cb", "b"))
                        and op not in {"bic", "bfi", "bfc", "bx"}]
            if branches != ["bne"] or "bic" not in code:
                raise ValueError(f"{image} SHAKE cursor: expected one masked loop, got {branches}")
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


def check_keygen_ticks(n, group):
    # Public pipeline fixtures. Confirm round membership with trace.py --screens
    # when changing the screen width or fixtures. Do not infer it from ticks.
    two_rounds = {1, 8} if n == 1024 else set()
    samples = [r for r in group if r["phase"] == "KGEN" and r["mode"] == "0"]
    if len(samples) != 8 or {int(r["seed"]) for r in samples} != set(range(1, 9)):
        raise ValueError("expected eight distinct keygen seeds")
    ticks = {}
    for r in samples:
        rounds = 2 if int(r["seed"]) in two_rounds else 1
        value = int(r["ticks"])
        if value <= 0 or ticks.setdefault(rounds, value) != value:
            raise ValueError(f"keygen timing regression for {n} at {rounds} round(s)")
    if two_rounds and ticks[2] <= ticks[1]:
        raise ValueError("unexpected keygen retry cost")
    print(n, "keygen ticks by round count", ticks)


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
            check_keygen_ticks(n, group)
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
