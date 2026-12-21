"""Compare ordered instruction and address fingerprints for public no-IRQ boots."""
import argparse
import concurrent.futures
from pathlib import Path
import re
import subprocess

import bench


def screen_points(objdump, image):
    # Thumb BL occupies four bytes. The pinned build peels the first
    # round, so its first solve has two return addresses.
    asm = subprocess.check_output(
        [objdump, "-d", "--demangle", "--no-show-raw-insn", image], text=True
    )
    entries, returns = [], []
    for name, expected in [("screen", 1), ("solve", 3), ("select_solution", 1),
                           ("check_selected", 1)]:
        module = "ntru" if name == "check_selected" else "compact"
        calls = re.findall(
            rf"^\s*([0-9a-f]+):\s+bl\s+0x([0-9a-f]+) <fn_dsa_kgen::{module}::{name}>", asm, re.M
        )
        if len(calls) != expected or len({target for _, target in calls}) != 1:
            raise ValueError(f"review {name} call sites")
        entries.append(calls[0][1])
        returns.extend(f"{int(pc, 16) + 4:x}" for pc, _ in calls)
    returns.append(returns.pop(3))
    return ",".join(entries + returns)


def check_slots(n, name, log):
    rows = re.findall(rb"^slot ([0-4]) ([0-9]+) ([0-9a-f]+) ([0-9]+) ([0-9a-f]+)$", log, re.M)
    order = b"".join(row[0] for row in rows)
    rounds = order.count(b"1")
    if not rounds or order != (b"0" * (38 * (n // 512)) + b"123") * rounds + b"4":
        raise ValueError(f"incomplete keygen rounds for {name}")
    slots = []
    for slot in (b"0", b"1", b"2", b"3", b"4"):
        shapes = {row[1:] for row in rows if row[0] == slot}
        if len(shapes) != 1:
            raise ValueError(f"slot {slot} differs for {name}, check parity retries")
        shape, = shapes
        if not int(shape[0]) or not int(shape[2]):
            raise ValueError(f"empty slot for {name}")
        slots.append(shape)
    if len({shape[:3] for shape in slots[1:3]}) != 1:
        raise ValueError(f"solve control flow or access count differs for {name}")
    print(name, rounds, "rounds", slots, flush=True)
    return tuple(slots)


def replay(root, plugin, n, seed, entry, screens):
    name = f"{n}-{seed}-0.bin"
    cmd = bench.QEMU + [
        "-plugin", f"file={plugin},{entry}", "-kernel", f"pipeline-{n}.elf",
        "-device", f"loader,file=input-{name},addr={bench.KEY + 16 * n:#x},force-raw=on",
    ]
    result = subprocess.run(cmd, cwd=root, capture_output=True, check=True, timeout=360)
    if result.stdout != (root / f"uart-{name}").read_bytes():
        raise ValueError(f"instrumentation changed output for {name}")
    if screens:
        return check_slots(n, name, result.stderr)
    match = re.search(rb"^trace ([0-9]+) ([0-9a-f]+) ([0-9]+) ([0-9a-f]+)$", result.stderr, re.M)
    if not match or not int(match[1]) or not int(match[3]):
        raise ValueError(f"missing signing trace for {name}")
    print(n, seed, match[0].decode(), flush=True)
    return match.groups()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("plugin", type=Path)
    parser.add_argument("--objdump", default="llvm-objdump")
    parser.add_argument("--seeds", type=int, choices=range(2, 9), default=8)
    parser.add_argument("--screens", action="store_true",
                        help="compare screening and solve slots on the fixed public fixtures")
    args = parser.parse_args()
    root = args.output.resolve()
    if (root / "profile.txt").read_text().strip() != "experimental_timing":
        raise ValueError("expected the experimental timing profile")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for n in [1024, 512]:
            symbols = subprocess.check_output(
                [args.objdump, "-t", root / f"pipeline-{n}.elf"], text=True
            )
            entry, = re.findall(r"^([0-9a-f]+)\s+.*\bsign_guest$", symbols, re.M)
            if args.screens:
                entry = screen_points(args.objdump, root / f"pipeline-{n}.elf")
            jobs = [pool.submit(replay, root, args.plugin.resolve(), n, i, entry, args.screens)
                    for i in range(1, args.seeds + 1)]
            if len({job.result() for job in jobs}) != 1:
                raise ValueError(f"trace differs across seeds for degree {n}")


if __name__ == "__main__":
    main()
