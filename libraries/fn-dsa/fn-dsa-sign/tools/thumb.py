"""Execute linked bare-metal public fixtures. Wall time measures the emulator."""
from pathlib import Path
import sys
import csv
import time
from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as arm

FLASH, DATA, STOP = 0x10000, 0x80000, 0xf0000
RAM = 0x20000000
TOP = RAM + 20_000


def check_keccak(m, functions):
    """Call the linked Thumb-2 permutation after collecting signing measurements."""
    import hashlib
    import struct
    entry, = [pc for pc, (_, name) in functions.items() if name.endswith("keccak_f1600")]

    def split(data):
        # Put even and odd bits in separate 32-bit words, independently of Rust.
        return b"".join(
            struct.pack("<I", sum(((x >> (2*i + odd)) & 1) << i for i in range(32)))
            for (x,) in struct.iter_unpack("<Q", data) for odd in range(2)
        )

    lfsr = 1
    constants = bytearray()
    for _ in range(24):
        rc = 0
        for j in range(7):
            rc |= (lfsr & 1) << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 255
        constants.extend(struct.pack("<Q", rc))
    rc = split(constants)
    state = RAM + 8
    table = RAM + 224
    m.mem_write(table, rc)
    saved = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(4, 12)]
    guard = b"\xa5" * 8

    def permute():
        m.mem_write(state - 8, guard)
        m.mem_write(state + 200, guard)
        m.mem_write(TOP - 296, b"\xa5" * 304)
        for i, reg in enumerate(saved):
            m.reg_write(reg, 0x87650000 + i)
        for reg, value in [(arm.UC_ARM_REG_SP, TOP), (arm.UC_ARM_REG_LR, STOP | 1),
                           (arm.UC_ARM_REG_R0, state), (arm.UC_ARM_REG_R1, table)]:
            m.reg_write(reg, value)
        m.emu_start(entry | 1, STOP, count=20_000)
        assert m.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert m.reg_read(arm.UC_ARM_REG_SP) == TOP
        assert all(m.reg_read(reg) == 0x87650000 + i for i, reg in enumerate(saved))
        assert m.mem_read(state - 8, 8) == m.mem_read(state + 200, 8) == guard
        assert m.mem_read(TOP - 296, 8) == m.mem_read(TOP, 8) == guard
        assert not any(m.mem_read(TOP - 288, 240))
        assert m.mem_read(table, 192) == rc

    rate = 136
    for length in [0, 1, 40, 49, 134, 135, 136, 137, 271, 272, 273, 1024]:
        msg = bytes(i & 255 for i in range(length))
        padded = bytearray(msg + b"\x1f" + bytes((-length - 1) % rate))
        padded[-1] ^= 0x80
        m.mem_write(state, bytes(200))
        for off in range(0, len(padded), rate):
            block = split(padded[off:off+rate])
            m.mem_write(state, bytes(x ^ y for x, y in zip(m.mem_read(state, rate), block)))
            permute()
        expected = hashlib.shake_256(msg).digest(rate * 3)
        for off in range(0, len(expected), rate):
            if off:
                permute()
            assert m.mem_read(state, rate) == split(expected[off:off+rate])
    print("Thumb-2 SHAKE256, register preservation and scratch checks passed")


def run(image, cpu, n, fixture):
    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_MCLASS)
    m.ctl_set_cpu_model(cpu)
    m.mem_map(FLASH, 0x100000-FLASH)
    with image.open("rb") as f:
        elf = ELFFile(f)
        entry = elf.header.e_entry
        for s in elf.iter_segments():
            if s["p_type"] == "PT_LOAD":
                m.mem_write(s["p_vaddr"], s.data())
    m.mem_write(DATA, fixture[:16*n+104])
    m.mem_protect(FLASH, 0x100000-FLASH, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    m.mem_map(RAM, 0x5000)
    m.mem_write(RAM, b'\xa5'*(TOP-RAM))
    for reg, val in [(arm.UC_ARM_REG_SP, TOP), (arm.UC_ARM_REG_LR, STOP|1),
                     (arm.UC_ARM_REG_R0, n), (arm.UC_ARM_REG_R1, DATA), (arm.UC_ARM_REG_R2, RAM)]:
        m.reg_write(reg, val)
    import ctypes as ct
    from unicorn.unicorn_py3.unicorn import uclib
    lib = ct.CDLL(str(image.parent/"counter.dylib"))
    lib.total.restype = ct.c_uint64
    text = bytes(m.mem_read(FLASH, DATA-FLASH))
    lib.init(text)
    hook = ct.c_size_t()
    status = uclib.uc_hook_add(m._uch, ct.byref(hook), uc.UC_HOOK_BLOCK,
                                ct.cast(lib.block, ct.c_void_p), None, 1, 0)
    assert status == 0
    start = time.perf_counter()
    m.emu_start(entry | 1, STOP, timeout=300_000_000)
    elapsed = time.perf_counter()-start
    assert m.reg_read(arm.UC_ARM_REG_PC) == STOP and m.reg_read(arm.UC_ARM_REG_R0) == 1
    size = 666 if n == 512 else 1280
    end = RAM+12*n+size
    assert not any(m.mem_read(RAM, 12*n))
    gap = m.mem_read(end, TOP-end)
    stack = len(gap.lstrip(b'\xa5'))
    assert 0 < stack < len(gap) and 12*n+size+stack+104 < 20_000
    with image.open("rb") as f:
        syms = ELFFile(f).get_section_by_name(".symtab")
        # Group ELF aliases by start address, keeping the largest extent.
        functions = {}
        for sym in syms.iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            pc = sym["st_value"] & ~1
            functions[pc] = max(functions.get(pc, (0, "")), (sym["st_size"], sym.name))
        rows = []
        total = lib.total(FLASH, DATA)
        for pc, (length, name) in functions.items():
            slots = lib.total(pc, pc + length)
            if slots:
                rows.append((slots, round(100 * slots / total, 3), hex(pc), name))
        with image.with_suffix(f".{n}.csv").open("w", newline="") as profile:
            writer = csv.writer(profile)
            writer.writerow(["slots", "percent", "address", "symbol"])
            writer.writerows(sorted(rows, reverse=True))
        # Count each linked symbol once, including the cutoff scan when
        # the compiler outlines it. SHAKE refill is profiled separately.
        gaussian = sum(slots for slots, _, _, name in rows
                       if "8gaussian9scheduled" in name
                       and any(part in name for part in ("4draw", "8evaluate", "8proposal")))
    print("slots", lib.total(FLASH, DATA), "Gaussian draw/eval/proposal", gaussian)
    print(image.name, n, f"{elapsed:.3f}s", "stack touched", stack, "buffers+stack", 12*n+size+stack)
    result = fixture[16*n+104:] + m.mem_read(RAM+12*n, size)
    if n == 512:
        check_keccak(m, functions)
    return result


if __name__ == "__main__":
    base, label = Path(sys.argv[1]), sys.argv[2]
    with (base / (label+".vectors")).open("w") as out:
        for target, cpu in [("thumbv7m", arm.UC_CPU_ARM_CORTEX_M3),
                            ("thumbv7em", arm.UC_CPU_ARM_CORTEX_M4)]:
            for degree in [512, 1024]:
                row = run(base/f"{label}-{target}-none-eabi.elf", cpu, degree,
                          (base/f"fixture-{degree}").read_bytes())
                print(row.hex(), file=out, flush=True)
