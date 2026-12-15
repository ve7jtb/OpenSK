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
        # Nine saved words, the end pointer and 40 bytes of theta masks.
        m.mem_write(TOP - 88, b"\xa5" * 96)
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
        assert m.mem_read(TOP - 88, 8) == m.mem_read(TOP, 8) == guard
        assert not any(m.mem_read(TOP - 80, 40))
        assert m.mem_read(table, 192) == rc

    # Compare all 25 lanes, including the hidden capacity. Compute pi by
    # coordinates and rho by its 24-step recurrence in plain 64-bit lanes.
    mask = (1 << 64) - 1

    def rot(x, n):
        return ((x << n) | (x >> (64 - n))) & mask

    def reference(data):
        a = list(struct.unpack("<25Q", data))
        for (constant,) in struct.iter_unpack("<Q", constants):
            c = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
            d = [c[x-1] ^ rot(c[(x+1) % 5], 1) for x in range(5)]
            a = [v ^ d[i % 5] for i, v in enumerate(a)]
            b = [a[0]] + [0] * 24
            x, y = 1, 0
            for t in range(24):
                src = x + 5*y
                x, y = y, (2*x + 3*y) % 5
                b[x + 5*y] = rot(a[src], ((t+1)*(t+2)//2) % 64)
            for i in range(0, 25, 5):
                row = b[i:i+5]
                for x in range(5):
                    a[i+x] = row[x] ^ (~row[(x+1) % 5] & row[(x+2) % 5])
            a[0] ^= constant
        return struct.pack("<25Q", *a)

    for i in range(32):
        data = hashlib.shake_256(bytes([i])).digest(200)
        m.mem_write(state, split(data))
        permute()
        assert m.mem_read(state, 200) == split(reference(data))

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
    print("Thumb-2 Keccak-f[1600], SHAKE256, register preservation and scratch checks passed")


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
    lib.lowest_sp.restype = ct.c_uint32
    lib.init.argtypes = [ct.c_char_p, ct.c_void_p]
    lib.init.restype = None
    lib.init(text, ct.cast(uclib.uc_reg_read, ct.c_void_p))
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
    sampled = TOP - lib.lowest_sp(FLASH, DATA)
    assert 0 < stack < len(gap) and 0 < sampled < len(gap)
    assert 12*n + size + max(stack, sampled) + 104 < 20_000
    print("stack pointer depth", sampled, "bytes")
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
                depth = TOP - lib.lowest_sp(pc, pc + length)
                rows.append((slots, round(100 * slots / total, 3), hex(pc), name, depth))
        with image.with_suffix(f".{n}.csv").open("w", newline="") as profile:
            writer = csv.writer(profile)
            writer.writerow(["slots", "percent", "address", "symbol", "stack_depth_bytes"])
            writer.writerows(sorted(rows, reverse=True))
        # Count each linked symbol once, including the cutoff scan when
        # the compiler outlines it. SHAKE refill is profiled separately.
        gaussian = sum(slots for slots, _, _, name, _ in rows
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
