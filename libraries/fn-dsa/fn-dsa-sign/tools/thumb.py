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
        # Only the SHAKE rate is canonical between permutations.
        if len(data) == 200:
            lanes = list(struct.unpack("<25Q", data))
            for i, k in enumerate((4, 19, 48, 58, 36, 51, 56, 38), 17):
                lanes[i] = ((lanes[i] >> k) | (lanes[i] << (64-k))) & ((1 << 64)-1)
            data = struct.pack("<25Q", *lanes)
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
    table = RAM + 320
    m.mem_write(table, rc)
    saved = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(4, 12)]
    guard = b"\xa5" * 8

    def permute():
        m.mem_write(state - 8, guard)
        m.mem_write(state + 200, guard)
        # Nine saved words and 40 bytes of theta masks.
        m.mem_write(TOP - 84, b"\xa5" * 92)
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
        assert m.mem_read(TOP - 84, 8) == m.mem_read(TOP, 8) == guard
        assert not any(m.mem_read(TOP - 76, 40))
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
    # Exercise every possible nonempty run of rate lanes plus empty
    # output. A destination offset of four only promises word alignment.
    squeeze, = [pc for pc, (_, name) in functions.items() if name.endswith("7squeeze")]
    output = RAM + 532
    for n in range(18):
        data = hashlib.shake_256(bytes([n])).digest(rate)
        m.mem_write(state, split(data))
        m.mem_write(output - 8, guard * 19)
        for i, reg in enumerate(saved):
            m.reg_write(reg, 0x87650000 + i)
        for reg, value in [(arm.UC_ARM_REG_SP, TOP), (arm.UC_ARM_REG_LR, STOP | 1),
                           (arm.UC_ARM_REG_R0, output), (arm.UC_ARM_REG_R1, state),
                           (arm.UC_ARM_REG_R2, output + 8*n)]:
            m.reg_write(reg, value)
        m.emu_start(squeeze | 1, STOP, count=2000)
        assert m.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert m.reg_read(arm.UC_ARM_REG_SP) == TOP
        assert all(m.reg_read(reg) == 0x87650000 + i for i, reg in enumerate(saved))
        assert m.mem_read(state, rate) == split(data)
        assert m.mem_read(output - 8, 152) == guard + data[:8*n] + guard * (18-n)
    print("Thumb-2 Keccak-f[1600], SHAKE256, register preservation and scratch checks passed")


def check_fixed_kernels(m, functions):
    """Call the linked kernels directly, after collecting the signing profile."""
    import random
    import re
    import struct

    rng = random.Random(0x5A17)
    sp = TOP - 32
    saved = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(4, 12)]
    args = [arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3]
    mask = (1 << 64) - 1

    def invoke(name, *words):
        entry, = [pc for pc, (_, sym) in functions.items() if sym.split("_E", 1)[0].endswith(name)]
        m.reg_write(arm.UC_ARM_REG_SP, sp)
        m.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        for i, reg in enumerate(saved):
            m.reg_write(reg, 0x87650000 + i)
        for reg, value in zip(args, words):
            m.reg_write(reg, value & 0xffffffff)
        m.mem_write(sp, struct.pack("<" + "I" * (len(words)-4),
                                    *(v & 0xffffffff for v in words[4:])))
        m.emu_start(entry | 1, STOP, count=20000)
        assert m.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert m.reg_read(arm.UC_ARM_REG_SP) == sp
        assert all(m.reg_read(reg) == 0x87650000 + i for i, reg in enumerate(saved))
        return m.reg_read(args[0]), m.reg_read(args[1])

    # Compare the two partial accumulators and the combined dot product
    # with exact integers. Include all short tails and both full degrees.
    dots = random.Random(0xD07)
    for n in [*range(34), 63, 64, 255, 256, 511, 512, 1023, 1024]:
        for extreme in (False, True):
            xs = [-128 if extreme else dots.randrange(-128, 128) for _ in range(n)]
            ys = [-(1 << 63) + 0xffffffff if extreme else
                  dots.randrange(-(1 << 63), 1 << 63) for _ in range(n)]
            xp, yp, dst = RAM + 1, RAM + 2048, RAM + 11264
            if n:
                m.mem_write(xp, struct.pack(f"<{n}b", *xs))
                m.mem_write(yp, struct.pack(f"<{n}q", *ys))
            guard = b"\xa5" * 8
            m.mem_write(dst - 8, guard * 4)
            invoke("10accumulate", xp + n, yp, n, dst)
            lo = sum(a * (b & 0xffffffff) for a, b in zip(reversed(xs), ys))
            hi = sum(a * (b >> 32) for a, b in zip(reversed(xs), ys))
            assert m.mem_read(dst - 8, 32) == guard + struct.pack("<qq", lo, hi) + guard
            assert lo + (hi << 32) == sum(a*b for a, b in zip(reversed(xs), ys))
    print("Thumb-2 reversed dot products passed 84 exact comparisons")

    # Check every four-sample group count, including halfword-only
    # alignment, an odd basis address and the largest positive product.
    reconstruction = random.Random(0x51A4)
    # Rust v0 mangling encodes the const usize parameter after Kj.
    for symbol, limit, fmt, low, edge in [
        ("5span4Kj1", 508, "h", -32768, -32768),
        ("5span4Kj0", 256, "H", 0, 65535),
    ]:
        for n in range(0, limit + 1, 4):
            for extreme in (False, True):
                zs = [edge if extreme else reconstruction.randrange(low, low + 65536)
                      for _ in range(n)]
                ps = [-128 if extreme else reconstruction.randrange(-128, 128)
                      for _ in range(n + 3)]
                xp, yp, dst = RAM + 2, RAM + 2049, RAM + 4096
                if n:
                    m.mem_write(xp, struct.pack(f"<{n}{fmt}", *zs))
                m.mem_write(yp, struct.pack(f"<{n+3}b", *ps))
                guard = b"\xa5" * 8
                m.mem_write(dst - 8, guard * 4)
                invoke(symbol, xp + 2*n, yp, n//4, dst)
                sums = [sum(z * ps[i+j] for i, z in enumerate(reversed(zs))) for j in range(4)]
                assert m.mem_read(dst - 8, 32) == guard + struct.pack("<4i", *sums) + guard
    print("Thumb-2 signed and unsigned spans passed 386 exact comparisons")

    # Sample 96x64 products at carry boundaries,
    # halfway products of both parities, and deterministic random pairs.
    def check_product(a, b):
        q, rem = divmod(a * b, 1 << 64)
        q += rem > 1 << 63 or (rem == 1 << 63 and q & 1)
        guard = b"\xa5" * 4
        m.mem_write(RAM, guard * 5)
        invoke("7rounded", RAM + 4, a, a >> 32, a >> 64, b, b >> 32)
        assert m.mem_read(RAM, 20) == guard + q.to_bytes(12, "little") + guard

    for high in (0, 1, 361, 0xffffffff):
        for low in (0, 1, 3, 0xffffffff, 1 << 32, mask - 1, mask):
            for factor in (0, 1, 0xffffffff, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, mask):
                check_product((high << 64) | low, factor)
    products = random.Random(0x96_64)
    for _ in range(4096):
        check_product(products.getrandbits(96), products.getrandbits(64))
    print("Thumb-2 rounded product passed 4292 exact comparisons")

    src = Path(__file__).resolve().parents[1] / "src"
    table = (src / "sampler.rs").read_text().split("const GAUSS0:")[1].split("= [")[1].split("];")[0]
    parts = list(map(int, re.findall(r"\d+", table)))
    assert len(parts) == 54
    cuts = [(h << 48) | (a << 24) | b for h, a, b in zip(parts[::3], parts[1::3], parts[2::3])]
    m.mem_write(RAM, b"".join(c.to_bytes(12 if i < 7 else 8, "little")
                              for i, c in enumerate(cuts)))
    for c in [*cuts, 1, 1 << 64, (1 << 79)-2]:
        for v in (c-1, c, c+1):
            got, _ = invoke("4scan", v, v >> 32, v >> 64, RAM)
            assert got == sum(v < cut for cut in cuts)

    table = (src / "fixed/gaussian.rs").read_text().split("const EXP:")[1].split("= [")[1].split("];")[0]
    coefficients = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", table)]
    m.mem_write(RAM, struct.pack("<13Q", *coefficients))
    ln2 = 12786308645202655660
    for shift in range(64):
        for r, scale in [(0, 1 << 64), (ln2-1, mask), (1, 0), (rng.randrange(ln2), rng.getrandbits(64))]:
            y = coefficients[0]
            for c in coefficients[1:]:
                y = c - ((r*y) >> 64)
            want = max(0, 2*((y*scale) >> 64)-1) >> shift
            a, b = invoke("6horner", r, r >> 32, RAM, shift, scale, scale >> 32, scale >> 64)
            assert a + (b << 32) == want

    def split(x):
        mid = ((x >> 24) + (1 << 31)) % (1 << 32) - (1 << 31)
        return x & 0xffffff, mid, ((x >> 24)-mid) >> 32

    def update(a, b, rows):
        coeffs = [v for pair in zip(split(a), split(b)) for v in pair]
        m.mem_write(RAM, struct.pack("<6i", *coeffs))
        dst, hp, zp = RAM+256, RAM+1024, RAM+1280
        wanted = []
        failed = False
        for i, (old, h, z) in enumerate(rows):
            m.mem_write(dst+i*8, struct.pack("<q", old))
            m.mem_write(hp+i*2, struct.pack("<H", h))
            m.mem_write(zp+i*2, struct.pack("<h", z))
            value, rem = divmod((old << 24) + a*h + b*z, 1 << 24)
            value += rem > (1 << 23) or (rem == (1 << 23) and value & 1)
            failed |= not -(1 << 63) <= value < (1 << 63)
            wanted.append(old if failed else value)
        status, _ = invoke("11update_span", dst, hp, zp, RAM, dst+8*len(rows))
        assert status == int(not failed)
        assert m.mem_read(dst, 8*len(rows)) == struct.pack(f"<{len(rows)}q", *wanted)

    for sign in (-1, 1):
        for delta in (-1, 0, 1):
            for old in [-(1 << 63), -1, 0, 1, 0xffffffff, (1 << 63)-1]:
                update(sign*((1 << 23)+delta), 0, [(old, 1, 0)])
    for i in range(256):
        bits = 75 if i % 4 == 0 else 61
        a, b = (rng.randrange(1-(1 << bits), 1 << bits) for _ in range(2))
        update(a, b, [(rng.randrange(-(1 << 63), 1 << 63), rng.getrandbits(16),
                        rng.randrange(-32768, 32768)) for _ in range(16)])
    # Every entry point in the unrolled span, including a final
    # overflow after successful stores, on both sides of a block boundary.
    for n in range(1, 50):
        rows = [(i - 12, 1, -2) for i in range(n)]
        update(1 << 23, 0, rows)
        update(1 << 24, 0, rows[:-1] + [((1 << 63)-1, 1, 0)])
    print("Thumb-2 Gaussian scan, Horner thresholds and span arithmetic passed")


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
        kernels = ("4draw", "8evaluate", "8proposal", "4scan", "6horner", "7rounded")
        gaussian = sum(slots for slots, _, _, name, _ in rows
                       if "8gaussian9scheduled" in name
                       and any(part in name for part in kernels))
    print("slots", lib.total(FLASH, DATA), "Gaussian draw/eval/proposal", gaussian)
    print(image.name, n, f"{elapsed:.3f}s", "stack touched", stack, "buffers+stack", 12*n+size+stack)
    result = fixture[16*n+104:] + m.mem_read(RAM+12*n, size)
    if n == 512:
        check_keccak(m, functions)
        check_fixed_kernels(m, functions)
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
