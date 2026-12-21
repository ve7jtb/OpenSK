"""Check ELF boundaries without a cross toolchain or guest build."""
import unittest
from pathlib import Path
from unittest.mock import patch

import check_timing
from trace import check_slots


class TimingAuditTest(unittest.TestCase):
    def inspect(self, body="mul", after="bmi", keygen=None, reduction="mla", crt="bic", cursor="bne"):
        # A local label need not coincide with a function boundary.
        symbols = "00000100 l F .text 00000006 .hidden signer::short_horner"
        assembly = f"""00000100 <signer::short_horner>:
 100: mul r0, r1, r2
00000102 <local>:
 102: {body}
 104: bx lr
 106: {after if keygen is None else 'nop'}
"""
        image = "sign-512.elf"
        if keygen is not None:
            image = "pipeline-1024.elf"
            symbols += "\n00000200 l F .text 00000006 .hidden fn_dsa_kgen::mp31::mul32"
            symbols += "\n00000300 l F .text 00000006 .hidden fn_dsa_kgen::mp31::mp_mmul"
            symbols += "\n00000400 l F .text 00000002 .hidden fn_dsa_kgen::zint31::zint_rebuild_CRT"
            symbols += "\n00000500 l F .text 00000004 .hidden <fn_dsa_comm::shake::interleaved::Stream>::conditional_assign"
            assembly += f"""00000200 <fn_dsa_kgen::mp31::mul32>:
 200: mul r0, r1, r2
 202: {keygen}
 204: bx lr
00000206 <fn_dsa_kgen::poly::other>:
 206: {after}
00000300 <fn_dsa_kgen::mp31::mp_mmul>:
 300: mul r0, r1, r2
 302: {reduction}
 304: bx lr
00000400 <fn_dsa_kgen::zint31::zint_rebuild_CRT>:
 400: {crt}
00000500 <<fn_dsa_comm::shake::interleaved::Stream>::conditional_assign>:
 500: bic
 502: {cursor}
"""
        with (
            patch.object(check_timing, "GROUPS", {}),
            patch.object(check_timing, "KERNELS", {"Horner": "::short_horner"}),
            patch("subprocess.check_output", side_effect=[assembly, symbols]),
            patch("builtins.print"),
        ):
            check_timing.inspect(Path(image), "llvm-objdump")

    def test_slot_scans(self):
        for four, expected in [(False, "bl beq bl bl bl bl bne b bl"),
                               (True, "bl beq beq bl bl bl bl bl bne b bl bl bl bl")]:
            code = expected.split()
            check_timing.check_slot_scan(code, four)
            for changed in (code[:-1], ["cbz"] + code, code[:3] + ["it"] + code[3:]):
                with self.assertRaisesRegex(ValueError, "fixed-slot"):
                    check_timing.check_slot_scan(changed, four)

    def test_bounded_windows(self):
        body = """0 <fn_dsa_kgen::gauss::sample_compact>:
 0: bl <Stream>::keygen_window::<closure>
 4: bne 0x2
 6: bl memcpy
 a: bl <Stream>::keygen_window::<closure>
 e: bne 0xc
10: it ne
12: movne r0, #1
14: pop {r7, pc}
"""
        check_timing.check_bounded_windows(body)
        for mutation in (body.replace("a: bl", "a: cbz"), body.replace("movne", "ldrbne"),
                         body.replace("keygen_window", "skipped"), body.replace("pc}", "r0}")):
            with self.assertRaisesRegex(ValueError, "bounded parity"):
                check_timing.check_bounded_windows(mutation)

    def test_crt_accumulator(self):
        step = ("ldr ldr uxth lsr add mul mul mla mul adds add mul adc lsr bic "
                "orr str add").split()
        code = (["cmp", "blo"] + step * 8 + ["sub", "cmp", "bhs", "cmp", "beq"]
                + step + ["subs", "bne", "str"])
        check_timing.check_crt_accumulator(code)
        for index, op in enumerate(code):
            changed = code.copy()
            changed[index] = "adds" if op == "add" else "nop"
            with self.assertRaisesRegex(ValueError, "CRT accumulator"):
                check_timing.check_crt_accumulator(changed)

    def test_limb_reduction(self):
        code = ("uxth lsr mul mla mul mul add add subs ldr mvn mul mla "
                "bic sub add and add bne").split()
        check_timing.check_limb_reduction(code)
        for index, replacement in [(8, "sub"), (12, "umull"), (17, "adds"), (18, "bmi")]:
            changed = code.copy()
            changed[index] = replacement
            with self.assertRaisesRegex(ValueError, "CRT limb reduction"):
                check_timing.check_limb_reduction(changed)

    def test_centering(self):
        code = "cmp bhs ldr subs ldr and add sub bic str add lsr bne".split()
        check_timing.check_centering(code)
        for index, op in [(2, "beq"), (5, "it"), (7, "subs"), (11, "asr")]:
            changed = code.copy()
            changed[index] = op
            with self.assertRaisesRegex(ValueError, "masked CRT subtraction"):
                check_timing.check_centering(changed)

    def test_reconstruction(self):
        ops = "eor ldrb orrs strb ldrb cmp beq bl beq bl beq bl bl bls bls bl bne bl bhi bl bhi bne bl"
        body = "0: bl <fn_dsa_kgen::ntru::check_selected>\n"
        body += "\n".join(f"{2*i+4:x}: {op}" for i, op in enumerate(ops.split()))
        body += " <Stream::keygen_digest>"
        check_timing.check_reconstruction(body)
        for mutation in (body.replace("orrs", "mov"), body.replace("ldrb", "beq", 1),
                         body.replace("keygen_digest", "other")):
            with self.assertRaisesRegex(ValueError, "reconstruction"):
                check_timing.check_reconstruction(mutation)

    def test_budget_loop(self):
        calls = ["screen_slots::<true>"] + ["solve", "save_unless_found"] * 4
        body = "0 <fn_dsa_kgen::compact::fixed_slots::<keygen::Fixture, 512, true>>:\n0: bl <fn_dsa_kgen::compact::budget>\n"
        body += "".join(f"1: bl <fn_dsa_kgen::compact::{name}>\n" for name in calls)
        body += "2: cbnz r0, 0x1\n3: bl <fn_dsa_kgen::compact::draw>\n"
        for mutation, error in [(body, "control flow"), (body.replace("solve", "skip"), "slots"),
                                (body.replace("draw", "skip"), "boundaries")]:
            with self.assertRaisesRegex(ValueError, error):
                check_timing.check_budget_loop(mutation)

    def test_large_budget_loop(self):
        calls = ["screen_slots::<false>"] + ["solve", "save_unless_found"] * 3
        body = "0 <fn_dsa_kgen::compact::fixed_slots::<keygen::Fixture, 512, false>>:\n"
        body += "0: bl <fn_dsa_kgen::compact::budget>\n"
        body += "".join(f"1: bl <fn_dsa_kgen::compact::{name}>\n" for name in calls)
        body += "2: cbnz r0, 0x1\n3: bl <fn_dsa_kgen::compact::finish_bounded::<512>>\n"
        for mutation, error in [(body, "control flow"), (body.replace("solve", "skip"), "slots"),
                                (body.replace("finish_bounded", "skip"), "boundaries")]:
            with self.assertRaisesRegex(ValueError, error):
                check_timing.check_budget_loop(mutation, large_budget=True)

    def test_paired_winner(self):
        code = "it beq beq bne cbz beq beq and bic strb".split()
        check_timing.check_paired_winner(code)
        for changed in [code[:-1], ["it"] + code, ["cbz"] + code]:
            with self.assertRaisesRegex(ValueError, "paired winner"):
                check_timing.check_paired_winner(changed)

    def test_keygen_ticks_by_round_count(self):
        for n in (1024, 512):
            rows = [dict(seed=str(i), phase="KGEN", mode="0",
                         ticks="19" if n == 1024 and i in (1, 8) else "10")
                    for i in range(1, 9)]
            with patch("builtins.print"):
                check_timing.check_keygen_ticks(n, rows)
            for i in (0, 1):
                changed = rows.copy()
                changed[i] = dict(rows[i], ticks="11")
                with self.assertRaisesRegex(ValueError, "timing regression"):
                    check_timing.check_keygen_ticks(n, changed)
            with self.assertRaisesRegex(ValueError, "distinct"):
                check_timing.check_keygen_ticks(n, rows[:-1] + rows[:1])
        with self.assertRaisesRegex(ValueError, "retry cost"):
            check_timing.check_keygen_ticks(1024, rows)

    def test_keygen_group_transfers(self):
        for name, expected in check_timing.GROUPS.items():
            code = expected.split() + ["and", "bic", "str", "strh", "strb"]
            if name.endswith("::add_column"):
                step = (
                    "ldr uxth lsr mul mul mul mul adds adc ldr adds adc adds adc "
                    "adds adc lsr orr bic str add"
                ).split()
                code = (expected.split()[:5] + ["cmp", "blo"] + step * 8
                        + ["sub", "cmp", "bhs", "cmp", "beq"] + step + ["subs", "bne"])
                for i, op in enumerate(code):
                    if op == "adc":
                        with self.assertRaisesRegex(ValueError, "limb carry"):
                            check_timing.check_group(name, code[:i] + ["add"] + code[i+1:])
                for replacement in ("add", "ldr"):
                    bad = code.copy()
                    bad[bad.index("adc")] = replacement
                    with self.assertRaisesRegex(ValueError, "limb carry"):
                        check_timing.check_group(name, bad)
            if name.endswith("::reciprocal"):
                step = "eor eor adds adcs adc sbcs sbc".split()
                code = step * 32 + ["mov"] + step * 32
                for index in (4, 222, 229, 447):
                    bad = code.copy()
                    bad[index] = "adcs"
                    with self.assertRaisesRegex(ValueError, "carry chain"):
                        check_timing.check_group(name, bad)
            if name.endswith(("::mp_NTT", "::mp_iNTT")):
                moves = iter(("movlo movlo movhs addmi movmi addmi movmi addmi lsrlo addmi movmi"
                              if name.endswith("::mp_NTT") else
                              "movlo movlo lsrhi movmi addne addmi movmi addne addmi addmi "
                              "movmi addne addmi movmi addne addmi movmi addne addmi").split())
                code = []
                for op in expected.split():
                    code.append(op)
                    if op == "it":
                        code.append(next(moves))
                bad = code.copy()
                bad[bad.index("addmi")] = "ldrmi"
                with self.assertRaisesRegex(ValueError, "predicated NTT"):
                    check_timing.check_group(name, bad)
            if "::fft_stages::<" in name or name.endswith("::inverse_stages"):
                count = 4 if name.endswith("::inverse_stages") else 2
                moves = iter(["movlo"] + ["movpl"] * count + ["movhi"])
                code = []
                for op in expected.split():
                    code.append(op)
                    if op in ("it", "itt"):
                        code.extend(next(moves) for _ in range(len(op) - 1))
                if name.endswith("::inverse_stages"):
                    code.extend(["asrs", "rrx"] * 4)
                    for offset in (2, 4, 6, 8):
                        bad = code.copy()
                        bad[-offset] = "asr"
                        with self.assertRaisesRegex(ValueError, "inverse shift carry"):
                            check_timing.check_group(name, bad)
                for access in ("ldrpl", "strpl"):
                    bad = code.copy()
                    bad[len(bad) - 1 - bad[::-1].index("movpl")] = access
                    with self.assertRaisesRegex(ValueError, "predicated FFT"):
                        check_timing.check_group(name, bad)
            if name.endswith("inverse_pairs"):
                code = expected.replace("it it", "it addmi it addne").split()
                bad = ["ldrmi" if op == "addmi" else op for op in code]
                with self.assertRaisesRegex(ValueError, "predicated corrections"):
                    check_timing.check_group(name, bad)
            check_timing.check_group(name, code)
            for op in ("it", "cbnz", "beq"):
                with self.subTest(name=name, op=op), self.assertRaisesRegex(ValueError, "control flow"):
                    check_timing.check_group(name, [op] + code)
            if name.endswith("align_window"):
                with self.assertRaisesRegex(ValueError, "masked shift"):
                    check_timing.check_group(name, code[:-2])
            if name.endswith("select_solution"):
                with self.assertRaisesRegex(ValueError, "masked solution"):
                    check_timing.check_group(name, code[:-3])
            if name.endswith("::draw"):
                with self.assertRaisesRegex(ValueError, "masked draw"):
                    check_timing.check_group(name, code[:-1])

    def test_keygen_kernel_and_other_routines(self):
        self.inspect(keygen="mla")
        for op in ("it", "cbz", "bne", "umlal"):
            with self.subTest(op=op), self.assertRaisesRegex(ValueError, op):
                self.inspect(keygen=op)
            with self.subTest(reduction=op), self.assertRaisesRegex(ValueError, op):
                self.inspect(keygen="mla", reduction=op)
        with self.assertRaisesRegex(ValueError, "umull"):
            self.inspect(keygen="mla", after="umull")

    def test_keygen_sign_skip_and_cursor(self):
        for op in ("bmi", "bpl"):
            with self.assertRaisesRegex(ValueError, "CRT normalization"):
                self.inspect(keygen="mla", crt=op)
        for op in ("cbz", "it", "beq", "nop"):
            with self.assertRaisesRegex(ValueError, "SHAKE cursor"):
                self.inspect(keygen="mla", cursor=op)

    def test_selection_skip_and_unmasked_copy(self):
        code = "b and bic add strb beq cbz beq bne bne it bne beq b b b".split()
        check_timing.check_selection(code)
        for changed in (["cbz"] + code, code[:1] + code[3:]):
            with self.assertRaisesRegex(ValueError, "signature selection"):
                check_timing.check_selection(changed)

    def test_padding_outside_symbol(self):
        self.inspect()

    def test_branch_after_local_label(self):
        with self.assertRaisesRegex(ValueError, "bmi"):
            self.inspect(body="bmi")

    def test_image_scan_includes_unlabelled_tail(self):
        for op in ("umull", "smlal", "udivhi"):
            with self.subTest(op=op), self.assertRaisesRegex(ValueError, op):
                self.inspect(after=op)


class SlotTests(unittest.TestCase):
    @staticmethod
    def row(slot, flow="abc", address="def"):
        return f"slot {slot} 123 {flow} 456 {address}\n".encode()

    @patch("builtins.print")
    def test_complete_rounds(self, _):
        for n in (512, 1024):
            batch = self.row(0) * (38 * (n // 512)) + self.row(1) + self.row(2, address="a") + self.row(3)
            once = check_slots(n, "one", batch + self.row(4))
            twice = check_slots(n, "two", batch * 2 + self.row(4))
            self.assertEqual(once, twice)

    def test_missing_or_changed_slots(self):
        batch = self.row(0) * 38 + self.row(1) + self.row(2) + self.row(3)
        for log in (
            batch,
            batch + self.row(2) + self.row(4),
            self.row(0) + batch + self.row(4),
            self.row(0) * 38 + self.row(1) + self.row(2, flow="bad") + self.row(3) + self.row(4),
            batch + batch.replace(b"abc", b"bad") + self.row(4),
        ):
            with self.assertRaises(ValueError):
                check_slots(512, "test", log)


if __name__ == "__main__":
    unittest.main()
