"""Check ELF boundaries without a cross toolchain or guest build."""
import unittest
from pathlib import Path
from unittest.mock import patch

import check_timing


class TimingAuditTest(unittest.TestCase):
    def inspect(self, body="mul", after="bmi", keygen=None, reduction="mla"):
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
"""
        with (
            patch.object(check_timing, "KERNELS", {"Horner": "::short_horner"}),
            patch("subprocess.check_output", side_effect=[assembly, symbols]),
            patch("builtins.print"),
        ):
            check_timing.inspect(Path(image), "llvm-objdump")

    def test_keygen_kernel_and_other_routines(self):
        self.inspect(keygen="mla")
        for op in ("it", "cbz", "bne", "umlal"):
            with self.subTest(op=op), self.assertRaisesRegex(ValueError, op):
                self.inspect(keygen=op)
            with self.subTest(reduction=op), self.assertRaisesRegex(ValueError, op):
                self.inspect(keygen="mla", reduction=op)
        with self.assertRaisesRegex(ValueError, "umull"):
            self.inspect(keygen="mla", after="umull")

    def test_padding_outside_symbol(self):
        self.inspect()

    def test_branch_after_local_label(self):
        with self.assertRaisesRegex(ValueError, "bmi"):
            self.inspect(body="bmi")

    def test_image_scan_includes_unlabelled_tail(self):
        for op in ("umull", "smlal", "udivhi"):
            with self.subTest(op=op), self.assertRaisesRegex(ValueError, op):
                self.inspect(after=op)


if __name__ == "__main__":
    unittest.main()
