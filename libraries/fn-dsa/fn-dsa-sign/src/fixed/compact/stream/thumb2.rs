//! Aligned Q24.40 span update for Cortex-M3 and M4.
use super::{Error, Factor, Limbs};

#[inline(never)]
pub(in crate::fixed::compact) fn apply(
    span: &mut [Limbs],
    hm: &[u16],
    z1: &[i16],
    a: i128,
    b: i128,
) -> Result<(), Error> {
    if span.is_empty() {
        return Ok(());
    }
    // Limbs only promises halfword alignment. Keep the portable path
    // for callers that cannot supply word-aligned workspace.
    if !span.as_ptr().cast::<u32>().is_aligned() {
        return super::apply(span, hm, z1, a, b);
    }
    assert_eq!(span.len(), hm.len());
    assert_eq!(span.len(), z1.len());
    let (a, b) = (Factor::new(a), Factor::new(b));
    let factors = [a.frac, b.frac, a.mid, b.mid, a.high, b.high];
    let dst = span.as_mut_ptr_range();
    // SAFETY: nonempty aligned disjoint output, matching input lengths,
    // and exactly six aligned factor words. Every i16 bit pattern is valid.
    if unsafe { update_span(dst.start, hm.as_ptr(), z1.as_ptr(), &factors, dst.end) } == 0 {
        Err(Error::Overflow)
    } else {
        Ok(())
    }
}

// Mirror stream::update. The fifth argument is at the incoming SP.
// Only the public end test and the existing overflow check branch.
#[unsafe(naked)]
unsafe extern "C" fn update_span(
    dst: *mut Limbs,
    hm: *const u16,
    z: *const i16,
    factors: *const [i32; 6],
    end: *mut Limbs,
) -> u32 {
    core::arch::naked_asm!(
        "push.w {{r4-r11,lr}}",
        // Enter the unrolled loop at the public remainder. The
        // common end test then runs once per complete block.
        "ldr r4, [sp, #36]",
        "sub r4, r4, r0",
        "and r4, r4, #56",
        "cmp r4, #8",
        "beq 4f",
        "cmp r4, #16",
        "beq 5f",
        "cmp r4, #24",
        "beq 6f",
        "cmp r4, #32",
        "beq 7f",
        "cmp r4, #40",
        "beq 8f",
        "cmp r4, #48",
        "beq 9f",
        "cmp r4, #56",
        "beq 10f",
        ".macro update_one",
        "ldmia.w r3, {{r4-r9}}",
        "ldrh r10, [r1], #2",
        "ldrsh r11, [r2], #2",
        // Fractional products in r12:r4, middle plus old low in lr:r5.
        "smull r4, r12, r10, r4",
        "smlal r4, r12, r11, r5",
        "ldr r5, [r0]",
        "mov.w lr, #0",
        "smlal r5, lr, r10, r6",
        "smlal r5, lr, r11, r7",
        "lsr r6, r4, #24",
        "orr r6, r6, r12, lsl #8",
        "adds r5, r5, r6",
        "adc lr, lr, r12, asr #24",
        // Subtract half plus one for even floors. The no-borrow
        // flag is exactly the ties-to-even increment.
        "bic r4, r4, #0xff000000",
        "lsrs r6, r5, #1",
        "sbcs r4, r4, #0x800000",
        "adcs r5, r5, #0",
        "adc lr, lr, #0",
        // Signed old high plus both high products and middle carry.
        "ldr r6, [r0, #4]",
        "asr r7, r6, #31",
        "smlal r6, r7, r10, r8",
        "smlal r6, r7, r11, r9",
        "adds r6, r6, lr",
        "adc r7, r7, lr, asr #31",
        "cmp r7, r6, asr #31",
        "bne 3f",
        "stmia r0!, {{r5,r6}}",
        ".endm",
        "2:",
        "update_one",
        "10:",
        "update_one",
        "9:",
        "update_one",
        "8:",
        "update_one",
        "7:",
        "update_one",
        "6:",
        "update_one",
        "5:",
        "update_one",
        "4:",
        "update_one",
        ".purgem update_one",
        "ldr r4, [sp, #36]",
        "cmp r0, r4",
        "bne 2b",
        "movs r0, #1",
        "pop.w {{r4-r11,pc}}",
        "3:",
        "movs r0, #0",
        "pop.w {{r4-r11,pc}}",
    )
}

// Restore the low-word bias once after the entire reversed dot product.
pub(super) fn dot(x: &[i8], y: &[i64]) -> i128 {
    assert_eq!(x.len(), y.len());
    let mut sums = [0i64; 2];
    // SAFETY: equal input counts. The byte cursor starts one past the
    // last element and decrements before each load. The aligned word
    // cursor advances by one i64 per byte. Both sums fit in i64.
    unsafe { accumulate(x.as_ptr_range().end, y.as_ptr(), x.len(), &mut sums) };
    i128::from(sums[0]) + (i128::from(sums[1]) << 32)
}

#[unsafe(naked)]
unsafe extern "C" fn accumulate(end: *const i8, words: *const i64, len: usize, out: *mut [i64; 2]) {
    core::arch::naked_asm!(
        "push.w {{r4-r11,lr}}",
        "movs r4, #0",
        "movs r5, #0",
        "movs r6, #0",
        "movs r7, #0",
        "mov.w r8, #0",
        ".macro term lo,hi",
        "ldrsb lr, [r0, #-1]!",
        "eor \\lo, \\lo, #0x80000000",
        "smlal r4, r5, lr, \\lo",
        "smlal r6, r7, lr, \\hi",
        "add r8, r8, lr",
        ".endm",
        "cmp r2, #0",
        "beq 3f",
        "tst r2, #7",
        "beq 2f",
        "4:",
        "ldmia.w r1!, {{r9,r10}}",
        "term r9,r10",
        "subs r2, #1",
        "beq 3f",
        "tst r2, #7",
        "bne 4b",
        "2:",
        ".rept 4",
        "ldmia.w r1!, {{r9-r12}}",
        "term r9,r10",
        "term r11,r12",
        ".endr",
        "subs r2, #8",
        "bne 2b",
        ".purgem term",
        "3:",
        // Add the signed sum of bytes shifted left by 31.
        "adds r4, r4, r8, lsl #31",
        "adc r5, r5, r8, asr #1",
        "stmia r3!, {{r4-r7}}",
        "pop.w {{r4-r11,pc}}",
    )
}
