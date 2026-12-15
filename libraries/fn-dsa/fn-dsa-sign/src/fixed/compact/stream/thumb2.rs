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
        "2:",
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
