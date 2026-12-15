//! Straight-line kernels for the Cortex-M public-fixture sampler.
use super::{CUTOFFS, EXP};

// Seven three-word cutoffs followed by eleven two-word cutoffs.
const WORDS: [u32; 43] = {
    let mut words = [0; 43];
    let mut i = 0;
    let mut j = 0;
    while i < CUTOFFS.len() {
        let c = CUTOFFS[i];
        words[j] = c as u32;
        words[j + 1] = (c >> 32) as u32;
        j += 2;
        if i < 7 {
            words[j] = (c >> 64) as u32;
            j += 1;
        } else {
            assert!(c >> 64 == 0);
        }
        i += 1;
    }
    assert!(j == words.len());
    words
};

pub(super) fn count(v: u128) -> i32 {
    // SAFETY: scan reads exactly 7*3 + 11*2 aligned words.
    unsafe { scan(v as u64, (v >> 64) as u32, &WORDS) }
}

#[unsafe(naked)]
unsafe extern "C" fn scan(low: u64, top: u32, cuts: *const [u32; 43]) -> i32 {
    // Count borrows negatively. A nonzero top word suppresses the
    // entire short-cutoff subtotal, without skipping any comparison.
    core::arch::naked_asm!(
        "push {{r4-r7}}",
        "mov.w r12, #0",
        ".rept 7",
        "ldmia r3!, {{r4-r6}}",
        "subs r4, r0, r4",
        "sbcs r5, r1, r5",
        "sbcs r6, r2, r6",
        "sbc r12, r12, #0",
        ".endr",
        "movs r7, #0",
        ".rept 11",
        "ldmia r3!, {{r4-r5}}",
        "subs r4, r0, r4",
        "sbcs r5, r1, r5",
        "sbc r7, r7, #0",
        ".endr",
        "subs r2, #1",
        "sbc r2, r2, r2",
        "and r7, r7, r2",
        "add r7, r7, r12",
        "rsbs r0, r7, #0",
        "pop {{r4-r7}}",
        "bx lr",
    )
}

pub(super) fn cutoff(r: u64, scale: i128, shift: u8) -> u64 {
    // SAFETY: horner reads the initial pair and twelve more aligned pairs.
    unsafe {
        horner(
            r,
            &EXP,
            u32::from(shift),
            scale as u64,
            (scale >> 64) as u32,
        )
    }
}

#[unsafe(naked)]
unsafe extern "C" fn horner(
    r: u64,
    coefficients: *const [u64; 13],
    shift: u32,
    scale: u64,
    unit: u32,
) -> u64 {
    // Each step computes c - high64(r*y). Keep the middle word
    // in r6, accumulating cross products with separate upper words
    // r5 and r7. Their sum can carry into bit 96. Include that carry
    // before accumulating the high product. Only bits 0..63 are lost.
    // The first four argument words arrive in registers. Save the
    // shift (r3) at sp and load scale and its 65th bit after the loop.
    core::arch::naked_asm!(
        "push {{r3-r7,lr}}",
        "mov.w r12, #0",
        ".macro mulhi",
        "umull r5, r6, r0, r3",
        "movs r5, #0",
        "umlal r6, r5, r0, r4",
        "movs r7, #0",
        "umlal r6, r7, r1, r3",
        "adds r5, r5, r7",
        "adc r6, r12, r12",
        "umlal r5, r6, r1, r4",
        ".endm",
        "ldmia r2!, {{r3,r4}}",
        ".rept 12",
        "mulhi",
        "ldmia r2!, {{r3,r4}}",
        "subs r3, r3, r5",
        "sbc r4, r4, r6",
        ".endr",
        "ldrd r0, r1, [sp, #24]",
        "ldr r2, [sp, #32]",
        "mulhi",
        ".purgem mulhi",
        // At scale 2^64 the low limb vanishes and p is exactly y.
        "mla r5, r3, r2, r5",
        "mla r6, r4, r2, r6",
        // p + saturating_sub(p,1), including p=0 and p=2^63.
        "subs r0, r5, #1",
        "sbcs r1, r6, #0",
        "sbc r2, r12, r12",
        "bic r0, r0, r2",
        "bic r1, r1, r2",
        "adds r0, r0, r5",
        "adcs r1, r1, r6",
        // Register shifts of 32..255 yield zero. Negative differences
        // here have a low byte above 32, so exactly the needed terms survive.
        "ldr r3, [sp]",
        "rsb r4, r3, #32",
        "sub r5, r3, #32",
        "lsr r0, r0, r3",
        "lsl r4, r1, r4",
        "lsr r5, r1, r5",
        "orr r0, r0, r4",
        "orr r0, r0, r5",
        "lsr r1, r1, r3",
        "pop {{r3-r7,pc}}",
    )
}
