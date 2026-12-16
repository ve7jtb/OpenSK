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
        "push.w {{r4-r11,lr}}",
        // Seed each subtotal from its first borrow with SBC x, r0, r0.
        ".macro wide a,b,c",
        "subs \\a, r0, \\a",
        "sbcs \\b, r1, \\b",
        "sbcs \\c, r2, \\c",
        "sbc r12, r12, #0",
        ".endm",
        "ldmia.w r3!, {{r4-r11,lr}}",
        "cmp r0, r4",
        "sbcs r5, r1, r5",
        "sbcs r6, r2, r6",
        "sbc r12, r0, r0",
        "wide r7,r8,r9",
        "wide r10,r11,lr",
        "ldmia.w r3!, {{r4-r11,lr}}",
        "wide r4,r5,r6",
        "wide r7,r8,r9",
        "wide r10,r11,lr",
        // The last wide cutoff shares a load with three narrow ones.
        "ldmia.w r3!, {{r4-r11,lr}}",
        "wide r4,r5,r6",
        ".purgem wide",
        ".macro narrow a,b",
        "subs \\a, r0, \\a",
        "sbcs \\b, r1, \\b",
        "sbc r4, r4, #0",
        ".endm",
        "cmp r0, r7",
        "sbcs r8, r1, r8",
        "sbc r4, r0, r0",
        "narrow r9,r10",
        "narrow r11,lr",
        ".rept 2",
        "ldmia.w r3!, {{r5-r11,lr}}",
        "narrow r5,r6",
        "narrow r7,r8",
        "narrow r9,r10",
        "narrow r11,lr",
        ".endr",
        ".purgem narrow",
        "subs r2, #1",
        // top is 15 bits, so top - 1 is negative only for zero.
        "and r7, r4, r2, asr #31",
        "add r7, r7, r12",
        "rsbs r0, r7, #0",
        "pop.w {{r4-r11,pc}}",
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
        "push {{r3-r11,lr}}",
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
        // Three coefficients per load. The next two pairs stay
        // live across mulhi, which only clobbers r5 through r7.
        ".rept 4",
        "mulhi",
        "ldmia.w r2!, {{r3,r4,r8-r11}}",
        "subs r3, r3, r5",
        "sbc r4, r4, r6",
        "mulhi",
        "subs r3, r8, r5",
        "sbc r4, r9, r6",
        "mulhi",
        "subs r3, r10, r5",
        "sbc r4, r11, r6",
        ".endr",
        "ldrd r0, r1, [sp, #40]",
        "ldr r2, [sp, #48]",
        "mulhi",
        ".purgem mulhi",
        // At scale 2^64 the low limb vanishes and p is exactly y.
        "mla r5, r3, r2, r5",
        "mla r6, r4, r2, r6",
        // p + saturating_sub(p,1), including p=0 and p=2^63.
        "subs r0, r5, #1",
        "sbcs r1, r6, #0",
        // p <= 2^63, so the sign of p - 1 identifies p == 0.
        "bic r0, r0, r1, asr #31",
        "bic r1, r1, r1, asr #31",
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
        "pop {{r3-r11,pc}}",
    )
}

#[cfg(not(feature = "experimental_timing"))]
pub(super) fn product(a: u128, b: u64) -> u128 {
    debug_assert!(a >> 96 == 0);
    let mut dst = [0u32; 3];
    // SAFETY: rounded writes three aligned words to a live local array.
    unsafe { rounded(&mut dst, a as u32, (a >> 32) as u32, (a >> 64) as u32, b) };
    u128::from(dst[0]) | (u128::from(dst[1]) << 32) | (u128::from(dst[2]) << 64)
}

#[cfg(not(feature = "experimental_timing"))]
#[unsafe(naked)]
unsafe extern "C" fn rounded(out: *mut [u32; 3], a: u32, b: u32, c: u32, factor: u64) {
    core::arch::naked_asm!(
        "push.w {{r4-r9,lr}}",
        "ldrd r4, r5, [sp, #28]",
        "mov.w r12, #0",
        // Keep both low words for rounding. Sum the two cross carries
        // before accumulating the upper product into r9:r8.
        "umull r6, r7, r1, r4",
        "movs r8, #0",
        "umlal r7, r8, r1, r5",
        "movs r9, #0",
        "umlal r7, r9, r2, r4",
        "adds r8, r8, r9",
        "adc r9, r12, r12",
        "umlal r8, r9, r2, r5",
        // Add the integer limb times the factor at bit 64.
        "umull r1, r2, r3, r4",
        "adds r8, r8, r1",
        "adcs r9, r9, r2",
        "adc lr, r12, r12",
        "umlal r9, lr, r3, r5",
        // Increment iff the discarded pair exceeds half or ties at odd.
        "and r1, r8, #1",
        "orrs r6, r1",
        "cmp r6, #1",
        "sbcs r7, r7, #0x80000000",
        "adcs r8, r8, #0",
        "adcs r9, r9, #0",
        "adc lr, lr, #0",
        "stmia.w r0, {{r8,r9,lr}}",
        "pop.w {{r4-r9,pc}}",
    )
}

#[cfg(feature = "experimental_timing")]
pub(super) fn short_polynomial(r: u64) -> u64 {
    const {
        assert!(EXP[0] >> 32 == 4);
        assert!(EXP[4] < 1 << 48);
        let mut i = 1;
        while i < EXP.len() {
            assert!(EXP[i - 1] <= EXP[i]);
            i += 1;
        }
    }
    // SAFETY: the kernel reads exactly 13 aligned coefficient pairs.
    unsafe { short_horner(r, &EXP) }
}

// Keep the four digits of the remainder in r2..r5 throughout Horner
// evaluation. Each step computes floor(y*r/2^64) exactly. Only public
// coefficient positions determine the instruction sequence.
#[cfg(feature = "experimental_timing")]
#[unsafe(naked)]
unsafe extern "C" fn short_horner(r: u64, coeff: *const [u64; 13]) -> u64 {
    core::arch::naked_asm!(
        r#"
    push.w {{r2,r4-r11,lr}}
    uxth r2,r0
    lsr r3,r0,#16
    uxth r4,r1
    lsr r5,r1,#16
    ldr lr,[sp]
    ldrd r0,r1,[lr]

    // Exact 32x32 product from four halfword digits. Same carry
    // bounds as timing::word. 'skip' discards only the low result.
    // 'carry' adds the incoming C flag to the high word. All instructions
    // before ADC must preserve flags. A 32x32 product has high word at
    // most 0xfffffffe, so this correction always fits.
    .macro hp a,b,c,d,l,h,t,u,skip=0,carry=0
        mul \l,\a,\c
        mul \t,\b,\c
        add \t,\t,\l,lsr #16
        mul \h,\b,\d
        uxth \u,\t
        mla \u,\a,\d,\u
        .if \carry
        adc \h,\h,\t,lsr #16
        .else
        add \h,\h,\t,lsr #16
        .endif
        add \h,\h,\u,lsr #16
        .if !\skip
        bfi \l,\u,#16,#16
        .endif
    .endm

    // The first five multiplicands are below 2^48. Their top
    // halfword is zero since y never exceeds its public coefficient.
    .macro upper c,d,l,h,t,u,pos,carry=0
        // EXP[0] has high word 4.
        .if \pos == 1
        orr \l,\c,\d,lsl #16
        lsr \h,\l,#30
        lsl \l,\l,#2
        .elseif \pos <= 5
        mul \l,r1,\c
        mul \t,r1,\d
        add \t,\t,\l,lsr #16
        bfi \l,\t,#16,#16
        lsr \h,\t,#16
        .else
        hp r1,r7,\c,\d,\l,\h,\t,\u,0,\carry
        .endif
    .endm
    .macro step pos
        lsr r6,r0,#16
        uxth r0,r0
        .if \pos > 5
        lsr r7,r1,#16
        uxth r1,r1
        .endif
        hp r0,r6,r2,r3,r9,r8,r10,r11,1
        upper r2,r3,r9,r10,r11,r12,\pos
        // Combine the two middle products and high(low*low).
        // Feed the first carry directly into the second high word.
        adds r9,r9,r8
        hp r0,r6,r4,r5,r11,r12,r8,r6,0,1
        adds r11,r11,r9
        // Carry out of the middle column increments high(high*high).
        // The first five shortened products need an explicit ADC.
        adcs r12,r12,r10
        upper r4,r5,r0,r6,r8,r9,\pos,1
        .if \pos <= 5
        adc r6,r6,#0
        .endif
        adds r0,r0,r12
        adc r6,r6,#0

        ldrd r9,r10,[lr,#(8*\pos)]
        subs r0,r9,r0
        sbc r1,r10,r6
    .endm
    .irp index,1,2,3,4,5,6,7,8,9,10,11,12
        step \index
    .endr
    .purgem upper
    .purgem step
    .purgem hp
    pop.w {{r2,r4-r11,pc}}
    "#
    );
}
