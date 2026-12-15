use super::RC;

pub(in crate::shake) fn permute(state: &mut [u64; 25]) {
    // SAFETY: The two aligned arrays are disjoint, have the exact lengths
    // read by the routine and remain live for the entire call.
    unsafe { keccak_f1600(state, &RC) }
}

// The leaf routine preserves r4-r11 and sp. Its 80-byte frame contains
// nine saved registers, five theta masks and a round-constant end pointer.
// Each loop runs two round pairs. Each pair restores the lane layout.
#[unsafe(naked)]
unsafe extern "C" fn keccak_f1600(state: *mut [u64; 25], constants: *const [u64; 24]) {
    core::arch::naked_asm!(include_str!("permute.S"), options(raw));
}

pub(super) fn emit(dst: &mut [[u32; 2]], src: &[u64]) {
    assert_eq!(dst.len(), src.len());
    // SAFETY: aligned, equal lengths and disjoint borrows. The loop
    // reaches the one-past pointer after exactly dst.len() stores.
    let out = dst.as_mut_ptr_range();
    unsafe { squeeze(out.start, src.as_ptr(), out.end) }
}

#[unsafe(naked)]
unsafe extern "C" fn squeeze(dst: *mut [u32; 2], src: *const u64, end: *mut [u32; 2]) {
    core::arch::naked_asm!(
        "push {{r4-r6,lr}}",
        "cmp r0, r2",
        "beq 3f",
        ".macro swap_bits x,n,mask",
        "eor r12, \\x, \\x, lsr #\\n",
        "and r12, r12, #\\mask",
        "eor \\x, \\x, r12",
        "eor \\x, \\x, r12, lsl #\\n",
        ".endm",
        ".macro join_pair a,b",
        "lsr r12, \\a, #16",
        "bfi \\a, \\b, #16, #16",
        "bfi \\b, r12, #0, #16",
        ".irp x,\\a,\\b",
        "swap_bits \\x,8,0xff00",
        "swap_bits \\x,4,0x00f000f0",
        "swap_bits \\x,2,0x0c0c0c0c",
        "swap_bits \\x,1,0x22222222",
        ".endr",
        ".endm",
        // Consume an odd leading lane, leaving pairs for the loop.
        "sub r12, r2, r0",
        "tst r12, #8",
        "beq 2f",
        "ldmia r1!, {{r3,r4}}",
        "join_pair r3,r4",
        "stmia r0!, {{r3,r4}}",
        "cmp r0, r2",
        "beq 3f",
        "2:",
        "ldmia r1!, {{r3-r6}}",
        "join_pair r3,r4",
        "join_pair r5,r6",
        ".purgem join_pair",
        ".purgem swap_bits",
        "stmia r0!, {{r3-r6}}",
        "cmp r0, r2",
        "bne 2b",
        "3:",
        "pop {{r4-r6,pc}}",
    )
}
