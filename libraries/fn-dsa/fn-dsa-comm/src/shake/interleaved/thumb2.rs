use super::RC;

pub(super) const CAPACITY_ROTATIONS: [u32; 8] = [4, 19, 48, 58, 36, 51, 56, 38];

// End the public constants on a 256-byte boundary so the loop can
// test the low address byte without saving another pointer on the stack.
#[repr(C, align(256))]
struct Table {
    pad: [u64; 8],
    rc: [u64; 24],
}
static TABLE: Table = Table {
    pad: [0; 8],
    rc: RC,
};
const _: () = assert!(core::mem::offset_of!(Table, rc) == 64);

pub(in crate::shake) fn permute(state: &mut [u64; 25]) {
    // SAFETY: The two aligned arrays are disjoint, have the exact lengths
    // read by the routine and remain live for the entire call.
    unsafe { keccak_f1600(state, &TABLE.rc) }
}

// The leaf routine preserves r4-r11 and sp. Its 76-byte frame contains
// nine saved registers and five theta masks. Constants must start at
// address 64 mod 256 and span exactly 192 bytes.
// Each pair restores the lane layout. The timing profile runs six
// pairs per loop to reduce branches, at a cost in instruction storage.
#[unsafe(naked)]
unsafe extern "C" fn keccak_f1600(state: *mut [u64; 25], constants: *const [u64; 24]) {
    #[cfg(feature = "short_products")]
    core::arch::naked_asm!(
        ".set .LroundPairs, 6",
        include_str!("permute.S"),
        options(raw)
    );
    #[cfg(not(feature = "short_products"))]
    core::arch::naked_asm!(
        ".set .LroundPairs, 2",
        include_str!("permute.S"),
        options(raw)
    );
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
        "push.w {{r4-r10,lr}}",
        "subs r12, r2, r0",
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
        // Swap only the middle bytes. Preserve N and C for the tail.
        "rev r12, \\x",
        "lsr.w r12, r12, #8",
        "bfi \\x, r12, #8, #16",
        "swap_bits \\x,4,0x00f000f0",
        "swap_bits \\x,2,0x0c0c0c0c",
        "swap_bits \\x,1,0x22222222",
        ".endr",
        ".endm",
        // Consume one and two lanes as needed before the four-lane loop.
        // N and C hold the one- and two-lane bits of the byte
        // count. join_pair and the transfers preserve both flags.
        "lsls r12, r12, #28",
        "bpl 2f",
        "ldmia r1!, {{r3,r4}}",
        "join_pair r3,r4",
        "stmia r0!, {{r3,r4}}",
        "2:",
        "bcc 4f",
        "ldmia r1!, {{r3-r6}}",
        "join_pair r3,r4",
        "join_pair r5,r6",
        "stmia r0!, {{r3-r6}}",
        "4:",
        "cmp r0, r2",
        "beq 3f",
        "5:",
        "ldmia.w r1!, {{r3-r10}}",
        "join_pair r7,r8",
        "join_pair r9,r10",
        "join_pair r3,r4",
        "join_pair r5,r6",
        ".purgem join_pair",
        ".purgem swap_bits",
        "stmia.w r0!, {{r3-r10}}",
        "cmp r0, r2",
        "bne 5b",
        "3:",
        "pop.w {{r4-r10,pc}}",
    )
}
