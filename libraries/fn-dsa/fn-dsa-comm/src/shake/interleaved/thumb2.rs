use super::RC;

pub(in crate::shake) fn permute(state: &mut [u64; 25]) {
    // SAFETY: The two aligned arrays are disjoint, have the exact lengths
    // read by the routine and remain live for the entire call.
    unsafe { keccak_f1600(state, &RC) }
}

// The leaf routine preserves r4-r11 and sp. Its 80-byte frame contains
// nine saved registers, five theta masks and a round-constant end pointer.
// Two rounds at a time restore the caller's lane layout in place.
#[unsafe(naked)]
unsafe extern "C" fn keccak_f1600(state: *mut [u64; 25], constants: *const [u64; 24]) {
    core::arch::naked_asm!(include_str!("permute.S"), options(raw));
}
