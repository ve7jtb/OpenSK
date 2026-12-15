use super::RC;

pub(in crate::shake) fn permute(state: &mut [u64; 25]) {
    // SAFETY: The two aligned arrays are disjoint, have the exact lengths
    // read by the routine and remain live for the entire call.
    unsafe { keccak_f1600(state, &RC) }
}

// The leaf routine preserves r4-r11 and sp. Its 288-byte frame includes
// nine saved registers and 252 bytes of workspace. The alternating
// states occupy the caller's array and the first 200 bytes of that frame.
#[unsafe(naked)]
unsafe extern "C" fn keccak_f1600(state: *mut [u64; 25], constants: *const [u64; 24]) {
    core::arch::naked_asm!(include_str!("permute.S"), options(raw));
}
