// Emulator entry only. All pointers refer to disjoint, aligned public fixture buffers.
#![no_std]
#![no_main]
mod fixture;

// SAFETY: data holds 16*n+104 bytes, ram holds 12*n+signature_size.
// n is 512 or 1024. Both buffers are 8-byte aligned.
#[no_mangle]
pub unsafe extern "C" fn bench(n: usize, data: *const u8, ram: *mut u8) -> u32 {
    fixture::sign(n, data, ram, data.add(16 * n))
}
