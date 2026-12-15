// Boot only the prepared public test signer, with no operating system or heap.
#![no_std]
#![no_main]

#[path = "../fixture.rs"]
mod fixture;
core::arch::global_asm!(include_str!("boot.S"), options(raw));

// SAFETY: memory.x allocates the aligned workspace, signature and input buffers.
// The runner checks the length of the flash fixture before loading the image.
#[no_mangle]
pub unsafe extern "C" fn bench(n: usize, key: *const u8, ram: *mut u8, inputs: *const u8) -> u32 {
    fixture::sign(n, key, ram, inputs)
}
