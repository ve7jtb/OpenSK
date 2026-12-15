use core::{
    alloc::{GlobalAlloc, Layout},
    slice,
};
use fn_dsa_sign::fixed::compact::{scheduled, Reused};

struct NoHeap;
unsafe impl GlobalAlloc for NoHeap {
    unsafe fn alloc(&self, _: Layout) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}
#[global_allocator]
static HEAP: NoHeap = NoHeap;
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// SAFETY: The prepared basis and expanded key occupy 16*n bytes.
// Inputs hold mu and the 40-byte seed. RAM holds 12*n + signature_size.
// All regions are disjoint, data and ram are 8-byte aligned. n is 512 or 1024.
#[inline(always)]
pub unsafe fn sign(n: usize, data: *const u8, ram: *mut u8, inputs: *const u8) -> u32 {
    let basis = core::array::from_fn(|i| slice::from_raw_parts(data.add(i * n).cast::<i8>(), n));
    let key = slice::from_raw_parts(data.add(4 * n).cast::<i64>(), 3 * n / 2);
    let mu = &*inputs.cast::<[u8; 64]>();
    let seed = &*inputs.add(64).cast::<[u8; 40]>();
    let work = slice::from_raw_parts_mut(ram.cast(), n);
    let point = slice::from_raw_parts_mut(ram.add(8 * n).cast(), n);
    let z1 = slice::from_raw_parts_mut(ram.add(10 * n).cast(), n);
    let sig = slice::from_raw_parts_mut(ram.add(12 * n), if n == 512 { 666 } else { 1280 });
    u32::from(scheduled::sign(basis, key, mu, seed, sig, Reused { work, point, z1 }).is_ok())
}
