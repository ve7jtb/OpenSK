// Only deterministic public test keys may be exported by this benchmark.
#![no_std]
#![no_main]
use core::slice;
#[cfg(not(feature = "compact_bench"))]
use fn_dsa_kgen::{
    sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGenerator1024, KeyPairGenerator512,
};
use fn_dsa_kgen::{CryptoRng, RngCore, RngError};

#[path = "../fixture.rs"]
#[allow(dead_code)]
mod fixture;
#[cfg(feature = "compact_bench")]
core::arch::global_asm!(".set KEYGEN,1", include_str!("boot.S"), options(raw));
#[cfg(not(feature = "compact_bench"))]
core::arch::global_asm!(
    ".set KEYGEN,1",
    ".set LARGE_RAM,1",
    include_str!("boot.S"),
    options(raw)
);

struct Fixture(u8);
impl CryptoRng for Fixture {}
impl RngCore for Fixture {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        assert_eq!(dst.len(), 32);
        dst.fill(self.0);
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dst);
        Ok(())
    }
}

// SAFETY: Reset clears the aligned integer workspace. The linker reserves
// both outputs inside the compact arena or after the baseline generator.
#[no_mangle]
pub unsafe extern "C" fn bench(n: usize, _: *const u8, ram: *mut u8, inputs: *const u8) -> u32 {
    let logn = n.ilog2();
    let mut rng = Fixture(*inputs);
    #[cfg(feature = "compact_bench")]
    {
        let arena = slice::from_raw_parts_mut(ram.cast::<u64>(), fn_dsa_kgen::compact::words(logn));
        let (sk, pk) = fn_dsa_kgen::compact::generate(logn, &mut rng, arena);
        assert_eq!(sk.as_ptr(), ram.add(10 * n));
        assert_eq!(pk.as_ptr(), sk.as_ptr().add(sk.len()));
    }
    #[cfg(not(feature = "compact_bench"))]
    {
        let len = 48 * n;
        let sk = slice::from_raw_parts_mut(ram.add(len), sign_key_size(logn));
        let pk = slice::from_raw_parts_mut(ram.add(len + sk.len()), vrfy_key_size(logn));
        macro_rules! generate {
            ($ty:ty) => {{
                assert_eq!(core::mem::size_of::<$ty>(), len);
                let kg = ram.cast::<$ty>();
                (*kg).keygen(logn, &mut rng, sk, pk);
                core::ptr::drop_in_place(kg);
            }};
        }
        if n == 1024 {
            generate!(KeyPairGenerator1024)
        } else {
            generate!(KeyPairGenerator512)
        }
    }
    1
}
