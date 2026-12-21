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
#[cfg(feature = "pipeline")]
core::arch::global_asm!(".set PIPELINE,1", include_str!("boot.S"), options(raw));
#[cfg(all(feature = "compact_bench", not(feature = "pipeline")))]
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
        #[cfg(feature = "bounded_bench")]
        let (sk, pk) = match fn_dsa_kgen::compact::generate_bounded(logn, &mut rng, arena) {
            Some(pair) => pair,
            None => return 0,
        };
        #[cfg(feature = "paired_bench")]
        let (sk, pk) = fn_dsa_kgen::compact::generate_paired(logn, &mut rng, arena);
        #[cfg(not(any(feature = "paired_bench", feature = "bounded_bench")))]
        let (sk, pk) = fn_dsa_kgen::compact::generate(logn, &mut rng, arena);
        assert_eq!(sk.as_ptr(), ram.add(8 * n));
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

// SAFETY: The compact linker layout provides one 16n-byte arena,
// a disjoint 104-byte input block and a writable 16n-byte slot.
#[cfg(feature = "pipeline")]
#[no_mangle]
pub unsafe extern "C" fn expand_guest(
    n: usize,
    key: *mut u64,
    ram: *mut u64,
    inputs: *mut [u8; 104],
) -> u32 {
    let random = 255 - (*inputs)[0];
    let arena = slice::from_raw_parts_mut(ram, 2 * n);
    let slot = slice::from_raw_parts_mut(key, 2 * n);
    if fn_dsa_sign::fixed::expansion::expand(arena, slot, &mut *inputs).is_err() {
        return 0;
    }
    prepare_message(&mut *inputs, random);
    1
}

// Use the same public message, context and deterministic signing randomness
// as signature_vectors. No digest or signing seed is supplied by the host.
#[cfg(feature = "pipeline")]
#[inline(never)]
fn prepare_message(inputs: &mut [u8; 104], random: u8) {
    use fn_dsa_sign::{compute_mu, DomainContext, HASH_ID_RAW};
    let (hv, hs) = inputs.split_at_mut(64);
    let mu = compute_mu(hv, &DomainContext(b"kat"), &HASH_ID_RAW, b"OpenSK probe");
    let mut sh = fn_dsa_comm::shake::SHAKE256::new();
    sh.inject(hs);
    sh.inject(&mu);
    sh.inject(&[random; 40]);
    sh.flip();
    sh.extract(hs);
    hv.copy_from_slice(&mu);
}

// SAFETY: Region 1 is now read-only. The previous phase wiped the arena.
#[cfg(feature = "pipeline")]
#[no_mangle]
pub unsafe extern "C" fn sign_guest(
    n: usize,
    key: *const u8,
    ram: *mut u8,
    inputs: *const u8,
) -> u32 {
    fixture::sign(n, key, ram, inputs)
}
