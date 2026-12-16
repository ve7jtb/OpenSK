//! Experimental scalar key generation for public test fixtures.
//! The caller owns the aligned workspace. The final encoded keys occupy
//! released scratch space, so no additional output allocation is required.
use super::*;
use fxp::FXR;

/// Aligned u64 words for scratch and both encoded keys.
pub fn words(logn: u32) -> usize {
    assert!(matches!(logn, 9 | 10));
    (16 << logn) / 8
}

// All views are of initialized integer storage with no invalid bit patterns.
// Only the named conversions below are allowed. Every borrow is exclusive.
macro_rules! view {
    ($name:ident, $src:ty, $dst:ty) => {
        pub(crate) fn $name(buf: &mut [$src]) -> &mut [$dst] {
            let bytes = core::mem::size_of_val(buf);
            let size = core::mem::size_of::<$dst>();
            let ptr = buf.as_mut_ptr().cast::<$dst>();
            assert!(ptr.is_aligned() && bytes % size == 0);
            // SAFETY: the view covers exactly the source slice. FXR is
            // transparent over u64. No references to the source escape.
            unsafe { core::slice::from_raw_parts_mut(ptr, bytes / size) }
        }
    };
}
view!(fixed, u32, FXR);
view!(limbs, u64, u32);
view!(short, u32, u16);
view!(signed, u64, i8);
view!(bytes, u64, u8);

/// Generate standard encoded signing and verifying keys in the arena.
/// Only the returned slices retain key bytes on normal exit. The caller
/// must zeroize the arena after consuming the keys.
pub fn generate<'a, T: CryptoRng + RngCore>(
    logn: u32,
    rng: &mut T,
    arena: &'a mut [u64],
) -> (&'a [u8], &'a [u8]) {
    assert_eq!(arena.len(), words(logn));
    let n = 1usize << logn;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *seed);
    let mut prng = <shake::SHAKE256_PRNG32 as PRNG>::new(&*seed);
    loop {
        fn_dsa_comm::progress();
        if !screen(logn, &mut prng, arena) {
            continue;
        }
        let (work, fg) = arena.split_at_mut(7 * n / 4);
        let (f, g) = signed(fg).split_at_mut(n);
        // The norm transform used the whole arena. Regenerate f and g
        // from the same stream position, including parity retries.
        replay(logn, &prng, f, g);
        let lifted = ntru::lift_compact(logn, f, g, limbs(work));
        if lifted {
            ntru::quotient(logn, limbs(arena));
        }
        // Advance exactly once even if lifting failed. The quotient
        // overwrites both samples when it uses the full arena.
        let (work, fg) = arena.split_at_mut(7 * n / 4);
        let (f, g) = signed(fg).split_at_mut(n);
        draw(logn, &mut prng, f, g);
        if lifted && ntru::recover(logn, f, g, limbs(work)) {
            break;
        }
    }
    let (work, fg) = arena.split_at_mut(7 * n / 4);
    let (f, g) = signed(fg).split_at_mut(n);
    // Keep F while h and its temporary use the next n words.
    let (tmp, output) = work.split_at_mut(n);
    let (large, rest) = limbs(tmp).split_at_mut(n);
    let (h, t) = short(rest).split_at_mut(n);
    mq::mqpoly_div_small_nttx(logn, f, g, h, t);
    let (sk, tail) = bytes(output).split_at_mut(sign_key_size(logn));
    let (pk, padding) = tail.split_at_mut(vrfy_key_size(logn));
    pk[0] = logn as u8;
    assert_eq!(1 + codec::modq_encode(h, &mut pk[1..]), pk.len());
    sk[0] = 0x50 + logn as u8;
    let bits = if logn == 9 { 6 } else { 5 };
    let j = 1 + codec::trim_i8_encode(f, bits, &mut sk[1..]);
    let j = j + codec::trim_i8_encode(g, bits, &mut sk[j..]);
    // Eight-bit trim encoding is the signed coefficient's low byte.
    for (dst, &x) in sk[j..j + n].iter_mut().zip(large.iter()) {
        *dst = x as u8;
    }
    sk[j + n..].copy_from_slice(&hashed_vrfykey_from_vrfykey(pk));
    f.zeroize();
    g.zeroize();
    tmp.zeroize();
    padding.zeroize();
    (sk, pk)
}

fn draw(logn: u32, rng: &mut shake::SHAKE256_PRNG32, f: &mut [i8], g: &mut [i8]) {
    gauss::sample_compact(logn, rng, f);
    gauss::sample_compact(logn, rng, g);
}

#[inline(never)]
fn replay(logn: u32, rng: &shake::SHAKE256_PRNG32, f: &mut [i8], g: &mut [i8]) {
    draw(logn, &mut rng.clone(), f, g);
}

// Commit rejected draws immediately. For a survivor keep the original
// cursor until the full-width transforms have finished.
#[inline(never)]
fn screen(logn: u32, rng: &mut shake::SHAKE256_PRNG32, arena: &mut [u64]) -> bool {
    let n = 1usize << logn;
    let (work, fg) = arena.split_at_mut(7 * n / 4);
    let (f, g) = signed(fg).split_at_mut(n);
    let mut trial = rng.clone();
    gauss::sample_compact(logn, &mut trial, f);
    if mq::mqpoly_small_is_invertible(logn, f, &mut short(limbs(work))[..n]) {
        gauss::sample_compact(logn, &mut trial, g);
        let norm: i32 = f.iter().chain(g.iter()).map(|&x| i32::from(x).pow(2)).sum();
        if norm < 16823 && ortho(logn, arena) {
            return true;
        }
    }
    *rng = trial;
    false
}

// Apply each reciprocal immediately instead of storing n/2 reciprocals.
fn ortho(logn: u32, arena: &mut [u64]) -> bool {
    use vect::*;
    let n = 1usize << logn;
    let (lo, hi) = arena.split_at_mut(n);
    let a = fixed(limbs(lo));
    vect_to_fxr(logn, a, &signed(hi)[6 * n..7 * n]);
    // Expand g forward. At index i, the store ends at 8(i+1),
    // at or before the next unread source byte at 7n+i+1.
    for i in 0..n {
        let x = signed(hi)[7 * n + i];
        fixed(limbs(hi))[i] = FXR::from_i32(i32::from(x));
    }
    let b = fixed(limbs(hi));
    vect_FFT(logn, a);
    vect_FFT(logn, b);
    let q = FXR::from_i32(12289);
    for i in 0..n / 2 {
        let j = i + n / 2;
        let x = a[i].sqr() + a[j].sqr();
        let y = b[i].sqr() + b[j].sqr();
        let inv = FXR::from_i32(1) / (x + y);
        a[i] = a[i] * q * inv;
        a[j] = -a[j] * q * inv;
        b[i] = b[i] * q * inv;
        b[j] = -b[j] * q * inv;
    }
    vect_iFFT(logn, a);
    vect_iFFT(logn, b);
    let mut sn = FXR::ZERO;
    for i in 0..n {
        sn += a[i].sqr() + b[i].sqr();
    }
    sn < FXR::from_u64_scaled32(72107278641426)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn matches_generator_and_clears_scratch() {
        for logn in [9, 10] {
            let n = 1usize << logn;
            let mut sk = alloc::vec![0; sign_key_size(logn)];
            let mut pk = alloc::vec![0; vrfy_key_size(logn)];
            let mut work = alloc::vec![u64::MAX; words(logn)];
            assert_eq!(work.len() * 8, 16 * n);
            for i in 0..=u8::MAX {
                keygen_with_alloc(logn, &mut Fixture(i), &mut sk, &mut pk);
                let (a, b) = generate(logn, &mut Fixture(i), &mut work);
                assert_eq!(a, sk);
                assert_eq!(b, pk);
                let buf = bytes(&mut work);
                assert!(buf[..8 * n].iter().all(|&x| x == 0));
                assert!(buf[8 * n + sk.len() + pk.len()..].iter().all(|&x| x == 0));
            }
            work.zeroize();
        }
    }
}
