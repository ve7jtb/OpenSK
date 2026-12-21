//! Bounded-work signing experiment for public fixtures only.
//! No claim of constant-time execution, conformance or production safety.
use super::*;
use zeroize::Zeroize;

// The public degree is validated by stream::words before use.
pub(in crate::fixed) fn attempt_count(n: usize) -> u8 {
    if n == 512 {
        3
    } else {
        4
    }
}

// Fixed SHAKE draw count. Scan public destination ranges, including after the
// polynomial fills. Underfill invalidates the attempt, never the next nonce.
#[inline(never)]
fn point(nonce: &[u8; 40], mu: &[u8; 64], hm: &mut [u16]) -> bool {
    let mut sh = crate::SHAKE256::new();
    sh.inject(nonce);
    sh.inject(mu);
    sh.flip();
    hm.fill(0);
    let mut count = 0usize;
    for j in 0..hm.len() * 3 / 2 {
        if j % 32 == 0 {
            fn_dsa_comm::progress();
        }
        let mut b = [0; 2];
        sh.extract(&mut b);
        let v = u16::from_le_bytes(b);
        let take = v < 61445;
        let mask = 0u16.wrapping_sub(u16::from(take));
        // LLVM can otherwise skip the entire window on rejection.
        // This barrier is a codegen hint. Check the linked guest too.
        #[cfg(feature = "experimental_timing")]
        let mask = core::hint::black_box(mask);
        let x = (v % 12289) & mask;
        // After j words at most j slots can be occupied. At most n/2
        // discards are possible in any successful 3n/2-word transcript.
        // Keep scanning even after underfill becomes inevitable.
        let start = j.saturating_sub(hm.len() / 2);
        let end = (j + 1).min(hm.len());
        for (offset, d) in hm[start..end].iter_mut().enumerate() {
            let i = start + offset;
            *d |= x & 0u16.wrapping_sub(u16::from(i == count));
        }
        count += usize::from(take);
    }
    count >= hm.len()
}

// Use the old z1 buffer as a staging area after reconstruction. Emit
// each codeword across its public range. At most 15 bits plus
// a 15-bit shift fit in two consecutive 16-bit words.
#[inline(never)]
fn pack(s2: &[i16], words: &mut [i16], bytes: usize) -> bool {
    let words = &mut words[..bytes.div_ceil(2)];
    words.fill(0);
    let mut pos = 0usize;
    let mut valid = true;
    for (j, &v) in s2.iter().enumerate() {
        if j % 32 == 0 {
            fn_dsa_comm::progress();
        }
        let mag = u32::from(v.unsigned_abs());
        valid &= mag <= crate::codec::B_INF as u32;
        let high = (mag >> 7) & 7;
        let code = (u32::from(v < 0) | ((mag & 127) << 1) | (1 << (8 + high))) << (pos & 15);
        let at = pos >> 4;
        // Earlier and later codewords each require at least nine bits.
        // These limits only depend on the public index and degree. An
        // overflowing encoding is discarded after the complete scan.
        let start = 9 * j / 16;
        let end = (bytes * 8 - 9 * (s2.len() - j - 1)).div_ceil(16);
        for (offset, d) in words[start..end].iter_mut().enumerate() {
            let i = start + offset;
            let lo = -i16::from(i == at);
            let hi = -i16::from(i == at + 1);
            *d |= (lo & code as i16) | (hi & (code >> 16) as i16);
        }
        pos += 9 + high as usize;
    }
    valid & (pos <= bytes * 8)
}

#[inline(never)]
fn select(sig: &mut [u8], header: u8, nonce: &[u8; 40], words: &[i16], take: bool) {
    // LLVM otherwise specialized the entire copy into a skip on rejection.
    // This barrier is best-effort. Inspect the final linked code for each build.
    let mask = core::hint::black_box(0u8.wrapping_sub(u8::from(take)));
    let src = core::iter::once(header)
        .chain(nonce.iter().copied())
        .chain(words.iter().flat_map(|v| v.to_le_bytes()));
    for (d, v) in sig.iter_mut().zip(src) {
        *d ^= mask & (*d ^ v);
    }
}

/// Sign a prepared public fixture with three (512) or four (1024) counter-separated
/// attempts. Accepts the same stored key as stream::cached_candidate.
/// The seed must already bind the signing key, mu and fresh randomness.
/// On exhaustion return RetryLimit. Never fall back to the legacy stream.
#[inline(never)]
pub fn sign(
    basis: [&[i8]; 4],
    key: &[i64],
    mu: &[u8; 64],
    seed: &[u8; 40],
    sig: &mut [u8],
    buf: Reused<'_>,
) -> Result<(), Error> {
    sig.fill(0);
    let Reused {
        work,
        point: hm,
        z1,
    } = buf;
    let n = hm.len();
    if key.len() != stream::words(n)?
        || basis.iter().any(|p| p.len() != n)
        || z1.len() != n
        || sig.len() != crate::signature_size(n.trailing_zeros())
    {
        return Err(Error::Degree);
    }
    let t = work.get_mut(..n).ok_or(Error::ScratchTooSmall)?;
    let result = attempts(
        basis,
        key,
        mu,
        seed,
        sig,
        t,
        hm,
        z1,
        #[cfg(test)]
        &mut |_| true,
    );
    t.as_flattened_mut().zeroize();
    hm.zeroize();
    z1.zeroize();
    // Visit every byte on success and failure. Volatile writes keep
    // the failure wipe observable even when the caller discards sig.
    let keep = core::hint::black_box(0u8.wrapping_sub(result.is_ok() as u8));
    for byte in sig {
        let value = *byte & keep;
        // SAFETY: byte is an exclusive reference to initialized storage.
        unsafe { core::ptr::write_volatile(byte, value) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    result
}

#[inline(never)]
pub(in crate::fixed) fn attempts(
    basis: [&[i8]; 4],
    key: &[i64],
    mu: &[u8; 64],
    seed: &[u8; 40],
    sig: &mut [u8],
    t: &mut [Limbs],
    hm: &mut [u16],
    z1: &mut [i16],
    #[cfg(test)] allow: &mut impl FnMut(u8) -> bool,
) -> Result<(), Error> {
    let n = hm.len();
    let mut found = false;
    let mut invalid_sigma = false;
    let mut overflow = false;
    for counter in 0..attempt_count(n) {
        // Borrow the sampler inside its Result to avoid a second
        // sampler-sized return slot in the enclosing attempt frame.
        let mut state = Sampler::scheduled(n, seed, counter);
        let s = state.as_mut().map_err(|err| *err)?;
        let mut nonce = [0; 40];
        s.next_bytes(&mut nonce);
        let filled = point(&nonce, mu, hm);
        sample_into_work(s, basis[0], Source::Cached(key, basis[2]), hm, z1, t)?;
        let (z0, s2) = compact_left_checked(t, &mut s.overflow);
        invalid_sigma |= s.invalid_sigma;
        overflow |= s.overflow;
        let short = super::super::reconstruct(basis, [z0, z1], hm, s2)?;
        let fits = pack(s2, z1, sig.len() - 41);
        let valid = filled & !s.exhausted & !s.overflow & short & fits;
        // Test builds can force rejection, never force acceptance.
        #[cfg(test)]
        let valid = valid & allow(counter);
        select(
            sig,
            0x30 + n.trailing_zeros() as u8,
            &nonce,
            z1,
            valid & !found,
        );
        found |= valid;
    }
    // Never release another attempt's signature after a numeric fault.
    if invalid_sigma {
        Err(Error::InvalidSigma)
    } else if overflow {
        Err(Error::Overflow)
    } else if found {
        Ok(())
    } else {
        Err(Error::RetryLimit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    #[test]
    fn invalid_width_finishes_every_attempt_and_wipes() {
        for n in [512usize, 1024] {
            let mut work = vec![[1; 4]; n];
            let mut hm = vec![1; n];
            let mut z1 = vec![1; n];
            let f = vec![0; n];
            let mut key = vec![0; stream::words(n).unwrap()];
            // Positive diagonal with an out-of-domain normalized width.
            key[n..].fill(6000i64 << 40);
            let mut sig = vec![0xa5; crate::signature_size(n.trailing_zeros())];
            let mut seen = 0;
            assert_eq!(
                attempts(
                    [&f; 4],
                    &key,
                    &[4; 64],
                    &[9; 40],
                    &mut sig,
                    &mut work,
                    &mut hm,
                    &mut z1,
                    &mut |counter| {
                        assert_eq!(counter, seen);
                        seen += 1;
                        true
                    }
                ),
                Err(Error::InvalidSigma)
            );
            assert_eq!(seen, attempt_count(n));
            assert_eq!(
                sign(
                    [&f; 4],
                    &key,
                    &[4; 64],
                    &[9; 40],
                    &mut sig,
                    Reused {
                        work: &mut work,
                        point: &mut hm,
                        z1: &mut z1
                    }
                ),
                Err(Error::InvalidSigma)
            );
            assert!(sig.iter().all(|&x| x == 0));
            assert!(
                hm.iter().all(|&x| x == 0)
                    && z1.iter().all(|&x| x == 0)
                    && work.as_flattened().iter().all(|&x| x == 0)
            );
        }
    }

    #[test]
    fn point_pack_and_selection() {
        for n in [512usize, 1024] {
            let mut hm = vec![0; n];
            let mut expected = hm.clone();
            let mut words = vec![0; n];
            let mut input = vec![0; n];
            let size = crate::signature_size(n.trailing_zeros());
            let mut sig = vec![0; size];
            let arrays = n * (core::mem::size_of::<Limbs>() + 4);
            // 512 sampler allowance, mu, seed with domain/counter, 4 KiB
            // general stack, checkpoint frames and the measured worst-case
            // combined scalar and threshold frame growth (264 to 348 bytes).
            // Charge the largest observed Thumb stack watermark increase
            // from the bit-interleaved SHAKE implementation separately.
            // Ratio words, one sign bitmap and twelve bytes of frame
            // allowance. Retain the larger M3/M4 Gaussian reserve.
            let ratio_cache = regenerate::RATIO_COUNT * core::mem::size_of::<u64>()
                + core::mem::size_of::<u32>()
                + 12;
            let budget = arrays + size + 512 + 64 + 49 + 4096 + 400 + 84 + 152 + 16 + ratio_cache;
            assert_eq!(budget, if n == 512 { 12223 } else { 18981 });
            assert!(budget < 20000);
            let mut reference = vec![0; size];
            for i in 0..8 {
                let nonce = [i; 40];
                assert!(point(&nonce, &[i; 64], &mut hm));
                crate::hash_to_point(&nonce, &[i; 64], &mut expected);
                assert_eq!(hm, expected);
                for (j, x) in input.iter_mut().enumerate() {
                    *x = if j % 11 == 0 {
                        840
                    } else {
                        (j as i16 % 255) - 127
                    };
                }
                assert!(pack(&input, &mut words, size - 41));
                assert!(crate::codec::comp_encode(&input, &mut reference[41..]));
                reference[0] = 0x30 + n.trailing_zeros() as u8;
                reference[1..41].copy_from_slice(&nonce);
                select(&mut sig, reference[0], &nonce, &words, true);
                assert_eq!(sig, reference);
                input.fill(-840);
                assert!(!pack(&input, &mut words, size - 41));
                select(&mut sig, 0, &[255; 40], &words, false);
                assert_eq!(sig, reference);
                input.fill(0);
                input[n - 1] = i16::MIN;
                assert!(!pack(&input, &mut words, size - 41));
            }
            // Consume the full high-bit budget at either edge. The
            // final bit must fit exactly, and one more must fail.
            reference[1..41].fill(7);
            let spare = (size - 41) * 8 - 9 * n;
            for reverse in [false, true] {
                input.fill(0);
                input[..spare].fill(-128);
                if reverse {
                    input.reverse();
                }
                assert!(pack(&input, &mut words, size - 41));
                assert!(crate::codec::comp_encode(&input, &mut reference[41..]));
                select(&mut sig, reference[0], &[7; 40], &words, true);
                assert_eq!(sig, reference);
                input[if reverse { 0 } else { n - 1 }] = 128;
                assert!(!pack(&input, &mut words, size - 41));
            }
            let mut work = vec![[1; 4]; n];
            let mut z1 = vec![1; n];
            let f = vec![0; n];
            let mut key = vec![0; stream::words(n).unwrap()];
            key[n..].fill(12289i64 << 40);
            // A zero basis produces s1=hm and fails the bound on every attempt.
            assert_eq!(
                sign(
                    [&f; 4],
                    &key,
                    &[4; 64],
                    &[9; 40],
                    &mut sig,
                    Reused {
                        work: &mut work,
                        point: &mut hm,
                        z1: &mut z1
                    }
                ),
                Err(Error::RetryLimit)
            );
            assert!(sig.iter().all(|&x| x == 0));
            assert!(
                hm.iter().all(|&x| x == 0)
                    && z1.iter().all(|&x| x == 0)
                    && work.as_flattened().iter().all(|&x| x == 0)
            );
        }
    }
}
