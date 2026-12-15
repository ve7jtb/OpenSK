//! Public fixtures only. Keep L and D00, derive (-F+fL)/q as needed.
use super::*;

/// Number of signed 64-bit entries excluding the 4n-byte basis.
/// L occupies n Q8.56 coefficients, followed by n/2 real Q24.40 bins.
pub fn words(n: usize) -> Result<usize, Error> {
    expanded_len(n)?;
    Ok(n + n / 2)
}

/// One attempt on a trusted NTRU fixture. Same stream and retry contract as
/// reused_candidate. Partial outputs must be discarded after any error.
pub fn candidate(
    s: &mut Sampler,
    basis: [&[i8]; 4],
    key: &[i64],
    mu: &[u8; 64],
    sig: &mut [u8],
    buf: Reused<'_>,
) -> Result<bool, Error> {
    if key.len() != words(s.n)? {
        return Err(Error::Degree);
    }
    reused_inner(s, basis, Source::Stream(key, basis[2]), mu, sig, buf)
}

/// Public fixtures only. Same stored format as candidate, with two
/// bounded checkpoints and fixed-iteration tree division.
pub fn cached_candidate(
    s: &mut Sampler,
    basis: [&[i8]; 4],
    key: &[i64],
    mu: &[u8; 64],
    sig: &mut [u8],
    buf: Reused<'_>,
) -> Result<bool, Error> {
    if key.len() != words(s.n)? {
        return Err(Error::Degree);
    }
    reused_inner(s, basis, Source::Cached(key, basis[2]), mu, sig, buf)
}

// The convolution of at most 1024 signed bytes and Q8.56 words fits in
// i128 even after converting the numerator to 64 fractional bits.
fn coefficient<const FAST: bool>(
    f: &[i8],
    big_f: &[i8],
    l: &[i64],
    i: usize,
) -> Result<i128, Error> {
    // Split at the public wrap point. Within each half both slices
    // are contiguous and the sign is constant.
    let dot = |x: &[i8], y: &[i64]| {
        x.iter()
            .zip(y.iter().rev())
            .map(|(&a, &b)| i128::from(a) * i128::from(b))
            .sum::<i128>()
    };
    let (f0, f1) = f.split_at(i + 1);
    let (l0, l1) = l.split_at(i + 1);
    let v = dot(f0, l0) - dot(f1, l1) - (i128::from(big_f[i]) << 56);
    if FAST {
        Ok(div_q(v << 8))
    } else {
        arithmetic::div(v << 8, 12289i128 << 64)
    }
}

// Visit the negacyclic product by filter coefficient instead of output
// coefficient. This consumes each regenerated value immediately. Each
// partial sum is rounded back to Q24.40, unlike the full filter path.
#[inline(never)]
pub(super) fn target<T: Lane, const FAST: bool>(
    f: &[i8],
    big_f: &[i8],
    l: &[i64],
    hm: &[u16],
    z1: &[i16],
    t: &mut [T],
) -> Result<(), Error> {
    let n = t.len();
    t.fill(T::store(0)?);
    for i in 0..n {
        if i % 4 == 0 {
            fn_dsa_comm::progress();
        }
        let a = coefficient::<FAST>(f, big_f, l, i)?;
        let b = i128::from(l[i]) << 8;
        // For fixed i the output index wraps exactly once. Switch
        // signs on both factors at that public boundary and visit each
        // output once, preserving the per-output accumulation order.
        let (head, tail) = t.split_at_mut(i);
        for (span, offset, a, b) in [(tail, 0, a, b), (head, n - i, -a, -b)] {
            for ((dst, &h), &z) in span.iter_mut().zip(&hm[offset..]).zip(&z1[offset..]) {
                let p = i128::from(h) * a - i128::from(z) * b;
                *dst = T::store(dst.raw() + p)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn size_and_rejection() {
    use alloc::vec;
    assert_eq!(words(256), Err(Error::Degree));
    for n in [512usize, 1024] {
        let mut s = Sampler::new(n, b"storage").unwrap();
        let mut baseline = Sampler::new(n, b"storage").unwrap();
        let key = vec![0i64; words(n).unwrap()];
        let f = vec![0i8; n];
        let mut sig = vec![0x55; crate::signature_size(n.trailing_zeros())];
        let mut work = vec![Limbs::default(); n];
        let mut point = vec![0u16; n];
        let mut z1 = vec![0i16; n];
        assert_eq!(
            core::mem::size_of_val(&key[..]) + 4 * f.len(),
            if n == 512 { 8192 } else { 16384 }
        );
        let arrays = core::mem::size_of_val(&work[..])
            + core::mem::size_of_val(&point[..])
            + core::mem::size_of_val(&z1[..]);
        // Charge both checkpoint frames separately from the existing stack reserve.
        let modeled = arrays + sig.len() + 512 + 64 + 41 + 4096 + 320 + 80;
        assert_eq!(modeled, if n == 512 { 11923 } else { 18681 });
        assert!(modeled < 20_000);
        for bad in [&key[1..], &key[..n]] {
            let buf = Reused {
                work: &mut work,
                point: &mut point,
                z1: &mut z1,
            };
            assert_eq!(
                candidate(&mut s, [&f; 4], bad, &[0; 64], &mut sig, buf),
                Err(Error::Degree)
            );
        }
        assert!(sig.iter().all(|&b| b == 0x55));
        let mut a = [0; 40];
        let mut b = [0; 40];
        s.next_bytes(&mut a);
        baseline.next_bytes(&mut b);
        assert_eq!(a, b);
    }
}

#[cfg(test)]
pub(in crate::fixed) fn compare_filter(basis: [&[i8]; 4], roots: &[i64]) {
    let [f, _, big_f, _] = basis;
    let n = f.len();
    let l = &roots[n..2 * n];
    for i in 0..n {
        let got = coefficient::<false>(f, big_f, l, i).unwrap();
        assert_eq!(coefficient::<true>(f, big_f, l, i).unwrap(), got);
        let expected = i128::from(roots[i]) << 8;
        // Allow two Q8.56 units for quantizing L, the stored filter and FFT error.
        assert!((got - expected).abs() <= 512, "filter mismatch at {i}");
    }
}

// Signed nearest division by the odd public modulus. Eight base-2^16
// digits keep every intermediate below 2^30. The fixed divisor allows
// multiplication by a reciprocal instead of a variable-width divide.
#[inline(never)]
pub(super) fn div_q(v: i128) -> i128 {
    let mut x = v.unsigned_abs();
    let mut r = 0u32;
    let mut q = 0u128;
    for _ in 0..8 {
        let u = (r << 16) | ((x >> 112) as u32);
        x <<= 16;
        q = (q << 16) | u128::from(u / 12289);
        r = u % 12289;
    }
    let mag = (q + u128::from(r > 6144)) as i128;
    let sign = v >> 127;
    (mag ^ sign) - sign
}

#[cfg(test)]
#[test]
fn constant_modulus_oracle() {
    for v in [
        i128::MIN,
        i128::MAX,
        0,
        1,
        -1,
        1 << 96,
        -(1 << 96),
        6144,
        6145,
        -6144,
        -6145,
    ] {
        assert_eq!(div_q(v), arithmetic::div(v, 12289i128 << 64).unwrap());
    }
}

#[cfg(test)]
#[test]
fn split_target_matches_wrapped_indices() {
    use alloc::vec;
    for n in [512usize, 1024] {
        let mut f = vec![0i8; n];
        let mut big_f = vec![0i8; n];
        let mut l = vec![0i64; n];
        let mut hm = vec![0u16; n];
        let mut z1 = vec![0i16; n];
        for j in 0..n {
            f[j] = (j % 13) as i8 - 6;
            big_f[j] = (j % 23) as i8 - 11;
            l[j] = ((j % 31) as i64 - 15) * 0x105b_8127_9fe1;
            hm[j] = ((7919 * j) % 12289) as u16;
            z1[j] = (j % 91) as i16 - 45;
        }
        let mut expected = vec![Word::default(); n];
        for i in 0..n {
            let a = coefficient::<true>(&f, &big_f, &l, i).unwrap();
            let b = i128::from(l[i]) << 8;
            for j in 0..n {
                let k = (i + j) & (n - 1);
                let p = i128::from(hm[j]) * a - i128::from(z1[j]) * b;
                expected[k] =
                    Word::store(expected[k].raw() + if i + j < n { p } else { -p }).unwrap();
            }
        }
        let mut actual = vec![Limbs::default(); n];
        target::<_, true>(&f, &big_f, &l, &hm, &z1, &mut actual).unwrap();
        for (x, y) in actual.iter().zip(expected) {
            assert_eq!(x.raw(), y.raw());
        }
    }
}
