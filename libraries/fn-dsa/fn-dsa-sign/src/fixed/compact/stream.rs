//! Public fixtures only. Keep L and D00, derive (-F+fL)/q as needed.
use super::*;
#[cfg(all(
    not(feature = "experimental_timing"),
    target_arch = "arm",
    target_os = "none",
    target_endian = "little",
    target_feature = "thumb2",
    target_feature = "mclass"
))]
pub(super) mod thumb2;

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
    // Split at the public wrap point. Bias each low word by -2^31
    // so both partial products are signed 32x32. Restore the bias once
    // per span. Each accumulator is bounded by 1024 * 128 * 2^31.
    #[cfg(all(
        not(feature = "experimental_timing"),
        target_arch = "arm",
        target_os = "none",
        target_endian = "little",
        target_feature = "thumb2",
        target_feature = "mclass"
    ))]
    use thumb2::dot;
    #[cfg(not(all(
        not(feature = "experimental_timing"),
        target_arch = "arm",
        target_os = "none",
        target_endian = "little",
        target_feature = "thumb2",
        target_feature = "mclass"
    )))]
    #[inline(never)]
    fn dot(x: &[i8], y: &[i64]) -> i128 {
        let mut lo = 0i64;
        let mut hi = 0i64;
        let mut sum = 0i32;
        #[cfg(not(feature = "experimental_timing"))]
        let mut step = |a: i8, b: i64| {
            lo += i64::from(a) * i64::from((b as i32) ^ i32::MIN);
            hi += i64::from(a) * (b >> 32);
            sum += i32::from(a);
        };
        #[cfg(feature = "experimental_timing")]
        let mut step = |a: i8, b: i64| {
            lo += short_signed(i16::from(a), (b as i32) ^ i32::MIN);
            hi += short_signed(i16::from(a), (b >> 32) as i32);
            sum += i32::from(a);
        };
        // Walk the words forward and the bytes backward. The first
        // 0..3 bytes pair in reverse order with the trailing words.
        let bytes = x.rchunks_exact(4);
        let words = y.chunks_exact(4);
        for (&a, &b) in bytes.remainder().iter().rev().zip(words.remainder()) {
            step(a, b);
        }
        for (xs, ys) in bytes.zip(words) {
            for j in 0..4 {
                step(xs[3 - j], ys[j]);
            }
        }
        i128::from(lo + (i64::from(sum) << 31)) + (i128::from(hi) << 32)
    }
    let (f0, f1) = f.split_at(i + 1);
    let (l0, l1) = l.split_at(i + 1);
    let v = dot(f0, l0) - dot(f1, l1) - (i128::from(big_f[i]) << 56);
    if FAST {
        Ok(div_q(v << 8))
    } else {
        arithmetic::div(v << 8, 12289i128 << 64)
    }
}

// Exact decomposition of a Q64-scaled factor into the 24 bits that
// will be rounded away, a signed middle word and a signed high word.
// Even at the input type limits |a| < 2^75 and |b| <= 2^71.
#[derive(Clone, Copy)]
struct Factor {
    frac: i32,
    mid: i32,
    high: i32,
}

impl Factor {
    #[inline(always)]
    fn new(x: i128) -> Self {
        debug_assert!(x.unsigned_abs() < (1u128 << 75));
        let frac = (x & 0xff_ffff) as i32;
        let x = x >> 24;
        let mid = x as i32;
        let high = ((x - i128::from(mid)) >> 32) as i32;
        Self { frac, mid, high }
    }
}

// The signed halfword times either half of b fits in i32, including
// -32768 * 65535. Widen only after multiplying. For an unsigned
// halfword the low product needs u32 and the high product fits i32.
#[cfg(feature = "experimental_timing")]
#[inline(always)]
fn short_signed(a: i16, b: i32) -> i64 {
    let a = i32::from(a);
    i64::from(a * (b & 65535)) + (i64::from(a * (b >> 16)) << 16)
}

#[cfg(feature = "experimental_timing")]
#[inline(always)]
fn short_unsigned(a: u16, b: i32) -> i64 {
    i64::from(u32::from(a) * (b as u32 & 65535)) + (i64::from(i32::from(a) * (b >> 16)) << 16)
}

// All three pairs of products fit in i64. Include the old low word
// before testing parity, then check the high word after the rounding
// carry. This preserves nearest-even rounding of every partial sum.
#[inline(always)]
fn update(old: i64, a: Factor, b: Factor, h: u16, z: i16) -> Result<i64, Error> {
    #[cfg(not(feature = "experimental_timing"))]
    let mul = |u: i32, v: i32| i64::from(h) * i64::from(u) + i64::from(z) * i64::from(v);
    #[cfg(feature = "experimental_timing")]
    let mul = |u: i32, v: i32| short_unsigned(h, u) + short_signed(z, v);
    let frac = mul(a.frac, b.frac);
    let mid = mul(a.mid, b.mid) + (frac >> 24) + i64::from(old as u32);
    let carry = ((frac as u32 & 0xff_ffff) + 0x7f_ffff + (mid as u32 & 1)) >> 24;
    let mid = mid + i64::from(carry);
    let high = mul(a.high, b.high) + (old >> 32) + (mid >> 32);
    let high = i32::try_from(high).map_err(|_| Error::Overflow)?;
    Ok((i64::from(high) << 32) | i64::from(mid as u32))
}

// Split the factors once per contiguous span. Share one update loop
// across both signs and keep its temporaries out of the caller.
#[inline(never)]
pub(super) fn apply<T: CompactLane>(
    span: &mut [T],
    hm: &[u16],
    z1: &[i16],
    a: i128,
    b: i128,
) -> Result<(), Error> {
    let (a, b) = (Factor::new(a), Factor::new(b));
    for ((dst, &h), &z) in span.iter_mut().zip(hm).zip(z1) {
        *dst = T::from_bits(update(dst.bits(), a, b, h, z)?);
    }
    Ok(())
}

// Visit the negacyclic product by filter coefficient instead of output
// coefficient. This consumes each regenerated value immediately. Each
// partial sum is rounded back to Q24.40, unlike the full filter path.
#[inline(never)]
pub(super) fn target<T: CompactLane, const FAST: bool>(
    f: &[i8],
    big_f: &[i8],
    l: &[i64],
    hm: &[u16],
    z1: &[i16],
    t: &mut [T],
) -> Result<(), Error> {
    let n = t.len();
    t.fill(T::from_bits(0));
    for i in 0..n {
        if i % 4 == 0 {
            fn_dsa_comm::progress();
        }
        let a = coefficient::<FAST>(f, big_f, l, i)?;
        let b = -(i128::from(l[i]) << 8);
        // For fixed i the output index wraps exactly once. Switch
        // signs on both factors at that public boundary and visit each
        // output once, preserving the per-output accumulation order.
        let (head, tail) = t.split_at_mut(i);
        T::apply(tail, &hm[..n - i], &z1[..n - i], a, b)?;
        T::apply(head, &hm[n - i..], &z1[n - i..], -a, -b)?;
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
        // Keep the original checkpoint allowance separate from the existing stack reserve.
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
        #[cfg(not(feature = "experimental_timing"))]
        {
            q = (q << 16) | u128::from(u / 12289);
            r = u % 12289;
        }
        #[cfg(feature = "experimental_timing")]
        {
            // u < 12289 * 2^16. Flooring the reciprocal underestimates
            // the digit by less than one before truncation.
            let estimate =
                (crate::fixed::timing::wide(u64::from(u), (1u64 << 32) / 12289) >> 32) as u32;
            let rem = u - estimate * 12289;
            let adjust = u32::from(rem >= 12289);
            q = (q << 16) | u128::from(estimate + adjust);
            r = rem - adjust * 12289;
        }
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

#[cfg(test)]
#[test]
fn coefficient_matches_wide_products() {
    use alloc::vec;
    for n in [512usize, 1024] {
        let mut f = vec![i8::MIN; n];
        let big_f = vec![i8::MAX; n];
        let mut l = vec![i64::MIN; n];
        for extremes in [true, false] {
            if !extremes {
                for j in 0..n {
                    f[j] = j.wrapping_mul(91) as i8;
                    l[j] = [i64::MIN, i64::MAX, -1, 0, 1 << 31, -(1 << 32), 123][j % 7];
                }
            }
            for i in 0..n {
                let mut v = -(i128::from(big_f[i]) << 56);
                for (j, &x) in f.iter().enumerate() {
                    let p = i128::from(x) * i128::from(l[(i + n - j) % n]);
                    v += if j <= i { p } else { -p };
                }
                let v = v << 8;
                let expected = v / 12289 + v.signum() * i128::from((v % 12289).abs() > 6144);
                assert_eq!(coefficient::<true>(&f, &big_f, &l, i), Ok(expected));
            }
        }
    }
}

#[cfg(test)]
#[test]
fn partial_sum_matches_wide_rounding() {
    fn check(old: i64, a: i128, b: i128, h: u16, z: i16) {
        let exact = Word(old).raw() + i128::from(h) * a + i128::from(z) * b;
        assert_eq!(
            update(old, Factor::new(a), Factor::new(b), h, z),
            Word::store(exact).map(|x| x.0),
            "old={old} a={a} b={b} h={h} z={z}"
        );
    }
    // Ties of both signs, low-word carry and overflow after rounding.
    for old in [
        i64::MIN,
        i64::MIN + 1,
        -1,
        0,
        1,
        0xffff_ffff,
        i64::MAX - 1,
        i64::MAX,
    ] {
        for n in [-1, 1] {
            for delta in [-1, 0, 1] {
                check(old, n * ((1 << 23) + delta), 0, 1, 0);
                check(old, 0, n * ((1 << 23) + delta), 0, -1);
            }
        }
    }
    let mut state = 0x8ea3_13f7_45d8_780du64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as i64
    };
    for i in 0..65536 {
        let old = next();
        let a = (i128::from(next()) << 12) + i128::from(next() & 4095);
        let b = i128::from(next()) << 8;
        let (h, z) = if i % 8 == 0 {
            (u16::MAX, i16::MIN)
        } else {
            (next() as u16, next() as i16)
        };
        check(old, a >> (i % 16), b, h, z);
    }
}

#[cfg(all(test, feature = "experimental_timing"))]
#[test]
fn short_products_match_signed_and_unsigned_extremes() {
    // Exercise both interpretations of every 16-bit pattern, including
    // negative low limbs, carry boundaries, and the most negative word.
    for a in 0..=u16::MAX {
        for b in [
            i32::MIN,
            i32::MIN + 65535,
            -65537,
            -65536,
            -1,
            0,
            1,
            65535,
            65536,
            i32::MAX,
        ] {
            assert_eq!(
                short_signed(a as i16, b),
                i64::from(a as i16) * i64::from(b)
            );
            assert_eq!(short_unsigned(a, b), i64::from(a) * i64::from(b));
        }
    }
}
