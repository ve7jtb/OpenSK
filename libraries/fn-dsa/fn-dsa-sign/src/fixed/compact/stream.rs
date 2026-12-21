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
    // Public wrap point and chunk sizes. At most 256 terms per lane,
    // including the signed top digit: 256 * 128 * 65535 < 2^31.
    // Widen once per chunk instead of propagating carries per product.
    #[cfg(feature = "experimental_timing")]
    #[inline(never)]
    fn dot(x: &[i8], y: &[i64]) -> i128 {
        debug_assert_eq!(x.len(), y.len());
        let mut total = 0i128;
        for (xs, ys) in x.rchunks(256).zip(y.chunks(256)) {
            let (mut a, mut b, mut c, mut d) = (0i32, 0i32, 0i32, 0i32);
            for (&f, &l) in xs.iter().rev().zip(ys) {
                let f = i32::from(f);
                a += f * i32::from(l as u16);
                b += f * i32::from((l >> 16) as u16);
                c += f * i32::from((l >> 32) as u16);
                d += f * ((l >> 48) as i32);
            }
            total += i128::from(a)
                + (i128::from(b) << 16)
                + (i128::from(c) << 32)
                + (i128::from(d) << 48);
        }
        total
    }

    // Reference layouts bias the low word and restore it once per span.
    #[cfg(all(
        not(feature = "experimental_timing"),
        target_arch = "arm",
        target_os = "none",
        target_endian = "little",
        target_feature = "thumb2",
        target_feature = "mclass"
    ))]
    use thumb2::dot;
    #[cfg(not(feature = "experimental_timing"))]
    #[cfg(not(all(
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
        let mut step = |a: i8, b: i64| {
            lo += i64::from(a) * i64::from((b as i32) ^ i32::MIN);
            hi += i64::from(a) * (b >> 32);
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
#[cfg(not(feature = "experimental_timing"))]
#[derive(Clone, Copy)]
struct Factor {
    frac: i32,
    mid: i32,
    high: i32,
}

#[cfg(not(feature = "experimental_timing"))]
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

// Balanced digits keep both products and the incoming carry in
// a signed word: (65535 + 32768) * 16384 + 65536 < 2^31.
// Align the first two digits with the Q24.40 rounding boundary.
#[cfg(feature = "experimental_timing")]
#[derive(Clone, Copy)]
struct Factor([i32; 6]);

#[cfg(feature = "experimental_timing")]
impl Factor {
    #[inline(always)]
    fn new(mut x: i128) -> Self {
        debug_assert!(x.unsigned_abs() < (1u128 << 75));
        let mut digits = [0; 6];
        for (d, bits) in digits.iter_mut().zip([12, 12, 15, 15, 15]) {
            let half = 1 << (bits - 1);
            *d = ((x as i32).wrapping_add(half) & (2 * half - 1)) - half;
            x = (x - i128::from(*d)) >> bits;
        }
        digits[5] = x as i32;
        Self(digits)
    }
}

#[cfg(feature = "experimental_timing")]
#[inline(always)]
fn update_checked(old: i64, a: Factor, b: Factor, h: u16, z: i16) -> (i64, bool) {
    let dot = |i: usize| i32::from(h) * a.0[i] + i32::from(z) * b.0[i];
    let lo = dot(0);
    let hi = dot(1) + (lo >> 12);
    let frac = ((lo & 4095) | ((hi & 4095) << 12)) as u32;
    let x = dot(2) + (hi >> 12) + (old as i32 & 32767);
    let round = (frac + 0x7f_ffff + (x as u32 & 1)) >> 24;
    let x = x + round as i32;
    let y = dot(3) + (x >> 15) + ((old as i32 >> 15) & 32767);
    let mid = dot(4) + (y >> 15);
    let top = (old >> 30) + i64::from(mid) + (i64::from(dot(5)) << 15);
    let overflow = (top >> 2) != i64::from((top >> 2) as i32);
    let value = (top << 30) | (i64::from(y & 32767) << 15) | i64::from(x & 32767);
    (value, overflow)
}

#[cfg(all(test, feature = "experimental_timing"))]
fn update(old: i64, a: Factor, b: Factor, h: u16, z: i16) -> Result<i64, Error> {
    let (value, overflow) = update_checked(old, a, b, h, z);
    if overflow {
        Err(Error::Overflow)
    } else {
        Ok(value)
    }
}

#[cfg(not(feature = "experimental_timing"))]
// All three pairs of products fit in i64. Include the old low word
// before testing parity, then check the high word after the rounding
// carry. This preserves nearest-even rounding of every partial sum.
#[inline(always)]
fn update(old: i64, a: Factor, b: Factor, h: u16, z: i16) -> Result<i64, Error> {
    let mul = |u: i32, v: i32| i64::from(h) * i64::from(u) + i64::from(z) * i64::from(v);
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
    #[cfg(feature = "experimental_timing")]
    let mut overflow = false;
    for ((dst, &h), &z) in span.iter_mut().zip(hm).zip(z1) {
        #[cfg(feature = "experimental_timing")]
        {
            // The result is discarded on fault. Keeping the low bits
            // is safe since every i64 is an admissible accumulator.
            let (value, bad) = update_checked(dst.bits(), a, b, h, z);
            overflow |= bad;
            *dst = T::from_bits(value);
        }
        #[cfg(not(feature = "experimental_timing"))]
        {
            *dst = T::from_bits(update(dst.bits(), a, b, h, z)?);
        }
    }
    #[cfg(feature = "experimental_timing")]
    if overflow {
        return Err(Error::Overflow);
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
    let mut status = Ok(());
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
        // Eager evaluation keeps both spans and every coefficient live.
        status = status.and(T::apply(tail, &hm[..n - i], &z1[..n - i], a, b));
        status = status.and(T::apply(head, &hm[n - i..], &z1[n - i..], -a, -b));
    }
    status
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
                (crate::fixed::timing::word(u, ((1u64 << 32) / 12289) as u32) >> 32) as u32;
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
fn balanced_products_cover_halfwords() {
    let a = (1i128 << 74) - (1 << 68) + (1 << 38) - 2048;
    let b = -(1i128 << 71) + (1 << 53) - (1 << 23);
    for h in 0..=u16::MAX {
        let z = h as i16;
        let old = -(i64::from(z) << 45);
        let exact = Word(old).raw() + i128::from(h) * a + i128::from(z) * b;
        assert_eq!(
            update(old, Factor::new(a), Factor::new(b), h, z),
            Word::store(exact).map(|x| x.0)
        );
    }
}

#[cfg(all(test, feature = "experimental_timing"))]
#[test]
fn streamed_chunks_match_wide_convolution() {
    for n in [512usize, 1024] {
        let mut f = [i8::MIN; 1024];
        let big_f = [i8::MAX; 1024];
        let mut l = [-1i64; 1024];
        for mixed in [false, true] {
            if mixed {
                for j in 0..n {
                    f[j] = (j * 37) as i8;
                    l[j] = (j as i64).wrapping_mul(-7046029254386353131);
                }
            }
            for i in 0..n {
                let mut v = -(i128::from(big_f[i]) << 56);
                for j in 0..n {
                    let term = i128::from(f[j]) * i128::from(l[(n + i - j) % n]);
                    v += if j <= i { term } else { -term };
                }
                assert_eq!(
                    coefficient::<true>(&f[..n], &big_f[..n], &l[..n], i).unwrap(),
                    div_q(v << 8)
                );
            }
        }
    }
}

#[cfg(all(test, feature = "experimental_timing"))]
#[test]
fn overflow_does_not_skip_remaining_span() {
    let mut span = [Word(i64::MAX), Word(0), Word(1)];
    let result = apply(&mut span, &[1, 2, 3], &[0; 3], 1 << 24, 0);
    assert_eq!(result, Err(Error::Overflow));
    assert_eq!((span[1].0, span[2].0), (2, 4));
}
