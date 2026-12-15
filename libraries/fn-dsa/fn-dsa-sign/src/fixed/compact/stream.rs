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

// The convolution of at most 1024 signed bytes and Q8.56 words fits in
// i128 even after converting the numerator to 64 fractional bits.
fn coefficient(f: &[i8], big_f: &[i8], l: &[i64], i: usize) -> Result<i128, Error> {
    let mut v = -(i128::from(big_f[i]) << 56);
    for (j, &x) in f.iter().enumerate() {
        let p = i128::from(x) * i128::from(l[i.wrapping_sub(j) & (l.len() - 1)]);
        v += if j > i { -p } else { p };
    }
    arithmetic::div(v << 8, 12289i128 << 64)
}

// Visit the negacyclic product by filter coefficient instead of output
// coefficient. This consumes each regenerated value immediately. Each
// partial sum is rounded back to Q24.40, unlike the full filter path.
#[inline(never)]
pub(super) fn target<T: Lane>(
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
        let a = coefficient(f, big_f, l, i)?;
        let b = i128::from(l[i]) << 8;
        for j in 0..n {
            let k = (i + j) & (n - 1);
            let p = i128::from(hm[j]) * a - i128::from(z1[j]) * b;
            t[k] = T::store(t[k].raw() + if i + j < n { p } else { -p })?;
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
        assert!(arrays + sig.len() + 512 + 64 + 41 + 4096 < 20_000);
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
        let got = coefficient(f, big_f, l, i).unwrap();
        let expected = i128::from(roots[i]) << 8;
        // Allow two Q8.56 units for quantizing L, the stored filter and FFT error.
        assert!((got - expected).abs() <= 512, "filter mismatch at {i}");
    }
}
