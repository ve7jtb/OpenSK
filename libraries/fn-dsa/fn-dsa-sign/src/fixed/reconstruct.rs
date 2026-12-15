use super::Error;
use crate::{codec::B_INF, mq};

// i16 samples or u16 hash coefficients, paired with signed basis bytes.
// Even 256 * 65535 * 128 fits in i32. Widen between blocks and before
// subtracting the wrapped half. All boundaries depend only on n and k.
#[inline(never)]
fn products<T: Copy + Into<i32>>(z: &[T], p: &[i8]) -> i64 {
    const { assert!(core::mem::size_of::<T>() <= 2) };
    debug_assert_eq!(z.len(), p.len());
    z.chunks(256)
        .zip(p.rchunks(256))
        .map(|(v, w)| {
            i64::from(
                v.iter()
                    .zip(w.iter().rev())
                    .map(|(&a, &b)| a.into() * i32::from(b))
                    .sum::<i32>(),
            )
        })
        .sum()
}

#[inline]
pub(super) fn negacyclic<T: Copy + Into<i32>>(z: &[T], p: &[i8], k: usize) -> i64 {
    let (a, b) = z.split_at(k + 1);
    let (c, d) = p.split_at(k + 1);
    products(a, c) - products(b, d)
}

// Four consecutive output coefficients share every sample load.
// Samples k+1 through k+3 straddle the negacyclic sign change.
#[inline(never)]
fn four(z: &[i16], p: &[i8], k: usize) -> [i64; 4] {
    #[inline(never)]
    fn span(z: &[i16], p: &[i8]) -> [i64; 4] {
        debug_assert_eq!(p.len(), z.len() + 3);
        let mut sum = [0i64; 4];
        // 256 * 32768 * 128 fits in i32.
        for (block, zs) in z.rchunks(256).enumerate() {
            let ps = &p[block * 256..];
            let mut acc = [0i32; 4];
            let chunks = zs.rchunks_exact(4);
            for (i, samples) in chunks.enumerate() {
                let b = &ps[4 * i..4 * i + 7];
                for j in 0..4 {
                    for t in 0..4 {
                        acc[j] += i32::from(samples[3 - t]) * i32::from(b[j + t]);
                    }
                }
            }
            // k is a multiple of four. Only the leading span (k+1)
            // has an unpaired sample, in its last block.
            debug_assert!(zs.len() % 4 <= 1);
            if zs.len() % 4 == 1 {
                let tail = &ps[zs.len() - 1..];
                for j in 0..4 {
                    acc[j] += i32::from(zs[0]) * i32::from(tail[j]);
                }
            }
            for j in 0..4 {
                sum[j] += i64::from(acc[j]);
            }
        }
        sum
    }
    let n = z.len();
    let mut sum = span(&z[..=k], &p[..k + 4]);
    let wrap = span(&z[k + 4..], &p[k + 1..]);
    for j in 0..4 {
        sum[j] -= wrap[j];
        for i in 1..4 {
            let v = if j < i {
                -i64::from(p[n + j - i])
            } else {
                i64::from(p[j - i])
            };
            sum[j] += i64::from(z[k + i]) * v;
        }
    }
    sum
}

/// Exact, allocation-free negacyclic reconstruction for public fixtures.
/// Basis order is [f, g, F, G]. Both sample vectors are in coefficient order.
/// Returns false on a norm rejection. Discard s2 unless the result is Ok(true).
/// This does not validate the basis or authenticate the inputs.
pub fn reconstruct(
    basis: [&[i8]; 4],
    samples: [&[i16]; 2],
    hm: &[u16],
    s2: &mut [i16],
) -> Result<bool, Error> {
    let n = hm.len();
    if !matches!(n, 512 | 1024)
        || s2.len() != n
        || basis.iter().any(|p| p.len() != n)
        || samples.iter().any(|p| p.len() != n)
    {
        return Err(Error::Degree);
    }
    let [f, g, big_f, big_g] = basis;
    let [z0, z1] = samples;
    let mut norm = 0u64;
    let mut valid = true;
    for k in (0..n).step_by(4) {
        if k % 16 == 0 {
            fn_dsa_comm::progress();
        }
        let a = four(z0, g, k);
        let b = four(z1, big_g, k);
        let c = four(z0, f, k);
        let d = four(z1, big_f, k);
        for j in 0..4 {
            let x = i64::from(hm[k + j]) - a[j] - b[j];
            let y = c[j] + d[j];
            // Scan every coefficient even after rejection. Mask before squaring
            // so malformed public fixtures cannot overflow the accumulator.
            let bounded = (x.abs() <= i64::from(B_INF)) & (y.abs() <= i64::from(B_INF));
            valid &= bounded;
            let mask = -i64::from(bounded);
            let (x, y) = (x & mask, y & mask);
            norm += (x * x + y * y) as u64;
            s2[k + j] = y as i16;
        }
    }
    Ok(valid & (norm <= u64::from(mq::SQBETA[n.trailing_zeros() as usize])))
}

#[cfg(test)]
#[test]
fn split_convolution_matches_direct() {
    use alloc::vec;
    for (n, biased) in [(512usize, false), (1024, false), (512, true), (1024, true)] {
        // Include a biased fixture that can exceed the norm limit.
        let mut state = 1234567u32;
        let mut next = || {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let x = (state >> 30) as i8;
            if biased {
                x - 2
            } else {
                (x & 1) - (x >> 1)
            }
        };
        let basis: [_; 4] =
            core::array::from_fn(|_| (0..n).map(|_| next()).collect::<alloc::vec::Vec<_>>());
        let z: [_; 2] = core::array::from_fn(|_| {
            (0..n)
                .map(|_| i16::from(next()))
                .collect::<alloc::vec::Vec<_>>()
        });
        let mut hm = vec![0u16; n];
        let mut expected = vec![0i16; n];
        let mut valid = true;
        let mut norm = 0u64;
        for k in 0..n {
            let mut sum = [0i32; 2];
            for j in 0..n {
                let i = (k + n - j) % n;
                for t in 0..2 {
                    let sign = if j <= k { 1 } else { -1 };
                    for h in 0..2 {
                        sum[t] += sign * i32::from(z[h][j]) * i32::from(basis[2 * h + t][i]);
                    }
                }
            }
            hm[k] = sum[1].max(0) as u16;
            let x = i32::from(hm[k]) - sum[1];
            let y = sum[0];
            if x.abs() > B_INF || y.abs() > B_INF {
                valid = false;
            } else {
                expected[k] = y.try_into().unwrap();
                norm += (x * x + y * y) as u64;
            }
        }
        let mut actual = vec![0i16; n];
        let b = basis.each_ref().map(|v| v.as_slice());
        let samples = z.each_ref().map(|v| v.as_slice());
        valid &= norm <= u64::from(mq::SQBETA[n.trailing_zeros() as usize]);
        assert!(biased || valid);
        assert_eq!(reconstruct(b, samples, &hm, &mut actual), Ok(valid));
        assert_eq!(actual, expected);
    }
}

#[cfg(test)]
#[test]
fn full_range_products_and_rejection() {
    use alloc::vec;
    for n in [512usize, 1024] {
        let min = vec![i8::MIN; n];
        let samples = vec![i16::MIN; n];
        let hash = vec![u16::MAX; n];
        // Include a full block and both one-element and partial tails.
        for k in [0, 254, 255, 256, n - 2, n - 1] {
            let balance = 2 * (k as i64 + 1) - n as i64;
            assert_eq!(negacyclic(&samples, &min, k), balance * (1 << 22));
            assert_eq!(negacyclic(&hash, &min, k), -balance * 65535 * 128);
        }

        let mut z = samples.clone();
        z[n - 1] += 1;
        let zero = vec![0i8; n];
        let hm = vec![0u16; n];
        let mut s2 = vec![0i16; n];
        // Large sums cancel down to a single shifted coefficient.
        let f = vec![127i8; n];
        let big_f = vec![-127i8; n];
        assert_eq!(
            reconstruct([&f, &zero, &big_f, &zero], [&z, &samples], &hm, &mut s2),
            Ok(true)
        );
        assert!(s2[..n - 1].iter().all(|&v| v == -127));
        assert_eq!(s2[n - 1], 127);

        // At k=n-1, y=1 and |x|=n*2^23-128. A wrapping i32 sum
        // would yield x=128 and expose y instead of masking it.
        let mut f = zero.clone();
        f[0] = 1;
        f[1] = -1;
        assert_eq!(
            reconstruct([&f, &min, &zero, &min], [&z, &samples], &hm, &mut s2),
            Ok(false)
        );
        assert_eq!(s2[n - 1], 0);
    }
}

#[test]
fn tiled_matches_scalar_at_extremes() {
    for n in [512, 1024] {
        let mut z = alloc::vec![i16::MIN;n];
        let mut p = alloc::vec![i8::MIN;n];
        for mixed in [false, true] {
            if mixed {
                for i in 0..n {
                    z[i] = (i as i16).wrapping_mul(7919);
                    p[i] = (i as i8).wrapping_mul(117);
                }
            }
            for k in (0..n).step_by(4) {
                let want = core::array::from_fn(|j| negacyclic(&z, &p, k + j));
                assert_eq!(four(&z, &p, k), want);
            }
        }
    }
}
