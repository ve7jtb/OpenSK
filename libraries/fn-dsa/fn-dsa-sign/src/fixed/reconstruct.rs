use super::Error;
use crate::{codec::B_INF, mq};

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
    for k in 0..n {
        if k % 16 == 0 {
            fn_dsa_comm::progress();
        }
        // Split at the public wrap point. Each product pair fits in
        // i32 (at most 2^23 in magnitude). Accumulate in i64 before
        // applying the sign of the negacyclic half.
        let dot = |lo: usize, hi: usize| {
            let mut x = 0i64;
            let mut y = 0i64;
            for j in lo..hi {
                let i = hi - 1 - (j - lo);
                let a = i32::from(z0[j]);
                let b = i32::from(z1[j]);
                x += i64::from(a * i32::from(g[i]) + b * i32::from(big_g[i]));
                y += i64::from(a * i32::from(f[i]) + b * i32::from(big_f[i]));
            }
            (x, y)
        };
        let (gx, fx) = dot(0, k + 1);
        let (gy, fy) = dot(k + 1, n);
        let x = i64::from(hm[k]) - gx + gy;
        let y = fx - fy;
        // Scan every coefficient even after rejection. Mask before squaring
        // so malformed public fixtures cannot overflow the accumulator.
        let bounded = (x.abs() <= i64::from(B_INF)) & (y.abs() <= i64::from(B_INF));
        valid &= bounded;
        let mask = -i64::from(bounded);
        let (x, y) = (x & mask, y & mask);
        norm += (x * x + y * y) as u64;
        s2[k] = y as i16;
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
