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
        // At most 2048 products of an i8 and i16 per sum. Widen before
        // negating, then enforce both bounds before narrowing or squaring.
        let mut x = i64::from(hm[k]);
        let mut y = 0i64;
        for j in 0..n {
            let i = k.wrapping_sub(j) & (n - 1);
            let sign = if j > k { -1 } else { 1 };
            let a = sign * i64::from(z0[j]);
            let b = sign * i64::from(z1[j]);
            x -= a * i64::from(g[i]) + b * i64::from(big_g[i]);
            y += a * i64::from(f[i]) + b * i64::from(big_f[i]);
        }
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
