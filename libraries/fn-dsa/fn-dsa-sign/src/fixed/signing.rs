// Public test fixtures only. No production signing entry point.
use super::*;
use crate::{
    codec, compute_mu, decode_inner, hash_to_point, signature_size, vrfy_key_size, DomainContext,
    HASH_ID_RAW, SHAKE256,
};
use alloc::vec;

const UNIT: i128 = 1 << 64;

pub(super) fn prepare<T: Lane>(
    basis: [&[i8]; 4],
    hm: &[u16],
    gram: [&mut [T]; 3],
    targets: [&mut [T]; 2],
) -> Result<(), Error> {
    let [f, g, big_f, big_g] = basis;
    let [a, b, c] = gram;
    let [t0, t1] = targets;
    for (dst, src, sign) in [
        (&mut *a, g, 1),
        (&mut *b, f, -1),
        (&mut *c, big_g, 1),
        (&mut *t0, big_f, -1),
    ] {
        for (d, &x) in dst.iter_mut().zip(src) {
            *d = T::store(i128::from(x) * sign * UNIT)?;
        }
        transform(dst, false)?;
    }
    for (d, &x) in t1.iter_mut().zip(hm) {
        *d = T::store(i128::from(x) * UNIT)?;
    }
    transform(t1, false)?;
    // Consume all five complex values before overwriting their slots.
    for j in 0..hm.len() / 2 {
        let (x, y, u, v, h) = (load(a, j), load(b, j), load(c, j), load(t0, j), load(t1, j));
        let adj = |(r, i): Pair| -> Result<Pair, Error> {
            Ok((r, i.checked_neg().ok_or(Error::Overflow)?))
        };
        let dot = |u, v| add(complex(x, adj(u)?)?, complex(y, adj(v)?)?);
        save(a, j, dot(x, y)?)?;
        save(b, j, dot(u, v)?)?;
        save(c, j, add(complex(u, adj(u)?)?, complex(v, adj(v)?)?)?)?;
        // Normalize in wide registers before narrowing to packed storage.
        let target = |p, q| -> Result<Pair, Error> {
            let (r, i) = complex(h, p)?;
            Ok((arithmetic::div(r, q)?, arithmetic::div(i, q)?))
        };
        save(t0, j, target(v, 12289 * UNIT)?)?;
        save(t1, j, target(y, -12289 * UNIT)?)?;
    }
    Ok(())
}

pub(super) fn sign<T: Lane>(
    key: &[u8],
    random: &[u8; 40],
    ctx: &DomainContext,
    msg: &[u8],
    sig: &mut [u8],
    work: &mut [T],
) -> Result<u8, Error> {
    let logn = match key.first() {
        Some(0x59) => 9,
        Some(0x5a) => 10,
        _ => return Err(Error::Degree),
    };
    let n = 1usize << logn;
    if sig.len() != signature_size(logn) || ctx.0.len() > 255 {
        return Err(Error::Degree);
    }
    if work.len() < 7 * n - 4 {
        return Err(Error::ScratchTooSmall);
    }
    let mut f = vec![0; n];
    let mut g = vec![0; n];
    let mut big_f = vec![0; n];
    let mut big_g = vec![0; n];
    let mut hv = [0; 64];
    let mut hs = [0; 40];
    let mut tmp = vec![0; 2 * n];
    decode_inner(
        logn,
        logn,
        &mut f,
        &mut g,
        &mut big_f,
        &mut big_g,
        &mut vec![0; vrfy_key_size(logn)],
        &mut hv,
        &mut hs,
        &mut tmp,
        key,
    )
    .ok_or(Error::Degree)?;
    let basis: [&[i8]; 4] = [&f, &g, &big_f, &big_g];
    let mu = compute_mu(&hv, ctx, &HASH_ID_RAW, msg);
    let mut seed = [0; 41];
    let mut sh = SHAKE256::new();
    sh.inject(&hs);
    sh.inject(&mu);
    sh.inject(random);
    sh.flip();
    sh.extract(&mut seed[..40]);
    let hm = &mut tmp[..n];
    let (a, w) = work.split_at_mut(n);
    let (b, w) = w.split_at_mut(n);
    let (c, w) = w.split_at_mut(n);
    let (t0, w) = w.split_at_mut(n);
    let (t1, w) = w.split_at_mut(n);
    let mut z0 = vec![0; n];
    let mut z1 = vec![0; n];
    let mut s2 = vec![0; n];
    for counter in 0..27 {
        seed[40] = counter;
        let mut s = Sampler::new(n, &seed)?;
        let mut nonce = [0; 40];
        s.next_bytes(&mut nonce);
        hash_to_point(&nonce, &mu, hm);
        prepare(basis, hm, [a, b, c], [t0, t1])?;
        tree::sample_tree(&mut s, t0, t1, a, b, c, w)?;
        for (src, dst) in [(&mut *t0, &mut z0), (&mut *t1, &mut z1)] {
            transform(src, true)?;
            for (&v, d) in src.iter().zip(dst) {
                *d = i16::try_from(scale_down(v.raw(), 64)?).map_err(|_| Error::Overflow)?;
            }
        }
        if reconstruct(basis, [&z0, &z1], hm, &mut s2)? && codec::comp_encode(&s2, &mut sig[41..]) {
            sig[0] = 0x30 + logn as u8;
            sig[1..41].copy_from_slice(&nonce);
            return Ok(counter);
        }
    }
    Err(Error::RetryLimit)
}
