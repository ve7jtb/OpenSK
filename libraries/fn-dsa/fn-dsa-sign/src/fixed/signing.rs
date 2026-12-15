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

pub(super) enum Backend<'a, T> {
    Full(&'a mut [T]),
    Compact(&'a mut [compact::Word]),
    Reused(&'a mut [compact::Limbs]),
    Roots(&'a mut [compact::Limbs]),
    Stream(&'a mut [compact::Limbs]),
    Cached(&'a mut [compact::Limbs]),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Trace {
    counter: u8,
    samples: [alloc::vec::Vec<i16>; 2],
    tail: [u8; 32],
}

pub(super) fn sign<T: Lane>(
    key: &[u8],
    random: &[u8; 40],
    ctx: &DomainContext,
    msg: &[u8],
    sig: &mut [u8],
    mut backend: Backend<T>,
) -> Result<Trace, Error> {
    let logn = match key.first() {
        Some(0x59) => 9,
        Some(0x5a) => 10,
        _ => return Err(Error::Degree),
    };
    let n = 1usize << logn;
    if sig.len() != signature_size(logn) || ctx.0.len() > 255 {
        return Err(Error::Degree);
    }
    match &backend {
        Backend::Full(w) if w.len() < 7 * n - 4 => return Err(Error::ScratchTooSmall),
        Backend::Compact(w) if w.len() < n => return Err(Error::ScratchTooSmall),
        _ => {}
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
    let expanded = match &backend {
        Backend::Compact(_) | Backend::Reused(_) => expand(basis)?,
        Backend::Full(_) | Backend::Roots(_) | Backend::Stream(_) | Backend::Cached(_) => vec![],
    };
    let cached = matches!(&backend, Backend::Cached(_));
    let regenerate = matches!(&backend, Backend::Roots(_));
    let stream = matches!(&backend, Backend::Stream(_) | Backend::Cached(_));
    let roots = if stream {
        expand_stream(basis)?
    } else if regenerate {
        expand_roots(basis)?
    } else {
        vec![]
    };
    let separate = if matches!(
        &backend,
        Backend::Reused(_) | Backend::Roots(_) | Backend::Stream(_) | Backend::Cached(_)
    ) {
        0
    } else {
        n
    };
    let mut z0 = vec![0; separate];
    let mut z1 = vec![0; n];
    let mut s2 = vec![0; separate];
    for counter in 0..27 {
        seed[40] = counter;
        let mut s = Sampler::new(n, &seed)?;
        let accepted = match &mut backend {
            Backend::Roots(work)
            | Backend::Reused(work)
            | Backend::Stream(work)
            | Backend::Cached(work) => {
                let buffers = compact::Reused {
                    work,
                    point: hm,
                    z1: &mut z1,
                };
                let ok = if cached {
                    compact::stream::cached_candidate(&mut s, basis, &roots, &mu, sig, buffers)?
                } else if stream {
                    compact::stream::candidate(&mut s, basis, &roots, &mu, sig, buffers)?
                } else if regenerate {
                    compact::regenerate::candidate(&mut s, basis, &roots, &mu, sig, buffers)?
                } else {
                    compact::reused_candidate(&mut s, basis, &expanded, &mu, sig, buffers)?
                };
                // Copy for the host trace only after the attempt has completed.
                if ok {
                    z0.extend_from_slice(&work.as_flattened()[..n]);
                }
                ok
            }
            Backend::Compact(work) => compact::candidate(
                &mut s,
                basis,
                &expanded,
                &mu,
                sig,
                compact::Buffers {
                    work,
                    point: hm,
                    samples: [&mut z0, &mut z1],
                    s2: &mut s2,
                },
            )?,
            Backend::Full(work) => full_candidate(
                &mut s,
                basis,
                &mu,
                sig,
                work,
                hm,
                [&mut z0, &mut z1, &mut s2],
            )?,
        };
        if accepted {
            let mut tail = [0; 32];
            s.next_bytes(&mut tail);
            return Ok(Trace {
                counter,
                samples: [z0, z1],
                tail,
            });
        }
    }
    Err(Error::RetryLimit)
}

// Host-side expansion for public fixtures. Only the resulting slice is needed
// by the compact sampler. No message or nonce enters this computation.
fn expand_branch(d: &[Q32], out: &mut alloc::vec::Vec<Q32>) -> Result<(), Error> {
    if d.len() == 2 {
        out.push(d[0]);
        return Ok(());
    }
    let mut halves = vec![Q32::default(); d.len()];
    tree::split(d, &mut halves, true)?;
    let (a, b) = halves.split_at_mut(d.len() / 2);
    let mut c = a.to_vec();
    tree::ldl(a, b, &mut c)?;
    out.extend_from_slice(b);
    expand_branch(&c, out)?;
    expand_branch(a, out)
}

type Polynomial = alloc::vec::Vec<Q32>;
fn root_parts(basis: [&[i8]; 4]) -> Result<[Polynomial; 4], Error> {
    let n = basis[0].len();
    compact::expanded_len(n)?;
    let mut unit = vec![0; n];
    unit[0] = 1;
    let mut a = vec![Q32::default(); n];
    let mut b = a.clone();
    let mut c = a.clone();
    let mut t0 = a.clone();
    let mut t1 = a.clone();
    prepare(basis, &unit, [&mut a, &mut b, &mut c], [&mut t0, &mut t1])?;
    tree::ldl(&a, &mut b, &mut c)?;
    for j in 0..n / 2 {
        let filter = add(load(&t0, j), complex(load(&t1, j), load(&b, j))?)?;
        save(&mut t0, j, filter)?;
    }
    Q32::ifft(&mut t0)?;
    Q32::ifft(&mut b)?;
    Ok([t0, b, c, a])
}

pub(super) fn expand_roots(basis: [&[i8]; 4]) -> Result<alloc::vec::Vec<i64>, Error> {
    let n = basis[0].len();
    let [filter, l, _, d] = root_parts(basis)?;
    pack_roots(&filter, &l, &d, compact::regenerate::words(n)?)
}

pub(super) fn expand_stream(basis: [&[i8]; 4]) -> Result<alloc::vec::Vec<i64>, Error> {
    let [_, l, _, d] = root_parts(basis)?;
    pack_roots(&[], &l, &d, compact::stream::words(l.len())?)
}

fn pack_roots(
    filter: &[Q32],
    l: &[Q32],
    d: &[Q32],
    words: usize,
) -> Result<alloc::vec::Vec<i64>, Error> {
    let n = l.len();
    let mut out = alloc::vec::Vec::with_capacity(words);
    for x in filter.iter().chain(l) {
        out.push(i64::try_from(scale_down(x.raw(), 8)?).map_err(|_| Error::Overflow)?);
    }
    for x in &d[..n / 2] {
        let v = i64::try_from(scale_down(x.raw(), 24)?).map_err(|_| Error::Overflow)?;
        if v <= 0 {
            return Err(Error::NonPositivePivot);
        }
        out.push(v);
    }
    Ok(out)
}

pub(super) fn expand(basis: [&[i8]; 4]) -> Result<alloc::vec::Vec<Q32>, Error> {
    let [t0, b, c, a] = root_parts(basis)?;
    let mut out = alloc::vec::Vec::with_capacity(compact::expanded_len(t0.len())?);
    out.extend_from_slice(&t0);
    out.extend_from_slice(&b);
    expand_branch(&c, &mut out)?;
    expand_branch(&a, &mut out)?;
    Ok(out)
}

pub(super) fn full_candidate<T: Lane>(
    s: &mut Sampler,
    basis: [&[i8]; 4],
    mu: &[u8; 64],
    sig: &mut [u8],
    work: &mut [T],
    hm: &mut [u16],
    out: [&mut [i16]; 3],
) -> Result<bool, Error> {
    let n = hm.len();
    let [z0, z1, s2] = out;
    let mut nonce = [0; 40];
    s.next_bytes(&mut nonce);
    hash_to_point(&nonce, mu, hm);
    let (a, w) = work.split_at_mut(n);
    let (b, w) = w.split_at_mut(n);
    let (c, w) = w.split_at_mut(n);
    let (t0, w) = w.split_at_mut(n);
    let (t1, w) = w.split_at_mut(n);
    prepare(basis, hm, [a, b, c], [t0, t1])?;
    tree::sample_tree(s, t0, t1, a, b, c, w)?;
    for (src, dst) in [(t0, &mut *z0), (t1, &mut *z1)] {
        transform(src, true)?;
        for (&v, d) in src.iter().zip(dst) {
            *d = i16::try_from(scale_down(v.raw(), 64)?).map_err(|_| Error::Overflow)?;
        }
    }

    if !reconstruct(basis, [z0, z1], hm, s2)? || !codec::comp_encode(s2, &mut sig[41..]) {
        return Ok(false);
    }
    sig[0] = 0x30 + n.trailing_zeros() as u8;
    sig[1..41].copy_from_slice(&nonce);
    Ok(true)
}
