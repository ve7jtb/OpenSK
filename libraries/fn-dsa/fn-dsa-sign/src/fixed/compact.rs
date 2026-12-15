//! Public fixtures only. The caller supplies a trusted read-only expanded key.
//! The expansion is key-dependent and must never be exported for real credentials.
use super::{
    add, arithmetic, complex, load, root, save, scale_down, sub, transform, Error, Lane, Sampler,
    Q32,
};

/// Signed Q24.40 storage. Arithmetic still uses the wide checked operators.
#[derive(Default, Clone, Copy)]
#[repr(transparent)]
pub struct Word(i64);

// Bound the state allowance on every target, including 32-bit Arm.
const _: () = assert!(core::mem::size_of::<Sampler>() <= 512);

impl Lane for Word {
    fn raw(self) -> i128 {
        i128::from(self.0) << 24
    }
    fn store(x: i128) -> Result<Self, Error> {
        Ok(Self(
            i64::try_from(scale_down(x, 24)?).map_err(|_| Error::Overflow)?,
        ))
    }
}

// Rotate the low index bit above the component bit (or undo it).
// Only the smallest member of a permutation cycle moves the values.
fn shuffle(t: &mut [Word], reverse: bool) {
    let n = t.len();
    let next = |i: usize| {
        if reverse {
            (i * 2 & (n - 1)) | (i / (n / 2))
        } else {
            (i >> 1) | ((i & 1) * (n / 2))
        }
    };
    for i in 1..n - 1 {
        let mut j = next(i);
        while j > i {
            j = next(j);
        }
        if j != i {
            continue;
        }
        j = next(i);
        while j != i {
            t.swap(i, j);
            j = next(j);
        }
    }
}

#[inline(never)]
fn butterfly(t: &mut [Word], merge: bool) -> Result<(), Error> {
    let h = t.len() / 2;
    if merge {
        shuffle(t, true);
    }
    for j in 0..h / 2 {
        let (a, b) = (load(t, 2 * j), load(t, 2 * j + 1));
        let w = root(h + j, !merge);
        let (u, v) = if merge {
            let p = complex(b, w)?;
            (add(a, p)?, sub(a, p)?)
        } else {
            let u = add(a, b)?;
            let v = complex(sub(a, b)?, w)?;
            (
                (scale_down(u.0, 1)?, scale_down(u.1, 1)?),
                (scale_down(v.0, 1)?, scale_down(v.1, 1)?),
            )
        };
        save(t, 2 * j, u)?;
        save(t, 2 * j + 1, v)?;
    }
    if !merge {
        shuffle(t, false);
    }
    Ok(())
}

#[inline(never)]
fn adjust(a: &mut [Word], b: &[Word], l: &[Q32], subtract: bool) -> Result<(), Error> {
    for j in 0..a.len() / 2 {
        let p = complex(load(b, j), load(l, j))?;
        let x = load(a, j);
        save(a, j, if subtract { sub(x, p)? } else { add(x, p)? })?;
    }
    Ok(())
}

// Preorder layout: L10, right subtree, left subtree. Each leaf is one pivot.
// Distribute (t1-z1)*L across the recursion to discard t1 immediately.
#[inline(never)]
fn walk(s: &mut Sampler, t: &mut [Word], tree: &[Q32]) -> Result<(), Error> {
    if t.len() == 2 {
        let mut pair = [Q32::store(t[0].raw())?, Q32::store(t[1].raw())?];
        s.pair(&mut pair, tree[0])?;
        t[0] = Word::store(pair[0].raw())?;
        t[1] = Word::store(pair[1].raw())?;
        return Ok(());
    }
    if t.len() >= 16 {
        fn_dsa_comm::progress();
    }
    butterfly(t, false)?;
    let (a, b) = t.split_at_mut(t.len() / 2);
    let (l, children) = tree.split_at(a.len());
    let (right, left) = children.split_at(children.len() / 2);
    adjust(a, b, l, false)?;
    walk(s, b, right)?;
    adjust(a, b, l, true)?;
    walk(s, a, left)?;
    butterfly(t, true)
}

fn finish(s: &mut Sampler, t: &mut [Word], tree: &[Q32], out: &mut [i16]) -> Result<(), Error> {
    transform(t, false)?;
    walk(s, t, tree)?;
    transform(t, true)?;
    for (&x, y) in t.iter().zip(out) {
        *y = i16::try_from(scale_down(x.raw(), 64)?).map_err(|_| Error::Overflow)?;
    }
    Ok(())
}

/// Number of read-only Q32 entries including both root filters.
pub fn expanded_len(n: usize) -> Result<usize, Error> {
    if !matches!(n, 512 | 1024) {
        return Err(Error::Degree);
    }
    Ok(n * (2 + n.trailing_zeros() as usize))
}

/// Sample two integer polynomials with one n-word temporary. The stream must
/// already have consumed the nonce. Discard both outputs on any failure.
pub fn sample(
    s: &mut Sampler,
    f: &[i8],
    expanded: &[Q32],
    hm: &[u16],
    out: [&mut [i16]; 2],
    work: &mut [Word],
) -> Result<(), Error> {
    let n = s.n;
    let [z0, z1] = out;
    if [f.len(), hm.len(), z0.len(), z1.len()] != [n; 4] || expanded.len() != expanded_len(n)? {
        return Err(Error::Degree);
    }
    if work.len() < n {
        return Err(Error::ScratchTooSmall);
    }
    let t = &mut work[..n];
    let (filter, rest) = expanded.split_at(n);
    let (l, trees) = rest.split_at(n);
    let (right, left) = trees.split_at(trees.len() / 2);
    // t1 = hm*f/q. Compute one negacyclic coefficient at a time.
    for k in 0..n {
        if k % 16 == 0 {
            fn_dsa_comm::progress();
        }
        let mut sum = 0i64;
        for (j, &x) in hm.iter().enumerate() {
            let p = i64::from(x) * i64::from(f[k.wrapping_sub(j) & (n - 1)]);
            sum += if j > k { -p } else { p };
        }
        t[k] = Word::store(arithmetic::div(i128::from(sum) << 64, 12289i128 << 64)?)?;
    }
    finish(s, t, right, z1)?;
    // t0 + (t1-z1)*L = hm*((-F+f*L)/q) - z1*L.
    // Each product has at most 96+16 bits, plus 11 accumulation bits.
    for k in 0..n {
        if k % 4 == 0 {
            fn_dsa_comm::progress();
        }
        let mut sum = 0i128;
        for j in 0..n {
            let i = k.wrapping_sub(j) & (n - 1);
            let p = i128::from(hm[j]) * filter[i].raw() - i128::from(z1[j]) * l[i].raw();
            sum += if j > k { -p } else { p };
        }
        t[k] = Word::store(sum)?;
    }
    finish(s, t, left, z0)
}

/// Caller-owned buffers for one attempt. Each slice has n elements.
/// The basis and expanded tree must be available directly from read-only storage.
pub struct Buffers<'a> {
    pub work: &'a mut [Word],
    pub point: &'a mut [u16],
    pub samples: [&'a mut [i16]; 2],
    pub s2: &'a mut [i16],
}

/// Public-fixture attempt from a fresh, counter-seeded sampler. On Ok(false)
/// discard the output and restart with the next counter. Errors are terminal.
/// No allocation, key decoding or expansion takes place here.
#[inline(never)]
pub fn candidate(
    s: &mut Sampler,
    basis: [&[i8]; 4],
    expanded: &[Q32],
    mu: &[u8; 64],
    sig: &mut [u8],
    buf: Buffers<'_>,
) -> Result<bool, Error> {
    let n = s.n;
    let logn = n.trailing_zeros();
    let Buffers {
        work,
        point,
        samples: [z0, z1],
        s2,
    } = buf;
    if sig.len() != crate::signature_size(logn)
        || point.len() != n
        || s2.len() != n
        || basis.iter().any(|p| p.len() != n)
        || z0.len() != n
        || z1.len() != n
        || expanded.len() != expanded_len(n)?
    {
        return Err(Error::Degree);
    }
    if work.len() < n {
        return Err(Error::ScratchTooSmall);
    }
    let mut nonce = [0; 40];
    s.next_bytes(&mut nonce);
    crate::hash_to_point(&nonce, mu, point);
    sample(s, basis[0], expanded, point, [z0, z1], work)?;
    if !super::reconstruct(basis, [z0, z1], point, s2)?
        || !crate::codec::comp_encode(s2, &mut sig[41..])
    {
        return Ok(false);
    }
    sig[0] = 0x30 + logn as u8;
    sig[1..41].copy_from_slice(&nonce);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    #[test]
    fn budget_and_errors() {
        assert_eq!(expanded_len(256), Err(Error::Degree));
        assert_eq!(Word::store(1i128 << 87).err(), Some(Error::Overflow));
        assert_eq!(Word::store(-(1i128 << 87)).unwrap().raw(), -(1i128 << 87));
        for n in [512, 1024] {
            let mut s = Sampler::new(n, b"compact").unwrap();
            let mut work = vec![Word::default(); n];
            let mut x = vec![0; n];
            let mut y = vec![0; n];
            let f = vec![0; n];
            let hm = vec![0; n];
            let tree = vec![Q32::default(); expanded_len(n).unwrap()];
            // Polynomial storage, signature, stream allowance, mu, per-attempt
            // seed and a provisional 4 KiB stack reserve. No platform overhead.
            let arrays = core::mem::size_of_val(&work[..]) + 8 * n;
            assert_eq!(arrays, 16 * n);
            let budget = arrays + crate::signature_size(n.trailing_zeros()) + 512 + 64 + 41 + 4096;
            assert!(budget <= 24_000);
            assert_eq!(
                core::mem::size_of_val(&tree[..]),
                if n == 512 { 67584 } else { 147456 }
            );
            assert_eq!(
                sample(&mut s, &f, &tree, &hm, [&mut x, &mut y], &mut work[..n - 1]),
                Err(Error::ScratchTooSmall)
            );
            assert_eq!(
                sample(&mut s, &f, &tree[1..], &hm, [&mut x, &mut y], &mut work),
                Err(Error::Degree)
            );
            assert_eq!(
                sample(&mut s, &f, &tree, &hm, [&mut x, &mut y], &mut work),
                Err(Error::InvalidSigma)
            );
        }
    }
}
