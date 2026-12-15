use super::{add, arithmetic, complex, load, mul, root, save, scale_down, sub, Error, Lane, Pair};

fn degree(n: usize) -> bool {
    (2..=1024).contains(&n) && n.is_power_of_two()
}

fn half(z: Pair) -> Result<Pair, Error> {
    Ok((scale_down(z.0, 1)?, scale_down(z.1, 1)?))
}

// The two half-length spectra are consecutive in dst. Self-adjoint
// inputs use only the first half, leaving the imaginary lanes reusable.
pub(super) fn split<T: Lane>(src: &[T], dst: &mut [T], real: bool) -> Result<(), Error> {
    let n = src.len();
    if !degree(n) || dst.len() != n {
        return Err(Error::Degree);
    }
    if n == 2 {
        dst.copy_from_slice(src);
        if real {
            dst[1] = T::store(0)?;
        }
        return Ok(());
    }
    let (even, odd) = dst.split_at_mut(n / 2);
    for i in 0..n / 4 {
        let get = |j: usize| {
            if real {
                (src[j].raw(), 0)
            } else {
                load(src, j)
            }
        };
        let (a, b) = (get(2 * i), get(2 * i + 1));
        save(even, i, half(add(a, b)?)?)?;
        save(odd, i, half(complex(sub(a, b)?, root(n / 2 + i, true))?)?)?;
    }
    Ok(())
}

pub(super) fn merge<T: Lane>(src: &[T], dst: &mut [T]) -> Result<(), Error> {
    let n = src.len();
    if !degree(n) || dst.len() != n {
        return Err(Error::Degree);
    }
    if n == 2 {
        dst.copy_from_slice(src);
        return Ok(());
    }
    let (even, odd) = src.split_at(n / 2);
    for i in 0..n / 4 {
        let a = load(even, i);
        let b = complex(load(odd, i), root(n / 2 + i, false))?;
        save(dst, 2 * i, add(a, b)?)?;
        save(dst, 2 * i + 1, sub(a, b)?)?;
    }
    Ok(())
}

pub(super) fn ldl<T: Lane>(a: &[T], b: &mut [T], c: &mut [T]) -> Result<(), Error> {
    let n = a.len();
    if !degree(n) || b.len() != n || c.len() != n {
        return Err(Error::Degree);
    }
    for i in 0..n / 2 {
        if i % 32 == 0 {
            fn_dsa_comm::progress();
        }
        let d = a[i].raw();
        if d <= 0 {
            return Err(Error::NonPositivePivot);
        }
        let (re, im) = load(b, i);
        // Divide components directly to avoid quantizing a small reciprocal.
        let u = arithmetic::div(re, d)?;
        let v = arithmetic::div(im, d)?;
        let correction = mul(u, re)?
            .checked_add(mul(v, im)?)
            .ok_or(Error::Overflow)?;
        let pivot = c[i].raw().checked_sub(correction).ok_or(Error::Overflow)?;
        if pivot <= 0 {
            return Err(Error::NonPositivePivot);
        }
        save(b, i, (u, v.checked_neg().ok_or(Error::Overflow)?))?;
        save(c, i, (pivot, 0))?;
    }
    Ok(())
}

// Update t0 after sampling the right target. L10 occupies b.
fn update<T: Lane>(t0: &mut [T], t1: &mut [T], z1: &[T], b: &[T]) -> Result<(), Error> {
    for j in 0..t0.len() / 2 {
        let delta = sub(load(t1, j), load(z1, j))?;
        let adjusted = add(load(t0, j), complex(delta, load(b, j))?)?;
        save(t0, j, adjusted)?;
    }
    t1.copy_from_slice(z1);
    Ok(())
}

pub(super) fn sample_tree<T: Lane>(
    s: &mut super::Sampler,
    t0: &mut [T],
    t1: &mut [T],
    a: &mut [T],
    b: &mut [T],
    c: &mut [T],
    scratch: &mut [T],
) -> Result<(), Error> {
    let n = t0.len();
    if n >= 16 {
        fn_dsa_comm::progress();
    }
    ldl(a, b, c)?;
    if n == 2 {
        // At the leaf the two components are already the split targets.
        let mut z = [t1[0], t1[1]];
        s.pair(&mut z, c[0])?;
        update(t0, t1, &z, b)?;
        return s.pair(t0, a[0]);
    }
    let h = n / 2;
    let (work, child) = scratch.split_at_mut(n);
    // Borrow D00's unused imaginary half as the third right Gram polynomial.
    // D11 becomes free once its subtree returns, so it can hold z1.
    split(c, work, true)?;
    c.copy_from_slice(work);
    split(t1, work, false)?;
    let (r0, r1) = c.split_at_mut(h);
    let (w0, w1) = work.split_at_mut(h);
    a[h..].copy_from_slice(r0);
    sample_tree(s, w0, w1, r0, r1, &mut a[h..], child)?;
    merge(work, c)?;
    update(t0, t1, c, b)?;

    // L10 has been consumed. Reuse its storage for the third left polynomial.
    split(a, work, true)?;
    a.copy_from_slice(work);
    split(t0, work, false)?;
    let (l0, l1) = a.split_at_mut(h);
    let (w0, w1) = work.split_at_mut(h);
    b[..h].copy_from_slice(l0);
    sample_tree(s, w0, w1, l0, l1, &mut b[..h], child)?;
    merge(work, t0)
}
