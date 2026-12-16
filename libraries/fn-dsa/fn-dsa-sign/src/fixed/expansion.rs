//! Allocation-free expansion of trusted experimental keygen fixtures.
//! Variable-time arithmetic. Use only with public test inputs.
use super::*;
use zeroize::Zeroize;

const TILES: usize = 16;

/// Expand a compact key pair at offset 8n in the 16n-byte keygen arena.
/// The aligned, directly writable slot holds f, g, F, G, Q8.56 L and
/// Q24.40 D00 in that order. The hashes are H(vk) and H(f || g).
/// Discard the slot on any error. This operation consumes the arena.
pub fn expand(arena: &mut [u64], slot: &mut [u64], hashes: &mut [u8; 104]) -> Result<(), Error> {
    let result = inner(arena, slot, hashes);
    arena.zeroize();
    if result.is_err() {
        hashes.zeroize();
        slot.zeroize();
    }
    result
}

fn inner(arena: &mut [u64], slot: &mut [u64], hashes: &mut [u8; 104]) -> Result<(), Error> {
    if !matches!(arena.len(), 1024 | 2048) || slot.len() != arena.len() {
        return Err(Error::Degree);
    }
    let n = arena.len() / 2;
    let (basis, encoded) = slot.split_at_mut(n / 2);
    // SAFETY: integer views have no invalid bit patterns. The slot prefix
    // is exactly 4n bytes and is disjoint from the output spectra.
    let basis = unsafe { core::slice::from_raw_parts_mut(basis.as_mut_ptr().cast::<i8>(), 4 * n) };
    decode(arena, basis, hashes)?;
    let parts = core::array::from_fn(|i| &basis[i * n..(i + 1) * n]);
    // SAFETY: Q32 is transparent over three u32s. This exclusive view
    // starts at an eight-byte aligned address and covers at most 16n bytes.
    let work =
        unsafe { core::slice::from_raw_parts_mut(arena.as_mut_ptr().cast::<Q32>(), 16 * n / 12) };
    let (l, tmp) = work.split_at_mut(n);
    let (coeffs, diagonal) = encoded.split_at_mut(n);
    for tile in 0..TILES {
        fn_dsa_comm::progress();
        block(parts, tile, l, diagonal, tmp)?;
    }
    Q32::ifft(l)?;
    for (dst, x) in coeffs.iter_mut().zip(l) {
        *dst = i64::try_from(scale_down(x.raw(), 8)?).map_err(|_| Error::Overflow)? as u64;
    }
    Ok(())
}

#[inline(never)]
fn decode(arena: &mut [u64], basis: &mut [i8], hashes: &mut [u8; 104]) -> Result<(), Error> {
    let n = arena.len() / 2;
    let logn = n.ilog2();
    let (work, pair) = arena.split_at_mut(n);
    let (tmp, public) = work.split_at_mut(n / 2);
    // SAFETY: the three disjoint integer slices cover 4n, 4n and 8n
    // bytes respectively. The halfwords are aligned by construction.
    let (tmp, public, pair) = unsafe {
        (
            core::slice::from_raw_parts_mut(tmp.as_mut_ptr().cast::<u16>(), 2 * n),
            core::slice::from_raw_parts_mut(public.as_mut_ptr().cast::<u8>(), 4 * n),
            core::slice::from_raw_parts(pair.as_ptr().cast::<u8>(), 8 * n),
        )
    };
    let (f, rest) = basis.split_at_mut(n);
    let (g, rest) = rest.split_at_mut(n);
    let (big_f, big_g) = rest.split_at_mut(n);
    let (hv, hs) = hashes.split_at_mut(64);
    let (sk, tail) = pair.split_at(crate::sign_key_size(logn));
    let pk = &tail[..crate::vrfy_key_size(logn)];
    if crate::decode_inner(logn, logn, f, g, big_f, big_g, public, hv, hs, tmp, sk).is_none()
        || &public[..pk.len()] != pk
    {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

// Compute a contiguous group of FFT bins. For each input column,
// follow only the chosen side of the first four butterfly stages.
// The remaining stages are ordinary butterflies within the tile.
// Preserve the reference operation order, including ties-to-even.
#[inline(never)]
fn spectrum(src: &[i8], tile: usize, out: &mut [Q32], column: &mut [Q32]) -> Result<(), Error> {
    let width = out.len() / 2;
    let half = src.len() / 2;
    for j in 0..width {
        for i in 0..TILES {
            let k = j + i * width;
            save(
                column,
                i,
                ((src[k] as i128) << 64, (src[k + half] as i128) << 64),
            )?;
        }
        for m in [2, 4, 8, 16] {
            let step = TILES / m;
            let w = root(m + (tile >> (step * 2).trailing_zeros()), false);
            for i in 0..step {
                let a = load(column, i);
                let t = complex_fraction(load(column, i + step), w)?;
                save(
                    column,
                    i,
                    if tile & step == 0 {
                        add(a, t)?
                    } else {
                        sub(a, t)?
                    },
                )?;
            }
        }
        save(out, j, load(column, 0))?;
    }
    let mut step = width / 2;
    while step > 0 {
        // Every stage halves a power-of-two width.
        debug_assert!(step.is_power_of_two());
        let m = half >> step.trailing_zeros();
        for start in (0..width).step_by(2 * step) {
            let w = root(
                m + ((tile * width + start) >> (2 * step).trailing_zeros()),
                false,
            );
            for i in start..start + step {
                let a = load(out, i);
                let t = complex_fraction(load(out, i + step), w)?;
                save(out, i, add(a, t)?)?;
                save(out, i + step, sub(a, t)?)?;
            }
        }
        step /= 2;
    }
    Ok(())
}

#[inline(never)]
fn block(
    parts: [&[i8]; 4],
    tile: usize,
    l: &mut [Q32],
    d: &mut [u64],
    tmp: &mut [Q32],
) -> Result<(), Error> {
    let len = l.len() / TILES;
    let (bins, rest) = tmp.split_at_mut(4 * len);
    let column = &mut rest[..2 * TILES];
    for (src, dst) in parts.into_iter().zip(bins.chunks_exact_mut(len)) {
        spectrum(src, tile, dst, column)?;
    }
    for j in 0..len / 2 {
        let [f, g, big_f, big_g] = core::array::from_fn(|i| load(&bins[i * len..(i + 1) * len], j));
        let k = tile * (len / 2) + j;
        let (factor, pivot) = factor(f, g, big_f, big_g)?;
        save(l, k, factor)?;
        d[k] = pivot;
    }
    Ok(())
}

// Only L10 and D00 survive packing. The two minus signs on f and F
// cancel in both Gram products. Check the second pivot as in tree::ldl.
#[inline(never)]
fn factor(f: Pair, g: Pair, big_f: Pair, big_g: Pair) -> Result<(Pair, u64), Error> {
    let adj = |(x, y): Pair| (x, -y);
    let d = add(complex(g, adj(g))?, complex(f, adj(f))?)?.0;
    let (re, im) = add(complex(g, adj(big_g))?, complex(f, adj(big_f))?)?;
    let c = add(complex(big_g, adj(big_g))?, complex(big_f, adj(big_f))?)?.0;
    if d <= 0 {
        return Err(Error::NonPositivePivot);
    }
    let u = arithmetic::div(re, d)?;
    let v = arithmetic::div(im, d)?;
    let correction = mul(u, re)?
        .checked_add(mul(v, im)?)
        .ok_or(Error::Overflow)?;
    let packed = i64::try_from(scale_down(d, 24)?).map_err(|_| Error::Overflow)?;
    if packed <= 0 || c <= correction {
        return Err(Error::NonPositivePivot);
    }
    Ok(((u, v.checked_neg().ok_or(Error::Overflow)?), packed as u64))
}
