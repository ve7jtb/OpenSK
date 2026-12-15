//! Experimental, allocation-free FN-DSA polynomial arithmetic for public test inputs.
//! Checked overflow and rounding branches are data dependent. Never use on secrets.
//! Errors can leave a partial result. Discard the whole buffer on failure.
//! Enabling this module does not change key generation or select a new signer.

mod roots;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Degree,
    Overflow,
}

/// Signed 64.64 reference value.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Q64(i128);

/// Signed 32.64 in three words, with no extra alignment padding on ARM.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Q32([u32; 3]);

trait Lane: Copy {
    fn raw(self) -> i128;
    fn store(x: i128) -> Result<Self, Error>;
}

impl Lane for Q64 {
    fn raw(self) -> i128 {
        self.0
    }
    fn store(x: i128) -> Result<Self, Error> {
        Ok(Self(x))
    }
}

impl Lane for Q32 {
    fn raw(self) -> i128 {
        let [lo, mid, hi] = self.0;
        ((hi as i32 as i128) << 64) | ((mid as i128) << 32) | lo as i128
    }
    fn store(x: i128) -> Result<Self, Error> {
        let hi = i32::try_from(x >> 64).map_err(|_| Error::Overflow)?;
        Ok(Self([x as u32, (x >> 32) as u32, hi as u32]))
    }
}

macro_rules! polynomial {
    ($t:ty) => {
        impl $t {
            /// Input coefficients in ascending order. Output is split real then imaginary.
            pub fn fft(f: &mut [Self]) -> Result<(), Error> {
                transform(f, false)
            }
            /// Inverse, normalized by n/2 after the last butterfly.
            pub fn ifft(f: &mut [Self]) -> Result<(), Error> {
                transform(f, true)
            }
            /// Multiply two transformed polynomials, overwriting the first.
            pub fn pointwise(f: &mut [Self], g: &[Self]) -> Result<(), Error> {
                product(f, g)
            }
            pub fn from_integer(x: i32) -> Self {
                Self::store((x as i128) << 64).unwrap()
            }
            /// Raw signed integer with 64 fractional bits.
            pub fn bits(self) -> i128 {
                self.raw()
            }
        }
    };
}
polynomial!(Q64);
polynomial!(Q32);

// Round unsigned magnitudes to nearest, resolving ties toward an even low bit.
fn increment(q: u128, rem: u64, half: u64) -> u128 {
    u128::from(rem > half || (rem == half && q & 1 != 0))
}

fn signed(mag: u128, neg: bool) -> Result<i128, Error> {
    if mag > i128::MAX as u128 + u128::from(neg) {
        return Err(Error::Overflow);
    }
    Ok(if neg {
        mag.wrapping_neg() as i128
    } else {
        mag as i128
    })
}

fn scale_down(x: i128, shift: u32) -> Result<i128, Error> {
    let mag = x.unsigned_abs();
    let q = mag >> shift;
    let rem = mag as u64 & ((1u64 << shift) - 1);
    signed(q + increment(q, rem, 1 << (shift - 1)), x < 0)
}

// 128 x 128 -> 256, shifted by 64. Only the discarded low limb is
// needed for rounding. All remaining partial products are nonnegative,
// so overflow of the accumulator implies overflow of the result.
fn mul(x: i128, y: i128) -> Result<i128, Error> {
    let (a, b) = (x.unsigned_abs(), y.unsigned_abs());
    let (ah, al) = (a >> 64, a as u64 as u128);
    let (bh, bl) = (b >> 64, b as u64 as u128);
    let high = ah * bh;
    if high >> 64 != 0 {
        return Err(Error::Overflow);
    }
    let low = al * bl;
    let q = ((high << 64) | (low >> 64))
        .checked_add(ah * bl)
        .and_then(|v| v.checked_add(al * bh))
        .ok_or(Error::Overflow)?;
    let rounded = q
        .checked_add(increment(q, low as u64, 1 << 63))
        .ok_or(Error::Overflow)?;
    signed(rounded, (x ^ y) < 0)
}

type Pair = (i128, i128);

fn add(a: Pair, b: Pair) -> Result<Pair, Error> {
    Ok((
        a.0.checked_add(b.0).ok_or(Error::Overflow)?,
        a.1.checked_add(b.1).ok_or(Error::Overflow)?,
    ))
}
fn sub(a: Pair, b: Pair) -> Result<Pair, Error> {
    Ok((
        a.0.checked_sub(b.0).ok_or(Error::Overflow)?,
        a.1.checked_sub(b.1).ok_or(Error::Overflow)?,
    ))
}
fn complex((a, b): Pair, (c, d): Pair) -> Result<Pair, Error> {
    Ok((
        mul(a, c)?.checked_sub(mul(b, d)?).ok_or(Error::Overflow)?,
        mul(a, d)?.checked_add(mul(b, c)?).ok_or(Error::Overflow)?,
    ))
}

// Butterfly indices exclude the axes. Fold the second quadrant onto the first.
fn root(k: usize, inverse: bool) -> Pair {
    let angle = k.reverse_bits() >> (usize::BITS - 10);
    let j = angle.min(1024 - angle);
    let s = roots::SIN[j - 1] as i128;
    let c = roots::SIN[511 - j] as i128;
    (
        if angle > 512 { -c } else { c },
        if inverse { -s } else { s },
    )
}

fn load<T: Lane>(f: &[T], i: usize) -> Pair {
    (f[i].raw(), f[i + f.len() / 2].raw())
}
fn save<T: Lane>(f: &mut [T], i: usize, z: Pair) -> Result<(), Error> {
    f[i] = T::store(z.0)?;
    f[i + f.len() / 2] = T::store(z.1)?;
    Ok(())
}

fn transform<T: Lane>(f: &mut [T], inverse: bool) -> Result<(), Error> {
    let n = f.len();
    if !matches!(n, 512 | 1024) {
        return Err(Error::Degree);
    }
    let logn = n.trailing_zeros();
    for stage in 1..logn {
        fn_dsa_comm::progress();
        let m = 1usize << if inverse { logn - stage } else { stage };
        let stride = n / m;
        for block in 0..m / 2 {
            let w = root(m + block, inverse);
            let start = block * stride;
            for j in start..start + stride / 2 {
                let k = j + stride / 2;
                let (a, b) = (load(f, j), load(f, k));
                let (u, v) = if inverse {
                    (add(a, b)?, complex(sub(a, b)?, w)?)
                } else {
                    let t = complex(b, w)?;
                    (add(a, t)?, sub(a, t)?)
                };
                save(f, j, u)?;
                save(f, k, v)?;
            }
        }
    }
    if inverse {
        for x in f {
            *x = T::store(scale_down(x.raw(), logn - 1)?)?;
        }
    }
    Ok(())
}

fn product<T: Lane>(f: &mut [T], g: &[T]) -> Result<(), Error> {
    if !matches!(f.len(), 512 | 1024) || f.len() != g.len() {
        return Err(Error::Degree);
    }
    for i in 0..f.len() / 2 {
        let z = complex(load(f, i), load(g, i))?;
        save(f, i, z)?;
    }
    Ok(())
}
