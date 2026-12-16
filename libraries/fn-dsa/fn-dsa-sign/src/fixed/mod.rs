//! Experimental, allocation-free FN-DSA polynomial arithmetic for public test inputs.
//! Checked overflow and rounding branches are data dependent. Never use on secrets.
//! Errors can leave a partial result. Discard the whole buffer on failure.
//! Enabling this module does not change key generation or select a new signer.

mod arithmetic;
pub mod compact;
pub mod expansion;
mod gaussian;
pub use gaussian::Sampler;
mod reconstruct;
pub use reconstruct::reconstruct;
mod roots;
#[cfg(test)]
mod signing;
#[cfg(test)]
mod tests;
#[cfg(feature = "experimental_timing")]
mod timing;
mod tree;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Degree,
    Overflow,
    DivisionByZero,
    NegativeRoot,
    NonPositivePivot,
    InvalidSigma,
    RetryLimit,
    ScratchTooSmall,
    InvalidKey,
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
            pub fn from_bits(bits: i128) -> Result<Self, Error> {
                Self::store(bits)
            }
            pub fn checked_div(self, divisor: Self) -> Result<Self, Error> {
                Self::store(arithmetic::div(self.raw(), divisor.raw())?)
            }
            pub fn checked_sqrt(self) -> Result<Self, Error> {
                Self::store(arithmetic::sqrt(self.raw())?)
            }
            /// Split an FFT polynomial into consecutive even and odd spectra.
            pub fn split(src: &[Self], dst: &mut [Self]) -> Result<(), Error> {
                tree::split(src, dst, false)
            }
            /// Recombine consecutive even and odd spectra.
            pub fn merge(src: &[Self], dst: &mut [Self]) -> Result<(), Error> {
                tree::merge(src, dst)
            }
            /// In-place Hermitian LDL. Only the real halves of the diagonal
            /// inputs are read. The outputs replace g01 and g11 with L10 and D11.
            pub fn ldl(g00: &[Self], g01: &mut [Self], g11: &mut [Self]) -> Result<(), Error> {
                tree::ldl(g00, g01, g11)
            }
            /// Sample one integer using a fixed-point center and inverse standard deviation.
            pub fn gaussian(
                s: &mut Sampler,
                center: Self,
                inverse_sigma: Self,
            ) -> Result<i32, Error> {
                s.sample(center.raw(), inverse_sigma.raw())
            }
            /// Recursive Fourier sampling. Overwrites both FFT targets and consumes
            /// the three Gram polynomials. Provide 2*n - 4 extra elements.
            pub fn sample_fft(
                s: &mut Sampler,
                targets: [&mut [Self]; 2],
                gram: [&mut [Self]; 3],
                scratch: &mut [Self],
            ) -> Result<(), Error> {
                let [t0, t1] = targets;
                let [a, b, c] = gram;
                if [t0.len(), t1.len(), a.len(), b.len(), c.len()] != [s.n; 5] {
                    return Err(Error::Degree);
                }
                if scratch.len() < s.scratch_len() {
                    return Err(Error::ScratchTooSmall);
                }
                tree::sample_tree(s, t0, t1, a, b, c, scratch)
            }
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
    #[cfg(feature = "experimental_timing")]
    {
        // half is a positive power of two. Lowering the threshold by
        // one for odd floors folds ties-to-even into a single comparison.
        u128::from(rem > half - (q as u64 & 1))
    }
    #[cfg(not(feature = "experimental_timing"))]
    {
        u128::from(rem > half || (rem == half && q & 1 != 0))
    }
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

#[cfg(feature = "experimental_timing")]
fn scale_down(x: i128, shift: u32) -> Result<i128, Error> {
    // Arithmetic shift gives the floor for either sign. The low bits
    // give the nonnegative remainder. Avoid branching on x to form
    // its magnitude or to restore the sign of the rounded result.
    debug_assert!((1..=64).contains(&shift));
    let q = x >> shift;
    let rem = x as u64 & (u64::MAX >> (64 - shift));
    Ok(q + increment(q as u128, rem, 1 << (shift - 1)) as i128)
}

#[cfg(not(feature = "experimental_timing"))]
fn scale_down(x: i128, shift: u32) -> Result<i128, Error> {
    let mag = x.unsigned_abs();
    let q = mag >> shift;
    let rem = mag as u64 & (u64::MAX >> (64 - shift));
    signed(q + increment(q, rem, 1 << (shift - 1)), x < 0)
}

// 128 x 128 -> 256, shifted by 64. Only the discarded low limb is
// needed for rounding. All remaining partial products are nonnegative,
// so overflow of the accumulator implies overflow of the result.
fn mul(x: i128, y: i128) -> Result<i128, Error> {
    let (a, b) = (x.unsigned_abs(), y.unsigned_abs());
    let (ah, al) = (a >> 64, a as u64 as u128);
    let (bh, bl) = (b >> 64, b as u64 as u128);
    #[cfg(feature = "experimental_timing")]
    let product = |a: u128, b: u128| timing::wide(a as u64, b as u64);
    #[cfg(not(feature = "experimental_timing"))]
    let product = |a: u128, b: u128| a * b;
    let high = product(ah, bh);
    if high >> 64 != 0 {
        return Err(Error::Overflow);
    }
    let low = product(al, bl);
    let q = ((high << 64) | (low >> 64))
        .checked_add(product(ah, bl))
        .and_then(|v| v.checked_add(product(al, bh)))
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

// Multiply by a signed Q64 fraction with |y| < 1. Decompose x into
// floor(x / 2^64) and its unsigned low word. Only the latter can
// contribute a rounding remainder. Even for i128::MIN, multiplying
// by at most (2^64 - 1) / 2^64 leaves room to round and negate.
fn mul_fraction(x: i128, y: i128) -> i128 {
    debug_assert!(y.unsigned_abs() <= u128::from(u64::MAX));
    let mag = y.unsigned_abs() as u64;
    #[cfg(not(feature = "experimental_timing"))]
    let low = u128::from(x as u64) * u128::from(mag);
    #[cfg(feature = "experimental_timing")]
    let low = timing::wide(x as u64, mag);
    #[cfg(not(feature = "experimental_timing"))]
    let q = (x >> 64) * i128::from(mag) + (low >> 64) as i128;
    #[cfg(feature = "experimental_timing")]
    let q = {
        // Reinterpret the upper word as unsigned, then subtract its
        // sign correction modulo 2^128 before adding the low carry.
        let hi = timing::wide((x >> 64) as u64, mag);
        let correction = (u128::from(mag) << 64) & ((x >> 127) as u128);
        hi.wrapping_sub(correction) as i128 + (low >> 64) as i128
    };
    // At an exact half, only an odd floor rounds up.
    let q = q + i128::from(((low as u64) | (q as u64 & 1)) > 1 << 63);
    let mask = y >> 127;
    (q ^ mask) - mask
}

#[inline(never)]
fn complex_fraction((a, b): Pair, (c, d): Pair) -> Result<Pair, Error> {
    Ok((
        mul_fraction(a, c)
            .checked_sub(mul_fraction(b, d))
            .ok_or(Error::Overflow)?,
        mul_fraction(a, d)
            .checked_add(mul_fraction(b, c))
            .ok_or(Error::Overflow)?,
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
                    (add(a, b)?, complex_fraction(sub(a, b)?, w)?)
                } else {
                    let t = complex_fraction(b, w)?;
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
