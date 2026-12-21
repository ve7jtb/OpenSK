//! Public test streams only. The original sampler retains its variable-time loop.
//! The scheduled experiment uses a distinct domain and fixed proposal count.
use super::{arithmetic::sqrt, mul, scale_down, Error, Lane};
#[cfg(not(target_arch = "arm"))]
use fn_dsa_comm::shake::SHAKE256_PRNG;
#[cfg(target_arch = "arm")]
use fn_dsa_comm::shake::SHAKE256_PRNG32 as SHAKE256_PRNG;

mod scheduled;

const ONE: i128 = 1 << 64;
const LN2: i128 = 12786308645202655660;
const INV_TWO_SIGMA0_SQ: i128 = 2782968946271683606; // sigma0 = 1.8205
const INV_SIGMA0: i128 = 10132789933375200009;

// FACCT polynomial from the binary64 emulated implementation, scaled by 2^63.
const EXP: [u64; 13] = [
    0x00000004741183A3,
    0x00000036548CFC06,
    0x0000024FDCBF140A,
    0x0000171D939DE045,
    0x0000D00CF58F6F84,
    0x000680681CF796E3,
    0x002D82D8305B0FEA,
    0x011111110E066FD0,
    0x0555555555070F00,
    0x155555555581FF00,
    0x400000000002B400,
    0x7FFFFFFFFFFF4800,
    0x8000000000000000,
];

/// Deterministic experimental stream. Only the integer base distribution
/// and random-byte source are shared with the binary64 sampler.
pub struct Sampler {
    source: crate::sampler::Sampler<SHAKE256_PRNG>,
    pub(super) n: usize,
    pub(super) scheduled: bool,
    // Sticky faults are distinct from ordinary proposal exhaustion.
    pub(super) invalid_sigma: bool,
    pub(super) overflow: bool,
    pub(super) exhausted: bool,
    min_sigma: i128,
    inv_sigma: i128,
}

impl Sampler {
    /// Degree determines the smoothing and normalization constants for every leaf.
    pub fn new(n: usize, seed: &[u8]) -> Result<Self, Error> {
        // Q64 rounding of the formulas in sampler.rs, before binary64 conversion.
        let (min_sigma, inv_sigma) = match n {
            512 => (23571871175713180315, 111301560193809557),
            1024 => (23949045063579221008, 109548670169493017),
            _ => return Err(Error::Degree),
        };
        Ok(Self {
            source: crate::sampler::Sampler::new(n.trailing_zeros(), seed),
            n,
            scheduled: false,
            invalid_sigma: false,
            overflow: false,
            exhausted: false,
            min_sigma,
            inv_sigma,
        })
    }
    /// Consume nonce bytes just as the reference signing loop does.
    pub fn next_bytes(&mut self, out: &mut [u8]) {
        self.source.next_bytes(out);
    }

    fn accept(&mut self, x: i128, scale: i128) -> Result<bool, Error> {
        if x < 0 {
            return Err(Error::InvalidSigma);
        }
        // The legacy sampler shares this binary. Use the same exact
        // reduction for its bounded exponents to avoid an implicit
        // long product when LLVM folds the subtraction loop.
        #[cfg(feature = "experimental_timing")]
        let (shift, r) = scheduled::reduce(x);
        #[cfg(not(feature = "experimental_timing"))]
        let (shift, r) = {
            let mut r = x;
            let mut shift = 0;
            // Valid proposals have small bounded exponents. Avoid wide integer division.
            while r >= LN2 {
                r -= LN2;
                shift += 1;
            }
            (shift, r)
        };
        let mut y = EXP[0] as u128;
        for &c in &EXP[1..] {
            #[cfg(not(feature = "experimental_timing"))]
            {
                y = c as u128 - ((y * r as u128) >> 64);
            }
            #[cfg(feature = "experimental_timing")]
            {
                y = c as u128 - (super::timing::wide(y as u64, r as u64) >> 64);
            }
        }
        #[cfg(not(feature = "experimental_timing"))]
        let p = (y * scale as u128) >> 64;
        #[cfg(feature = "experimental_timing")]
        let p = (super::timing::wide(y as u64, scale as u64) >> 64)
            + (y & ((scale as u128 >> 64).wrapping_neg()));
        let threshold = ((p << 1).saturating_sub(1) >> shift.min(63)) as u64;
        for t in threshold.to_be_bytes() {
            let mut b = [0];
            self.source.next_bytes(&mut b);
            if b[0] != t {
                return Ok(b[0] < t);
            }
        }
        Ok(false)
    }

    pub(super) fn sample(&mut self, mu: i128, inv: i128) -> Result<i32, Error> {
        if !(INV_SIGMA0..=ONE).contains(&inv) {
            return Err(Error::InvalidSigma);
        }
        let scale = mul(self.min_sigma, inv)?;
        if scale > ONE {
            return Err(Error::InvalidSigma);
        }
        let dss = scale_down(mul(inv, inv)?, 1)?;
        let floor = mu >> 64;
        let frac = mu & (ONE - 1);
        for _ in 0..256 {
            let (z0, b) = self.source.gaussian0();
            let z = b + (2 * b - 1) * z0;
            let delta = (i128::from(z) << 64) - frac;
            #[cfg(not(feature = "experimental_timing"))]
            let x = mul(mul(delta, delta)?, dss)? - i128::from(z0 * z0) * INV_TWO_SIGMA0_SQ;
            #[cfg(feature = "experimental_timing")]
            let x = mul(mul(delta, delta)?, dss)?
                - super::timing::wide((z0 * z0) as u64, INV_TWO_SIGMA0_SQ as u64) as i128;
            if self.accept(x, scale)? {
                return i32::try_from(floor + i128::from(z)).map_err(|_| Error::Overflow);
            }
        }
        Err(Error::RetryLimit)
    }

    pub(super) fn pair<T: Lane>(&mut self, t: &mut [T], pivot: impl Lane) -> Result<(), Error> {
        let inv = mul(sqrt(pivot.raw())?, self.inv_sigma)?;
        for x in t {
            let v = if self.scheduled {
                self.scheduled_sample(x.raw(), inv)?
            } else {
                self.sample(x.raw(), inv)?
            };
            *x = T::store(i128::from(v) << 64)?;
        }
        Ok(())
    }
}

impl Sampler {
    /// Minimum scratch in scalar elements, excluding targets and Gram polynomials.
    pub fn scratch_len(&self) -> usize {
        2 * self.n - 4
    }
}
