//! Fixed-work proposal selection for public fixtures. A different byte
//! schedule requires its own domain. Never reuse the legacy nonce stream.
use super::*;
const PROPOSALS: usize = 64;

// Compute the high limb of a 64x64 product, ties to even. The integer
// cross terms are included before rounding to preserve the low parity bit.
fn product(a: u128, b: u64) -> u128 {
    let p = u128::from(a as u64) * u128::from(b);
    let q = (a >> 64) * u128::from(b) + (p >> 64);
    let r = p as u64;
    q + u128::from((r > (1 << 63)) | ((r == (1 << 63)) & (q & 1 != 0)))
}

// The table has 18 rows, so |delta| <= 19. Its square, including the
// integer part, fits in Q64.64. Only the low limb product loses precision.
fn square(delta: i128) -> u128 {
    let x = delta.unsigned_abs();
    let h = x >> 64;
    let l = x as u64;
    (h * h << 64) + 2 * h * u128::from(l) + product(u128::from(l), l)
}

// x is nonnegative and <= 19²/2 for a valid proposal. Nine public binary
// steps cover the entire quotient. The six fixed shifts avoid a variable
// 64-bit shift count on 32-bit devices.
#[inline(never)]
fn threshold(x: i128, scale: i128) -> u64 {
    let mut r = x;
    let mut shift = 0u32;
    for bit in (0..9).rev() {
        let v = LN2 << bit;
        let take = i128::from(r >= v);
        r -= v & -take;
        shift |= (take as u32) << bit;
    }
    let mut y = EXP[0] as u128;
    for &c in &EXP[1..] {
        y = c as u128 - ((y * r as u128) >> 64);
    }
    let p = (y * scale as u128) >> 64;
    let mut value = (p << 1).saturating_sub(1) as u64;
    shift = shift.min(63);
    for bit in 0..6 {
        let mask = 0u64.wrapping_sub(u64::from((shift >> bit) & 1));
        value ^= mask & (value ^ (value >> (1 << bit)));
    }
    value
}

impl Sampler {
    #[inline(never)]
    pub(in crate::fixed) fn scheduled(
        n: usize,
        seed: &[u8; 40],
        counter: u8,
    ) -> Result<Self, Error> {
        let mut input = zeroize::Zeroizing::new([0u8; 49]);
        input[..8].copy_from_slice(b"FXGS-v01");
        input[8..48].copy_from_slice(seed);
        input[48] = counter;
        let mut s = Self::new(n, &input[..])?;
        s.scheduled = true;
        Ok(s)
    }

    #[inline(never)]
    pub(super) fn scheduled_sample(&mut self, mu: i128, inv: i128) -> Result<i32, Error> {
        if !(INV_SIGMA0..ONE).contains(&inv) {
            return Err(Error::InvalidSigma);
        }
        // min_sigma > 1, so inv == 1 cannot pass the scale check.
        // Positive, bounded operands allow the same straight-line product
        // as the proposal loop without generic signed overflow handling.
        let scale = product(self.min_sigma as u128, inv as u64) as i128;
        if scale > ONE {
            return Err(Error::InvalidSigma);
        }
        let q = product(inv as u128, inv as u64);
        let dss = ((q >> 1) + ((q >> 1) & q & 1)) as u64;
        fn_dsa_comm::progress();
        let frac = mu & (ONE - 1);
        let mut chosen = 0i32;
        let mut found = 0i32;
        for _ in 0..PROPOSALS {
            let (base, b) = self.source.gaussian0();
            let z = b + (2 * b - 1) * base;
            let delta = (i128::from(z) << 64) - frac;
            let x =
                product(square(delta), dss) as i128 - i128::from(base * base) * INV_TWO_SIGMA0_SQ;
            // Reject the whole candidate on any invalid exponent. Continue
            // drawing to preserve the schedule even after the first success.
            self.exhausted |= x < 0;
            let limit = threshold(x.max(0), scale);
            let mut bytes = [0; 8];
            self.next_bytes(&mut bytes);
            let accept = -i32::from(u64::from_be_bytes(bytes) < limit);
            chosen |= z & accept & !found;
            found |= accept;
        }
        self.exhausted |= found == 0;
        i32::try_from((mu >> 64) + i128::from(chosen)).map_err(|_| Error::Overflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scheduled_draws_match_scalar_oracle() {
        for n in [512, 1024] {
            let mut actual = Sampler::scheduled(n, &[7; 40], 0).unwrap();
            let mut slow = Sampler::scheduled(n, &[7; 40], 0).unwrap();
            let mut count = Sampler::scheduled(n, &[7; 40], 0).unwrap();
            for j in 0..128i128 {
                let mu = (j - 64) * ONE + ((j * ONE) / 127);
                let inv = INV_SIGMA0 + (j << 53);
                let scale = mul(slow.min_sigma, inv).unwrap();
                let dss = scale_down(mul(inv, inv).unwrap(), 1).unwrap();
                let mut expected = None;
                for _ in 0..PROPOSALS {
                    let (base, b) = slow.source.gaussian0();
                    let z = b + (2 * b - 1) * base;
                    let delta = (i128::from(z) << 64) - (mu & (ONE - 1));
                    let x = mul(mul(delta, delta).unwrap(), dss).unwrap()
                        - i128::from(base * base) * INV_TWO_SIGMA0_SQ;
                    let shift = (x / LN2).min(63);
                    let r = x % LN2;
                    let mut y = EXP[0] as u128;
                    for &c in &EXP[1..] {
                        y = c as u128 - ((y * r as u128) >> 64);
                    }
                    let p = y * scale as u128 >> 64;
                    let cutoff = ((2 * p).saturating_sub(1) >> shift) as u64;
                    assert_eq!(threshold(x, scale), cutoff);
                    let mut bytes = [0; 8];
                    slow.next_bytes(&mut bytes);
                    if u64::from_be_bytes(bytes) < cutoff && expected.is_none() {
                        expected = Some((mu >> 64) as i32 + z);
                    }
                }
                assert_eq!(actual.scheduled_sample(mu, inv), Ok(expected.unwrap()));
                count.next_bytes(&mut [0; 18 * PROPOSALS]);
            }
            assert!(!actual.exhausted);
            let mut tails = [[0; 32]; 3];
            for (s, d) in [&mut actual, &mut slow, &mut count]
                .into_iter()
                .zip(tails.iter_mut())
            {
                s.next_bytes(d);
            }
            assert_eq!(tails[0], tails[1]);
            assert_eq!(tails[0], tails[2]);
        }
    }

    #[test]
    fn saturated_threshold() {
        for shift in [0, 1, 62, 63, 64, 127, 255, 260] {
            let expected = u64::MAX >> shift.min(63);
            assert_eq!(threshold(shift as i128 * LN2, ONE), expected);
        }
    }
}
