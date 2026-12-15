//! Fixed-work proposal selection for public fixtures. A different byte
//! schedule requires its own domain. Never reuse the legacy nonce stream.
use super::*;
const PROPOSALS: usize = 64;
const BATCH: usize = 8;

// Compute the high limb of a 64x64 product, ties to even. The integer
// cross terms are included before rounding to preserve the low parity bit.
fn product(a: u128, b: u64) -> u128 {
    let p = u128::from(a as u64) * u128::from(b);
    let q = (a >> 64) * u128::from(b) + (p >> 64);
    let r = p as u64;
    q + u128::from((r > (1 << 63)) | ((r == (1 << 63)) & (q & 1 != 0)))
}

// Expand (z - frac)^2 in Q64. The correction to frac_sq is
// an even integer in these units, preserving ties-to-even rounding.
// For -18 <= z <= 19 the full result fits in 73 bits.
fn square(z: i32, frac: i128, frac_sq: i128) -> u128 {
    ((i128::from(z * z) << 64) - i128::from(2 * z) * frac + frac_sq) as u128
}

// 0 <= x <= 19²/2 in Q64.64, hence x < 2^72. Truncating the
// reciprocal gives an underestimate by less than 2^-24 before flooring.
// The product fits in 105 bits and at most one correction is needed.
fn reduce(x: i128) -> (u32, u64) {
    const RECIP: i128 = (1 << 96) / LN2;
    let q = (x * RECIP) >> 96;
    let r = x - q * LN2;
    let carry = i128::from(r >= LN2);
    ((q + carry) as u32, (r - (LN2 & -carry)) as u64)
}

// Evaluate independent Horner chains side by side without changing
// rounding, byte consumption or the order of first-success selection.
#[inline(never)]
fn thresholds(r: &[u64; BATCH], shifts: &[u8; BATCH], scale: i128) -> [u64; BATCH] {
    let mut y = [EXP[0]; BATCH];
    for &c in &EXP[1..] {
        for j in 0..BATCH {
            y[j] = c - ((u128::from(y[j]) * u128::from(r[j])) >> 64) as u64;
        }
    }
    core::array::from_fn(|j| {
        let p = (u128::from(y[j]) * scale as u128) >> 64;
        let mut value = (p << 1).saturating_sub(1) as u64;
        let shift = u32::from(shifts[j]);
        for bit in 0..6 {
            let mask = 0u64.wrapping_sub(u64::from((shift >> bit) & 1));
            value ^= mask & (value ^ (value >> (1 << bit)));
        }
        value
    })
}

#[cfg(test)]
fn threshold(x: i128, scale: i128) -> u64 {
    let (s, r) = reduce(x);
    thresholds(&[r; BATCH], &[s.min(63) as u8; BATCH], scale)[0]
}

// Combine the same 31+24+24 bit cutoffs once at compile time.
// A wrapped difference has its top bit set exactly on borrow.
const CUTOFFS: [u128; 18] = {
    let mut a = [0; crate::sampler::GAUSS0.len()];
    let mut i = 0;
    while i < a.len() {
        let [h, m, l] = crate::sampler::GAUSS0[i];
        a[i] = ((h as u128) << 48) | ((m as u128) << 24) | l as u128;
        i += 1;
    }
    a
};

fn proposal(bytes: &[u8; 18]) -> (i32, i32) {
    let lo = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let hi = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    let v = (u128::from(hi) << 63) | u128::from(lo >> 1);
    let mut base = 0;
    for &cut in &CUTOFFS {
        base += (v.wrapping_sub(cut) >> 127) as i32;
    }
    (base, (lo & 1) as i32)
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
        let frac_sq = product(frac as u128, frac as u64) as i128;
        let mut chosen = 0i32;
        let mut found = 0i32;
        const _: () = assert!(PROPOSALS % BATCH == 0);
        for _ in 0..PROPOSALS / BATCH {
            let mut block = [[0u8; 18]; BATCH];
            self.next_bytes(block.as_flattened_mut());
            let mut rs = [0; BATCH];
            let mut shifts = [0; BATCH];
            let mut zs = [0; BATCH];
            for (j, bytes) in block.iter().enumerate() {
                let (base, b) = proposal(bytes);
                let z = b + (2 * b - 1) * base;
                let x = product(square(z, frac, frac_sq), dss) as i128
                    - i128::from(base * base) * INV_TWO_SIGMA0_SQ;
                // Reject the whole candidate on any invalid exponent. Continue
                // drawing to preserve the schedule even after the first success.
                self.exhausted |= x < 0;
                let (s, r) = reduce(x.max(0));
                shifts[j] = s.min(63) as u8;
                rs[j] = r;
                // Table support is -18..=19. Keep draws in the original block.
                zs[j] = z as i8;
            }
            let limits = thresholds(&rs, &shifts, scale);
            for j in 0..BATCH {
                let draw = u64::from_be_bytes(block[j][10..].try_into().unwrap());
                let accept = -i32::from(draw < limits[j]);
                chosen |= i32::from(zs[j]) & accept & !found;
                found |= accept;
            }
        }
        self.exhausted |= found == 0;
        i32::try_from((mu >> 64) + i128::from(chosen)).map_err(|_| Error::Overflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expanded_square_matches_wide_multiply() {
        for frac in [0, 1, 1 << 31, ONE / 2 - 1, ONE / 2, ONE / 2 + 1, ONE - 1] {
            let frac_sq = product(frac as u128, frac as u64) as i128;
            for z in -18..=19 {
                let delta = (i128::from(z) << 64) - frac;
                assert_eq!(square(z, frac, frac_sq), mul(delta, delta).unwrap() as u128);
            }
        }
    }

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
                let mut rs = [0; BATCH];
                let mut shifts = [0; BATCH];
                let mut cutoffs = [0; BATCH];
                for k in 0..PROPOSALS {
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
                    let lane = k % BATCH;
                    let (s, reduced) = reduce(x);
                    rs[lane] = reduced;
                    shifts[lane] = s.min(63) as u8;
                    cutoffs[lane] = cutoff;
                    if lane == BATCH - 1 {
                        assert_eq!(thresholds(&rs, &shifts, scale), cutoffs);
                    }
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
    fn reduction_and_table_boundaries() {
        for k in 0..=260 {
            for x in [k * LN2, k * LN2 + 1, (k + 1) * LN2 - 1] {
                assert_eq!(reduce(x), (k as u32, (x % LN2) as u64));
            }
        }
        for (i, &cut) in CUTOFFS.iter().enumerate() {
            for v in [cut - 1, cut] {
                for b in 0..=1 {
                    let mut bytes = [0; 18];
                    bytes[..16].copy_from_slice(&(2 * v + b).to_le_bytes());
                    assert_eq!(proposal(&bytes), (i as i32 + i32::from(v < cut), b as i32));
                }
            }
        }
    }

    #[test]
    fn saturated_threshold() {
        for shift in [0, 1, 62, 63, 64, 127, 255, 260] {
            let expected = u64::MAX >> shift.min(63);
            assert_eq!(threshold(shift as i128 * LN2, ONE), expected);
        }
    }

    // Same deterministic scalar workload across implementations. Each
    // measurement includes the SHAKE stream and 64 proposals per scalar.
    #[test]
    #[ignore = "manual Gaussian benchmark, use release and one test thread"]
    fn prepared_gaussian() {
        extern crate std;
        use std::{hint::black_box, time::Instant};
        for n in [512, 1024] {
            let mut s = Sampler::scheduled(n, &[42; 40], 0).unwrap();
            let mut times = [0u128; 27];
            for run in 0..=times.len() {
                let start = Instant::now();
                for j in 0..2 * n {
                    let mu = (j as i128 - n as i128) * (ONE + 0x61c8864680b583eb);
                    let inv = INV_SIGMA0 + (((j & 255) as i128) << 53);
                    black_box(s.scheduled_sample(black_box(mu), black_box(inv)).unwrap());
                }
                let ns = start.elapsed().as_nanos();
                if run > 0 {
                    times[run - 1] = ns;
                }
            }
            assert!(!s.exhausted);
            times.sort_unstable();
            std::println!(
                "n={n} gaussian median_ns={} p95_ns={} count=27",
                times[13] / (2 * n as u128),
                times[25] / (2 * n as u128)
            );
        }
    }
}
