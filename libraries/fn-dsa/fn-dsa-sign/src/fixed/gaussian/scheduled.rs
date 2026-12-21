//! Fixed-work proposal selection for public fixtures. A different byte
//! schedule requires its own domain. Never reuse the legacy nonce stream.
use super::*;
#[cfg(feature = "experimental_timing")]
use crate::fixed::timing::{high, wide};
#[cfg(not(feature = "experimental_timing"))]
#[inline(always)]
fn high(a: u64, b: u64) -> u64 {
    (wide(a, b) >> 64) as u64
}
#[cfg(not(feature = "experimental_timing"))]
#[inline(always)]
fn wide(a: u64, b: u64) -> u128 {
    u128::from(a) * u128::from(b)
}
#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    target_endian = "little",
    target_feature = "thumb2",
    target_feature = "mclass"
))]
mod thumb2;
const PROPOSALS: usize = 64;
// Keep one Horner chain live on microcontrollers.
const WIDE: bool = cfg!(any(target_arch = "aarch64", target_arch = "x86_64"));
// Four 288-byte reads on Arm retain the exact 64-proposal stream.
const BATCH: usize = if WIDE {
    8
} else if cfg!(target_arch = "arm") {
    16
} else {
    4
};

#[cfg(all(
    not(feature = "experimental_timing"),
    target_arch = "arm",
    target_os = "none",
    target_endian = "little",
    target_feature = "thumb2",
    target_feature = "mclass"
))]
use thumb2::product;

// Round a*b / 2^64 to nearest, ties to even. The widest left
// operand is a squared distance of at most 19^2 in Q64, so a single
// u32 holds its integer part. Include it before testing parity.
#[cfg(not(all(
    not(feature = "experimental_timing"),
    target_arch = "arm",
    target_os = "none",
    target_endian = "little",
    target_feature = "thumb2",
    target_feature = "mclass"
)))]
fn product(a: u128, b: u64) -> u128 {
    rounded::<false>(a, b)
}
#[inline(always)]
fn rounded<const SMALL: bool>(a: u128, b: u64) -> u128 {
    debug_assert!(a >> 96 == 0);
    let p = wide(a as u64, b);
    #[cfg(not(feature = "experimental_timing"))]
    let q = wide((a >> 64) as u64, b) + (p >> 64);
    #[cfg(feature = "experimental_timing")]
    let q = if SMALL {
        debug_assert!(a >> 80 == 0);
        crate::fixed::timing::inline_half((a >> 64) as u16, b)
    } else {
        crate::fixed::timing::narrow((a >> 64) as u32, b)
    } + (p >> 64);
    let r = p as u64;
    // Setting the bottom bit can only change the comparison at a tie.
    q + u128::from((r | (q as u64 & 1)) > (1 << 63))
}

// Expand (z - frac)^2 in Q64. The correction to frac_sq is
// an even integer in these units, preserving ties-to-even rounding.
// For -18 <= z <= 19 the full result fits in 73 bits.
fn square(z: i32, frac: i128, frac_sq: i128) -> u128 {
    #[cfg(feature = "experimental_timing")]
    {
        crate::fixed::timing::half_square(z, frac as u64, frac_sq as u64)
    }
    #[cfg(not(feature = "experimental_timing"))]
    {
        let cross = i128::from(2 * z) * frac;
        ((i128::from(z * z) << 64) - cross + frac_sq) as u128
    }
}

// x < 2^72 in Q64, so its top 24 bits and this 25-bit reciprocal
// multiply in one u64. Dropping the low 48 bits costs < 2^-15 in
// the quotient, and flooring the reciprocal costs < 2^-16. The
// estimate is never high and needs at most one exact correction.
pub(super) fn reduce(x: i128) -> (u32, u64) {
    const RECIP: u64 = ((1i128 << 88) / LN2) as u64;
    debug_assert!((0..1i128 << 72).contains(&x));
    #[cfg(not(feature = "experimental_timing"))]
    let q = (u64::from((x >> 48) as u32) * RECIP) >> 40;
    #[cfg(feature = "experimental_timing")]
    let q = crate::fixed::timing::word((x >> 48) as u32, RECIP as u32) >> 40;
    // The two errors above sum to less than 2^-14 before flooring.
    // Thus 0 <= x - q*LN2 < (1 + 2^-14)*LN2 < 2^64. Computing
    // modulo 2^64 recovers the entire remainder even when q is low.
    const { assert!(LN2 * ((1 << 14) + 1) < (1i128 << 78)) };
    #[cfg(not(feature = "experimental_timing"))]
    let multiple = q.wrapping_mul(LN2 as u64);
    #[cfg(feature = "experimental_timing")]
    let multiple = {
        // q < 370. Only the low 64 product bits enter the subtraction.
        let a = q as u32;
        let p = a * (LN2 as u16 as u32);
        let t = a * ((LN2 >> 16) as u16 as u32) + (p >> 16);
        let hi = a.wrapping_mul((LN2 >> 32) as u32).wrapping_add(t >> 16);
        u64::from((p & 65535) | (t << 16)) | (u64::from(hi) << 32)
    };
    let r = (x as u64).wrapping_sub(multiple);
    let carry = u64::from(r >= LN2 as u64);
    (
        (q + carry) as u32,
        r.wrapping_sub(LN2 as u64 & carry.wrapping_neg()),
    )
}

// Right shift by 0..63 without a branch at the word boundary.
fn shift_words(value: u64, shift: u32) -> u64 {
    #[cfg(all(
        feature = "experimental_timing",
        target_arch = "arm",
        target_feature = "thumb2"
    ))]
    {
        let (lo, hi): (u32, u32);
        // SAFETY: register-only shifts. Thumb-2 uses the low byte of
        // the count and zeroes the result for counts >= 32. At k=32
        // both cross-word contributions equal h and OR to h.
        unsafe {
            core::arch::asm!(
                "rsb {t}, {k}, #32",
                "lsl {x}, {h}, {t}",
                "sub {t}, {k}, #32",
                "lsr {t}, {h}, {t}",
                "orr {x}, {x}, {t}",
                "lsr {l}, {l}, {k}",
                "orr {l}, {l}, {x}",
                "lsr {h}, {h}, {k}",
                t = out(reg) _,
                x = out(reg) _,
                k = in(reg) shift,
                l = inout(reg) value as u32 => lo,
                h = inout(reg) (value >> 32) as u32 => hi,
                options(pure, nomem, nostack)
            );
        }
        u64::from(lo) | (u64::from(hi) << 32)
    }
    #[cfg(not(all(
        feature = "experimental_timing",
        target_arch = "arm",
        target_feature = "thumb2"
    )))]
    {
        let half = 0u32.wrapping_sub(shift >> 5);
        let h = (value >> 32) as u32;
        let l = value as u32;
        let a = (l & !half) | (h & half);
        let b = h & !half;
        let k = shift & 31;
        let lower = (a >> k) | ((b << 1) << (31 - k));
        u64::from(lower) | (u64::from(b >> k) << 32)
    }
}

// Materializing each 64-bit constant as immediate halves costs extra
// instructions on Thumb-2. Encourage sequential loads for public tables.
// This hint is only for code generation.
#[inline(always)]
fn table<const NATIVE: bool, T>(data: &T) -> &T {
    if !NATIVE && cfg!(target_feature = "thumb2") {
        core::hint::black_box(data)
    } else {
        data
    }
}

#[inline(always)]
fn polynomial<const N: usize, const NATIVE: bool>(r: &[u64; N]) -> [u64; N] {
    let mut y = [EXP[0]; N];
    #[cfg(all(
        feature = "experimental_timing",
        target_arch = "arm",
        target_os = "none",
        target_feature = "thumb2",
        target_feature = "mclass",
        target_endian = "little"
    ))]
    if !NATIVE && N == 1 {
        y[0] = thumb2::short_polynomial(r[0]);
        return y;
    }
    for &c in &table::<NATIVE, _>(&EXP)[1..] {
        for j in 0..N {
            y[j] = c - high(y[j], r[j]);
        }
    }
    y
}

// Overwrite remainders with cutoffs after their last use. On 32-bit
// targets, smaller groups keep fewer 64-bit products live at once.
#[cfg_attr(target_feature = "thumb2", inline(always))]
#[cfg_attr(not(target_feature = "thumb2"), inline(never))]
fn evaluate<const N: usize, const NATIVE: bool>(r: &mut [u64; N], shifts: &[u8; N], scale: i128) {
    #[cfg(all(
        target_arch = "arm",
        target_os = "none",
        target_endian = "little",
        target_feature = "thumb2",
        target_feature = "mclass"
    ))]
    if !cfg!(feature = "experimental_timing") && !NATIVE && N == 1 {
        r[0] = thumb2::cutoff(r[0], scale, shifts[0]);
        return;
    }
    let y = polynomial::<N, NATIVE>(r);
    for j in 0..N {
        // y <= 2^63 and scale <= 2^64. This computes max(2p - 1, 0)
        // in a single limb, including both p == 0 and p == 2^63.
        #[cfg(not(feature = "experimental_timing"))]
        let p = ((u128::from(y[j]) * scale as u128) >> 64) as u64;
        #[cfg(feature = "experimental_timing")]
        // The scale may equal exactly 2^64. Include its extra bit.
        let p = high(y[j], scale as u64) + (y[j] & 0u64.wrapping_sub((scale >> 64) as u64));
        let mut value = p + p.saturating_sub(1);
        let shift = u32::from(shifts[j]);
        if NATIVE {
            value >>= shift;
        } else if cfg!(any(test, target_feature = "thumb2")) {
            value = shift_words(value, shift);
        } else {
            for bit in 0..6 {
                let mask = 0u64.wrapping_sub(u64::from((shift >> bit) & 1));
                value ^= mask & (value ^ (value >> (1 << bit)));
            }
        }
        r[j] = value;
    }
}

#[cfg(test)]
fn threshold(x: i128, scale: i128) -> u64 {
    let (s, r) = reduce(x);
    let mut rs = [r; BATCH];
    evaluate::<BATCH, WIDE>(&mut rs, &[s.min(63) as u8; BATCH], scale);
    rs[0]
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

fn proposal<const NATIVE: bool>(bytes: &[u8; 18], cuts: &[u128; 18]) -> (i32, i32) {
    let lo = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let hi = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    let v = (u128::from(hi) << 63) | u128::from(lo >> 1);
    #[cfg(all(
        target_arch = "arm",
        target_os = "none",
        target_endian = "little",
        target_feature = "thumb2",
        target_feature = "mclass"
    ))]
    if !NATIVE {
        return (thumb2::count(v), (lo & 1) as i32);
    }
    let mut base = 0;
    // The last eleven cutoffs fit in one limb. Scan all of them
    // every time and mask their sum once if the high limb is nonzero.
    const SPLIT: usize = 7;
    const _: () = assert!(CUTOFFS[SPLIT] <= u64::MAX as u128);
    let top = (v >> 64) as u32;
    for &cut in &cuts[..SPLIT] {
        if NATIVE {
            base += (v.wrapping_sub(cut) >> 127) as i32;
        } else {
            // Both high limbs fit 15 bits. Propagate the low-limb borrow
            // into one word, whose sign bit then gives the full borrow.
            let borrow = u32::from((v as u64) < cut as u64);
            let diff = top.wrapping_sub((cut >> 64) as u32).wrapping_sub(borrow);
            base += (diff >> 31) as i32;
        }
    }
    let mut tail = 0;
    for &cut in &cuts[SPLIT..] {
        tail += i32::from((v as u64) < cut as u64);
    }
    base += tail & -i32::from(top == 0);
    (base, (lo & 1) as i32)
}

// On Thumb-2 propagate the unsigned borrow directly into a mask.
// No conditional moves or candidate-dependent memory addresses.
#[inline(always)]
fn acceptance_mask(draw: u64, limit: u64) -> i32 {
    #[cfg(all(
        feature = "experimental_timing",
        target_arch = "arm",
        target_feature = "thumb2"
    ))]
    {
        let mask: i32;
        // SAFETY: register-only subtraction, clobbering flags and one scratch.
        unsafe {
            core::arch::asm!(
                "cmp {dl}, {ll}",
                "sbcs {m}, {dh}, {lh}",
                "sbc {m}, {m}, {m}",
                dl=in(reg) draw as u32, dh=in(reg) (draw>>32) as u32,
                ll=in(reg) limit as u32, lh=in(reg) (limit>>32) as u32,
                m=lateout(reg) mask,
                options(nomem, nostack, pure)
            );
        }
        mask
    }
    #[cfg(not(all(
        feature = "experimental_timing",
        target_arch = "arm",
        target_feature = "thumb2"
    )))]
    {
        -i32::from(draw < limit)
    }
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

    #[inline(always)]
    pub(super) fn scheduled_sample(&mut self, mu: i128, inv: i128) -> Result<i32, Error> {
        self.draw::<BATCH, WIDE>(mu, inv)
    }

    #[inline(never)]
    fn draw<const N: usize, const NATIVE: bool>(
        &mut self,
        mu: i128,
        inv: i128,
    ) -> Result<i32, Error> {
        // Reject invalid widths after the complete signing schedule.
        // Use a valid dummy width before narrowing and squaring. The
        // upper endpoints are the last inv rounding min_sigma*inv to
        // at most ONE, independently checked by the boundary test.
        let last = if self.n == 512 {
            14435950560918633889i128
        } else {
            14208598548191246714i128
        };
        let bad = (inv < INV_SIGMA0) | (inv > last);
        self.invalid_sigma |= bad;
        self.exhausted |= bad;
        let mask = core::hint::black_box(0u64.wrapping_sub(bad as u64));
        let inv = (inv as u64) ^ (mask & ((inv as u64) ^ INV_SIGMA0 as u64));
        let scale = product(self.min_sigma as u128, inv) as i128;
        let q = product(inv as u128, inv);
        let dss = ((q >> 1) + ((q >> 1) & q & 1)) as u64;
        fn_dsa_comm::progress();
        let frac = mu & (ONE - 1);
        let frac_sq = product(frac as u128, frac as u64) as i128;
        let mut chosen = 0i32;
        let mut found = 0i32;
        const { assert!(PROPOSALS % N == 0) };
        let cuts = table::<NATIVE, _>(&CUTOFFS);
        // next_bytes overwrites the entire block on every iteration.
        #[repr(align(4))]
        struct Aligned<const M: usize>([[u8; 18]; M]);
        let block = &mut Aligned([[0u8; 18]; N]).0;
        for _ in 0..PROPOSALS / N {
            self.next_bytes(block.as_flattened_mut());
            let mut rs = [0; N];
            let mut shifts = [0; N];
            let mut zs = [0; N];
            for (j, bytes) in block.iter().enumerate() {
                let (base, b) = proposal::<NATIVE>(bytes, cuts);
                let z = b + (2 * b - 1) * base;
                // base counts 18 comparisons. Its square is nonnegative
                // and at most 324, so the correction fits a 16x64 product.
                let base_sq = (base * base) as u32;
                #[cfg(not(feature = "experimental_timing"))]
                let correction = wide(u64::from(base_sq), INV_TWO_SIGMA0_SQ as u64);
                #[cfg(feature = "experimental_timing")]
                let correction =
                    crate::fixed::timing::inline_half(base_sq as u16, INV_TWO_SIGMA0_SQ as u64);
                #[cfg(feature = "experimental_timing")]
                let distance = rounded::<true>(square(z, frac, frac_sq), dss);
                #[cfg(not(feature = "experimental_timing"))]
                let distance = product(square(z, frac, frac_sq), dss);
                let x = distance as i128 - correction as i128;
                // Reject the whole candidate on any invalid exponent. Continue
                // drawing to preserve the schedule even after the first success.
                self.exhausted |= x < 0;
                let (s, r) = reduce(x.max(0));
                let shift = s.min(63) as u8;
                if NATIVE {
                    shifts[j] = shift;
                    rs[j] = r;
                    zs[j] = z as i8;
                } else {
                    // Retain batched byte reads, but keep only a single
                    // Horner chain live on the microcontroller.
                    let mut limit = [r];
                    evaluate::<1, false>(&mut limit, &[shift], scale);
                    let draw = u64::from_be_bytes(bytes[10..].try_into().unwrap());
                    let accept = acceptance_mask(draw, limit[0]);
                    chosen |= z & accept & !found;
                    found |= accept;
                }
            }
            if NATIVE {
                evaluate::<N, true>(&mut rs, &shifts, scale);
                for j in 0..N {
                    let draw = u64::from_be_bytes(block[j][10..].try_into().unwrap());
                    let accept = -i32::from(draw < rs[j]);
                    chosen |= i32::from(zs[j]) & accept & !found;
                    found |= accept;
                }
            }
        }
        self.exhausted |= found == 0;
        let sample = (mu >> 64) + i128::from(chosen);
        let bad = sample != i128::from(sample as i32);
        self.overflow |= bad;
        self.exhausted |= bad;
        Ok((sample as i32) & !(-i32::from(bad)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_width_consumes_full_schedule() {
        for n in [512, 1024] {
            let mut reference = Sampler::scheduled(n, &[1; 40], 0).unwrap();
            let last = (u128::MAX / reference.min_sigma as u128) as i128;
            let last = last + i128::from(mul(reference.min_sigma, last + 1).unwrap() <= ONE);
            reference.next_bytes(&mut [0; 64 * 18]);
            let mut expected = [0; 32];
            reference.next_bytes(&mut expected);
            for inv in [
                i128::MIN,
                INV_SIGMA0 - 1,
                INV_SIGMA0,
                last,
                last + 1,
                ONE,
                i128::MAX,
            ] {
                let mut s = Sampler::scheduled(n, &[1; 40], 0).unwrap();
                s.scheduled_sample(0, inv).unwrap();
                assert_eq!(s.invalid_sigma, !(INV_SIGMA0..=last).contains(&inv));
                assert_eq!(s.exhausted, s.invalid_sigma);
                let mut tail = [0; 32];
                s.next_bytes(&mut tail);
                assert_eq!(tail, expected);
            }
        }
    }

    #[test]
    #[ignore = "paired host timing screen, run alone in release"]
    fn paired_width_timing() {
        extern crate std;
        use std::{hint::black_box, time::Instant};
        for n in [512, 1024] {
            let mut s = Sampler::scheduled(n, &[83; 40], 0).unwrap();
            let mut state = 0x91234657u32;
            let (mut mean, mut m2) = (0f64, 0f64);
            for i in 0..101000 {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let mut ns = [0.; 2];
                for j in 0..2 {
                    let class = j ^ (state as usize & 1);
                    let width = black_box([INV_SIGMA0, 11 * ONE / 16][class]);
                    let now = Instant::now();
                    let v = s.draw::<16, false>(black_box(0), width).unwrap();
                    black_box(v);
                    ns[class] = now.elapsed().as_nanos() as f64;
                }
                if i >= 1000 {
                    let d = ns[0] - ns[1];
                    let delta = d - mean;
                    mean += delta / (i - 999) as f64;
                    m2 += delta * (d - mean);
                }
            }
            assert!(!s.exhausted);
            std::println!(
                "n={n} pairs=100000 mean_ns={mean:.2} paired_t={:.3}",
                mean / (m2 / 99999. / 100000.).sqrt()
            );
        }
    }

    #[test]
    #[ignore = "held-out minimum-width parameter screen, run in release"]
    fn held_out_histograms() {
        extern crate std;
        for n in [512, 1024] {
            let mut bins = [0u32; 38];
            for batch in 0..16u8 {
                let mut seed = [0xacu8; 40];
                seed[..2].copy_from_slice(&(n as u16).to_le_bytes());
                seed[2] = batch;
                let mut s = Sampler::scheduled(n, &seed, 0).unwrap();
                for _ in 0..100000 {
                    let value = s.draw::<16, false>(0, INV_SIGMA0).unwrap();
                    bins[(value + 18) as usize] += 1;
                }
                assert!(!s.exhausted);
            }
            std::println!("bins {n} 0 {INV_SIGMA0} {bins:?}");
        }
    }

    #[test]
    fn compact_threshold_boundaries() {
        for shift in 0..64 {
            for x in [
                0,
                1,
                u64::MAX,
                1 << 31,
                1 << 32,
                1 << 63,
                0x0123_4567_89ab_cdef,
            ] {
                assert_eq!(shift_words(x, shift), x >> shift);
            }
            for scale in [0, 1, ONE / 2, ONE - 1, ONE] {
                let mut rs = [0];
                evaluate::<1, false>(&mut rs, &[shift as u8], scale);
                // With zero remainder, the final coefficient is 2^63.
                let expected = (2 * (scale as u128 >> 1)).saturating_sub(1);
                assert_eq!(rs[0], (expected >> shift) as u64);
            }
        }
    }

    #[test]
    fn product_halfway_cases() {
        // Exercise even and odd quotients, including high cross terms.
        for high in [0, 1, 2, 323, 361, u128::from(u32::MAX)] {
            for lo in [1, 3, 5, 1 << 63, u64::MAX] {
                for b in [1, 3, (1u64 << 63) - 1, 1 << 63, (1 << 63) + 1] {
                    let p = u128::from(lo) * u128::from(b);
                    let q = high * u128::from(b) + (p >> 64);
                    let rem = p as u64;
                    let expected =
                        q + u128::from(rem > (1 << 63) || (rem == (1 << 63) && q & 1 != 0));
                    assert_eq!(product((high << 64) | u128::from(lo), b), expected);
                    if high <= 361 {
                        assert_eq!(rounded::<true>((high << 64) | u128::from(lo), b), expected);
                    }
                }
            }
        }
    }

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
            let mut narrow = Sampler::scheduled(n, &[7; 40], 0).unwrap();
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
                        let mut compact = rs;
                        for (a, b) in compact.iter_mut().zip(&shifts) {
                            evaluate::<1, false>(
                                core::array::from_mut(a),
                                core::array::from_ref(b),
                                scale,
                            );
                        }
                        assert_eq!(compact, cutoffs);
                        evaluate::<BATCH, WIDE>(&mut rs, &shifts, scale);
                        assert_eq!(rs, cutoffs);
                    }
                    let mut bytes = [0; 8];
                    slow.next_bytes(&mut bytes);
                    if u64::from_be_bytes(bytes) < cutoff && expected.is_none() {
                        expected = Some((mu >> 64) as i32 + z);
                    }
                }
                assert_eq!(actual.scheduled_sample(mu, inv), Ok(expected.unwrap()));
                assert_eq!(
                    narrow.draw::<4, false>(mu, inv),
                    expected.ok_or(Error::RetryLimit)
                );
                count.next_bytes(&mut [0; 18 * PROPOSALS]);
            }
            assert!(!actual.exhausted && !narrow.exhausted);
            let mut tails = [[0; 32]; 4];
            for (s, d) in [&mut actual, &mut slow, &mut count, &mut narrow]
                .into_iter()
                .zip(tails.iter_mut())
            {
                s.next_bytes(d);
            }
            assert_eq!(tails[0], tails[1]);
            assert_eq!(tails[0], tails[2]);
            assert_eq!(tails[0], tails[3]);
        }
    }

    #[test]
    fn reduction_and_table_boundaries() {
        for x in [(1i128 << 72) - 1, (1i128 << 72) - (1 << 48), 1i128 << 71] {
            assert_eq!(reduce(x), ((x / LN2) as u32, (x % LN2) as u64));
        }
        for k in 0..=((1i128 << 72) - 1) / LN2 {
            let end = ((k + 1) * LN2).min(1i128 << 72);
            for x in [k * LN2, k * LN2 + 1, end - 1] {
                assert_eq!(reduce(x), (k as u32, (x % LN2) as u64));
            }
        }
        // Probe both sides of truncated reciprocal input transitions
        // and the high limb boundary of the short cutoffs.
        for k in 0..=((1i128 << 72) - 1) / LN2 {
            let edge = (k * LN2) & !((1i128 << 48) - 1);
            for x in [edge, edge + 1, edge + (1i128 << 48) - 1] {
                assert_eq!(reduce(x), ((x / LN2) as u32, (x % LN2) as u64));
            }
        }
        for v in [
            (1u128 << 64) - 1,
            1u128 << 64,
            (1u128 << 64) + 1,
            (1u128 << 79) - 1,
        ] {
            let mut bytes = [0; 18];
            bytes[..16].copy_from_slice(&(2 * v).to_le_bytes());
            let count = CUTOFFS.iter().filter(|&&c| v < c).count() as i32;
            assert_eq!(proposal::<true>(&bytes, &CUTOFFS).0, count);
            assert_eq!(proposal::<false>(&bytes, &CUTOFFS).0, count);
        }
        for (i, &cut) in CUTOFFS.iter().enumerate() {
            for v in [cut - 1, cut] {
                for b in 0..=1 {
                    let mut bytes = [0; 18];
                    bytes[..16].copy_from_slice(&(2 * v + b).to_le_bytes());
                    let expected = (i as i32 + i32::from(v < cut), b as i32);
                    assert_eq!(proposal::<true>(&bytes, &CUTOFFS), expected);
                    assert_eq!(proposal::<false>(&bytes, &CUTOFFS), expected);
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
