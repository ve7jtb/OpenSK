#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

use fn_dsa_comm::PRNG;

// ========================================================================
// Gaussian sampling for (f,g)
// ========================================================================

// This code samples the secret polynomials f and g deterministically
// from a given seed. The polynomial coefficients follow a given
// Gaussian distribution centred on zero. A PRNG (type parameter) is used
// to produce random 16-bit samples which are then used in a CDT table.
// The table only covers half of the range; a sampled sign bit is then
// applied.

const KGDIST_512: [u16; 17] = [
    29543, 23286, 17574, 12669,  8706,  5692,  3535,  2083,  1164,
      615,   308,   146,    65,    28,    11,     4,     1
];

const KGDIST_1024: [u16; 12] = [
    28207, 19623, 12472,  7198,  3753,  1761,
      742,   280,    94,    28,     8,     2
];

// Sample the f (or g) polynomial, using the provided PRNG,
// for a given degree n = 2^logn (with 1 <= logn <= 10). This function
// ensures that the returned polynomial has odd parity.
pub(crate) fn sample_f<T: PRNG>(logn: u32, rng: &mut T, f: &mut [i8]) {
    assert!(1 <= logn && logn <= 10);
    let n = 1 << logn;
    assert!(f.len() == n);

    // For degrees 512 and 1024, we can use the tables as is. For lower
    // degrees, we use the degree-512 table and sum 512/n successive samples
    // to get one sample at degree n.
    let (tab, zz) = match logn {
        10 => (&KGDIST_1024[..], 1),
        _ => (&KGDIST_512[..], 1 << (9 - logn)),
    };

    let mut parity = 0;
    let mut i = 0;
    while i < n {
        // aa accumulates the individual samples when zz > 1 (low degree).
        let mut aa = 0u32;
        for _ in 0..zz {
            // lsb(u) is the sign bit; v is the random 15-bit value.
            let u = rng.next_u16() as u32;
            let v = u >> 1;
            // hi16(a) = #{j | v < tab[j]}
            let mut a = 0u32;
            for j in 0..tab.len() {
                a = a.wrapping_sub(v.wrapping_sub(tab[j] as u32) & 0xFFFF0000);
            }
            // Apply sign bit (replace a with -a if sign bit is 1).
            a = a.wrapping_sub((a << 1) & (u & 1).wrapping_neg());
            aa = aa.wrapping_add(a);
        }
        // Aggregate sampled value is in the high 16 bits of aa.
        let ai = (aa as i32) >> 16;

        // For reduced/test degrees 2^6 or less, the value may be outside
        // of [-127, +127], which we do not want. This cannot happen for
        // degrees 2^7 and more, in particular for the "normal" degrees
        // 512 and 1024.
        if ai < -127 || ai > 127 {
            continue;
        }
        if i == n - 1 {
            if ((parity ^ (ai as u32)) & 1) != 1 {
                continue;
            }
        } else {
            parity ^= ai as u32;
        }
        f[i] = ai as i8;
        i += 1;
    }
}

/* TODO: add more tests with KATs from NIST (when they exist) */

#[cfg(feature = "experimental_compact")]
const fn pack_cuts<const N: usize>(cuts: &[u16]) -> [u32; N] {
    let mut out = [0u32; N];
    let mut i = 0;
    while i < cuts.len() {
        assert!(cuts[i] < 32768);
        out[i / 2] |= (cuts[i] as u32) << (16 * (i & 1));
        i += 1;
    }
    out
}

#[cfg(feature = "experimental_compact")]
const CUTS_512: [u32; 9] = pack_cuts(&KGDIST_512);
#[cfg(feature = "experimental_compact")]
const CUTS_1024: [u32; 6] = pack_cuts(&KGDIST_1024);

#[cfg(feature = "experimental_compact")]
#[inline(always)]
fn sample_packed(u: u16, table: &[u32]) -> i8 {
    // Two independent 16-bit lanes. Each sum is at most 65534,
    // and bit 15 is set exactly when the draw is below the cut.
    // The zero padding in the odd table can never contribute.
    let v = 32767 - u32::from(u >> 1);
    let both = v | (v << 16);
    let mut hits = 0;
    for &cuts in table {
        hits += ((both + cuts) >> 15) & 0x0001_0001;
    }
    let a = (hits & 65535) + (hits >> 16);
    let sign = -i32::from(u & 1);
    ((a as i32 ^ sign) - sign) as i8
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn packed_cuts_match_all_words() {
    for (cuts, packed) in [
        (&KGDIST_512[..], &CUTS_512[..]),
        (&KGDIST_1024[..], &CUTS_1024[..]),
    ] {
        for u in 0..=u16::MAX {
            let magnitude = cuts.iter().filter(|&&cut| u >> 1 < cut).count() as i8;
            let expected = if u & 1 == 0 { magnitude } else { -magnitude };
            assert_eq!(sample_packed(u, packed), expected);
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
pub(crate) mod test_windows {
    extern crate std;
    std::thread_local! {
        pub static STATE: core::cell::Cell<(usize, usize)> = const { core::cell::Cell::new((0, 0)) };
    }
}

// Only degrees 512 and 1024 use this path. Every draw fits i8, and
// parity rejection retries only the last coefficient. Read fixed windows
// and commit exactly through the first valid tail.
#[cfg(feature = "experimental_compact")]
pub(crate) fn sample_compact(
    logn: u32,
    rng: &mut fn_dsa_comm::shake::SHAKE256_PRNG32,
    f: &mut [i8],
    work: &mut [u64],
    bounded: bool,
) -> bool {
    let sample = |u| match logn {
        9 => sample_packed(u, &CUTS_512),
        10 => sample_packed(u, &CUTS_1024),
        _ => unreachable!(),
    };
    assert_eq!(f.len(), 1 << logn);
    let (last, body) = f.split_last_mut().unwrap();
    let mut parity = 0i8;
    let mut prefix = body.len();
    loop {
        let mut found = 0u8;
        // Always process two windows. If the first supplied an odd
        // sum, mask away the speculative second cursor and coefficient.
        for _ in 0..2 {
            rng.keygen_fork(work, found & 1 == 0, |stream, scratch| {
                stream.keygen_window(prefix, scratch, |words| {
                    let (bulk, tails) = words.split_at(prefix);
                    for (x, &u) in body.iter_mut().zip(bulk) {
                        *x = sample(u16::from_le(u));
                        parity ^= *x;
                    }
                    let mut index = 0u8;
                    for (i, &u) in tails.iter().enumerate() {
                        let x = sample(u16::from_le(u));
                        let mask = core::hint::black_box(found.wrapping_sub(1));
                        *last ^= (*last ^ x) & mask as i8;
                        index ^= (index ^ i as u8) & mask;
                        found |= ((parity ^ x) & 1) as u8;
                    }
                    #[cfg(test)]
                    test_windows::STATE.with(|s| {
                        let (force, count) = s.get();
                        s.set((force.saturating_sub(1), count + 1));
                        if force > 0 {
                            found = 0;
                            index = 31;
                        }
                    });
                    index
                });
            });
            prefix = 0;
        }
        // A bounded caller invalidates the stream on exhaustion.
        // Never enter a third window or change the fixed scan budget.
        if bounded | (found != 0) {
            return found != 0;
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn parity_retries_past_sixteen_match_serial_draws() {
    use fn_dsa_comm::shake::SHAKE256_PRNG32;
    // Public fixtures where every one of the first sixteen tails fails.
    for (logn, seed, draws) in [(9, 39184u32, 17), (10, 81421u32, 22)] {
        let n = 1 << logn;
        let mut rng = SHAKE256_PRNG32::new(&seed.to_le_bytes());
        let mut reference = rng.clone();
        let mut expected = rng.clone();
        let mut a = alloc::vec![0; n];
        let mut b = alloc::vec![0; n];
        assert!(sample_compact(logn, &mut rng, &mut a, &mut [0; 339], true));
        sample_f(logn, &mut reference, &mut b);
        assert_eq!(a, b);
        for _ in 0..n - 1 + draws {
            expected.next_u16();
        }
        for _ in 0..34 {
            let x = rng.next_u64();
            assert_eq!(x, reference.next_u64());
            assert_eq!(x, expected.next_u64());
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn forced_refill_preserves_serial_cursor() {
    use fn_dsa_comm::shake::SHAKE256_PRNG32;
    for (logn, table) in [(9, &CUTS_512[..]), (10, &CUTS_1024[..])] {
        let n = 1 << logn;
        for (skip, bounded, windows) in [(32, true, 2), (64, false, 4)] {
            let mut rng = SHAKE256_PRNG32::new(b"forced parity rejection");
            let mut expected = rng.clone();
            let mut a = alloc::vec![0; n];
            test_windows::STATE.with(|s| s.set((skip / 32, 0)));
            assert!(sample_compact(logn, &mut rng, &mut a, &mut [0; 339], bounded));
            assert_eq!(test_windows::STATE.with(|s| s.get()), (0, windows));
            let mut parity = 0;
            for &x in &a[..n - 1] {
                assert_eq!(x, sample_packed(expected.next_u16(), table));
                parity ^= x;
            }
            for _ in 0..skip {
                expected.next_u16();
            }
            loop {
                let x = sample_packed(expected.next_u16(), table);
                if (parity ^ x) & 1 != 0 {
                    assert_eq!(a[n - 1], x);
                    break;
                }
            }
            for _ in 0..34 {
                assert_eq!(rng.next_u64(), expected.next_u64());
            }
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn compact_parity_is_balanced() {
    for table in [&CUTS_512[..], &CUTS_1024[..]] {
        let odd = (0..=u16::MAX)
            .filter(|&u| sample_packed(u, table) & 1 != 0)
            .count();
        assert_eq!(odd, 32768);
    }
}
