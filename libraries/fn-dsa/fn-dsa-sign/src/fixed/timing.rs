//! Experimental short products for public timing tests only.
//! A fixed arithmetic schedule does not establish whole-signer constant time.

// Each inner product is at most 0xfffe0001. Adding a previous
// halfword and the carry still fits in a single u32. Keep the shifts
// on u32 so Thumb code generation can use MUL and MLA throughout.
#[inline(always)]
fn word(x: u32, y: u32) -> u64 {
    let (a, b) = (x & 65535, x >> 16);
    let (c, d) = (y & 65535, y >> 16);
    let p = a * c;
    let t = b * c + (p >> 16);
    let u = a * d + (t & 65535);
    let hi = b * d + (t >> 16) + (u >> 16);
    let lo = (u << 16) | (p & 65535);
    (u64::from(hi) << 32) | u64::from(lo)
}

// Keep a single identifiable routine in the linked guest for inspection.
#[inline(never)]
pub(super) fn wide(a: u64, b: u64) -> u128 {
    let (x, y) = (a as u32, (a >> 32) as u32);
    let (z, w) = (b as u32, (b >> 32) as u32);
    let p = word(x, z);
    let t = word(y, z) + (p >> 32);
    let u = word(x, w) + (t & 0xffff_ffff);
    let hi = word(y, w) + (t >> 32) + (u >> 32);
    let lo = (u << 32) | (p & 0xffff_ffff);
    (u128::from(hi) << 64) | u128::from(lo)
}

#[test]
fn full_width_products() {
    let edges = [
        0,
        1,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    for a in edges {
        for b in edges {
            assert_eq!(wide(a, b), u128::from(a) * u128::from(b));
        }
    }
    let mut x = 17u64;
    for _ in 0..16384 {
        let y = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        assert_eq!(wide(x, y), u128::from(x) * u128::from(y));
        x = y;
    }
}

#[test]
fn signed_rounding_matches_magnitude() {
    for shift in 1..=64 {
        let unit = 1i128 << shift;
        for floor in -4i128..=3 {
            for offset in [-1, 0, 1] {
                let x = floor * unit + unit / 2 + offset;
                let r = x.abs() % unit;
                let q = x.abs() / unit;
                let up = r > unit / 2 || (r == unit / 2 && q & 1 != 0);
                let expected = x.signum() * (q + i128::from(up));
                assert_eq!(super::scale_down(x, shift), Ok(expected));
            }
        }
        assert_eq!(super::scale_down(i128::MIN, shift), Ok(i128::MIN / unit));
        assert_eq!(super::scale_down(i128::MAX, shift), Ok(-(i128::MIN / unit)));
    }
}
