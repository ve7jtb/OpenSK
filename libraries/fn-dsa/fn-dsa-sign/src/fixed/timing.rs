//! Experimental short products for public timing tests only.
//! A fixed arithmetic schedule does not establish whole-signer constant time.

// Keep LLVM from recognizing a widening multiply after inlining.
// Only the low word is needed. The first factor may be signed.
#[inline(always)]
fn digit(a: u32, b: u32) -> u32 {
    #[cfg(all(target_arch = "arm", target_feature = "thumb2"))]
    {
        let result;
        // SAFETY: pure register-only Thumb-2 instruction.
        unsafe {
            core::arch::asm!(
                "mul {r}, {a}, {b}",r=lateout(reg) result,a=in(reg) a,b=in(reg) b,
                options(pure,nomem,nostack,preserves_flags)
            )
        }
        result
    }
    #[cfg(not(all(target_arch = "arm", target_feature = "thumb2")))]
    {
        a.wrapping_mul(b)
    }
}

// Each inner product is at most 0xfffe0001. Adding a previous
// halfword and the carry still fits in a single u32. Keep the shifts
// on u32 so Thumb code generation can use MUL and MLA throughout.
#[inline(always)]
pub(super) fn word(x: u32, y: u32) -> u64 {
    let (a, b) = (x & 65535, x >> 16);
    let (c, d) = (y & 65535, y >> 16);
    let p = digit(a, c);
    let t = b * c + (p >> 16);
    let u = a * d + (t & 65535);
    let hi = b * d + (t >> 16) + (u >> 16);
    let lo = (u << 16) | (p & 65535);
    (u64::from(hi) << 32) | u64::from(lo)
}

// Return only the high limb, keeping the two cross carries.
#[inline(never)]
pub(super) fn high(a: u64, b: u64) -> u64 {
    let (x, y) = (a as u32, (a >> 32) as u32);
    let (z, w) = (b as u32, (b >> 32) as u32);
    let t = word(y, z) + (word(x, z) >> 32);
    let u = word(x, w) + (t & 0xffff_ffff);
    word(y, w) + (t >> 32) + (u >> 32)
}

#[inline(always)]
pub(super) fn narrow(a: u32, b: u64) -> u128 {
    u128::from(word(a, b as u32)) + (u128::from(word(a, (b >> 32) as u32)) << 32)
}

#[inline(always)]
fn pair(lo: u32, hi: u32) -> u32 {
    #[cfg(all(target_arch = "arm", target_feature = "thumb2"))]
    {
        let mut out = lo;
        // SAFETY: insert the low halfword of hi into bits 16..31.
        unsafe {
            core::arch::asm!(
                "bfi {out}, {hi}, #16, #16",
                out = inout(reg) out,
                hi = in(reg) hi,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        out
    }
    #[cfg(not(all(target_arch = "arm", target_feature = "thumb2")))]
    {
        (lo & 65535) | (hi << 16)
    }
}

// Compute (z - frac)^2 in Q64 with the rounded fractional square.
// The fractional square for frac < 1 fits one u64. For the maximum
// input its rounded value is 2^64 - 2. Multiply -2z by frac using
// signed carries, then add that square before restoring z^2.
// Arithmetic right shifts propagate negative carries. Each digit sum
// has magnitude at most 38 * 65536, including the incoming carry.
#[inline(never)]
pub(super) fn half_square(z: i32, b: u64, frac_sq: u64) -> u128 {
    let a = -2 * z;
    debug_assert!((-38..=38).contains(&a));
    let p = digit(a as u32, b as u16 as u32) as i32;
    let q = digit(a as u32, (b >> 16) as u16 as u32) as i32 + (p >> 16);
    let r = digit(a as u32, (b >> 32) as u16 as u32) as i32 + (q >> 16);
    let s = digit(a as u32, (b >> 48) as u32) as i32 + (r >> 16);
    let low = pair(p as u32, q as u32);
    let high = pair(r as u32, s as u32);
    // The upper signed carry represents floor(cross / 2^64).
    // Adding the fractional square can supply one more carry.
    let cross = u64::from(low) | (u64::from(high) << 32);
    let (bits, carry) = cross.overflowing_add(frac_sq);
    let integer = z * z + (s >> 16) + i32::from(carry);
    debug_assert!((0..=361).contains(&integer));
    u128::from(bits) | (u128::from(integer as u32) << 64)
}

// Four base-2^16 digits. Each multiply plus carry fits u32.
#[inline(always)]
pub(super) fn inline_half(a: u16, b: u64) -> u128 {
    let a = u32::from(a);
    let p = digit(a, b as u16 as u32);
    let q = digit(a, (b >> 16) as u16 as u32) + (p >> 16);
    let r = digit(a, (b >> 32) as u16 as u32) + (q >> 16);
    let s = digit(a, (b >> 48) as u32) + (r >> 16);
    u128::from(pair(p, q)) | (u128::from(pair(r, s)) << 32) | (u128::from(s >> 16) << 64)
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
    fn check(a: u64, b: u64) {
        let expected = u128::from(a) * u128::from(b);
        assert_eq!(wide(a, b), expected);
        assert_eq!(high(a, b), (expected >> 64) as u64);
        assert_eq!(narrow(a as u32, b), u128::from(a as u32) * u128::from(b));
        assert_eq!(
            inline_half(a as u16, b),
            u128::from(a as u16) * u128::from(b)
        );
        assert_eq!(
            word(a as u32, b as u32),
            u64::from(a as u32) * u64::from(b as u32)
        );
    }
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
            check(a, b);
        }
    }
    let mut x = 17u64;
    for _ in 0..16384 {
        let y = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        check(x, y);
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
