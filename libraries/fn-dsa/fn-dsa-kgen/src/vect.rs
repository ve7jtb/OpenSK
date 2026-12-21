#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

use super::fxp::{FXR, FXC, GM_TAB};

// ======================================================================== 
// Fixed-point vector operations
// ======================================================================== 

// In FFT representation, we only keep half of the coefficients, because
// all our vectors are real in non-FFT; thus, the FFT representation is
// redundant. For 0 <= k < n/2, f[k] contains the real part, and f[k + n/2]
// the imaginary part of the complex value.

// Let X = L + 2^32 H (unsigned L, signed H), T = low word of t.
// Compute floor(T*L / 2^32) + T*H, then correct for the sign of t.
// Split each middle sum into two steps so no carry is lost. Each a
// fits in u32, and the signed b lies in [-65535*32768, 2^31-32768].
// mul_root handles the extra high bit of a sum of two components.
#[inline(always)]
fn product_component<const SMALL: bool>(t: FXR, x: FXR) -> FXR {
    let lo = t.0 as u32;
    let (tl, th) = (lo & 65535, lo >> 16);
    let l = x.0 as u32;
    let h = (x.0 >> 32) as i32;
    let (ll, lh) = (l & 65535, l >> 16);
    let a = th * ll + ((tl * ll) >> 16);
    // Keep the low half explicit. LLVM can otherwise reconstruct
    // a variable-latency UMULL from these partial products.
    #[cfg(all(feature = "experimental_compact", target_arch = "arm",
              target_feature = "thumb2", target_feature = "mclass"))]
    let low = {
        let v: u32;
        // SAFETY: register-only halfword extraction, flags unchanged.
        unsafe {
            core::arch::asm!("uxth {out}, {a}", out = out(reg) v, a = in(reg) a,
                options(pure, nomem, nostack, preserves_flags));
        }
        v
    };
    #[cfg(not(all(feature = "experimental_compact", target_arch = "arm",
                  target_feature = "thumb2", target_feature = "mclass")))]
    let low = a & 65535;
    let b = tl * lh + low;
    let carry = u64::from(th * lh + (a >> 16) + (b >> 16));
    // In the screening FFT, both h and the sum of the two
    // high components fit in i16. Split the unsigned root into
    // halves and retain the arithmetic shift of the low product.
    let high = if SMALL {
        ((th as i32 * h) + ((tl as i32 * h) >> 16)) >> 16
    } else {
        let (hl, hh) = (h as u32 & 65535, h >> 16);
        let a = th * hl + ((tl * hl) >> 16);
        let b = tl as i32 * hh + (a & 65535) as i32;
        th as i32 * hh + (a >> 16) as i32 + (b >> 16)
    };
    let cross = ((high as u64) << 32) | u64::from(lo.wrapping_mul(h as u32));
    let mask = ((t.0 as i64) >> 63) as u64;
    FXR(cross.wrapping_add(carry).wrapping_sub(x.0 & mask))
}

#[inline(always)]
fn component(t: FXR, x: FXR) -> FXR { product_component::<false>(t, x) }

#[inline(always)]
fn mul_root(s: FXC, x: FXC) -> FXC { mul_root_inner::<false>(s, x) }

// Both components of every non-axis FFT root lie strictly inside
// (-1, 1). The high word is therefore a sign mask. Fold its product
// into a masked subtraction, retaining all three reference roundings.
// The sum is strictly between -2 and 2. Its high word is the signed
// two-bit value bit32 - 2*bit63, so it needs one additional mask.
#[inline(always)]
fn mul_root_inner<const SMALL: bool>(s: FXC, x: FXC) -> FXC {
    if !cfg!(all(feature = "experimental_compact", any(target_arch = "arm", test))) {
        return s * x;
    }
    let a = product_component::<SMALL>(s.re, x.re);
    let b = product_component::<SMALL>(s.im, x.im);
    let t = s.re + s.im;
    let v = x.re + x.im;
    #[cfg(all(target_arch = "arm", target_feature = "thumb2", target_feature = "mclass"))]
    let odd = {
        let mask: i32;
        // SAFETY: sign-extend bit 32 into a full register mask.
        unsafe {
            core::arch::asm!("sbfx {m}, {x}, #0, #1", m = out(reg) mask,
                x = in(reg) (t.0 >> 32) as u32, options(pure, nomem, nostack, preserves_flags));
        }
        mask as u64
    };
    #[cfg(not(all(target_arch = "arm", target_feature = "thumb2", target_feature = "mclass")))]
    let odd = 0u64.wrapping_sub((t.0 >> 32) & 1);
    let sign = ((t.0 as i64) >> 63) as u64;
    // component already subtracts one v for a negative t.
    let c = product_component::<SMALL>(t, v) + FXR(v.0 & odd) - FXR(v.0 & sign);
    FXC { re: a - b, im: c - (a + b) }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn compact_component_products() {
    for word in [0, 1, 0xFFFF, 0x1_0000, 0x7FFF_FFFF, 0xFFFF_0000, 0xFFFF_FFFFu64] {
        for t in [FXR(word), FXR(word.wrapping_neg())] {
            for h in [0, 0x7FFF, 0x7FFF_FFFF, 0x8000_0000, 0x8000_FFFF, 0xFFFF_FFFFu64] {
                for l in [0, 0xFFFF, 0xFFFF_0000, 0xFFFF_FFFF] {
                    let x = FXR((h << 32) | l);
                    assert_eq!(component(t, x).0, (t * x).0);
                }
            }
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn compact_root_products() {
    for &root in &GM_TAB[2..] {
        for s in [root, root.conj()] {
            for h in [-32768i32, -9000, -1, 0, 1, 9000, 32767] {
                for frac in [0, 1, 65535, u32::MAX] {
                    let x = FXR(((h as u64) << 32) | u64::from(frac));
                    for t in [s.re, s.im, s.re + s.im] {
                        assert_eq!(product_component::<true>(t, x).0, component(t, x).0);
                    }
                }
            }
            for t in [s.re, s.im] {
                assert!((t.0 as i64).unsigned_abs() < (1u64 << 32));
            }
            for v in [0, 1, u32::MAX as u64, 1 << 63, (1 << 63) - 1, u64::MAX] {
                for w in [0, v, !v, v.rotate_left(17)] {
                    let x = FXC { re: FXR(v), im: FXR(w) };
                    let z = mul_root(s, x);
                    let expected = s * x;
                    assert_eq!((z.re.0, z.im.0), (expected.re.0, expected.im.0));
                }
            }
        }
    }
}

// Convert a (real) vector to its FFT representation.
pub(crate) fn vect_FFT(logn: u32, f: &mut [FXR]) {
    fft_stages::<false>(logn, f, 1);
}

// SMALL is restricted to the compact Gaussian draws (absolute value at
// most 17, degree at most 1024). Before the last butterfly each operand
// combines at most 256 complex inputs of norm <= 17*sqrt(2). Even the
// sum of its components has magnitude < 9000, including rounding:
// each quantized root has norm <= 1 + 2^-30 and each complex product
// adds < 6 ulps of truncation error over at most eight prior levels.
// General signed-byte tests and all NTRU transforms use the full product.
// Only for screening vectors whose inputs are sign-extended i8
// coefficients in Q32.32. GM_TAB[2] has identical components. With
// integral operands all three products are exact, so the first
// butterfly needs only the products of their difference and sum.
#[cfg(feature = "experimental_compact")]
#[inline(never)]
pub(crate) fn fft_small<const SMALL: bool>(logn: u32, f: &mut [FXR]) {
    let q = 1usize << (logn - 2);
    let (a, b) = f[..4*q].split_at_mut(2*q);
    let (ar, br) = a.split_at_mut(q);
    let (ai, bi) = b.split_at_mut(q);
    let root = GM_TAB[2].re.0 as u32;
    // The sum and difference of two signed bytes lie in [-256,255].
    // Both signed halfword products fit in i32. Widen before shifting.
    let product = |v: i32| {
        let low = v * (root & 65535) as i32;
        let high = v * (root >> 16) as i32;
        FXR((i64::from(low) + (i64::from(high) << 16)) as u64)
    };
    for j in 0..q {
        let r = (br[j].0 >> 32) as i32;
        let i = (bi[j].0 >> 32) as i32;
        let x = product(r - i);
        let y = product(r + i);
        br[j] = ar[j] - x;
        bi[j] = ai[j] - y;
        ar[j] += x;
        ai[j] += y;
    }
    fft_stages::<SMALL>(logn, f, 2);
}

#[inline(never)]
fn fft_stages<const SMALL: bool>(logn: u32, f: &mut [FXR], first: u32) {
    let hn = 1usize << (logn - 1);
    let mut t = 1usize << (logn - first);
    for lm in first..logn {
        let m = 1usize << lm;
        let ht = t >> 1;
        let (real, imag) = f[..2*hn].split_at_mut(hn);
        for i in 0..(m >> 1) {
            let r = &mut real[i*t..(i+1)*t];
            let u = &mut imag[i*t..(i+1)*t];
            let s = GM_TAB[m+i];
            let (ar, br) = r.split_at_mut(ht);
            let (ai, bi) = u.split_at_mut(ht);
            for j in 0..ht {
                let x = FXC { re: ar[j], im: ai[j] };
                let y = FXC { re: br[j], im: bi[j] };
                let z = mul_root_inner::<SMALL>(s, y);
                let w1 = x + z;
                let w2 = x - z;
                ar[j] = w1.re;
                ai[j] = w1.im;
                br[j] = w2.re;
                bi[j] = w2.im;
            }
        }
        t = ht;
    }
}

// Convert back from FFT representation into a real vector.
//
// Note: in the final outer iteration:
//
//  - f[j] and f[j+hn] are set to the half of a complex number. Fixed point
//    values are held in integers in the [-2^63..+2^63-1] range (in signed
//    interpretation) and halving is done by adding 1 and then an
//    arithmetic right shift, thus with an output necessarily in the
//    [-2^62..+2^62-1] range (addition of 1 to 2^63-1 "wraps around" in that
//    +2^63 is interpreted as -2^63 instead).
//
//  - f[j+ht] and f[j+ht+hn] are set to the product of the half of a
//    complex number, and the complex sqrt(2)-i*sqrt(2). Value sqrt(2)
//    is represented by the fixed point 3037000500. Following the steps
//    in fxc_mul():
//       r1, i1:           -2^62 .. +2^62-1
//       r2:               +3037000500
//       i2:               -3037000500
//       t0:               -3260954456358912000 .. +3260954456358911999
//       t1:               -3260954456358912000 .. +3260954456358912000
//       fxr_add(r1, i1):  -2^63 .. +2^63-2
//       fxr_add(r2, i2):  always zero
//       t2:               always zero
//       fxr_sub(t0, t1):  -6521908912717824000 .. +6521908912717823999
//       fxr_add(t0, t1):  -6521908912717824000 .. +6521908912717823999
//    Thus, the obtained output values must be in the
//    [-6521908912717824000..+6521908912717824000] range.
//
// If the output of vect_iFFT() is then rounded to integers, then the
// maximum range for any output value after rounding is
// [-1518500250..+1518500250], regardless of the contents of the source
// vector. In particular, this is a smaller range than signed 32-bit integers
// in general, and it avoids the troublesome values such as -2^31.
#[inline(always)]
pub(crate) fn vect_iFFT(logn: u32, f: &mut [FXR]) {
    // Release the general butterflies' temporaries before the final
    // stage instead of nesting both frames on the screening stack.
    inverse_stages(logn, f);
    #[cfg(feature = "experimental_compact")]
    if logn >= 2 {
        inverse_last(1usize << (logn - 1), f);
    }
}

#[cfg_attr(feature = "experimental_compact", inline(never))]
#[cfg_attr(not(feature = "experimental_compact"), inline(always))]
fn inverse_stages(logn: u32, f: &mut [FXR]) {
    let hn = 1usize << (logn - 1);
    let mut ht = 1;
    let first = if cfg!(feature = "experimental_compact") { 2 } else { 1 };
    for lm in (first..logn).rev() {
        let m = 1usize << lm;
        let t = ht << 1;
        let (real, imag) = f[..2*hn].split_at_mut(hn);
        for i in 0..(m >> 1) {
            let r = &mut real[i*t..(i+1)*t];
            let u = &mut imag[i*t..(i+1)*t];
            let s = GM_TAB[m+i].conj();
            let (ar, br) = r.split_at_mut(ht);
            let (ai, bi) = u.split_at_mut(ht);
            for j in 0..ht {
                let x = FXC { re: ar[j], im: ai[j] };
                let y = FXC { re: br[j], im: bi[j] };
                if !cfg!(feature = "experimental_compact") {
                    let w1 = (x + y).half();
                    let w2 = mul_root(s, (x - y).half());
                    ar[j] = w1.re;
                    ai[j] = w1.im;
                    br[j] = w2.re;
                    bi[j] = w2.im;
                    continue;
                }
                // Rounding adds one before an arithmetic right shift.
                // Addition modulo 2^64 lets both outputs share that unit.
                let x = FXC { re: x.re + FXR(1), im: x.im + FXR(1) };
                ar[j] = inverse_shift(x.re + y.re);
                ai[j] = inverse_shift(x.im + y.im);
                let w2 = mul_root(s, FXC {
                    re: inverse_shift(x.re - y.re),
                    im: inverse_shift(x.im - y.im),
                });
                br[j] = w2.re;
                bi[j] = w2.im;
            }
        }
        ht = t;
    }
}

#[inline(always)]
fn inverse_shift(v: FXR) -> FXR {
    #[cfg(all(target_arch = "arm", target_feature = "thumb2", target_feature = "mclass"))]
    {
        let mut l = v.0 as u32;
        let mut h = (v.0 >> 32) as u32;
        // SAFETY: register-only arithmetic shift. ASRS passes bit 32
        // through carry into the most significant bit of the low word.
        unsafe {
            core::arch::asm!("asrs {h}, {h}, #1", "rrx {l}, {l}",
                l = inout(reg) l, h = inout(reg) h, options(pure, nomem, nostack));
        }
        FXR((u64::from(h) << 32) | u64::from(l))
    }
    #[cfg(not(all(target_arch = "arm", target_feature = "thumb2", target_feature = "mclass")))]
    FXR(((v.0 as i64) >> 1) as u64)
}

// For the last inverse root the third product is identically zero.
// Preserve the two individual roundings, including the negative one.
#[cfg(feature = "experimental_compact")]
#[inline(never)]
fn inverse_last(hn: usize, f: &mut [FXR]) {
    let (r, i) = f[..2*hn].split_at_mut(hn);
    let (ar, br) = r.split_at_mut(hn/2);
    let (ai, bi) = i.split_at_mut(hn/2);
    let s = GM_TAB[2].conj();
    for j in 0..hn/2 {
        let a = component(s.re, (ar[j] - br[j]).half());
        let b = component(s.im, (ai[j] - bi[j]).half());
        ar[j] = (ar[j] + br[j]).half();
        ai[j] = (ai[j] + bi[j]).half();
        br[j] = a - b;
        bi[j] = -(a + b);
    }
}

// Set vector d to the value of polynomial f.
pub(crate) fn vect_to_fxr(logn: u32, d: &mut [FXR], f: &[i8]) {
    for i in 0..(1usize << logn) {
        d[i] = FXR::from_i32(f[i] as i32);
    }
}

// Multiply vector a by constant c. This works in both real and FFT
// representations.
pub(crate) fn vect_mul_realconst(logn: u32, a: &mut [FXR], c: FXR) {
    for i in 0..(1usize << logn) {
        a[i] *= c;
    }
}

// Multiply vector a by vector b. The vectors must be in FFT representation,
// and the result is in FFT representation.
pub(crate) fn vect_mul_fft(logn: u32, a: &mut [FXR], b: &[FXR]) {
    let hn = 1usize << (logn - 1);
    for i in 0..hn {
        let x = FXC { re: a[i], im: a[i + hn] };
        let y = FXC { re: b[i], im: b[i + hn] };
        let z = x * y;
        a[i] = z.re;
        a[i + hn] = z.im;
    }
}

// Convert a vector into its Hermitian adjoint (in FFT representation).
pub(crate) fn vect_adj_fft(logn: u32, a: &mut [FXR]) {
    for i in (1usize << (logn - 1))..(1usize << logn) {
        a[i].set_neg();
    }
}

// Multiply vector a by the self-adjoint vector b. Both vectors are in FFT
// representation. Since the FFT representation of a self-adjoint vector
// contains only real numbers, the second half of b contains only zeros and
// thus is not accessed (the slice may be half length).
pub(crate) fn vect_mul_selfadj_fft(logn: u32, a: &mut [FXR], b: &[FXR]) {
    let hn = 1usize << (logn - 1);
    for i in 0..hn {
        let c = b[i];
        a[i] *= c;
        a[i + hn] *= c;
    }
}

// Divide vector a by the self-adjoint vector b. Both vectors are in FFT
// representation. Since the FFT representation of a self-adjoint vector
// contains only real numbers, the second half of b contains only zeros and
// thus is not accessed (the slice may be half length).
pub(crate) fn vect_div_selfadj_fft(logn: u32, a: &mut [FXR], b: &[FXR]) {
    let hn = 1usize << (logn - 1);
    for i in 0..hn {
        // We do not compute 1/c separately because that would deviate from
        // the specification, and lose too much precision; we need to
        // perform the two divisions.
        let c = b[i];
        a[i] /= c;
        a[i + hn] /= c;
    }
}

// Compute d = (2^e)/(a*adj(a) + b*adj(b)). Polynomials are in FFT
// representation. Since d is self-adjoint, it is half-size (only the
// low half is set, the high half is implicitly zero).
pub(crate) fn vect_invnorm_fft(logn: u32, d: &mut [FXR],
    a: &[FXR], b: &[FXR], e: u32)
{
    let hn = 1usize << (logn - 1);
    let r = FXR::from_i32(1i32 << e);
    for i in 0..hn {
        let z1 = a[i].sqr() + a[i + hn].sqr();
        let z2 = b[i].sqr() + b[i + hn].sqr();
        d[i] = r / (z1 + z2);
    }
}

// Replace a with 2^e/a. Polynomial is in FFT representation.
pub(crate) fn vect_inv_mul2e_fft(logn: u32, a: &mut [FXR], e: u32)
{
    let hn = 1usize << (logn - 1);
    for i in 0..hn {
        let re = a[i];
        let im = -a[i + hn];
        let z = a[i].sqr() + a[i + hn].sqr();
        a[i] = re.mul2e(e) / z;
        a[i + hn] = im.mul2e(e) / z;
    }
}

// ========================================================================

#[cfg(test)]
mod tests {

    use super::{FXR, vect_FFT, vect_iFFT, vect_mul_fft};

    use sha2::{Sha256, Digest};

    fn rndvect(logn: u32, f: &mut [FXR], seed: u64) {
        let mut sh = Sha256::new();
        let mut buf = [0u8; 32];
        for i in 0..(1usize << logn) {
            if (i & 31) == 0 {
                sh.update(seed.to_le_bytes());
                sh.update((i as u64).to_le_bytes());
                buf[..].copy_from_slice(&sh.finalize_reset());
            }
            f[i] = FXR::from_i32((buf[i & 31] as i8) as i32);
        }
    }

    fn mulvect(logn: u32, d: &mut [FXR], a: &[FXR], b: &[FXR]) {
        let n = 1usize << logn;
        for i in 0..n {
            d[i] = FXR::ZERO;
        }
        for i in 0..n {
            for j in 0..n {
                let z = a[i] * b[j];
                let k = i + j;
                if k < n {
                    d[k] += z;
                } else {
                    d[k - n] -= z;
                }
            }
        }
    }

    #[test]
    fn test_FFT() {
        let mut a = [FXR::ZERO; 1024];
        let mut b = [FXR::ZERO; 1024];
        let mut c = [FXR::ZERO; 1024];
        let mut d = [FXR::ZERO; 1024];
        for logn in 1u32..10u32 {
            let n = 1usize << logn;
            for i in 0u32..10u32 {
                rndvect(logn, &mut a, (0 | (logn << 8) | (i << 12)) as u64);
                rndvect(logn, &mut b, (1 | (logn << 8) | (i << 12)) as u64);
                c[..n].copy_from_slice(&a[..n]);
                vect_FFT(logn, &mut c);
                vect_iFFT(logn, &mut c);
                for j in 0..n {
                    assert!(a[j].round() == c[j].round());
                }

                c[..n].copy_from_slice(&a[..n]);
                vect_FFT(logn, &mut c);
                d[..n].copy_from_slice(&b[..n]);
                vect_FFT(logn, &mut d);
                vect_mul_fft(logn, &mut c, &d);
                vect_iFFT(logn, &mut c);
                mulvect(logn, &mut d, &a, &b);
                for j in 0..n {
                    assert!(c[j].round() == d[j].round());
                }
            }
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn screening_fft_matches_scalar() {
    // Independent indexing and the generic three-product multiply.
    for logn in [9, 10] {
        let n = 1usize << logn;
        let h = n / 2;
        for pattern in 0..7 {
            let mut a = [FXR::ZERO; 1024];
            for (j, x) in a[..n].iter_mut().enumerate() {
                let v = match pattern {
                    0 => j as i8,
                    1 => if j < h { -128 } else { 127 },
                    2 => (j * 91 + (j >> 3)) as i8,
                    3 => if j & 1 == 0 { 127 } else { -128 },
                    4 => if j < h { -17 } else { 17 },
                    5 => if j & 1 == 0 { 17 } else { -17 },
                    _ => ((j * 91 + (j >> 3)) % 35) as i8 - 17,
                };
                *x = FXR::from_i32(v.into());
            }
            let mut b = a;
            if pattern >= 4 {
                fft_small::<true>(logn, &mut a);
            } else {
                fft_small::<false>(logn, &mut a);
            }
            for inverse in [false, true] {
                if inverse { vect_iFFT(logn, &mut a); }
                for stage in 1..logn {
                    let m = 1 << if inverse { logn - stage } else { stage };
                    let step = h / m;
                    for i in 0..m/2 {
                        let s = GM_TAB[m + i];
                        for j in 2*i*step..(2*i+1)*step {
                            let x = FXC { re: b[j], im: b[j+h] };
                            let y = FXC { re: b[j+step], im: b[j+h+step] };
                            let (u, v) = if inverse {
                                ((x+y).half(), s.conj() * (x-y).half())
                            } else {
                                (x+s*y, x-s*y)
                            };
                            b[j] = u.re;
                            b[j+h] = u.im;
                            b[j+step] = v.re;
                            b[j+h+step] = v.im;
                        }
                    }
                }
                for j in 0..n { assert_eq!(a[j].0, b[j].0); }
            }
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn inverse_rounding_boundaries() {
    let values = [0, 1, 2, 0xffff_ffff, 1u64 << 32, (1u64 << 63) - 1,
                  1u64 << 63, (1u64 << 63) + 1, u64::MAX - 1, u64::MAX];
    for a in values {
        for b in values {
            let x = FXR(core::hint::black_box(a));
            let y = FXR(core::hint::black_box(b));
            assert_eq!(inverse_shift(x + FXR(1) + y).0, (x + y).half().0);
            assert_eq!(inverse_shift(x + FXR(1) - y).0, (x - y).half().0);
        }
    }
}
