#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

use super::fxp::*;
use super::mp31::*;
use super::zint31::*;

// ======================================================================== 
// Operations on polynomials modulo X^n+1
// ======================================================================== 

// The bit-reversed table for a smaller degree is a prefix. Keep the
// most frequently used forward and inverse tables in read-only
// storage so the compact solver need not allocate another NTT lane.
#[cfg(feature = "experimental_compact")]
const fn roots<const N: usize>(prime: usize, inverse: bool) -> [u32; N] {
    let m = PRIMES[prime];
    let g = if inverse { m.ig } else { m.g };
    let mut x = if inverse { mp_hR(m.p) } else { mp_R(m.p) };
    let mut table = [0; N];
    let mut i = 0;
    while i < 1024 {
        let index = REV10[i] as usize;
        if index < N {
            table[index] = x;
        }
        x = mp_mmul_const(x, g, m.p, m.p0i);
        i += 1;
    }
    table
}

#[cfg(feature = "experimental_compact")]
pub(crate) static GM0: [u32; 1024] = roots(0, false);
#[cfg(feature = "experimental_compact")]
pub(crate) static IGM0: [u32; 1024] = roots(0, true);
#[cfg(feature = "experimental_compact")]
static GM1: [u32; 512] = roots(1, false);

#[cfg(feature = "experimental_compact")]
static IGM1: [u32; 512] = roots(1, true);

#[cfg(feature = "experimental_compact")]
static GM8: [u32; 32] = roots(8, false);
#[cfg(feature = "experimental_compact")]
static IGM8: [u32; 32] = roots(8, true);

#[cfg(feature = "experimental_compact")]
static GM7: [u32; 32] = roots(7, false);
#[cfg(feature = "experimental_compact")]
static IGM7: [u32; 32] = roots(7, true);

#[cfg(feature = "experimental_compact")]
static GM6: [u32; 32] = roots(6, false);
#[cfg(feature = "experimental_compact")]
static IGM6: [u32; 32] = roots(6, true);

#[cfg(feature = "experimental_compact")]
static GM5: [u32; 64] = roots(5, false);
#[cfg(feature = "experimental_compact")]
static IGM5: [u32; 64] = roots(5, true);

#[cfg(feature = "experimental_compact")]
static GM4: [u32; 64] = roots(4, false);
#[cfg(feature = "experimental_compact")]
static IGM4: [u32; 64] = roots(4, true);

#[cfg(feature = "experimental_compact")]
static GM3: [u32; 128] = roots(3, false);
#[cfg(feature = "experimental_compact")]
static IGM3: [u32; 128] = roots(3, true);

#[cfg(feature = "experimental_compact")]
static GM2: [u32; 256] = roots(2, false);
#[cfg(feature = "experimental_compact")]
static IGM2: [u32; 256] = roots(2, true);

#[inline(never)]
pub(crate) fn saved_roots(logn: u32, i: usize) -> Option<(&'static [u32], &'static [u32])> {
    #[cfg(not(feature = "experimental_compact"))]
    let _ = (logn, i);
    #[cfg(feature = "experimental_compact")]
    match i {
        0 => return Some((&GM0, &IGM0)),
        1 if logn <= 9 => return Some((&GM1, &IGM1)),
        8 if logn <= 5 => return Some((&GM8, &IGM8)),
        7 if logn <= 5 => return Some((&GM7, &IGM7)),
        6 if logn <= 5 => return Some((&GM6, &IGM6)),
        5 if logn <= 6 => return Some((&GM5, &IGM5)),
        4 if logn <= 6 => return Some((&GM4, &IGM4)),
        3 if logn <= 7 => return Some((&GM3, &IGM3)),
        2 if logn <= 8 => return Some((&GM2, &IGM2)),
        _ => {}
    }
    None
}

// Public prime index and degree. Reuse ROM prefixes throughout
// repeated reductions, falling back to generated roots for later primes.
#[inline(never)]
pub(crate) fn reduction_roots<'a>(logn: u32, i: usize, gm: &'a mut [u32], igm: &'a mut [u32])
    -> (&'a [u32], &'a [u32])
{
    if let Some(pair) = saved_roots(logn, i) {
        return pair;
    }
    let m = PRIMES[i];
    mp_mkgmigm(logn, m.g, m.ig, m.p, m.p0i, gm, igm);
    (gm, igm)
}

// Compute the roots for NTT and inverse NTT.
// Inputs:
//    logn   wanted degree (logarithmic, 0 to 10)
//    g      primitive 2048-th root of 1 modulo p (Montgomery representation)
//    ig     inverse of g modulo p (Montgomery representation)
//    p      modulus
//    p0i    -1/p mod 2^32
// Outputs are written into gm[] and igm[]; in both slices, exactly
// n = 2^logn values are written. Output values are in Montgomery
// representation.
pub(crate) fn mp_mkgmigm(logn: u32, g: u32, ig: u32, p: u32, p0i: u32,
    gm: &mut [u32], igm: &mut [u32])
{
    // We want a primitive 2n-th root of 1; we have a primitive 2048-th root
    // of 1, so we must square it a few times if logn < 10.
    let mut g = g;
    let mut ig = ig;
    for _ in logn..10 {
        g = montgomery_product(g, g, p, p0i);
        ig = montgomery_product(ig, ig, p, p0i);
    }

    let k = 10 - logn;
    let mut x1 = mp_R(p);
    let mut x2 = mp_hR(p);
    for i in 0..(1 << logn) {
        let v = REV10[i << k] as usize;
        gm[v] = x1;
        igm[v] = x2;
        x1 = montgomery_product(x1, g, p, p0i);
        x2 = montgomery_product(x2, ig, p, p0i);
    }
}

// Specialized version of mp_mkgmigm() when only the forward values (gm[])
// are needed.
pub(crate) fn mp_mkgm(logn: u32, g: u32, p: u32, p0i: u32, gm: &mut [u32]) {
    let mut g = g;
    for _ in logn..10 {
        g = montgomery_product(g, g, p, p0i);
    }
    let k = 10 - logn;
    let mut x1 = mp_R(p);
    for i in 0..(1 << logn) {
        let v = REV10[i << k] as usize;
        gm[v] = x1;
        x1 = montgomery_product(x1, g, p, p0i);
    }
}

// Specialized version of mp_mkgmigm() when only the reverse values (igm[])
// are needed.
pub(crate) fn mp_mkigm(logn: u32, ig: u32, p: u32, p0i: u32, igm: &mut [u32]) {
    let mut ig = ig;
    for _ in logn..10 {
        ig = montgomery_product(ig, ig, p, p0i);
    }
    let k = 10 - logn;
    let mut x2 = mp_hR(p);
    for i in 0..(1 << logn) {
        let v = REV10[i << k] as usize;
        igm[v] = x2;
        x2 = montgomery_product(x2, ig, p, p0i);
    }
}

// For a public root s = b*2^32 mod p, s*p0i mod 2^32 is
// floor(b*2^32/p). The estimate is at most one below the exact
// quotient for x < p. Thus the residual lies in [0,2p).
#[inline(always)]
pub(crate) fn root_product(x: u32, b: u32, factor: u32, p: u32) -> u32 {
    let q = (short_product(x, factor) >> 32) as u32;
    mp_set_u(x.wrapping_mul(b).wrapping_sub(q.wrapping_mul(p)), p)
}


// Apply NTT over a polynomial in GF(p)[X]/(X^n+1). Input coefficients are
// expected in unsigned representation. The polynomial is modified in place.
// The number of coefficients is n = 2^logn, with 0 <= logn <= 10. The gm[]
// table must have been initialized with mp_mkgm() (or mp_mkgmigm()) with
// at least n elements.
pub(crate) fn mp_NTT(logn: u32, a: &mut [u32], gm: &[u32], p: u32, p0i: u32) {
    if logn == 0 {
        return;
    }
    let mut t = 1 << logn;
    for lm in 0..logn {
        let m = 1 << lm;
        let ht = t >> 1;
        let mut remaining = &mut a[..1 << logn];
        // The final stage has one butterfly per public root.
        if cfg!(feature = "experimental_compact") && ht == 1 {
            for (pair, &s) in remaining.chunks_exact_mut(2).zip(&gm[m..2*m]) {
                let x = pair[0];
                let y = montgomery_product(pair[1], s, p, p0i);
                pair[0] = mp_add(x, y, p);
                pair[1] = mp_sub(x, y, p);
            }
            return;
        }
        for &s in &gm[m..2*m] {
            let (block, rest) = remaining.split_at_mut(t);
            remaining = rest;
            let (left, right) = block.split_at_mut(ht);
            // Amortize the conversion only over long public blocks.
            if cfg!(feature = "experimental_compact") && ht >= 4 {
                let b = montgomery_product(1, s, p, p0i);
                let factor = s.wrapping_mul(p0i);
                for (x, y) in left.iter_mut().zip(right) {
                    let x1 = *x;
                    let x2 = root_product(*y, b, factor, p);
                    *x = mp_add(x1, x2, p);
                    *y = mp_sub(x1, x2, p);
                }
            } else {
                for (x, y) in left.iter_mut().zip(right) {
                    let x1 = *x;
                    let x2 = montgomery_product(*y, s, p, p0i);
                    *x = mp_add(x1, x2, p);
                    *y = mp_sub(x1, x2, p);
                }
            }
        }
        t = ht;
    }
}

// Apply inverse NTT over a polynomial in GF(p)[X]/(X^n+1). Input
// coefficients are expected in unsigned representation. The polynomial is
// modified in place. The number of coefficients is n = 2^logn, with
// 0 <= logn <= 10. The igm[] table must have been initialized with
// mp_mkigm() (or mp_mkgmigm()) with at least n elements.
pub(crate) fn mp_iNTT(logn: u32, a: &mut [u32], igm: &[u32], p: u32, p0i: u32) {
    if logn == 0 {
        return;
    }
    let mut t = 1;
    for lm in 0..logn {
        let hm = 1 << (logn - 1 - lm);
        let dt = t << 1;
        let mut remaining = &mut a[..1 << logn];
        // The first inverse stage consumes adjacent pairs.
        if cfg!(feature = "experimental_compact") && t == 1 {
            for (pair, &s) in remaining.chunks_exact_mut(2).zip(&igm[hm..2*hm]) {
                let (x, y) = (pair[0], pair[1]);
                pair[0] = mp_half(mp_add(x, y, p), p);
                pair[1] = montgomery_product(mp_sub(x, y, p), s, p, p0i);
            }
            t = dt;
            continue;
        }
        for &s in &igm[hm..2*hm] {
            let (block, rest) = remaining.split_at_mut(dt);
            remaining = rest;
            let (left, right) = block.split_at_mut(t);
            // Amortize the conversion only over long public blocks.
            if cfg!(feature = "experimental_compact") && t >= 4 {
                let b = montgomery_product(1, s, p, p0i);
                let factor = s.wrapping_mul(p0i);
                for (x, y) in left.iter_mut().zip(right) {
                    let (x1, x2) = (*x, *y);
                    *x = mp_half(mp_add(x1, x2, p), p);
                    *y = root_product(mp_sub(x1, x2, p), b, factor, p);
                }
            } else {
                for (x, y) in left.iter_mut().zip(right) {
                    let (x1, x2) = (*x, *y);
                    *x = mp_half(mp_add(x1, x2, p), p);
                    *y = montgomery_product(mp_sub(x1, x2, p), s, p, p0i);
                }
            }
        }
        t = dt;
    }
}

// Set polynomial d to the RNS representation (modulo p) of the polynomial
// with small coefficients f.
pub(crate) fn poly_mp_set_small(logn: u32, f: &[i8], p: u32, d: &mut [u32]) {
    for i in 0..(1usize << logn) {
        d[i] = mp_set(f[i] as i32, p);
    }
}

// Set polynomial f to its RNS representation (modulo p); the converted
// value overwrites the source. The source is assumed to use signed
// representation.
pub(crate) fn poly_mp_set(logn: u32, f: &mut [u32], p: u32) {
    for i in 0..(1usize << logn) {
        let x = f[i];
        f[i] = mp_set((x | ((x & 0x40000000) << 1)) as i32, p);
    }
}

// Convert a polynomial from RNS to plain, signed representation, 1 word
// per coefficient. Note: the returned 32-bit values are NOT truncated to
// 31 bits; they are full-size signed 32-bit values, cast to u32 type.
pub(crate) fn poly_mp_norm(logn: u32, f: &mut [u32], p: u32) {
    for i in 0..(1usize << logn) {
        f[i] = mp_norm(f[i], p) as u32;
    }
}

// Get the maximum bitlength of the coefficients of the provided polynomial
// (degree 2^logn, coefficients in plain representation, xlen words per
// coefficient).
pub(crate) fn poly_max_bitlength(logn: u32, x: &[u32], xlen: usize) -> u32 {
    let n = 1usize << logn;
    let mut t = 0u32;
    let mut tk = 0u32;
    for i in 0..n {
        // Extend sign bit into a 31-bit mask.
        let m = (x[i + ((xlen - 1) << logn)] >> 30).wrapping_neg() & 0x7FFFFFFF;

        // Get top non-zero sign-adjusted word, with index.
        //   c    top non-zero word
        //   ck   index at which c was found
        let mut c = 0u32;
        let mut ck = 0u32;
        for j in 0..xlen {
            // Sign-adjust the word.
            let w = x[i + (j << logn)] ^ m;

            // If the word is non-zero, then update c and ck.
            let nz = (w.wrapping_sub(1) >> 31).wrapping_sub(1);
            c ^= nz & (c ^ w);
            ck ^= nz & (ck ^ (j as u32));
        }

        // If ck > tk, or ck == tk but c > t, then (c,ck) must replace
        // (t,tk) as current candidate.
        let nz1 = tk.wrapping_sub(ck);
        let nz2 = (tk ^ ck).wrapping_sub(1) & t.wrapping_sub(c);
        let nz = tbmask(nz1 | nz2);
        t ^= nz & (t ^ c);
        tk ^= nz & (tk ^ ck);
    }

    31 * tk + bitlength(t)
}

// Return (q, r) where q = x / 31 and r = x % 31. This function works for
// any integer x up to 63487 (inclusive).
#[inline(always)]
pub(crate) const fn divrem31(x: u32) -> (u32, u32) {
    let q = x.wrapping_mul(67651) >> 21;
    let r = x - 31 * q;
    (q, r)
}

// Convert a polynomial to a fixed-point approximation, with scaling.
// Source coefficients of f have length flen words. For each coefficient x,
// the computed approximation is x/2^sc.
//
// This function assumes that |x| < 2^(30+sc). The length of each
// coefficient must be less than 2^16 words.
//
// This function is constant-time with regard to both the coefficient
// contents and the scaling factor sc.
pub(crate) fn poly_big_to_fixed(logn: u32,
    f: &[u32], flen: usize, sc: u32, d: &mut [FXR])
{
    let n = 1usize << logn;

    if flen == 0 {
        for i in 0..n {
            d[i] = FXR::ZERO;
        }
        return;
    }

    // We split sc into sch and scl such that:
    //   sc = 31*sch + scl
    // We also want scl in the 1..31 range, not 0..30. If sc == 0, then
    // this will imply that sch "wraps around" to 2^32-1, which is harmless.
    let (mut sch, mut scl) = divrem31(sc);
    let t = scl.wrapping_sub(1) >> 5;
    sch = sch.wrapping_sub(t & 1);
    scl |= t & 31;

    // For each coefficient, we want three words, each with a given left
    // shift (negative for a right shift):
    //    sch-1   1 - scl
    //    sch     32 - scl
    //    sch+1   63 - scl
    let t0 = sch.wrapping_sub(1) & 0xFFFF;
    let t1 = sch & 0xFFFF;
    let t2 = sch.wrapping_add(1) & 0xFFFF;
    for i in 0..n {
        // Get the relevant upper words.
        let mut w0 = 0u32;
        let mut w1 = 0u32;
        let mut w2 = 0u32;
        for j in 0..flen {
            let w = f[i + (j << logn)];
            let t = j as u32;
            w0 |= w & ((((t ^ t0).wrapping_sub(1) as i32) >> 16) as u32);
            w1 |= w & ((((t ^ t1).wrapping_sub(1) as i32) >> 16) as u32);
            w2 |= w & ((((t ^ t2).wrapping_sub(1) as i32) >> 16) as u32);
        }

        // If there are not enough words for the requested scaling, then
        // we must supply copies with the proper sign.
        let ws = (f[i + ((flen - 1) << logn)] >> 30).wrapping_neg() >> 1;
        let ff = (flen as u32).wrapping_sub(sch) as i32;
        w0 |= ws & ((ff >> 31) as u32);
        w1 |= ws & ((ff.wrapping_sub(1) >> 31) as u32);
        w2 |= ws & ((ff.wrapping_sub(2) >> 31) as u32);

        // Assemble the 64-bit value with the shifts. We assume that
        // shifts on 32-bit values are constant-time with regard to
        // the shift count (the last notable architecture on which this
        // was not true was the Willamette and Northwood cores in the
        // Pentium IV).
        w2 |= (w2 & 0x40000000) << 1;
        let xl = (w0 >> (scl - 1)) | (w1 << (32 - scl));
        let xh = (w1 >> scl) | (w2 << (31 - scl));
        d[i] = FXR::from_u64_scaled32((xl as u64) | ((xh as u64) << 32));
    }
}

// Small-degree subtraction. Each shifted coefficient of f is
// used n times. Materialize it once in the released FFT workspace
// and accumulate it into the n destination columns modulo 2^(31*Flen).
#[cfg(feature = "experimental_compact")]
#[inline(never)]
pub(crate) fn sub_columns(logn: u32, F: &mut [u32], Flen: usize,
    f: &[u32], flen: usize, k: &[u32], sc: u32, tmp: &mut [u32])
{
    let n = 1usize << logn;
    let (sch, scl) = divrem31(sc);
    let start = sch as usize;
    if start >= Flen || flen == 0 { return; }
    let count = Flen - start;
    let column = &mut tmp[..count];
    let dst = &mut F[start*n..Flen*n];
    for j in 0..n {
        let sign = (f[(flen-1)*n+j] >> 30).wrapping_neg() >> 1;
        let mut carry = 0;
        for (i, word) in column.iter_mut().enumerate() {
            let w = if i < flen { f[i*n+j] } else { sign };
            *word = ((w << scl) & 0x7fff_ffff) | carry;
            carry = w >> (31 - scl);
        }
        for i in 0..n {
            // Negacyclic wrap changes the sign. Both indices are public.
            let m = if i+j < n { k[i].wrapping_neg() } else { k[i] };
            let offset = (i+j) & (n-1);
            add_column(&mut dst[offset..], n, column, m as i32);
        }
    }
}

#[cfg(feature = "experimental_compact")]
#[inline(never)]
fn add_column(dst: &mut [u32], stride: usize, column: &[u32], k: i32) {
    #[cfg(all(target_arch = "arm", target_feature = "thumb2", target_feature = "mclass"))]
    {
        if column.is_empty() { return; }
        assert!(stride <= 1024 && column.len() <= 65535 && (column.len() - 1) * stride < dst.len());
        // Unsigned limb times signed k. The low halves are unsigned,
        // the high half of k signed. ASR propagates the signed cross
        // term. Keep the loop bound and stride independent of the data.
        // SAFETY: the last strided index is checked above. Both slices
        // contain aligned words and the exclusive output cannot alias input.
        // Use the same carry chain in full blocks and the scalar tail.
        macro_rules! column_step {
            () => {
                concat!(
                    "ldr {x}, [{src}], #4\n",
                    "uxth {a}, {x}\n",
                    "lsr {x}, {x}, #16\n",
                    "mul {lo}, {a}, {kl}\n",
                    "mul {hi}, {x}, {kh}\n",
                    "mul {a}, {a}, {kh}\n",
                    "mul {x}, {x}, {kl}\n",
                    "adds {lo}, {lo}, {a}, lsl #16\n",
                    "adc {hi}, {hi}, {a}, asr #16\n",
                    "ldr {a}, [{dst}]\n",
                    "adds {lo}, {lo}, {x}, lsl #16\n",
                    "adc {hi}, {hi}, {x}, lsr #16\n",
                    "adds {lo}, {lo}, {cc}\n",
                    "adc {hi}, {hi}, {cc}, asr #31\n",
                    "adds {lo}, {lo}, {a}\n",
                    "adc {hi}, {hi}, #0\n",
                    "lsr {cc}, {lo}, #31\n",
                    "orr {cc}, {cc}, {hi}, lsl #1\n",
                    "bic {lo}, {lo}, #0x80000000\n",
                    "str {lo}, [{dst}]\n",
                    "add {dst}, {dst}, {step}\n",
                )
            };
        }
        unsafe {
            core::arch::asm!(
                "mov {cc}, #0",
                // Unroll full blocks. Only the public column length
                // determines the block count and scalar tail.
                "cmp {count}, #8",
                "blo 3f",
                "2:",
                ".rept 8",
                column_step!(),
                ".endr",
                "sub {count}, {count}, #8",
                "cmp {count}, #8",
                "bhs 2b",
                "3:",
                "cmp {count}, #0",
                "beq 5f",
                "4:",
                column_step!(),
                "subs {count}, {count}, #1",
                "bne 4b",
                "5:",
                src = inout(reg) column.as_ptr() => _, dst = inout(reg) dst.as_mut_ptr() => _,
                step = in(reg) stride.wrapping_mul(4), count = inout(reg) column.len() => _,
                kl = in(reg) k as u32 & 65535, kh = in(reg) k >> 16,
                cc = out(reg) _, lo = out(reg) _, hi = out(reg) _, a = out(reg) _, x = out(reg) _,
                options(nostack),
            );
        }
    }
    #[cfg(not(all(target_arch = "arm", target_feature = "thumb2", target_feature = "mclass")))]
    {
        let mut cc = 0i32;
        let mut i = 0;
        for &v in column {
            let z = mul_limb(v, i64::from(k)) as i64 + i64::from(dst[i]) + i64::from(cc);
            dst[i] = z as u32 & 0x7fff_ffff;
            cc = (z >> 31) as i32;
            i += stride;
        }
    }
}

#[cfg(all(feature = "experimental_compact", test))]
#[test]
fn signed_column_carries() {
    let max = 0x7fff_ffff;
    for k in [i32::MIN, -65537, -65536, -1, 0, 1, 65535, 65536, i32::MAX] {
        // Include empty input, exact blocks and every possible tail.
        for pattern in [[max; 6], [0, 1, 65535, 65536, max - 1, max]] {
            let column: [u32; 25] = core::array::from_fn(|i| pattern[i % pattern.len()]);
            for len in 0..=column.len() {
                for stride in [1, 2, 3, 7] {
                    let mut dst = [max; 175];
                    let mut expected = dst;
                    let mut carry = 0i64;
                    for (i, &x) in column[..len].iter().enumerate() {
                        let sum = i64::from(x) * i64::from(k) + i64::from(max) + carry;
                        expected[i * stride] = sum as u32 & max;
                        carry = sum >> 31;
                    }
                    add_column(&mut dst, stride, &column[..len], k);
                    assert_eq!(dst, expected);
                }
            }
        }
    }
}

// Subtract f*k*2^scale_k from F. Coefficients of F and f use Flen and flen
// words, respectively, and are in plain signed representation. Coefficients
// from k are signed 32-bit integers (provided in u32 slots).
pub(crate) fn poly_sub_scaled(logn: u32, F: &mut [u32], Flen: usize,
    f: &[u32], flen: usize, k: &[u32], sc: u32)
{
    if flen == 0 {
        return;
    }
    let (sch, scl) = divrem31(sc);
    if (sch as usize) >= Flen {
        return;
    }
    let flen = core::cmp::min(flen, Flen - (sch as usize));

    // TODO: optimize cases with logn <= 3

    let n = 1usize << logn;
    for i in 0..n {
        let kf = k[i].wrapping_neg() as i32;
        for j in i..n {
            zint_add_scaled_mul_small(
                &mut F[j..], Flen, &f[(j - i)..], flen, n, kf, sch, scl);
        }
        let kf = kf.wrapping_neg();
        for j in 0..i {
            zint_add_scaled_mul_small(
                &mut F[j..], Flen, &f[((j + n) - i)..], flen, n, kf, sch, scl);
        }
    }
}

// End the NTT frame before the CRT rebuild so the two stages
// can reuse stack storage.
#[inline(never)]
fn product_residues(logn: u32, fk: &mut [u32], f: &[u32], tlen: usize,
    k: &[u32], scratch: &mut [u32])
{
    let n = 1usize << logn;
    let (gm, igm) = scratch.split_at_mut(n);
    for i in 0..tlen {
        let p = PRIMES[i].p;
        let p0i = PRIMES[i].p0i;
        let (gm, igm) = reduction_roots(logn, i, gm, igm);
        // Transform k directly in its output residue.
        let ff = &mut fk[i*n..(i+1)*n];
        for j in 0..n {
            ff[j] = mp_set(k[j] as i32, p);
        }
        mp_NTT(logn, ff, gm, p, p0i);
        let fs = &f[(i << logn)..];
        for j in 0..n {
            ff[j] = montgomery_product(ff[j], fs[j], p, p0i);
        }
        mp_iNTT(logn, ff, igm, p, p0i);
    }
}

// Subtract f*k*2^scale_k from F. This is similar to poly_sub_scaled(),
// except that:
//   - f is in RNS+NTT, and over flen+1 words (even though the plain
//     representation was over flen words).
//   - An extra temporary array is provided, with at least n*(flen+3) free
//     words and at least flen+1 words after the residues for CRT.
// The multiplication f*k is internally computed using the NTT; this is
// faster at large degree.
// The value of logn MUST be at least 3.
#[cfg_attr(feature = "experimental_compact", inline(always))]
pub(crate) fn poly_sub_scaled_ntt(logn: u32, F: &mut [u32], Flen: usize,
    f: &[u32], flen: usize, k: &[u32], sc: u32, tmp: &mut [u32])
{
    assert!(logn >= 3);
    let n = 1usize << logn;
    let tlen = flen + 1;

    // Compute k*f into a temporary area in RNS format, flen+1 words.
    let (fk, scratch) = tmp.split_at_mut(tlen * n);
    product_residues(logn, fk, f, tlen, k, scratch);

    // Rebuild k*f in plain representation.
    zint_rebuild_CRT(fk, tlen, n, 1, true, scratch);

    // Subtract k*f, with scaling, from F.
    let (sch, scl) = divrem31(sc);
    for i in 0..n {
        zint_sub_scaled(&mut F[i..], Flen, &fk[i..], tlen, n, sch, scl);
    }
}

// Subtract (k*2^scale_k_*f from F. This is a specialized function
// for NTRU solving at depth 1, because we really want to use the NTT (degree
// is large) but we do not have enough room in our buffers to keep f
// in RNS+NTT modulo enough primes. Instead, we recompute it dynamically
// here.
pub(crate) fn poly_sub_kf_scaled_depth1(logn_top: u32,
    F: &mut [u32], FGlen: usize,
    k: &mut [u32], sc: u32, f: &[i8], tmp: &mut [u32])
{
    let logn = logn_top - 1;
    let n = 1usize << logn;
    let hn = n >> 1;
    let (gm, tmp) = tmp.split_at_mut(if tmp.len() >= 3*n { n } else { 0 });
    let (t1, t2) = tmp.split_at_mut(n);

    depth1_to_rns(F, FGlen, n);
    // For FGlen small primes, convert F to RNS+NTT, and subtract
    // (2^sc)*ft. ft is computed dynamically from the top-level f.
    for i in 0..FGlen {
        let p = PRIMES[i].p;
        let p0i = PRIMES[i].p0i;
        let R2 = PRIMES[i].R2;
        let R3 = montgomery_product(R2, R2, p, p0i);
        #[cfg(feature = "experimental_compact")]
        let gm: &[u32] = if gm.is_empty() {
            if i == 0 { &GM0 } else { &GM1 }
        } else {
            mp_mkgm(logn, PRIMES[i].g, p, p0i, gm);
            gm
        };
        #[cfg(not(feature = "experimental_compact"))]
        mp_mkgm(logn, PRIMES[i].g, p, p0i, gm);

        // k <- (2^sc)*k (and into NTT).
        // We modify k in place because we do not have enough room to make
        // a copy.
        let mut scv = montgomery_product(1u32 << (sc & 31), R2, p, p0i);
        for _ in 0..(sc >> 5) {
            scv = montgomery_product(scv, R2, p, p0i);
        }
        for j in 0..n {
            let x = mp_set(k[j] as i32, p);
            k[j] = montgomery_product(scv, x, p, p0i);
        }
        mp_NTT(logn, k, gm, p, p0i);

        // Convert F to NTT.
        let Fu = &mut F[(i << logn)..];
        mp_NTT(logn, Fu, gm, p, p0i);

        // Given the top-level f, we obtain ft = N(f) with:
        //    f = f_e(X^2) + X*f_o(X^2)
        // with f_e and f_o being modulo X^n+1 (with n = 2^logn) while
        // f is modulo X^(2*n)+1 (with 2*n = 2^logn_top). Then:
        //    N(f) = f_e^2 - X*f_o^2
        // The NTT representation of X is obtained from the gm[] tab:
        //    NTT(X)[2*j + 0] = gm[j + n/2]
        //    NTT(X)[2*j + 1] = -NTT(X)[2*j + 0]
        // Note: the values in gm[] are in Montgomery representation.
        for j in 0..n {
            t1[j] = mp_set(f[(j << 1) + 0] as i32, p);
            t2[j] = mp_set(f[(j << 1) + 1] as i32, p);
        }
        mp_NTT(logn, t1, gm, p, p0i);
        mp_NTT(logn, t2, gm, p, p0i);
        depth1_subtract(Fu, k, t1, t2, gm, hn, p, p0i, R3);

        // Convert F back to RNS.
        #[cfg(feature = "experimental_compact")]
        let t1: &[u32] = if i == 0 { &IGM0 } else { &IGM1 };
        #[cfg(not(feature = "experimental_compact"))]
        mp_mkigm(logn, PRIMES[i].ig, p, p0i, t1);
        mp_iNTT(logn, Fu, t1, p, p0i);

        // We replaced k (plain 32-bit) with (2^sc)*k (NTT); we must
        // put it back to its initial value for the next iteration.
        if (i + 1) < FGlen {
            mp_iNTT(logn, k, t1, p, p0i);
            scv = 1u32 << (sc.wrapping_neg() & 31);
            for _ in 0..(sc >> 5) {
                scv = montgomery_product(scv, 1, p, p0i);
            }
            for j in 0..n {
                k[j] = mp_norm(montgomery_product(scv, k[j], p, p0i), p) as u32;
            }
        }
    }

    // F is in RNS (non-NTT), but we want plain integers.
    if FGlen == 1 {
        let p = PRIMES[0].p;
        for i in 0..n {
            F[i] = (mp_norm(F[i], p) as u32) & 0x7FFFFFFF;
        }
    } else {
        let p0 = PRIMES[0].p;
        let p1 = PRIMES[1].p;
        let p1_0i = PRIMES[1].p0i;
        let s = PRIMES[1].s;
        let pp = mul32(p0, p1);
        let hpp = pp >> 1;
        for i in 0..n {
            let x0 = F[i];
            let x1 = F[i + n];
            let x0m1 = x0.wrapping_sub(p1 & !tbmask(x0.wrapping_sub(p1)));
            let y = montgomery_product(mp_sub(x1, x0m1, p1), s, p1, p1_0i);
            let z = (x0 as u64) + mul32(p0, y);
            let z = z.wrapping_sub(pp & (hpp.wrapping_sub(z) >> 63)
                .wrapping_neg());
            F[i] = (z as u32) & 0x7FFFFFFF;
            F[i + n] = ((z >> 31) as u32) & 0x7FFFFFFF;
        }
    }
}

#[cfg_attr(feature = "experimental_compact", inline(never))]
fn depth1_to_rns(F: &mut [u32], FGlen: usize, n: usize) {
    // Convert F to RNS. Normally, FGlen is equal to 2; the code
    // below also covers the case FGlen = 1, which could be used in some
    // algorithms leveraging the same kind of NTRU lattice.
    if FGlen == 1 {
        let p = PRIMES[0].p;
        for i in 0..n {
            let xf = F[i];
            let xf = xf | ((xf & 0x40000000) << 1);
            F[i] = mp_set(xf as i32, p);
        }
    } else {
        assert!(FGlen == 2);
        let p0 = PRIMES[0].p;
        let p0_0i = PRIMES[0].p0i;
        let z0 = mp_half(PRIMES[0].R2, p0);
        let p1 = PRIMES[1].p;
        let p1_0i = PRIMES[1].p0i;
        let z1 = mp_half(PRIMES[1].R2, p1);
        for i in 0..n {
            let xl = F[i];
            let xh = F[i + n] | ((F[i + n] & 0x40000000) << 1);
            let yl0 = mp_set_u(xl, p0);
            let yh0 = mp_set(xh as i32, p0);
            let r0 = mp_add(yl0, montgomery_product(yh0, z0, p0, p0_0i), p0);
            let yl1 = mp_set_u(xl, p1);
            let yh1 = mp_set(xh as i32, p1);
            let r1 = mp_add(yl1, montgomery_product(yh1, z1, p1, p1_0i), p1);
            F[i] = r0;
            F[i + n] = r1;
        }
    }
}

// Isolate the pointwise arithmetic from the transform stack frames.
#[cfg_attr(feature = "experimental_compact", inline(never))]
fn depth1_subtract(Fu: &mut [u32], k: &[u32], t1: &[u32], t2: &[u32],
    gm: &[u32], hn: usize, p: u32, p0i: u32, R3: u32)
{
    // Process one lane at a time to shorten the lifetime of the
    // Montgomery intermediates. Twiddle signs depend only on the lane.
    for (j, &root) in gm[hn..2 * hn].iter().enumerate() {
        for lane in 0..2 {
            let i = 2 * j + lane;
            let xv = if lane == 0 { root } else { p - root };
            let xo = montgomery_product(t2[i], t2[i], p, p0i);
            let xe = montgomery_product(t1[i], t1[i], p, p0i);
            let xf = mp_sub(xe, montgomery_product(xo, xv, p, p0i), p);
            let xkf = montgomery_product(
                montgomery_product(xf, k[i], p, p0i), R3, p, p0i);
            Fu[i] = mp_sub(Fu[i], xkf, p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Sha256, Digest};

    #[cfg(feature = "experimental_compact")]
    #[test]
    fn compact_roots_match_generated_tables() {
        let mut table = [0u32; 1024];
        for (i, limit) in [10, 9, 8, 7, 6, 6, 5, 5, 5].into_iter().enumerate() {
            let p = PRIMES[i];
            for logn in 1..=limit {
                let n = 1usize << logn;
                let (gm, igm) = reduction_roots(logn, i, &mut [], &mut []);
                mp_mkgm(logn, p.g, p.p, p.p0i, &mut table);
                assert_eq!(table[..n], gm[..n]);
                mp_mkigm(logn, p.ig, p.p, p.p0i, &mut table);
                assert_eq!(table[..n], igm[..n]);
            }
        }
    }

    #[cfg(feature = "experimental_compact")]
    #[test]
    fn shifted_columns_match_scalar() {
        let f = core::array::from_fn::<_, 64, _>(|i| (i as u32).wrapping_mul(1234567891) >> 1);
        let k = [0, 1, u32::MAX, 234, 1 << 31, 17, 43, 0x7fffffff];
        for logn in 1..=3 {
            for flen in 1..=6 {
                for sc in [0, 1, 30, 31, 32, 123, 247, 248] {
                    let mut a = f;
                    let mut b = f;
                    sub_columns(logn, &mut a, 8, &f, flen, &k, sc, &mut [0; 8]);
                    poly_sub_scaled(logn, &mut b, 8, &f, flen, &k, sc);
                    assert_eq!(a, b);
                }
            }
        }
    }

    fn inner_NTT(logn: u32, g: u32, ig: u32, p: u32, p0i: u32, R2: u32) {
        let mut tmp = [0u32; 5 * 1024];
        let n = 1 << logn;
        let (t1, tx) = tmp.split_at_mut(n);
        let (t2, tx) = tx.split_at_mut(n);
        let (w3, tx) = tx.split_at_mut(2 * n);
        let (t5, _) = tx.split_at_mut(n);

        // Generate random polynomials in t1 and t2.
        let mut sh = Sha256::new();
        for i in 0..n {
            sh.update((p as u64).to_le_bytes());
            sh.update((i as u16).to_le_bytes());
            let hv = sh.finalize_reset();
            t1[i] = (u64::from_le_bytes(*<&[u8; 8]>::try_from(&hv[0..8]).unwrap()) % (p as u64)) as u32;
            t2[i] = (u64::from_le_bytes(*<&[u8; 8]>::try_from(&hv[8..16]).unwrap()) % (p as u64)) as u32;
        }

        // Compute the product t1*t2 into w3 "manually", then reduce it
        // modulo X^n+1.
        for i in 0..(2 * n) {
            w3[i] = 0;
        }
        for i in 0..n {
            for j in 0..n {
                let z = (t1[i] as u64) * (t2[j] as u64) + (w3[i + j] as u64);
                w3[i + j] = (z % (p as u64)) as u32;
            }
        }
        for i in 0..n {
            let x = w3[i];
            let y = w3[i + n];
            if y > x {
                t5[i] = (x + p) - y;
            } else {
                t5[i] = x - y;
            }
        }

        // Convert t1 and t2 to the NTT domain, do the multiplication
        // in that domain, then convert back. This should yield the same
        // result as the "manual" process.
        let (gm, igm) = w3.split_at_mut(n);
        mp_mkgmigm(logn, g, ig, p, p0i, gm, igm);
        mp_NTT(logn, t1, gm, p, p0i);
        mp_NTT(logn, t2, gm, p, p0i);
        for i in 0..n {
            t1[i] = montgomery_product(t1[i], montgomery_product(t2[i], R2, p, p0i), p, p0i);
        }
        mp_iNTT(logn, t1, igm, p, p0i);
        assert!(t1 == t5);
    }

    #[test]
    fn NTT() {
        for logn in 1..11 {
            for i in 0..5 {
                inner_NTT(logn,
                    PRIMES[i].g, PRIMES[i].ig,
                    PRIMES[i].p, PRIMES[i].p0i, PRIMES[i].R2);
            }
        }
    }
}

#[cfg(test)]
#[test]
fn public_root_products_match_wide_arithmetic() {
    for prime in PRIMES.iter() {
        let p = prime.p;
        for s in [0, 1, prime.g, prime.ig, prime.s, prime.R2, p / 2, p - 1] {
            let b = montgomery_product(1, s, p, prime.p0i);
            let factor = s.wrapping_mul(prime.p0i);
            assert_eq!(factor as u64, ((b as u64) << 32) / p as u64);
            for x in [0, 1, 65535, 65536, p / 2, p - 2, p - 1] {
                let expected = ((x as u64 * b as u64) % p as u64) as u32;
                assert_eq!(root_product(x, b, factor, p), expected);
                assert_eq!(expected, mp_mmul_const(x, s, p, prime.p0i));
            }
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn saved_root_prefixes_match_generated_roots() {
    for logn in 1..=10 {
        let n = 1 << logn;
        for i in 0..10 {
            if let Some((gm, igm)) = saved_roots(logn, i) {
                let m = PRIMES[i];
                let mut row = [0u32; 1024];
                mp_mkgm(logn, m.g, m.p, m.p0i, &mut row[..n]);
                assert_eq!(&row[..n], &gm[..n]);
                mp_mkigm(logn, m.ig, m.p, m.p0i, &mut row[..n]);
                assert_eq!(&row[..n], &igm[..n]);
            }
        }
    }
}
