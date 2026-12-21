#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

// ========================================================================
// Big integers.
// ========================================================================

// We implement some support for big integers that are represented either
// in base 2^31, or in RNS notation, i.e. modulo a given set of 31-bit
// primes. Both representations use a given, fixed number of words (limbs,
// moduli), set under some heuristic assumptions on how large the numbers
// can get. In base 2^31 representation, limb order is little-endian, and
// two's complement is used for negative numbers. In RNS representation,
// the prime moduli are the first j primes from the mp31::PRIMES table.
//
// The words that make up a big integer are not necessarily consecutive
// in RAM. For some function parameters, a "stride" argument must be
// provided, which is the amount to add to the index of a word in order
// to access the next word in that integer. When a stride is provided for
// a parameter, then the number of words in that value is NOT the size
// of its slice, but inferred from another function parameter (usually,
// the number of words matches the size of the slice of another big
// integer which uses stride 1).

use super::mp31::mul_limb;
use super::mp31::{mp_half, mp_set_u, mp_sub, PRIMES};

// High word of a 31 by 31 bit product. With both inputs below
// 2^31 the two cross products plus the low carry fit in one word:
// 2*32767*65535 + 65534 < 2^32. No wide multiplication on Thumb.
#[inline(always)]
fn high31(x: u32, y: u32) -> u32 {
    let (xl, xh) = (x & 65535, x >> 16);
    let (yl, yh) = (y & 65535, y >> 16);
    let mid = xh * yl + xl * yh + ((xl * yl) >> 16);
    xh * yh + (mid >> 16)
}

#[inline(always)]
fn product31(x: u32, y: u32) -> u64 {
    if cfg!(all(feature = "experimental_compact", any(target_arch = "arm", test))) {
        u64::from(x.wrapping_mul(y)) | (u64::from(high31(x, y)) << 32)
    } else {
        u64::from(x) * u64::from(y)
    }
}

// Return the radix-2^31 digit and carry of x*y + add. Inputs x and y
// are limbs, and add is at most two limbs summed. The total fits in
// 62 bits. The carry includes bit 31 of the low word as well as the
// overflow of the low-word addition.
#[inline(always)]
fn accumulate31(x: u32, y: u32, add: u32) -> (u32, u32) {
    if cfg!(all(feature = "experimental_compact", any(target_arch = "arm", test))) {
        let (lo, overflow) = x.wrapping_mul(y).overflowing_add(add);
        let hi = high31(x, y) + u32::from(overflow);
        (lo & 0x7fff_ffff, (hi << 1) | (lo >> 31))
    } else {
        let z = product31(x, y) + u64::from(add);
        (z as u32 & 0x7fff_ffff, (z >> 31) as u32)
    }
}

// Multiply m by the small value x (non-negative). x MUST be less than 2^31.
// The integer m uses base 2^31 with stride 1, and is modified to receive
// the result. The carry word is returned.
pub(crate) fn zint_mul_small(m: &mut [u32], x: u32) -> u32 {
    let mut cc = 0u32;
    for mw in m.iter_mut() {
        (*mw, cc) = accumulate31(*mw, x, cc);
    }
    cc
}

// Reduce a big integer d modulo a small integer p.
//   d uses base 2^31 with stride 'dstride', dlen elements
//   d is considered unsigned
//   p is prime
//   1.34*2^30 < p < 2^31
//   p0i = -1/p mod 2^32
//   R2 = 2^64 mod p
pub(crate) fn zint_mod_small_unsigned(
    d: &[u32], dlen: usize, dstride: usize, p: u32, p0i: u32, R2: u32) -> u32
{
    let z = mp_half(R2, p);   // 2^63 = Montgomery representation of 2^31
    // Let c = 2^31 - p. Since z = 2^63 mod p and p0i = -1/p
    // modulo 2^32, z*p0i is floor(2^63/p) modulo 2^32, i.e.
    // floor(c*2^32/p). Compute the public Shoup factor once.
    let factor = z.wrapping_mul(p0i);
    reduce_limbs(d, dlen, dstride, p, factor)
}

#[inline(always)]
fn reduce_limbs(d: &[u32], dlen: usize, dstride: usize, p: u32, factor: u32) -> u32 {
    let c = 0x8000_0000 - p;
    // The leading multiply would have a zero accumulator. Both
    // the starting position and the remaining trip count are public.
    let mut j = dlen * dstride;
    if j == 0 {
        return 0;
    }
    j -= dstride;
    let mut x = mp_set_u(d[j], p);
    #[cfg(all(feature = "experimental_compact", target_arch = "arm",
              target_feature = "thumb2", target_feature = "mclass"))]
    if j != 0 {
        assert!(dlen <= 65535 && dstride <= 1024);
        // SAFETY: the leading digit above bounds the descending indices.
        // With the public size limits the product cannot wrap. The loop
        // uses high31(x, factor) then subtracts (q+1)*p. Each signed
        // correction is register-only and the back edge counts digits.
        unsafe {
            core::arch::asm!(
                "2:",
                "uxth {lo}, {x}",
                "lsr {hi}, {x}, #16",
                "mul {q}, {lo}, {fh}",
                "mla {q}, {hi}, {fl}, {q}",
                "mul {lo}, {lo}, {fl}",
                "mul {hi}, {hi}, {fh}",
                "add {q}, {q}, {lo}, lsr #16",
                "add {q}, {hi}, {q}, lsr #16",
                "subs {j}, {j}, {step}",
                "ldr {lo}, [{d}, {j}, lsl #2]",
                "mvn {q}, {q}",
                "mul {x}, {x}, {c}",
                "mla {x}, {q}, {p}, {x}",
                // For x < B = 2^31, the quotient error is below one.
                // Normalize the residual minus p into [-p,0), then
                // add a raw digit < B. The sum fits in [-p,B).
                // Adding p only when negative keeps x in [0,B).
                // Preserve the public SUBS flags until BNE.
                "bic {hi}, {p}, {x}, asr #31",
                "sub {x}, {x}, {hi}",
                "add {x}, {x}, {lo}",
                "and {hi}, {p}, {x}, asr #31",
                "add {x}, {x}, {hi}",
                "bne 2b",
                x = inout(reg) x, j = inout(reg) j => _, step = in(reg) dstride,
                d = in(reg) d.as_ptr(), p = in(reg) p, c = in(reg) c,
                fl = in(reg) factor & 65535, fh = in(reg) factor >> 16,
                hi = out(reg) _, lo = out(reg) _, q = out(reg) _,
                options(nostack, readonly),
            );
        }
        // B < 2p. One final subtraction suffices.
        x = mp_set_u(x, p);
    }
    #[cfg(not(all(feature = "experimental_compact", target_arch = "arm",
                  target_feature = "thumb2", target_feature = "mclass")))]
    while j > 0 {
        j -= dstride;
        // q underestimates floor(x*c/p) by at most one. The
        // residual lies in [0,2p), so the low word is exact.
        // p > 1.34*2^30 implies c/p < 1/2, hence factor < 2^31.
        let q = if cfg!(all(feature = "experimental_compact", any(target_arch = "arm", test))) {
            high31(x, factor)
        } else {
            (super::mp31::short_product(x, factor) >> 32) as u32
        };
        x = mp_set_u(x.wrapping_mul(c).wrapping_sub(q.wrapping_mul(p)), p);
        x = super::mp31::mp_add(x, mp_set_u(d[j], p), p);
    }
    x
}

// Reduce a big integer d modulo a small integer p.
//   d uses base 2^31 with stride 'dstride', dlen elements
//   d is considered signed
//   p is prime
//   1.34*2^30 < p < 2^31
//   p0i = -1/p mod 2^32
//   R2 = 2^64 mod p
//   Rx = 2^(31*len(d)) mod p
pub(crate) fn zint_mod_small_signed(
    d: &[u32], dlen: usize, dstride: usize,
    p: u32, p0i: u32, R2: u32, Rx: u32) -> u32
{
    if dlen == 0 {
        return 0;
    }
    let r = zint_mod_small_unsigned(d, dlen, dstride, p, p0i, R2);
    mp_sub(r, Rx & (d[dstride * (dlen - 1)] >> 30).wrapping_neg(), p)
}

// Add a*s to d.
//   d uses base 2^31, stride 'dstride', unsigned
//   a uses base 2^31, stride 1, unsigned
//   0 <= s < 2^31
// On input, d[] contains the same number of elements as a[], but it has
// room for one extra word, which is set by this function.
#[cfg_attr(feature = "experimental_compact", inline(always))]
pub(crate) fn zint_add_mul_small(
    d: &mut [u32], dstride: usize, a: &[u32], s: u32)
{
    #[cfg(all(feature = "experimental_compact", target_arch = "arm",
              target_feature = "thumb2", target_feature = "mclass"))]
    {
        // Public lengths bound both the index product and the final store.
        assert!(a.len() <= 65535 && dstride <= 1024 && a.len() * dstride < d.len());
        if a.is_empty() {
            d[0] = 0;
            return;
        }
        // SAFETY: the exclusive output extends through a.len()*dstride.
        // The input is read once in order. Each loop is accumulate31
        // with the two halves of s kept in registers. Only ADDS sets
        // the carry used by ADC. Bit 31 joins that carry in the last ORR.
        // Each expansion consumes exactly one source limb and
        // advances both pointers. Carry is live across expansions.
        macro_rules! crt_step {
            () => {
                concat!(
                    "ldr {v}, [{src}], #4\n",
                    "ldr {lo}, [{dst}]\n",
                    "uxth {vl}, {v}\n",
                    "lsr {vh}, {v}, #16\n",
                    "add {lo}, {lo}, {cc}\n",
                    "mul {v}, {v}, {s}\n",
                    "mul {cc}, {vh}, {sl}\n",
                    "mla {cc}, {vl}, {sh}, {cc}\n",
                    "mul {vl}, {vl}, {sl}\n",
                    "adds {lo}, {lo}, {v}\n",
                    "add {cc}, {cc}, {vl}, lsr #16\n",
                    "mul {vh}, {vh}, {sh}\n",
                    "adc {cc}, {vh}, {cc}, lsr #16\n",
                    "lsr {v}, {lo}, #31\n",
                    "bic {lo}, {lo}, #0x80000000\n",
                    "orr {cc}, {v}, {cc}, lsl #1\n",
                    "str {lo}, [{dst}]\n",
                    "add {dst}, {dst}, {step}\n",
                )
            };
        }
        unsafe {
            core::arch::asm!(
                "mov {cc}, #0",

                // Only the public limb count controls the block and tail loops.
                "cmp {count}, #8",
                "blo 3f",
                "2:",
                ".rept 8",
                crt_step!(),
                ".endr",
                "sub {count}, {count}, #8",
                "cmp {count}, #8",
                "bhs 2b",
                "3:",
                "cmp {count}, #0",
                "beq 5f",
                "4:",
                crt_step!(),
                "subs {count}, {count}, #1",
                "bne 4b",
                "5:",
                "str {cc}, [{dst}]",
                src = inout(reg) a.as_ptr() => _, dst = inout(reg) d.as_mut_ptr() => _,
                count = inout(reg) a.len() => _, step = in(reg) dstride * 4,
                s = in(reg) s, sl = in(reg) s & 65535, sh = in(reg) s >> 16,
                cc = out(reg) _, v = out(reg) _, vl = out(reg) _, vh = out(reg) _,
                lo = out(reg) _, options(nostack),
            );
        }
    }
    #[cfg(not(all(feature = "experimental_compact", target_arch = "arm",
                  target_feature = "thumb2", target_feature = "mclass")))]
    {
        let mut cc = 0u32;
        let mut j = 0;
        for i in 0..a.len() {
            // The incoming carry and destination limb are both below 2^31.
            (d[j], cc) = accumulate31(s, a[i], d[j] + cc);
            j += dstride;
        }
        d[j] = cc;
    }
}

// Normalize a modular big integer around 0: if x > floor(m/2), then x is
// replaced with x - m; otherwise, x is untouched. Source x should be
// non-negative and lower than m.
// x has stride 'xstride'. m has stride 1. Both values contain the same
// number of elements.
pub(crate) fn zint_norm_zero(x: &mut [u32], xstride: usize, m: &[u32]) {
    // Compare floor(m/2) with x from the low end. In radix 2^31
    // each signed difference fits in i32 including the incoming
    // borrow. The final borrow is one exactly when x > floor(m/2).
    let mut borrow = 0;
    let mut j = 0;
    for i in 0..m.len() {
        let next = m.get(i + 1).copied().unwrap_or(0);
        let half = (m[i] >> 1) | ((next & 1) << 30);
        borrow = half.wrapping_sub(x[j]).wrapping_sub(borrow) >> 31;
        j += xstride;
    }
    let mut cc = 0;
    let mk = 0u32.wrapping_sub(borrow);
    // LLVM otherwise versions the loop on the final borrow, skipping
    // the modulus loads when the subtraction is masked off.
    #[cfg(feature = "experimental_compact")]
    let mk = core::hint::black_box(mk);
    j = 0;
    for i in 0..m.len() {
        let xw = x[j].wrapping_sub(m[i] & mk).wrapping_sub(cc);
        x[j] = xw & 0x7FFFFFFF;
        j += xstride;
        cc = xw >> 31;
    }
}

// The CRT multiplier is public and depends only on the prime index.
#[cfg(feature = "experimental_compact")]
const CRT_FACTORS: [(u32, u32); PRIMES.len()] = {
    let mut out = [(0, 0); PRIMES.len()];
    let mut i = 1;
    while i < PRIMES.len() {
        let p = PRIMES[i].p;
        let s = PRIMES[i].s;
        // f = -s/p mod 2^32. Thus p*f + s is divisible by 2^32.
        // Only the constant evaluator needs the wide product.
        let f = s.wrapping_mul(PRIMES[i].p0i);
        out[i] = ((((p as u64) * (f as u64) + s as u64) >> 32) as u32, f);
        i += 1;
    }
    out
};

// Rebuild several integers from their RNS representation. There are
// 'num_sets' sets of 'n' integers. Within each set, the n integers
// are interleaved, so that words of a given integer occur every n
// slots in RAM (i.e. each integer has stride 'n'). The sets are
// consecutive in RAM. Each integer has xlen elements. Thus, the
// input/output data uses num_sets*n*xlen words in total.
//
// If 'normalized_signed' is true, then the output values are normalized
// into the [-m/2, +m/2] interval (where m is the product of all small
// prime moduli); otherwise, returned values are in [0, m-1].
//
// tmp[] is used to store temporary values and must have size at least
// xlen elements.
pub(crate) fn zint_rebuild_CRT(xx: &mut [u32], xlen: usize, n: usize,
    num_sets: usize, normalize_signed: bool, tmp: &mut [u32])
{
    tmp[0] = PRIMES[0].p;
    for (i, prime) in PRIMES[..xlen].iter().enumerate().skip(1) {
        // At entry of each iteration:
        //  - the first i words of each integer have been converted
        //  - the first i words of tmp[] contain the product of the
        //    first i prime moduli (denoted q in later comments)
        let p = prime.p;
        let p0i = prime.p0i;
        // All coefficients and sets use the same public radix factor.
        let factor = mp_half(prime.R2, p).wrapping_mul(p0i);
        let s = prime.s;
        // All residues at this level use the same public CRT multiplier.
        // Reuse the NTT quotient approximation with the public factors.
        #[cfg(feature = "experimental_compact")]
        let (b, sf) = CRT_FACTORS[i];
        #[cfg(not(feature = "experimental_compact"))]
        let (b, sf) = (0, 0);
        for j in 0..num_sets {
            let set_base = j * (n * xlen);
            for k in 0..n {
                // We are processing x (integer number k in set j).
                // x starts at offset j*(n*xlen) + k and has stride n.
                //
                // Let q_i = prod_{m<i} p_m (the products of the
                // previous primes). At this point, we have rebuilt
                // xq_i = x mod q_i, in the first i elements of x. In
                // element i we have xp_i = x mod p_i. We compute x
                // modulo q_{i+1} as:
                //   xq_{i+1} = xq_i + q_i*(s_i*(xp_i - xq_i) mod p_i)
                // with s_i = 1/q_i mod p_i.
                let xq = &mut xx[set_base + k..];
                let xp = xq[i * n];
                let xr = reduce_limbs(xq, i, n, p, factor);
                let delta = mp_sub(xp, xr, p);
                let xt = if cfg!(feature = "experimental_compact") {
                    super::poly::root_product(delta, b, sf, p)
                } else {
                    super::mp31::montgomery_product(s, delta, p, p0i)
                };
                zint_add_mul_small(xq, n, &tmp[..i], xt);
            }
        }

        // The last product is used only for signed normalization.
        // The unsigned caller reinitializes this scratch in zint_bezout.
        if normalize_signed || i + 1 < xlen {
            tmp[i] = zint_mul_small(&mut tmp[0..i], p);
        }
    }

    // Apply signed normalization if requested.
    if normalize_signed {
        for j in 0..num_sets {
            for k in 0..n {
                zint_norm_zero(&mut xx[j * n * xlen + k..], n, &tmp[..xlen]);
            }
        }
    }
}

// Negate a big integer conditionally: value a is replaced with -a if
// ctl == 0xFFFFFFFF; if ctl == 0, then a is unchanged. a[] is in base 2^31,
// stride 1, unsigned.
fn zint_negate(a: &mut [u32], ctl: u32) {
    let m = ctl >> 1;
    let mut cc = ctl;
    for aw in a.iter_mut() {
        let z = (*aw ^ m).wrapping_sub(cc);
        cc = z >> 31;
        *aw = z & 0x7FFFFFFF;
    }
}

// Replace a and b with (a*xa + b*xb)/2^31 and (a*ya + b*yb)/2^31,
// respectively. The low bits are dropped.
// The two values are then replaced with their respective absolute values.
// Returned are (nega, negb):
//   nega    0xFFFFFFFF if (a*xa + b*xb)/2^31 < 0, 0 otherwise
//   negb    0xFFFFFFFF if (a*ya + b*yb)/2^31 < 0, 0 otherwise
// Coefficients xa, xb, ya and yb may range up to 2^31 in absolute value
// (i.e. they are in [-2^31,+2^31], with both limits included).
fn zint_co_lin_div31_abs(a: &mut [u32], b: &mut [u32],
    xa: i64, xb: i64, ya: i64, yb: i64) -> (u32, u32)
{
    let mut cca = 0i64;
    let mut ccb = 0i64;
    let nlen = a.len();
    for i in 0..nlen {
        let aw = a[i];
        let bw = b[i];
        let za = mul_limb(aw, xa).wrapping_add(
            mul_limb(bw, xb)).wrapping_add(cca as u64);
        let zb = mul_limb(aw, ya).wrapping_add(
            mul_limb(bw, yb)).wrapping_add(ccb as u64);
        if i > 0 {
            a[i - 1] = (za as u32) & 0x7FFFFFFF;
            b[i - 1] = (zb as u32) & 0x7FFFFFFF;
        }
        cca = (za as i64) >> 31;
        ccb = (zb as i64) >> 31;
    }
    a[nlen - 1] = (cca as u32) & 0x7FFFFFFF;
    b[nlen - 1] = (ccb as u32) & 0x7FFFFFFF;

    let nega = (cca >> 63) as u32;
    let negb = (ccb >> 63) as u32;
    zint_negate(a, nega);
    zint_negate(b, negb);
    (nega, negb)
}

// The co-linear reduction takes a radix-2^31 limb and a signed
// coefficient in [-2^31, 2^31], including both endpoints.
#[inline(always)]
fn linear_product(x: u32, y: i64) -> u64 {
    if !cfg!(feature = "experimental_compact") {
        return mul_limb(x, y);
    }
    // Split the middle term before adding the signed cross product.
    // For yh in [-32768, 32767] the sum u fits in i32. The positive
    // endpoint yh = 32768 forces yl = t = 0, so it also fits.
    let xl = x & 65535;
    let xh = x >> 16;
    let yl = y as u32 & 65535;
    let yh = (y >> 16) as i32;
    let t = xh * yl + ((xl * yl) >> 16);
    let u = (xl as i32) * yh + (t & 65535) as i32;
    let hi = xh as i32 * yh + (t >> 16) as i32 + (u >> 16);
    u64::from(x.wrapping_mul(y as u32)) | ((hi as u64) << 32)
}

// Finish modular reduction. Rules:
//   if neg == 0xFFFFFFFF, then -m <= a < 0
//   if neg == 0x00000000, then 0 <= a < 2*m
// If neg == 0, then the top word of a[] is allowed to use 32 bits.
fn zint_finish_mod(a: &mut [u32], m: &[u32], neg: u32) {
    // First pass: compare a with m (assuming that neg == 0); cc
    // is set to 1 if a < m, 0 otherwise. Note: if the top word of a
    // uses 32 bits, then subtracting m must yield a 31-bit value,
    // since a < 2*m.
    let mut cc = 0u32;
    for (aw, mw) in a.iter().zip(m) {
        cc = aw.wrapping_sub(*mw).wrapping_sub(cc) >> 31;
    }

    // If neg == 0xFFFFFFFF, then we must add m (regardless of cc).
    // If neg == 0x00000000 and cc == 0, then we must subtract m.
    // If neg == 0x00000000 and cc == 1, then we must do nothing.
    //
    // The loop below conditionally subtracts either m or -m from a.
    // If neg != 0, then the XOR of m[] with 0x7FFFFFFF and the initial
    // carry of 1 turn m into -m in the subtraction, with the net effect
    // of adding m. If neg == 0 and cc == 0, then ym == 0xFFFFFFFF and
    // we subtract m. If neg == 0 and cc == 1, then ym == 0 and the
    // initial carry is 0, hence the value is not modified.
    let xm = neg >> 1;
    let ym = neg | cc.wrapping_sub(1);
    cc = neg & 1;
    for (aw, mw) in a.iter_mut().zip(m) {
        let z = aw.wrapping_sub((*mw ^ xm) & ym).wrapping_sub(cc);
        *aw = z & 0x7FFFFFFF;
        cc = z >> 31;
    }
}

// Replace a and b with (a*xa + b*xb)/2^31 mod m and
// (a*ya + b*yb)/2^31 mod m, respectively. Modulus m must be odd;
// m0i = -1/m[0] mod 2^31. Coefficients xa, xb, ya and yb must be
// such that:
//    -2^31 <= xa <= +2^31
//    -2^31 <= xb <= +2^31
//    -2^31 <= ya <= +2^31
//    -2^31 <= yb <= +2^31
//    -2^31 <= xa + xb <= +2^31
//    -2^31 <= ya + yb <= +2^31
fn zint_co_lin_mod(a: &mut [u32], b: &mut [u32],
    m: &[u32], m0i: u32, xa: i64, xb: i64, ya: i64, yb: i64)
{
    // These operations are actually four combined Montgomery multiplications.
    let mut cca: i64;
    let mut ccb: i64;
    let fa = a[0].wrapping_mul(xa as u32).wrapping_add(
        b[0].wrapping_mul(xb as u32)).wrapping_mul(m0i) & 0x7FFFFFFF;
    let fb = a[0].wrapping_mul(ya as u32).wrapping_add(
        b[0].wrapping_mul(yb as u32)).wrapping_mul(m0i) & 0x7FFFFFFF;
    let nlen = a.len();
    assert_eq!(nlen, b.len());
    assert_eq!(nlen, m.len());
    // The first digit contributes only a carry to each result.
    {
        let aw = a[0];
        let bw = b[0];
        let mw = m[0];
        let za = linear_product(aw, xa).wrapping_add(
            linear_product(bw, xb)).wrapping_add(
            product31(mw, fa));
        let zb = linear_product(aw, ya).wrapping_add(
            linear_product(bw, yb)).wrapping_add(
            product31(mw, fb));
        cca = (za as i64) >> 31;
        ccb = (zb as i64) >> 31;
    }
    for i in 1..nlen {
        let aw = a[i];
        let bw = b[i];
        let mw = m[i];
        let za = linear_product(aw, xa).wrapping_add(
            linear_product(bw, xb)).wrapping_add(
            product31(mw, fa)).wrapping_add(cca as u64);
        let zb = linear_product(aw, ya).wrapping_add(
            linear_product(bw, yb)).wrapping_add(
            product31(mw, fb)).wrapping_add(ccb as u64);
        a[i - 1] = (za as u32) & 0x7FFFFFFF;
        b[i - 1] = (zb as u32) & 0x7FFFFFFF;
        cca = (za as i64) >> 31;
        ccb = (zb as i64) >> 31;
    }
    a[nlen - 1] = cca as u32;
    b[nlen - 1] = ccb as u32;

    // The loop computed in a[]:
    //   a*xa + b*xb + m*fa
    // with:
    //   0 <= a <= m-1
    //   0 <= b <= m-1
    //   -2^31 <= xa <= +2^31
    //   -2^31 <= xb <= +2^31
    //   0 <= m <= 2^(31*n)-1
    //   0 <= fa <= 2^31-1
    // For a result z such that:
    //   -2^31*(m-1) <= z <= 2^31*m + (2^31-1)*m
    // and also:
    //   z = 0 mod 2^31
    // yielding a result z/2^31 such that:
    //   -(m - 1) <= z/2^31 <= 2*m - 1
    // Thus, we only need to add m or subtract m once in order to get
    // a fully reduced result (in [0,m-1]).
    zint_finish_mod(a, m, (cca >> 63) as u32);
    zint_finish_mod(b, m, (ccb >> 63) as u32);
}

// Given x (odd), compute -1/x mod 2^31.
fn ninv31(x: u32) -> u32 {
    let y = 2u32.wrapping_sub(x);
    let y = y.wrapping_mul(2u32.wrapping_sub(x.wrapping_mul(y)));
    let y = y.wrapping_mul(2u32.wrapping_sub(x.wrapping_mul(y)));
    let y = y.wrapping_mul(2u32.wrapping_sub(x.wrapping_mul(y)));
    let y = y.wrapping_mul(2u32.wrapping_sub(x.wrapping_mul(y)));
    y.wrapping_neg() & 0x7FFFFFFF
}

// Extended GCD between two positive integers x and y. The two
// integers must be odd. Returned value is 0xFFFFFFFF if the GCD is 1, 0
// otherwise. When 0xFFFFFFFF is returned, arrays u and v are filled with
// values such that:
//   0 <= u <= y
//   0 <= v <= x
//   x*u - y*v = 1
// (Note: u == y is possible only if y == 1; similarly, v == x may
// happen only if x == 1.)
// x and y must use the same number of words.
// The temporary array tmp[] must be large enough to accommodate 4
// extra values with the same size as x and y.
pub(crate) fn zint_bezout(u: &mut [u32], v: &mut [u32],
    x: &[u32], y: &[u32], tmp: &mut [u32]) -> u32
{
    let nlen = x.len();
    if nlen == 0 {
        return 0;
    }

    // Algorithm is basically the optimized binary GCD as described in:
    //    https://eprint.iacr.org/2020/972
    // The paper shows that with registers of size 2*k bits, one can do
    // k-1 inner iterations and get a reduction by k-1 bits. In fact, it
    // also works with registers of 2*k-1 bits (though not 2*k-2; the
    // "upper half" of the approximation must have at least one extra
    // bit). Here, we want to perform 31 inner iterations (since that maps
    // well to Montgomery reduction with our 31-bit words) so we must use
    // 63-bit approximations.
    //
    // We also slightly expand the original algorithm by maintaining four
    // coefficients (u0, u1, v0 and v1) instead of the two coefficients
    // (u, v), because we want a full Bezout relation, not just a modular
    // inverse.

    // We set up integers u0, v0, u1, v1, a and b. Throughout the algorithm,
    // they maintain the following invariants:
    //   a = x*u0 - y*v0
    //   b = x*u1 - y*v1
    //   0 <= a <= x
    //   0 <= b <= y
    //   0 <= u0 < y
    //   0 <= v0 < x
    //   0 <= u1 <= y
    //   0 <= v1 < x
    let u1 = u;
    let v1 = v;
    let (u0, tmp) = tmp.split_at_mut(nlen);
    let (v0, tmp) = tmp.split_at_mut(nlen);
    let (a, tmp) = tmp.split_at_mut(nlen);
    let (b, _) = tmp.split_at_mut(nlen);

    // Initial values:
    //   a = x   u0 = 1   v0 = 0
    //   b = y   u1 = y   v1 = x - 1
    a.copy_from_slice(x);
    b.copy_from_slice(y);
    u0.fill(0);
    u0[0] = 1;
    u1.copy_from_slice(y);
    v0.fill(0);
    v1.copy_from_slice(x);
    v1[0] = x[0] - 1;      // x is odd, so no possible overflow

    // Coefficients for Montgomery reduction.
    let x0i = ninv31(x[0]);
    let y0i = ninv31(y[0]);

    // Each operand is up to 31*nlen bits, and the total is reduced by
    // at least 31 bits at each outer iteration.
    let mut num = 62 * nlen + 31;
    while num >= 31 {
        fn_dsa_comm::progress();
        num -= 31;

        // Extract the top 32 bits of a and b: if j is such that:
        //   2^(j-1) <= max(a,b) < 2^j
        // then we want:
        //   xa = (2^31)*floor(a / 2^(j-32)) + (a mod 2^31)
        //   xb = (2^31)*floor(a / 2^(j-32)) + (b mod 2^31)
        // (if j < 63 then xa = a and xb = b).
        let mut c0 = 0xFFFFFFFFu32;
        let mut c1 = 0xFFFFFFFFu32;
        let mut cp = 0xFFFFFFFFu32;
        let mut a0 = 0u32;
        let mut a1 = 0u32;
        let mut b0 = 0u32;
        let mut b1 = 0u32;
        // Ideally we should use a.iter().zip(b).rev(), but it makes the
        // borrower unhappy later on.
        for i in (0..a.len()).rev() {
            let aw = a[i];
            let bw = b[i];
            a1 ^= c1 & (a1 ^ aw);
            a0 ^= c0 & (a0 ^ aw);
            b1 ^= c1 & (b1 ^ bw);
            b0 ^= c0 & (b0 ^ bw);
            cp = c0;
            c0 = c1;
            c1 &= (((aw | bw) + 0x7FFFFFFF) >> 31).wrapping_sub(1);
        }

        // Possible situations:
        //   cp = 0, c0 = 0, c1 = 0
        //     j >= 63, top words of a and b are in a0:a1 and b0:b1
        //     (a1 and b1 are highest, a1|b1 != 0)
        //
        //   cp = -1, c0 = 0, c1 = 0
        //     32 <= j <= 62, a0:a1 and b0:b1 contain a and b, exactly
        //
        //   cp = -1, c0 = -1, c1 = 0
        //     j <= 31, a0 and a1 both contain a, b0 and b1 both contain b
        //
        // When j >= 63, we align the top words to ensure that we get the
        // full 32 bits. We also take care to always call lzcnt() with a
        // non-zero operand.
        let s = lzcnt(a1 | b1 | ((cp & c0) >> 1));
        let ha = (a1 << s) | (a0 >> (31 - s));
        let hb = (b1 << s) | (b0 >> (31 - s));

        // If j <= 62, then we instead use the non-aligned bits.
        let ha = ha ^ (cp & (ha ^ a1));
        let hb = hb ^ (cp & (hb ^ b1));

        // If j <= 31, then all of the above was bad, and we simply
        // clear the upper bits.
        let ha = ha & !c0;
        let hb = hb & !c0;

        // Assemble the approximate values xa and xb (63 bits each).
        let mut xa = ((ha as u64) << 31) | (a[0] as u64);
        let mut xb = ((hb as u64) << 31) | (b[0] as u64);
        
        // Compute reduction factors:
        //   a' = a*f0 + b*g0
        //   b' = a*f1 + b*g1
        // such that a' and b' are both multiples of 2^31, but are only
        // marginally larger than a and b.
        // Each coefficient is in the -(2^31-1)..+2^31 range. To keep them
        // on 32-bit values, we compute pa+(2^31-1)... and so on.
        // As noted in the paper (section A.1), after 31 iterations,
        // we have |f0| + |g0| <= 2^31, and also |f1| + |g1| <= 2^31,
        // which fits in the usage conditions of zint_co_lin_div31_abs()
        // and zint_co_lin_mod().
        let mut fg0 = 1u64;
        let mut fg1 = 1u64 << 32;
        for _ in 0..31 {
            let a_odd = (xa & 1).wrapping_neg();
            let swap = a_odd & (((xa.wrapping_sub(xb) as i64) >> 63) as u64);
            let t1 = swap & (xa ^ xb);
            xa ^= t1;
            xb ^= t1;
            let t2 = swap & (fg0 ^ fg1);
            fg0 ^= t2;
            fg1 ^= t2;
            xa = xa.wrapping_sub(a_odd & xb);
            fg0 = fg0.wrapping_sub(a_odd & fg1);
            xa >>= 1;
            fg1 <<= 1;
        }

        // Split update factors.
        fg0 = fg0.wrapping_add(0x7FFFFFFF7FFFFFFF);
        fg1 = fg1.wrapping_add(0x7FFFFFFF7FFFFFFF);
        let f0 = ((fg0 & 0xFFFFFFFF) as i64) - 0x7FFFFFFF;
        let g0 = ((fg0 >> 32) as i64) - 0x7FFFFFFF;
        let f1 = ((fg1 & 0xFFFFFFFF) as i64) - 0x7FFFFFFF;
        let g1 = ((fg1 >> 32) as i64) - 0x7FFFFFFF;

        // Apply the update factors.
        let (nega, negb) = zint_co_lin_div31_abs(a, b, f0, g0, f1, g1);
        let f0 = f0 - ((f0 + f0) & ((nega as i64) | ((nega as i64) << 32)));
        let g0 = g0 - ((g0 + g0) & ((nega as i64) | ((nega as i64) << 32)));
        let f1 = f1 - ((f1 + f1) & ((negb as i64) | ((negb as i64) << 32)));
        let g1 = g1 - ((g1 + g1) & ((negb as i64) | ((negb as i64) << 32)));
        zint_co_lin_mod(u0, u1, y, y0i, f0, g0, f1, g1);
        zint_co_lin_mod(v0, v1, x, x0i, f0, g0, f1, g1);
    }

    // b contains GCD(x,y), provided that x and y were indeed odd.
    // Result is correct if the GCD is 1.
    let mut r = b[0] ^ 1;
    for i in 1..b.len() {
        r |= b[i];
    }

    r |= (x[0] & y[0] & 1) ^ 1;
    ((r | r.wrapping_neg()) >> 31).wrapping_sub(1)
}

// lzcnt(x) returns the number of leading zero bits of x. This function
// assumes that x != 0. There are dedicated opcodes for this operation
// on x86 (bsr and lzcnt) and aarch64 (clz); they are constant-time for
// all CPUs we care about. On other architectures, we use a slower but
// safe function. On RISC-V, there is an appropriate opcode in the Zbb
// extension, which is not part of the default riscv64 architecture.
//
// Note: on x86 without lzcnt, x.leading_zeros() uses bsr but has a
// conditional for the case of a zero input, that bsr does not handle
// properly; since we always use it with a non-zero input, this does not
// contradict constant-time discipline.

#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm64ec"))]
const fn lzcnt(x: u32) -> u32 {
    x.leading_zeros()
}

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm64ec")))]
const fn lzcnt(x: u32) -> u32 {
    use super::mp31::tbmask;
    let m = tbmask((x >> 16).wrapping_sub(1));
    let s = m & 16;
    let x = (x >> 16) ^ (m & (x ^ (x >> 16)));

    let m = tbmask((x >>  8).wrapping_sub(1));
    let s = s | (m &  8);
    let x = (x >>  8) ^ (m & (x ^ (x >>  8)));

    let m = tbmask((x >>  4).wrapping_sub(1));
    let s = s | (m &  4);
    let x = (x >>  4) ^ (m & (x ^ (x >>  4)));

    let m = tbmask((x >>  2).wrapping_sub(1));
    let s = s | (m &  2);
    let x = (x >>  2) ^ (m & (x ^ (x >>  2)));

    // At this point, x fits on 2 bits. Number of leading zeros is then:
    //   x = 0   -> 2
    //   x = 1   -> 1
    //   x = 2   -> 0
    //   x = 3   -> 0
    let s = s.wrapping_add(2u32.wrapping_sub(x) & ((x.wrapping_sub(3) >> 2)));

    s as u32
}

// bitlength(x) returns the length of x, in bits. The bit length of
// zero is zero.
//
// On recent x86, the lzcnt opcode can be used; it can be assumed to be
// constant-time, and it properly handles an input of zero. We access that
// opcode through the standard leading_zeros() function. Similarly, on
// aarch64, the clz opcode is appropriate.
//
// On older x86, the bsr opcode is used, but it does not support an input
// of zero, and we thus have to use an extra trick to handle that case.
//
// On systems which are neither x86 nor aarch64, we fallback to our generic
// lzcnt() function.
#[cfg(any(
    all(target_arch = "x86", target_feature = "lzcnt"),
    all(target_arch = "x86_64", target_feature = "lzcnt"),
    target_arch = "aarch64",
    target_arch = "arm64ec",
    ))]
pub(crate) const fn bitlength(x: u32) -> u32 {
    32 - x.leading_zeros()
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(target_feature = "lzcnt")))]
pub(crate) const fn bitlength(x: u32) -> u32 {
    (31 + ((x | x.wrapping_neg()) >> 31)) - (x | 1).leading_zeros()
}

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm64ec")))]
pub(crate) const fn bitlength(x: u32) -> u32 {
    32 - lzcnt(x)
}

// Add k*(2^sc)*y to x. Slices x and y do not necessarily have the same
// length, but x MUST NOT be shorter than y. Result is truncated (if
// needed) to the size of x. Scale factor sc is provided as sch and scl,
// such that sc = 31*sch + scl, and scl is in the 0 to 30 range.
//
// x and y are considered signed (using two's complement). They do not
// necessarily have the same length, but they share the same stride
// ('xystride'). Factor k is itself signed.
pub(crate) fn zint_add_scaled_mul_small(
    x: &mut [u32], xlen: usize, y: &[u32], ylen: usize, xystride: usize,
    k: i32, sch: u32, scl: u32)
{
    let sch = sch as usize;
    if ylen == 0 || sch >= xlen {
        return;
    }
    let ysign = (y[(ylen - 1) * xystride] >> 30).wrapping_neg() >> 1;
    let mut tw = 0u32;
    let mut cc = 0i32;
    let ija = sch * xystride;
    let mut i = ija;
    for u in sch..xlen {
        let j = i - ija;
        let wy = if u < (sch + ylen) { y[j] } else { ysign };
        let wys = ((wy << scl) & 0x7FFFFFFF) | tw;
        tw = wy >> (31 - scl);
        let z = (mul_limb(wys, i64::from(k)) as i64) + (x[i] as i64) + (cc as i64);
        x[i] = (z as u32) & 0x7FFFFFFF;
        cc = (z >> 31) as i32;
        i += xystride;
    }
}

// Subtract (2^sc)*y from x. Slices x and y do not necessarily have the same
// length, but x MUST NOT be shorter than y. x and y share the same stride
// ('xystride'). Result is truncated (if needed) to the size of x. Scale
// factor sc is provided as sch and scl, such that sc = 31*sch + scl, and
// scl is in the 0 to 30 range.
//
// x and y are considered signed (using two's complement).
pub(crate) fn zint_sub_scaled(x: &mut [u32], xlen: usize,
    y: &[u32], ylen: usize, xystride: usize, sch: u32, scl: u32)
{
    let sch = sch as usize;
    if ylen == 0 || sch >= xlen {
        return;
    }
    let ysign = (y[(ylen - 1) * xystride] >> 30).wrapping_neg() >> 1;
    let mut tw = 0u32;
    let mut cc = 0u32;
    let ija = sch * xystride;
    let mut i = ija;
    for u in sch..xlen {
        let j = i - ija;
        let wy = if u < (sch + ylen) { y[j] } else { ysign };
        let wys = ((wy << scl) & 0x7FFFFFFF) | tw;
        tw = wy >> (31 - scl);
        let z = x[i].wrapping_sub(wys).wrapping_sub(cc);
        x[i] = z & 0x7FFFFFFF;
        cc = z >> 31;
        i += xystride;
    }
}

// ========================================================================

#[cfg(test)]
mod tests {

    use super::{zint_bezout};
    use num_bigint::{BigInt, Sign};
    use sha2::{Sha256, Digest};
    use core::convert::TryFrom;
    use num_traits::cast::ToPrimitive;

    #[cfg(feature = "experimental_compact")]
    #[test]
    fn radix31_carries() {
        use super::{accumulate31, zint_add_mul_small};
        let max = 0x7fff_ffffu32;
        for x in [0, 1, 65535, 65536, max - 1, max] {
            for y in [0, 1, 65535, 65536, max - 1, max] {
                for add in [0, 1, max, max + 1, 2 * max] {
                    let wide = u64::from(x) * u64::from(y) + u64::from(add);
                    assert_eq!(accumulate31(x, y, add), (wide as u32 & max, (wide >> 31) as u32));
                }
                let mut d = [max; 13];
                let mut expected = d;
                let mut cc = 0;
                for j in 0..4 {
                    let z = u64::from(x) * u64::from(y) + u64::from(max) + cc;
                    expected[3 * j] = z as u32 & max;
                    cc = z >> 31;
                }
                expected[12] = cc as u32;
                zint_add_mul_small(&mut d, 3, &[x; 4], y);
                assert_eq!(d, expected);
            }
        }
    }

    #[cfg(feature = "experimental_compact")]
    #[test]
    fn compact_limb_products() {
        use super::{PRIMES, high31, mp_half, product31, zint_add_mul_small};
        for prime in PRIMES.iter() {
            let factor = mp_half(prime.R2, prime.p).wrapping_mul(prime.p0i);
            assert!(factor < 1 << 31);
        }
        let max = 0x7FFF_FFFF;
        let values = [0, 1, 0xFFFF, 0x1_0000, 0x7FFF_0000, max - 1, max];
        for x in values {
            for y in values {
                let expected = u64::from(x) * u64::from(y);
                assert_eq!(product31(x, y), expected);
                assert_eq!(high31(x, y), (expected >> 32) as u32);
            }
        }
        // (B^2 - 1) * ((B - 1) + 1) with B = 2^31. The second
        // destination digit and its incoming carry are both maximal.
        let mut d = [max, u32::MAX, max, u32::MAX, 0];
        zint_add_mul_small(&mut d, 2, &[max, max], max);
        assert_eq!(d, [0, u32::MAX, max, u32::MAX, max]);
    }

    fn zint_to_big(x: &[u32], tmp: &mut [u32]) -> BigInt {
        let n = x.len();
        let t = &mut tmp[0..n];
        t.fill(0);
        for i in 0..n {
            let w = x[i];
            let j = i * 31;
            let k = j >> 5;
            let m = j & 31;
            t[k] |= w << m;
            if m > 1 {
               t[k + 1] |= w >> (32 - m); 
            }
        }
        BigInt::from_slice(Sign::Plus, &t)
    }

    fn check_bezout(u: &[u32], v: &[u32],
        x: &[u32], y: &[u32], tmp: &mut [u32])
    {
        let n = u.len();
        assert!(n == v.len());
        assert!(n == x.len());
        assert!(n == y.len());
        assert!(n <= tmp.len());
        let zu = zint_to_big(u, tmp);
        let zv = zint_to_big(v, tmp);
        let zx = zint_to_big(x, tmp);
        let zy = zint_to_big(y, tmp);
        assert!(&zu <= &zy);
        assert!(&zv <= &zx);
        let zr = &zx * &zu - &zy * &zv;
        assert!(zr.to_u64().unwrap() == 1);
    }

    const SZ: usize = 30;

    fn bezout_inner(sp: &str) {
        let bp = &hex::decode(sp).unwrap();
        let mut vp = [0u32; SZ];
        let mut acc = 0u64;
        let mut acc_len = 0;
        let mut j = 0;
        for i in 0..bp.len() {
            let w = bp[i] as u64;
            acc |= w << acc_len;
            acc_len += 8;
            if acc_len >= 31 {
                vp[j] = (acc as u32) & 0x7FFFFFFF;
                j += 1;
                acc >>= 31;
                acc_len -= 31;
            }
        }
        if acc_len > 0 {
            vp[j] = acc as u32;
            j += 1;
        }
        let vp = &mut vp[..j];

        let n = vp.len();
        let u = &mut [0u32; SZ][..n];
        let v = &mut [0u32; SZ][..n];
        let x = &mut [0u32; SZ][..n];
        let y = &mut [0u32; SZ][..n];
        let tmp = &mut [0u32; 4 * SZ][..(4 * n)];
        let mut sh = Sha256::new();
        for i in 0..20 {
            let mut j = 0;
            while j < n {
                sh.update(vp[0].to_le_bytes());
                sh.update((i as u32).to_le_bytes());
                sh.update((j as u32).to_le_bytes());
                let buf = sh.finalize_reset();
                for k in 0..8 {
                    let w = u32::from_le_bytes(*<&[u8; 4]>::try_from(&buf[4*k..4*k+4]).unwrap()) & 0x7FFFFFFF;
                    x[j] = w;
                    j += 1;
                    if j >= n {
                        break;
                    }
                }
            }
            x[0] |= 1;
            y.copy_from_slice(vp);
            assert!(zint_bezout(u, v, x, y, tmp) == 0xFFFFFFFF);
            check_bezout(u, v, x, y, tmp);
            y.copy_from_slice(x);
            x.copy_from_slice(vp);
            assert!(zint_bezout(u, v, x, y, tmp) == 0xFFFFFFFF);
            check_bezout(u, v, x, y, tmp);
        }
    }

    #[test]
    fn bezout() {
        bezout_inner("37ed04");
        bezout_inner("5106db2bd2");
        bezout_inner("0900d9559d44520e");
        bezout_inner("0590128e77e76691a25b");
        bezout_inner("6541a7e7da143c06d1ec1d340c");
        bezout_inner("078a89dc07876aa85c807b56e8e805");
        bezout_inner("41e2a0a7a806f150aab2dc130670cb5fd20f");
        bezout_inner("afbdf22375238ac3fa0726af4d0336d487ca76a0");
        bezout_inner("ef58f04bdc24d31021d432e85b6fd78098c76dd7628609");
        bezout_inner("595ca93d10e883e129cf67d49cb2e74e1fdadcd4bb76fc0e7e");
    }
}

#[cfg(test)]
#[test]
fn strided_residues_match_wide_arithmetic() {
    for prime in PRIMES.iter() {
        for stride in [1, 3, 16] {
            let mut words = [0xdeadbeefu32; 256];
            for (i, x) in words.iter_mut().step_by(stride).take(16).enumerate() {
                *x = [0, prime.p - 1, prime.p, 0x7fff_ffff, 1][i % 5];
            }
            for len in 0..=16 {
                let expected = (0..len).rev().fold(0u64, |acc, i| {
                    ((acc << 31) + u64::from(words[i * stride])) % u64::from(prime.p)
                });
                assert_eq!(
                    zint_mod_small_unsigned(&words, len, stride, prime.p, prime.p0i, prime.R2),
                    expected as u32
                );
            }
        }
    }
}

#[cfg(test)]
#[test]
fn centered_residues_across_digit_boundaries() {
    let mask = (1u64 << 31) - 1;
    for m in [3, mask, mask + 2, 2 * mask + 3, (1u64 << 62) - 1] {
        let modulus = [(m & mask) as u32, (m >> 31) as u32];
        for x in [0, 1, m / 2 - 1, m / 2, m / 2 + 1, m - 1] {
            let mut words = [(x & mask) as u32, 0xfeed_face, (x >> 31) as u32];
            zint_norm_zero(&mut words, 2, &modulus);
            let expected = if x > m / 2 { x.wrapping_sub(m) } else { x };
            assert_eq!(words, [(expected & mask) as u32, 0xfeed_face,
                               ((expected >> 31) & mask) as u32]);
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn compact_linear_and_crt_factors() {
    for (i, prime) in PRIMES.iter().enumerate().skip(1) {
        let (b, factor) = CRT_FACTORS[i];
        assert_eq!(factor, prime.s.wrapping_mul(prime.p0i));
        assert_eq!(b, super::mp31::montgomery_product(1, prime.s, prime.p, prime.p0i));
    }
    for x in [0, 1, 65535, 65536, 0x4000_ffff, 0x7fff_0000, 0x7fff_ffff] {
        for y in [-2147483648i64, -2147483647, -65537, -65536, -1,
                  0, 1, 65535, 65536, 2147483647, 2147483648] {
            assert_eq!(linear_product(x, y), (i64::from(x) * y) as u64);
        }
    }
    let mut state = 0x6829_75a1u32;
    for _ in 0..65536 {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let x = state & 0x7fff_ffff;
        let y = i64::from(state.rotate_left(11) as i32);
        assert_eq!(linear_product(x, y), (i64::from(x) * y) as u64);
    }
}

#[cfg(test)]
#[test]
fn crt_block_boundaries() {
    const MAX: u32 = 0x7fff_ffff;
    for len in 0..=33 {
        for stride in [1, 2, 3, 7] {
            for s in [0, 1, 65535, 65536, MAX - 1, MAX] {
                for pattern in [[MAX; 6], [0, 1, 65535, 65536, MAX - 1, MAX]] {
                    let a: [u32; 33] = core::array::from_fn(|i| pattern[i % 6]);
                    let mut d = [MAX; 232];
                    let mut expected = d;
                    let mut carry = 0u64;
                    for i in 0..len {
                        let v = u64::from(a[i]) * u64::from(s) + u64::from(MAX) + carry;
                        expected[i * stride] = (v as u32) & MAX;
                        carry = v >> 31;
                    }
                    expected[len * stride] = carry as u32;
                    zint_add_mul_small(&mut d, stride, &a[..len], s);
                    assert_eq!(d, expected);
                }
            }
        }
    }
}
