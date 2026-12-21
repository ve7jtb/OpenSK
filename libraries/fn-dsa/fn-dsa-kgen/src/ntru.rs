#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

use super::fxp::*;
use super::mp31::*;
use super::poly::*;
use super::vect::*;
use super::zint31::*;

// ======================================================================== 
// Solving the NTRU equation
// ======================================================================== 

// Check that (f,g) has an acceptable orthogonalized norm.
// If this function returns false, then the (f,g) pair should be
// rejected.
// tmp min size: 2.5*n
pub(crate) fn check_ortho_norm(
    logn: u32, f: &[i8], g: &[i8], tmp: &mut [FXR]) -> bool
{
    let n = 1usize << logn;
    let (fx, tmp) = tmp.split_at_mut(n);
    let (gx, rt3) = tmp.split_at_mut(n);
    vect_to_fxr(logn, fx, f);
    vect_to_fxr(logn, gx, g);
    vect_FFT(logn, fx);
    vect_FFT(logn, gx);
    vect_invnorm_fft(logn, rt3, fx, gx, 0);
    vect_adj_fft(logn, fx);
    vect_adj_fft(logn, gx);
    vect_mul_realconst(logn, fx, FXR::from_i32(Q as i32));
    vect_mul_realconst(logn, gx, FXR::from_i32(Q as i32));
    vect_mul_selfadj_fft(logn, fx, rt3);
    vect_mul_selfadj_fft(logn, gx, rt3);
    vect_iFFT(logn, fx);
    vect_iFFT(logn, gx);
    let mut sn = FXR::ZERO;
    for i in 0..n {
        sn += fx[i].sqr() + gx[i].sqr();
    }
    // Constant is (0.999*1.17*sqrt(q))^2, scaled up by 2^32 for the
    // fixed-point representation.
    sn < FXR::from_u64_scaled32(72107278641426)
}

const Q: u32 = 12289;

// At recursion depth d, with:
//   slen = MOD_SMALL_BL[d]
//   llen = MOD_LARGE_BL[d]
//   tlen = MOD_SMALL_BL[d + 1]
// then:
//   (f, g) at this level use slen words for each coefficient
//   (F', G') from deeper level use tlen words for each coefficient
//   unreduced (F, G) at this level use llen words for each coefficient
//   output (F, G) use slen words for each coefficient
const MOD_SMALL_BL: [usize; 11] = [ 1, 1, 2, 3,  4,  8, 14, 27,  53, 104, 207 ];
const MOD_LARGE_BL: [usize; 10] = [ 1, 2, 3, 6, 11, 21, 40, 78, 155, 308 ];


// RNS conversion subtracts 2^(31*limbs) for negative coefficients.
// Each row is indexed by a public prime, including the extra NTT prime.
#[cfg(feature = "experimental_compact")]
const fn correction_rows() -> [u32; OFFSETS[11]] {
    let mut table = [0; OFFSETS[11]];
    let mut d = 1;
    while d <= 10 {
        let mut i = 0;
        while i < OFFSETS[d+1] - OFFSETS[d] {
            let m = PRIMES[i];
            let mut x = (m.R2 + (m.p & (m.R2 & 1).wrapping_neg())) >> 1;
            let mut e = MOD_SMALL_BL[d];
            let mut v = 1;
            while e != 0 {
                if e & 1 != 0 {
                    v = mp_mmul_const(v, x, m.p, m.p0i);
                }
                e >>= 1;
                x = mp_mmul_const(x, x, m.p, m.p0i);
            }
            table[OFFSETS[d]+i] = v;
            i += 1;
        }
        d += 1;
    }
    table
}

#[cfg(feature = "experimental_compact")]
// Row d covers the union of prime indices used for lifting from d,
// rebuilding at d, and descending to d+1. The last row is lift-only.
const OFFSETS: [usize; 12] = [0, 0, 2, 5, 11, 22, 43, 83, 161, 316, 624, 932];
#[cfg(feature = "experimental_compact")]
static CORRECTIONS: [u32; OFFSETS[11]] = correction_rows();

// Minimum depth for which intermediate (f,g) values are saved.
const MIN_SAVE_FG: [u32; 11] = [ 0, 0, 1, 2, 2, 2, 2, 2, 3, 3, 4 ];

// In the compact arena, recompute two extra levels
// so the deepest Bezout workspace never overwrites saved resultants.
fn save_depth(logn: u32, len: usize) -> u32 {
    MIN_SAVE_FG[logn as usize] + 2 * u32::from(len == 7 << (logn - 1))
}

// When log(n) >= MIN_LOGN_FGNTT, we use the NTT to subtract (k*f,k*g)
// from (F,G) during the reduction.
const MIN_LOGN_FGNTT: u32 = 4;

// Number of top words to consider during reduction.
const WORD_WIN: [usize; 10] = [ 1, 1, 2, 2, 2, 3, 3, 4, 5, 7 ];

// Number of bits gained per each round of reduction.
const REDUCE_BITS: [u32; 11] = [ 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 8 ];

// Given polynomials f and g (modulo X^n+1 with n = 2^logn), find
// polynomials F and G such that:
//    -127 <= F[i], G[i] <= +127   for all i in [0, n-1]
//    f*G - g*F = q  mod X^n+1     (with q = 12289)
// Returned value is true on success, false on error. If the function does
// not succeed, then the contents of F and G are not modified.
// All four slices f, g, F and G must have length exactly 2^logn.
// tmp_u32 min size: 5*n
// tmp_fxr min size: 2*n
pub(crate) fn solve_NTRU(logn: u32,
    f: &[i8], g: &[i8], F: &mut [i8], G: &mut [i8],
    tmp_u32: &mut [u32], tmp_fxr: &mut [FXR]) -> bool
{
    assert!(1 <= logn && logn <= 10);
    let n = 1usize << logn;
    assert!(f.len() == n && g.len() == n);
    assert!(F.len() == n && G.len() == n);

    if !solve_NTRU_deepest(logn, f, g, tmp_u32) {
        return false;
    }
    for depth in (1..logn).rev() {
        fn_dsa_comm::progress();
        if !solve_NTRU_intermediate(logn, f, g, depth, tmp_u32, tmp_fxr) {
            return false;
        }
    }
    if !solve_NTRU_depth0(logn, f, g, tmp_u32, tmp_fxr) {
        return false;
    }

    // Solution is in the first 2*n slots of tmp_u32.
    if !in_range(&tmp_u32[..2*n]) {
        return false;
    }

    // Success! Return the result.
    for i in 0..n {
        F[i] = (tmp_u32[i] as i32) as i8;
        G[i] = (tmp_u32[i + n] as i32) as i8;
    }
    return true;
}

#[cfg_attr(feature = "experimental_compact", inline(never))]
fn in_range(coeffs: &[u32]) -> bool {
    // x is in [-127,127] exactly when both x+127 and x+128 fit
    // in a byte. Keep both words so wraparound cannot hide an error.
    let mut bits = 0u32;
    for &x in coeffs {
        bits |= x.wrapping_add(127) | x.wrapping_add(128);
    }
    bits < 256
}

#[cfg(test)]
#[test]
fn range_includes_both_endpoints() {
    for x in [i32::MIN, -129, -128, -127, 0, 127, 128, 129, i32::MAX] {
        for pos in 0..9 {
            let mut values = [0u32; 9];
            values[pos] = x as u32;
            assert_eq!(in_range(&values), (-127..=127).contains(&x));
        }
    }
}

#[cfg(feature = "experimental_compact")]
#[inline(never)]
fn prepare_compact(logn: u32, f: &[i8], g: &[i8], depth: u32, words: &mut [u32]) -> usize {
    let len = MOD_SMALL_BL[(depth + 1) as usize] << (logn - depth - 1);
    // After the last deep pair is consumed, reuse the tail for
    // one shallow RNS+NTT pair. The deeper solution stays at the
    // front. Slice boundaries keep the cache out of the transform,
    // reconstruction and reduction workspaces until its final use.
    const CACHE_DEPTH: u32 = 2;
    let first = save_depth(logn, words.len()) - 1;
    if (CACHE_DEPTH..=first).contains(&depth) {
        let count = MOD_SMALL_BL[CACHE_DEPTH as usize] << (logn + 1 - CACHE_DEPTH);
        let end = words.len() - count;
        if depth == first {
            make_fg_intermediate(logn, f, g, CACHE_DEPTH, &mut words[len..]);
            words.copy_within(len..len + count, end);
        } else {
            words.copy_within(end.., len);
        }
        let limit = if depth == CACHE_DEPTH { words.len() } else { end };
        let active = &mut words[..limit];
        for d in CACHE_DEPTH..depth {
            make_fg_step(logn, d, &mut active[len..]);
        }
        limit
    } else {
        prepare_intermediate(logn, f, g, depth, words);
        words.len()
    }
}

// Leave unreduced F and the numerator and denominator in the first
// three n-word buffers. The caller can now release the f and g storage.
#[cfg(feature = "experimental_compact")]
#[inline(always)]
pub(crate) fn lift_compact(logn: u32, f: &[i8], g: &[i8], words: &mut [u32]) -> bool {
    assert!(matches!(logn, 9 | 10));
    let n = 1usize << logn;
    assert!(words.len() == 7 * n / 2);
    // Keep the saved (f,g) levels intact. Only the F prefix feeds the
    // next lift. Substitute zero there after any failed reduction.
    let mut valid = solve_NTRU_deepest(logn, f, g, words);
    for depth in (1..logn).rev() {
        fn_dsa_comm::progress();
        let len = MOD_SMALL_BL[(depth + 1) as usize] << (logn - depth - 1);
        mask_prefix(&mut words[..len], valid);
        let limit = prepare_compact(logn, f, g, depth, words);
        let active = &mut words[..limit];
        rebuild_intermediate(logn, depth, active);
        valid &= reduce_intermediate(logn, f, depth, active, &mut []);
    }
    mask_prefix(&mut words[..n / 2], valid);
    valid &= lift(logn, f, g, words);
    // Rejected candidates use F=0, numerator=0 and denominator=1
    // (constant polynomial). Never let this dummy solution be accepted.
    mask_prefix(&mut words[..3*n], valid);
    words[2*n] |= u32::from(!valid);
    valid
}

#[cfg(feature = "experimental_compact")]
#[inline(never)]
fn mask_prefix(words: &mut [u32], valid: bool) {
    let mask = core::hint::black_box(0u32.wrapping_sub(u32::from(valid)));
    for x in words {
        *x &= mask;
    }
}

// Solving the NTRU equation, deepest level.
// This computes the integers F and G such that:
//   Res(f,X^n+1)*G - Res(g,X^n+1)*F = q
// The two integers are written into tmp[], over MOD_SMALL_BL[logn]
// words each.
fn solve_NTRU_deepest(logn: u32,
    f: &[i8], g: &[i8], tmp: &mut [u32]) -> bool
{
    let slen = MOD_SMALL_BL[logn as usize];

    // Get (f,g) at the deepest level. Obtained (f,g) are in RNS+NTT;
    // since degree is 1 at the deepest level, then NTT is a no-op and
    // we have (f,g) in RNS.
    make_fg_deepest(logn, f, g, tmp);
    #[cfg(feature = "experimental_compact")]
    if tmp.len() == 7 << (logn - 1) {
        // Four resultants and four Bezout temporaries must fit before
        // the shallowest live saved pair. Check the layout explicitly.
        let mut end = tmp.len();
        for d in save_depth(logn, tmp.len())..logn {
            end -= MOD_SMALL_BL[d as usize] << (logn + 1 - d);
        }
        assert!(end >= 8 * slen);
    }

    // Reorganize work area:
    //   Fp   output F (slen)
    //   Gp   output G (slen)
    //   fp   Res(f, X^n+1) (slen)
    //   gp   Res(g, X^n+1) (slen)
    //   t1   rest of temporary
    tmp.copy_within(0..(2 * slen), 2 * slen);
    let (Fp, tmp) = tmp.split_at_mut(slen);
    let (Gp, tmp) = tmp.split_at_mut(slen);
    let (fgp, t1) = tmp.split_at_mut(2 * slen);

    // Convert the resultants into plain integers. The resultants are always
    // non-negative, hence we do not normalize to signed.
    zint_rebuild_CRT(fgp, slen, 1, 2, false, t1);
    let (fp, gp) = fgp.split_at_mut(slen);

    // Apply the binary GCD to get (F, G).
    // A non-coprime resultant or an overflow invalidates the solution.
    // Always multiply F (G is dropped), even on a failed Bezout test.
    let coprime = zint_bezout(Gp, Fp, fp, gp, t1) == u32::MAX;
    let carry = zint_mul_small(Fp, Q);
    coprime & (carry == 0)
}

// Solving the NTRU equation, intermediate level.
#[cfg_attr(feature = "experimental_compact", inline(always))]
fn solve_NTRU_intermediate(logn_top: u32,
    f: &[i8], g: &[i8], depth: u32,
    tmp_u32: &mut [u32], tmp_fxr: &mut [FXR]) -> bool
{
    // Release the reconstruction frame before allocating the reduction
    // temporaries. The intermediate polynomials stay in caller scratch.
    prepare_intermediate(logn_top, f, g, depth, tmp_u32);
    rebuild_intermediate(logn_top, depth, tmp_u32);
    reduce_intermediate(logn_top, f, depth, tmp_u32, tmp_fxr)
}

#[cfg_attr(feature = "experimental_compact", inline(never))]
fn prepare_intermediate(logn_top: u32, f: &[i8], g: &[i8], depth: u32, tmp_u32: &mut [u32]) {
    let n = 1usize << (logn_top - depth);
    let hn = n >> 1;
    let slen = MOD_SMALL_BL[depth as usize];
    let tlen = MOD_SMALL_BL[(depth + 1) as usize];

    // Input layout:
    //   Fd   F from deeper level (tlen * hn)
    // Fd is in plain representation.

    // Get (f,g) for this level.
    let min_sav = save_depth(logn_top, tmp_u32.len());
    if depth < min_sav {
        // (f,g) were not saved previously, recompute them.
        make_fg_intermediate(logn_top, f, g, depth,
            &mut tmp_u32[(tlen * hn)..]);
    } else {
        // (f,g) were saved previously, get them.
        let mut sav_off = tmp_u32.len();
        for d in min_sav..(depth + 1) {
            sav_off -= MOD_SMALL_BL[d as usize] << (logn_top + 1 - d);
        }
        tmp_u32.copy_within(sav_off..(sav_off + 2 * slen * n), tlen * hn);
    }
}

#[cfg_attr(feature = "experimental_compact", inline(never))]
fn rebuild_intermediate(logn_top: u32, depth: u32, tmp_u32: &mut [u32]) {
    let logn = logn_top - depth;
    let n = 1usize << logn;
    let hn = n >> 1;
    let slen = MOD_SMALL_BL[depth as usize];
    let llen = MOD_LARGE_BL[depth as usize];
    let tlen = MOD_SMALL_BL[(depth + 1) as usize];

    // Current layout:
    //   Fd   F from deeper level (tlen * hn)
    //   ft   f from this level (slen * n)
    //   gt   g from this level (slen * n)
    // We now move things to this layout:
    //   Ft   F from this level (unreduced) (llen * n)
    //   ft   f from this level (slen * n) (RNS+NTT)
    //   gt   g from this level (slen * n) (RNS+NTT)
    //   Fd   F from deeper level (tlen * hn) (plain)
    tmp_u32.copy_within(0..(tlen * hn), (llen + 2 * slen) * n);
    tmp_u32.copy_within(
        (tlen * hn)..(tlen * hn + 2 * slen * n), llen * n);

    // Convert Fd to RNS, with output temporarily stored in Ft.
    // Fd has degree hn only; we store the values for each modulus p
    // in the _last_ hn slots of the n-word line for that modulus.
    {
        let (Ft, work) = tmp_u32[..].split_at_mut(llen * n);
        let (_, work) = work.split_at_mut(2 * slen * n);  // ft and gt
        let (Fd, _) = work.split_at_mut(tlen * hn);
        for i in 0..llen {
            let p = PRIMES[i].p;
            let p0i = PRIMES[i].p0i;
            let R2 = PRIMES[i].R2;
            #[cfg(feature = "experimental_compact")]
            let Rx = CORRECTIONS[OFFSETS[depth as usize + 1] + i];
            #[cfg(feature = "experimental_compact")]
            debug_assert_eq!(Rx, mp_Rx31(tlen as u32, p, p0i, R2));
            #[cfg(not(feature = "experimental_compact"))]
            let Rx = mp_Rx31(tlen as u32, p, p0i, R2);
            let kt = i * n + hn;
            for j in 0..hn {
                Ft[kt + j] = zint_mod_small_signed(
                    &Fd[j..], tlen, hn, p, p0i, R2, Rx);
            }
        }
    }

    // Fd is no longer needed.

    // Compute F (unreduced) modulo sufficiently many small primes.
    // We also un-NTT (f,g) as we go; when slen primes have been processed,
    // we have (f,g) in RNS, and we apply the CRT to get (f,g) in plain
    // representation.
    {
        let (Ft, work) = tmp_u32[..].split_at_mut(llen * n);
        let (fgt, work) = work.split_at_mut(2 * slen * n);  // ft and gt
        for i in 0..llen {
            let p = PRIMES[i].p;
            let p0i = PRIMES[i].p0i;
            let R2 = PRIMES[i].R2;

            // Memory layout:
            //   Ft    (n * llen)
            //   ft    (n * slen)
            //   gt    (n * slen)
            //   gm    NTT support (n)
            //   igm   iNTT support (n)
            //   gx    temporary g mod p (NTT) (n)
            {
                let (ft, gt) = fgt.split_at_mut(slen * n);
                let (gm, work) = work.split_at_mut(n);
                let (igm, work) = work.split_at_mut(n);
                let (gx, _) = work.split_at_mut(n);

                let (gm, igm) = reduction_roots(logn, i, gm, igm);
                if i < slen {
                    gx.copy_from_slice(&gt[(i * n)..((i + 1) * n)]);
                    mp_iNTT(logn, &mut ft[(i * n)..((i + 1) * n)], igm, p, p0i);
                    mp_iNTT(logn, &mut gt[(i * n)..((i + 1) * n)], igm, p, p0i);
                } else {
                    #[cfg(feature = "experimental_compact")]
                    let Rx = CORRECTIONS[OFFSETS[depth as usize] + i];
                    #[cfg(not(feature = "experimental_compact"))]
                    let Rx = mp_Rx31(slen as u32, p, p0i, R2);
                    for j in 0..n {
                        gx[j] = zint_mod_small_signed(
                            &gt[j..], slen, n, p, p0i, R2, Rx);
                    }
                    mp_NTT(logn, gx, gm, p, p0i);
                }

                // We have F in RNS in Ft; we apply the NTT modulo p. Note
                // that we can use gm (generated for degree n) for an NTT
                // with degree hn = n/2.
                let kt = i * n + hn;
                mp_NTT(logn - 1, &mut Ft[kt..(kt + hn)], gm, p, p0i);

                // Compute F (unreduced) modulo p.
                let kt = i * n;
                for j in 0..hn {
                    let ga = gx[2 * j + 0];
                    let gb = gx[2 * j + 1];
                    let mFp = mp_mmul(Ft[kt + hn + j], R2, p, p0i);
                    Ft[kt + 2 * j + 0] = mp_mmul(gb, mFp, p, p0i);
                    Ft[kt + 2 * j + 1] = mp_mmul(ga, mFp, p, p0i);
                }
                mp_iNTT(logn, &mut Ft[kt..(kt + n)], igm, p, p0i);
            }

            if (i + 1) == slen {
                // (f,g) are now in RNS, convert them to plain.
                zint_rebuild_CRT(fgt, slen, n, 2, true, work);
            }
        }

        // Edge case: if slen == llen, then we have not rebuilt f
        // into plain representation yet, so we do it now.
        if slen == llen {
            let (ft, _) = fgt.split_at_mut(slen * n);
            zint_rebuild_CRT(ft, slen, n, 1, true, work);
        }

        // Ft is in RNS, we want it in plain representation.
        zint_rebuild_CRT(Ft, llen, n, 1, true, work);
    }
}

#[cfg_attr(feature = "experimental_compact", inline(never))]
fn reduce_intermediate(logn_top: u32, f: &[i8], depth: u32,
    tmp_u32: &mut [u32], tmp_fxr: &mut [FXR]) -> bool
{
    #[cfg(feature = "experimental_compact")]
    // The compact caller may have reserved the tail for a shallow pair.
    let min_sav = save_depth(logn_top, 7 << (logn_top - 1));
    let logn = logn_top - depth;
    let n = 1usize << logn;
    let slen = MOD_SMALL_BL[depth as usize];
    let llen = MOD_LARGE_BL[depth as usize];
    let mut mismatch = 0u32;

    // Current memory layout:
    //   Ft   F from this level (unreduced) (llen * n) (plain)
    //   ft   f from this level (slen * n) (plain)

    // We now reduce these F with Babai's nearest plane algorithm.
    // algorithm. The reduction conceptually goes as follows:
    //   k <- round((F*adj(f) + G*adj(g))/(f*adj(f) + g*adj(g)))
    //   (F, G) <- (F - k*f, G - k*g)
    // We only have F; however, G is such that:
    //   f*G - g*F = q
    // hence:
    //   G = (q + g*F)/f
    // which we can move into the expression of k, which simplifies into:
    //   k = round(F/f + q*adj(g)/(f*(f*adj(f) + g*adj(g))))
    // The second part only depends on f and g; moreover, it is
    // heuristically negligible, i.e. we can compute an approximate
    // value of k as:
    //   k = round(F/f)
    // In practice, this approximation is good enough for our purposes,
    // which is to let the algorithm keep going (at the end, a less
    // approximate k is used to finish up the values).
    //
    // We use fixed-point approximations of f and F to get a value k
    // as a small polynomial with scaling; we then apply k on the
    // full-width polynomial. Each iteration "shaves" a few bits off F.
    //
    // We apply the process sufficiently many times to reduce F
    // to the size of f with a reasonable probability of success.
    // Since we want full constant-time processing, the number of
    // iterations and the accessed slots work on some assumptions on
    // the sizes of values (sizes have been measured over many samples,
    // and a margin of 5 times the standard deviation).

    // If depth is at least 2, and we will use the NTT to subtract
    // k*f from F, then we will need to convert f to NTT over slen+1
    // words, which requires an extra word to ft.
    let use_sub_ntt = depth > 1 && logn >= MIN_LOGN_FGNTT;
    let slen_adj = if use_sub_ntt { slen + 1 } else { slen };

    // An empty external FFT buffer selects the compact workspace.
    // Protect all shallower saved levels. Reserve only rt3,
    // borrowing the subtraction workspace for rt1 between uses.
    #[cfg(feature = "experimental_compact")]
    let (tmp_u32, tmp_fxr) = if tmp_fxr.is_empty() {
        let mut end = tmp_u32.len();
        for d in min_sav..depth {
            end -= MOD_SMALL_BL[d as usize] << (logn_top + 1 - d);
        }
        let count = 2 * n;
        let (words, fixed) = tmp_u32[..end].split_at_mut(end - count);
        (words, crate::compact::fixed(fixed))
    } else {
        (tmp_u32, tmp_fxr)
    };

    // Current memory layout:
    //   Ft    F from this level (unreduced) (llen * n) (plain)
    //   ft    f from this level (slen_adj * n) (plain)

    // For the reduction, we will consider only the top rlen words
    // of f.
    let rlen = WORD_WIN[depth as usize];
    let blen = slen - rlen;

    // We are going to convert f into fixed-point approximations (into
    // rt3). The values will be scaled down by 2^(scale_fg + scale_x).
    // scale_fg is a public value, but scale_x is set according to the
    // current values of f, and therefore it is secret. scale_x is set
    // such that the largest coefficient is close to, but lower than,
    // some limit t (in absolute value). The limit t is chosen so that
    // f*adj(f) does not overflow, i.e. all coefficients must remain
    // below 2^31.
    //
    // Let n be the degree (n <= 2^10). The squared norm of a polynomial
    // is the sum of the squared norms of the coefficients, with the
    // squared norm of a complex number being the product of that number
    // with its complex conjugate. If all coefficients of f are less
    // than t (in absolute value), then the squared norm of f is less
    // than n*t^2. The squared norm of FFT(f) (f in FFT representation)
    // is exactly n times the squared norm of f, so this leads to
    // n^2*t^2 as a maximum bound. adj(f) has the same norm as f. This
    // implies that each complex coefficient of FFT(f) has a maximum
    // squared norm of n^2*t^2 (with a maximally imbalanced polynomial
    // with all coefficient but one being zero). The computation of
    // f*adj(f) exactly is, in FFT representation, the product of each
    // coefficient with its conjugate; thus, the coefficients of
    // f*adj(f), in FFT representation, are at most n^2*t^2.
    //
    // Since we want the coefficients of f*adj(f) not to exceed 2^31, we
    // need n^2*t^2 <= 2^30, i.e. n*t <= 2^15.5. We can adjust t
    // accordingly (called scale_t in the code below). We also need to
    // take care that t must not exceed scale_x. Approximation of f is
    // extracted with scale scale_fg + scale_x - scale_t, and later
    // fixed by dividing them by 2^scale_t.
    let scale_fg = 31 * (blen as u32);
    let mut scale_FG = 31 * (llen as u32);
    let scale_x;

    {
        let (_, work) = tmp_u32.split_at_mut(n * llen);
        let (ft, _) = work.split_at_mut(n * slen_adj);

        // FXR values:
        //   rt3   n
        //   rt1   n/2
        // TODO: share (rt3,rt1) with space just after ft
        let (rt3, _) = tmp_fxr.split_at_mut(n);

        // scale_x is the maximum bit length of f and g (beyond scale_fg)
        scale_x = poly_max_bitlength(logn, &ft[(n * blen)..], rlen);

        // scale_t is from logn, but not greater than scale_x
        let scale_t = 15 - logn;
        let scale_t = scale_t
            ^ ((scale_t ^ scale_x) & tbmask(scale_x.wrapping_sub(scale_t)));
        let scdiff = scale_x - scale_t;

        // Extract the approximation of f (scaled).
        poly_big_to_fixed(logn, &ft[(n * blen)..], rlen, scdiff, rt3);

        // Compute adj(f)/(f*adj(f)) into rt3 (FFT).
        vect_FFT(logn, rt3);
        vect_inv_mul2e_fft(logn, rt3, scale_t);
    }

    // New layout:
    //   Ft    F from this level (unreduced) (llen * n)
    //   ft    f from this level (slen_adj * n)
    //   k     n
    //   t2    3*n
    //
    //   rt3   n (FXR)
    //   rt1   n (FXR)
    //
    // TODO: merge the FXR space with the u32 space:
    //   rt3 starts right after ft
    //   k,t2 can share the same space as rt1
    {
        let (Ft, work) = tmp_u32.split_at_mut(llen * n);
        // At depth one subtraction reads the original f, so k
        // can overwrite the now obsolete transformed f.
        let keep = if depth == 1 && tmp_fxr.len() == n { 0 } else { slen_adj * n };
        let (ft, work) = work.split_at_mut(keep);
        let (k, t2) = work.split_at_mut(n);

        let (rt3, work) = tmp_fxr.split_at_mut(n);

        // Ft, ft and rt3 are already set.
        // If we use poly_sub_scaled_ntt(), then we convert f to NTT.
        if use_sub_ntt {
            let (gm, tn) = t2.split_at_mut(n);
            #[inline(never)]
            fn setup(
                logn: u32, depth: u32, slen: usize, slen_adj: usize,
                ft: &[u32], gm: &mut [u32], tn: &mut [u32],
            ) {
                #[cfg(not(feature = "experimental_compact"))]
                let _ = depth;
                let n = 1usize << logn;
                for i in 0..slen_adj {
                    let p = PRIMES[i].p;
                    let p0i = PRIMES[i].p0i;
                    let R2 = PRIMES[i].R2;
                    #[cfg(feature = "experimental_compact")]
                    let Rx = CORRECTIONS[OFFSETS[depth as usize] + i];
                    #[cfg(not(feature = "experimental_compact"))]
                    let Rx = mp_Rx31(slen as u32, p, p0i, R2);
                    let gm = match saved_roots(logn, i) {
                        Some(pair) => pair.0,
                        None => {
                            mp_mkgm(logn, PRIMES[i].g, p, p0i, gm);
                            &*gm
                        }
                    };
                    for j in 0..n {
                        tn[(i << logn) + j] = zint_mod_small_signed(
                            &ft[j..], slen, n, p, p0i, R2, Rx);
                    }
                    let row = &mut tn[i*n..(i+1)*n];
                    mp_NTT(logn, row, gm, p, p0i);
                }
            }
            setup(logn, depth, slen, slen_adj, ft, gm, tn);
            for i in 0..slen_adj {
                let p = PRIMES[i].p;
                let p0i = PRIMES[i].p0i;
                let R2 = PRIMES[i].R2;
                let row = &mut tn[i*n..(i+1)*n];
                // Convert once, since every reduction reuses this f.
                for x in row {
                    *x = montgomery_product(*x, R2, p, p0i);
                }
            }
            ft.copy_from_slice(&tn[..(slen_adj * n)]);
        }

        // Reduce F repeatedly.
        // Each iteration is expected to reduce the size of the coefficients
        // by reduce_bits.
        let mut FGlen = llen;
        let reduce_bits = REDUCE_BITS[logn_top as usize];
        loop {
            fn_dsa_comm::progress();
            #[cfg(feature = "experimental_compact")]
            let rt1 = if work.is_empty() {
                crate::compact::fixed(&mut t2[..2*n])
            } else {
                &mut work[..n]
            };
            #[cfg(not(feature = "experimental_compact"))]
            let rt1 = &mut work[..n];
            // Convert F into fixed-point. We want to apply scaling
            // scale_FG + scale_x.
            let (sch, coff) = divrem31(scale_FG);
            let clen = sch as usize;
            poly_big_to_fixed(logn,
                &Ft[(clen * n)..], FGlen - clen, scale_x + coff, rt1);

            // rt1 <- (F*adj(f)) / (f*adj(f))
            vect_FFT(logn, rt1);
            vect_mul_fft(logn, rt1, rt3);
            vect_iFFT(logn, rt1);

            // k <- round(rt1)  (i32 elements, stored in u32 slice)
            for i in 0..n {
                k[i] = rt1[i].round() as u32;
            }

            // f is scaled by scale_fg + scale_x
            // F is scaled by scale_FG + scale_x
            // Thus, k is scaled by scale_FG - scale_fg, which is public.
            let scale_k = scale_FG - scale_fg;

            if depth == 1 {
                poly_sub_kf_scaled_depth1(logn_top,
                    Ft, FGlen, k, scale_k, f, t2);
            } else if use_sub_ntt {
                poly_sub_scaled_ntt(logn, Ft, FGlen, ft, slen, k, scale_k, t2);
            } else {
                #[cfg(feature = "experimental_compact")]
                if t2.len() >= FGlen {
                    sub_columns(logn, Ft, FGlen, ft, slen, k, scale_k, t2);
                } else {
                    poly_sub_scaled(logn, Ft, FGlen, ft, slen, k, scale_k);
                }
                #[cfg(not(feature = "experimental_compact"))]
                poly_sub_scaled(logn, Ft, FGlen, ft, slen, k, scale_k);
            }

            // We now assume that F and G have shrunk by at least
            // reduce_bits.
            if scale_FG <= scale_fg {
                break;
            }
            if scale_FG <= (scale_fg + reduce_bits) {
                scale_FG = scale_fg;
            } else {
                scale_FG -= reduce_bits;
            }
            while FGlen > slen
                && 31 * ((FGlen - slen) as u32) > scale_FG - scale_fg + 30
            {
                // We decrement FGlen; when we do so, we check that it
                // does not damage any of the values, i.e. that the removed
                // words are redundant with the remaining words. In practice,
                // this test reliably catches reduction failures early enough.
                FGlen -= 1;
                let off = (FGlen - 1) << logn;
                for i in 0..n {
                    let sw = (Ft[off + i] >> 30).wrapping_neg() >> 1;
                    mismatch |= Ft[off + i + n] ^ sw;
                }
            }
        }
    }

    // Output F is already in the right place.
    mismatch == 0
}

// The standard solver builds roots in its fourth buffer.
fn top_roots(logn: u32, buf: &mut [u32], inverse: bool) -> &[u32] {
    #[cfg(feature = "experimental_compact")]
    if buf.len() < 1 << logn {
        return if inverse { &IGM0 } else { &GM0 };
    }
    if inverse {
        mp_mkigm(logn, P0.ig, P0.p, P0.p0i, buf);
    } else {
        mp_mkgm(logn, P0.g, P0.p, P0.p0i, buf);
    }
    buf
}

// Replace zero by one for the prefix product. Residues are below
// 2^31, so only zero underflows into the top bit. The caller masks
// the corresponding quotient back to zero, just like mp_div.
#[inline(always)]
fn unit(x: u32) -> u32 {
    x | (x.wrapping_sub(1) >> 31)
}

// Montgomery batch inversion with one scratch word per mirrored pair.
// With R = 2^32, each step multiplies the accumulator by x*y/R^2.
// The reverse sweep writes R/(x*y) and removes that pair. The loop
// bounds, loads and stores depend only on the public degree.
#[inline(never)]
fn inverse_pairs(f: &[u32], work: &mut [u32]) {
    let n = f.len();
    let pairs = &mut work[..n/2];
    let mul = |a, b| montgomery_product(a, b, P0.p, P0.p0i);
    let factor = |i: usize| mul(unit(f[i]), unit(f[n-1-i]));
    let mut product = 1;
    for (i, prefix) in pairs.iter_mut().enumerate() {
        *prefix = product;
        product = mul(product, factor(i));
    }
    let mut inv = mp_div(1, product, P0.p);
    for (i, prefix) in pairs.iter_mut().enumerate().rev() {
        *prefix = mul(inv, *prefix);
        inv = mul(inv, factor(i));
    }
}

#[inline(always)]
fn pair_div(num: u32, den: u32, other: u32, inv: u32) -> u32 {
    let m = montgomery_product(unit(other), P0.R2, P0.p, P0.p0i);
    let v = montgomery_product(m, inv, P0.p, P0.p0i);
    let mask = core::hint::black_box((den.wrapping_sub(1) >> 31).wrapping_sub(1));
    montgomery_product(num, v, P0.p, P0.p0i) & mask
}

// Solving the NTRU equation, top-level.
fn lift(logn: u32, f: &[i8], g: &[i8], tmp_u32: &mut [u32]) -> bool {
    let n = 1usize << logn;
    let hn = n / 2;
    // Normally, F from depth 1 should use one word per coefficient.
    // The code in this function assumes it.
    assert!(MOD_SMALL_BL[1] == 1);

    // At depth 0, all values fit on 30 bits, so we work with a single
    // modulus p.
    let p = P0.p;
    let p0i = P0.p0i;
    let R2 = P0.R2;

    // The compact path uses three buffers, a half-buffer for pair inverses,
    // and read-only roots.
    // Fd (from depth 1) is in the first hn slots of t1.
    let (t1, work) = tmp_u32.split_at_mut(n);
    let (t2, work) = work.split_at_mut(n);
    let (t3, work) = work.split_at_mut(n);
    let t4 = work;

    // Convert Fd to RNS+NTT, into t3.
    let gm = top_roots(logn, t4, false);
    poly_mp_set(logn - 1, t1, p);
    mp_NTT(logn - 1, t1, gm, p, p0i);
    t3[..hn].copy_from_slice(&t1[..hn]);

    // Compute F (unreduced, RNS+NTT) into t1.
    poly_mp_set_small(logn, g, p, t2);
    mp_NTT(logn, t2, gm, p, p0i);
    for i in 0..hn {
        let ga = t2[(i << 1) + 0];
        let gb = t2[(i << 1) + 1];
        let mF = mp_mmul(t3[i], R2, p, p0i);
        t1[(i << 1) + 0] = mp_mmul(gb, mF, p, p0i);
        t1[(i << 1) + 1] = mp_mmul(ga, mF, p, p0i);
    }

    // Layout:
    //   t1   F (unreduced, RNS+NTT)
    //   t2   g (RNS+NTT)
    //   t3   free
    //   t4   pair scratch after the last forward transform
    //   t5   free

    // Load f and convert to RNS+NTT (into t3). Since we are about to
    // divide by f modulo p, we also need to check that f is invertible
    // modulo p (which should almost always be the case in practice).
    poly_mp_set_small(logn, f, p, t3);
    mp_NTT(logn, t3, gm, p, p0i);
    // mp_div returns zero for a zero denominator. Keep a sticky
    // failure and complete both transforms before returning it.
    let mut zero = 0u32;
    for &x in t3.iter() {
        zero |= u32::from(x == 0);
    }

    // Layout:
    //   t1   F (unreduced, RNS+NTT)
    //   t2   g (RNS+NTT)
    //   t3   f (RNS+NTT)
    //   t4   free
    //   t5   free

    // We want to perform the reduction. Since this is the last one,
    // we want to be precise, i.e. to use the full expression for k:
    //
    //   k = round((F*adj(f) + G*adj(g))/(f*adj(f) + g*adj(g)))
    //
    // We do not have G but we know that G = (q + g*F)/f, which we
    // can compute modulo p (the division by f is exact over the
    // integers, hence computing it modulo p yields the correct result,
    // as long as the coefficients of G are in [-p/2,+p/2], which is
    // heuristically the case). We accumulate the numerator and
    // denominator into t2 and t3, respectively.
    inverse_pairs(t3, t4);
    for i in 0..hn {
        let tf0 = t3[i];
        let tf1 = t3[n - 1 - i];
        let tg0 = t2[i];
        let tg1 = t2[n - 1 - i];
        let tF0 = t1[i];
        let tF1 = t1[n - 1 - i];
        let mf0 = mp_mmul(tf0, R2, p, p0i);
        let mf1 = mp_mmul(tf1, R2, p, p0i);
        let mg0 = mp_mmul(tg0, R2, p, p0i);
        let mg1 = mp_mmul(tg1, R2, p, p0i);
        let tG0 = pair_div(mp_add(Q, mp_mmul(mg0, tF0, p, p0i), p), tf0, tf1, t4[i]);
        let tG1 = pair_div(mp_add(Q, mp_mmul(mg1, tF1, p, p0i), p), tf1, tf0, t4[i]);
        let kn0 = mp_add(
            mp_mmul(mf1, tF0, p, p0i),
            mp_mmul(mg1, tG0, p, p0i), p);
        let kn1 = mp_add(
            mp_mmul(mf0, tF1, p, p0i),
            mp_mmul(mg0, tG1, p, p0i), p);
        let kd = mp_add(
            mp_mmul(mf0, tf1, p, p0i),
            mp_mmul(mg0, tg1, p, p0i), p);
        t2[i] = kn0;
        t2[n - 1 - i] = kn1;
        t3[i] = kd;
        t3[n - 1 - i] = kd;
    }

    // Layout:
    //   t1   F (unreduced, RNS+NTT)
    //   t2   F*adj(f) + G*adj(g) (RNS+NTT)
    //   t3   f*adj(f) + g*adj(g) (RNS+NTT)
    //   t4   free
    //   t5   free

    // Convert back numerator and denominator to plain integers.
    let igm = top_roots(logn, t4, true);
    mp_iNTT(logn, t2, igm, p, p0i);
    mp_iNTT(logn, t3, igm, p, p0i);
    for i in 0..n {
        // NOTE: no truncature to 31 bits.
        t2[i] = mp_norm(t2[i], p) as u32;
        t3[i] = mp_norm(t3[i], p) as u32;
    }

    zero == 0
}

// The top-level FFT may overwrite the sampled f and g after lifting.
// Restore them from the candidate stream before the final NTT.
#[cfg(feature = "experimental_compact")]
pub(crate) fn quotient(logn: u32, tmp_u32: &mut [u32]) {
    let n = 1usize << logn;
    let p = P0.p;
    fn expand(logn: u32, buf: &mut [u32]) {
        for i in (0..1usize << logn).rev() {
            let v = ((buf[i] as i32 as i64) << 22) as u64;
            crate::compact::fixed(buf)[i] = FXR::from_u64_scaled32(v);
        }
        vect_FFT(logn, crate::compact::fixed(buf));
    }
    let (_, work) = tmp_u32.split_at_mut(n);
    expand(logn, &mut work[n..]);
    work.copy_within(n..2*n, 2*n);
    let (num, den) = work.split_at_mut(2*n);
    expand(logn, num);
    vect_div_selfadj_fft(logn, crate::compact::fixed(num), crate::compact::fixed(den));
    vect_iFFT(logn, crate::compact::fixed(num));
    for i in 0..n {
        num[i] = mp_set(crate::compact::fixed(num)[i].round(), p);
    }
}

// The selected F is already reduced. Transform it, set k = 0 and
// reconstruct G from f, g and F. The range check in recover ensures the
// modular equation holds over the integers (see finish). Check the input
// range before mapping signed coefficients into the prime field.
#[cfg(feature = "experimental_compact")]
#[inline(never)]
pub(crate) fn check_selected(logn: u32, f: &[i8], g: &[i8], tmp: &mut [u32]) -> bool {
    let n = 1 << logn;
    let (big_f, rest) = tmp.split_at_mut(n);
    let valid = in_range(big_f);
    for x in big_f.iter_mut() {
        let v = *x as i8 as i32;
        // Keep the compiler from predicating the addition on the sign.
        let mask = core::hint::black_box((v >> 31) as u32);
        *x = (v as u32).wrapping_add(mask & P0.p);
    }
    mp_NTT(logn, big_f, &GM0, P0.p, P0.p0i);
    rest[..n].fill(0);
    valid & core::hint::black_box(recover(logn, f, g, tmp))
}

#[cfg(feature = "experimental_compact")]
pub(crate) fn recover(logn: u32, f: &[i8], g: &[i8], tmp_u32: &mut [u32]) -> bool {
    let n = 1usize << logn;
    let (p, p0i, R2) = (P0.p, P0.p0i, P0.R2);
    let (t1, work) = tmp_u32.split_at_mut(n);
    let (t2, work) = work.split_at_mut(n);
    let (t3, pairs) = work.split_at_mut(n);
    // Transform k and f first. Once F is reduced, g replaces k.
    poly_mp_set_small(logn, f, p, t3);
    mp_NTT(logn, t2, &GM0, p, p0i);
    mp_NTT(logn, t3, &GM0, p, p0i);
    for i in 0..n {
        let mf = mp_mmul(t3[i], R2, p, p0i);
        t1[i] = mp_sub(t1[i], mp_mmul(mf, t2[i], p, p0i), p);
    }
    poly_mp_set_small(logn, g, p, t2);
    mp_NTT(logn, t2, &GM0, p, p0i);
    inverse_pairs(t3, pairs);
    for i in 0..n {
        let mg = mp_mmul(t2[i], R2, p, p0i);
        let j = n - 1 - i;
        let num = mp_add(Q, mp_mmul(mg, t1[i], p, p0i), p);
        t2[i] = pair_div(num, t3[i], t3[j], pairs[i.min(j)]);
    }
    finish(logn, t1, t2, t3, p, p0i) && in_range(&tmp_u32[..2*n])
}

fn solve_NTRU_depth0(logn: u32,
    f: &[i8], g: &[i8], tmp_u32: &mut [u32], tmp_fxr: &mut [FXR]) -> bool
{
    let n = 1usize << logn;
    let hn = n >> 1;

    if !lift(logn, f, g, &mut tmp_u32[..4*n]) {
        return false;
    }
    let (p, p0i, R2) = (P0.p, P0.p0i, P0.R2);
    let (t1, work) = tmp_u32.split_at_mut(n);
    let (t2, work) = work.split_at_mut(n);
    let (t3, work) = work.split_at_mut(n);
    let (t4, t5) = work.split_at_mut(n);

    let SCALE = 32 - 10;
    // We need to divide t2 by t3, and round the result. We convert
    // them to FFT representation, downscaled by 2^10 (to avoid overflows).
    // We first convert f*adj(f) + g*adj(g), which is self-adjoint;
    // thus, its FFT representation only has half-size. */
    for i in 0..n {
        let x = ((t3[i] as i32) as i64) << SCALE;
        tmp_fxr[i] = FXR::from_u64_scaled32(x as u64);
    }
    vect_FFT(logn, tmp_fxr);
    let (rt5, rt3) = tmp_fxr.split_at_mut(hn);
    for i in 0..n {
        let x = ((t2[i] as i32) as i64) << SCALE;
        rt3[i] = FXR::from_u64_scaled32(x as u64);
    }
    vect_FFT(logn, rt3);
    // rt5   f*adj(f) + g*adj(g)   (FFT, half-size)
    // rt3   F*adj(f) + G*adj(g)   (FFT, half-size)
    vect_div_selfadj_fft(logn, rt3, rt5);
    vect_iFFT(logn, rt3);
    for i in 0..n {
        t2[i] = mp_set(rt3[i].round(), p);
    }

    // Layout:
    //   t1   F (unreduced, RNS+NTT)
    //   t2   k (RNS)
    //   t3   free
    //   t4   free
    //   t5   free

    // Get back f and g, convert all polynomials to RNS+NTT.
    mp_mkgm(logn, PRIMES[0].g, p, p0i, t5);
    poly_mp_set_small(logn, f, p, t3);
    poly_mp_set_small(logn, g, p, t4);
    mp_NTT(logn, t2, t5, p, p0i);
    mp_NTT(logn, t3, t5, p, p0i);
    mp_NTT(logn, t4, t5, p, p0i);

    // Layout:
    //   t1   F (unreduced, RNS+NTT)
    //   t2   k (RNS+NTT)
    //   t3   f (RNS+NTT)
    //   t4   g (RNS+NTT)
    //   t5   free

    // Reduce F by subtracting k*F, and recompute the corresponding G
    // with:
    //   G = (q + g*F)/f
    // (We did not keep the unreduced G, in order to save RAM.) */
    for i in 0..n {
        let tF = t1[i];
        let tk = t2[i];
        let tf = t3[i];
        let tg = t4[i];
        let mf = mp_mmul(tf, R2, p, p0i);
        let mg = mp_mmul(tg, R2, p, p0i);
        let tF = mp_sub(tF, mp_mmul(mf, tk, p, p0i), p);
        let tG = mp_div(mp_add(Q, mp_mmul(mg, tF, p, p0i), p), tf, p);
        t1[i] = tF;
        t2[i] = tG;
    }

    finish(logn, t1, t2, t3, p, p0i)
}

fn finish(logn: u32, t1: &mut [u32], t2: &mut [u32], t3: &mut [u32], p: u32, p0i: u32) -> bool {
    // Convert back F and G into normal representation.
    mp_mkigm(logn, PRIMES[0].ig, p, p0i, t3);
    mp_iNTT(logn, t1, t3, p, p0i);
    mp_iNTT(logn, t2, t3, p, p0i);
    poly_mp_norm(logn, t1, p);
    poly_mp_norm(logn, t2, p);

    // By construction, f*G - g*F = q modulo p; if both F and G are in
    // the correct range ([-127,+127]), then this equation will also
    // hold over plain integers:
    //   N_inf(f*G - g*F) <= (127^2)*n*2 < 2^25 < p/2
    // Verifying that F and G are in range is done by the caller.
    true
}

// Inject (f,g) at the top-level: f and g are converted to NTT and
// written into the first 2*n words of tmp[].
fn make_fg_depth0(logn: u32, f: &[i8], g: &[i8], tmp: &mut [u32]) {
    let n = 1usize << logn;
    let p = P0.p;
    let p0i = P0.p0i;
    let (ft, tmp) = tmp.split_at_mut(n);
    let (gt, tmp) = tmp.split_at_mut(n);
    #[cfg(not(feature = "experimental_compact"))]
    let (gm, _)   = tmp.split_at_mut(n);
    #[cfg(feature = "experimental_compact")]
    let _ = tmp;
    poly_mp_set_small(logn, f, p, ft);
    poly_mp_set_small(logn, g, p, gt);
    #[cfg(feature = "experimental_compact")]
    let gm = &GM0[..n];
    #[cfg(not(feature = "experimental_compact"))]
    mp_mkgm(logn, P0.g, p, p0i, gm);
    mp_NTT(logn, ft, gm, p, p0i);
    mp_NTT(logn, gt, gm, p, p0i);
}

// One step of computing (f,g) at a given depth.
// Input: (f,g) of degree 2^(logn_top - depth)
// Output: (f',g') of degree 2^(logn_top - (depth+1))
fn make_fg_step(logn_top: u32, depth: u32, work: &mut [u32]) {
    let logn = logn_top - depth;
    let n = 1usize << logn;
    let hn = n >> 1;
    let slen = MOD_SMALL_BL[depth as usize];
    let tlen = MOD_SMALL_BL[(depth + 1) as usize];

    // Prepare buffers:
    //   fd, gd: output polynomials
    //   fs, gs: source polynomials
    //   gm, igm: buffers for NTT support arrays
    //   data: remaining slots (used for CRT)
    let data = work;
    data.copy_within(0..(2 * n * slen), 2 * hn * tlen);
    let (fd, data) = data.split_at_mut(hn * tlen);
    let (gd, data) = data.split_at_mut(hn * tlen);
    let (fgs, data) = data.split_at_mut(2 * n * slen);

    // First slen words: we use the input values directly, and apply
    // inverse NTT as we go, so that we get the sources in RNS (non-NTT).
    {
        let (fs, gs) = fgs.split_at_mut(n * slen);
        let igm = &mut *data;
        for i in 0..slen {
            let p = PRIMES[i].p;
            let p0i = PRIMES[i].p0i;
            let R2 = PRIMES[i].R2;
            let ks = i * n;
            let kd = i * hn;
            for j in 0..hn {
                fd[kd + j] = mp_mmul(
                    mp_mmul(fs[ks + 2 * j], fs[ks + 2 * j + 1], p, p0i),
                    R2, p, p0i);
                gd[kd + j] = mp_mmul(
                    mp_mmul(gs[ks + 2 * j], gs[ks + 2 * j + 1], p, p0i),
                    R2, p, p0i);
            }
            // If there are no additional moduli, fs and gs are dead.
            if tlen > slen {
                let igm = match saved_roots(logn, i) {
                    Some(pair) => pair.1,
                    None => {
                        mp_mkigm(logn, PRIMES[i].ig, p, p0i, igm);
                        &*igm
                    }
                };
                mp_iNTT(logn, &mut fs[ks..], igm, p, p0i);
                mp_iNTT(logn, &mut gs[ks..], igm, p, p0i);
            }
        }
    }

    // Remaining output words.
    if tlen > slen {
        // fs and gs are in RNS, rebuild them into plain integer coefficients.
        zint_rebuild_CRT(fgs, slen, n, 2, true, data);

        let (fs, gs) = fgs.split_at_mut(n * slen);
        let (gm, data) = data.split_at_mut(n);
        let (t2, _) = data.split_at_mut(n);
        for i in slen..tlen {
            let p = PRIMES[i].p;
            let p0i = PRIMES[i].p0i;
            let R2 = PRIMES[i].R2;
            #[cfg(feature = "experimental_compact")]
            let Rx = CORRECTIONS[OFFSETS[depth as usize] + i];
            #[cfg(not(feature = "experimental_compact"))]
            let Rx = mp_Rx31(slen as u32, p, p0i, R2);
            let gm = match saved_roots(logn, i) {
                Some(pair) => pair.0,
                None => {
                    mp_mkgm(logn, PRIMES[i].g, p, p0i, gm);
                    &*gm
                }
            };
            let kd = i * hn;

            for j in 0..n {
                t2[j] = zint_mod_small_signed(
                    &fs[j..], slen, n, p, p0i, R2, Rx);
            }
            mp_NTT(logn, t2, gm, p, p0i);
            for j in 0..hn {
                fd[kd + j] = mp_mmul(
                    mp_mmul(t2[2 * j], t2[2 * j + 1], p, p0i),
                    R2, p, p0i);
            }

            for j in 0..n {
                t2[j] = zint_mod_small_signed(
                    &gs[j..], slen, n, p, p0i, R2, Rx);
            }
            mp_NTT(logn, t2, gm, p, p0i);
            for j in 0..hn {
                gd[kd + j] = mp_mmul(
                    mp_mmul(t2[2 * j], t2[2 * j + 1], p, p0i),
                    R2, p, p0i);
            }
        }
    }
}

#[cfg(feature = "experimental_compact")]
fn first_pair(logn: u32, f: &[i8], g: &[i8], work: &mut [u32]) {
    let n = 1usize << logn;
    let hn = n >> 1;
    // Each pair is consumed before either input can be overwritten.
    let fold = |row: &mut [u32]| {
        for j in 0..hn {
            let x = mp_mmul(row[2*j], row[2*j+1], P0.p, P0.p0i);
            row[j] = mp_mmul(x, P0.R2, P0.p, P0.p0i);
        }
    };
    let transform = |src: &[i8], row: &mut [u32]| {
        poly_mp_set_small(logn, src, P0.p, row);
        mp_NTT(logn, row, &GM0[..n], P0.p, P0.p0i);
        fold(row);
    };
    transform(f, &mut work[..n]);
    transform(g, &mut work[hn..hn+n]);
}

// Recompute (f,g) at a given depth.
fn make_fg_intermediate(logn_top: u32,
    f: &[i8], g: &[i8], depth: u32, work: &mut [u32])
{
    #[cfg(feature = "experimental_compact")]
    let start = if depth > 0 {
        first_pair(logn_top, f, g, work);
        1
    } else {
        make_fg_depth0(logn_top, f, g, work);
        0
    };
    #[cfg(not(feature = "experimental_compact"))]
    let start = {
        make_fg_depth0(logn_top, f, g, work);
        0
    };
    for d in start..depth {
        make_fg_step(logn_top, d, work);
    }
}

// Recompute (f, g) at the deepest level. Intermediate (f,g) values
// (below the save threshold) are copied at the end of the work area.
//
// If f is not invertible modulo X^n+1 and modulo p = 2147473409,
// then this function returns false (but everything else is still
// computed); otherwise, this function returns true. There is no such
// test on g.
fn make_fg_deepest(logn: u32, f: &[i8], g: &[i8], mut work: &mut [u32]) {
    let min_sav = save_depth(logn, work.len());
    #[cfg(feature = "experimental_compact")]
    let start = if min_sav > 1 {
        fn_dsa_comm::progress();
        first_pair(logn, f, g, work);
        1
    } else {
        make_fg_depth0(logn, f, g, work);
        0
    };
    #[cfg(not(feature = "experimental_compact"))]
    let start = {
        make_fg_depth0(logn, f, g, work);
        0
    };

    for d in start..logn {
        fn_dsa_comm::progress();
        make_fg_step(logn, d, work);
        let d2 = d + 1;
        if d2 < logn && d2 >= min_sav {
            let slen = MOD_SMALL_BL[d2 as usize];
            let fglen = slen << (logn + 1 - d2);
            let sav_off = work.len() - fglen;
            work.copy_within(0..fglen, sav_off);
            work = &mut work[..sav_off];
        }
    }
}

#[test]
fn mirrored_division_matches_scalar() {
    let p = P0.p;
    let f = [0, 1, p-1, 123456, 0, 19, 0, 0];
    let mut inv = [0; 4];
    inverse_pairs(&f, &mut inv);
    for i in 0..8 {
        for num in [0, 1, p-1, 78901234] {
            let q = pair_div(num, f[i], f[7-i], inv[i.min(7-i)]);
            assert_eq!(q, mp_div(num, f[i], p));
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn cached_pairs_match_full_descent() {
    for logn in [9, 10] {
        let n = 1usize << logn;
        let mut work = alloc::vec![0u32; 7 * n / 2];
        let mut reference = work.clone();
        let mut short = alloc::vec![0u32; 3 * n / 2];
        let mut state = 17u32;
        for _ in 0..16 {
            let mut sample = || {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                ((state >> 28) as i8) - 8
            };
            let f: alloc::vec::Vec<i8> = (0..n).map(|_| sample()).collect();
            let g: alloc::vec::Vec<i8> = (0..n).map(|_| sample()).collect();
            first_pair(logn, &f, &g, &mut short);
            make_fg_depth0(logn, &f, &g, &mut reference);
            make_fg_step(logn, 0, &mut reference);
            assert_eq!(short[..n], reference[..n]);

            make_fg_deepest(logn, &f, &g, &mut work);
            for depth in (1..logn).rev() {
                let len = MOD_SMALL_BL[(depth + 1) as usize] << (logn - depth - 1);
                let count = MOD_SMALL_BL[depth as usize] << (logn + 1 - depth);
                work[..len].fill(0xa5a5a5a5);
                let end = prepare_compact(logn, &f, &g, depth, &mut work);
                assert!(work[..len].iter().all(|&x| x == 0xa5a5a5a5));
                make_fg_depth0(logn, &f, &g, &mut reference);
                for d in 0..depth {
                    make_fg_step(logn, d, &mut reference);
                }
                assert_eq!(work[len..len + count], reference[..count]);
                // Poison all released scratch, leaving only live saved pairs.
                if depth < save_depth(logn, work.len()) {
                    work[..end].fill(0xdeadbeef);
                }
            }
        }
    }
}

#[cfg(all(test, feature = "experimental_compact"))]
#[test]
fn check_correction_rows() {
    for depth in 1..=10 {
        let start = OFFSETS[depth];
        let end = OFFSETS[depth + 1];
        for i in 0..end-start {
            let m = PRIMES[i];
            let bits = 31 * MOD_SMALL_BL[depth];
            let expected = (0..bits).fold(1u64, |x, _| (2 * x) % u64::from(m.p));
            let value = CORRECTIONS[start+i];
            assert_eq!(value as u64, expected);
            assert_eq!(value, mp_Rx31(MOD_SMALL_BL[depth] as u32, m.p, m.p0i, m.R2));
        }
    }
}
