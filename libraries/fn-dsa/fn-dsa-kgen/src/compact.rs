//! Experimental scalar key generation for public test fixtures.
//! The caller owns the aligned workspace. The final encoded keys occupy
//! released scratch space, so no additional output allocation is required.
use super::*;
use fxp::FXR;

/// Aligned u64 words for scratch and both encoded keys.
pub fn words(logn: u32) -> usize {
    assert!(matches!(logn, 9 | 10));
    (16 << logn) / 8
}

// All views are of initialized integer storage with no invalid bit patterns.
// Only the named conversions below are allowed. Every borrow is exclusive.
macro_rules! view {
    ($name:ident, $src:ty, $dst:ty) => {
        pub(crate) fn $name(buf: &mut [$src]) -> &mut [$dst] {
            let bytes = core::mem::size_of_val(buf);
            let size = core::mem::size_of::<$dst>();
            let ptr = buf.as_mut_ptr().cast::<$dst>();
            assert!(ptr.is_aligned() && bytes % size == 0);
            // SAFETY: the view covers exactly the source slice. FXR is
            // transparent over u64. No references to the source escape.
            unsafe { core::slice::from_raw_parts_mut(ptr, bytes / size) }
        }
    };
}
view!(fixed, u32, FXR);
view!(limbs, u64, u32);
view!(short, u32, u16);
view!(signed, u64, i8);
view!(bytes, u64, u8);

/// Generate standard encoded signing and verifying keys in the arena.
/// Only the returned slices retain key bytes on normal exit. The caller
/// must zeroize the arena after consuming the keys.
pub fn generate<'a, T: CryptoRng + RngCore>(
    logn: u32,
    rng: &mut T,
    arena: &'a mut [u64],
) -> (&'a [u8], &'a [u8]) {
    generate_inner::<T, false>(logn, rng, arena)
}

/// Experimental pair padding for public fixtures. Always finish two
/// rounds before testing success. The number of pairs remains visible.
/// As with generate(), the caller must wipe the arena after use.
pub fn generate_paired<'a, T: CryptoRng + RngCore>(
    logn: u32,
    rng: &mut T,
    arena: &'a mut [u64],
) -> (&'a [u8], &'a [u8]) {
    generate_inner::<T, true>(logn, rng, arena)
}

fn generate_inner<'a, T: CryptoRng + RngCore, const PAIRED: bool>(
    logn: u32,
    rng: &mut T,
    arena: &'a mut [u64],
) -> (&'a [u8], &'a [u8]) {
    assert_eq!(arena.len(), words(logn));
    let n = 1usize << logn;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *seed);
    let mut second = <shake::SHAKE256_PRNG32 as PRNG>::new(&*seed);
    let mut first = second.clone();
    // Preserve only the first slot's signed F. The second slot still
    // uses the full arena. The temporary is wiped on drop.
    let mut saved = zeroize::Zeroizing::new([0i8; 1024]);
    loop {
        let (has_first, has_second) = screen_group(logn, &mut first, &mut second, arena);
        let a = solve(logn, &mut first, has_first, false, arena, false);
        for (dst, &v) in saved[..n].iter_mut().zip(&limbs(arena)[..n]) {
            *dst = v as i8;
        }
        // Capture the potential winner before the second slot commits
        // its replay. That cursor doubles as the next round's input.
        first.conditional_assign(&second, !a);
        let b = solve(logn, &mut second, has_second, has_second, arena, false);
        select_solution(&mut limbs(arena)[..n], &saved[..n], a);
        let mut found = a | b;
        if PAIRED {
            // Preserve the earlier winner without a second F buffer.
            // The next round always runs, including both solves. Only
            // the public pair boundary may terminate the search.
            let previous = first.clone();
            for (dst, &v) in saved[..n].iter_mut().zip(&limbs(arena)[..n]) {
                *dst = v as i8;
            }
            let (live_c, live_d) = screen_group(logn, &mut first, &mut second, arena);
            let c = solve(logn, &mut first, live_c, false, arena, false);
            save_unless_found(&mut saved[..n], &limbs(arena)[..n], found);
            first.conditional_assign(&second, !c);
            first.conditional_assign(&previous, found);
            let d = solve(logn, &mut second, live_d, live_d, arena, false);
            select_solution(&mut limbs(arena)[..n], &saved[..n], found | c);
            found |= c | d;
        }
        if core::hint::black_box(found) {
            break;
        }
    }
    finish(logn, &mut first, arena, true, false).expect("selected solution")
}

// Three or four slots share a screen batch. The degree fixes the number of
// batches and their width, independent of the number of survivors.
#[inline(never)]
fn budget(logn: u32) -> &'static [usize] {
    match logn {
        #[cfg(feature = "experimental_large_budget")]
        9 => &[69, 86],
        #[cfg(feature = "experimental_large_budget")]
        10 => &[79, 68, 70, 72, 96],
        #[cfg(not(feature = "experimental_large_budget"))]
        9 => &[107],
        #[cfg(not(feature = "experimental_large_budget"))]
        10 => &[124, 118, 139],
        _ => unreachable!(),
    }
}

// Keep the speculative SHAKE cursor off the solver's stack. The
// three or four frozen positions and winner remain in the caller across solves.
#[inline(never)]
fn screen_slots<const FOUR: bool>(
    logn: u32,
    width: usize,
    first: &mut shake::SHAKE256_PRNG32,
    second: &mut shake::SHAKE256_PRNG32,
    third: Option<&mut shake::SHAKE256_PRNG32>,
    last: &mut shake::SHAKE256_PRNG32,
    arena: &mut [u64],
) -> (bool, bool, bool, bool, bool) {
    let mut complete = true;
    let mut third = third;
    let mut probe = last.clone();
    let (mut a, mut b, mut c, mut d) = (false, false, false, false);
    for _ in 0..width {
        #[cfg(test)]
        tests::count(0);
        fn_dsa_comm::progress();
        // Snapshot every unfrozen cursor. Update in reverse order
        // so a single pass can fill at most one slot.
        first.conditional_assign(&probe, !a);
        second.conditional_assign(&probe, !b);
        if FOUR { third.as_deref_mut().unwrap().conditional_assign(&probe, !c); }
        last.conditional_assign(&probe, !d);
        let (pass, valid) = screen(logn, &mut probe, arena, true);
        complete &= valid;
        d |= (if FOUR { c } else { b }) & pass;
        c |= b & pass;
        b |= a & pass;
        a |= pass;
    }
    // A full batch resumes after replaying the last selected survivor.
    // Otherwise retain the end of the scan through the dummy solve.
    last.conditional_assign(&probe, !d);
    (a, b, c, d, complete)
}

/// Fixed number of screening and solve slots for public experiments.
/// The experimental_large_budget feature selects 15 solves for degree
/// 1024 and six for 512. The public budget never changes within a run.
/// Returns None with a wiped arena on exhaustion. The failure itself is
/// observable. Exhausting a required polynomial’s 64 parity tails invalidates
/// the run, including speculative scans, without interrupting the schedule.
/// Do not silently retry or use this as a production sampler.
/// On success the caller must wipe the arena after using the encoded keys.
pub fn generate_bounded<'a, T: CryptoRng + RngCore>(
    logn: u32,
    rng: &mut T,
    arena: &'a mut [u64],
) -> Option<(&'a [u8], &'a [u8])> {
    assert!(arena.len() == words(logn));
    match logn {
        10 => fixed_slots::<T, 1024, false>(rng, arena),
        #[cfg(feature = "experimental_large_budget")]
        9 => fixed_slots::<T, 512, false>(rng, arena),
        #[cfg(not(feature = "experimental_large_budget"))]
        9 => fixed_slots::<T, 512, true>(rng, arena),
        _ => unreachable!(),
    }
}

#[inline(never)]
fn fixed_slots<'a, T: CryptoRng + RngCore, const N: usize, const FOUR: bool>(
    rng: &mut T, arena: &'a mut [u64],
) -> Option<(&'a [u8], &'a [u8])> {
    let logn = N.trailing_zeros();
    let widths = budget(logn);
    // Make the caller's public arena bound explicit in each specialization.
    #[cfg(feature = "experimental_large_budget")]
    assert_eq!(arena.len(), 2 * N);
    let n = N;
    // Wipe the seed before the arena is reused for screening.
    let mut saved = zeroize::Zeroizing::new([0i8; N]);
    let seed = &mut bytes(arena)[..32];
    rng.fill_bytes(seed);
    let mut last = <shake::SHAKE256_PRNG32 as PRNG>::new(seed);
    zeroize::Zeroize::zeroize(seed);
    let mut first = last.clone();
    let mut second = last.clone();
    let mut third = FOUR.then(|| last.clone());
    let mut winner = last.clone();
    let mut found = false;
    let mut complete = true;
    for &width in widths {
        let (a, b, c, d, valid) = screen_slots::<FOUR>(
            logn, width, &mut first, &mut second, third.as_mut(), &mut last, arena,
        );
        complete &= valid;
        let mut slot = |cursor: &mut shake::SHAKE256_PRNG32, live: bool, advance: bool| {
            winner.conditional_assign(cursor, !found);
            let ok = solve(logn, cursor, live, advance, arena, true);
            save_unless_found(&mut saved[..], &limbs(arena)[..n], found);
            found |= ok;
        };
        slot(&mut first, a, false);
        slot(&mut second, b, false);
        if FOUR { slot(third.as_mut().unwrap(), c, false); }
        slot(&mut last, d, d);
    }
    for (v, &x) in limbs(arena)[..n].iter_mut().zip(&saved[..n]) {
        *v = x as u32;
    }
    let success = core::hint::black_box(found & complete);
    #[cfg(feature = "experimental_large_budget")]
    return finish_bounded::<N>(&mut winner, arena, success);
    #[cfg(not(feature = "experimental_large_budget"))]
    finish(logn, &mut winner, arena, success, true)
}

// Keep the encoding temporaries off the stack during the fixed solve loop.
// Specialize by public degree so finish still sees constant lengths.
#[cfg(feature = "experimental_large_budget")]
#[inline(never)]
fn finish_bounded<'a, const N: usize>(
    winner: &mut shake::SHAKE256_PRNG32,
    arena: &'a mut [u64],
    found: bool,
) -> Option<(&'a [u8], &'a [u8])> {
    finish(N.trailing_zeros(), winner, arena, found, true)
}

#[inline(always)]
fn finish<'a>(
    logn: u32,
    first: &mut shake::SHAKE256_PRNG32,
    arena: &'a mut [u64],
    found: bool,
    bounded: bool,
) -> Option<(&'a [u8], &'a [u8])> {
    let n = 1usize << logn;
    // Regenerate only f and g. Check F with a zero quotient instead
    // of replaying the expensive lift on the selected secret.
    let (work, fg) = arena.split_at_mut(7 * n / 4);
    let (f, g) = signed(fg).split_at_mut(n);
    // On exhaustion draw substitutes the invertible dummy f = g = 3.
    draw(logn, first, f, g, &mut work[n..], found, bounded);
    let checked = core::hint::black_box(ntru::check_selected(logn, f, g, limbs(work)));
    // Keep a single invariant check after both the selected and dummy
    // draws. A direct assert on the disjunction can branch on found
    // before the public key has even been computed.
    assert!(core::hint::black_box(checked | !found));
    // Keep F while h and its temporary use the next n words.
    let (tmp, output) = work.split_at_mut(n);
    let (large, rest) = limbs(tmp).split_at_mut(n);
    let (h, t) = short(rest).split_at_mut(n);
    mq::mqpoly_div_small_nttx(logn, f, g, h, t);
    let (sk, tail) = bytes(output).split_at_mut(sign_key_size(logn));
    let (pk, padding) = tail.split_at_mut(vrfy_key_size(logn));
    pk[0] = logn as u8;
    assert!(1 + codec::modq_encode(h, &mut pk[1..]) == pk.len());
    sk[0] = 0x50 + logn as u8;
    let bits = if logn == 9 { 6 } else { 5 };
    let j = 1 + codec::trim_i8_encode(f, bits, &mut sk[1..]);
    let j = j + codec::trim_i8_encode(g, bits, &mut sk[j..]);
    // Eight-bit trim encoding is the signed coefficient's low byte.
    for (dst, &x) in sk[j..j + n].iter_mut().zip(large.iter()) {
        *dst = x as u8;
    }
    first.keygen_digest(pk, &mut sk[j + n..]);
    f.zeroize();
    g.zeroize();
    tmp.zeroize();
    padding.zeroize();
    if found {
        Some((sk, pk))
    } else {
        sk.zeroize();
        pk.zeroize();
        None
    }
}

#[inline(never)]
fn save_unless_found(saved: &mut [i8], candidate: &[u32], found: bool) {
    let mask = core::hint::black_box(i8::from(found) - 1);
    for (dst, &x) in saved.iter_mut().zip(candidate) {
        *dst ^= (*dst ^ x as i8) & mask;
    }
}

#[inline(never)]
fn select_solution(dst: &mut [u32], first: &[i8], take_first: bool) {
    let mask = core::hint::black_box(0u32.wrapping_sub(u32::from(take_first)));
    for (v, &x) in dst.iter_mut().zip(first) {
        *v ^= (*v ^ x as u32) & mask;
    }
}

// Empty slots still traverse both draws and all solver stages. Replace
// their inputs with f = g = 3, which fails the coprimality check. The
// explicit live bit independently prevents acceptance of a dummy slot.
#[inline(never)]
fn draw(
    logn: u32,
    rng: &mut shake::SHAKE256_PRNG32,
    f: &mut [i8],
    g: &mut [i8],
    work: &mut [u64],
    live: bool,
    bounded: bool,
) {
    // Live slots replay a screened, complete draw. Dummy draws
    // consume both fixed windows and are overwritten below.
    gauss::sample_compact(logn, rng, f, work, bounded);
    gauss::sample_compact(logn, rng, g, work, bounded);
    let mask = core::hint::black_box(-i8::from(live));
    for (x, y) in f.iter_mut().zip(g.iter_mut()) {
        *x &= mask;
        *y &= mask;
    }
    f[0] |= 3 & !mask;
    g[0] |= 3 & !mask;
}

#[inline(never)]
fn solve(
    logn: u32,
    rng: &mut shake::SHAKE256_PRNG32,
    live: bool,
    advance: bool,
    arena: &mut [u64],
    bounded: bool,
) -> bool {
    let n = 1 << logn;
    let (work, fg) = arena.split_at_mut(7 * n / 4);
    let (f, g) = signed(fg).split_at_mut(n);
    rng.keygen_fork(work, false, |r, scratch| draw(logn, r, f, g, scratch, live, bounded));
    #[cfg(test)]
    tests::count(1);
    let lifted = ntru::lift_compact(logn, f, g, limbs(work));
    #[cfg(test)]
    tests::count(2);
    ntru::quotient(logn, limbs(arena));
    // Only F and the quotient remain live in the first n u64 words.
    let (work, fg) = arena.split_at_mut(7 * n / 4);
    let (f, g) = signed(fg).split_at_mut(n);
    rng.keygen_fork(&mut work[n..], advance, |r, scratch| {
        draw(logn, r, f, g, scratch, live, bounded)
    });
    let recovered = ntru::recover(logn, f, g, limbs(work));
    live & lifted & core::hint::black_box(recovered)
}

fn screens(logn: u32) -> usize {
    38 << (logn - 9)
}

// Scan the whole public batch. Freeze each candidate's starting cursor
// when it passes. Resume just after the second survivor (or the batch
// end if fewer passed), so speculation never discards a candidate.
#[inline(never)]
fn screen_group(
    logn: u32,
    first: &mut shake::SHAKE256_PRNG32,
    second: &mut shake::SHAKE256_PRNG32,
    arena: &mut [u64],
) -> (bool, bool) {
    screen_batch(logn, first, second, arena, screens(logn))
}

#[inline(always)]
fn screen_batch(
    logn: u32,
    first: &mut shake::SHAKE256_PRNG32,
    second: &mut shake::SHAKE256_PRNG32,
    arena: &mut [u64],
    width: usize,
) -> (bool, bool) {
    let mut probe = second.clone();
    let (mut a, mut b) = (false, false);
    for _ in 0..width {
        #[cfg(test)]
        tests::count(0);
        fn_dsa_comm::progress();
        first.conditional_assign(&probe, !a);
        second.conditional_assign(&probe, !b);
        let pass = screen(logn, &mut probe, arena, false).0;
        b |= a & pass;
        a |= pass;
    }
    // A live second slot advances during solve. An empty slot must
    // instead retain the end of this batch through the dummy draw.
    second.conditional_assign(&probe, !b);
    (a, b)
}

// Always advance past this candidate, even when it passed.
#[inline(never)]
fn screen(logn: u32, trial: &mut shake::SHAKE256_PRNG32, arena: &mut [u64], bounded: bool) -> (bool, bool) {
    let n = 1usize << logn;
    let (work, fg) = arena.split_at_mut(7 * n / 4);
    let fg = signed(fg);
    let (f, g) = fg.split_at_mut(n);
    let f_ok = gauss::sample_compact(logn, trial, f, work, bounded);
    let mut g_ok = false;
    let invertible = mq::mqpoly_small_is_invertible(logn, f, &mut short(limbs(work))[..n]);
    // The reference stream skips g when f is not invertible. Draw g on
    // a fork anyway and retain the correct rejected cursor by masking.
    trial.keygen_fork(work, invertible, |r, scratch| {
        g_ok = gauss::sample_compact(logn, r, g, scratch, bounded);
    });
    // f and g occupy consecutive signed bytes. Sum both in one
    // public-length pass after the speculative draw.
    let norm: i32 = fg.iter().map(|&x| i32::from(x).pow(2)).sum();
    let orthogonal = core::hint::black_box(ortho(logn, arena));
    // A discarded g fork is outside the reference stream.
    let valid = f_ok & (!invertible | g_ok);
    (valid & invertible & (norm < 16823) & orthogonal, valid)
}

// Specialize FXR division for the fixed numerator 1.0. The 31
// incoming fractional bits are all zero. Two 32-bit quotient halves
// avoid variable-distance shifts on Thumb. Preserve the reference
// signed subtraction and doubled-remainder rounding, even on overflow.
#[inline(never)]
fn reciprocal(x: FXR) -> FXR {
    let sign = ((x.0 as i64) >> 63) as u64;
    let y = (x.0 ^ sign).wrapping_sub(sign);
    // Track d = r - y, including the final rounding decision.
    // For sign bit b of d, the next d is 2*d + (2*b-1)*y
    // modulo 2^64, even when the reference subtraction wraps.
    let mut d = 2u64.wrapping_sub(y);
    let bias = y.wrapping_sub(1);
    let mut q = 0u64;
    for _ in 0..2 {
        let mut word = 0u32;
        #[cfg(all(
            target_arch = "arm",
            target_feature = "thumb2",
            target_feature = "mclass"
        ))]
        {
            let (mut lo, mut hi) = (d as u32, (d >> 32) as u32);
            // SAFETY: fixed register-only non-restoring division. ADCS
            // leaves b in carry. ADC records b without changing carry.
            // SBC subtracts (y-1) plus one when b=0 and subtracts
            // !(y-1) = -y without borrow when b=1.
            unsafe {
                core::arch::asm!(
                    ".rept 32",
                    "eor {t}, {yl}, {hi}, asr #31",
                    "eor {u}, {yh}, {hi}, asr #31",
                    "adds {lo}, {lo}, {lo}",
                    "adcs {hi}, {hi}, {hi}",
                    "adc {w}, {w}, {w}",
                    "sbcs {lo}, {lo}, {t}",
                    "sbc {hi}, {hi}, {u}",
                    ".endr",
                    lo = inout(reg) lo, hi = inout(reg) hi,
                    yl = in(reg) bias as u32, yh = in(reg) (bias >> 32) as u32,
                    w = inout(reg) word, t = out(reg) _, u = out(reg) _,
                    options(pure, nomem, nostack)
                );
            }
            d = u64::from(lo) | (u64::from(hi) << 32);
        }
        #[cfg(not(all(
            target_arch = "arm",
            target_feature = "thumb2",
            target_feature = "mclass"
        )))]
        for _ in 0..32 {
            let bit = d >> 63;
            word = (word << 1) | bit as u32;
            let sub = bias ^ bit.wrapping_neg();
            d = (d << 1).wrapping_sub(sub).wrapping_sub(1 - bit);
        }
        q = (q << 32) | u64::from(!word);
    }
    let rounded = q.wrapping_add(core::hint::black_box(1 ^ (d >> 63)));
    FXR((rounded ^ sign).wrapping_sub(sign))
}

// Apply each reciprocal immediately instead of storing n/2 reciprocals.
#[inline(never)]
fn ortho(logn: u32, arena: &mut [u64]) -> bool {
    use vect::*;
    let n = 1usize << logn;
    let (lo, hi) = arena.split_at_mut(n);
    let a = fixed(limbs(lo));
    vect_to_fxr(logn, a, &signed(hi)[6 * n..7 * n]);
    // Expand g forward. At index i, the store ends at 8(i+1),
    // at or before the next unread source byte at 7n+i+1.
    for i in 0..n {
        let x = signed(hi)[7 * n + i];
        fixed(limbs(hi))[i] = FXR::from_i32(i32::from(x));
    }
    let b = fixed(limbs(hi));
    fft_small::<true>(logn, a);
    fft_small::<true>(logn, b);
    scale_adjoint(a, b);
    vect_iFFT(logn, a);
    vect_iFFT(logn, b);
    short_basis(a, b)
}

// Keep the reciprocal and accumulator temporaries out of the FFT
// call chain. Both slices have the public degree as their length.
#[inline(never)]
fn scale_adjoint(a: &mut [FXR], b: &mut [FXR]) {
    let n = a.len();
    // Exactly x*q with q = 1 + 2^12 + 2^13, modulo 2^64.
    #[inline(always)]
    fn scale(x: FXR) -> FXR {
        #[cfg(all(target_arch = "arm", target_feature = "thumb2", target_feature = "mclass"))]
        {
            let (lo, hi): (u32, u32);
            // SAFETY: register-only x + (x << 12) + (x << 13).
            // The upper word receives (3*h)<<12, both shifted-out
            // parts of l and both carries from the lower word.
            unsafe {
                core::arch::asm!(
                    "add {a}, {h}, {h}, lsl #1",
                    "lsr {b}, {l}, #20",
                    "add {a}, {b}, {a}, lsl #12",
                    "adds {b}, {l}, {l}, lsl #12",
                    "adc {a}, {h}, {a}",
                    "adds {b}, {b}, {l}, lsl #13",
                    "adc {a}, {a}, {l}, lsr #19",
                    a = out(reg) hi, b = out(reg) lo,
                    l = in(reg) x.0 as u32, h = in(reg) (x.0 >> 32) as u32,
                    options(pure, nomem, nostack),
                );
            }
            FXR((u64::from(hi) << 32) | u64::from(lo))
        }
        #[cfg(not(all(target_arch = "arm", target_feature = "thumb2", target_feature = "mclass")))]
        FXR(x.0.wrapping_mul(12289))
    }
    for i in 0..n / 2 {
        let j = i + n / 2;
        let x = a[i].sqr() + a[j].sqr();
        let y = b[i].sqr() + b[j].sqr();
        let inv = reciprocal(x + y);
        a[i] = scale(a[i]) * inv;
        a[j] = scale(-a[j]) * inv;
        b[i] = scale(b[i]) * inv;
        b[j] = scale(-b[j]) * inv;
    }
}

#[inline(never)]
fn short_basis(a: &[FXR], b: &[FXR]) -> bool {
    let n = a.len();
    let mut sn = FXR::ZERO;
    for i in 0..n {
        sn += a[i].sqr() + b[i].sqr();
    }
    sn < FXR::from_u64_scaled32(72107278641426)
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;
    std::thread_local! {
        static COUNTS: core::cell::Cell<[usize; 3]> = const { core::cell::Cell::new([0; 3]) };
    }
    pub(super) fn count(stage: usize) {
        COUNTS.with(|c| {
            let mut counts = c.get();
            counts[stage] += 1;
            c.set(counts);
        });
    }

    #[test]
    #[ignore = "public fixtures only, run in release with --nocapture"]
    fn candidate_distribution() {
        for logn in [9, 10] {
            let mut work = alloc::vec![0; words(logn)];
            let mut padded = work.clone();
            let mut rows = [[0usize; 3]; 256];
            let mut pairs = std::collections::BTreeMap::new();
            for (i, row) in rows.iter_mut().enumerate() {
                COUNTS.with(|c| c.set([0; 3]));
                let expected = generate(logn, &mut Fixture([i as u8; 32]), &mut work);
                *row = COUNTS.with(|c| c.get());
                assert_eq!(row[0] % screens(logn), 0);
                assert_eq!(row[1], 2 * (row[0] / screens(logn)));
                assert!(row[0] >= row[1] && row[1] == row[2] && row[2] > 0);
                COUNTS.with(|c| c.set([0; 3]));
                let actual = generate_paired(logn, &mut Fixture([i as u8; 32]), &mut padded);
                assert_eq!(actual, expected);
                let count = (row[0] / screens(logn)).div_ceil(2);
                let measured = COUNTS.with(|c| c.get());
                assert_eq!(measured, [2 * count * screens(logn), 4 * count, 4 * count]);
                *pairs.entry(count).or_insert(0usize) += 1;
            }
            let mut rounds = std::collections::BTreeMap::new();
            for row in &rows {
                *rounds.entry(row[0] / screens(logn)).or_insert(0usize) += 1;
            }
            std::println!("n={} rounds={rounds:?} pairs={pairs:?}", 1 << logn);
            padded.zeroize();
            for (j, label) in ["screen", "lift", "quotient"].iter().enumerate() {
                rows.sort_unstable_by_key(|row| row[j]);
                std::println!("n={} stage={label} trials=256 min={} median_low={} median_high={} p95={} max={}",
                    1 << logn, rows[0][j], rows[127][j], rows[128][j], rows[243][j], rows[255][j]);
            }
            work.zeroize();
        }
    }

    struct Fixture([u8; 32]);
    impl CryptoRng for Fixture {}
    impl RngCore for Fixture {
        fn next_u32(&mut self) -> u32 {
            unreachable!()
        }
        fn next_u64(&mut self) -> u64 {
            unreachable!()
        }
        fn fill_bytes(&mut self, dst: &mut [u8]) {
            assert_eq!(dst.len(), 32);
            dst.copy_from_slice(&self.0);
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
            self.fill_bytes(dst);
            Ok(())
        }
    }

    fn slots_per_batch(logn: u32) -> usize {
        if logn == 9 && !cfg!(feature = "experimental_large_budget") { 4 } else { 3 }
    }

    // Public fixtures only. Compare budgets on the same serialized
    // candidate stream without paying for dummy slots in the model.
    #[test]
    #[ignore = "extended public schedule comparison, run in release"]
    fn compare_bounded_schedules() {
        fn fits(passes: &[usize], widths: &[usize], slots: usize) -> bool {
            let mut start = 0;
            let mut remaining = passes;
            for &width in widths {
                let count = remaining.partition_point(|&i| i <= start + width).min(slots);
                if count == remaining.len() {
                    return true;
                }
                start = if count == slots {
                    remaining[count - 1]
                } else {
                    start + width
                };
                remaining = &remaining[count..];
            }
            false
        }

        for logn in [10, 9] {
            let widths = budget(logn);
            let batches = widths.len();
            #[cfg(feature = "experimental_large_budget")]
            let prior: &[usize] = if logn == 10 { &[79, 68, 70, 72, 72] } else { &[69, 86] };
            #[cfg(not(feature = "experimental_large_budget"))]
            let prior: &[usize] = if logn == 10 { &[124, 118, 139] } else { &[104] };
            let limit = widths.iter().sum::<usize>().max(prior.iter().sum());
            let mut work = alloc::vec![0; words(logn)];
            let mut counts = [0usize; 4];
            for index in 0u32..2048 {
                let mut seed = [0x93; 32];
                seed[..4].copy_from_slice(&index.to_le_bytes());
                let mut stream = shake::SHAKE256_PRNG32::new(&seed);
                let mut passes = alloc::vec::Vec::new();
                let mut solved = false;
                for pos in 1..=limit {
                    let mut cursor = stream.clone();
                    if screen(logn, &mut stream, &mut work, false).0 {
                        passes.push(pos);
                        if solve(logn, &mut cursor, true, false, &mut work, false) {
                            solved = true;
                            break;
                        }
                    }
                }
                let slots = slots_per_batch(logn);
                let old = solved && fits(&passes, prior, slots);
                let new = solved && fits(&passes, widths, slots);
                // Only the last window grows, keeping earlier positions fixed.
                assert!(!old || new, "lost logn={logn} index={index}");
                // Replay every tail case through the complete fixed schedule.
                if !old || !new {
                    let mut reference = alloc::vec![0; words(logn)];
                    work.fill(u64::MAX);
                    COUNTS.with(|c| c.set([0; 3]));
                    let actual = generate_bounded(logn, &mut Fixture(seed), &mut work);
                    let measured = COUNTS.with(|c| c.get());
                    assert_eq!(measured, [widths.iter().sum(), slots * batches, slots * batches]);
                    assert_eq!(actual.is_some(), new);
                    if let Some(pair) = actual {
                        assert_eq!(pair, generate(logn, &mut Fixture(seed), &mut reference));
                    } else {
                        assert!(work.iter().all(|&v| v == 0));
                    }
                }
                counts[2 * usize::from(old) + usize::from(new)] += 1;
            }
            std::println!("logn={logn} neither/recovered/lost/both={counts:?}");
            work.zeroize();
        }
    }

    #[test]
    fn forced_parity_exhaustion_keeps_full_budget() {
        for logn in [10, 9] {
            let widths = budget(logn);
            let scans: usize = widths.iter().sum();
            let solves = slots_per_batch(logn) * widths.len();
            // Two windows each for f and g in every scan, both
            // replays per solve, and the final reconstruction.
            let windows = 4 * (scans + 2 * solves + 1);
            for forced in [0, 1, 2] {
                gauss::test_windows::STATE.with(|s| s.set((forced, 0)));
                COUNTS.with(|c| c.set([0; 3]));
                let mut arena = alloc::vec![u64::MAX; words(logn)];
                let key = generate_bounded(logn, &mut Fixture([2; 32]), &mut arena);
                assert_eq!(key.is_some(), forced < 2);
                if forced == 2 {
                    assert!(arena.iter().all(|&x| x == 0));
                }
                assert_eq!(COUNTS.with(|c| c.get()), [scans, solves, solves]);
                assert_eq!(gauss::test_windows::STATE.with(|s| s.get()), (0, windows));
            }
        }
    }

    #[test]
    fn wider_scans_keep_first_solution() {
        for (logn, suffix, index) in [
            (9, 86, 666u32), (9, 241, 1759), (9, 121, 700),
            (10, 49, 1933), (10, 151, 1929), (10, 22, 939),
            (10, 19, 1264), (9, 238, 1912), (10, 11, 1353), (10, 238, 483), (9, 31, 1824), (9, 240, 1628),
            (9, 23, 235), (10, 167, 2033), (9, 201, 486), (10, 219, 714), (9, 167, 756), (9, 57, 500),
            (9, 135, 57), (9, 31, 273), (9, 7, 671),
            (10, 22, 946), (10, 135, 1651), (9, 37, 1715), (9, 139, 1748),
            (10, 82, 999), (10, 14, 1437), (10, 31, 1326),
            (9, 49, 1067), (9, 151, 1762), (9, 68, 1504),
            (10, 121, 428), (10, 49, 1352), (10, 151, 1379), (10, 22, 184),
            (10, 22, 1816), (10, 135, 1382), (10, 31, 479), (10, 64, 442),
            (10, 227, 1358), (9, 167, 885), (9, 202, 557), (9, 37, 1525),
            (9, 82, 693), (9, 219, 1147), (9, 22, 1815), (9, 68, 806),
            (9, 14, 1288), (9, 57, 600), (9, 135, 1796), (9, 31, 1881),
            (9, 64, 895), (9, 159, 1037), (9, 227, 1582),
            (10, 249, 597), (9, 249, 1414),
            (10, 68, 1662), (10, 208, 371), (10, 227, 1487), (10, 11, 895),
            (10, 249, 1573), (9, 202, 696), (9, 57, 902),
            (10, 135, 853), (9, 82, 1383),
        ] {
            let mut seed = [suffix; 32];
            seed[..4].copy_from_slice(&index.to_le_bytes());
            let mut work = alloc::vec![u64::MAX; words(logn)];
            let mut reference = alloc::vec![0; words(logn)];
            let expected = generate(logn, &mut Fixture(seed), &mut reference);
            COUNTS.with(|c| c.set([0; 3]));
            let pair = generate_bounded(logn, &mut Fixture(seed), &mut work);
            assert_eq!(pair, Some(expected));
            #[cfg(feature = "experimental_large_budget")]
            let counts = if logn == 10 { [385, 15, 15] } else { [155, 6, 6] };
            #[cfg(not(feature = "experimental_large_budget"))]
            let counts = if logn == 10 { [381, 9, 9] } else { [107, 4, 4] };
            assert_eq!(COUNTS.with(|c| c.get()), counts);
        }
    }

    #[test]
    fn bounded_schedule_and_exhaustion() {
        for (logn, seeds) in [(10, &[2u8, 1, 46, 26, 90, 145, 225][..]), (9, &[1, 33][..])] {
            let mut work = alloc::vec![u64::MAX; words(logn)];
            let mut reference = work.clone();
            let widths = budget(logn);
            let solves = slots_per_batch(logn) * widths.len();
            for &seed in seeds {
                work.fill(u64::MAX);
                COUNTS.with(|c| c.set([0; 3]));
                let result = generate_bounded(logn, &mut Fixture([seed; 32]), &mut work);
                let measured = COUNTS.with(|c| c.get());
                assert_eq!(measured, [widths.iter().sum(), solves, solves]);
                let expected = generate(logn, &mut Fixture([seed; 32]), &mut reference);
                assert_eq!(result, Some(expected));
            }
            // Matched success/exhaustion controls for both degrees.
            // Only the repeated suffix changes within each pair.
            #[cfg(feature = "experimental_large_budget")]
            let (index, suffix) = if logn == 10 { (488u32, 181u8) } else { (571, 139) };
            #[cfg(not(feature = "experimental_large_budget"))]
            let (index, suffix) = if logn == 10 { (1597u32, 135u8) } else { (1435, 11) };
            for (tail, success) in [(suffix, false), (suffix + 1, true)] {
                let mut seed = [tail; 32];
                seed[..4].copy_from_slice(&index.to_le_bytes());
                work.fill(u64::MAX);
                COUNTS.with(|c| c.set([0; 3]));
                let pair = generate_bounded(logn, &mut Fixture(seed), &mut work);
                assert_eq!(COUNTS.with(|c| c.get()), [widths.iter().sum(), solves, solves]);
                if success {
                    assert_eq!(pair, Some(generate(logn, &mut Fixture(seed), &mut reference)));
                } else {
                    assert!(pair.is_none());
                    assert!(work.iter().all(|&v| v == 0));
                }
            }
        }
    }

    #[test]
    #[ignore = "public fixtures only, run in release with --nocapture"]
    fn bounded_distribution() {
        for logn in [10, 9] {
            let mut work = alloc::vec![0; words(logn)];
            let mut reference = work.clone();
            let widths = budget(logn);
            let solves = slots_per_batch(logn) * widths.len();
            let mut failures = 0;
            for seed in 0..=255 {
                COUNTS.with(|c| c.set([0; 3]));
                let expected = generate(logn, &mut Fixture([seed; 32]), &mut reference);
                let prior = COUNTS.with(|c| c.get()[0]) / screens(logn);
                COUNTS.with(|c| c.set([0; 3]));
                let actual = generate_bounded(logn, &mut Fixture([seed; 32]), &mut work);
                assert_eq!(COUNTS.with(|c| c.get()), [widths.iter().sum(), solves, solves]);
                if let Some(pair) = actual {
                    assert_eq!(pair, expected);
                } else {
                    assert!(work.iter().all(|&x| x == 0));
                    failures += 1;
                    std::println!("exhausted logn={logn} seed={seed} prior={prior}");
                }
            }
            std::println!("bounded logn={logn} trials=256 failures={failures}");
        }
    }

    #[test]
    fn paired_preserves_first_key_and_rounds_up() {
        for logn in [9, 10] {
            let mut work = alloc::vec![0; words(logn)];
            let mut padded = work.clone();
            for seed in [1, 2, 8, 33, 50] {
                COUNTS.with(|c| c.set([0; 3]));
                let expected = generate(logn, &mut Fixture([seed; 32]), &mut work);
                let rounds = COUNTS.with(|c| c.get()[0]) / screens(logn);
                COUNTS.with(|c| c.set([0; 3]));
                assert_eq!(generate_paired(logn, &mut Fixture([seed; 32]), &mut padded), expected);
                let total = (rounds + 1) & !1;
                assert_eq!(COUNTS.with(|c| c.get()), [total * screens(logn), 2 * total, 2 * total]);
            }
        }
    }

    #[test]
    fn reciprocal_matches_fixed_division() {
        let check = |x| assert_eq!(reciprocal(FXR(x)), FXR::from_i32(1) / FXR(x));
        check(0);
        for i in 0..64 {
            let x = 1u64 << i;
            for y in [x - 1, x, x + 1] {
                check(y);
                check(y.wrapping_neg());
            }
        }
        let mut stream = shake::SHAKE256_PRNG32::new(b"screen reciprocal");
        for _ in 0..65536 {
            check(stream.next_u64());
        }
    }

    #[test]
    fn screening_preserves_reference_cursor() {
        for logn in [9, 10] {
            let n = 1usize << logn;
            let mut arena = alloc::vec![0; words(logn)];
            let mut cases = [0usize; 4];
            for seed in 0..=255u8 {
                let mut rng = shake::SHAKE256_PRNG32::new(&[seed; 32]);
                let mut reference = rng.clone();
                let (work, fg) = arena.split_at_mut(7 * n / 4);
                let (f, g) = signed(fg).split_at_mut(n);
                gauss::sample_f(logn, &mut reference, f);
                let reason =
                    if !mq::mqpoly_small_is_invertible(logn, f, &mut short(limbs(work))[..n]) {
                        0
                    } else {
                        gauss::sample_f(logn, &mut reference, g);
                        let norm: i32 =
                            f.iter().chain(g.iter()).map(|&x| i32::from(x).pow(2)).sum();
                        if norm >= 16823 {
                            1
                        } else if !ortho(logn, &mut arena) {
                            2
                        } else {
                            3
                        }
                    };
                cases[reason] += 1;
                assert_eq!(screen(logn, &mut rng, &mut arena, false).0, reason == 3);
                let (mut a, mut b) = ([0; 272], [0; 272]);
                reference.next_bytes(&mut a);
                rng.next_bytes(&mut b);
                assert_eq!(a, b);
            }
            assert!(cases.iter().all(|&v| v > 0), "{cases:?}");
        }
    }

    #[test]
    fn screen_round_keeps_two_cursors_and_resumes_in_order() {
        fn check(mut a: shake::SHAKE256_PRNG32, mut b: shake::SHAKE256_PRNG32) {
            for _ in 0..34 {
                assert_eq!(a.next_u64(), b.next_u64());
            }
        }
        for logn in [9, 10] {
            let mut work = alloc::vec![0; words(logn)];
            let mut cases = [0; 3];
            for seed in 0u8..=255 {
                let rng = shake::SHAKE256_PRNG32::new(&[seed; 32]);
                let mut serial = rng.clone();
                let (mut a, mut b) = (rng.clone(), rng.clone());
                let slots = screen_group(logn, &mut a, &mut b, &mut work);
                let mut kept = 0;
                for _ in 0..screens(logn) {
                    let start = serial.clone();
                    if screen(logn, &mut serial, &mut work, false).0 {
                        check(start, if kept == 0 { a.clone() } else { b.clone() });
                        kept += 1;
                        if kept == 2 {
                            break;
                        }
                    }
                }
                assert_eq!(slots, (kept >= 1, kept == 2));
                let _ = solve(logn, &mut b, slots.1, slots.1, &mut work, false);
                check(b, serial);
                cases[kept] += 1;
                if seed > 8 && cases.iter().all(|&c| c > 0) {
                    std::println!("n={} coverage_seed={seed} live={kept}", 1 << logn);
                    break;
                }
                if seed <= 8 || kept == 0 {
                    std::println!("n={} seed={seed} initial_live_slots={kept}", 1 << logn);
                }
            }
            assert!(cases.iter().all(|&c| c > 0), "{cases:?}");
            let mut unused = shake::SHAKE256_PRNG32::new(&[1; 32]);
            let start = unused.clone();
            assert!(!solve(logn, &mut unused, false, false, &mut work, false));
            check(unused, start);
        }
    }

    #[test]
    fn selected_solution_is_rechecked_before_encoding() {
        for logn in [9, 10] {
            let n = 1 << logn;
            let mut arena = alloc::vec![0; words(logn)];
            let rng = shake::SHAKE256_PRNG32::new(&[2; 32]);
            let (mut a, mut b) = (rng.clone(), rng.clone());
            let (live_a, live_b) = screen_group(logn, &mut a, &mut b, &mut arena);
            assert!(
                solve(logn, &mut a, live_a, false, &mut arena, false)
                    || solve(logn, &mut b, live_b, false, &mut arena, false)
            );
            let (work, fg) = arena.split_at_mut(7 * n / 4);
            let (f, g) = signed(fg).split_at_mut(n);
            let tmp = limbs(work);
            let saved: alloc::vec::Vec<_> = tmp[..n].iter().map(|&x| x as i8).collect();
            tmp[..n].fill(0);
            select_solution(&mut tmp[..n], &saved, false);
            assert!(tmp[..n].iter().all(|&x| x == 0));
            assert!(!ntru::check_selected(logn, f, g, tmp));
            select_solution(&mut tmp[..n], &saved, true);
            assert!(ntru::check_selected(logn, f, g, tmp));
            assert!(tmp[..n].iter().zip(&saved).all(|(&x, &y)| x == y as u32));
            // The low byte is unchanged. Reject a corrupt high word too.
            tmp[n - 1] ^= 0x100;
            assert!(!ntru::check_selected(logn, f, g, tmp));
        }
    }

    #[test]
    fn rejected_lift_cannot_supply_a_solution() {
        for logn in [9, 10] {
            let n = 1usize << logn;
            let mut arena = alloc::vec![0u64; words(logn)];
            // Equal non-unit resultants have a common factor.
            let mut f = alloc::vec![0i8; n];
            f[0] = 3;
            let tmp = limbs(&mut arena);
            let lifted = ntru::lift_compact(logn, &f, &f, &mut tmp[..7 * n / 2]);
            assert!(!lifted);
            for (i, &x) in tmp[..3 * n].iter().enumerate() {
                assert_eq!(x, u32::from(i == 2 * n));
            }
            ntru::quotient(logn, tmp);
            assert!(tmp[..2 * n].iter().all(|&x| x == 0));
            let recovered = ntru::recover(logn, &f, &f, &mut tmp[..7 * n / 2]);
            assert!(!recovered);
        }
    }

    #[test]
    fn matches_generator_and_clears_scratch() {
        for logn in [9, 10] {
            let n = 1usize << logn;
            let mut sk = alloc::vec![0; sign_key_size(logn)];
            let mut pk = alloc::vec![0; vrfy_key_size(logn)];
            let mut work = alloc::vec![u64::MAX; words(logn)];
            assert_eq!(work.len() * 8, 16 * n);
            for i in 0..=u8::MAX {
                keygen_with_alloc(logn, &mut Fixture([i; 32]), &mut sk, &mut pk);
                let (a, b) = generate(logn, &mut Fixture([i; 32]), &mut work);
                assert_eq!(a, sk);
                assert_eq!(b, pk);
                let buf = bytes(&mut work);
                assert!(buf[..8 * n].iter().all(|&x| x == 0));
                assert!(buf[8 * n + sk.len() + pk.len()..].iter().all(|&x| x == 0));
            }
            work.zeroize();
        }
    }
}
