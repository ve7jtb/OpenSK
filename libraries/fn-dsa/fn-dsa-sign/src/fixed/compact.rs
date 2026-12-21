//! Public fixtures only. The caller supplies a trusted read-only expanded key.
//! The expansion is key-dependent and must never be exported for real credentials.
pub mod regenerate;
pub mod scheduled;
pub mod stream;
use super::{
    add, arithmetic, complex, load, root, save, scale_down, sub, transform, Error, Lane, Sampler,
    Q32,
};

/// Signed Q24.40 storage.
#[derive(Default, Clone, Copy)]
#[repr(transparent)]
pub struct Word(i64);

// Bound the state allowance on every target, including 32-bit Arm.
const _: () = assert!(core::mem::size_of::<Sampler>() <= 512);

impl Lane for Word {
    fn raw(self) -> i128 {
        i128::from(self.0) << 24
    }
    fn store(x: i128) -> Result<Self, Error> {
        // Arithmetic shift gives floor even for negative x. Bias the
        // discarded fraction by half minus one, adding one for odd
        // quotients so that an exact tie rounds to the even neighbor.
        let q = x >> 24;
        let carry = ((x as u32 & 0xff_ffff) + 0x7f_ffff + (q as u32 & 1)) >> 24;
        i64::try_from(q + i128::from(carry))
            .map(Self)
            .map_err(|_| Error::Overflow)
    }
}

/// Q24.40 stored least-significant limb first. After the final inverse FFT,
/// the caller can safely flatten this storage into i16 coefficients.
pub type Limbs = [i16; 4];

// The streamed target updates the Q24.40 accumulator in its stored scale.
trait CompactLane: Lane {
    fn apply(span: &mut [Self], hm: &[u16], z1: &[i16], a: i128, b: i128) -> Result<(), Error> {
        stream::apply(span, hm, z1, a, b)
    }
    fn bits(self) -> i64;
    fn from_bits(v: i64) -> Self;
}

impl CompactLane for Word {
    fn bits(self) -> i64 {
        self.0
    }
    fn from_bits(v: i64) -> Self {
        Self(v)
    }
}

impl CompactLane for Limbs {
    #[cfg(all(
        not(feature = "experimental_timing"),
        target_arch = "arm",
        target_os = "none",
        target_endian = "little",
        target_feature = "thumb2",
        target_feature = "mclass"
    ))]
    fn apply(span: &mut [Self], hm: &[u16], z1: &[i16], a: i128, b: i128) -> Result<(), Error> {
        stream::thumb2::apply(span, hm, z1, a, b)
    }
    fn bits(self) -> i64 {
        let [a, b, c, d] = self;
        i64::from(a as u16)
            | (i64::from(b as u16) << 16)
            | (i64::from(c as u16) << 32)
            | (i64::from(d) << 48)
    }
    fn from_bits(v: i64) -> Self {
        [
            v as i16,
            (v >> 16) as i16,
            (v >> 32) as i16,
            (v >> 48) as i16,
        ]
    }
}

impl Lane for Limbs {
    fn raw(self) -> i128 {
        Word(self.bits()).raw()
    }
    fn store(x: i128) -> Result<Self, Error> {
        Ok(Self::from_bits(Word::store(x)?.0))
    }
}

// Rotate the low index bit above the component bit (or undo it).
// Only the smallest member of a permutation cycle moves the values.
fn shuffle<T: Lane>(t: &mut [T], reverse: bool) {
    let n = t.len();
    let next = |i: usize| {
        if reverse {
            // The supported FFT lengths and every recursive half are powers of two.
            debug_assert!(n.is_power_of_two());
            (i * 2 & (n - 1)) | (i >> (n / 2).trailing_zeros())
        } else {
            (i >> 1) | ((i & 1) * (n / 2))
        }
    };
    for i in 1..n - 1 {
        let mut j = next(i);
        while j > i {
            j = next(j);
        }
        if j != i {
            continue;
        }
        j = next(i);
        while j != i {
            t.swap(i, j);
            j = next(j);
        }
    }
}

#[inline(never)]
fn butterfly<T: Lane>(t: &mut [T], merge: bool) -> Result<(), Error> {
    let h = t.len() / 2;
    if merge {
        shuffle(t, true);
    }
    for j in 0..h / 2 {
        let (a, b) = (load(t, 2 * j), load(t, 2 * j + 1));
        let w = root(h + j, !merge);
        let (u, v) = if merge {
            let p = super::complex_fraction(b, w)?;
            (add(a, p)?, sub(a, p)?)
        } else {
            let u = add(a, b)?;
            let v = super::complex_fraction(sub(a, b)?, w)?;
            (
                (scale_down(u.0, 1)?, scale_down(u.1, 1)?),
                (scale_down(v.0, 1)?, scale_down(v.1, 1)?),
            )
        };
        save(t, 2 * j, u)?;
        save(t, 2 * j + 1, v)?;
    }
    if !merge {
        shuffle(t, false);
    }
    Ok(())
}

trait Branch: Copy {
    // Only regenerated nodes guarantee both components are below
    // one in magnitude. Stored Q32 factors use full multiplication.
    const FRACTIONAL_FACTOR: bool = false;
    fn children(self, h: usize) -> (Self, Self);
    fn pivot(self) -> Result<Q32, Error>;
    fn factor(self, h: usize, j: usize) -> Result<super::Pair, Error>;
}

impl Branch for &[Q32] {
    fn children(self, h: usize) -> (Self, Self) {
        let c = &self[h..];
        c.split_at(c.len() / 2)
    }
    fn pivot(self) -> Result<Q32, Error> {
        Ok(self[0])
    }
    fn factor(self, h: usize, j: usize) -> Result<super::Pair, Error> {
        Ok(load(&self[..h], j))
    }
}

#[inline(never)]
fn adjust<T: Lane, B: Branch>(t: &mut [T], tree: B, subtract: bool) -> Result<(), Error> {
    adjust_with(t, subtract, B::FRACTIONAL_FACTOR, |h, j| tree.factor(h, j))
}

#[inline(always)]
fn adjust_with<T: Lane>(
    t: &mut [T],
    subtract: bool,
    fractional: bool,
    mut factor: impl FnMut(usize, usize) -> Result<super::Pair, Error>,
) -> Result<(), Error> {
    let (a, b) = t.split_at_mut(t.len() / 2);
    for j in 0..a.len() / 2 {
        let f = factor(a.len(), j)?;
        let p = if fractional {
            super::complex_fraction(load(b, j), f)?
        } else {
            complex(load(b, j), f)?
        };
        let x = load(a, j);
        save(a, j, if subtract { sub(x, p)? } else { add(x, p)? })?;
    }
    Ok(())
}

// Keep pivot arithmetic out of the Arm traversal frame. Sample directly
// into the two compact lanes, retaining all 64 fractional bits of the pivot.
#[inline(never)]
fn leaf<T: Lane>(s: &mut Sampler, t: &mut [T], tree: impl Branch) -> Result<(), Error> {
    s.pair(t, tree.pivot()?)
}

// Preorder layout: L10, right subtree, left subtree. Each leaf is one pivot.
// Distribute (t1-z1)*L across the recursion to discard t1 immediately.
#[inline(always)]
fn walk<T: Lane>(s: &mut Sampler, t: &mut [T], tree: impl Branch) -> Result<(), Error> {
    if t.len() == 2 {
        return leaf(s, t, tree);
    }
    walk_inner(s, t, tree)
}

// The reference layouts recurse once per tree level.
#[inline(never)]
fn walk_inner<T: Lane>(s: &mut Sampler, t: &mut [T], tree: impl Branch) -> Result<(), Error> {
    if t.len() >= 16 {
        fn_dsa_comm::progress();
    }
    butterfly(t, false)?;
    // Let adjust split the target so only one slice crosses the call.
    let h = t.len() / 2;
    let (right, left) = tree.children(h);
    adjust(t, tree, false)?;
    walk(s, &mut t[h..], right)?;
    adjust(t, tree, true)?;
    walk(s, &mut t[..h], left)?;
    butterfly(t, true)
}

fn finish<T: Lane>(s: &mut Sampler, t: &mut [T], tree: impl Branch) -> Result<(), Error> {
    transform(t, false)?;
    walk(s, t, tree)?;
    transform(t, true)
}

fn rounded(x: impl Lane) -> Result<i16, Error> {
    i16::try_from(scale_down(x.raw(), 64)?).map_err(|_| Error::Overflow)
}

/// Number of read-only Q32 entries including both root filters.
pub fn expanded_len(n: usize) -> Result<usize, Error> {
    if !matches!(n, 512 | 1024) {
        return Err(Error::Degree);
    }
    Ok(n * (2 + n.trailing_zeros() as usize))
}

/// Sample two integer polynomials with one n-word temporary. The stream must
/// already have consumed the nonce. Discard both outputs on any failure.
pub fn sample(
    s: &mut Sampler,
    f: &[i8],
    expanded: &[Q32],
    hm: &[u16],
    out: [&mut [i16]; 2],
    work: &mut [Word],
) -> Result<(), Error> {
    let n = s.n;
    let [z0, z1] = out;
    if [f.len(), hm.len(), z0.len(), z1.len()] != [n; 4] || expanded.len() != expanded_len(n)? {
        return Err(Error::Degree);
    }
    if work.len() < n {
        return Err(Error::ScratchTooSmall);
    }
    let t = &mut work[..n];
    sample_into_work(s, f, Source::Full(expanded), hm, z1, t)?;
    for (&x, y) in t.iter().zip(z0) {
        *y = rounded(x)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Source<'a> {
    Full(&'a [Q32]),
    Roots(&'a [i64]),
    Stream(&'a [i64], &'a [i8]),
    Cached(&'a [i64], &'a [i8]),
}

// Keep the convolution and scaling temporaries off the recursive path.
#[inline(never)]
fn first_target<T: Lane>(f: &[i8], hm: &[u16], t: &mut [T], cached: bool) -> Result<(), Error> {
    let n = t.len();
    // t1 = hm*f/q. Share the hash and basis loads across four coefficients.
    assert_eq!(n % 4, 0);
    for k in (0..n).step_by(4) {
        if k % 16 == 0 {
            fn_dsa_comm::progress();
        }
        for (dst, value) in t[k..k + 4]
            .iter_mut()
            .zip(super::reconstruct::four(hm, f, k))
        {
            let scaled = i128::from(value) << 64;
            *dst = T::store(if cached {
                stream::div_q(scaled)
            } else {
                arithmetic::div(scaled, 12289i128 << 64)?
            })?;
        }
    }
    Ok(())
}

// All lengths checked by the public entry points. Leave the final inverse
// transform in t so each layout can choose where to narrow its coefficients.
#[inline(always)]
fn sample_into_work<T: CompactLane>(
    s: &mut Sampler,
    f: &[i8],
    expanded: Source,
    hm: &[u16],
    z1: &mut [i16],
    t: &mut [T],
) -> Result<(), Error> {
    let n = t.len();

    first_target(f, hm, t, matches!(expanded, Source::Cached(..)))?;
    match expanded {
        Source::Full(key) => {
            let trees = &key[2 * n..];
            finish(s, t, trees.split_at(trees.len() / 2).0)
        }
        Source::Roots(key) => finish(s, t, regenerate::branches(&key[2 * n..]).0),
        Source::Stream(key, _) => finish(s, t, regenerate::branches(&key[n..]).0),
        Source::Cached(key, _) => regenerate::cached(&key[n..]).0.finish(s, t),
    }?;
    if s.scheduled {
        for (&x, y) in t.iter().zip(z1.iter_mut()) {
            *y = rounded_checked(x, &mut s.overflow);
        }
    } else {
        for (&x, y) in t.iter().zip(z1.iter_mut()) {
            *y = rounded(x)?;
        }
    }
    match expanded {
        Source::Stream(key, big_f) => stream::target::<T, false>(f, big_f, &key[..n], hm, z1, t)?,
        Source::Cached(key, big_f) => {
            let result = stream::target::<T, true>(f, big_f, &key[..n], hm, z1, t);
            if s.scheduled {
                // FAST has a fixed nonzero denominator. Its only error is
                // accumulator overflow. Feed a safe zero target to the
                // remaining tree and discard the complete signing result.
                let bad = result.is_err();
                s.overflow |= bad;
                let mask = core::hint::black_box(-i64::from(!bad));
                for v in t.iter_mut() {
                    *v = T::from_bits(v.bits() & mask);
                }
            } else {
                result?;
            }
        }
        Source::Full(key) => stored_target(hm, z1, t, |i| (key[i].raw(), key[n + i].raw()))?,
        Source::Roots(key) => stored_target(hm, z1, t, |i| {
            (i128::from(key[i]) << 8, i128::from(key[n + i]) << 8)
        })?,
    }
    match expanded {
        Source::Full(key) => {
            let trees = &key[2 * n..];
            finish(s, t, trees.split_at(trees.len() / 2).1)
        }
        Source::Roots(key) => finish(s, t, regenerate::branches(&key[2 * n..]).1),
        Source::Stream(key, _) => finish(s, t, regenerate::branches(&key[n..]).1),
        Source::Cached(key, _) => regenerate::cached(&key[n..]).1.finish(s, t),
    }
}

fn stored_target<T: Lane>(
    hm: &[u16],
    z1: &[i16],
    t: &mut [T],
    coeff: impl Fn(usize) -> (i128, i128),
) -> Result<(), Error> {
    let n = t.len();
    // t0 + (t1-z1)*L = hm*((-F+f*L)/q) - z1*L.
    // Each product has at most 96+16 bits, plus 11 accumulation bits.
    for k in 0..n {
        if k % 4 == 0 {
            fn_dsa_comm::progress();
        }
        let mut sum = 0i128;
        for j in 0..n {
            let i = k.wrapping_sub(j) & (n - 1);
            let (filter, l) = coeff(i);
            let p = i128::from(hm[j]) * filter - i128::from(z1[j]) * l;
            sum += if j > k { -p } else { p };
        }
        t[k] = T::store(sum)?;
    }
    Ok(())
}

/// Caller-owned buffers for one attempt. Each slice has n elements.
/// The basis and expanded tree must be available directly from read-only storage.
pub struct Buffers<'a> {
    pub work: &'a mut [Word],
    pub point: &'a mut [u16],
    pub samples: [&'a mut [i16]; 2],
    pub s2: &'a mut [i16],
}

/// Public-fixture attempt from a fresh, counter-seeded sampler. On Ok(false)
/// discard the output and restart with the next counter. Errors are terminal.
/// No allocation, key decoding or expansion takes place here.
#[inline(never)]
pub fn candidate(
    s: &mut Sampler,
    basis: [&[i8]; 4],
    expanded: &[Q32],
    mu: &[u8; 64],
    sig: &mut [u8],
    buf: Buffers<'_>,
) -> Result<bool, Error> {
    let n = s.n;
    let logn = n.trailing_zeros();
    let Buffers {
        work,
        point,
        samples: [z0, z1],
        s2,
    } = buf;
    if sig.len() != crate::signature_size(logn)
        || point.len() != n
        || s2.len() != n
        || basis.iter().any(|p| p.len() != n)
        || z0.len() != n
        || z1.len() != n
        || expanded.len() != expanded_len(n)?
    {
        return Err(Error::Degree);
    }
    if work.len() < n {
        return Err(Error::ScratchTooSmall);
    }
    let mut nonce = [0; 40];
    s.next_bytes(&mut nonce);
    crate::hash_to_point(&nonce, mu, point);
    sample(s, basis[0], expanded, point, [z0, z1], work)?;
    encode(basis, [z0, z1], point, s2, &nonce, sig)
}

fn encode(
    basis: [&[i8]; 4],
    samples: [&[i16]; 2],
    point: &[u16],
    s2: &mut [i16],
    nonce: &[u8; 40],
    sig: &mut [u8],
) -> Result<bool, Error> {
    let logn = point.len().trailing_zeros();
    if !super::reconstruct(basis, samples, point, s2)?
        || !crate::codec::comp_encode(s2, &mut sig[41..])
    {
        return Ok(false);
    }
    sig[0] = 0x30 + logn as u8;
    sig[1..41].copy_from_slice(nonce);
    Ok(true)
}

/// Three n-element buffers for a single public-fixture attempt (12n bytes).
pub struct Reused<'a> {
    pub work: &'a mut [Limbs],
    pub point: &'a mut [u16],
    pub z1: &'a mut [i16],
}

// A compact lane has 40 fractional bits. Round the signed floor to
// nearest even and retain a sticky error instead of exiting mid-vector.
fn rounded_checked(x: impl Lane, overflow: &mut bool) -> i16 {
    let raw = x.raw();
    let q = raw >> 64;
    let value = q + i128::from((raw as u64) > (1u64 << 63) - (q as u64 & 1));
    let bad = value != i128::from(value as i16);
    *overflow |= bad;
    (value as i16) & !(-i16::from(bad))
}

fn compact_left_checked<'a>(
    t: &'a mut [Limbs],
    overflow: &mut bool,
) -> (&'a mut [i16], &'a mut [i16]) {
    let n = t.len();
    for i in 0..n {
        t[i / 4][i % 4] = rounded_checked(t[i], overflow);
    }
    t.as_flattened_mut()[..2 * n].split_at_mut(n)
}

fn compact_left(t: &mut [Limbs]) -> Result<(&mut [i16], &mut [i16]), Error> {
    // Forward order is essential. Destination i occupies limb i, and the next
    // unread input starts at limb 4*(i+1). Read the entire word before writing.
    let n = t.len();
    for i in 0..n {
        let value = rounded(t[i])?;
        t[i / 4][i % 4] = value;
    }
    Ok(t.as_flattened_mut()[..2 * n].split_at_mut(n))
}

/// Same stream and retry contract as candidate. On success the first n
/// flattened limbs hold z0 and the next n hold s2. No additional arrays.
#[inline(never)]
pub fn reused_candidate(
    s: &mut Sampler,
    basis: [&[i8]; 4],
    expanded: &[Q32],
    mu: &[u8; 64],
    sig: &mut [u8],
    buf: Reused<'_>,
) -> Result<bool, Error> {
    if expanded.len() != expanded_len(s.n)? {
        return Err(Error::Degree);
    }
    reused_inner(s, basis, Source::Full(expanded), mu, sig, buf)
}

#[inline(never)]
fn reused_inner(
    s: &mut Sampler,
    basis: [&[i8]; 4],
    expanded: Source,
    mu: &[u8; 64],
    sig: &mut [u8],
    buf: Reused<'_>,
) -> Result<bool, Error> {
    let n = s.n;
    let Reused { work, point, z1 } = buf;
    if sig.len() != crate::signature_size(n.trailing_zeros())
        || point.len() != n
        || z1.len() != n
        || basis.iter().any(|p| p.len() != n)
    {
        return Err(Error::Degree);
    }
    let t = work.get_mut(..n).ok_or(Error::ScratchTooSmall)?;
    let mut nonce = [0; 40];
    s.next_bytes(&mut nonce);
    crate::hash_to_point(&nonce, mu, point);
    sample_into_work(s, basis[0], expanded, point, z1, t)?;
    let (z0, s2) = compact_left(t)?;
    encode(basis, [z0, z1], point, s2, &nonce, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    #[test]
    fn limb_rounding_and_reuse() {
        for v in [
            i64::MIN,
            -0x123456789abcdef,
            -1,
            0,
            1,
            0x123456789abcdef,
            i64::MAX,
        ] {
            let x = Word(v).raw();
            assert_eq!(Limbs::store(x).unwrap().raw(), x);
        }
        for n in [512usize, 1024] {
            let want: alloc::vec::Vec<_> = (0..n).map(|i| i.wrapping_mul(22571) as i16).collect();
            let mut buf: alloc::vec::Vec<_> = want
                .iter()
                .map(|&x| Limbs::store(i128::from(x) << 64).unwrap())
                .collect();
            buf.push([1234; 4]);
            let (left, s2) = compact_left(&mut buf[..n]).unwrap();
            s2.fill(-1);
            assert_eq!(left, &want[..]);
            assert_eq!(buf[n], [1234; 4]);
        }
        let mut bad = [Limbs::store(32768i128 << 64).unwrap()];
        assert_eq!(compact_left(&mut bad), Err(Error::Overflow));
    }

    #[test]
    fn budget_and_errors() {
        assert_eq!(expanded_len(256), Err(Error::Degree));
        assert_eq!(Word::store(1i128 << 87).err(), Some(Error::Overflow));
        assert_eq!(Word::store(-(1i128 << 87)).unwrap().raw(), -(1i128 << 87));
        for n in [512, 1024] {
            let mut s = Sampler::new(n, b"compact").unwrap();
            let mut work = vec![Word::default(); n];
            let mut x = vec![0; n];
            let mut y = vec![0; n];
            let f = vec![0; n];
            let hm = vec![0; n];
            let tree = vec![Q32::default(); expanded_len(n).unwrap()];
            // Polynomial storage, signature, stream allowance, mu, per-attempt
            // seed and a provisional 4 KiB stack reserve. No platform overhead.
            let arrays = core::mem::size_of_val(&work[..]) + 8 * n;
            assert_eq!(arrays, 16 * n);
            let budget = arrays + crate::signature_size(n.trailing_zeros()) + 512 + 64 + 41 + 4096;
            assert!(budget <= 24_000);
            let reused_arrays = n * core::mem::size_of::<Limbs>()
                + core::mem::size_of_val(&hm[..])
                + core::mem::size_of_val(&y[..]);
            assert_eq!(reused_arrays, 12 * n);
            let reused_budget = budget - arrays + reused_arrays;
            assert_eq!(reused_budget, if n == 512 { 11523 } else { 18281 });
            assert!(reused_budget < 20_000);
            assert_eq!(
                core::mem::size_of_val(&tree[..]),
                if n == 512 { 67584 } else { 147456 }
            );
            assert_eq!(
                sample(&mut s, &f, &tree, &hm, [&mut x, &mut y], &mut work[..n - 1]),
                Err(Error::ScratchTooSmall)
            );
            assert_eq!(
                sample(&mut s, &f, &tree[1..], &hm, [&mut x, &mut y], &mut work),
                Err(Error::Degree)
            );
            assert_eq!(
                sample(&mut s, &f, &tree, &hm, [&mut x, &mut y], &mut work),
                Err(Error::InvalidSigma)
            );
        }
    }
}

#[cfg(test)]
#[test]
fn compact_rounding_boundaries() {
    let edge = 1i128 << 63;
    for q in [-edge - 1, -edge, -3, -2, -1, 0, 1, 2, edge - 1, edge] {
        for r in [0, 0x7f_ffff, 0x80_0000, 0x80_0001, 0xff_ffff] {
            let x = (q << 24) + r;
            let expected = i64::try_from(scale_down(x, 24).unwrap()).map_err(|_| Error::Overflow);
            assert_eq!(Word::store(x).map(|w| w.0), expected);
        }
    }
    for x in [i128::MIN, i128::MAX] {
        assert_eq!(Word::store(x).err(), Some(Error::Overflow));
    }
}

#[cfg(test)]
#[test]
fn checked_rounding_accumulates_faults() {
    let mut fault = false;
    for v in [-32769i64, -32768, -1, 0, 1, 32767, 32768] {
        for offset in [-1i64, 0, 1] {
            let x = Word((v << 40) + (1 << 39) + offset);
            let expected = rounded(x);
            let mut bad = false;
            assert_eq!(rounded_checked(x, &mut bad), expected.unwrap_or(0));
            assert_eq!(bad, expected.is_err());
            rounded_checked(x, &mut fault);
            assert!(fault);
        }
    }
}
