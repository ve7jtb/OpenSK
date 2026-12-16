//! Public-fixture backend. Store only two Q8.56 filters and D00 in Q24.40.
//! A valid NTRU basis has Gram determinant q², hence D11 = q² / D00.
use super::*;
use crate::fixed::{mul_fraction, Pair};

/// Number of i64 entries, excluding the four n-byte basis polynomials.
/// Layout: (-F+fL)/q, L (each n coefficients), then n/2 real D00 bins.
pub fn words(n: usize) -> Result<usize, Error> {
    expanded_len(n)?;
    Ok(2 * n + n / 2)
}

// Cache only the two smallest non-leaf levels. Each width w uses
// w/4 entries, and the larger widths recompute their ratios on return.
const CACHE_WIDTH: usize = 8;
pub(super) const RATIO_COUNT: usize = CACHE_WIDTH / 2 - 1;
const _: () = assert!(RATIO_COUNT <= u32::BITS as usize);

// Nearest-even positive quotient. All denominators here fit in 64 bits.
fn quotient(num: u128, den: u128) -> Result<u64, Error> {
    if den == 0 {
        return Err(Error::NonPositivePivot);
    }
    let a = num / den;
    let r = num % den;
    let q = a + u128::from(r > den - r || (r == den - r && a & 1 != 0));
    if q == 0 {
        return Err(Error::NonPositivePivot);
    }
    u64::try_from(q).map_err(|_| Error::Overflow)
}

#[derive(Clone, Copy)]
pub(super) struct Node<'a, const CACHE: bool = false> {
    diagonal: &'a [i64],
    // Leading 1 followed by path bits. A right step selects the harmonic mean.
    // The deepest node has nine path bits after the leading one.
    path: u16,
    reciprocal: bool,
}

impl Node<'_, true> {
    pub(super) fn finish<T: Lane>(self, s: &mut Sampler, t: &mut [T]) -> Result<(), Error> {
        transform(t, false)?;
        self.walk(s, t)?;
        transform(t, true)
    }

    // Keep the low path bits below a checkpoint and add a new leading
    // one. Each of the checkpoint's bins covers two target lanes.
    fn relative<'a>(self, bins: &'a [i64], width: usize) -> Node<'a, true> {
        let root = ((bins.len() * 2) >> width.trailing_zeros()) as u16;
        Node {
            diagonal: bins,
            path: root | (self.path & (root - 1)),
            reciprocal: self.reciprocal,
        }
    }

    fn snapshot(self, bins: &mut [i64]) -> Result<(), Error> {
        for (j, v) in bins.iter_mut().enumerate() {
            *v = self.value(j)? as i64;
        }
        Ok(())
    }

    #[inline(never)]
    fn adjust_cached<T: Lane>(
        self,
        span: &mut [T],
        ratios: &mut [u64],
        signs: &mut u32,
        descending: bool,
    ) -> Result<(), Error> {
        let count = span.len() / 4;

        let slot = &mut ratios[count - 1..2 * count - 1];
        // Cached widths occupy disjoint bit ranges starting at
        // count - 1. Clear only this width on each fresh descent.
        if descending {
            *signs &= !(((1u32 << count) - 1) << (count - 1));
        }
        adjust_with(span, !descending, true, |h, j| {
            let ratio = if descending {
                let ratio = self.ratio(j)?;
                slot[j] = ratio as u64;
                *signs |= u32::from(ratio < 0) << (count - 1 + j);
                ratio
            } else {
                i128::from(slot[j]) - (i128::from((*signs >> (count - 1 + j)) & 1) << 64)
            };
            let (r, i) = root(h + j, false);
            Ok((mul_fraction(ratio, r), mul_fraction(ratio, i)))
        })
    }

    // A one bit descends right, a zero bit left. The leading one marks
    // the root. Width, position and both checkpoint lifetimes depend
    // only on the public traversal. No parent needs a stack frame.
    #[inline(never)]
    fn walk<T: Lane>(mut self, s: &mut Sampler, t: &mut [T]) -> Result<(), Error> {
        const OUTER: usize = 64;
        const INNER: usize = 8;
        let mut outer = zeroize::Zeroizing::new([0i64; OUTER / 2]);
        let mut inner = zeroize::Zeroizing::new([0i64; INNER / 2]);
        // One live right descent per width. Cache its exact Q64 ratios
        // until that child's samples replace the target. Left descents
        // can reuse the same slots. Widths 4 and 8 need three ratios.
        // Each magnitude is below 2^64. Preserve the sign-extension
        // bit separately and regenerate the root products on return.
        let mut ratios = zeroize::Zeroizing::new([0u64; RATIO_COUNT]);
        let mut signs = zeroize::Zeroizing::new(0u32);
        let mut descending = true;
        let mut start = 0;
        let mut width = t.len();
        loop {
            // Only a fresh descent can replace a snapshot. When backing
            // up past it, the enclosing snapshot is still intact.
            if descending {
                if width == OUTER {
                    self.snapshot(&mut outer[..])?;
                } else if width == INNER {
                    self.relative(&outer[..], width).snapshot(&mut inner[..])?;
                }
            }
            let node = if width <= INNER {
                self.relative(&inner[..], width)
            } else if width <= OUTER {
                self.relative(&outer[..], width)
            } else {
                self
            };
            let span = &mut t[start..start + width];
            if width > 2 {
                if descending {
                    if width >= 16 {
                        fn_dsa_comm::progress();
                    }
                    butterfly(span, false)?;
                }
                // On first arrival add the contribution of t1 and visit
                // the right half. On return subtract z1 and go left.
                if width <= CACHE_WIDTH {
                    node.adjust_cached(span, &mut ratios[..], &mut signs, descending)?;
                } else {
                    adjust(span, node, !descending)?;
                }
                self.path = 2 * self.path + u16::from(descending);
                width /= 2;
                if descending {
                    start += width;
                }
                descending = true;
                continue;
            }
            leaf(s, span, node)?;
            // A completed left child finishes its parent. Merge all such
            // parents, then cross from the last right child to its sibling.
            while self.path & 1 == 0 {
                self.path /= 2;
                width *= 2;
                butterfly(&mut t[start..start + width], true)?;
            }
            if self.path == 1 {
                return Ok(());
            }
            start -= width;
            width *= 2;
            self.path /= 2;
            descending = false;
        }
    }
}

impl<const CACHE: bool> Node<'_, CACHE> {
    fn ratio(self, j: usize) -> Result<i128, Error> {
        let x = self.value(2 * j)?;
        let y = self.value(2 * j + 1)?;
        let (a, b) = if self.reciprocal { (y, x) } else { (x, y) };
        let diff = a as i64 - b as i64;
        let ratio = if CACHE {
            let magnitude = i128::from(fixed_quotient(
                u128::from(diff.unsigned_abs()) << 64,
                x + y,
            )?);
            let mask = i128::from(diff >> 63);
            (magnitude ^ mask) - mask
        } else {
            arithmetic::div(i128::from(diff), i128::from(x + y))?
        };
        Ok(ratio)
    }

    // Reducing adjacent diagonal entries x,y yields (x+y)/2 and 2xy/(x+y).
    // Reciprocation swaps these means. Follow the complementary path for
    // D11 and reciprocate only at the leaf. This also negates the L ratio.
    #[inline(never)]
    fn value(self, index: usize) -> Result<u64, Error> {
        // Checkpoints limit depth to log2(1024/64), log2(64/8)
        // or log2(8/2). The uncached path can reach log2(1024/2).
        if CACHE {
            self.reduce::<4>(index)
        } else {
            self.reduce::<9>(index)
        }
    }

    #[inline(always)]
    fn reduce<const N: usize>(self, index: usize) -> Result<u64, Error> {
        let depth = self.path.ilog2() as usize;
        debug_assert!(depth <= N);
        let width = 1 << depth;
        let mut pending = [0u64; N];
        let bins = &self.diagonal[index * width..(index + 1) * width];
        if width == 1 {
            return if bins[0] > 0 {
                Ok(bins[0] as u64)
            } else {
                Err(Error::NonPositivePivot)
            };
        }
        // The first pair consumes the top path bit. Further pairs
        // close one level per trailing zero in the completed count.
        // Complement all path bits for the reciprocal diagonal.
        let harmonic =
            (self.path ^ (0u16.wrapping_sub(u16::from(self.reciprocal)))) << (16 - depth);
        for (j, pair) in bins.chunks_exact(2).enumerate() {
            if j != 0 && j % 32 == 0 {
                fn_dsa_comm::progress();
            }
            if pair[0] <= 0 || pair[1] <= 0 {
                return Err(Error::NonPositivePivot);
            }
            let mut y = Self::mean(pair[0] as u64, pair[1] as u64, harmonic >> 15 != 0)?;
            let levels = (j + 1).trailing_zeros() as usize;
            for (level, &x) in pending[..levels].iter().enumerate() {
                y = Self::mean(x, y, (harmonic << (1 + level)) >> 15 != 0)?;
            }
            pending[levels] = y;
        }
        Ok(pending[depth - 1])
    }

    #[inline(always)]
    fn mean(x: u64, y: u64, harmonic: bool) -> Result<u64, Error> {
        // The positive inputs and both rounded means stay in
        // 1..=i64::MAX. The sum fits u64 and 2xy fits u128.
        let sum = x + y;
        if harmonic {
            #[cfg(not(feature = "experimental_timing"))]
            let product = 2 * u128::from(x) * u128::from(y);
            #[cfg(feature = "experimental_timing")]
            let product = crate::fixed::timing::wide(x, y) << 1;
            if CACHE {
                fixed_quotient(product, sum)
            } else {
                quotient(product, u128::from(sum))
            }
        } else {
            Ok((sum >> 1) + ((sum >> 1) & sum & 1))
        }
    }
}

impl<const CACHE: bool> Branch for Node<'_, CACHE> {
    // The ratio magnitude is 1 - 2*min(x,y)/(x+y). Positive i64
    // bins keep it strictly below one even after rounding. Each root
    // component is a signed fraction, so both products are too.
    const FRACTIONAL_FACTOR: bool = true;
    fn children(self, _: usize) -> (Self, Self) {
        (
            Self {
                path: 2 * self.path + 1,
                ..self
            },
            Self {
                path: 2 * self.path,
                ..self
            },
        )
    }
    fn pivot(self) -> Result<Q32, Error> {
        let d = self.value(0)?;
        let p = if self.reciprocal {
            let num = 12289u128.pow(2) << 80;
            if CACHE {
                fixed_quotient(num, d)?
            } else {
                quotient(num, u128::from(d))?
            }
        } else {
            d
        };
        Q32::store(i128::from(p) << 24)
    }
    fn factor(self, h: usize, j: usize) -> Result<Pair, Error> {
        let ratio = self.ratio(j)?;
        let (r, i) = root(h + j, false);
        Ok((mul_fraction(ratio, r), mul_fraction(ratio, i)))
    }
}

pub(super) fn branches(d: &[i64]) -> (Node<'_>, Node<'_>) {
    let left = Node {
        diagonal: d,
        path: 1,
        reciprocal: false,
    };
    (
        Node {
            reciprocal: true,
            ..left
        },
        left,
    )
}

pub(super) fn cached(d: &[i64]) -> (Node<'_, true>, Node<'_, true>) {
    let left = Node {
        diagonal: d,
        path: 1,
        reciprocal: false,
    };
    (
        Node {
            reciprocal: true,
            ..left
        },
        left,
    )
}

// Divide 128/64, with a 64-bit result rounded to nearest, ties to even.
// Normalize the divisor, then multiply by a lower bound on its reciprocal.
// The number of refinements and final corrections is independent of the inputs.
#[inline(never)]
fn fixed_quotient(num: u128, den: u64) -> Result<u64, Error> {
    if den == 0 {
        return Err(Error::NonPositivePivot);
    }
    if (num >> 64) as u64 >= den {
        return Err(Error::Overflow);
    }
    let shift = den.leading_zeros();
    let d = den << shift;

    // D = d / 2^64 in [1/2, 1). Approximate 1/(2D) in Q0.32, starting
    // just below 3/2 - D. Rounding D*X up and the result down makes
    // every Newton iterate after the seed a strict underestimate.
    let h = (d >> 32) as u32;
    #[cfg(feature = "experimental_timing")]
    let step = crate::fixed::timing::word;
    #[cfg(not(feature = "experimental_timing"))]
    let step = |a: u32, b: u32| u64::from(a) * u64::from(b);
    let mut x = 0x7fff_ffffu32.wrapping_sub(h);
    for _ in 0..3 {
        // h omits the low half of d. Two ulps cover this and truncation.
        let t = ((step(h, x)) >> 32) as u32 + 2;
        x = ((step(x, t.wrapping_neg())) >> 31) as u32;
    }
    // One Q0.64 step, then retain 32 extra fractional bits of the
    // residual for the last correction. See FIXED_POINT.md for bounds.
    #[cfg(feature = "experimental_timing")]
    use crate::fixed::timing::wide;
    #[cfg(not(feature = "experimental_timing"))]
    let wide = |a: u64, b: u64| u128::from(a) * u128::from(b);
    #[cfg(not(feature = "experimental_timing"))]
    let x = {
        let x = u64::from(x) << 32;
        let t = (wide(d, x) >> 64) as u64 + 1;
        let x = (wide(x, t.wrapping_neg()) >> 63) as u64;
        x
    };
    #[cfg(feature = "experimental_timing")]
    let x = {
        use crate::fixed::timing::narrow;
        // The low 32 bits of the scaled estimate are zero.
        let t = (narrow(x, d) >> 32) as u64 + 1;
        (narrow(x, t.wrapping_neg()) >> 31) as u64
    };
    #[cfg(feature = "experimental_timing")]
    use crate::fixed::timing::high;
    #[cfg(not(feature = "experimental_timing"))]
    let high = |a: u64, b: u64| (wide(a, b) >> 64) as u64;
    let residual = (1u128 << 127) - wide(d, x);
    debug_assert!(residual < 1u128 << 82);
    let x = x + (high(x, (residual >> 32) as u64) >> 31);

    // Top 128 bits of the 192-bit product. The estimate is at most
    // three units below floor(num/den). Correct in the original scale.
    let w = wide((num >> 64) as u64, x) + u128::from(high(num as u64, x));
    // Take w >> (63 - shift) in 64-bit halves. Split the upper
    // shift so no shift count reaches 64, even when den == 1.
    let upper = (w >> 64) as u64;
    let mut q = ((w as u64) >> (63 - shift)) | ((upper << 1) << shift);
    // The estimate is at most three low. The residual is below
    // 4*den, so 96 bits suffice even for a full-width denominator.
    let rem = num - wide(q, den);
    debug_assert!(rem < u128::from(den) << 2);
    let lo = rem as u64;
    let hi = (rem >> 64) as u32;
    let (trial, borrow) = lo.overflowing_sub(den << 1);
    let top = hi.wrapping_sub((den >> 63) as u32 + u32::from(borrow));
    let mask = i64::from(top as i32 >> 31) as u64;
    let lo = (trial & !mask) | (lo & mask);
    let hi = (top & !(mask as u32)) | (hi & mask as u32);
    let take = u64::from((hi != 0) | (lo >= den));
    let rem = lo.wrapping_sub(den & take.wrapping_neg());
    q += (!mask & 2) + take;
    // rem < den, so adding one cannot overflow. Only an exact
    // half changes the comparison when the floor is odd.
    let up = rem + (q & 1) > den - rem;
    q.checked_add(u64::from(up)).ok_or(Error::Overflow)
}

/// One allocation-free signing attempt using trusted, host-expanded public
/// fixtures. The basis must satisfy fG-gF=q. Same retry rules as super::candidate.
pub fn candidate(
    s: &mut Sampler,
    basis: [&[i8]; 4],
    key: &[i64],
    mu: &[u8; 64],
    sig: &mut [u8],
    buf: Reused<'_>,
) -> Result<bool, Error> {
    if key.len() != words(s.n)? {
        return Err(Error::Degree);
    }
    reused_inner(s, basis, Source::Roots(key), mu, sig, buf)
}

#[cfg(test)]
pub(in crate::fixed) fn compare(key: &[i64], full: &[Q32], n: usize) {
    fn check(node: Node, tree: &[Q32], n: usize) {
        if n == 2 {
            let error = (node.pivot().unwrap().raw() - tree[0].raw()).abs();
            assert!(
                error < (1i128 << 64) / 10_000_000,
                "pivot error {error} ulps"
            );
            return;
        }
        let h = n / 2;
        for j in 0..h / 2 {
            let (r, i) = node.factor(h, j).unwrap();
            let (a, b) = load(&tree[..h], j);
            let error = (r - a).abs().max((i - b).abs());
            assert!(
                error < (1i128 << 64) / 10_000_000_000,
                "factor error {error} ulps"
            );
        }
        let (r, l) = node.children(h);
        let (a, b) = tree.children(h);
        check(r, a, h);
        check(l, b, h);
    }
    let (r, l) = branches(&key[2 * n..]);
    let trees = &full[2 * n..];
    let (a, b) = trees.split_at(trees.len() / 2);
    check(r, a, n);
    check(l, b, n);

    // Compare the iterative traversal directly with the recursive one
    // using the uncached division oracle. Check every lane before the inverse
    // transform, plus the random stream position for both polarities.
    let (right, left) = cached(&key[2 * n..]);
    for (tree, original) in [(right, r), (left, l)] {
        let mut expected = alloc::vec![Limbs::default(); n];
        for (j, x) in expected.iter_mut().enumerate() {
            *x = Limbs::store((j as i128 - (n / 2) as i128) << 54).unwrap();
        }
        let mut actual = expected.clone();
        let mut reference = Sampler::new(n, b"tree-walk").unwrap();
        let mut trial = Sampler::new(n, b"tree-walk").unwrap();
        super::walk(&mut reference, &mut expected, original).unwrap();
        tree.walk(&mut trial, &mut actual).unwrap();
        assert_eq!(actual, expected);
        let mut a = [0; 32];
        let mut b = [0; 32];
        reference.next_bytes(&mut a);
        trial.next_bytes(&mut b);
        assert_eq!(a, b);
    }
}

#[cfg(test)]
#[test]
fn storage_and_reduction() {
    assert_eq!(words(256), Err(Error::Degree));
    for n in [512, 1024] {
        assert_eq!(
            words(n).unwrap() * core::mem::size_of::<i64>() + 4 * n,
            24 * n
        );
    }
    assert_eq!(quotient(5, 2), Ok(2));
    assert_eq!(quotient(7, 2), Ok(4));
    assert_eq!(quotient(1, 0), Err(Error::NonPositivePivot));
    assert_eq!(branches(&[0]).1.pivot(), Err(Error::NonPositivePivot));
    let d = [3i64 << 40, 6i64 << 40];
    let (right, left) = branches(&d).1.children(2);
    assert_eq!(right.value(0), Ok(4u64 << 40));
    assert_eq!(left.value(0), Ok(9u64 << 39));
}

#[cfg(test)]
#[test]
fn fixed_division_oracle() {
    assert_eq!(fixed_quotient(1, 0), Err(Error::NonPositivePivot));
    assert_eq!(fixed_quotient(1u128 << 64, 1), Err(Error::Overflow));
    assert_eq!(
        fixed_quotient((u64::MAX as u128) * 2 + 1, 2),
        Err(Error::Overflow)
    );
    fn check(n: u128, den: u64) {
        let d = u128::from(den);
        let q = n / d;
        let twice = (n % d) * 2;
        let want = u64::try_from(q + u128::from(twice > d || (twice == d && q & 1 != 0)))
            .map_err(|_| Error::Overflow);
        assert_eq!(fixed_quotient(n, den), want, "{n}/{den}");
    }
    for den in [1u64, 2, 3, 12289, 1 << 63, (1 << 63) + 1, u64::MAX] {
        let d = u128::from(den);
        for k in [0, 1, 2, 3, u64::MAX - 1, u64::MAX] {
            for r in [0, d / 2, d - 1] {
                check(u128::from(k) * d + r, den);
            }
        }
    }
    // Every normalization shift, including exact powers of two, top-of-bin
    // denominators, halfway remainders and rounding past u64::MAX.
    let mut state = 0x328b_4f31_2847_117au64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for bit in 0..64 {
        let top = 1u64 << bit;
        for i in 0..1024 {
            let den = match i % 8 {
                0 => top,
                1 => top | (top - 1),
                2 => top | (top >> 1),
                _ => top | (next() & (top - 1)),
            };
            let k = match i / 8 % 4 {
                0 => u64::MAX,
                1 => u64::MAX - 1,
                _ => next(),
            };
            let r = match i / 32 % 8 {
                0 => 0,
                1 => den - 1,
                2 => den / 2,
                3 => den - 1 - den / 2,
                4 => (den / 2 + 1).min(den - 1),
                _ => next() % den,
            };
            check(u128::from(k) * u128::from(den) + u128::from(r), den);
        }
    }
}
