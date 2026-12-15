//! Public-fixture backend. Store only two Q8.56 filters and D00 in Q24.40.
//! A valid NTRU basis has Gram determinant q², hence D11 = q² / D00.
use super::*;
use crate::fixed::{mul, Pair};

/// Number of i64 entries, excluding the four n-byte basis polynomials.
/// Layout: (-F+fL)/q, L (each n coefficients), then n/2 real D00 bins.
pub fn words(n: usize) -> Result<usize, Error> {
    expanded_len(n)?;
    Ok(2 * n + n / 2)
}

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
    path: usize,
    reciprocal: bool,
}

impl<const CACHE: bool> Node<'_, CACHE> {
    // Retain only the current subtree, indexed entirely by public degree
    // and traversal position. Reset path depth without changing polarity.
    #[inline(never)]
    fn restart<T: Lane, const N: usize>(self, s: &mut Sampler, t: &mut [T]) -> Result<(), Error> {
        let mut bins = zeroize::Zeroizing::new([0i64; N]);
        for (j, v) in bins.iter_mut().enumerate() {
            *v = self.value(j)? as i64;
        }
        walk_inner(
            s,
            t,
            Node::<CACHE> {
                diagonal: &bins[..],
                path: 1,
                reciprocal: self.reciprocal,
            },
        )
    }

    // Reducing adjacent diagonal entries x,y yields (x+y)/2 and 2xy/(x+y).
    // Reciprocation swaps these means. Follow the complementary path for
    // D11 and reciprocate only at the leaf. This also negates the L ratio.
    #[inline(never)]
    fn value(self, index: usize) -> Result<u64, Error> {
        let depth = self.path.ilog2() as usize;
        let width = 1 << depth;
        let mut pending = [0u64; 10];
        for (j, &v) in self.diagonal[index * width..(index + 1) * width]
            .iter()
            .enumerate()
        {
            if j != 0 && j % 64 == 0 {
                fn_dsa_comm::progress();
            }
            if v <= 0 {
                return Err(Error::NonPositivePivot);
            }
            let mut y = v as u64;
            let levels = (j + 1).trailing_zeros() as usize;
            for (level, &x) in pending[..levels].iter().enumerate() {
                let right = (self.path >> (depth - 1 - level)) & 1 != 0;
                // Both means stay between the inputs, so 2xy fits in 127 bits.
                let sum = u128::from(x) + u128::from(y);
                y = if right ^ self.reciprocal {
                    let product = 2 * u128::from(x) * u128::from(y);
                    if CACHE {
                        fixed_quotient(product, sum as u64)?
                    } else {
                        quotient(product, sum)?
                    }
                } else {
                    ((sum >> 1) + ((sum >> 1) & sum & 1)) as u64
                };
            }
            pending[levels] = y;
        }
        Ok(pending[depth])
    }
}

impl<const CACHE: bool> Branch for Node<'_, CACHE> {
    fn checkpoint<T: Lane>(self, s: &mut Sampler, t: &mut [T]) -> Option<Result<(), Error>> {
        if !CACHE || self.path == 1 {
            return None;
        }
        match t.len() {
            64 => Some(self.restart::<T, 32>(s, t)),
            8 => Some(self.restart::<T, 4>(s, t)),
            _ => None,
        }
    }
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
        let x = i128::from(self.value(2 * j)?);
        let y = i128::from(self.value(2 * j + 1)?);
        let diff = if self.reciprocal { y - x } else { x - y };
        let ratio = if CACHE {
            let magnitude = i128::from(fixed_quotient(diff.unsigned_abs() << 64, (x + y) as u64)?);
            let mask = diff >> 127;
            (magnitude ^ mask) - mask
        } else {
            arithmetic::div(diff, x + y)?
        };
        let (r, i) = root(h + j, false);
        Ok((mul(ratio, r)?, mul(ratio, i)?))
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

// 128/64 with a 64-bit result. One restoring step per output bit,
// including leading zeroes. No native integer division or remainder.
// The extra bit of the shifted remainder is represented by carry.
#[inline(never)]
fn fixed_quotient(num: u128, den: u64) -> Result<u64, Error> {
    let mut rem = (num >> 64) as u64;
    if den == 0 {
        return Err(Error::NonPositivePivot);
    }
    if rem >= den {
        return Err(Error::Overflow);
    }
    let mut q = num as u64;
    for _ in 0..64 {
        let carry = rem >> 63;
        rem = (rem << 1) | (q >> 63);
        let take = carry | u64::from(rem >= den);
        rem = rem.wrapping_sub(den & 0u64.wrapping_sub(take));
        q = (q << 1) | take;
    }
    let up = (rem > den - rem) | ((rem == den - rem) & (q & 1 != 0));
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
    for den in [1u64, 2, 3, 12289, 1 << 63, (1 << 63) + 1, u64::MAX] {
        let d = u128::from(den);
        for k in [0, 1, 2, 3, u64::MAX - 1, u64::MAX] {
            for r in [0, d / 2, d - 1] {
                let x = u128::from(k) * d + r;
                let expected =
                    u64::try_from(x / d + u128::from(2 * r > d || (2 * r == d && k & 1 == 1)))
                        .map_err(|_| Error::Overflow);
                assert_eq!(fixed_quotient(x, den), expected);
            }
        }
    }
}
