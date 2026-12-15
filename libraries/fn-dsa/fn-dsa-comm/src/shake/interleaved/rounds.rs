// Portable interleaved permutation for builds without Thumb-2.
use super::RC;

pub(super) const CAPACITY_ROTATIONS: [u32; 8] = [0; 8];

#[inline(always)]
fn rot(x: u64, n: u32) -> u64 {
    let (e, o) = (x as u32, (x >> 32) as u32);
    let k = n >> 1;
    let (a, b) = if n & 1 == 0 {
        (e.rotate_left(k), o.rotate_left(k))
    } else {
        (o.rotate_left(k + 1), e.rotate_left(k))
    };
    u64::from(a) | (u64::from(b) << 32)
}

#[inline(never)]
pub(in crate::shake) fn permute(a: &mut [u64; 25]) {
    for &rc in &RC {
        let c: [u64; 5] =
            core::array::from_fn(|i| a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20]);
        let d: [u64; 5] = core::array::from_fn(|i| c[(i + 4) % 5] ^ rot(c[(i + 1) % 5], 1));
        // Inverse pi source indices, with theta and rho fused into each read.
        let lane = |i: usize, r: u32| rot(a[i] ^ d[i % 5], r);
        let b = [
            lane(0, 0),
            lane(6, 44),
            lane(12, 43),
            lane(18, 21),
            lane(24, 14),
            lane(3, 28),
            lane(9, 20),
            lane(10, 3),
            lane(16, 45),
            lane(22, 61),
            lane(1, 1),
            lane(7, 6),
            lane(13, 25),
            lane(19, 8),
            lane(20, 18),
            lane(4, 27),
            lane(5, 36),
            lane(11, 10),
            lane(17, 15),
            lane(23, 56),
            lane(2, 62),
            lane(8, 55),
            lane(14, 39),
            lane(15, 41),
            lane(21, 2),
        ];
        for (dst, row) in a.chunks_exact_mut(5).zip(b.chunks_exact(5)) {
            for j in 0..5 {
                dst[j] = row[j] ^ (!row[(j + 1) % 5] & row[(j + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

#[cfg(test)]
#[test]
fn rotation() {
    use super::{join, split};
    for i in 0..64 {
        let x = 1u64 << i;
        for r in 0..64 {
            assert_eq!(join(rot(split(x), r)), x.rotate_left(r));
        }
    }
}

pub(super) fn emit(block: &mut [[u32; 2]], input: &[u64]) {
    for (dst, &src) in block.iter_mut().zip(input) {
        let lane = super::join(src);
        *dst = [(lane as u32).to_le(), ((lane >> 32) as u32).to_le()];
    }
}
