// One round at a time, with public source indices and rotation distances.
// The five outputs of each chi row must all read the pre-chi values.
use super::KeccakState;

const fn swap(x: u64, mask: u64, n: u32) -> u64 {
    let t = ((x >> n) ^ x) & mask;
    x ^ t ^ (t << n)
}

// Low and high words hold even and odd bits respectively.
pub(super) const fn split(x: u64) -> u64 {
    let x = swap(x, 0x2222222222222222, 1);
    let x = swap(x, 0x0c0c0c0c0c0c0c0c, 2);
    let x = swap(x, 0x00f000f000f000f0, 4);
    let x = swap(x, 0x0000ff000000ff00, 8);
    swap(x, 0x00000000ffff0000, 16)
}

pub(super) fn join(x: u64) -> u64 {
    let x = swap(x, 0x00000000ffff0000, 16);
    let x = swap(x, 0x0000ff000000ff00, 8);
    let x = swap(x, 0x00f000f000f000f0, 4);
    let x = swap(x, 0x0c0c0c0c0c0c0c0c, 2);
    swap(x, 0x2222222222222222, 1)
}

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

const RC: [u64; 24] = {
    let mut a = KeccakState::RC;
    let mut i = 0;
    while i < a.len() {
        a[i] = split(a[i]);
        i += 1;
    }
    a
};

#[inline(never)]
pub(super) fn permute(a: &mut [u64; 25]) {
    for rc in RC {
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
mod tests {
    use super::*;
    use crate::shake::{SHAKE256, SHAKE256_PRNG32};
    use crate::PRNG;

    #[test]
    fn lane_round_trip_and_rotation() {
        for i in 0..64 {
            let x = 1u64 << i;
            let packed = split(x);
            assert_eq!(packed, 1u64 << (i / 2 + (i % 2) * 32));
            for r in 0..64 {
                assert_eq!(join(rot(packed, r)), x.rotate_left(r));
            }
        }
    }

    #[test]
    fn permutation_matches_reference() {
        let mut x = 0x3a59_7c48_8b1d_037bu64;
        for _ in 0..128 {
            let mut ordinary = KeccakState(core::array::from_fn(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            }));
            let mut packed = ordinary.0.map(split);
            ordinary.process();
            permute(&mut packed);
            assert_eq!(packed.map(join), ordinary.0);
        }
    }

    #[test]
    fn interleaved_stream_matches_shake() {
        let seed: [u8; 273] = core::array::from_fn(|i| i as u8);
        for len in [0, 40, 49, 135, 136, 137, 272, 273] {
            let mut sh = SHAKE256::new();
            sh.inject(&seed[..len]);
            sh.flip();
            let mut stream = SHAKE256_PRNG32::new(&seed[..len]);
            for _ in 0..64 {
                let mut expected = [0u8; 144];
                sh.extract(&mut expected);
                let mut actual = [0u8; 144];
                stream.next_bytes(&mut actual[..72]);
                actual[72] = stream.next_u8();
                actual[73..75].copy_from_slice(&stream.next_u16().to_le_bytes());
                actual[75..83].copy_from_slice(&stream.next_u64().to_le_bytes());
                stream.next_bytes(&mut actual[83..]);
                assert_eq!(actual, expected);
            }
        }
    }
}
