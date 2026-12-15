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

const RC: [u64; 24] = {
    let mut a = KeccakState::RC;
    let mut i = 0;
    while i < a.len() {
        a[i] = split(a[i]);
        i += 1;
    }
    a
};

// Compilers that do not report the Arm features use the portable path.
#[cfg_attr(
    all(
        target_arch = "arm",
        target_os = "none",
        target_endian = "little",
        target_feature = "thumb2",
        target_feature = "mclass"
    ),
    path = "interleaved/thumb2.rs"
)]
mod rounds;
pub(super) use rounds::permute;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shake::{SHAKE256, SHAKE256_PRNG32};
    use crate::PRNG;

    #[test]
    fn lane_round_trip() {
        for i in 0..64 {
            let x = 1u64 << i;
            let packed = split(x);
            assert_eq!(packed, 1u64 << (i / 2 + (i % 2) * 32));
            assert_eq!(join(packed), x);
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
