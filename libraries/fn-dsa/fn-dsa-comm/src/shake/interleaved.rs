// Interleaved SHAKE256 uses public source indices and rotation distances.
// The five outputs of each chi row must all read the pre-chi values.
use super::{KeccakState, SHAKE256};
use crate::PRNG;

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
    // Pair the two low halves and then the two high halves. Each
    // remaining swap is local to a u32, including the final bit swap.
    fn zip(mut x: u32) -> u32 {
        for (n, mask) in [
            (8, 0x0000_ff00),
            (4, 0x00f0_00f0),
            (2, 0x0c0c_0c0c),
            (1, 0x2222_2222),
        ] {
            let t = (x ^ (x >> n)) & mask;
            x ^= t ^ (t << n);
        }
        x
    }
    let (e, o) = (x as u32, (x >> 32) as u32);
    u64::from(zip((e & 0xffff) | (o << 16))) | (u64::from(zip((e >> 16) | (o & 0xffff_0000))) << 32)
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

// After padding, the last eight lanes never cross the SHAKE256 rate
// boundary. Keep them in the permutation's internal orientation.
pub(super) fn prepare(state: &mut [u64; 25]) {
    for (lane, angle) in state[17..].iter_mut().zip(rounds::CAPACITY_ROTATIONS) {
        *lane = lane.rotate_right(angle);
    }
    for lane in state {
        #[cfg(not(feature = "short_products"))]
        {
            *lane = split(*lane);
        }
        #[cfg(feature = "short_products")]
        {
            // LLVM may turn the final 16-bit exchange into UMULL.
            // Keep the exchange on two independent 32-bit words.
            let x = swap(*lane, 0x2222222222222222, 1);
            let x = swap(x, 0x0c0c0c0c0c0c0c0c, 2);
            let x = swap(x, 0x00f000f000f000f0, 4);
            let x = swap(x, 0x0000ff000000ff00, 8);
            let (a, b) = (x as u32, (x >> 32) as u32);
            let lo = (a & 65535) | (b << 16);
            let hi = (b & 0xffff0000) | (a >> 16);
            *lane = u64::from(lo) | (u64::from(hi) << 32);
        }
    }
}

/// Squeeze interleaved SHAKE256 lanes directly into the caller's buffer.
/// The SHAKE instance owns the state, its byte cursor and the zeroizing drop.
#[derive(Clone)]
pub struct Stream(SHAKE256);

impl PRNG for Stream {
    fn new(seed: &[u8]) -> Self {
        let mut sh = SHAKE256::new();
        sh.inject(seed);
        sh.flip();
        prepare(&mut sh.state.0);
        Self(sh)
    }
    fn next_u8(&mut self) -> u8 {
        let mut b = [0];
        self.next_bytes(&mut b);
        b[0]
    }
    fn next_u16(&mut self) -> u16 {
        let mut b = [0; 2];
        self.next_bytes(&mut b);
        u16::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.next_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn next_bytes(&mut self, out: &mut [u8]) {
        let sh = &mut self.0;
        // Scheduled nonce and proposal reads are whole lanes. Use
        // the sponge cursor directly, leaving the state interleaved.
        if (sh.ptr | out.len()) & 7 == 0 && out.as_ptr().cast::<u32>().is_aligned() {
            // SAFETY: the slice is word-aligned with a whole number of
            // lane pairs. All bit patterns are valid, including on entry.
            let (_, mut lanes, _) = unsafe { out.align_to_mut::<[u32; 2]>() };
            let mut i = sh.ptr >> 3;
            while !lanes.is_empty() {
                if i == SHAKE256::RATE / 8 {
                    permute(&mut sh.state.0);
                    i = 0;
                }
                let available = &sh.state.0[i..SHAKE256::RATE / 8];
                if lanes.len() <= available.len() {
                    rounds::emit(lanes, &available[..lanes.len()]);
                    sh.ptr = (i + lanes.len()) * 8;
                    return;
                }
                let count = available.len();
                let (block, rest) = lanes.split_at_mut(count);
                rounds::emit(block, available);
                lanes = rest;
                i += count;
            }
            sh.ptr = i * 8;
            return;
        }
        Self::mixed(sh, out);
    }
}

impl Stream {
    #[inline(never)]
    fn mixed(sh: &mut SHAKE256, mut out: &mut [u8]) {
        // Mixed reads can straddle both lane and rate boundaries.
        // Preserve unconsumed bytes by advancing only the cursor.
        while !out.is_empty() {
            if sh.ptr == SHAKE256::RATE {
                permute(&mut sh.state.0);
                sh.ptr = 0;
            }
            let off = sh.ptr & 7;
            let bytes = join(sh.state.0[sh.ptr >> 3]).to_le_bytes();
            let n = out.len().min(8 - off);
            out[..n].copy_from_slice(&bytes[off..off + n]);
            out = &mut out[n..];
            sh.ptr += n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shake::{BufferedShake, SHAKE256_PRNG32};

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
            let mut packed = ordinary.0;
            prepare(&mut packed);
            ordinary.process();
            permute(&mut packed);
            prepare(&mut ordinary.0);
            assert_eq!(packed, ordinary.0);
        }
    }

    #[test]
    fn whole_lanes_at_every_word_alignment() {
        #[repr(align(4))]
        struct Output([u8; 291]);
        let seed = [0x27; 48];
        let mut expected = [0u8; 288];
        BufferedShake::<true>::new(&seed).next_bytes(&mut expected);
        for offset in 0..4 {
            let mut out = Output([0xa5; 291]);
            Stream::new(&seed).next_bytes(&mut out.0[offset..offset + 288]);
            assert_eq!(out.0[offset..offset + 288], expected);
            assert!(out.0[..offset].iter().all(|&b| b == 0xa5));
            assert!(out.0[offset + 288..].iter().all(|&b| b == 0xa5));
        }
    }

    #[test]
    fn direct_squeeze_boundaries_and_clone() {
        assert!(
            core::mem::size_of::<Stream>() + SHAKE256::RATE
                <= core::mem::size_of::<BufferedShake<true>>()
        );
        let seed = [0x5a; 273];
        for offset in 0..=SHAKE256::RATE {
            let mut direct = Stream::new(&seed);
            let mut reference = BufferedShake::<true>::new(&seed);
            let mut a = [0; 281];
            let mut b = [0; 281];
            direct.next_bytes(&mut a[..offset]);
            reference.next_bytes(&mut b[..offset]);
            assert_eq!(a, b);
            let mut clone = direct.clone();
            direct.next_bytes(&mut []);
            for len in [72, 8, 1, 135, 136, 137, 281] {
                direct.next_bytes(&mut a[..len]);
                reference.next_bytes(&mut b[..len]);
                assert_eq!(a, b);
                for &expected in &b[..len] {
                    assert_eq!(clone.next_u8(), expected);
                }
            }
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
