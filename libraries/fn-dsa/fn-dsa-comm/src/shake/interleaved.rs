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
        *lane = split_lane(*lane);
    }
}

#[inline(always)]
fn split_lane(lane: u64) -> u64 {
    #[cfg(not(feature = "short_products"))]
    {
        split(lane)
    }
    #[cfg(feature = "short_products")]
    {
        // LLVM may turn the final 16-bit exchange into UMULL.
        // Keep the exchange on two independent 32-bit words.
        let x = swap(lane, 0x2222222222222222, 1);
        let x = swap(x, 0x0c0c0c0c0c0c0c0c, 2);
        let x = swap(x, 0x00f000f000f000f0, 4);
        let x = swap(x, 0x0000ff000000ff00, 8);
        let (a, b) = (x as u32, (x >> 32) as u32);
        let lo = (a & 65535) | (b << 16);
        let hi = (b & 0xffff0000) | (a >> 16);
        u64::from(lo) | (u64::from(hi) << 32)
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
    /// Sample a public-size prefix and 32 possible final words. The
    /// callback returns the zero-based index of the last consumed tail.
    /// The caller supplies temporary storage and wipes it after use.
    #[inline(never)]
    pub fn keygen_window(
        &mut self,
        prefix: usize,
        work: &mut [u64],
        choose: impl FnOnce(&[u16]) -> u8,
    ) {
        // A rate block holds 68 words. For these prefixes the shortest
        // and longest reads can end in just two adjacent blocks.
        let blocks = match prefix {
            0 => 1,
            511 => 8,
            1023 => 16,
            _ => panic!("invalid keygen prefix"),
        };
        let sh = &mut self.0;
        assert_eq!(sh.ptr & 1, 0);
        let offset = sh.ptr / 2;
        let (saved, buf) = work.split_at_mut(25);
        let buf = &mut buf[..17 * (blocks + 1)];
        for (i, dst) in buf.chunks_exact_mut(17).enumerate() {
            if i != 0 {
                permute(&mut sh.state.0);
            }
            if i == blocks - 1 {
                saved.copy_from_slice(&sh.state.0);
            }
            for (d, &lane) in dst.iter_mut().zip(&sh.state.0) {
                *d = join(lane).to_le();
            }
        }
        // SAFETY: aligned u64 storage is also aligned for u16, and
        // every bit pattern is valid. No other view is used concurrently.
        let (_, words, _) = unsafe { buf.align_to_mut::<u16>() };
        Self::align_window(words, offset);
        let last = choose(&words[..prefix + 32]);
        assert!(last < 32);
        // Represent a rate boundary as the end of the previous block.
        // back is one iff the final consumed word preceded the last block.
        let used = offset + prefix + 1 + usize::from(last);
        let delta = used.wrapping_sub(68 * blocks);
        let back = (delta.wrapping_sub(1) >> (usize::BITS - 1)) as u64;
        let mask = core::hint::black_box(0u64.wrapping_sub(back));
        for (a, &b) in sh.state.0.iter_mut().zip(saved.iter()) {
            *a ^= (*a ^ b) & mask;
        }
        sh.ptr = 2 * delta.wrapping_add((mask as usize) & 68);
    }

    // Offset is private. Each pass reads the same two public positions
    // whether the shift bit is set or clear. Unused suffix words are scratch.
    #[inline(never)]
    fn align_window(words: &mut [u16], offset: usize) {
        assert!(words.len() >= 68);
        let odd = core::hint::black_box(0u16.wrapping_sub((offset & 1) as u16));
        for i in 0..words.len() - 1 {
            words[i] ^= (words[i] ^ words[i + 1]) & odd;
        }
        // All remaining displacements are even. Select two adjacent
        // words together, retaining the same public access pattern.
        // SAFETY: storage comes from whole u64 lanes, all u32 patterns
        // are valid and the original exclusive borrow is suspended.
        let (head, words, tail) = unsafe { words.align_to_mut::<u32>() };
        assert!(head.is_empty() && tail.is_empty());
        for bit in 0..6 {
            let step = 1 << bit;
            let mask = core::hint::black_box(0u32.wrapping_sub(((offset >> (bit + 1)) & 1) as u32));
            for i in 0..words.len() - step {
                words[i] ^= (words[i] ^ words[i + step]) & mask;
            }
        }
    }

    /// Replace a spent keygen stream with SHAKE256 of the encoded
    /// public key. The stream is no longer usable for candidate draws.
    #[inline(never)]
    pub fn keygen_digest(&mut self, pk: &[u8], digest: &mut [u8]) {
        assert_eq!(digest.len(), 64);
        self.0.reset();
        // Absorb directly into the interleaved state to avoid the
        // native permutation's larger stack frame. The initial capacity
        // is zero in either orientation. Only rate lanes are XORed.
        let sh = &mut self.0;
        let mut tail = pk;
        while tail.len() >= SHAKE256::RATE {
            let (block, rest) = tail.split_at(SHAKE256::RATE);
            tail = rest;
            for (lane, bytes) in sh.state.0.iter_mut().zip(block.chunks_exact(8)) {
                *lane ^= split_lane(u64::from_le_bytes(bytes.try_into().unwrap()));
            }
            permute(&mut sh.state.0);
        }
        // Pad the final partial block, including exact rate multiples.
        for (i, &b) in tail.iter().chain([0x1f].iter()).enumerate() {
            sh.state.0[i >> 3] ^= split_lane(u64::from(b) << (8 * (i & 7)));
        }
        sh.state.0[16] ^= split(1 << 63);
        sh.ptr = SHAKE256::RATE;
        sh.flipped = true;
        self.next_bytes(digest);
    }

    /// Keep a speculative keygen cursor in caller scratch instead of
    /// stacking another sponge. Both cursors are in squeeze mode.
    pub fn keygen_fork(
        &mut self,
        work: &mut [u64],
        commit: bool,
        draw: impl FnOnce(&mut Self, &mut [u64]),
    ) {
        let (saved, rest) = work.split_at_mut(25);
        let ptr = self.0.ptr;
        saved.copy_from_slice(&self.0.state.0);
        draw(self, rest);
        let mask = core::hint::black_box(0u64.wrapping_sub(u64::from(!commit)));
        for (a, &b) in self.0.state.0.iter_mut().zip(saved.iter()) {
            *a ^= (*a ^ b) & mask;
        }
        self.0.ptr ^= (self.0.ptr ^ ptr) & mask as usize;
    }

    /// Select a complete squeeze state, including its position within the
    /// rate block. Both streams are already in output mode.
    #[inline(never)]
    pub fn conditional_assign(&mut self, other: &Self, take: bool) {
        let mask = core::hint::black_box(0u64.wrapping_sub(u64::from(take)));
        let (dst, src) = (&mut self.0, &other.0);
        for (a, b) in dst.state.0.iter_mut().zip(&src.state.0) {
            *a ^= (*a ^ *b) & mask;
        }
        dst.ptr ^= (dst.ptr ^ src.ptr) & mask as usize;
    }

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
    fn keygen_windows_match_serial_reads() {
        // Every word cursor, including the initially unpermuted state,
        // and every possible consumed tail length at both degrees.
        for prefix in [0, 511, 1023] {
            for offset in 0..=68 {
                let mut initial = Stream::new(b"public window test");
                for _ in 0..offset {
                    initial.next_u16();
                }
                let mut serial = initial.clone();
                let mut words = [0u16; 1055];
                let words = &mut words[..prefix + 32];
                for x in words.iter_mut() {
                    *x = serial.next_u16();
                }
                let mut expected = initial.clone();
                for _ in 0..prefix {
                    expected.next_u16();
                }
                for tail in 0..32 {
                    expected.next_u16();
                    let mut actual = initial.clone();
                    actual.keygen_window(prefix, &mut [0; 314], |batch| {
                        assert!(batch
                            .iter()
                            .map(|&x| u16::from_le(x))
                            .eq(words.iter().copied()));
                        tail
                    });
                    let mut reference = expected.clone();
                    for _ in 0..34 {
                        assert_eq!(actual.next_u64(), reference.next_u64());
                    }
                }
            }
        }
    }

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

#[test]
fn keygen_digest_discards_previous_stream() {
    let mut stream = Stream::new(&[0x5a; 32]);
    let mut buf = [0u8; 1794];
    let mut out = [0u8; 65];
    for size in [0, 1, 7, 8, 135, 136, 137, 271, 272, 897, 1793] {
        for consumed in [0, 1, 135, 136, 137, 1023] {
            stream.next_bytes(&mut buf[..consumed]);
            let pk = &buf[..size];
            let expected = crate::hashed_vrfykey_from_vrfykey(pk);
            stream.keygen_digest(pk, &mut out[1..]);
            assert_eq!(&out[1..], &expected);
        }
    }
}
