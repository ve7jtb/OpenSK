// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! RSA-2048 / RSA-3072 / RSA-4096 signing supporting RSASSA-PKCS1-v1_5 (`RS256` `-257`,
//! `RS384` `-258`, `RS512` `-259`, `RS1` `-65535`) and RSASSA-PSS (`PS256` `-37`, `PS384` `-38`,
//! `PS512` `-39`) with configurable public exponent (`65537`, `65539`, or invalid negative-test
//! exponents `3`, `17`, `65540`) and modulus size (`paired` default, `2048`, `3072`, or `4096`).

use crate::api::rng::Rng;
use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryInto;
use crypto_bigint::modular::{FixedMontyForm as MontyForm, FixedMontyParams as MontyParams};
use crypto_bigint::{Limb, Odd, Uint};
use sha2::{Digest, Sha256, Sha384, Sha512};

pub const RS256_MODULUS_SIZE: usize = 256;
pub const RS256_PRIME_SIZE: usize = 128;
pub const RS256_SEED_SIZE: usize = 32;
pub const RS256_EXPORT_SIZE: usize = 36; // seed(32) + delta_p(2) + delta_q(2) (implies 2048-bit, e=65537)
pub const RS256_EXPORT_SIZE_WITH_EXP: usize = 40; // seed(32) + delta_p(2) + delta_q(2) + e(4) (implies 2048-bit)
pub const RS256_EXPORT_SIZE_WITH_PARAMS: usize = 42; // seed(32) + delta_p(2) + delta_q(2) + e(4) + modulus_bits(2)
pub const RS256_PUBLIC_EXPONENT_3: u32 = 3;
pub const RS256_PUBLIC_EXPONENT_17: u32 = 17;
pub const RS256_PUBLIC_EXPONENT_65537: u32 = 65537;
pub const RS256_PUBLIC_EXPONENT_65539: u32 = 65539;
pub const RS256_PUBLIC_EXPONENT_65540: u32 = 65540;
pub const RS256_PUBLIC_EXPONENT: [u8; 3] = [0x01, 0x00, 0x01]; // 65537

/// Returns whether `e` is a supported configurable RSA public exponent (including negative-test
/// exponents `3`, `17`, and `65540`).
pub const fn is_supported_rsa_public_exponent(e: u32) -> bool {
    matches!(
        e,
        RS256_PUBLIC_EXPONENT_3
            | RS256_PUBLIC_EXPONENT_17
            | RS256_PUBLIC_EXPONENT_65537
            | RS256_PUBLIC_EXPONENT_65539
            | RS256_PUBLIC_EXPONENT_65540
    )
}

/// Returns the odd exponent used for internal RSA prime generation / CRT inversion.
/// For even negative-test exponents (e.g. `65540`), no modular inverse exists modulo `(p-1)(q-1)`,
/// so internal arithmetic uses `65537` while the advertised COSE public key still carries `e`.
const fn arithmetic_exponent(e: u32) -> u32 {
    if e % 2 == 0 {
        RS256_PUBLIC_EXPONENT_65537
    } else {
        e
    }
}

/// Encodes an RSA public exponent as minimal big-endian unsigned bytes (no leading zeros, RFC 8230).
pub fn encode_public_exponent(e: u32) -> Vec<u8> {
    let be = e.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    be[first..].to_vec()
}

pub const RSA_MODULUS_MODE_PAIRED: u16 = 0;
pub const RSA_MODULUS_BITS_2048: u16 = 2048;
pub const RSA_MODULUS_BITS_3072: u16 = 3072;
pub const RSA_MODULUS_BITS_4096: u16 = 4096;

pub const LIMBS_1024: usize = 1024 / (Limb::BITS as usize);
pub const LIMBS_1536: usize = 1536 / (Limb::BITS as usize);
pub const LIMBS_2048: usize = 2048 / (Limb::BITS as usize);
pub const LIMBS_3072: usize = 3072 / (Limb::BITS as usize);
pub const LIMBS_4096: usize = 4096 / (Limb::BITS as usize);
pub type U1024 = Uint<LIMBS_1024>;
pub type U1536 = Uint<LIMBS_1536>;
pub type U2048 = Uint<LIMBS_2048>;
pub type U3072 = Uint<LIMBS_3072>;
pub type U4096 = Uint<LIMBS_4096>;

/// Supported RSA signature algorithm variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaVariant {
    Rs256,
    Rs384,
    Rs512,
    Rs1,
    Ps256,
    Ps384,
    Ps512,
}

impl RsaVariant {
    /// Resolves the RSA modulus bit length (`2048`, `3072`, or `4096`) for this algorithm
    /// under `mode`:
    /// - `0` (`RSA_MODULUS_MODE_PAIRED`, default): 2048 for SHA-1/SHA-256, 3072 for SHA-384, 4096 for SHA-512
    /// - `2048` / `3072` / `4096`: fixed modulus size for all RSA algorithms
    pub const fn modulus_bits(self, mode: u16) -> u16 {
        match mode {
            RSA_MODULUS_BITS_2048 => RSA_MODULUS_BITS_2048,
            RSA_MODULUS_BITS_3072 => RSA_MODULUS_BITS_3072,
            RSA_MODULUS_BITS_4096 => RSA_MODULUS_BITS_4096,
            _ => match self {
                RsaVariant::Rs1 | RsaVariant::Rs256 | RsaVariant::Ps256 => RSA_MODULUS_BITS_2048,
                RsaVariant::Rs384 | RsaVariant::Ps384 => RSA_MODULUS_BITS_3072,
                RsaVariant::Rs512 | RsaVariant::Ps512 => RSA_MODULUS_BITS_4096,
            },
        }
    }
}

/// ASN.1 DigestInfo prefixes (RFC 8017 PKCS#1 v2.2 Section 9.2 Notes 1).
const DIGEST_INFO_PREFIX_SHA1: [u8; 15] = [
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];
const DIGEST_INFO_PREFIX_SHA256: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const DIGEST_INFO_PREFIX_SHA384: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const DIGEST_INFO_PREFIX_SHA512: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// Minimal `no_std` FIPS 180-4 SHA-1 implementation for legacy `RS1` (`-65535`) interop testing.
fn sha1_digest(message: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (message.len() as u64).wrapping_mul(8);

    let process_block = |block: &[u8; 64], state: &mut [u32; 5]| {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    };

    let mut chunks = message.chunks_exact(64);
    for chunk in &mut chunks {
        let block: &[u8; 64] = chunk.try_into().unwrap();
        process_block(block, &mut h);
    }
    let rem = chunks.remainder();
    let mut pad = [0u8; 64];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    if rem.len() >= 56 {
        process_block(&pad, &mut h);
        pad = [0u8; 64];
    }
    pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
    process_block(&pad, &mut h);

    let mut out = [0u8; 20];
    for (i, &word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes `MGF1(mgf_seed, dest.len())` (RFC 8017 §B.2.1) with the selected SHA-2 hash.
fn mgf1_xor<D: Digest>(mgf_seed: &[u8], dest: &mut [u8]) {
    let mut counter: u32 = 0;
    let mut offset = 0;
    while offset < dest.len() {
        let mut hasher = D::new();
        hasher.update(mgf_seed);
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        let take = (dest.len() - offset).min(block.len());
        for i in 0..take {
            dest[offset + i] ^= block[i];
        }
        offset += take;
        counter += 1;
    }
}

/// Builds an `em_len`-byte EMSA-PKCS1-v1_5 encoded message (RFC 8017 §9.2).
fn encode_pkcs1v15(em_len: usize, prefix: &[u8], hash: &[u8]) -> Vec<u8> {
    let mut em = vec![0u8; em_len];
    let t_len = prefix.len() + hash.len();
    let ps_len = em_len - t_len - 3;
    em[0] = 0x00;
    em[1] = 0x01;
    em[2..2 + ps_len].fill(0xff);
    em[2 + ps_len] = 0x00;
    em[3 + ps_len..3 + ps_len + prefix.len()].copy_from_slice(prefix);
    em[3 + ps_len + prefix.len()..].copy_from_slice(hash);
    em
}

/// Builds an `em_len`-byte EMSA-PSS encoded message (RFC 8017 §9.1.1) with `emBits = 8*em_len - 1`
/// and `sLen = hLen`.
fn encode_pss<D: Digest>(em_len: usize, rng: &mut impl Rng, message: &[u8]) -> Vec<u8> {
    let m_hash = D::digest(message);
    let h_len = m_hash.len();
    let mut salt = vec![0u8; h_len];
    rng.fill_bytes(&mut salt);

    let mut h_hasher = D::new();
    h_hasher.update([0u8; 8]);
    h_hasher.update(&m_hash);
    h_hasher.update(&salt);
    let h = h_hasher.finalize();

    let db_len = em_len - h_len - 1;
    let ps_len = db_len - h_len - 1;

    let mut em = vec![0u8; em_len];
    em[ps_len] = 0x01;
    em[ps_len + 1..db_len].copy_from_slice(&salt);

    mgf1_xor::<D>(&h, &mut em[..db_len]);
    // Clear leftmost (8 * emLen - emBits) = 1 bit for 2048/3072/4096-bit moduli
    em[0] &= 0x7f;

    em[db_len..db_len + h_len].copy_from_slice(&h);
    em[em_len - 1] = 0xbc;
    em
}

/// Table of 256 small odd primes used for incremental candidate sieving.
#[allow(dead_code)]
const SMALL_PRIMES: [u16; 256] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547,
    557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659,
    661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797,
    809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929,
    937, 941, 947, 953, 967, 971, 977, 983, 991, 997, 1009, 1013, 1019, 1021, 1031, 1033, 1039,
    1049, 1051, 1061, 1063, 1069, 1087, 1091, 1093, 1097, 1103, 1109, 1117, 1123, 1129, 1151, 1153,
    1163, 1171, 1181, 1187, 1193, 1201, 1213, 1217, 1223, 1229, 1231, 1237, 1249, 1259, 1277, 1279,
    1283, 1289, 1291, 1297, 1301, 1303, 1307, 1319, 1321, 1327, 1361, 1367, 1373, 1381, 1399, 1409,
    1423, 1427, 1429, 1433, 1439, 1447, 1451, 1453, 1459, 1471, 1481, 1483, 1487, 1489, 1493, 1499,
    1511, 1523, 1531, 1543, 1549, 1553, 1559, 1567, 1571, 1579, 1583, 1597, 1601, 1607, 1609, 1613,
    1619, 1621,
];

/// 32-bit Extended Euclidean Algorithm finding `(x0, y0)` such that `a * x0 + b * y0 = 1`.
fn egcd_32(mut a: i64, mut b: i64) -> (i64, i64) {
    let mut x0 = 1i64;
    let mut y0 = 0i64;
    let mut x1 = 0i64;
    let mut y1 = 1i64;
    while b != 0 {
        let q = a / b;
        let r = a % b;
        a = b;
        b = r;
        let nx = x0 - q * x1;
        let ny = y0 - q * y1;
        x0 = x1;
        y0 = y1;
        x1 = nx;
        y1 = ny;
    }
    (x0, y0)
}

/// Computes `HMAC-SHA-256(key, slices)` (SHA-256 block size = 64 bytes).
fn hmac_sha256(key: &[u8; 32], slices: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for s in slices {
        inner.update(s);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

macro_rules! impl_rsa_arith {
    ($mod_name:ident, $UPrime:ty, $UMod:ty, $PRIME_BYTES:expr, $PRIME_BITS:expr) => {
        mod $mod_name {
            use super::*;

            pub fn div_rem_u32(val: &$UPrime, divisor: u32) -> ($UPrime, u32) {
                let bytes = val.to_be_bytes();
                let mut quot_bytes = [0u8; $PRIME_BYTES];
                let mut rem: u64 = 0;
                for (i, quot_byte) in quot_bytes.iter_mut().enumerate() {
                    let cur = (rem << 8) | (bytes.as_ref()[i] as u64);
                    *quot_byte = (cur / (divisor as u64)) as u8;
                    rem = cur % (divisor as u64);
                }
                (<$UPrime>::from_be_slice(&quot_bytes), rem as u32)
            }

            fn mul_u32(val: &$UPrime, mult: u32) -> $UPrime {
                let bytes = val.to_be_bytes();
                let mut res_bytes = [0u8; $PRIME_BYTES];
                let mut carry: u64 = 0;
                for i in (0..$PRIME_BYTES).rev() {
                    let cur = (bytes.as_ref()[i] as u64) * (mult as u64) + carry;
                    res_bytes[i] = (cur & 0xff) as u8;
                    carry = cur >> 8;
                }
                <$UPrime>::from_be_slice(&res_bytes)
            }

            fn mod_inv_e(p: &$UPrime, e: u32) -> $UPrime {
                let p_minus_1 = p.wrapping_sub(&<$UPrime>::ONE);
                let (q_quot, r) = div_rem_u32(&p_minus_1, e);
                let (x0, y0) = egcd_32(e as i64, r as i64);

                if y0 <= 0 {
                    let y_abs = y0.unsigned_abs() as u32;
                    let mut k =
                        mul_u32(&q_quot, y_abs).wrapping_add(&<$UPrime>::from(x0.unsigned_abs()));
                    if k >= p_minus_1 {
                        k = k.wrapping_sub(&p_minus_1);
                    }
                    k
                } else {
                    let y_abs = y0 as u32;
                    let mut k =
                        mul_u32(&q_quot, y_abs).wrapping_add(&<$UPrime>::from(x0.unsigned_abs()));
                    if k >= p_minus_1 {
                        k = k.wrapping_sub(&p_minus_1);
                    }
                    p_minus_1.wrapping_sub(&k)
                }
            }

            pub fn derive_candidate_base(seed: &[u8; RS256_SEED_SIZE], label: &[u8]) -> $UPrime {
                let mut k = [0x00u8; 32];
                let mut v = [0x01u8; 32];

                k = hmac_sha256(&k, &[&v, &[0x00], seed, label]);
                v = hmac_sha256(&k, &[&v]);
                k = hmac_sha256(&k, &[&v, &[0x01], seed, label]);
                v = hmac_sha256(&k, &[&v]);

                let mut bytes = [0u8; $PRIME_BYTES];
                for chunk in 0..($PRIME_BYTES / 32) {
                    v = hmac_sha256(&k, &[&v]);
                    bytes[chunk * 32..(chunk + 1) * 32].copy_from_slice(&v);
                }
                bytes[0] |= 0xC0;
                bytes[$PRIME_BYTES - 1] |= 0x01;
                <$UPrime>::from_be_slice(&bytes)
            }

            #[allow(dead_code)]
            fn miller_rabin(p: &$UPrime) -> bool {
                let p_minus_1 = p.wrapping_sub(&<$UPrime>::ONE);
                let s = p_minus_1.trailing_zeros();
                let d = p_minus_1.shr_vartime(s);
                let params = MontyParams::new(Odd::new(*p).unwrap());

                const BASES: [u32; 4] = [2, 3, 5, 7];
                for &base in &BASES {
                    let base_res = MontyForm::new(&<$UPrime>::from(base), &params);
                    let mut x = base_res.pow_bounded_exp(&d, $PRIME_BITS - s).retrieve();
                    if x == <$UPrime>::ONE || x == p_minus_1 {
                        continue;
                    }
                    let mut passed_round = false;
                    for _ in 0..s - 1 {
                        let res_x = MontyForm::new(&x, &params);
                        x = (res_x * res_x).retrieve();
                        if x == p_minus_1 {
                            passed_round = true;
                            break;
                        }
                        if x == <$UPrime>::ONE {
                            return false;
                        }
                    }
                    if !passed_round {
                        return false;
                    }
                }
                true
            }

            #[allow(dead_code)]
            pub fn find_prime(
                seed: &[u8; RS256_SEED_SIZE],
                label: &[u8],
                e: u32,
            ) -> Option<($UPrime, u16)> {
                let p0 = derive_candidate_base(seed, label);
                let mut rem = [0u16; SMALL_PRIMES.len()];
                for i in 0..SMALL_PRIMES.len() {
                    rem[i] = div_rem_u32(&p0, SMALL_PRIMES[i] as u32).1 as u16;
                }
                let p0_minus_1 = p0.wrapping_sub(&<$UPrime>::ONE);
                let mut rem_e = div_rem_u32(&p0_minus_1, e).1;

                let mut delta: u16 = 0;
                loop {
                    let mut composite = rem_e == 0;
                    if !composite {
                        for &r in &rem {
                            if r == 0 {
                                composite = true;
                                break;
                            }
                        }
                    }

                    if !composite {
                        let cand = p0.wrapping_add(&<$UPrime>::from((delta as u64) * 2));
                        if miller_rabin(&cand) {
                            return Some((cand, delta));
                        }
                    }

                    for i in 0..SMALL_PRIMES.len() {
                        let mut r = rem[i] + 2;
                        if r >= SMALL_PRIMES[i] {
                            r -= SMALL_PRIMES[i];
                        }
                        rem[i] = r;
                    }
                    rem_e = (rem_e + 2) % e;
                    delta = delta.checked_add(1)?;
                }
            }

            pub fn reconstruct_primes(
                seed: &[u8; RS256_SEED_SIZE],
                delta_p: u16,
                delta_q: u16,
            ) -> ($UPrime, $UPrime) {
                let p0 = derive_candidate_base(seed, b"rs256_p");
                let q0 = derive_candidate_base(seed, b"rs256_q");
                let p = p0.wrapping_add(&<$UPrime>::from((delta_p as u64) * 2));
                let q = q0.wrapping_add(&<$UPrime>::from((delta_q as u64) * 2));
                (p, q)
            }

            pub fn reconstruct_modulus(
                seed: &[u8; RS256_SEED_SIZE],
                delta_p: u16,
                delta_q: u16,
            ) -> Vec<u8> {
                let (p, q) = reconstruct_primes(seed, delta_p, delta_q);
                let n: $UMod = p.concatenating_mul(&q);
                n.to_be_bytes().as_ref().to_vec()
            }

            #[allow(dead_code)]
            pub fn select_precomputed(
                pool: &[([u8; RS256_SEED_SIZE], u16, u16)],
                start: usize,
                arith_e: u32,
            ) -> ([u8; RS256_SEED_SIZE], u16, u16, Vec<u8>) {
                for offset in 0..pool.len() {
                    let (s, dp, dq) = pool[(start + offset) % pool.len()];
                    let (p, q) = reconstruct_primes(&s, dp, dq);
                    if div_rem_u32(&p.wrapping_sub(&<$UPrime>::ONE), arith_e).1 != 0
                        && div_rem_u32(&q.wrapping_sub(&<$UPrime>::ONE), arith_e).1 != 0
                    {
                        let n: $UMod = p.concatenating_mul(&q);
                        return (s, dp, dq, n.to_be_bytes().as_ref().to_vec());
                    }
                }
                let (s, dp, dq) = pool[start % pool.len()];
                (s, dp, dq, reconstruct_modulus(&s, dp, dq))
            }

            #[inline(never)]
            pub fn sign_em(
                seed: &[u8; RS256_SEED_SIZE],
                delta_p: u16,
                delta_q: u16,
                e: u32,
                em: &[u8],
            ) -> Vec<u8> {
                let (p, q) = reconstruct_primes(seed, delta_p, delta_q);
                let mut arith_e = arithmetic_exponent(e);
                if div_rem_u32(&p.wrapping_sub(&<$UPrime>::ONE), arith_e).1 == 0
                    || div_rem_u32(&q.wrapping_sub(&<$UPrime>::ONE), arith_e).1 == 0
                {
                    arith_e = RS256_PUBLIC_EXPONENT_65537;
                }
                let dp = mod_inv_e(&p, arith_e);
                let dq = mod_inv_e(&q, arith_e);

                let p_params = MontyParams::new(Odd::new(p).unwrap());
                let q_params = MontyParams::new(Odd::new(q).unwrap());

                let q_inv = MontyForm::new(&q, &p_params)
                    .pow(&p.wrapping_sub(&<$UPrime>::from(2u32)))
                    .retrieve();

                let m_hi = <$UPrime>::from_be_slice(&em[..$PRIME_BYTES]);
                let m_lo = <$UPrime>::from_be_slice(&em[$PRIME_BYTES..]);

                let rp = (!p).wrapping_add(&<$UPrime>::ONE);
                let m_lo_p = if m_lo >= p {
                    m_lo.wrapping_sub(&p)
                } else {
                    m_lo
                };
                let res_m_p = (MontyForm::new(&m_hi, &p_params) * MontyForm::new(&rp, &p_params))
                    + MontyForm::new(&m_lo_p, &p_params);
                let m_p = res_m_p.retrieve();

                let rq = (!q).wrapping_add(&<$UPrime>::ONE);
                let m_lo_q = if m_lo >= q {
                    m_lo.wrapping_sub(&q)
                } else {
                    m_lo
                };
                let res_m_q = (MontyForm::new(&m_hi, &q_params) * MontyForm::new(&rq, &q_params))
                    + MontyForm::new(&m_lo_q, &q_params);
                let m_q = res_m_q.retrieve();

                let sp = MontyForm::new(&m_p, &p_params).pow(&dp).retrieve();
                let sq = MontyForm::new(&m_q, &q_params).pow(&dq).retrieve();

                let diff = if sp >= sq {
                    sp.wrapping_sub(&sq)
                } else {
                    p.wrapping_sub(&sq.wrapping_sub(&sp))
                };
                let h = (MontyForm::new(&diff, &p_params) * MontyForm::new(&q_inv, &p_params))
                    .retrieve();

                let hq: $UMod = h.concatenating_mul(&q);
                let sq_full: $UMod = sq.resize();
                let s = hq.wrapping_add(&sq_full);
                s.to_be_bytes().as_ref().to_vec()
            }
        }
    };
}

impl_rsa_arith!(rsa2048, U1024, U2048, 128, 1024);
impl_rsa_arith!(rsa3072, U1536, U3072, 192, 1536);
impl_rsa_arith!(rsa4096, U2048, U4096, 256, 2048);

/// An RSA-2048 / RSA-3072 / RSA-4096 private key supporting RSASSA-PKCS1-v1_5 and RSASSA-PSS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rs256SecretKey {
    seed: [u8; RS256_SEED_SIZE],
    delta_p: u16,
    delta_q: u16,
    n_bytes: Vec<u8>,
    public_exponent: u32,
    modulus_bits: u16,
}

/// Precomputed pools of verified seeds with certified prime deltas (coprime to both 65537 and
/// 65539), used on constrained `no_std` embedded targets.
#[cfg(any(test, not(feature = "std")))]
const PRECOMPUTED_SEEDS_2048: [([u8; RS256_SEED_SIZE], u16, u16); 8] = [
    (
        [
            0xde, 0x11, 0xeb, 0x3b, 0xce, 0x1b, 0xff, 0x7a, 0x9b, 0x67, 0x66, 0xe6, 0xad, 0xdb,
            0x33, 0xd4, 0x00, 0x31, 0x35, 0x7b, 0x39, 0x50, 0x22, 0x4e, 0x90, 0x37, 0x88, 0x47,
            0x42, 0xa5, 0x23, 0x7b,
        ],
        263,
        39,
    ),
    (
        [
            0x6a, 0x8a, 0x18, 0x39, 0xab, 0xca, 0x22, 0xc4, 0xa0, 0xf4, 0x5e, 0x4c, 0x19, 0x24,
            0xa1, 0xbc, 0xf3, 0xed, 0x37, 0x95, 0xd9, 0xfc, 0x28, 0x42, 0xcb, 0x67, 0x27, 0x19,
            0x35, 0xc9, 0xc4, 0x79,
        ],
        291,
        304,
    ),
    (
        [
            0xec, 0xa0, 0x71, 0x5c, 0x48, 0x76, 0x64, 0x0d, 0x9e, 0x47, 0x76, 0x4a, 0xb7, 0xb2,
            0xf8, 0xf1, 0x8a, 0xb4, 0x39, 0x57, 0x14, 0x60, 0xb2, 0xde, 0x54, 0xd9, 0x3a, 0x14,
            0x7e, 0xab, 0xb3, 0xb7,
        ],
        18,
        1109,
    ),
    (
        [
            0x1a, 0xb5, 0x5a, 0x24, 0x8b, 0xa2, 0x5c, 0x21, 0x58, 0xf9, 0x79, 0xd0, 0x6d, 0xfc,
            0x2f, 0x40, 0xa3, 0xf7, 0xd9, 0x35, 0xa6, 0x1c, 0xdd, 0x03, 0xc6, 0x97, 0xf0, 0xf5,
            0x0d, 0x34, 0xb3, 0x67,
        ],
        229,
        524,
    ),
    (
        [
            0x81, 0xe8, 0x50, 0x20, 0xaf, 0xdf, 0x03, 0x1a, 0x03, 0xb9, 0x0a, 0x6c, 0xca, 0x3b,
            0xf3, 0x74, 0x6e, 0x54, 0x65, 0x1e, 0x66, 0x81, 0xa9, 0xf5, 0xb9, 0x1f, 0xd7, 0x16,
            0xa9, 0x02, 0x95, 0x78,
        ],
        1042,
        104,
    ),
    (
        [
            0x7e, 0x3a, 0xba, 0x73, 0x5d, 0xea, 0x57, 0x21, 0xd5, 0x82, 0x82, 0x14, 0xf5, 0x20,
            0x25, 0x8a, 0x3f, 0x9f, 0xb8, 0xd0, 0xbf, 0xa2, 0x98, 0xdb, 0xa8, 0x81, 0xe9, 0x80,
            0xb3, 0xe4, 0x4c, 0x64,
        ],
        170,
        110,
    ),
    (
        [
            0xdc, 0x5d, 0x14, 0xb1, 0x00, 0xf8, 0x02, 0x80, 0x6c, 0xeb, 0x5f, 0x8c, 0x2e, 0x4c,
            0x16, 0x5c, 0x57, 0xb6, 0x97, 0x5d, 0x07, 0x35, 0x46, 0x2c, 0x86, 0xb1, 0x72, 0x87,
            0x0d, 0x77, 0xee, 0xb3,
        ],
        3,
        685,
    ),
    (
        [
            0xc2, 0xd2, 0x55, 0xae, 0xa4, 0xad, 0xed, 0x28, 0x7b, 0xec, 0x86, 0x3e, 0x58, 0x43,
            0xe5, 0xc2, 0x0b, 0xde, 0x34, 0xcb, 0xf6, 0x63, 0xd4, 0xd8, 0x34, 0x15, 0x8e, 0x81,
            0x12, 0x5b, 0xe9, 0x08,
        ],
        161,
        600,
    ),
];

#[cfg(any(test, not(feature = "std")))]
const PRECOMPUTED_SEEDS_3072: [([u8; RS256_SEED_SIZE], u16, u16); 4] = [
    (
        [
            0xf6, 0xa4, 0x36, 0xc7, 0xa5, 0x8e, 0x2b, 0x78, 0x82, 0x54, 0x23, 0x09, 0x90, 0xc9,
            0x97, 0x35, 0x46, 0x1e, 0x08, 0x57, 0x54, 0xc9, 0xe4, 0xa6, 0xf1, 0xd3, 0x1d, 0x65,
            0x95, 0xb6, 0xca, 0x6e,
        ],
        583,
        1722,
    ),
    (
        [
            0x42, 0xb2, 0x67, 0x11, 0x9f, 0x87, 0xa5, 0xd6, 0xba, 0x7d, 0xb6, 0x95, 0xce, 0xfd,
            0xe6, 0xb3, 0x68, 0x2f, 0x26, 0x84, 0xbb, 0xeb, 0x40, 0x73, 0x18, 0xe5, 0xe6, 0x7e,
            0x1e, 0xc3, 0xb1, 0x67,
        ],
        2487,
        56,
    ),
    (
        [
            0xac, 0xd2, 0x0a, 0x4d, 0x75, 0x9c, 0x30, 0x6c, 0x0d, 0x0c, 0xe9, 0xc6, 0x81, 0x1b,
            0xee, 0xff, 0x72, 0xfe, 0x6f, 0xfb, 0xb2, 0xce, 0xc7, 0xaa, 0x30, 0x7e, 0xd8, 0x44,
            0x21, 0x40, 0x85, 0x06,
        ],
        107,
        408,
    ),
    (
        [
            0xf8, 0x94, 0x49, 0xc7, 0xd6, 0xf2, 0x04, 0x48, 0x62, 0xa9, 0x93, 0xf2, 0xfc, 0x78,
            0x4c, 0xd9, 0x65, 0x0e, 0xae, 0x32, 0xf2, 0x56, 0xd5, 0x25, 0xc3, 0x2c, 0x35, 0xe3,
            0xd3, 0xac, 0xed, 0x8f,
        ],
        964,
        494,
    ),
];

#[cfg(any(test, not(feature = "std")))]
const PRECOMPUTED_SEEDS_4096: [([u8; RS256_SEED_SIZE], u16, u16); 4] = [
    (
        [
            0xe5, 0x26, 0x4c, 0xe2, 0x5f, 0x5c, 0xef, 0xf8, 0x01, 0x4b, 0x95, 0x2b, 0x17, 0x9d,
            0xbc, 0x24, 0x49, 0x62, 0xc3, 0x5d, 0x8b, 0x3c, 0x04, 0x0b, 0xd2, 0x73, 0xd5, 0xfc,
            0x21, 0x0a, 0x72, 0x6b,
        ],
        724,
        533,
    ),
    (
        [
            0xf5, 0x02, 0x20, 0xc9, 0xcf, 0x97, 0x65, 0x5f, 0x2d, 0x38, 0xa5, 0x44, 0x98, 0xcc,
            0x1b, 0x39, 0x02, 0x4c, 0xf2, 0xe5, 0x2a, 0x35, 0x50, 0x18, 0x4f, 0x1d, 0x95, 0x93,
            0xe3, 0x0f, 0x30, 0x9e,
        ],
        5,
        1291,
    ),
    (
        [
            0x5c, 0xf2, 0xa3, 0x98, 0x8a, 0x63, 0x80, 0xf3, 0x33, 0xad, 0xff, 0xb9, 0xd9, 0x1e,
            0xc9, 0xf5, 0x3b, 0xe0, 0x46, 0xa2, 0xaa, 0xe5, 0xd8, 0xdc, 0xfa, 0x79, 0xe7, 0x4d,
            0xc3, 0x3b, 0x13, 0x94,
        ],
        419,
        569,
    ),
    (
        [
            0x16, 0xf5, 0xe2, 0xa4, 0xb6, 0xe2, 0x4e, 0x90, 0xdd, 0xd2, 0x85, 0x0a, 0x0b, 0xfe,
            0x1b, 0x47, 0x30, 0x42, 0xd6, 0x65, 0x8b, 0x03, 0x96, 0x35, 0x3f, 0xb3, 0x71, 0x67,
            0xdc, 0xf7, 0xda, 0xc5,
        ],
        810,
        1046,
    ),
];

impl Rs256SecretKey {
    /// Generates a new random RSA-2048 key pair with the standard public exponent `65537`.
    #[inline(never)]
    pub fn random(rng: &mut impl Rng) -> Self {
        Self::random_with_params(rng, RSA_MODULUS_BITS_2048, RS256_PUBLIC_EXPONENT_65537)
    }

    /// Generates a new random RSA-2048 key pair with the specified public exponent (`65537` or `65539`).
    #[inline(never)]
    pub fn random_with_exponent(rng: &mut impl Rng, public_exponent: u32) -> Self {
        Self::random_with_params(rng, RSA_MODULUS_BITS_2048, public_exponent)
    }

    /// Generates a new random RSA key pair with the specified `modulus_bits` (`2048`, `3072`, or
    /// `4096`) and `public_exponent` (`65537`, `65539`, or negative-test `3`, `17`, `65540`).
    #[inline(never)]
    pub fn random_with_params(rng: &mut impl Rng, modulus_bits: u16, public_exponent: u32) -> Self {
        let modulus_bits = match modulus_bits {
            RSA_MODULUS_BITS_3072 => RSA_MODULUS_BITS_3072,
            RSA_MODULUS_BITS_4096 => RSA_MODULUS_BITS_4096,
            _ => RSA_MODULUS_BITS_2048,
        };
        let public_exponent = if is_supported_rsa_public_exponent(public_exponent) {
            public_exponent
        } else {
            RS256_PUBLIC_EXPONENT_65537
        };
        let arith_e = arithmetic_exponent(public_exponent);

        #[cfg(feature = "std")]
        {
            loop {
                let mut seed = [0u8; RS256_SEED_SIZE];
                rng.fill_bytes(&mut seed);
                let found = match modulus_bits {
                    RSA_MODULUS_BITS_3072 => {
                        match (
                            rsa3072::find_prime(&seed, b"rs256_p", arith_e),
                            rsa3072::find_prime(&seed, b"rs256_q", arith_e),
                        ) {
                            (Some((p, dp)), Some((q, dq))) if p != q => Some((
                                dp,
                                dq,
                                p.concatenating_mul(&q).to_be_bytes().as_ref().to_vec(),
                            )),
                            _ => None,
                        }
                    }
                    RSA_MODULUS_BITS_4096 => {
                        match (
                            rsa4096::find_prime(&seed, b"rs256_p", arith_e),
                            rsa4096::find_prime(&seed, b"rs256_q", arith_e),
                        ) {
                            (Some((p, dp)), Some((q, dq))) if p != q => Some((
                                dp,
                                dq,
                                p.concatenating_mul(&q).to_be_bytes().as_ref().to_vec(),
                            )),
                            _ => None,
                        }
                    }
                    _ => {
                        match (
                            rsa2048::find_prime(&seed, b"rs256_p", arith_e),
                            rsa2048::find_prime(&seed, b"rs256_q", arith_e),
                        ) {
                            (Some((p, dp)), Some((q, dq))) if p != q => Some((
                                dp,
                                dq,
                                p.concatenating_mul(&q).to_be_bytes().as_ref().to_vec(),
                            )),
                            _ => None,
                        }
                    }
                };
                if let Some((delta_p, delta_q, n_bytes)) = found {
                    return Self {
                        seed,
                        delta_p,
                        delta_q,
                        n_bytes,
                        public_exponent,
                        modulus_bits,
                    };
                }
            }
        }

        #[cfg(not(feature = "std"))]
        {
            let mut idx_byte = [0u8; 1];
            rng.fill_bytes(&mut idx_byte);
            let start = idx_byte[0] as usize;
            let (seed, delta_p, delta_q, n_bytes) = match modulus_bits {
                RSA_MODULUS_BITS_3072 => {
                    rsa3072::select_precomputed(&PRECOMPUTED_SEEDS_3072, start, arith_e)
                }
                RSA_MODULUS_BITS_4096 => {
                    rsa4096::select_precomputed(&PRECOMPUTED_SEEDS_4096, start, arith_e)
                }
                _ => rsa2048::select_precomputed(&PRECOMPUTED_SEEDS_2048, start, arith_e),
            };
            Self {
                seed,
                delta_p,
                delta_q,
                n_bytes,
                public_exponent,
                modulus_bits,
            }
        }
    }

    /// Returns the modulus `n` (`256`, `384`, or `512` bytes) and minimal big-endian public
    /// exponent `e` (e.g. `[3]`, `[17]`, `[1, 0, 1]`, `[1, 0, 3]`, or `[1, 0, 4]`).
    pub fn public_key(&self) -> (Vec<u8>, Vec<u8>) {
        (
            self.n_bytes.clone(),
            encode_public_exponent(self.public_exponent),
        )
    }

    /// Returns the numeric public exponent (`65537`, `65539`, or negative-test `3`, `17`, `65540`).
    pub fn public_exponent(&self) -> u32 {
        self.public_exponent
    }

    /// Returns the modulus bit length (`2048`, `3072`, or `4096`).
    pub fn modulus_bits(&self) -> u16 {
        self.modulus_bits
    }

    fn sign_em(&self, em: &[u8]) -> Vec<u8> {
        match self.modulus_bits {
            RSA_MODULUS_BITS_3072 => rsa3072::sign_em(
                &self.seed,
                self.delta_p,
                self.delta_q,
                self.public_exponent,
                em,
            ),
            RSA_MODULUS_BITS_4096 => rsa4096::sign_em(
                &self.seed,
                self.delta_p,
                self.delta_q,
                self.public_exponent,
                em,
            ),
            _ => rsa2048::sign_em(
                &self.seed,
                self.delta_p,
                self.delta_q,
                self.public_exponent,
                em,
            ),
        }
    }

    /// Signs the message with RSASSA-PKCS1-v1_5 SHA-256 (`RS256`).
    #[inline(never)]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let hash = Sha256::digest(message);
        let em = encode_pkcs1v15(self.n_bytes.len(), &DIGEST_INFO_PREFIX_SHA256, &hash);
        self.sign_em(&em)
    }

    /// Signs the message with the requested RSA algorithm variant (`RS256`, `RS384`, `RS512`,
    /// `RS1`, `PS256`, `PS384`, or `PS512`).
    #[inline(never)]
    pub fn sign_variant(&self, variant: RsaVariant, rng: &mut impl Rng, message: &[u8]) -> Vec<u8> {
        let em_len = self.n_bytes.len();
        let em = match variant {
            RsaVariant::Rs256 => {
                let hash = Sha256::digest(message);
                encode_pkcs1v15(em_len, &DIGEST_INFO_PREFIX_SHA256, &hash)
            }
            RsaVariant::Rs384 => {
                let hash = Sha384::digest(message);
                encode_pkcs1v15(em_len, &DIGEST_INFO_PREFIX_SHA384, &hash)
            }
            RsaVariant::Rs512 => {
                let hash = Sha512::digest(message);
                encode_pkcs1v15(em_len, &DIGEST_INFO_PREFIX_SHA512, &hash)
            }
            RsaVariant::Rs1 => {
                let hash = sha1_digest(message);
                encode_pkcs1v15(em_len, &DIGEST_INFO_PREFIX_SHA1, &hash)
            }
            RsaVariant::Ps256 => encode_pss::<Sha256>(em_len, rng, message),
            RsaVariant::Ps384 => encode_pss::<Sha384>(em_len, rng, message),
            RsaVariant::Ps512 => encode_pss::<Sha512>(em_len, rng, message),
        };
        self.sign_em(&em)
    }

    /// Exports the deterministic key representation:
    /// - 36 bytes (`2048`-bit, `e = 65537`): `seed(32) || delta_p(2) || delta_q(2)`
    /// - 40 bytes (`2048`-bit, `e != 65537`): `.. || e(4, big-endian)`
    /// - 42 bytes (`3072`/`4096`-bit): `.. || e(4, big-endian) || modulus_bits(2, big-endian)`
    pub fn export(&self) -> Vec<u8> {
        let cap = if self.modulus_bits != RSA_MODULUS_BITS_2048 {
            RS256_EXPORT_SIZE_WITH_PARAMS
        } else if self.public_exponent != RS256_PUBLIC_EXPONENT_65537 {
            RS256_EXPORT_SIZE_WITH_EXP
        } else {
            RS256_EXPORT_SIZE
        };
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.seed);
        out.extend_from_slice(&self.delta_p.to_be_bytes());
        out.extend_from_slice(&self.delta_q.to_be_bytes());
        if cap >= RS256_EXPORT_SIZE_WITH_EXP {
            out.extend_from_slice(&self.public_exponent.to_be_bytes());
        }
        if cap >= RS256_EXPORT_SIZE_WITH_PARAMS {
            out.extend_from_slice(&self.modulus_bits.to_be_bytes());
        }
        out
    }

    /// Imports an RSA key from its 36-, 40-, or 42-byte deterministic representation.
    pub fn import(bytes: &[u8]) -> Option<Self> {
        let (public_exponent, modulus_bits) = match bytes.len() {
            RS256_EXPORT_SIZE => (RS256_PUBLIC_EXPONENT_65537, RSA_MODULUS_BITS_2048),
            RS256_EXPORT_SIZE_WITH_EXP => {
                let e = u32::from_be_bytes(bytes[36..40].try_into().ok()?);
                if is_supported_rsa_public_exponent(e) {
                    (e, RSA_MODULUS_BITS_2048)
                } else {
                    return None;
                }
            }
            RS256_EXPORT_SIZE_WITH_PARAMS => {
                let e = u32::from_be_bytes(bytes[36..40].try_into().ok()?);
                let bits = u16::from_be_bytes(bytes[40..42].try_into().ok()?);
                if is_supported_rsa_public_exponent(e)
                    && matches!(
                        bits,
                        RSA_MODULUS_BITS_2048 | RSA_MODULUS_BITS_3072 | RSA_MODULUS_BITS_4096
                    )
                {
                    (e, bits)
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        let mut seed = [0u8; RS256_SEED_SIZE];
        seed.copy_from_slice(&bytes[..32]);
        let delta_p = u16::from_be_bytes(bytes[32..34].try_into().ok()?);
        let delta_q = u16::from_be_bytes(bytes[34..36].try_into().ok()?);

        let n_bytes = match modulus_bits {
            RSA_MODULUS_BITS_3072 => rsa3072::reconstruct_modulus(&seed, delta_p, delta_q),
            RSA_MODULUS_BITS_4096 => rsa4096::reconstruct_modulus(&seed, delta_p, delta_q),
            _ => rsa2048::reconstruct_modulus(&seed, delta_p, delta_q),
        };

        Some(Self {
            seed,
            delta_p,
            delta_q,
            n_bytes,
            public_exponent,
            modulus_bits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::Env;
    use crate::env::test::TestEnv;

    #[test]
    fn test_rs256_sign_and_verify() {
        let mut env = TestEnv::default();
        let sk = Rs256SecretKey::random(env.rng());
        let exported = sk.export();
        assert_eq!(exported.len(), RS256_EXPORT_SIZE);

        let sk2 = Rs256SecretKey::import(&exported).unwrap();
        assert_eq!(sk, sk2);

        let message = b"FIDO2 / CTAP2 RS256 Test Message";
        let sig = sk.sign(message);
        assert_eq!(sig.len(), RS256_MODULUS_SIZE);

        let (n_bytes, e_bytes) = sk.public_key();
        assert_eq!(e_bytes.as_slice(), &RS256_PUBLIC_EXPONENT);

        let n = U2048::from_be_slice(&n_bytes);
        let s = U2048::from_be_slice(&sig);

        let n_params = MontyParams::new(Odd::new(n).unwrap());
        let recovered_em = MontyForm::new(&s, &n_params)
            .pow(&U2048::from(65537u32))
            .retrieve()
            .to_be_bytes();

        let expected = encode_pkcs1v15(
            RS256_MODULUS_SIZE,
            &DIGEST_INFO_PREFIX_SHA256,
            &Sha256::digest(message),
        );
        assert_eq!(recovered_em.as_ref(), expected.as_slice());
    }

    #[test]
    fn test_sha1_nist_vectors() {
        assert_eq!(
            sha1_digest(b""),
            [
                0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
                0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
            ]
        );
        assert_eq!(
            sha1_digest(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
            ]
        );
    }

    #[test]
    fn test_paired_modulus_mapping() {
        assert_eq!(RsaVariant::Rs1.modulus_bits(RSA_MODULUS_MODE_PAIRED), 2048);
        assert_eq!(
            RsaVariant::Rs256.modulus_bits(RSA_MODULUS_MODE_PAIRED),
            2048
        );
        assert_eq!(
            RsaVariant::Ps256.modulus_bits(RSA_MODULUS_MODE_PAIRED),
            2048
        );
        assert_eq!(
            RsaVariant::Rs384.modulus_bits(RSA_MODULUS_MODE_PAIRED),
            3072
        );
        assert_eq!(
            RsaVariant::Ps384.modulus_bits(RSA_MODULUS_MODE_PAIRED),
            3072
        );
        assert_eq!(
            RsaVariant::Rs512.modulus_bits(RSA_MODULUS_MODE_PAIRED),
            4096
        );
        assert_eq!(
            RsaVariant::Ps512.modulus_bits(RSA_MODULUS_MODE_PAIRED),
            4096
        );

        assert_eq!(RsaVariant::Rs256.modulus_bits(3072), 3072);
        assert_eq!(RsaVariant::Rs512.modulus_bits(2048), 2048);
        assert_eq!(RsaVariant::Ps256.modulus_bits(4096), 4096);
    }

    #[test]
    fn test_all_rsa_variants_pkcs1v15_and_pss_verify() {
        let mut env = TestEnv::default();
        let sk = Rs256SecretKey::random(env.rng());
        let (n_bytes, _) = sk.public_key();
        let n = U2048::from_be_slice(&n_bytes);
        let n_params = MontyParams::new(Odd::new(n).unwrap());
        let msg = b"FIDO2 / CTAP2 All RSA Variants Test Message";

        let recover = |sig: &[u8]| -> Vec<u8> {
            let s = U2048::from_be_slice(sig);
            MontyForm::new(&s, &n_params)
                .pow(&U2048::from(65537u32))
                .retrieve()
                .to_be_bytes()
                .as_ref()
                .to_vec()
        };

        let pkcs1_cases: &[(RsaVariant, &[u8], Vec<u8>)] = &[
            (
                RsaVariant::Rs256,
                &DIGEST_INFO_PREFIX_SHA256,
                Sha256::digest(msg).to_vec(),
            ),
            (
                RsaVariant::Rs384,
                &DIGEST_INFO_PREFIX_SHA384,
                Sha384::digest(msg).to_vec(),
            ),
            (
                RsaVariant::Rs512,
                &DIGEST_INFO_PREFIX_SHA512,
                Sha512::digest(msg).to_vec(),
            ),
            (
                RsaVariant::Rs1,
                &DIGEST_INFO_PREFIX_SHA1,
                sha1_digest(msg).to_vec(),
            ),
        ];
        for (variant, prefix, hash) in pkcs1_cases {
            let sig = sk.sign_variant(*variant, env.rng(), msg);
            assert_eq!(sig.len(), RS256_MODULUS_SIZE);
            let em = recover(&sig);
            let expected = encode_pkcs1v15(RS256_MODULUS_SIZE, prefix, hash);
            assert_eq!(em, expected, "PKCS#1 v1.5 verify failed for {variant:?}");
        }

        fn verify_pss<D: Digest>(em: &[u8], msg: &[u8]) {
            let em_len = em.len();
            let m_hash = D::digest(msg);
            let h_len = m_hash.len();
            assert_eq!(em[em_len - 1], 0xbc);
            assert_eq!(em[0] & 0x80, 0x00);
            let db_len = em_len - h_len - 1;
            let h = &em[db_len..db_len + h_len];
            let mut db = em[..db_len].to_vec();
            mgf1_xor::<D>(h, &mut db);
            db[0] &= 0x7f;
            let ps_len = db_len - h_len - 1;
            assert!(db[..ps_len].iter().all(|&b| b == 0));
            assert_eq!(db[ps_len], 0x01);
            let salt = &db[ps_len + 1..];
            let mut h2 = D::new();
            h2.update([0u8; 8]);
            h2.update(&m_hash);
            h2.update(salt);
            assert_eq!(h2.finalize().as_slice(), h);
        }

        verify_pss::<Sha256>(
            &recover(&sk.sign_variant(RsaVariant::Ps256, env.rng(), msg)),
            msg,
        );
        verify_pss::<Sha384>(
            &recover(&sk.sign_variant(RsaVariant::Ps384, env.rng(), msg)),
            msg,
        );
        verify_pss::<Sha512>(
            &recover(&sk.sign_variant(RsaVariant::Ps512, env.rng(), msg)),
            msg,
        );
    }

    #[test]
    fn test_rsa_3072_and_4096_sign_export_and_verify() {
        let mut env = TestEnv::default();
        let msg = b"FIDO2 / CTAP2 RSA-3072 & RSA-4096 Test";

        // 3072-bit (using precomputed seed directly for fast debug-mode test)
        let (s3, dp3, dq3) = PRECOMPUTED_SEEDS_3072[0];
        let mut exp3 = Vec::with_capacity(RS256_EXPORT_SIZE_WITH_PARAMS);
        exp3.extend_from_slice(&s3);
        exp3.extend_from_slice(&dp3.to_be_bytes());
        exp3.extend_from_slice(&dq3.to_be_bytes());
        exp3.extend_from_slice(&RS256_PUBLIC_EXPONENT_65539.to_be_bytes());
        exp3.extend_from_slice(&RSA_MODULUS_BITS_3072.to_be_bytes());
        let sk3 = Rs256SecretKey::import(&exp3).unwrap();
        assert_eq!(sk3.modulus_bits(), 3072);
        assert_eq!(sk3.public_exponent(), 65539);
        assert_eq!(sk3.export(), exp3);
        let (n3_bytes, e3_bytes) = sk3.public_key();
        assert_eq!(n3_bytes.len(), 384);
        assert_eq!(e3_bytes, [0x01, 0x00, 0x03]);
        let sig3 = sk3.sign_variant(RsaVariant::Rs384, env.rng(), msg);
        assert_eq!(sig3.len(), 384);
        let n3_params = MontyParams::new(Odd::new(U3072::from_be_slice(&n3_bytes)).unwrap());
        let em3 = MontyForm::new(&U3072::from_be_slice(&sig3), &n3_params)
            .pow(&U3072::from(65539u32))
            .retrieve()
            .to_be_bytes();
        let expected3 = encode_pkcs1v15(384, &DIGEST_INFO_PREFIX_SHA384, &Sha384::digest(msg));
        assert_eq!(em3.as_ref(), expected3.as_slice());

        // 4096-bit
        let (s4, dp4, dq4) = PRECOMPUTED_SEEDS_4096[0];
        let mut exp4 = Vec::with_capacity(RS256_EXPORT_SIZE_WITH_PARAMS);
        exp4.extend_from_slice(&s4);
        exp4.extend_from_slice(&dp4.to_be_bytes());
        exp4.extend_from_slice(&dq4.to_be_bytes());
        exp4.extend_from_slice(&RS256_PUBLIC_EXPONENT_65537.to_be_bytes());
        exp4.extend_from_slice(&RSA_MODULUS_BITS_4096.to_be_bytes());
        let sk4 = Rs256SecretKey::import(&exp4).unwrap();
        assert_eq!(sk4.modulus_bits(), 4096);
        assert_eq!(sk4.public_exponent(), 65537);
        assert_eq!(sk4.export(), exp4);
        let (n4_bytes, e4_bytes) = sk4.public_key();
        assert_eq!(n4_bytes.len(), 512);
        assert_eq!(e4_bytes, [0x01, 0x00, 0x01]);
        let sig4 = sk4.sign_variant(RsaVariant::Ps512, env.rng(), msg);
        assert_eq!(sig4.len(), 512);
        let n4_params = MontyParams::new(Odd::new(U4096::from_be_slice(&n4_bytes)).unwrap());
        let em4 = MontyForm::new(&U4096::from_be_slice(&sig4), &n4_params)
            .pow(&U4096::from(65537u32))
            .retrieve()
            .to_be_bytes();
        assert_eq!(em4.as_ref()[511], 0xbc);
        assert_eq!(em4.as_ref()[0] & 0x80, 0x00);
    }

    #[test]
    fn test_rsa_public_exponent_65539_roundtrip_and_verify() {
        let mut env = TestEnv::default();
        let sk = Rs256SecretKey::random_with_exponent(env.rng(), RS256_PUBLIC_EXPONENT_65539);
        let (n_bytes, e_bytes) = sk.public_key();
        assert_eq!(e_bytes.as_slice(), &[0x01, 0x00, 0x03]);
        assert_eq!(sk.public_exponent(), 65539);

        let exported = sk.export();
        assert_eq!(exported.len(), RS256_EXPORT_SIZE_WITH_EXP);
        let sk2 = Rs256SecretKey::import(&exported).unwrap();
        assert_eq!(sk, sk2);

        let n = U2048::from_be_slice(&n_bytes);
        let n_params = MontyParams::new(Odd::new(n).unwrap());
        let msg = b"FIDO2 / CTAP2 RSA e=65539 Test Message";

        for variant in [RsaVariant::Rs256, RsaVariant::Ps256] {
            let sig = sk2.sign_variant(variant, env.rng(), msg);
            let s = U2048::from_be_slice(&sig);
            let em = MontyForm::new(&s, &n_params)
                .pow(&U2048::from(65539u32))
                .retrieve()
                .to_be_bytes();
            if variant == RsaVariant::Rs256 {
                let expected = encode_pkcs1v15(
                    RS256_MODULUS_SIZE,
                    &DIGEST_INFO_PREFIX_SHA256,
                    &Sha256::digest(msg),
                );
                assert_eq!(em.as_ref(), expected.as_slice());
            } else {
                assert_eq!(em.as_ref()[RS256_MODULUS_SIZE - 1], 0xbc);
                assert_eq!(em.as_ref()[0] & 0x80, 0x00);
            }
        }
    }

    #[test]
    fn test_negative_test_rsa_exponents_3_17_and_65540() {
        let mut env = TestEnv::default();
        let msg = b"Negative test RSA exponent message";

        // Odd negative-test exponents 3 and 17 produce mathematically valid RSA signatures
        // and minimal 1-byte COSE public exponent encodings.
        for (exp, expected_bytes) in [
            (RS256_PUBLIC_EXPONENT_3, &[0x03u8][..]),
            (RS256_PUBLIC_EXPONENT_17, &[0x11u8][..]),
        ] {
            let sk = Rs256SecretKey::random_with_exponent(env.rng(), exp);
            let (n_bytes, e_bytes) = sk.public_key();
            assert_eq!(e_bytes.as_slice(), expected_bytes);
            assert_eq!(sk.public_exponent(), exp);

            let exported = sk.export();
            assert_eq!(exported.len(), RS256_EXPORT_SIZE_WITH_EXP);
            let sk2 = Rs256SecretKey::import(&exported).unwrap();
            assert_eq!(sk, sk2);

            let sig = sk2.sign_variant(RsaVariant::Rs256, env.rng(), msg);
            let n = U2048::from_be_slice(&n_bytes);
            let n_params = MontyParams::new(Odd::new(n).unwrap());
            let s = U2048::from_be_slice(&sig);
            let em = MontyForm::new(&s, &n_params)
                .pow(&U2048::from(exp))
                .retrieve()
                .to_be_bytes();
            let expected = encode_pkcs1v15(
                RS256_MODULUS_SIZE,
                &DIGEST_INFO_PREFIX_SHA256,
                &Sha256::digest(msg),
            );
            assert_eq!(em.as_ref(), expected.as_slice());
        }

        // Even negative-test exponent 65540 advertises [0x01, 0x00, 0x04] in COSE key and
        // completes keygen/export/import/signing cleanly without hanging or panicking.
        let sk_even = Rs256SecretKey::random_with_exponent(env.rng(), RS256_PUBLIC_EXPONENT_65540);
        let (_, e_even) = sk_even.public_key();
        assert_eq!(e_even.as_slice(), &[0x01, 0x00, 0x04]);
        assert_eq!(sk_even.public_exponent(), 65540);
        let sk_even2 = Rs256SecretKey::import(&sk_even.export()).unwrap();
        assert_eq!(sk_even, sk_even2);
        let sig_even = sk_even2.sign_variant(RsaVariant::Rs256, env.rng(), msg);
        assert_eq!(sig_even.len(), RS256_MODULUS_SIZE);
    }

    #[test]
    fn test_precomputed_seeds_deltas() {
        for (i, (seed, dp, dq)) in PRECOMPUTED_SEEDS_2048.iter().enumerate() {
            let (p, expected_dp) =
                rsa2048::find_prime(seed, b"rs256_p", RS256_PUBLIC_EXPONENT_65537).unwrap();
            let (q, expected_dq) =
                rsa2048::find_prime(seed, b"rs256_q", RS256_PUBLIC_EXPONENT_65537).unwrap();
            assert_eq!(
                (*dp, *dq),
                (expected_dp, expected_dq),
                "2048 seed {i} mismatch"
            );
            assert_ne!(
                rsa2048::div_rem_u32(&p.wrapping_sub(&U1024::ONE), RS256_PUBLIC_EXPONENT_65539).1,
                0
            );
            assert_ne!(
                rsa2048::div_rem_u32(&q.wrapping_sub(&U1024::ONE), RS256_PUBLIC_EXPONENT_65539).1,
                0
            );
        }
    }
}
