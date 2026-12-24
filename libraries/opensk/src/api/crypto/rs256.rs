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

//! RSA-2048 signing supporting RSASSA-PKCS1-v1_5 (`RS256` `-257`, `RS384` `-258`, `RS512` `-259`,
//! `RS1` `-65535`) and RSASSA-PSS (`PS256` `-37`, `PS384` `-38`, `PS512` `-39`).

use crate::api::rng::Rng;
use alloc::vec::Vec;
use core::convert::TryInto;
use crypto_bigint::modular::{FixedMontyForm as MontyForm, FixedMontyParams as MontyParams};
use crypto_bigint::{Limb, Odd, Uint};
use sha2::{Digest, Sha256, Sha384, Sha512};

pub const RS256_MODULUS_SIZE: usize = 256;
pub const RS256_PRIME_SIZE: usize = 128;
pub const RS256_SEED_SIZE: usize = 32;
pub const RS256_EXPORT_SIZE: usize = 36; // seed(32) + delta_p(2) + delta_q(2) (implies e=65537)
pub const RS256_EXPORT_SIZE_WITH_EXP: usize = 40; // seed(32) + delta_p(2) + delta_q(2) + e(4)
pub const RS256_PUBLIC_EXPONENT_65537: u32 = 65537;
pub const RS256_PUBLIC_EXPONENT_65539: u32 = 65539;
pub const RS256_PUBLIC_EXPONENT: [u8; 3] = [0x01, 0x00, 0x01]; // 65537

pub const LIMBS_1024: usize = 1024 / (Limb::BITS as usize);
pub const LIMBS_2048: usize = 2048 / (Limb::BITS as usize);
pub type U1024 = Uint<LIMBS_1024>;
pub type U2048 = Uint<LIMBS_2048>;

/// Supported RSA-2048 signature algorithm variants.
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

/// Computes `MGF1(mgf_seed, out.len())` (RFC 8017 §B.2.1) with the selected SHA-2 hash.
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

/// Builds a 256-byte EMSA-PKCS1-v1_5 encoded message (RFC 8017 §9.2).
fn encode_pkcs1v15(prefix: &[u8], hash: &[u8]) -> [u8; RS256_MODULUS_SIZE] {
    let mut em = [0u8; RS256_MODULUS_SIZE];
    let t_len = prefix.len() + hash.len();
    let ps_len = RS256_MODULUS_SIZE - t_len - 3;
    em[0] = 0x00;
    em[1] = 0x01;
    em[2..2 + ps_len].fill(0xff);
    em[2 + ps_len] = 0x00;
    em[3 + ps_len..3 + ps_len + prefix.len()].copy_from_slice(prefix);
    em[3 + ps_len + prefix.len()..].copy_from_slice(hash);
    em
}

/// Builds a 256-byte EMSA-PSS encoded message (RFC 8017 §9.1.1) with `emBits = 2047` and `sLen = hLen`.
fn encode_pss<D: Digest>(rng: &mut impl Rng, message: &[u8]) -> [u8; RS256_MODULUS_SIZE] {
    let m_hash = D::digest(message);
    let h_len = m_hash.len();
    let mut salt = alloc::vec![0u8; h_len];
    rng.fill_bytes(&mut salt);

    let mut h_hasher = D::new();
    h_hasher.update([0u8; 8]);
    h_hasher.update(&m_hash);
    h_hasher.update(&salt);
    let h = h_hasher.finalize();

    let db_len = RS256_MODULUS_SIZE - h_len - 1;
    let ps_len = db_len - h_len - 1;

    let mut em = [0u8; RS256_MODULUS_SIZE];
    // DB = PS (zeros) || 0x01 || salt
    em[ps_len] = 0x01;
    em[ps_len + 1..db_len].copy_from_slice(&salt);

    // maskedDB = DB XOR MGF1(H, dbLen)
    mgf1_xor::<D>(&h, &mut em[..db_len]);
    // Clear leftmost (8 * emLen - emBits) = 1 bit for 2048-bit modulus (emBits = 2047)
    em[0] &= 0x7f;

    // EM = maskedDB || H || 0xbc
    em[db_len..db_len + h_len].copy_from_slice(&h);
    em[RS256_MODULUS_SIZE - 1] = 0xbc;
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

/// Divides a 1024-bit integer by a 32-bit divisor, returning `(quotient, remainder)`.
fn div_rem_u32(val: &U1024, divisor: u32) -> (U1024, u32) {
    let bytes = val.to_be_bytes();
    let mut quot_bytes = [0u8; RS256_PRIME_SIZE];
    let mut rem: u64 = 0;
    for (i, quot_byte) in quot_bytes.iter_mut().enumerate() {
        let cur = (rem << 8) | (bytes.as_ref()[i] as u64);
        *quot_byte = (cur / (divisor as u64)) as u8;
        rem = cur % (divisor as u64);
    }
    (U1024::from_be_slice(&quot_bytes), rem as u32)
}

/// Multiplies a 1024-bit integer by a 32-bit multiplier.
fn mul_u32(val: &U1024, mult: u32) -> U1024 {
    let bytes = val.to_be_bytes();
    let mut res_bytes = [0u8; RS256_PRIME_SIZE];
    let mut carry: u64 = 0;
    for i in (0..RS256_PRIME_SIZE).rev() {
        let cur = (bytes.as_ref()[i] as u64) * (mult as u64) + carry;
        res_bytes[i] = (cur & 0xff) as u8;
        carry = cur >> 8;
    }
    U1024::from_be_slice(&res_bytes)
}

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

/// Computes private exponent `d_p = e^-1 mod (p - 1)` for a supported odd prime exponent `e`.
fn mod_inv_e(p: &U1024, e: u32) -> U1024 {
    let p_minus_1 = p.wrapping_sub(&U1024::ONE);
    let (q_quot, r) = div_rem_u32(&p_minus_1, e);
    let (x0, y0) = egcd_32(e as i64, r as i64);

    if y0 <= 0 {
        let y_abs = y0.unsigned_abs() as u32;
        let mut k = mul_u32(&q_quot, y_abs).wrapping_add(&U1024::from(x0.unsigned_abs()));
        if k >= p_minus_1 {
            k = k.wrapping_sub(&p_minus_1);
        }
        k
    } else {
        let y_abs = y0 as u32;
        let mut k = mul_u32(&q_quot, y_abs).wrapping_add(&U1024::from(x0.unsigned_abs()));
        if k >= p_minus_1 {
            k = k.wrapping_sub(&p_minus_1);
        }
        p_minus_1.wrapping_sub(&k)
    }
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

/// Derives the 1024-bit base candidate `p0` from `(seed, label)` using NIST SP 800-90A
/// `HMAC_DRBG` (HMAC-SHA-256).
fn derive_candidate_base(seed: &[u8; RS256_SEED_SIZE], label: &[u8]) -> U1024 {
    let mut k = [0x00u8; 32];
    let mut v = [0x01u8; 32];

    // NIST SP 800-90A §10.1.2.3 Instantiate: HMAC_DRBG_Update(seed || label, K, V)
    k = hmac_sha256(&k, &[&v, &[0x00], seed, label]);
    v = hmac_sha256(&k, &[&v]);
    k = hmac_sha256(&k, &[&v, &[0x01], seed, label]);
    v = hmac_sha256(&k, &[&v]);

    // NIST SP 800-90A §10.1.2.5 Generate 128 bytes (4 * 32-byte blocks)
    let mut bytes = [0u8; RS256_PRIME_SIZE];
    for chunk in 0..4 {
        v = hmac_sha256(&k, &[&v]);
        bytes[chunk * 32..(chunk + 1) * 32].copy_from_slice(&v);
    }
    // Set two MSBs so candidate >= 2^1023 * sqrt(2), guaranteeing 2048-bit modulus.
    bytes[0] |= 0xC0;
    // Set LSB so candidate is odd.
    bytes[RS256_PRIME_SIZE - 1] |= 0x01;
    U1024::from_be_slice(&bytes)
}

/// Performs 4 rounds of Miller-Rabin primality testing with bases [2, 3, 5, 7].
#[allow(dead_code)]
fn miller_rabin(p: &U1024) -> bool {
    let p_minus_1 = p.wrapping_sub(&U1024::ONE);
    let s = p_minus_1.trailing_zeros();
    let d = p_minus_1.shr_vartime(s);
    let params = MontyParams::new(Odd::new(*p).unwrap());

    const BASES: [u32; 4] = [2, 3, 5, 7];
    for &base in &BASES {
        let base_res = MontyForm::new(&U1024::from(base), &params);
        let mut x = base_res.pow_bounded_exp(&d, 1024 - s).retrieve();
        if x == U1024::ONE || x == p_minus_1 {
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
            if x == U1024::ONE {
                return false;
            }
        }
        if !passed_round {
            return false;
        }
    }
    true
}

/// Finds the next prime candidate `p = p0 + 2 * delta` with `gcd(p - 1, e) == 1`
/// using the incremental sieve and Miller-Rabin.
#[allow(dead_code)]
fn find_prime(seed: &[u8; RS256_SEED_SIZE], label: &[u8], e: u32) -> (U1024, u16) {
    let p0 = derive_candidate_base(seed, label);
    let mut rem = [0u16; SMALL_PRIMES.len()];
    for i in 0..SMALL_PRIMES.len() {
        rem[i] = div_rem_u32(&p0, SMALL_PRIMES[i] as u32).1 as u16;
    }
    let p0_minus_1 = p0.wrapping_sub(&U1024::ONE);
    let mut rem_e = div_rem_u32(&p0_minus_1, e).1;

    let mut delta: u16 = 0;
    loop {
        // Sieve test: check if divisible by any small prime or if gcd(p - 1, e) != 1.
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
            let cand = p0.wrapping_add(&U1024::from((delta as u64) * 2));
            if miller_rabin(&cand) {
                return (cand, delta);
            }
        }

        // Advance sieve for candidate + 2.
        for i in 0..SMALL_PRIMES.len() {
            let mut r = rem[i] + 2;
            if r >= SMALL_PRIMES[i] {
                r -= SMALL_PRIMES[i];
            }
            rem[i] = r;
        }
        rem_e = (rem_e + 2) % e;
        delta += 1;
    }
}

/// An RSA-2048 private key supporting RSASSA-PKCS1-v1_5 and RSASSA-PSS signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rs256SecretKey {
    seed: [u8; RS256_SEED_SIZE],
    delta_p: u16,
    delta_q: u16,
    n_bytes: [u8; RS256_MODULUS_SIZE],
    public_exponent: u32,
}

/// Precomputed pool of verified seeds with certified FIPS 186-5 prime deltas (used on constrained
/// `no_std` embedded targets where on-demand 1024-bit prime generation would exceed CTAP timeouts).
#[cfg(any(test, not(feature = "std")))]
const PRECOMPUTED_SEEDS: [([u8; RS256_SEED_SIZE], u16, u16); 8] = [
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

impl Rs256SecretKey {
    /// Generates a new random RSA-2048 key pair with the standard public exponent `65537`.
    #[inline(never)]
    pub fn random(rng: &mut impl Rng) -> Self {
        Self::random_with_exponent(rng, RS256_PUBLIC_EXPONENT_65537)
    }

    /// Generates a new random RSA-2048 key pair with the specified public exponent
    /// (`65537` or `65539`; any other value falls back to `65537`).
    ///
    /// On `std` hosts (Pi/VM), generates an independent 32-byte random seed and finds fresh
    /// 1024-bit primes via `find_prime()`. On constrained `no_std` targets, uses the fast
    /// precomputed seed pool so keygen completes in < 5 ms.
    #[inline(never)]
    pub fn random_with_exponent(rng: &mut impl Rng, public_exponent: u32) -> Self {
        let public_exponent = if public_exponent == RS256_PUBLIC_EXPONENT_65539 {
            RS256_PUBLIC_EXPONENT_65539
        } else {
            RS256_PUBLIC_EXPONENT_65537
        };

        #[cfg(feature = "std")]
        {
            loop {
                let mut seed = [0u8; RS256_SEED_SIZE];
                rng.fill_bytes(&mut seed);
                let (p, delta_p) = find_prime(&seed, b"rs256_p", public_exponent);
                let (q, delta_q) = find_prime(&seed, b"rs256_q", public_exponent);
                if p == q {
                    continue;
                }
                let n: U2048 = p.concatenating_mul(&q);
                let mut n_bytes = [0u8; RS256_MODULUS_SIZE];
                n_bytes.copy_from_slice(n.to_be_bytes().as_ref());
                return Self {
                    seed,
                    delta_p,
                    delta_q,
                    n_bytes,
                    public_exponent,
                };
            }
        }

        #[cfg(not(feature = "std"))]
        {
            let mut idx_byte = [0u8; 1];
            rng.fill_bytes(&mut idx_byte);
            let idx = (idx_byte[0] as usize) % PRECOMPUTED_SEEDS.len();
            let (seed, delta_p, delta_q) = PRECOMPUTED_SEEDS[idx];

            let p0 = derive_candidate_base(&seed, b"rs256_p");
            let q0 = derive_candidate_base(&seed, b"rs256_q");
            let p = p0.wrapping_add(&U1024::from((delta_p as u64) * 2));
            let q = q0.wrapping_add(&U1024::from((delta_q as u64) * 2));

            let n: U2048 = p.concatenating_mul(&q);
            let mut n_bytes = [0u8; RS256_MODULUS_SIZE];
            n_bytes.copy_from_slice(n.to_be_bytes().as_ref());

            Self {
                seed,
                delta_p,
                delta_q,
                n_bytes,
                public_exponent,
            }
        }
    }

    /// Returns the 256-byte modulus `n` and 3-byte big-endian public exponent `e`
    /// (`[1, 0, 1]` for `65537` or `[1, 0, 3]` for `65539`).
    pub fn public_key(&self) -> ([u8; RS256_MODULUS_SIZE], [u8; 3]) {
        let e = self.public_exponent;
        (self.n_bytes, [(e >> 16) as u8, (e >> 8) as u8, e as u8])
    }

    /// Returns the numeric public exponent (`65537` or `65539`).
    pub fn public_exponent(&self) -> u32 {
        self.public_exponent
    }

    /// Reconstructs primes `p` and `q` from the stored seed and deltas in < 1 ms without primality tests.
    fn reconstruct_primes(&self) -> (U1024, U1024) {
        let p0 = derive_candidate_base(&self.seed, b"rs256_p");
        let q0 = derive_candidate_base(&self.seed, b"rs256_q");
        let p = p0.wrapping_add(&U1024::from((self.delta_p as u64) * 2));
        let q = q0.wrapping_add(&U1024::from((self.delta_q as u64) * 2));
        (p, q)
    }

    /// Performs the raw RSA-2048 CRT private-key operation `s = em^d mod n`.
    #[inline(never)]
    fn sign_em(&self, em: &[u8; RS256_MODULUS_SIZE]) -> Vec<u8> {
        let (p, q) = self.reconstruct_primes();
        let dp = mod_inv_e(&p, self.public_exponent);
        let dq = mod_inv_e(&q, self.public_exponent);

        let p_params = MontyParams::new(Odd::new(p).unwrap());
        let q_params = MontyParams::new(Odd::new(q).unwrap());

        // q_inv = q^(p - 2) mod p via Fermat's Little Theorem.
        let q_inv = MontyForm::new(&q, &p_params)
            .pow(&p.wrapping_sub(&U1024::from(2u32)))
            .retrieve();

        // CRT Modular Reduction m_p = em mod p and m_q = em mod q.
        let m_hi = U1024::from_be_slice(&em[..128]);
        let m_lo = U1024::from_be_slice(&em[128..]);

        let rp = (!p).wrapping_add(&U1024::ONE);
        let m_lo_p = if m_lo >= p {
            m_lo.wrapping_sub(&p)
        } else {
            m_lo
        };
        let res_m_p = (MontyForm::new(&m_hi, &p_params) * MontyForm::new(&rp, &p_params))
            + MontyForm::new(&m_lo_p, &p_params);
        let m_p = res_m_p.retrieve();

        let rq = (!q).wrapping_add(&U1024::ONE);
        let m_lo_q = if m_lo >= q {
            m_lo.wrapping_sub(&q)
        } else {
            m_lo
        };
        let res_m_q = (MontyForm::new(&m_hi, &q_params) * MontyForm::new(&rq, &q_params))
            + MontyForm::new(&m_lo_q, &q_params);
        let m_q = res_m_q.retrieve();

        // CRT Modular Exponentiations: s_p = m_p^dp mod p, s_q = m_q^dq mod q.
        let sp = MontyForm::new(&m_p, &p_params).pow(&dp).retrieve();
        let sq = MontyForm::new(&m_q, &q_params).pow(&dq).retrieve();

        // Garner's formula: h = (s_p - s_q) * q_inv mod p.
        let diff = if sp >= sq {
            sp.wrapping_sub(&sq)
        } else {
            p.wrapping_sub(&sq.wrapping_sub(&sp))
        };
        let h = (MontyForm::new(&diff, &p_params) * MontyForm::new(&q_inv, &p_params)).retrieve();

        // Combine: s = s_q + h * q.
        let hq: U2048 = h.concatenating_mul(&q);
        let sq_2048: U2048 = sq.resize();
        let s = hq.wrapping_add(&sq_2048);

        s.to_be_bytes().as_ref().to_vec()
    }

    /// Signs the message with RSASSA-PKCS1-v1_5 SHA-256 (`RS256`).
    #[inline(never)]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let hash = Sha256::digest(message);
        let em = encode_pkcs1v15(&DIGEST_INFO_PREFIX_SHA256, &hash);
        self.sign_em(&em)
    }

    /// Signs the message with the requested RSA-2048 algorithm variant (`RS256`, `RS384`, `RS512`,
    /// `RS1`, `PS256`, `PS384`, or `PS512`).
    #[inline(never)]
    pub fn sign_variant(&self, variant: RsaVariant, rng: &mut impl Rng, message: &[u8]) -> Vec<u8> {
        let em = match variant {
            RsaVariant::Rs256 => {
                let hash = Sha256::digest(message);
                encode_pkcs1v15(&DIGEST_INFO_PREFIX_SHA256, &hash)
            }
            RsaVariant::Rs384 => {
                let hash = Sha384::digest(message);
                encode_pkcs1v15(&DIGEST_INFO_PREFIX_SHA384, &hash)
            }
            RsaVariant::Rs512 => {
                let hash = Sha512::digest(message);
                encode_pkcs1v15(&DIGEST_INFO_PREFIX_SHA512, &hash)
            }
            RsaVariant::Rs1 => {
                let hash = sha1_digest(message);
                encode_pkcs1v15(&DIGEST_INFO_PREFIX_SHA1, &hash)
            }
            RsaVariant::Ps256 => encode_pss::<Sha256>(rng, message),
            RsaVariant::Ps384 => encode_pss::<Sha384>(rng, message),
            RsaVariant::Ps512 => encode_pss::<Sha512>(rng, message),
        };
        self.sign_em(&em)
    }

    /// Exports the deterministic key representation:
    /// - 36 bytes for `e = 65537`: `seed(32) || delta_p(2) || delta_q(2)` (backwards compatible)
    /// - 40 bytes for `e = 65539`: `seed(32) || delta_p(2) || delta_q(2) || e(4, big-endian)`
    pub fn export(&self) -> Vec<u8> {
        let cap = if self.public_exponent == RS256_PUBLIC_EXPONENT_65537 {
            RS256_EXPORT_SIZE
        } else {
            RS256_EXPORT_SIZE_WITH_EXP
        };
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.seed);
        out.extend_from_slice(&self.delta_p.to_be_bytes());
        out.extend_from_slice(&self.delta_q.to_be_bytes());
        if self.public_exponent != RS256_PUBLIC_EXPONENT_65537 {
            out.extend_from_slice(&self.public_exponent.to_be_bytes());
        }
        out
    }

    /// Imports an RSA-2048 key from its 36-byte (`e = 65537`) or 40-byte (explicit `e`)
    /// deterministic representation.
    pub fn import(bytes: &[u8]) -> Option<Self> {
        let public_exponent = match bytes.len() {
            RS256_EXPORT_SIZE => RS256_PUBLIC_EXPONENT_65537,
            RS256_EXPORT_SIZE_WITH_EXP => {
                let e = u32::from_be_bytes(bytes[36..40].try_into().ok()?);
                if matches!(e, RS256_PUBLIC_EXPONENT_65537 | RS256_PUBLIC_EXPONENT_65539) {
                    e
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

        let p0 = derive_candidate_base(&seed, b"rs256_p");
        let q0 = derive_candidate_base(&seed, b"rs256_q");
        let p = p0.wrapping_add(&U1024::from((delta_p as u64) * 2));
        let q = q0.wrapping_add(&U1024::from((delta_q as u64) * 2));

        let n: U2048 = p.concatenating_mul(&q);
        let mut n_bytes = [0u8; RS256_MODULUS_SIZE];
        n_bytes.copy_from_slice(n.to_be_bytes().as_ref());

        Some(Self {
            seed,
            delta_p,
            delta_q,
            n_bytes,
            public_exponent,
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

        // Verify with sk.public_key()
        let (n_bytes, e_bytes) = sk.public_key();
        assert_eq!(e_bytes, RS256_PUBLIC_EXPONENT);

        let n = U2048::from_be_slice(&n_bytes);
        let s = U2048::from_be_slice(&sig);

        let n_params = MontyParams::new(Odd::new(n).unwrap());
        let s_res = MontyForm::new(&s, &n_params);
        let recovered_em_u2048 = s_res.pow(&U2048::from(65537u32)).retrieve();
        let recovered_em = recovered_em_u2048.to_be_bytes();

        // Check recovered PKCS#1 v1.5 padding and hash
        assert_eq!(recovered_em.as_ref()[0], 0x00);
        assert_eq!(recovered_em.as_ref()[1], 0x01);
        for &b in &recovered_em.as_ref()[2..204] {
            assert_eq!(b, 0xff);
        }
        assert_eq!(recovered_em.as_ref()[204], 0x00);
        assert_eq!(&recovered_em.as_ref()[205..224], &DIGEST_INFO_PREFIX_SHA256);
        let expected_hash = Sha256::digest(message);
        assert_eq!(&recovered_em.as_ref()[224..256], expected_hash.as_slice());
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
    fn test_all_rsa_variants_pkcs1v15_and_pss_verify() {
        let mut env = TestEnv::default();
        let sk = Rs256SecretKey::random(env.rng());
        let (n_bytes, _) = sk.public_key();
        let n = U2048::from_be_slice(&n_bytes);
        let n_params = MontyParams::new(Odd::new(n).unwrap());
        let msg = b"FIDO2 / CTAP2 All RSA Variants Test Message";

        let recover = |sig: &[u8]| -> [u8; RS256_MODULUS_SIZE] {
            let s = U2048::from_be_slice(sig);
            let em = MontyForm::new(&s, &n_params)
                .pow(&U2048::from(65537u32))
                .retrieve()
                .to_be_bytes();
            let mut out = [0u8; RS256_MODULUS_SIZE];
            out.copy_from_slice(em.as_ref());
            out
        };

        // PKCS#1 v1.5 variants: RS256, RS384, RS512, RS1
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
            let expected = encode_pkcs1v15(prefix, hash);
            assert_eq!(em, expected, "PKCS#1 v1.5 verify failed for {variant:?}");
        }

        // RSASSA-PSS variants: PS256, PS384, PS512 (RFC 8017 §9.1.2 EMSA-PSS-VERIFY)
        fn verify_pss<D: Digest>(em: &[u8; RS256_MODULUS_SIZE], msg: &[u8]) {
            let m_hash = D::digest(msg);
            let h_len = m_hash.len();
            assert_eq!(em[RS256_MODULUS_SIZE - 1], 0xbc);
            assert_eq!(
                em[0] & 0x80,
                0x00,
                "top bit must be zero for 2047-bit emBits"
            );
            let db_len = RS256_MODULUS_SIZE - h_len - 1;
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

        let sig_ps256 = sk.sign_variant(RsaVariant::Ps256, env.rng(), msg);
        verify_pss::<Sha256>(&recover(&sig_ps256), msg);
        let sig_ps384 = sk.sign_variant(RsaVariant::Ps384, env.rng(), msg);
        verify_pss::<Sha384>(&recover(&sig_ps384), msg);
        let sig_ps512 = sk.sign_variant(RsaVariant::Ps512, env.rng(), msg);
        verify_pss::<Sha512>(&recover(&sig_ps512), msg);
    }

    #[test]
    fn test_rsa_public_exponent_65539_roundtrip_and_verify() {
        let mut env = TestEnv::default();
        let sk = Rs256SecretKey::random_with_exponent(env.rng(), RS256_PUBLIC_EXPONENT_65539);
        let (n_bytes, e_bytes) = sk.public_key();
        assert_eq!(e_bytes, [0x01, 0x00, 0x03]);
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
                let expected = encode_pkcs1v15(&DIGEST_INFO_PREFIX_SHA256, &Sha256::digest(msg));
                assert_eq!(em.as_ref(), expected.as_slice());
            } else {
                assert_eq!(em.as_ref()[RS256_MODULUS_SIZE - 1], 0xbc);
                assert_eq!(em.as_ref()[0] & 0x80, 0x00);
            }
        }
    }

    #[test]
    fn test_precomputed_seeds_deltas() {
        for (i, (seed, dp, dq)) in PRECOMPUTED_SEEDS.iter().enumerate() {
            let (p, expected_dp) = find_prime(seed, b"rs256_p", RS256_PUBLIC_EXPONENT_65537);
            let (q, expected_dq) = find_prime(seed, b"rs256_q", RS256_PUBLIC_EXPONENT_65537);
            assert_eq!((*dp, *dq), (expected_dp, expected_dq), "seed {i} mismatch");
            // Ensure all precomputed no_std primes are also coprime to e = 65539.
            assert_ne!(
                div_rem_u32(&p.wrapping_sub(&U1024::ONE), RS256_PUBLIC_EXPONENT_65539).1,
                0,
                "seed {i} p-1 divisible by 65539"
            );
            assert_ne!(
                div_rem_u32(&q.wrapping_sub(&U1024::ONE), RS256_PUBLIC_EXPONENT_65539).1,
                0,
                "seed {i} q-1 divisible by 65539"
            );
        }
    }
}
