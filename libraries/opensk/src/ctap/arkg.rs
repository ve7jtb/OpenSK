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

//! Asynchronous Remote Key Generation (`ARKG-P256`, `ARKG-P384`, `ARKG-P521`)
//! per `draft-bradleylundberg-cfrg-arkg-11`.

use crate::api::crypto::ec_signing::{EcPublicKey as _, EcSecretKey as _, EcSignature as _};
use crate::api::crypto::ecdh::{PublicKey as _, SecretKey as _, SharedSecret as _};
#[cfg(feature = "es384")]
use crate::api::crypto::es384::{ES384_FIELD_SIZE, Es384SecretKey};
#[cfg(feature = "es512")]
use crate::api::crypto::es512::{ES512_FIELD_SIZE, ES512_HASH_SIZE, Es512SecretKey};
use crate::api::crypto::hkdf256::Hkdf256 as _;
use crate::api::crypto::hmac256::Hmac256 as _;
use crate::api::crypto::sha256::Sha256;
use crate::api::crypto::{EC_FIELD_SIZE, HASH_SIZE, TRUNCATED_HMAC_SIZE};
use crate::env::{EcdhPk, EcdhSk, EcdsaSk, Env, Hkdf, Hmac, Sha};
use alloc::vec::Vec;
use arrayref::array_ref;
use sk_cbor as cbor;
use sk_cbor::cbor_map;
use zeroize::Zeroize;

/// COSE key type `kty` for `ARKG-pub` (`draft-bradleylundberg-cfrg-arkg-11` § 8.1).
pub const COSE_KTY_ARKG_PUB: i64 = -65537;

/// COSE algorithm identifier for `ARKG-P256` (`draft-bradleylundberg-cfrg-arkg-11` § 8.3).
pub const COSE_ALG_ARKG_P256: i64 = -65700;

/// COSE algorithm identifier for `ARKG-P384` (`draft-bradleylundberg-cfrg-arkg-11` § 8.3).
pub const COSE_ALG_ARKG_P384: i64 = -65701;

/// COSE algorithm identifier for `ARKG-P521` (`draft-bradleylundberg-cfrg-arkg-11` § 8.3).
pub const COSE_ALG_ARKG_P521: i64 = -65702;

/// COSE algorithm identifier for `ESP256-split-ARKG` (`draft-bradleylundberg-cfrg-arkg-11` § 8.3).
pub const COSE_ALG_ESP256_SPLIT_ARKG: i64 = -65539;

/// COSE algorithm identifier for `ESP384-split-ARKG` (`draft-bradleylundberg-cfrg-arkg` & `draft-ietf-cose-split-signing-algs-02`).
pub const COSE_ALG_ESP384_SPLIT_ARKG: i64 = -65540;

/// COSE algorithm identifier for `ESP512-split-ARKG` (`draft-bradleylundberg-cfrg-arkg` & `draft-ietf-cose-split-signing-algs-02`).
pub const COSE_ALG_ESP512_SPLIT_ARKG: i64 = -65541;

/// COSE algorithm identifier for `ESP256` (RFC 9864).
pub const COSE_ALG_ESP256: i64 = -9;

/// COSE algorithm identifier for `ESP384` (RFC 9864).
pub const COSE_ALG_ESP384: i64 = -51;

/// COSE algorithm identifier for `ESP512` (RFC 9864).
pub const COSE_ALG_ESP512: i64 = -52;

/// COSE algorithm identifier for `ES256` (RFC 9053).
pub const COSE_ALG_ES256: i64 = -7;

/// COSE algorithm identifier for `ES384` (RFC 9053).
pub const COSE_ALG_ES384: i64 = -35;

/// COSE algorithm identifier for `ES512` (RFC 9053).
pub const COSE_ALG_ES512: i64 = -36;

/// COSE algorithm identifier for `ECDH-ES + HKDF-256` (RFC 9053).
pub const COSE_ALG_ECDH_ES_HKDF_256: i64 = -25;

/// Maximum length in bytes of the `ctx` parameter in `ARKG-Derive-Private-Key` (§ 2.5).
pub const MAX_ARKG_CTX_LEN: usize = 64;

/// Expected byte length of an `ARKG-P256` key handle `kh` (16-byte MAC + 65-byte uncompressed point).
pub const ARKG_P256_KH_LEN: usize = TRUNCATED_HMAC_SIZE + 1 + 2 * EC_FIELD_SIZE;

/// Expected byte length of an `ARKG-P384` key handle `kh` (16-byte MAC + 97-byte uncompressed point).
#[cfg(feature = "es384")]
pub const ARKG_P384_KH_LEN: usize = TRUNCATED_HMAC_SIZE + 1 + 2 * ES384_FIELD_SIZE;

/// Expected byte length of an `ARKG-P521` key handle `kh` (16-byte MAC + 133-byte uncompressed point).
#[cfg(feature = "es512")]
pub const ARKG_P521_KH_LEN: usize = TRUNCATED_HMAC_SIZE + 1 + 2 * ES512_FIELD_SIZE;

// Domain separation tags for ARKG-P256.
const DST_BL_SK: &[u8] = b"ARKG-BL-EC-KG.ARKG-P256";
const DST_KEM_SK: &[u8] = b"ARKG-KEM-ECDH-KG.ARKG-ECDH.ARKG-P256";
const PREFIX_CTX_BL: &[u8] = b"ARKG-Derive-Key-BL.";
const PREFIX_CTX_KEM: &[u8] = b"ARKG-Derive-Key-KEM.";
const PREFIX_INFO_MK: &[u8] = b"ARKG-KEM-HMAC-mac.ARKG-ECDH.ARKG-P256";
const PREFIX_INFO_K: &[u8] = b"ARKG-KEM-HMAC-shared.ARKG-ECDH.ARKG-P256";
const PREFIX_DST_TAU: &[u8] = b"ARKG-BL-EC.ARKG-P256";

/// NIST P-256 subgroup order `N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551`
/// in little-endian 64-bit limbs.
const P256_ORDER_N: [u64; 4] = [
    0xf3b9cac2fc632551,
    0xbce6faada7179e84,
    0xffffffffffffffff,
    0xffffffff00000000,
];

/// Returns `true` if `a >= b` (both in little-endian 4-limb representation).
#[inline]
fn limbs_gte(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

/// Subtracts `b` from `a` in place (`a -= b`), returning borrow.
#[inline]
fn limbs_sub_assign(a: &mut [u64; 4], b: &[u64; 4]) -> u64 {
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = (b1 as u64) + (b2 as u64);
    }
    borrow
}

/// Converts a 32-byte big-endian integer into 4 little-endian `u64` limbs.
fn bytes32_to_limbs(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(*array_ref![bytes, 24, 8]),
        u64::from_be_bytes(*array_ref![bytes, 16, 8]),
        u64::from_be_bytes(*array_ref![bytes, 8, 8]),
        u64::from_be_bytes(*array_ref![bytes, 0, 8]),
    ]
}

/// Converts 4 little-endian `u64` limbs into a 32-byte big-endian integer.
fn limbs_to_bytes32(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

/// Reduces a 48-byte big-endian integer modulo the P-256 curve order `N`.
pub fn reduce_48_mod_n(tv: &[u8; 48]) -> [u8; 32] {
    let mut acc = bytes32_to_limbs(array_ref![tv, 0, 32]);
    if limbs_gte(&acc, &P256_ORDER_N) {
        limbs_sub_assign(&mut acc, &P256_ORDER_N);
    }
    for &byte in &tv[32..48] {
        for bit_idx in (0..8).rev() {
            let bit = ((byte >> bit_idx) & 1) as u64;
            let carry = acc[3] >> 63;
            acc[3] = (acc[3] << 1) | (acc[2] >> 63);
            acc[2] = (acc[2] << 1) | (acc[1] >> 63);
            acc[1] = (acc[1] << 1) | (acc[0] >> 63);
            acc[0] = (acc[0] << 1) | bit;
            if carry != 0 || limbs_gte(&acc, &P256_ORDER_N) {
                limbs_sub_assign(&mut acc, &P256_ORDER_N);
            }
        }
    }
    limbs_to_bytes32(&acc)
}

/// Computes `(a + b) mod N` for two 32-byte big-endian scalars `a, b < N`.
/// Returns `None` if the result is zero.
pub fn scalar_add_mod_n(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut acc = bytes32_to_limbs(a);
    let rhs = bytes32_to_limbs(b);
    if limbs_gte(&acc, &P256_ORDER_N) {
        limbs_sub_assign(&mut acc, &P256_ORDER_N);
    }
    let mut carry = 0u64;
    for i in 0..4 {
        let (s1, c1) = acc[i].overflowing_add(rhs[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        acc[i] = s2;
        carry = (c1 as u64) + (c2 as u64);
    }
    if carry != 0 || limbs_gte(&acc, &P256_ORDER_N) {
        limbs_sub_assign(&mut acc, &P256_ORDER_N);
    }
    if acc == [0u64; 4] {
        None
    } else {
        Some(limbs_to_bytes32(&acc))
    }
}

/// RFC 9380 § 5.3.1 `expand_message_xmd` instantiated with SHA-256 (`b_in_bytes = 32`,
/// `s_in_bytes = 64`) and output length `len_in_bytes = 48` (`ell = 2`).
///
/// Requires `dst.len() <= 255`.
pub fn expand_message_xmd_48<S: Sha256>(msg: &[u8], dst: &[u8]) -> [u8; 48] {
    assert!(dst.len() <= 255);
    let dst_len_byte = [dst.len() as u8];
    let z_pad = [0u8; 64];
    // l_i_b_str = I2OSP(48, 2) = [0x00, 0x30], followed by I2OSP(0, 1) = [0x00].
    let l_i_b_str_and_zero = [0x00u8, 0x30u8, 0x00u8];

    // b_0 = H(Z_pad || msg || l_i_b_str || I2OSP(0, 1) || DST_prime)
    let mut b_0 = [0u8; HASH_SIZE];
    {
        let mut hasher = S::new();
        hasher.update(&z_pad);
        hasher.update(msg);
        hasher.update(&l_i_b_str_and_zero);
        hasher.update(dst);
        hasher.update(&dst_len_byte);
        hasher.finalize(&mut b_0);
    }

    // b_1 = H(b_0 || I2OSP(1, 1) || DST_prime)
    let mut b_1 = [0u8; HASH_SIZE];
    {
        let mut hasher = S::new();
        hasher.update(&b_0);
        hasher.update(&[0x01u8]);
        hasher.update(dst);
        hasher.update(&dst_len_byte);
        hasher.finalize(&mut b_1);
    }

    // b_2 = H((b_0 XOR b_1) || I2OSP(2, 1) || DST_prime)
    let mut b_0_xor_b_1 = [0u8; HASH_SIZE];
    for i in 0..HASH_SIZE {
        b_0_xor_b_1[i] = b_0[i] ^ b_1[i];
    }
    let mut b_2 = [0u8; HASH_SIZE];
    {
        let mut hasher = S::new();
        hasher.update(&b_0_xor_b_1);
        hasher.update(&[0x02u8]);
        hasher.update(dst);
        hasher.update(&dst_len_byte);
        hasher.finalize(&mut b_2);
    }

    let mut out = [0u8; 48];
    out[0..32].copy_from_slice(&b_1);
    out[32..48].copy_from_slice(&b_2[0..16]);
    b_0.zeroize();
    b_1.zeroize();
    b_0_xor_b_1.zeroize();
    b_2.zeroize();
    out
}

/// RFC 9380 § 5.2 `hash_to_field(msg, 1)` into `GF(N)` for `P256_XMD:SHA-256_SSWU_RO_`.
pub fn hash_to_field<S: Sha256>(msg: &[u8], dst: &[u8]) -> [u8; 32] {
    let mut tv = expand_message_xmd_48::<S>(msg, dst);
    let scalar = reduce_48_mod_n(&tv);
    tv.zeroize();
    scalar
}

/// An `ARKG-P256` key seed pair `(pk, sk)` where `pk = (pk_bl, pk_kem)` and `sk = (sk_bl, sk_kem)`.
#[derive(Clone, Zeroize)]
pub struct ArkgSeed {
    pub sk_bl: [u8; 32],
    pub sk_kem: [u8; 32],
    pub pk_bl_x: [u8; 32],
    pub pk_bl_y: [u8; 32],
    pub pk_kem_x: [u8; 32],
    pub pk_kem_y: [u8; 32],
}

impl Drop for ArkgSeed {
    fn drop(&mut self) {
        self.sk_bl.zeroize();
        self.sk_kem.zeroize();
    }
}

impl ArkgSeed {
    /// Derives an `ARKG-P256` seed from `(ikm_bl, ikm_kem)` per `ARKG-Derive-Seed` (§ 2.2, § 4.1).
    pub fn derive<E: Env>(ikm_bl: &[u8], ikm_kem: &[u8]) -> Option<Self> {
        let sk_bl = hash_to_field::<Sha<E>>(ikm_bl, DST_BL_SK);
        let bl_secret = EcdsaSk::<E>::import(&sk_bl)?;
        let bl_public = bl_secret.public_key();
        let mut pk_bl_x = [0u8; EC_FIELD_SIZE];
        let mut pk_bl_y = [0u8; EC_FIELD_SIZE];
        bl_public.to_coordinates(&mut pk_bl_x, &mut pk_bl_y);

        let sk_kem = hash_to_field::<Sha<E>>(ikm_kem, DST_KEM_SK);
        let kem_secret = EcdhSk::<E>::from_bytes(&sk_kem)?;
        let kem_public = kem_secret.public_key();
        let mut pk_kem_x = [0u8; EC_FIELD_SIZE];
        let mut pk_kem_y = [0u8; EC_FIELD_SIZE];
        kem_public.to_coordinates(&mut pk_kem_x, &mut pk_kem_y);

        Some(Self {
            sk_bl,
            sk_kem,
            pk_bl_x,
            pk_bl_y,
            pk_kem_x,
            pk_kem_y,
        })
    }

    /// Encodes the `ARKG-pub` public seed as a `COSE_Key` CBOR map (§ 5.1):
    /// ```cddl
    /// {
    ///   1: -65537,  ; kty: ARKG-pub
    ///   3: -65700,  ; alg: ARKG-P256
    ///   -1: { 1: 2, 3: -7, -1: 1, -2: pk_bl_x, -3: pk_bl_y },   ; pk_bl
    ///   -2: { 1: 2, 3: -25, -1: 1, -2: pk_kem_x, -3: pk_kem_y }, ; pk_kem
    ///   -3: -9,     ; dkalg: ESP256
    /// }
    /// ```
    pub fn to_cose_key_cbor(&self) -> cbor::Value {
        let pk_bl = cbor_map! {
            1 => 2,
            3 => COSE_ALG_ES256,
            -1 => 1,
            -2 => self.pk_bl_x.to_vec(),
            -3 => self.pk_bl_y.to_vec(),
        };
        let pk_kem = cbor_map! {
            1 => 2,
            3 => COSE_ALG_ECDH_ES_HKDF_256,
            -1 => 1,
            -2 => self.pk_kem_x.to_vec(),
            -3 => self.pk_kem_y.to_vec(),
        };
        cbor_map! {
            1 => COSE_KTY_ARKG_PUB,
            3 => COSE_ALG_ARKG_P256,
            -1 => pk_bl,
            -2 => pk_kem,
            -3 => COSE_ALG_ESP256,
        }
    }
}

/// Derives the blinded P-256 private scalar `sk'` using `ARKG-Derive-Private-Key` (§ 2.4, § 4.1).
///
/// Returns `None` if `ctx.len() > 64`, `kh` is malformed, the KEM point is invalid,
/// the 128-bit HMAC tag fails verification, or `sk_bl + tau == 0 (mod N)`.
pub fn derive_private_key<E: Env>(
    sk_bl: &[u8; 32],
    sk_kem: &[u8; 32],
    kh: &[u8],
    ctx: &[u8],
) -> Option<[u8; 32]> {
    if ctx.len() > MAX_ARKG_CTX_LEN || kh.len() != ARKG_P256_KH_LEN {
        return None;
    }
    let t = array_ref![kh, 0, TRUNCATED_HMAC_SIZE];
    let c_prime = &kh[TRUNCATED_HMAC_SIZE..];
    if c_prime[0] != 0x04 {
        return None;
    }
    let x_prime = array_ref![c_prime, 1, EC_FIELD_SIZE];
    let y_prime = array_ref![c_prime, 1 + EC_FIELD_SIZE, EC_FIELD_SIZE];

    let pk_prime = EcdhPk::<E>::from_coordinates(x_prime, y_prime)?;
    let kem_secret = EcdhSk::<E>::from_bytes(sk_kem)?;
    let shared = kem_secret.diffie_hellman(&pk_prime);
    let mut k_prime = [0u8; EC_FIELD_SIZE];
    shared.raw_secret_bytes(&mut k_prime);

    // ctx' = I2OSP(LEN(ctx), 1) || ctx
    // info_mk = "ARKG-KEM-HMAC-mac.ARKG-ECDH.ARKG-P256" || "ARKG-Derive-Key-KEM." || ctx'
    let mut info_mk =
        Vec::with_capacity(PREFIX_INFO_MK.len() + PREFIX_CTX_KEM.len() + 1 + ctx.len());
    info_mk.extend_from_slice(PREFIX_INFO_MK);
    info_mk.extend_from_slice(PREFIX_CTX_KEM);
    info_mk.push(ctx.len() as u8);
    info_mk.extend_from_slice(ctx);

    let mut mk = [0u8; HASH_SIZE];
    Hkdf::<E>::hkdf_empty_salt_256(&k_prime, &info_mk, &mut mk);

    if !Hmac::<E>::verify_truncated_left(&mk, c_prime, t) {
        k_prime.zeroize();
        mk.zeroize();
        return None;
    }
    mk.zeroize();

    // info_k = "ARKG-KEM-HMAC-shared.ARKG-ECDH.ARKG-P256" || "ARKG-Derive-Key-KEM." || ctx'
    let mut info_k = Vec::with_capacity(PREFIX_INFO_K.len() + PREFIX_CTX_KEM.len() + 1 + ctx.len());
    info_k.extend_from_slice(PREFIX_INFO_K);
    info_k.extend_from_slice(PREFIX_CTX_KEM);
    info_k.push(ctx.len() as u8);
    info_k.extend_from_slice(ctx);

    let mut ikm_tau = [0u8; HASH_SIZE];
    Hkdf::<E>::hkdf_empty_salt_256(&k_prime, &info_k, &mut ikm_tau);
    k_prime.zeroize();

    // DST_tau = "ARKG-BL-EC.ARKG-P256" || "ARKG-Derive-Key-BL." || ctx'
    let mut dst_tau =
        Vec::with_capacity(PREFIX_DST_TAU.len() + PREFIX_CTX_BL.len() + 1 + ctx.len());
    dst_tau.extend_from_slice(PREFIX_DST_TAU);
    dst_tau.extend_from_slice(PREFIX_CTX_BL);
    dst_tau.push(ctx.len() as u8);
    dst_tau.extend_from_slice(ctx);

    let mut tau = hash_to_field::<Sha<E>>(&ikm_tau, &dst_tau);
    ikm_tau.zeroize();

    let sk_prime = scalar_add_mod_n(sk_bl, &tau);
    tau.zeroize();
    sk_prime
}

/// Derives the blinded P-256 private key via `ARKG-Derive-Private-Key` and signs a 32-byte
/// pre-hashed `tbs` digest (`ESP256-split-ARKG`), returning the ASN.1 DER-encoded ECDSA signature.
pub fn derive_and_sign_prehash<E: Env>(
    sk_bl: &[u8; 32],
    sk_kem: &[u8; 32],
    kh: &[u8],
    ctx: &[u8],
    tbs_digest: &[u8; 32],
) -> Option<Vec<u8>> {
    let mut sk_prime = derive_private_key::<E>(sk_bl, sk_kem, kh, ctx)?;
    let signing_key = EcdsaSk::<E>::import(&sk_prime);
    sk_prime.zeroize();
    let signing_key = signing_key?;
    Some(signing_key.sign_prehash(tbs_digest).to_der())
}

// ============================================================================
// ARKG-P384 (`draft-bradleylundberg-cfrg-arkg-11` § 4.2, `secp384r1`, SHA-384)
// ============================================================================

#[cfg(feature = "es384")]
const DST_BL_SK_P384: &[u8] = b"ARKG-BL-EC-KG.ARKG-P384";
#[cfg(feature = "es384")]
const DST_KEM_SK_P384: &[u8] = b"ARKG-KEM-ECDH-KG.ARKG-ECDH.ARKG-P384";
#[cfg(feature = "es384")]
const PREFIX_INFO_MK_P384: &[u8] = b"ARKG-KEM-HMAC-mac.ARKG-ECDH.ARKG-P384";
#[cfg(feature = "es384")]
const PREFIX_INFO_K_P384: &[u8] = b"ARKG-KEM-HMAC-shared.ARKG-ECDH.ARKG-P384";
#[cfg(feature = "es384")]
const PREFIX_DST_TAU_P384: &[u8] = b"ARKG-BL-EC.ARKG-P384";

/// NIST P-384 subgroup order `N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973`
/// in little-endian 64-bit limbs.
#[cfg(feature = "es384")]
const P384_ORDER_N: [u64; 6] = [
    0xecec196accc52973,
    0x581a0db248b0a77a,
    0xc7634d81f4372ddf,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];

#[cfg(feature = "es384")]
#[inline]
fn limbs6_gte(a: &[u64; 6], b: &[u64; 6]) -> bool {
    for i in (0..6).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[cfg(feature = "es384")]
#[inline]
fn limbs6_sub_assign(a: &mut [u64; 6], b: &[u64; 6]) -> u64 {
    let mut borrow = 0u64;
    for i in 0..6 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = (b1 as u64) + (b2 as u64);
    }
    borrow
}

#[cfg(feature = "es384")]
fn bytes48_to_limbs(bytes: &[u8; 48]) -> [u64; 6] {
    [
        u64::from_be_bytes(*array_ref![bytes, 40, 8]),
        u64::from_be_bytes(*array_ref![bytes, 32, 8]),
        u64::from_be_bytes(*array_ref![bytes, 24, 8]),
        u64::from_be_bytes(*array_ref![bytes, 16, 8]),
        u64::from_be_bytes(*array_ref![bytes, 8, 8]),
        u64::from_be_bytes(*array_ref![bytes, 0, 8]),
    ]
}

#[cfg(feature = "es384")]
fn limbs_to_bytes48(limbs: &[u64; 6]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0..8].copy_from_slice(&limbs[5].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[4].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[3].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[2].to_be_bytes());
    out[32..40].copy_from_slice(&limbs[1].to_be_bytes());
    out[40..48].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

/// Reduces a 72-byte big-endian integer modulo the P-384 curve order `N`.
#[cfg(feature = "es384")]
pub fn reduce_72_mod_p384_n(tv: &[u8; 72]) -> [u8; 48] {
    let mut acc = bytes48_to_limbs(array_ref![tv, 0, 48]);
    if limbs6_gte(&acc, &P384_ORDER_N) {
        limbs6_sub_assign(&mut acc, &P384_ORDER_N);
    }
    for &byte in &tv[48..72] {
        for bit_idx in (0..8).rev() {
            let bit = ((byte >> bit_idx) & 1) as u64;
            let carry = acc[5] >> 63;
            acc[5] = (acc[5] << 1) | (acc[4] >> 63);
            acc[4] = (acc[4] << 1) | (acc[3] >> 63);
            acc[3] = (acc[3] << 1) | (acc[2] >> 63);
            acc[2] = (acc[2] << 1) | (acc[1] >> 63);
            acc[1] = (acc[1] << 1) | (acc[0] >> 63);
            acc[0] = (acc[0] << 1) | bit;
            if carry != 0 || limbs6_gte(&acc, &P384_ORDER_N) {
                limbs6_sub_assign(&mut acc, &P384_ORDER_N);
            }
        }
    }
    limbs_to_bytes48(&acc)
}

/// Computes `(a + b) mod N` for two 48-byte big-endian scalars `a, b < P384_N`.
/// Returns `None` if the result is zero.
#[cfg(feature = "es384")]
pub fn scalar_add_mod_p384_n(a: &[u8; 48], b: &[u8; 48]) -> Option<[u8; 48]> {
    let mut acc = bytes48_to_limbs(a);
    let rhs = bytes48_to_limbs(b);
    if limbs6_gte(&acc, &P384_ORDER_N) {
        limbs6_sub_assign(&mut acc, &P384_ORDER_N);
    }
    let mut carry = 0u64;
    for i in 0..6 {
        let (s1, c1) = acc[i].overflowing_add(rhs[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        acc[i] = s2;
        carry = (c1 as u64) + (c2 as u64);
    }
    if carry != 0 || limbs6_gte(&acc, &P384_ORDER_N) {
        limbs6_sub_assign(&mut acc, &P384_ORDER_N);
    }
    if acc == [0u64; 6] {
        None
    } else {
        Some(limbs_to_bytes48(&acc))
    }
}

/// RFC 9380 § 5.3.1 `expand_message_xmd` instantiated with SHA-384 (`b_in_bytes = 48`,
/// `s_in_bytes = 128`) and output length `len_in_bytes = 72` (`ell = 2`).
#[cfg(feature = "es384")]
pub fn expand_message_xmd_p384_72(msg: &[u8], dst: &[u8]) -> [u8; 72] {
    use sha2::{Digest, Sha384};
    assert!(dst.len() <= 255);
    let dst_len_byte = [dst.len() as u8];
    let z_pad = [0u8; 128];
    // l_i_b_str = I2OSP(72, 2) = [0x00, 0x48], followed by I2OSP(0, 1) = [0x00].
    let l_i_b_str_and_zero = [0x00u8, 0x48u8, 0x00u8];

    let mut b_0 = [0u8; 48];
    {
        let mut h = Sha384::new();
        h.update(z_pad);
        h.update(msg);
        h.update(l_i_b_str_and_zero);
        h.update(dst);
        h.update(dst_len_byte);
        b_0.copy_from_slice(&h.finalize());
    }

    let mut b_1 = [0u8; 48];
    {
        let mut h = Sha384::new();
        h.update(b_0);
        h.update([0x01u8]);
        h.update(dst);
        h.update(dst_len_byte);
        b_1.copy_from_slice(&h.finalize());
    }

    let mut b_0_xor_b_1 = [0u8; 48];
    for i in 0..48 {
        b_0_xor_b_1[i] = b_0[i] ^ b_1[i];
    }
    let mut b_2 = [0u8; 48];
    {
        let mut h = Sha384::new();
        h.update(b_0_xor_b_1);
        h.update([0x02u8]);
        h.update(dst);
        h.update(dst_len_byte);
        b_2.copy_from_slice(&h.finalize());
    }

    let mut out = [0u8; 72];
    out[0..48].copy_from_slice(&b_1);
    out[48..72].copy_from_slice(&b_2[0..24]);
    b_0.zeroize();
    b_1.zeroize();
    b_0_xor_b_1.zeroize();
    b_2.zeroize();
    out
}

/// RFC 9380 § 5.2 `hash_to_field(msg, 1)` into `GF(N)` for `P384_XMD:SHA-384_SSWU_RO_`.
#[cfg(feature = "es384")]
pub fn hash_to_field_p384(msg: &[u8], dst: &[u8]) -> [u8; 48] {
    let mut tv = expand_message_xmd_p384_72(msg, dst);
    let scalar = reduce_72_mod_p384_n(&tv);
    tv.zeroize();
    scalar
}

/// An `ARKG-P384` key seed pair `(pk, sk)` where `pk = (pk_bl, pk_kem)` and `sk = (sk_bl, sk_kem)`.
#[cfg(feature = "es384")]
#[derive(Clone, Zeroize)]
pub struct ArkgP384Seed {
    pub sk_bl: [u8; ES384_FIELD_SIZE],
    pub sk_kem: [u8; ES384_FIELD_SIZE],
    pub pk_bl_x: [u8; ES384_FIELD_SIZE],
    pub pk_bl_y: [u8; ES384_FIELD_SIZE],
    pub pk_kem_x: [u8; ES384_FIELD_SIZE],
    pub pk_kem_y: [u8; ES384_FIELD_SIZE],
}

#[cfg(feature = "es384")]
impl Drop for ArkgP384Seed {
    fn drop(&mut self) {
        self.sk_bl.zeroize();
        self.sk_kem.zeroize();
    }
}

#[cfg(feature = "es384")]
impl ArkgP384Seed {
    /// Derives an `ARKG-P384` seed from `(ikm_bl, ikm_kem)` per `ARKG-Derive-Seed` (§ 2.2, § 4.2).
    pub fn derive(ikm_bl: &[u8], ikm_kem: &[u8]) -> Option<Self> {
        let sk_bl = hash_to_field_p384(ikm_bl, DST_BL_SK_P384);
        let bl_secret = Es384SecretKey::import(&sk_bl)?;
        let (pk_bl_x, pk_bl_y) = bl_secret.public_key_coordinates();

        let sk_kem = hash_to_field_p384(ikm_kem, DST_KEM_SK_P384);
        let kem_secret = Es384SecretKey::import(&sk_kem)?;
        let (pk_kem_x, pk_kem_y) = kem_secret.public_key_coordinates();

        Some(Self {
            sk_bl,
            sk_kem,
            pk_bl_x,
            pk_bl_y,
            pk_kem_x,
            pk_kem_y,
        })
    }

    /// Encodes the `ARKG-P384` public seed as a `COSE_Key` CBOR map (§ 5.1, § 5.2).
    pub fn to_cose_key_cbor(&self) -> cbor::Value {
        let pk_bl = cbor_map! {
            1 => 2,
            -1 => 2,
            -2 => self.pk_bl_x.to_vec(),
            -3 => self.pk_bl_y.to_vec(),
        };
        let pk_kem = cbor_map! {
            1 => 2,
            -1 => 2,
            -2 => self.pk_kem_x.to_vec(),
            -3 => self.pk_kem_y.to_vec(),
        };
        cbor_map! {
            1 => COSE_KTY_ARKG_PUB,
            3 => COSE_ALG_ARKG_P384,
            -1 => pk_bl,
            -2 => pk_kem,
            -3 => COSE_ALG_ESP384,
        }
    }
}

/// Derives the blinded P-384 private scalar `sk'` using `ARKG-Derive-Private-Key` (§ 2.4, § 4.2).
#[cfg(feature = "es384")]
pub fn derive_private_key_p384(
    sk_bl: &[u8; ES384_FIELD_SIZE],
    sk_kem: &[u8; ES384_FIELD_SIZE],
    kh: &[u8],
    ctx: &[u8],
) -> Option<[u8; ES384_FIELD_SIZE]> {
    use hkdf::Hkdf as RustCryptoHkdf;
    use hmac::{Hmac as RustCryptoHmac, Mac as _};
    use p384::elliptic_curve::Group as _;
    use p384::elliptic_curve::sec1::ToEncodedPoint as _;
    use sha2::Sha384;
    use subtle::ConstantTimeEq as _;

    if ctx.len() > MAX_ARKG_CTX_LEN || kh.len() != ARKG_P384_KH_LEN {
        return None;
    }
    let t = array_ref![kh, 0, TRUNCATED_HMAC_SIZE];
    let c_prime = &kh[TRUNCATED_HMAC_SIZE..];
    if c_prime[0] != 0x04 {
        return None;
    }

    let pk_prime = p384::PublicKey::from_sec1_bytes(c_prime).ok()?;
    let kem_secret = p384::SecretKey::from_slice(sk_kem).ok()?;
    let shared_proj = pk_prime.to_projective() * kem_secret.to_nonzero_scalar().as_ref();
    if bool::from(shared_proj.is_identity()) {
        return None;
    }
    let shared_encoded = shared_proj.to_affine().to_encoded_point(false);
    let mut k_prime = [0u8; ES384_FIELD_SIZE];
    k_prime.copy_from_slice(shared_encoded.x()?);

    let hk = RustCryptoHkdf::<Sha384>::new(None, &k_prime);
    k_prime.zeroize();

    let mut info_mk =
        Vec::with_capacity(PREFIX_INFO_MK_P384.len() + PREFIX_CTX_KEM.len() + 1 + ctx.len());
    info_mk.extend_from_slice(PREFIX_INFO_MK_P384);
    info_mk.extend_from_slice(PREFIX_CTX_KEM);
    info_mk.push(ctx.len() as u8);
    info_mk.extend_from_slice(ctx);

    let mut mk = [0u8; 48];
    if hk.expand(&info_mk, &mut mk).is_err() {
        return None;
    }

    let mut mac = <RustCryptoHmac<Sha384>>::new_from_slice(&mk).ok()?;
    mk.zeroize();
    mac.update(c_prime);
    let mac_out = mac.finalize().into_bytes();
    if !bool::from(mac_out[..TRUNCATED_HMAC_SIZE].ct_eq(t)) {
        return None;
    }

    let mut info_k =
        Vec::with_capacity(PREFIX_INFO_K_P384.len() + PREFIX_CTX_KEM.len() + 1 + ctx.len());
    info_k.extend_from_slice(PREFIX_INFO_K_P384);
    info_k.extend_from_slice(PREFIX_CTX_KEM);
    info_k.push(ctx.len() as u8);
    info_k.extend_from_slice(ctx);

    let mut ikm_tau = [0u8; ES384_FIELD_SIZE];
    if hk.expand(&info_k, &mut ikm_tau).is_err() {
        return None;
    }

    let mut dst_tau =
        Vec::with_capacity(PREFIX_DST_TAU_P384.len() + PREFIX_CTX_BL.len() + 1 + ctx.len());
    dst_tau.extend_from_slice(PREFIX_DST_TAU_P384);
    dst_tau.extend_from_slice(PREFIX_CTX_BL);
    dst_tau.push(ctx.len() as u8);
    dst_tau.extend_from_slice(ctx);

    let mut tau = hash_to_field_p384(&ikm_tau, &dst_tau);
    ikm_tau.zeroize();

    let sk_prime = scalar_add_mod_p384_n(sk_bl, &tau);
    tau.zeroize();
    sk_prime
}

/// Derives the blinded P-384 private key via `ARKG-Derive-Private-Key` and signs a 48-byte
/// pre-hashed `tbs` SHA-384 digest (`ESP384-split-ARKG`), returning the ASN.1 DER signature.
#[cfg(feature = "es384")]
pub fn derive_and_sign_prehash_p384(
    sk_bl: &[u8; ES384_FIELD_SIZE],
    sk_kem: &[u8; ES384_FIELD_SIZE],
    kh: &[u8],
    ctx: &[u8],
    tbs_digest: &[u8; ES384_FIELD_SIZE],
) -> Option<Vec<u8>> {
    let mut sk_prime = derive_private_key_p384(sk_bl, sk_kem, kh, ctx)?;
    let signing_key = Es384SecretKey::import(&sk_prime);
    sk_prime.zeroize();
    signing_key?.sign_prehash_der(tbs_digest)
}

// ============================================================================
// ARKG-P521 (`draft-bradleylundberg-cfrg-arkg-11` § 4.3, `secp521r1`, SHA-512)
// ============================================================================

#[cfg(feature = "es512")]
const DST_BL_SK_P521: &[u8] = b"ARKG-BL-EC-KG.ARKG-P521";
#[cfg(feature = "es512")]
const DST_KEM_SK_P521: &[u8] = b"ARKG-KEM-ECDH-KG.ARKG-ECDH.ARKG-P521";
#[cfg(feature = "es512")]
const PREFIX_INFO_MK_P521: &[u8] = b"ARKG-KEM-HMAC-mac.ARKG-ECDH.ARKG-P521";
#[cfg(feature = "es512")]
const PREFIX_INFO_K_P521: &[u8] = b"ARKG-KEM-HMAC-shared.ARKG-ECDH.ARKG-P521";
#[cfg(feature = "es512")]
const PREFIX_DST_TAU_P521: &[u8] = b"ARKG-BL-EC.ARKG-P521";

/// NIST P-521 subgroup order `N = 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409`
/// in little-endian 64-bit limbs (`limbs[8]` holds the top 9 bits).
#[cfg(feature = "es512")]
const P521_ORDER_N: [u64; 9] = [
    0xbb6fb71e91386409,
    0x3bb5c9b8899c47ae,
    0x7fcc0148f709a5d0,
    0x51868783bf2f966b,
    0xfffffffffffffffa,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x00000000000001ff,
];

#[cfg(feature = "es512")]
#[inline]
fn limbs9_gte(a: &[u64; 9], b: &[u64; 9]) -> bool {
    for i in (0..9).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[cfg(feature = "es512")]
#[inline]
fn limbs9_sub_assign(a: &mut [u64; 9], b: &[u64; 9]) -> u64 {
    let mut borrow = 0u64;
    for i in 0..9 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = (b1 as u64) + (b2 as u64);
    }
    borrow
}

#[cfg(feature = "es512")]
fn bytes66_to_limbs(bytes: &[u8; 66]) -> [u64; 9] {
    [
        u64::from_be_bytes(*array_ref![bytes, 58, 8]),
        u64::from_be_bytes(*array_ref![bytes, 50, 8]),
        u64::from_be_bytes(*array_ref![bytes, 42, 8]),
        u64::from_be_bytes(*array_ref![bytes, 34, 8]),
        u64::from_be_bytes(*array_ref![bytes, 26, 8]),
        u64::from_be_bytes(*array_ref![bytes, 18, 8]),
        u64::from_be_bytes(*array_ref![bytes, 10, 8]),
        u64::from_be_bytes(*array_ref![bytes, 2, 8]),
        u16::from_be_bytes(*array_ref![bytes, 0, 2]) as u64,
    ]
}

#[cfg(feature = "es512")]
fn limbs_to_bytes66(limbs: &[u64; 9]) -> [u8; 66] {
    let mut out = [0u8; 66];
    out[0..2].copy_from_slice(&(limbs[8] as u16).to_be_bytes());
    out[2..10].copy_from_slice(&limbs[7].to_be_bytes());
    out[10..18].copy_from_slice(&limbs[6].to_be_bytes());
    out[18..26].copy_from_slice(&limbs[5].to_be_bytes());
    out[26..34].copy_from_slice(&limbs[4].to_be_bytes());
    out[34..42].copy_from_slice(&limbs[3].to_be_bytes());
    out[42..50].copy_from_slice(&limbs[2].to_be_bytes());
    out[50..58].copy_from_slice(&limbs[1].to_be_bytes());
    out[58..66].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

/// Reduces a 98-byte big-endian integer modulo the P-521 curve order `N`.
#[cfg(feature = "es512")]
pub fn reduce_98_mod_p521_n(tv: &[u8; 98]) -> [u8; 66] {
    let mut acc = [0u64; 9];
    for &byte in tv {
        for bit_idx in (0..8).rev() {
            let bit = ((byte >> bit_idx) & 1) as u64;
            acc[8] = (acc[8] << 1) | (acc[7] >> 63);
            acc[7] = (acc[7] << 1) | (acc[6] >> 63);
            acc[6] = (acc[6] << 1) | (acc[5] >> 63);
            acc[5] = (acc[5] << 1) | (acc[4] >> 63);
            acc[4] = (acc[4] << 1) | (acc[3] >> 63);
            acc[3] = (acc[3] << 1) | (acc[2] >> 63);
            acc[2] = (acc[2] << 1) | (acc[1] >> 63);
            acc[1] = (acc[1] << 1) | (acc[0] >> 63);
            acc[0] = (acc[0] << 1) | bit;
            if limbs9_gte(&acc, &P521_ORDER_N) {
                limbs9_sub_assign(&mut acc, &P521_ORDER_N);
            }
        }
    }
    limbs_to_bytes66(&acc)
}

/// Computes `(a + b) mod N` for two 66-byte big-endian scalars `a, b < P521_N`.
/// Returns `None` if the result is zero.
#[cfg(feature = "es512")]
pub fn scalar_add_mod_p521_n(a: &[u8; 66], b: &[u8; 66]) -> Option<[u8; 66]> {
    let mut acc = bytes66_to_limbs(a);
    let rhs = bytes66_to_limbs(b);
    while limbs9_gte(&acc, &P521_ORDER_N) {
        limbs9_sub_assign(&mut acc, &P521_ORDER_N);
    }
    let mut carry = 0u64;
    for i in 0..9 {
        let (s1, c1) = acc[i].overflowing_add(rhs[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        acc[i] = s2;
        carry = (c1 as u64) + (c2 as u64);
    }
    if carry != 0 || limbs9_gte(&acc, &P521_ORDER_N) {
        limbs9_sub_assign(&mut acc, &P521_ORDER_N);
    }
    if acc == [0u64; 9] {
        None
    } else {
        Some(limbs_to_bytes66(&acc))
    }
}

/// RFC 9380 § 5.3.1 `expand_message_xmd` instantiated with SHA-512 (`b_in_bytes = 64`,
/// `s_in_bytes = 128`) and output length `len_in_bytes = 98` (`ell = 2`).
#[cfg(feature = "es512")]
pub fn expand_message_xmd_p521_98(msg: &[u8], dst: &[u8]) -> [u8; 98] {
    use sha2::{Digest, Sha512};
    assert!(dst.len() <= 255);
    let dst_len_byte = [dst.len() as u8];
    let z_pad = [0u8; 128];
    // l_i_b_str = I2OSP(98, 2) = [0x00, 0x62], followed by I2OSP(0, 1) = [0x00].
    let l_i_b_str_and_zero = [0x00u8, 0x62u8, 0x00u8];

    let mut b_0 = [0u8; 64];
    {
        let mut h = Sha512::new();
        h.update(z_pad);
        h.update(msg);
        h.update(l_i_b_str_and_zero);
        h.update(dst);
        h.update(dst_len_byte);
        b_0.copy_from_slice(&h.finalize());
    }

    let mut b_1 = [0u8; 64];
    {
        let mut h = Sha512::new();
        h.update(b_0);
        h.update([0x01u8]);
        h.update(dst);
        h.update(dst_len_byte);
        b_1.copy_from_slice(&h.finalize());
    }

    let mut b_0_xor_b_1 = [0u8; 64];
    for i in 0..64 {
        b_0_xor_b_1[i] = b_0[i] ^ b_1[i];
    }
    let mut b_2 = [0u8; 64];
    {
        let mut h = Sha512::new();
        h.update(b_0_xor_b_1);
        h.update([0x02u8]);
        h.update(dst);
        h.update(dst_len_byte);
        b_2.copy_from_slice(&h.finalize());
    }

    let mut out = [0u8; 98];
    out[0..64].copy_from_slice(&b_1);
    out[64..98].copy_from_slice(&b_2[0..34]);
    b_0.zeroize();
    b_1.zeroize();
    b_0_xor_b_1.zeroize();
    b_2.zeroize();
    out
}

/// RFC 9380 § 5.2 `hash_to_field(msg, 1)` into `GF(N)` for `P521_XMD:SHA-512_SSWU_RO_`.
#[cfg(feature = "es512")]
pub fn hash_to_field_p521(msg: &[u8], dst: &[u8]) -> [u8; 66] {
    let mut tv = expand_message_xmd_p521_98(msg, dst);
    let scalar = reduce_98_mod_p521_n(&tv);
    tv.zeroize();
    scalar
}

/// An `ARKG-P521` key seed pair `(pk, sk)` where `pk = (pk_bl, pk_kem)` and `sk = (sk_bl, sk_kem)`.
#[cfg(feature = "es512")]
#[derive(Clone, Zeroize)]
pub struct ArkgP521Seed {
    pub sk_bl: [u8; ES512_FIELD_SIZE],
    pub sk_kem: [u8; ES512_FIELD_SIZE],
    pub pk_bl_x: [u8; ES512_FIELD_SIZE],
    pub pk_bl_y: [u8; ES512_FIELD_SIZE],
    pub pk_kem_x: [u8; ES512_FIELD_SIZE],
    pub pk_kem_y: [u8; ES512_FIELD_SIZE],
}

#[cfg(feature = "es512")]
impl Drop for ArkgP521Seed {
    fn drop(&mut self) {
        self.sk_bl.zeroize();
        self.sk_kem.zeroize();
    }
}

#[cfg(feature = "es512")]
impl ArkgP521Seed {
    /// Derives an `ARKG-P521` seed from `(ikm_bl, ikm_kem)` per `ARKG-Derive-Seed` (§ 2.2, § 4.3).
    pub fn derive(ikm_bl: &[u8], ikm_kem: &[u8]) -> Option<Self> {
        let sk_bl = hash_to_field_p521(ikm_bl, DST_BL_SK_P521);
        let bl_secret = Es512SecretKey::import(&sk_bl)?;
        let (pk_bl_x, pk_bl_y) = bl_secret.public_key_coordinates();

        let sk_kem = hash_to_field_p521(ikm_kem, DST_KEM_SK_P521);
        let kem_secret = Es512SecretKey::import(&sk_kem)?;
        let (pk_kem_x, pk_kem_y) = kem_secret.public_key_coordinates();

        Some(Self {
            sk_bl,
            sk_kem,
            pk_bl_x,
            pk_bl_y,
            pk_kem_x,
            pk_kem_y,
        })
    }

    /// Encodes the `ARKG-P521` public seed as a `COSE_Key` CBOR map (§ 5.1, § 5.2).
    pub fn to_cose_key_cbor(&self) -> cbor::Value {
        let pk_bl = cbor_map! {
            1 => 2,
            -1 => 3,
            -2 => self.pk_bl_x.to_vec(),
            -3 => self.pk_bl_y.to_vec(),
        };
        let pk_kem = cbor_map! {
            1 => 2,
            -1 => 3,
            -2 => self.pk_kem_x.to_vec(),
            -3 => self.pk_kem_y.to_vec(),
        };
        cbor_map! {
            1 => COSE_KTY_ARKG_PUB,
            3 => COSE_ALG_ARKG_P521,
            -1 => pk_bl,
            -2 => pk_kem,
            -3 => COSE_ALG_ESP512,
        }
    }
}

/// Derives the blinded P-521 private scalar `sk'` using `ARKG-Derive-Private-Key` (§ 2.4, § 4.3).
#[cfg(feature = "es512")]
pub fn derive_private_key_p521(
    sk_bl: &[u8; ES512_FIELD_SIZE],
    sk_kem: &[u8; ES512_FIELD_SIZE],
    kh: &[u8],
    ctx: &[u8],
) -> Option<[u8; ES512_FIELD_SIZE]> {
    use hkdf::Hkdf as RustCryptoHkdf;
    use hmac::{Hmac as RustCryptoHmac, Mac as _};
    use p521::elliptic_curve::Group as _;
    use p521::elliptic_curve::sec1::ToSec1Point as _;
    use sha2::Sha512;
    use subtle::ConstantTimeEq as _;

    if ctx.len() > MAX_ARKG_CTX_LEN || kh.len() != ARKG_P521_KH_LEN {
        return None;
    }
    let t = array_ref![kh, 0, TRUNCATED_HMAC_SIZE];
    let c_prime = &kh[TRUNCATED_HMAC_SIZE..];
    if c_prime[0] != 0x04 {
        return None;
    }

    let pk_prime = p521::PublicKey::from_sec1_bytes(c_prime).ok()?;
    let kem_secret = p521::SecretKey::from_slice(sk_kem).ok()?;
    let shared_proj = pk_prime.to_projective() * kem_secret.to_nonzero_scalar().as_ref();
    if bool::from(shared_proj.is_identity()) {
        return None;
    }
    let shared_encoded = shared_proj.to_affine().to_sec1_point(false);
    let mut k_prime = [0u8; ES512_FIELD_SIZE];
    k_prime.copy_from_slice(shared_encoded.x()?);

    let hk = RustCryptoHkdf::<Sha512>::new(None, &k_prime);
    k_prime.zeroize();

    let mut info_mk =
        Vec::with_capacity(PREFIX_INFO_MK_P521.len() + PREFIX_CTX_KEM.len() + 1 + ctx.len());
    info_mk.extend_from_slice(PREFIX_INFO_MK_P521);
    info_mk.extend_from_slice(PREFIX_CTX_KEM);
    info_mk.push(ctx.len() as u8);
    info_mk.extend_from_slice(ctx);

    let mut mk = [0u8; ES512_HASH_SIZE];
    if hk.expand(&info_mk, &mut mk).is_err() {
        return None;
    }

    let mut mac = <RustCryptoHmac<Sha512>>::new_from_slice(&mk).ok()?;
    mk.zeroize();
    mac.update(c_prime);
    let mac_out = mac.finalize().into_bytes();
    if !bool::from(mac_out[..TRUNCATED_HMAC_SIZE].ct_eq(t)) {
        return None;
    }

    let mut info_k =
        Vec::with_capacity(PREFIX_INFO_K_P521.len() + PREFIX_CTX_KEM.len() + 1 + ctx.len());
    info_k.extend_from_slice(PREFIX_INFO_K_P521);
    info_k.extend_from_slice(PREFIX_CTX_KEM);
    info_k.push(ctx.len() as u8);
    info_k.extend_from_slice(ctx);

    // Per § 3.2: `L` for `k` (`ikm_tau`) is the length of `k'` in octets (66 bytes for P-521).
    let mut ikm_tau = [0u8; ES512_FIELD_SIZE];
    if hk.expand(&info_k, &mut ikm_tau).is_err() {
        return None;
    }

    let mut dst_tau =
        Vec::with_capacity(PREFIX_DST_TAU_P521.len() + PREFIX_CTX_BL.len() + 1 + ctx.len());
    dst_tau.extend_from_slice(PREFIX_DST_TAU_P521);
    dst_tau.extend_from_slice(PREFIX_CTX_BL);
    dst_tau.push(ctx.len() as u8);
    dst_tau.extend_from_slice(ctx);

    let mut tau = hash_to_field_p521(&ikm_tau, &dst_tau);
    ikm_tau.zeroize();

    let sk_prime = scalar_add_mod_p521_n(sk_bl, &tau);
    tau.zeroize();
    sk_prime
}

/// Derives the blinded P-521 private key via `ARKG-Derive-Private-Key` and signs a 64-byte
/// pre-hashed `tbs` SHA-512 digest (`ESP512-split-ARKG`), returning the ASN.1 DER signature.
#[cfg(feature = "es512")]
pub fn derive_and_sign_prehash_p521(
    sk_bl: &[u8; ES512_FIELD_SIZE],
    sk_kem: &[u8; ES512_FIELD_SIZE],
    kh: &[u8],
    ctx: &[u8],
    tbs_digest: &[u8; ES512_HASH_SIZE],
) -> Option<Vec<u8>> {
    let mut sk_prime = derive_private_key_p521(sk_bl, sk_kem, kh, ctx)?;
    let signing_key = Es512SecretKey::import(&sk_prime);
    sk_prime.zeroize();
    signing_key?.sign_prehash_der(tbs_digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::test::TestEnv;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        clean
            .chunks(2)
            .map(|pair| {
                let s = core::str::from_utf8(pair).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    #[test]
    fn test_arkg_p256_rfc_vector_1() {
        let ctx = b"ARKG-P256.test vectors";
        let ikm_bl =
            hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let ikm_kem =
            hex_to_bytes("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");

        let expected_sk_bl =
            hex_to_bytes("d959500a78ccf850ce46c80a8c5043c9a2e33844232b3829df37d05b3069f455");
        let expected_sk_kem =
            hex_to_bytes("74e0a4cd81ca2d24246ff75bfd6d4fb7f9dfc938372627feb2c2348f8b1493b5");
        let expected_pk_bl = hex_to_bytes(
            "046d3bdf31d0db48988f16d47048fdd24123cd286e42d0512daa9f726b4ecf18df\
               65ed42169c69675f936ff7de5f9bd93adbc8ea73036b16e8d90adbfabdaddba7",
        );
        let expected_pk_kem = hex_to_bytes(
            "04c38bbdd7286196733fa177e43b73cfd3d6d72cd11cc0bb2c9236cf85a42dcff5\
               dfa339c1e07dfcdfda8d7be2a5a3c7382991f387dfe332b1dd8da6e0622cfb35",
        );
        let kh = hex_to_bytes(
            "27987995f184a44cfa548d104b0a461d0487fc739dbcdabc293ac5469221da91\
             b220e04c681074ec4692a76ffacb9043dec2847ea9060fd42da267f66852e635\
             89f0c00dc88f290d660c65a65a50c86361",
        );
        let expected_pk_prime = hex_to_bytes(
            "04572a111ce5cfd2a67d56a0f7c684184b16ccd212490dc9c5b579df749647d107\
               dac2a1b197cc10d2376559ad6df6bc107318d5cfb90def9f4a1f5347e086c2cd",
        );
        let expected_sk_prime =
            hex_to_bytes("775d7fe9a6dfba43ce671cb38afca3d272c4d14aff97bd67559eb500a092e5e7");

        let seed = ArkgSeed::derive::<TestEnv>(&ikm_bl, &ikm_kem).unwrap();
        assert_eq!(&seed.sk_bl[..], &expected_sk_bl[..]);
        assert_eq!(&seed.sk_kem[..], &expected_sk_kem[..]);
        assert_eq!(&seed.pk_bl_x[..], &expected_pk_bl[1..33]);
        assert_eq!(&seed.pk_bl_y[..], &expected_pk_bl[33..65]);
        assert_eq!(&seed.pk_kem_x[..], &expected_pk_kem[1..33]);
        assert_eq!(&seed.pk_kem_y[..], &expected_pk_kem[33..65]);

        let sk_prime = derive_private_key::<TestEnv>(&seed.sk_bl, &seed.sk_kem, &kh, ctx).unwrap();
        assert_eq!(&sk_prime[..], &expected_sk_prime[..]);

        // Verify sk_prime * G == pk_prime
        let derived_sk = EcdsaSk::<TestEnv>::import(&sk_prime).unwrap();
        let derived_pk = derived_sk.public_key();
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        derived_pk.to_coordinates(&mut x, &mut y);
        assert_eq!(&x[..], &expected_pk_prime[1..33]);
        assert_eq!(&y[..], &expected_pk_prime[33..65]);
    }

    #[test]
    fn test_arkg_p256_rfc_vector_2() {
        let ctx = b"ARKG-P256.test vectors";
        let ikm_bl =
            hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let ikm_kem =
            hex_to_bytes("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
        let kh = hex_to_bytes(
            "b7507a82771776fbac41a18d94e19a7e0457fd1e438280c127dd55a6138d1baf\
             0a35e3e9671f7e42d8345f47374afa83247a078fa2196cd69497aed59ef92c05\
             cb6b03d306ec24f2f4ff2db09cd95d1b11",
        );
        let expected_pk_prime = hex_to_bytes(
            "04ea7d962c9f44ffe8b18f1058a471f394ef81b674948eefc1865b5c021cf858f5\
               77f9632b84220e4a1444a20b9430b86731c37e4dcb285eda38d76bf758918d86",
        );
        let expected_sk_prime =
            hex_to_bytes("6228e470290e9d7cc0feff32a74caafa14c608c956337eba23997f5904cff226");

        let seed = ArkgSeed::derive::<TestEnv>(&ikm_bl, &ikm_kem).unwrap();
        let sk_prime = derive_private_key::<TestEnv>(&seed.sk_bl, &seed.sk_kem, &kh, ctx).unwrap();
        assert_eq!(&sk_prime[..], &expected_sk_prime[..]);

        let derived_sk = EcdsaSk::<TestEnv>::import(&sk_prime).unwrap();
        let derived_pk = derived_sk.public_key();
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        derived_pk.to_coordinates(&mut x, &mut y);
        assert_eq!(&x[..], &expected_pk_prime[1..33]);
        assert_eq!(&y[..], &expected_pk_prime[33..65]);
    }

    #[test]
    fn test_arkg_p256_rfc_vector_3() {
        let ctx = b"ARKG-P256.test vectors.0";
        let ikm_bl =
            hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let ikm_kem =
            hex_to_bytes("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
        let kh = hex_to_bytes(
            "81c4e65b552e52350b49864b98b87d510487fc739dbcdabc293ac5469221da91\
             b220e04c681074ec4692a76ffacb9043dec2847ea9060fd42da267f66852e635\
             89f0c00dc88f290d660c65a65a50c86361",
        );
        let expected_pk_prime = hex_to_bytes(
            "04b79b65d6bbb419ff97006a1bd52e3f4ad53042173992423e06e52987a037cb61\
               dd82b126b162e4e7e8dc5c9fd86e82769d402a1968c7c547ef53ae4f96e10b0e",
        );
        let expected_sk_prime =
            hex_to_bytes("2a97f4232f9abba32fbfc28c6686f8afd2d851c2a95a3ed2f0a384b9ad55068d");

        let seed = ArkgSeed::derive::<TestEnv>(&ikm_bl, &ikm_kem).unwrap();
        let sk_prime = derive_private_key::<TestEnv>(&seed.sk_bl, &seed.sk_kem, &kh, ctx).unwrap();
        assert_eq!(&sk_prime[..], &expected_sk_prime[..]);

        let derived_sk = EcdsaSk::<TestEnv>::import(&sk_prime).unwrap();
        let derived_pk = derived_sk.public_key();
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        derived_pk.to_coordinates(&mut x, &mut y);
        assert_eq!(&x[..], &expected_pk_prime[1..33]);
        assert_eq!(&y[..], &expected_pk_prime[33..65]);
    }

    #[test]
    fn test_arkg_p256_invalid_inputs_rejected() {
        let ctx = b"ARKG-P256.test vectors";
        let ikm_bl =
            hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let ikm_kem =
            hex_to_bytes("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
        let kh = hex_to_bytes(
            "27987995f184a44cfa548d104b0a461d0487fc739dbcdabc293ac5469221da91\
             b220e04c681074ec4692a76ffacb9043dec2847ea9060fd42da267f66852e635\
             89f0c00dc88f290d660c65a65a50c86361",
        );
        let seed = ArkgSeed::derive::<TestEnv>(&ikm_bl, &ikm_kem).unwrap();

        // Corrupted MAC tag
        let mut bad_mac_kh = kh.clone();
        bad_mac_kh[0] ^= 0x01;
        assert!(
            derive_private_key::<TestEnv>(&seed.sk_bl, &seed.sk_kem, &bad_mac_kh, ctx).is_none()
        );

        // Wrong context
        assert!(
            derive_private_key::<TestEnv>(&seed.sk_bl, &seed.sk_kem, &kh, b"wrong ctx").is_none()
        );

        // Context > 64 bytes
        assert!(
            derive_private_key::<TestEnv>(&seed.sk_bl, &seed.sk_kem, &kh, &[b'a'; 65]).is_none()
        );
    }

    #[cfg(feature = "es384")]
    #[test]
    fn test_arkg_p384_cross_verified_kat() {
        use p384::ecdsa::signature::hazmat::PrehashVerifier as _;

        let ctx = b"ARKG-P384.test vectors";
        let ikm_bl: Vec<u8> = (0u8..48).collect();
        let ikm_kem: Vec<u8> = (48u8..96).collect();
        let expected_sk_bl = hex_to_bytes(
            "e179eae8d9aa54e3b3043d2cb5ddce60c891b03540d109d1e934af94843807bd0a7ad3694cf87d51fe098bba61993785",
        );
        let expected_sk_kem = hex_to_bytes(
            "1ca30adfdfb91a1ddfbdb01920a562af3b21c65187eed35de3cadb0f85778c1ffe2e17a9a43523934455c1c4fcf9b7de",
        );
        let expected_pk_bl = hex_to_bytes(
            "04b4394ec64edae1092c0dfceaee068d689f9ed134b5a1f052c452e6b8f12c2f7eedf86043c1c0afd233102a6bcbfac545\
             0f823016612ff40cbf269f1ea372469bd9867e1eef79781bb9fd53f83fcee714aa8fef17ef42cfb0e16e99f2aef0e17d",
        );
        let expected_pk_kem = hex_to_bytes(
            "043fdec8977f05fb20ed4dcae6f7801d2e20e06e070a8ec1e51157927d62e5e844aa8ef519629a2f00da2ff9e7bc91c37a\
             07a923014b5ce257c307004cb78984ab4aa1429159bf17c40f4e9b7b1ecf928456d9d641c92b16303126098834e2c396",
        );
        let kh = hex_to_bytes(
            "52f1c71f176f93ae985bd189def045aa048c6eafe33900d5c02f1d6e1159db5e5d953170a61ec9259373c4f0e18f67a480\
             395a8ca7010b33b065822ace4e63cc92a2a5f9bdd69b13755f67d05d8939ddfb5b103e546218677f1df2609363eb607811\
             5464804add728de40ea63ad998fe69",
        );
        let expected_pk_prime = hex_to_bytes(
            "047eae630e2e325b3af56a79511f409fa17b09bde9d663cbbc91c9c1f43fc163fa1097664949201c783aaa1ce0b3845c11\
             1d97fd7a4897c5dce06f45f31579a58f90e488f7db96b06329a84cd34c26761fff0f8546e14fe913de54d007755edbb2",
        );
        let expected_sk_prime = hex_to_bytes(
            "4a1c6ec95942392c47171fd88a5a1a8df0408a7443ae52b12800230b210ae62e89c7d6077b001de11490dda998b397f0",
        );

        let seed = ArkgP384Seed::derive(&ikm_bl, &ikm_kem).unwrap();
        assert_eq!(&seed.sk_bl[..], &expected_sk_bl[..]);
        assert_eq!(&seed.sk_kem[..], &expected_sk_kem[..]);
        assert_eq!(&seed.pk_bl_x[..], &expected_pk_bl[1..49]);
        assert_eq!(&seed.pk_bl_y[..], &expected_pk_bl[49..97]);
        assert_eq!(&seed.pk_kem_x[..], &expected_pk_kem[1..49]);
        assert_eq!(&seed.pk_kem_y[..], &expected_pk_kem[49..97]);

        let sk_prime = derive_private_key_p384(&seed.sk_bl, &seed.sk_kem, &kh, ctx).unwrap();
        assert_eq!(&sk_prime[..], &expected_sk_prime[..]);

        let derived_sk = Es384SecretKey::import(&sk_prime).unwrap();
        let (x, y) = derived_sk.public_key_coordinates();
        assert_eq!(&x[..], &expected_pk_prime[1..49]);
        assert_eq!(&y[..], &expected_pk_prime[49..97]);

        let prehash = [0x42u8; 48];
        let sig_der =
            derive_and_sign_prehash_p384(&seed.sk_bl, &seed.sk_kem, &kh, ctx, &prehash).unwrap();
        let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&expected_pk_prime).unwrap();
        let sig = p384::ecdsa::Signature::from_der(&sig_der).unwrap();
        assert!(vk.verify_prehash(&prehash, &sig).is_ok());

        let mut bad_kh = kh.clone();
        bad_kh[0] ^= 0x01;
        assert!(derive_private_key_p384(&seed.sk_bl, &seed.sk_kem, &bad_kh, ctx).is_none());
    }

    #[cfg(feature = "es512")]
    #[test]
    fn test_arkg_p521_cross_verified_kat() {
        use p521::ecdsa::signature::hazmat::PrehashVerifier as _;

        let ctx = b"ARKG-P521.test vectors";
        let ikm_bl: Vec<u8> = (0u8..66).collect();
        let ikm_kem: Vec<u8> = (66u8..132).collect();
        let expected_sk_bl = hex_to_bytes(
            "001da50f4fbb282ece70dcfea3e6a6faea7f22012caa4f5d559ab68e7de9558c1f8b025c04c64440dc5884ad9033b3d72f\
             bbd2c68ff6a5e00ac4f206d853b0b735a5",
        );
        let expected_sk_kem = hex_to_bytes(
            "006bccf77ce0ec0cf203e0103bc0eaeb69901b6a9f9e3bc3a9d37d650c1c5d9a6dbb95f43901376ca90d82726b2071d0aa\
             e2f15a3c3be9fa4f28cdc5950c4f816888",
        );
        let expected_pk_bl = hex_to_bytes(
            "0400b68e246cdc09a50d2bbd91dfc213105e510185055f14466cb05156e1fe943984555c4fd53a2e46f21df68c4ef73d18\
             d99935213380e143f7d19063b4f2c2b07c9e004cd7f21ec827d18717832fdb2e29c0d2fe2d565f9ee9fbe6cb1d0af08fc3\
             401bd3be4770793b6119f28b15e1e15f00d256097cfa215267bd9180f62c66bd138e52",
        );
        let expected_pk_kem = hex_to_bytes(
            "0401604a7a0edce552cd668336814b9cb72fb6e2fcb338e3c2a32aa644772c16daacafe74a1572780ebd65783b8efcd902\
             be4e0e61c44dd56038d2386320563ad2535f00ec0f33d7455aea02712f41889d1c2b3438f2636597a1958b64619e756833\
             01ff568e5cb924b3804f97c9e77019e9fcd70175a28efd8612a374ef59fbaf9ef7e834",
        );
        let kh = hex_to_bytes(
            "1be7d8fc19fb248615e36d9c0e522b820401f5032d145f4abbd0fa722c5ea7b07d2113472d001d4c9989ea0748e1ce2754\
             bce924dffe26c3a202b4e55dcc3bdc04b094e5b0274042d6830c62f87ace70597895019e8cc4932eb4a26c884ffa422b2c\
             81e33d4ea2409570d09d062bea351c069d2863cbb9b09b619fcbeada86e26cedf551ce0e2395a20fd89a525bb68f83897c\
             0aea",
        );
        let expected_pk_prime = hex_to_bytes(
            "0401de11956087ef444ab62774ce0273838585569ffd978b947655e97eca663f9ba99801d624c02006246f010594cfaae1\
             0e79e79198717a9314d22674cfe265ca2bec00220a925a090b839d430be4d8b63e175753112792123ff2c8f351493b2f8f\
             3334eecb0e6f38c406da7736be92c53be1c1565120524a2b730d43fc9ba26f0d954d69",
        );
        let expected_sk_prime = hex_to_bytes(
            "01c7dfe4d73e01d4f1567d113215016f001dbbc70156823a29ff076e03ce2d5e1ce3dd7f305007d4308e16a5f17537c0bb\
             28ababec3086b39a0ae7309e386af57295",
        );

        let seed = ArkgP521Seed::derive(&ikm_bl, &ikm_kem).unwrap();
        assert_eq!(&seed.sk_bl[..], &expected_sk_bl[..]);
        assert_eq!(&seed.sk_kem[..], &expected_sk_kem[..]);
        assert_eq!(&seed.pk_bl_x[..], &expected_pk_bl[1..67]);
        assert_eq!(&seed.pk_bl_y[..], &expected_pk_bl[67..133]);
        assert_eq!(&seed.pk_kem_x[..], &expected_pk_kem[1..67]);
        assert_eq!(&seed.pk_kem_y[..], &expected_pk_kem[67..133]);

        let sk_prime = derive_private_key_p521(&seed.sk_bl, &seed.sk_kem, &kh, ctx).unwrap();
        assert_eq!(&sk_prime[..], &expected_sk_prime[..]);

        let derived_sk = Es512SecretKey::import(&sk_prime).unwrap();
        let (x, y) = derived_sk.public_key_coordinates();
        assert_eq!(&x[..], &expected_pk_prime[1..67]);
        assert_eq!(&y[..], &expected_pk_prime[67..133]);

        let prehash = [0x5Au8; 64];
        let sig_der =
            derive_and_sign_prehash_p521(&seed.sk_bl, &seed.sk_kem, &kh, ctx, &prehash).unwrap();
        let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(&expected_pk_prime).unwrap();
        let sig = p521::ecdsa::Signature::from_der(&sig_der).unwrap();
        assert!(vk.verify_prehash(&prehash, &sig).is_ok());

        let mut bad_kh = kh.clone();
        bad_kh[0] ^= 0x01;
        assert!(derive_private_key_p521(&seed.sk_bl, &seed.sk_kem, &bad_kh, ctx).is_none());
    }
}
