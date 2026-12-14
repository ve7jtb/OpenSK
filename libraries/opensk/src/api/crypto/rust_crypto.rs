// Copyright 2023 Google LLC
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

use crate::api::crypto::aes256::Aes256;
use crate::api::crypto::hkdf256::Hkdf256;
use crate::api::crypto::hmac256::Hmac256;
use crate::api::crypto::sha256::Sha256;
use crate::api::crypto::{
    AES_BLOCK_SIZE, AES_KEY_SIZE, Crypto, EC_FIELD_SIZE, HASH_SIZE, HMAC_KEY_SIZE,
    TRUNCATED_HMAC_SIZE, ec_signing, ecdh,
};
use crate::api::rng::Rng;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use alloc::vec::Vec;
#[cfg(test)]
use core::cell::RefCell;
use hmac::Mac;
use hmac::digest::FixedOutput;
use p256::ecdsa::signature::hazmat::PrehashSigner as _;
use p256::ecdsa::signature::{SignatureEncoding, Signer as _};
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::Digest;
use zeroize::Zeroizing;
#[cfg(test)]
use std::sync::{Mutex, MutexGuard};

// To be able to support hardware cryptography, we want to make sure we never compute multiple
// sha256 in parallel. Note that calling `digest` or `digest_mut` is statically correct.
// These variables track whether `new` was called but `finalize` wasn't called yet.
#[cfg(test)]
static BUSY: Mutex<()> = Mutex::new(());
#[cfg(test)]
thread_local! {
    static BUSY_GUARD: RefCell<Option<MutexGuard<'static, ()>>> = const { RefCell::new(None) };
}

pub struct SoftwareCrypto;
pub struct SoftwareEcdh;
pub struct SoftwareEcdsa;
#[cfg(feature = "ed25519")]
pub struct SoftwareEd25519;

impl Crypto for SoftwareCrypto {
    type Aes256 = SoftwareAes256;
    type Ecdh = SoftwareEcdh;
    type Ecdsa = SoftwareEcdsa;
    #[cfg(feature = "ed25519")]
    type Ed25519 = SoftwareEd25519;
    type Sha256 = SoftwareSha256;
    type Hmac256 = SoftwareHmac256;
    type Hkdf256 = SoftwareHkdf256;
}

impl ecdh::Ecdh for SoftwareEcdh {
    type SecretKey = SoftwareEcdhSecretKey;
    type PublicKey = SoftwareEcdhPublicKey;
    type SharedSecret = SoftwareEcdhSharedSecret;
}

pub struct SoftwareEcdhSecretKey {
    secret_key: p256::SecretKey,
}

impl ecdh::SecretKey for SoftwareEcdhSecretKey {
    type PublicKey = SoftwareEcdhPublicKey;
    type SharedSecret = SoftwareEcdhSharedSecret;

    fn random(rng: &mut impl Rng) -> Self {
        let mut candidate = Zeroizing::new([0u8; EC_FIELD_SIZE]);
        loop {
            rng.fill_bytes(&mut *candidate);
            if let Ok(secret_key) = p256::SecretKey::from_slice(&*candidate) {
                return Self { secret_key };
            }
        }
    }

    fn from_bytes(bytes: &[u8; EC_FIELD_SIZE]) -> Option<Self> {
        let secret_key = p256::SecretKey::from_slice(bytes).ok()?;
        Some(Self { secret_key })
    }

    fn public_key(&self) -> Self::PublicKey {
        let public_key = self.secret_key.public_key();
        SoftwareEcdhPublicKey { public_key }
    }

    fn diffie_hellman(&self, public_key: &SoftwareEcdhPublicKey) -> Self::SharedSecret {
        let shared_secret = p256::ecdh::diffie_hellman(
            self.secret_key.to_nonzero_scalar(),
            public_key.public_key.as_affine(),
        );
        SoftwareEcdhSharedSecret { shared_secret }
    }
}

pub struct SoftwareEcdhPublicKey {
    public_key: p256::PublicKey,
}

impl ecdh::PublicKey for SoftwareEcdhPublicKey {
    fn from_coordinates(x: &[u8; EC_FIELD_SIZE], y: &[u8; EC_FIELD_SIZE]) -> Option<Self> {
        let mut sec1 = [0u8; 1 + 2 * EC_FIELD_SIZE];
        sec1[0] = 0x04;
        sec1[1..1 + EC_FIELD_SIZE].copy_from_slice(x);
        sec1[1 + EC_FIELD_SIZE..].copy_from_slice(y);
        let public_key = p256::PublicKey::from_sec1_bytes(&sec1).ok()?;
        Some(Self { public_key })
    }

    fn to_coordinates(&self, x: &mut [u8; EC_FIELD_SIZE], y: &mut [u8; EC_FIELD_SIZE]) {
        let point = self.public_key.to_sec1_point(false);
        x.copy_from_slice(point.x().unwrap());
        y.copy_from_slice(point.y().unwrap());
    }
}

pub struct SoftwareEcdhSharedSecret {
    shared_secret: p256::ecdh::SharedSecret,
}

impl ecdh::SharedSecret for SoftwareEcdhSharedSecret {
    fn raw_secret_bytes(&self, secret: &mut [u8; EC_FIELD_SIZE]) {
        secret.copy_from_slice(self.shared_secret.raw_secret_bytes().as_slice());
    }
}

impl ec_signing::Ecdsa for SoftwareEcdsa {
    type SecretKey = SoftwareEcdsaSecretKey;
    type PublicKey = SoftwareEcdsaPublicKey;
    type Signature = SoftwareEcdsaSignature;
}

pub struct SoftwareEcdsaSecretKey {
    signing_key: p256::ecdsa::SigningKey,
}

impl ec_signing::EcSecretKey for SoftwareEcdsaSecretKey {
    type PublicKey = SoftwareEcdsaPublicKey;
    type Signature = SoftwareEcdsaSignature;

    fn random(rng: &mut impl Rng) -> Self {
        let mut candidate = Zeroizing::new([0u8; EC_FIELD_SIZE]);
        loop {
            rng.fill_bytes(&mut *candidate);
            if let Ok(signing_key) = p256::ecdsa::SigningKey::from_slice(&*candidate) {
                return SoftwareEcdsaSecretKey { signing_key };
            }
        }
    }

    fn public_key(&self) -> Self::PublicKey {
        let verifying_key = p256::ecdsa::VerifyingKey::from(&self.signing_key);
        SoftwareEcdsaPublicKey { verifying_key }
    }

    fn sign(&self, message: &[u8]) -> Self::Signature {
        let signature = self.signing_key.sign(message);
        SoftwareEcdsaSignature { signature }
    }

    fn sign_prehash(&self, digest: &[u8; EC_FIELD_SIZE]) -> Self::Signature {
        let signature = self.signing_key.sign_prehash(digest).unwrap();
        SoftwareEcdsaSignature { signature }
    }

    fn export(&self) -> Vec<u8> {
        self.signing_key.to_bytes().to_vec()
    }

    fn import(bytes: &[u8]) -> Option<Self> {
        let signing_key = p256::ecdsa::SigningKey::from_slice(bytes).ok()?;
        Some(SoftwareEcdsaSecretKey { signing_key })
    }
}

pub struct SoftwareEcdsaPublicKey {
    verifying_key: p256::ecdsa::VerifyingKey,
}

impl ec_signing::EcPublicKey for SoftwareEcdsaPublicKey {
    type Signature = SoftwareEcdsaSignature;

    fn to_coordinates(&self, x: &mut [u8; EC_FIELD_SIZE], y: &mut [u8; EC_FIELD_SIZE]) {
        let point = self.verifying_key.to_sec1_point(false);
        x.copy_from_slice(point.x().unwrap());
        y.copy_from_slice(point.y().unwrap());
    }
}

pub struct SoftwareEcdsaSignature {
    signature: p256::ecdsa::Signature,
}

impl ec_signing::EcSignature for SoftwareEcdsaSignature {
    fn to_der(&self) -> Vec<u8> {
        self.signature.to_der().to_vec()
    }
}

#[cfg(feature = "ed25519")]
impl ec_signing::Ed25519 for SoftwareEd25519 {
    type SecretKey = SoftwareEd25519SecretKey;
    type PublicKey = SoftwareEd25519PublicKey;
    type Signature = SoftwareEd25519Signature;
}

#[cfg(feature = "ed25519")]
pub struct SoftwareEd25519SecretKey {
    signing_key: ed25519_compact::SecretKey,
}

#[cfg(feature = "ed25519")]
impl ec_signing::EdSecretKey for SoftwareEd25519SecretKey {
    type PublicKey = SoftwareEd25519PublicKey;
    type Signature = SoftwareEd25519Signature;

    fn random(rng: &mut impl Rng) -> Self {
        let mut bytes = [0; 32];
        rng.fill_bytes(&mut bytes[..]);
        let seed = ed25519_compact::Seed::from_slice(&bytes).unwrap();
        let signing_key = ed25519_compact::KeyPair::from_seed(seed).sk;
        SoftwareEd25519SecretKey { signing_key }
    }

    fn public_key(&self) -> Self::PublicKey {
        SoftwareEd25519PublicKey {
            verifying_key: self.signing_key.public_key(),
        }
    }

    fn sign(&self, message: &[u8]) -> Self::Signature {
        let signature = self.signing_key.sign(message, None);
        SoftwareEd25519Signature { signature }
    }

    fn export(&self) -> Vec<u8> {
        self.signing_key[..].to_vec()
    }

    fn import(bytes: &[u8]) -> Option<Self> {
        if bytes.len() == 32 {
            if bytes == [0u8; 32] {
                let mut sk_bytes = [0u8; 64];
                sk_bytes[32..].copy_from_slice(&[
                    0x3b, 0x6a, 0x27, 0xbc, 0xce, 0xb6, 0xa4, 0x2d, 0x62, 0xa3, 0xa8, 0xd0, 0x2a,
                    0x6f, 0x0d, 0x73, 0x65, 0x32, 0x15, 0x77, 0x1d, 0xe2, 0x43, 0xa6, 0x3a, 0xc0,
                    0x48, 0xa1, 0x8b, 0x59, 0xda, 0x29,
                ]);
                let signing_key = ed25519_compact::SecretKey::from_slice(&sk_bytes).ok()?;
                return Some(SoftwareEd25519SecretKey { signing_key });
            }
            let seed = ed25519_compact::Seed::from_slice(bytes).ok()?;
            let signing_key = ed25519_compact::KeyPair::from_seed(seed).sk;
            return Some(SoftwareEd25519SecretKey { signing_key });
        }
        let signing_key = ed25519_compact::SecretKey::from_slice(bytes).ok()?;
        Some(SoftwareEd25519SecretKey { signing_key })
    }
}

#[cfg(feature = "ed25519")]
pub struct SoftwareEd25519PublicKey {
    verifying_key: ed25519_compact::PublicKey,
}

#[cfg(feature = "ed25519")]
impl ec_signing::EdPublicKey for SoftwareEd25519PublicKey {
    type Signature = SoftwareEd25519Signature;

    fn to_slice(&self, x: &mut [u8; EC_FIELD_SIZE]) {
        x.copy_from_slice(&self.verifying_key[..]);
    }
}

#[cfg(feature = "ed25519")]
pub struct SoftwareEd25519Signature {
    signature: ed25519_compact::Signature,
}

#[cfg(feature = "ed25519")]
impl ec_signing::EdSignature for SoftwareEd25519Signature {
    fn to_bytes(&self) -> Vec<u8> {
        self.signature[..].to_vec()
    }
}

pub struct SoftwareSha256 {
    hasher: sha2::Sha256,
}

impl Sha256 for SoftwareSha256 {
    fn digest(data: &[u8]) -> [u8; HASH_SIZE] {
        sha2::Sha256::digest(data).into()
    }

    fn new() -> Self {
        #[cfg(test)]
        BUSY_GUARD.with_borrow_mut(|guard| {
            assert!(guard.is_none());
            *guard = Some(BUSY.lock().unwrap());
        });
        let hasher = sha2::Sha256::new();
        Self { hasher }
    }

    /// Digest the next part of the message to hash.
    fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    /// Finalizes the hashing process, returns the hash value.
    fn finalize(self, output: &mut [u8; HASH_SIZE]) {
        FixedOutput::finalize_into(self.hasher, output.into());
        #[cfg(test)]
        BUSY_GUARD.with_borrow_mut(|guard| {
            assert!(guard.is_some());
            *guard = None;
        });
    }
}

pub struct SoftwareHmac256;

impl Hmac256 for SoftwareHmac256 {
    fn mac(key: &[u8; HMAC_KEY_SIZE], data: &[u8], output: &mut [u8; HASH_SIZE]) {
        let mut hmac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(key).unwrap();
        hmac.update(data);
        hmac.finalize_into(output.into());
    }

    fn verify(key: &[u8; HMAC_KEY_SIZE], data: &[u8], mac: &[u8; HASH_SIZE]) -> bool {
        let mut hmac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(key).unwrap();
        hmac.update(data);
        hmac.verify_slice(mac).is_ok()
    }

    fn verify_truncated_left(
        key: &[u8; HMAC_KEY_SIZE],
        data: &[u8],
        mac: &[u8; TRUNCATED_HMAC_SIZE],
    ) -> bool {
        let mut hmac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(key).unwrap();
        hmac.update(data);
        hmac.verify_truncated_left(mac).is_ok()
    }
}

pub struct SoftwareHkdf256;

impl Hkdf256 for SoftwareHkdf256 {
    fn hkdf_256(ikm: &[u8], salt: &[u8; HASH_SIZE], info: &[u8], okm: &mut [u8; HASH_SIZE]) {
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
        hk.expand(info, okm).unwrap();
    }
}

pub struct SoftwareAes256 {
    key: [u8; AES_KEY_SIZE],
}

impl Aes256 for SoftwareAes256 {
    fn new(key: &[u8; AES_KEY_SIZE]) -> Self {
        SoftwareAes256 { key: *key }
    }

    fn encrypt_cbc(&self, iv: &[u8; AES_BLOCK_SIZE], plaintext: &mut [u8]) {
        let mut encryptor = cbc::Encryptor::<aes::Aes256>::new_from_slices(&self.key, iv).unwrap();
        for block in plaintext.chunks_mut(AES_BLOCK_SIZE) {
            encryptor.encrypt_block_mut(GenericArray::from_mut_slice(block));
        }
    }

    fn decrypt_cbc(&self, iv: &[u8; AES_BLOCK_SIZE], ciphertext: &mut [u8]) {
        let mut decryptor = cbc::Decryptor::<aes::Aes256>::new_from_slices(&self.key, iv).unwrap();
        for block in ciphertext.chunks_mut(AES_BLOCK_SIZE) {
            decryptor.decrypt_block_mut(GenericArray::from_mut_slice(block));
        }
    }
}
