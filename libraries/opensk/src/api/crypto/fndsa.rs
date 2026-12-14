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

//! Draft NIST FIPS 206 FN-DSA (Falcon) post-quantum signature algorithms
//! aligned with `draft-ietf-cose-falcon-07`:
//! - `FN-DSA-512` (`logn = 9`, COSE `-59`, 897B pk, 666B padded sig, NIST security level I)
//! - `FN-DSA-1024` (`logn = 10`, COSE `-60`, 1793B pk, 1280B padded sig, NIST security level V)

use crate::api::rng::Rng;
use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryFrom;
use fn_dsa::{
    CryptoRng, DomainContext, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW, RngCore, RngError,
    SHAKE256, SigningWorkspace, keygen_with_alloc, sign_key_size, sign_with_workspace,
    signature_size, vrfy_key_from_sign_key_with_alloc, vrfy_key_size,
};

pub use fn_dsa::FLOAT_PROFILE;
#[cfg(feature = "fndsa-progress")]
pub use fn_dsa::set_progress_callback;
/// A bare 32-byte seed always means v1, including pre-versioning credentials.
/// Future expansion rules require a separate tagged encoding and decoder.
pub const KEYGEN_VERSION: u8 = 1;
pub const BACKEND: &str = fn_dsa::SIGNING_BACKEND;
pub const SELF_CHECK: bool = cfg!(feature = "fndsa-self-check");

#[cfg(feature = "std")]
std::thread_local! {
    static SCRATCH: core::cell::Cell<SigningWorkspace> = core::cell::Cell::default();
}

/// The size in bytes of the compact FN-DSA key generation seed.
pub const FN_DSA_SEED_SIZE: usize = 32;

/// FN-DSA-512 (`logn = 9`) public key size in bytes.
pub const FN_DSA_512_PK_SIZE: usize = vrfy_key_size(FN_DSA_LOGN_512);
/// FN-DSA-512 (`logn = 9`) signing key size in bytes.
pub const FN_DSA_512_SK_SIZE: usize = sign_key_size(FN_DSA_LOGN_512);
/// FN-DSA-512 (`logn = 9`) signature size in bytes.
pub const FN_DSA_512_SIG_SIZE: usize = signature_size(FN_DSA_LOGN_512);

/// FN-DSA-1024 (`logn = 10`) public key size in bytes.
pub const FN_DSA_1024_PK_SIZE: usize = vrfy_key_size(FN_DSA_LOGN_1024);
/// FN-DSA-1024 (`logn = 10`) signing key size in bytes.
pub const FN_DSA_1024_SK_SIZE: usize = sign_key_size(FN_DSA_LOGN_1024);
/// FN-DSA-1024 (`logn = 10`) signature size in bytes.
pub const FN_DSA_1024_SIG_SIZE: usize = signature_size(FN_DSA_LOGN_1024);

/// NIST FIPS 206 (draft) FN-DSA parameter set variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnDsaVariant {
    FnDsa512,
    FnDsa1024,
}

impl FnDsaVariant {
    /// Returns the base-2 logarithm of the polynomial degree (`9` for 512, `10` for 1024).
    pub const fn logn(self) -> u32 {
        match self {
            FnDsaVariant::FnDsa512 => FN_DSA_LOGN_512,
            FnDsaVariant::FnDsa1024 => FN_DSA_LOGN_1024,
        }
    }

    /// Returns the encoded signing key size in bytes.
    pub const fn sign_key_len(self) -> usize {
        sign_key_size(self.logn())
    }

    /// Returns the encoded verifying (public) key size in bytes.
    pub const fn vrfy_key_len(self) -> usize {
        vrfy_key_size(self.logn())
    }

    /// Returns the encoded signature size in bytes.
    pub const fn signature_len(self) -> usize {
        signature_size(self.logn())
    }
}

/// Deterministic NIST FIPS 202 `SHAKE256` DRBG adapter implementing `fn_dsa::RngCore`.
struct Shake256Drbg(SHAKE256);

impl Shake256Drbg {
    fn from_seed_bytes(seed: &[u8; FN_DSA_SEED_SIZE]) -> Self {
        let mut sh = SHAKE256::new();
        sh.inject(seed);
        sh.flip();
        Self(sh)
    }
}

impl CryptoRng for Shake256Drbg {}

impl RngCore for Shake256Drbg {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.extract(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// Compact FN-DSA signing key backed by a 32-byte seed generated from the NIST DRBG
/// (`HMAC_DRBG`), with cached encoded key material in RAM so `make_credential` does not
/// repeat NTRU key generation across `new()`, `get_pub_key()`, and `sign_and_encode()`.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct FnDsaSecretKey {
    #[zeroize(skip)]
    variant: FnDsaVariant,
    // Imported encoded keys cannot be inverted to a key-generation seed.
    seed: Option<[u8; FN_DSA_SEED_SIZE]>,
    sign_key: Vec<u8>,
    vrfy_key: Vec<u8>,
}

impl core::fmt::Debug for FnDsaSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FnDsaSecretKey")
            .field("variant", &self.variant)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FnDsaError {
    ContextTooLong,
    EntropyUnavailable,
    SigningFailed,
    VerificationFailed,
}

impl PartialEq for FnDsaSecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.variant == other.variant && self.seed == other.seed && self.sign_key == other.sign_key
    }
}

impl Eq for FnDsaSecretKey {}

#[cfg(test)]
#[path = "fndsa_precomputed.rs"]
mod fndsa_precomputed;

#[inline(never)]
fn expand_seed_v1(variant: FnDsaVariant, seed: &[u8; FN_DSA_SEED_SIZE]) -> (Vec<u8>, Vec<u8>) {
    let logn = variant.logn();
    let mut sign_key = vec![0u8; variant.sign_key_len()];
    let mut vrfy_key = vec![0u8; variant.vrfy_key_len()];
    let mut drbg = Shake256Drbg::from_seed_bytes(seed);
    keygen_with_alloc(logn, &mut drbg, &mut sign_key, &mut vrfy_key);
    (sign_key, vrfy_key)
}

impl FnDsaSecretKey {
    /// Generates a new random FN-DSA secret key for the specified parameter set
    /// using an independent 32-byte seed from the NIST SP 800-90A `HMAC_DRBG` (`rng`)
    /// expanded via `SHAKE256` and `keygen_with_alloc`.
    #[inline(never)]
    pub fn try_random(rng: &mut impl Rng, variant: FnDsaVariant) -> Result<Self, FnDsaError> {
        let mut seed = zeroize::Zeroizing::new([0u8; FN_DSA_SEED_SIZE]);
        rng.try_fill_bytes(&mut seed[..])
            .map_err(|_| FnDsaError::EntropyUnavailable)?;
        Ok(Self::from_seed_v1(variant, &seed))
    }

    fn from_seed_v1(variant: FnDsaVariant, seed: &[u8; FN_DSA_SEED_SIZE]) -> Self {
        let (sign_key, vrfy_key) = expand_seed_v1(variant, seed);
        Self {
            variant,
            seed: Some(*seed),
            sign_key,
            vrfy_key,
        }
    }

    /// Full encoded imports have no recoverable generation version.
    pub fn keygen_version(&self) -> Option<u8> {
        self.seed.as_ref().map(|_| KEYGEN_VERSION)
    }

    /// Returns the FN-DSA parameter set variant.
    pub fn variant(&self) -> FnDsaVariant {
        self.variant
    }

    /// Returns the serialized FN-DSA verifying (public) key bytes.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.vrfy_key.clone()
    }

    /// Supply the authenticator RNG in production and a reproducible RNG for KATs.
    pub fn sign(
        &self,
        rng: &mut (impl CryptoRng + RngCore),
        message: &[u8],
    ) -> Result<Vec<u8>, FnDsaError> {
        self.sign_with_ctx(rng, message, &[])
    }

    #[inline(never)]
    pub fn sign_with_ctx(
        &self,
        rng: &mut (impl CryptoRng + RngCore),
        message: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>, FnDsaError> {
        if ctx.len() > u8::MAX as usize {
            return Err(FnDsaError::ContextTooLong);
        }
        let mut sig = vec![0u8; self.variant.signature_len()];
        let domain = DomainContext(ctx);
        #[cfg(feature = "std")]
        let mut scratch = SCRATCH.with(|slot| slot.take());
        #[cfg(not(feature = "std"))]
        let mut scratch = SigningWorkspace::default();
        let result = sign_with_workspace(
            &self.sign_key,
            rng,
            &domain,
            &HASH_ID_RAW,
            message,
            &mut sig,
            &mut scratch,
        );
        #[cfg(feature = "std")]
        SCRATCH.with(|slot| slot.set(scratch));
        result.ok_or(FnDsaError::SigningFailed)?;
        #[cfg(feature = "fndsa-self-check")]
        {
            use fn_dsa::{VerifyingKey, VerifyingKeyStandard};
            let vk = VerifyingKeyStandard::decode(&self.vrfy_key)
                .ok_or(FnDsaError::VerificationFailed)?;
            if !vk.verify(&sig, &domain, &HASH_ID_RAW, message) {
                return Err(FnDsaError::VerificationFailed);
            }
        }
        Ok(sig)
    }

    /// Return a compact seed only when it reproduces this exact key.
    /// Full encoded imports remain full length and cannot fit a compact credential ID.
    pub fn export(&self) -> Vec<u8> {
        match &self.seed {
            Some(seed) => seed.to_vec(),
            None => self.sign_key.clone(),
        }
    }

    /// Imports an FN-DSA secret key from either its 32-byte seed representation or its
    /// full encoded signing key bytes.
    #[inline(never)]
    pub fn import(variant: FnDsaVariant, bytes: &[u8]) -> Option<Self> {
        // Dispatch by encoding, never by the currently selected signing backend.
        if let Ok(seed) = <&[u8; FN_DSA_SEED_SIZE]>::try_from(bytes) {
            return Some(Self::from_seed_v1(variant, seed));
        }
        if bytes.len() == variant.sign_key_len() {
            let mut vrfy_key = vec![0u8; variant.vrfy_key_len()];
            vrfy_key_from_sign_key_with_alloc(bytes, &mut vrfy_key)?;
            return Some(Self {
                variant,
                seed: None,
                sign_key: bytes.to_vec(),
                vrfy_key,
            });
        }
        None
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::env::Env;
    use crate::env::test::TestEnv;
    use fn_dsa::{VerifyingKey, VerifyingKeyStandard};

    #[cfg(all(
        feature = "fndsa-progress",
        feature = "fndsa-float-hardened",
        feature = "std"
    ))]
    #[test]
    fn test_fndsa_progress_during_keygen_import_and_signing() {
        std::thread_local! {
            static TICKS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
        }
        set_progress_callback(|| TICKS.with(|n| n.set(n.get() + 1)));
        let mut env = TestEnv::default();
        for variant in [FnDsaVariant::FnDsa512, FnDsaVariant::FnDsa1024] {
            TICKS.set(0);
            let key = FnDsaSecretKey::try_random(env.rng(), variant).unwrap();
            assert!(TICKS.replace(0) > 1);
            let restored = FnDsaSecretKey::import(variant, &key.export()).unwrap();
            assert!(TICKS.replace(0) > 1);
            restored.sign(env.rng(), b"check progress").unwrap();
            assert!(TICKS.replace(0) > 1);
        }
    }

    #[test]
    fn test_fndsa512_keygen_export_import_sign_verify() {
        let mut env = TestEnv::default();
        let sk = FnDsaSecretKey::try_random(env.rng(), FnDsaVariant::FnDsa512).unwrap();
        let pk_bytes = sk.public_key_bytes();
        assert_eq!(pk_bytes.len(), FN_DSA_512_PK_SIZE);

        let exported = sk.export();
        assert_eq!(exported.len(), FN_DSA_SEED_SIZE);
        let sk_imported =
            FnDsaSecretKey::import(FnDsaVariant::FnDsa512, &exported).expect("import seed");
        assert_eq!(sk, sk_imported);
        assert_eq!(sk_imported.public_key_bytes(), pk_bytes);

        let msg = b"CTAP2 WebAuthn FN-DSA-512 assertion challenge";
        let sig = sk.sign(env.rng(), msg).unwrap();
        assert_eq!(sig.len(), FN_DSA_512_SIG_SIZE);

        let vk = VerifyingKeyStandard::decode(&pk_bytes).expect("decode vrfy key");
        assert!(vk.verify(&sig, &DomainContext(&[]), &HASH_ID_RAW, msg));
        assert!(!vk.verify(&sig, &DomainContext(&[]), &HASH_ID_RAW, b"tampered"));
    }

    #[test]
    fn test_fndsa1024_keygen_export_import_sign_verify() {
        let mut env = TestEnv::default();
        let sk = FnDsaSecretKey::try_random(env.rng(), FnDsaVariant::FnDsa1024).unwrap();
        let pk_bytes = sk.public_key_bytes();
        assert_eq!(pk_bytes.len(), FN_DSA_1024_PK_SIZE);

        let exported = sk.export();
        assert_eq!(exported.len(), FN_DSA_SEED_SIZE);
        let sk_imported =
            FnDsaSecretKey::import(FnDsaVariant::FnDsa1024, &exported).expect("import seed");
        assert_eq!(sk, sk_imported);

        let msg = b"CTAP2 WebAuthn FN-DSA-1024 assertion challenge";
        let sig = sk.sign(env.rng(), msg).unwrap();
        assert_eq!(sig.len(), FN_DSA_1024_SIG_SIZE);

        let vk = VerifyingKeyStandard::decode(&pk_bytes).expect("decode vrfy key");
        assert!(vk.verify(&sig, &DomainContext(&[]), &HASH_ID_RAW, msg));
        assert!(!vk.verify(&sig, &DomainContext(&[]), &HASH_ID_RAW, b"tampered"));
    }

    #[test]
    fn test_fndsa_random_keys_are_independent_and_not_precomputed() {
        let mut env = TestEnv::default();
        for variant in [FnDsaVariant::FnDsa512, FnDsaVariant::FnDsa1024] {
            let mut seeds = Vec::new();
            let mut pubkeys = Vec::new();
            for _ in 0..8 {
                let sk = FnDsaSecretKey::try_random(env.rng(), variant).unwrap();
                let seed = sk.export();
                let pk = sk.public_key_bytes();
                assert!(!seeds.contains(&seed), "duplicate FN-DSA seed generated");
                assert!(
                    !pubkeys.contains(&pk),
                    "duplicate FN-DSA public key generated"
                );
                match variant {
                    FnDsaVariant::FnDsa512 => {
                        for (pre_s, _, pre_pk) in &fndsa_precomputed::PRECOMPUTED_FNDSA512 {
                            assert_ne!(seed.as_slice(), pre_s.as_slice());
                            assert_ne!(pk.as_slice(), pre_pk.as_slice());
                        }
                    }
                    FnDsaVariant::FnDsa1024 => {
                        for (pre_s, _, pre_pk) in &fndsa_precomputed::PRECOMPUTED_FNDSA1024 {
                            assert_ne!(seed.as_slice(), pre_s.as_slice());
                            assert_ne!(pk.as_slice(), pre_pk.as_slice());
                        }
                    }
                }
                seeds.push(seed);
                pubkeys.push(pk);
            }
        }
    }
    #[test]
    fn test_fndsa_encoded_roundtrip_context_and_randomness() {
        let mut env = TestEnv::default();
        for variant in [FnDsaVariant::FnDsa512, FnDsaVariant::FnDsa1024] {
            let key = FnDsaSecretKey::import(variant, &[42; 32]).unwrap();
            let full = FnDsaSecretKey::import(variant, &key.sign_key).unwrap();
            assert_eq!(full.export(), key.sign_key);
            let restored = FnDsaSecretKey::import(variant, &full.export()).unwrap();
            assert_eq!(restored.vrfy_key, key.vrfy_key);
            assert_eq!(
                restored.sign_with_ctx(env.rng(), b"check", &[0; 256]),
                Err(FnDsaError::ContextTooLong)
            );
            let ctx = [1; 255];
            let vk = VerifyingKeyStandard::decode(&key.vrfy_key).unwrap();
            let a = restored.sign_with_ctx(env.rng(), b"check", &ctx).unwrap();
            let b = restored.sign_with_ctx(env.rng(), b"check", &ctx).unwrap();
            assert_ne!(a, b);
            for sig in [a, b] {
                assert!(vk.verify(&sig, &DomainContext(&ctx), &HASH_ID_RAW, b"check"));
                assert!(!vk.verify(&sig, &DomainContext(&[]), &HASH_ID_RAW, b"check"));
            }
        }
    }
    // Regression digests from 6767de8's native sign_with_alloc with supplied
    // SHAKE256 randomness. These are OpenSK vectors, not NIST validation vectors.
    #[test]
    fn test_fndsa_binary64_vectors() {
        let expected: [[u8; 32]; 2] = [
            [
                244, 236, 167, 229, 115, 200, 51, 75, 126, 29, 199, 158, 131, 64, 76, 176, 150,
                142, 60, 72, 82, 253, 197, 166, 150, 37, 229, 17, 0, 135, 222, 100,
            ],
            [
                172, 118, 36, 93, 74, 54, 46, 218, 145, 206, 88, 148, 82, 86, 120, 33, 247, 34, 8,
                52, 36, 100, 92, 9, 2, 237, 132, 167, 218, 55, 224, 109,
            ],
        ];
        for (v, want) in [FnDsaVariant::FnDsa512, FnDsaVariant::FnDsa1024]
            .into_iter()
            .zip(expected)
        {
            let key = FnDsaSecretKey::import(v, &[42; 32]).unwrap();
            let mut rng = Shake256Drbg::from_seed_bytes(&[99; 32]);
            let sig = key.sign(&mut rng, b"OpenSK binary64").unwrap();
            let mut sh = SHAKE256::new();
            sh.inject(&sig);
            sh.flip();
            let mut got = [0; 32];
            sh.extract(&mut got);
            assert_eq!(got, want);
        }
    }
    #[cfg(feature = "fndsa-self-check")]
    #[test]
    fn test_fndsa_self_check_rejects_unrelated_public_key() {
        let mut key = FnDsaSecretKey::import(FnDsaVariant::FnDsa512, &[42; 32]).unwrap();
        key.vrfy_key.fill(0);
        let mut env = TestEnv::default();
        assert_eq!(
            key.sign(env.rng(), b"test"),
            Err(FnDsaError::VerificationFailed)
        );
    }
    #[cfg(feature = "std")]
    #[test]
    #[ignore = "release-mode cross-backend regression corpus"]
    fn test_fndsa_corpus() {
        let count = if std::env::var_os("FNDSA_EXTENDED").is_some() {
            1000
        } else {
            100
        };
        for v in [FnDsaVariant::FnDsa512, FnDsaVariant::FnDsa1024] {
            let mut keys = SHAKE256::new();
            let mut signatures = SHAKE256::new();
            for i in 0..count as u32 {
                let mut seed = [0x5a; 32];
                seed[..4].copy_from_slice(&i.to_le_bytes());
                let key = FnDsaSecretKey::import(v, &seed).unwrap();
                keys.inject(&key.vrfy_key);
                seed[31] ^= 1;
                let mut rng = Shake256Drbg::from_seed_bytes(&seed);
                let ctx = &seed[..i as usize % 33];
                let msg = i.to_be_bytes();
                let sig = key.sign_with_ctx(&mut rng, &msg, ctx).unwrap();
                signatures.inject(&sig);
                let vk = VerifyingKeyStandard::decode(&key.vrfy_key).unwrap();
                assert!(vk.verify(&sig, &DomainContext(ctx), &HASH_ID_RAW, &msg));
            }
            // SHAKE256 digests frozen against the native c4eef0d implementation.
            let expected = match (v, count) {
                (FnDsaVariant::FnDsa512, 100) => [
                    [
                        92, 178, 72, 231, 90, 181, 87, 15, 148, 178, 155, 212, 4, 36, 43, 219, 118,
                        50, 185, 18, 238, 82, 153, 207, 252, 83, 51, 189, 223, 54, 232, 112,
                    ],
                    [
                        217, 63, 165, 66, 189, 8, 246, 110, 197, 67, 85, 10, 41, 227, 185, 179,
                        240, 148, 76, 92, 239, 244, 174, 132, 11, 59, 224, 70, 32, 13, 116, 20,
                    ],
                ],
                (FnDsaVariant::FnDsa1024, 100) => [
                    [
                        91, 57, 253, 54, 119, 34, 173, 93, 175, 219, 145, 216, 217, 76, 88, 11, 68,
                        29, 10, 21, 102, 181, 209, 112, 35, 202, 104, 241, 127, 223, 167, 130,
                    ],
                    [
                        182, 101, 111, 21, 208, 25, 121, 132, 36, 45, 80, 51, 101, 100, 35, 40, 27,
                        151, 230, 42, 154, 69, 11, 162, 179, 83, 98, 94, 144, 49, 135, 149,
                    ],
                ],
                (FnDsaVariant::FnDsa512, 1000) => [
                    [
                        238, 172, 210, 159, 170, 128, 224, 116, 100, 177, 223, 49, 19, 38, 192,
                        177, 237, 110, 31, 168, 91, 64, 21, 205, 81, 234, 36, 183, 87, 31, 93, 171,
                    ],
                    [
                        220, 246, 45, 204, 39, 234, 27, 194, 208, 95, 160, 132, 37, 127, 70, 81,
                        40, 83, 75, 181, 77, 150, 118, 212, 111, 14, 156, 130, 187, 133, 158, 229,
                    ],
                ],
                (FnDsaVariant::FnDsa1024, 1000) => [
                    [
                        211, 4, 207, 244, 9, 205, 220, 151, 48, 91, 190, 217, 180, 223, 161, 54,
                        234, 234, 172, 87, 88, 249, 211, 153, 198, 62, 219, 180, 217, 188, 114,
                        178,
                    ],
                    [
                        225, 29, 133, 153, 191, 11, 186, 84, 230, 221, 83, 8, 228, 21, 70, 246,
                        145, 69, 14, 255, 31, 48, 88, 63, 52, 225, 114, 75, 224, 33, 20, 16,
                    ],
                ],
                _ => unreachable!(),
            };
            for (mut hash, want) in [keys, signatures].into_iter().zip(expected) {
                let mut digest = [0; 32];
                hash.flip();
                hash.extract(&mut digest);
                assert_eq!(digest, want);
            }
        }
    }

    #[test]
    fn test_fndsa_legacy_pool_compatibility() {
        for (seed, _, pk) in fndsa_precomputed::PRECOMPUTED_FNDSA512 {
            assert_eq!(
                FnDsaSecretKey::import(FnDsaVariant::FnDsa512, &seed)
                    .unwrap()
                    .vrfy_key,
                pk
            );
        }
        for (seed, _, pk) in fndsa_precomputed::PRECOMPUTED_FNDSA1024 {
            assert_eq!(
                FnDsaSecretKey::import(FnDsaVariant::FnDsa1024, &seed)
                    .unwrap()
                    .vrfy_key,
                pk
            );
        }
    }

    #[test]
    fn test_fndsa_failure_paths() {
        struct Broken;
        impl CryptoRng for Broken {}
        impl Rng for Broken {}
        impl RngCore for Broken {
            fn next_u32(&mut self) -> u32 {
                unreachable!()
            }
            fn next_u64(&mut self) -> u64 {
                unreachable!()
            }
            fn fill_bytes(&mut self, _: &mut [u8]) {
                unreachable!()
            }
            fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
                out[0] = 1;
                Err(core::num::NonZeroU32::new(RngError::CUSTOM_START)
                    .unwrap()
                    .into())
            }
        }
        for v in [FnDsaVariant::FnDsa512, FnDsaVariant::FnDsa1024] {
            assert_eq!(
                FnDsaSecretKey::try_random(&mut Broken, v),
                Err(FnDsaError::EntropyUnavailable)
            );
            let key = FnDsaSecretKey::import(v, &[42; 32]).unwrap();
            assert_eq!(key.keygen_version(), Some(1));
            assert_eq!(
                key.sign(&mut Broken, b"test"),
                Err(FnDsaError::SigningFailed)
            );
            assert!(FnDsaSecretKey::import(v, &[2; 33]).is_none());
            let mut bad = key.sign_key.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(FnDsaSecretKey::import(v, &bad).is_none());
        }
    }
}
