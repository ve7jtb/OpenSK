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

//! PQ/T Hybrid Composite Signatures for COSE (`draft-ietf-jose-pq-composite-sigs-07`
//! and `RFC 10073`).
//!
//! Implements the non-256-bit-curve COSE composite signature algorithms:
//! - `ML-DSA-65-ES384` (`-56`)
//! - `ML-DSA-87-ES384` (`-57`)

use crate::api::crypto::es384::{ES384_FIELD_SIZE, Es384SecretKey};
use crate::api::crypto::mldsa::{
    ML_DSA_65_PK_SIZE, ML_DSA_87_PK_SIZE, ML_DSA_SEED_SIZE, MlDsaSecretKey, MlDsaVariant,
};
use crate::env::Env;
use alloc::vec::Vec;
use sha2::{Digest, Sha512};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

/// Fixed 32-byte ASCII prefix `"CompositeAlgorithmSignatures2025"` (`0x436f...32303235`).
pub const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// Domain separator labels from `RFC 10073` / `draft-ietf-jose-pq-composite-sigs-07`.
pub const LABEL_MLDSA65_ES384: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";
pub const LABEL_MLDSA87_ES384: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// Serialized composite public key sizes (`mldsaPK || tradPK`).
pub const ML_DSA_65_ES384_PK_SIZE: usize = ML_DSA_65_PK_SIZE + 1 + 2 * ES384_FIELD_SIZE; // 1952 + 97 = 2049
pub const ML_DSA_87_ES384_PK_SIZE: usize = ML_DSA_87_PK_SIZE + 1 + 2 * ES384_FIELD_SIZE; // 2592 + 97 = 2689

/// RFC 5915 `ECPrivateKey` DER header/footer for P-384 (`secp384r1`, OID `1.3.132.0.34`, 64 bytes total).
const P384_RFC5915_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const P384_RFC5915_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// COSE PQ/T composite signature algorithm variants (`draft-ietf-jose-pq-composite-sigs-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompositeVariant {
    MlDsa65Es384,
    MlDsa87Es384,
}

impl CompositeVariant {
    /// Returns the underlying ML-DSA parameter set for this composite algorithm.
    pub const fn mldsa_variant(self) -> MlDsaVariant {
        match self {
            Self::MlDsa65Es384 => MlDsaVariant::MlDsa65,
            Self::MlDsa87Es384 => MlDsaVariant::MlDsa87,
        }
    }

    /// Returns the ASCII domain separator label (`Label`) for this composite algorithm.
    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa65Es384 => LABEL_MLDSA65_ES384,
            Self::MlDsa87Es384 => LABEL_MLDSA87_ES384,
        }
    }

    /// Returns the expected serialized public key length (`mldsaPK || tradPK`).
    pub const fn public_key_size(self) -> usize {
        match self {
            Self::MlDsa65Es384 => ML_DSA_65_ES384_PK_SIZE,
            Self::MlDsa87Es384 => ML_DSA_87_ES384_PK_SIZE,
        }
    }

    /// Builds the composite message representative:
    /// `M' = Prefix || Label || len(ctx) || ctx || PH(M)` with empty context (`ctx = b""`)
    /// and `PH = SHA-512`.
    pub fn build_message_prime(self, message: &[u8]) -> Vec<u8> {
        let label = self.label();
        let mut m_prime = Vec::with_capacity(COMPOSITE_PREFIX.len() + label.len() + 1 + 64);
        m_prime.extend_from_slice(COMPOSITE_PREFIX);
        m_prime.extend_from_slice(label);
        m_prime.push(0x00); // len(ctx) = 0 in JOSE/COSE
        let ph = Sha512::digest(message);
        m_prime.extend_from_slice(&ph);
        m_prime
    }
}

/// Composite private key combining an `MlDsaSecretKey` (`ML-DSA-65` or `ML-DSA-87`)
/// and a traditional P-384 `Es384SecretKey`.
pub struct CompositeSecretKey {
    variant: CompositeVariant,
    mldsa: MlDsaSecretKey,
    trad: Es384SecretKey,
    seed: Option<[u8; ML_DSA_SEED_SIZE]>,
}

#[cfg(test)]
impl PartialEq for CompositeSecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.variant == other.variant && self.export() == other.export()
    }
}

impl CompositeSecretKey {
    /// Derives both component private keys deterministically from a 32-byte master seed.
    pub fn from_master_seed(
        variant: CompositeVariant,
        master_seed: [u8; ML_DSA_SEED_SIZE],
    ) -> Option<Self> {
        let mut hasher = Shake256::default();
        hasher.update(b"OpenSK-Composite-KeyGen-v1");
        hasher.update(variant.label());
        hasher.update(&master_seed);
        let mut reader = hasher.finalize_xof();

        let mut mldsa_seed = [0u8; ML_DSA_SEED_SIZE];
        reader.read(&mut mldsa_seed);
        let mldsa = MlDsaSecretKey::import(variant.mldsa_variant(), &mldsa_seed)?;

        for _ in 0..8 {
            let mut trad_bytes = [0u8; ES384_FIELD_SIZE];
            reader.read(&mut trad_bytes);
            if let Some(trad) = Es384SecretKey::import(&trad_bytes) {
                return Some(Self {
                    variant,
                    mldsa,
                    trad,
                    seed: Some(master_seed),
                });
            }
        }
        None
    }

    /// Deterministically expands a 3-byte nonce into a 32-byte master seed using SHAKE256 XOF.
    pub fn expand_short_nonce(nonce: [u8; 3]) -> [u8; ML_DSA_SEED_SIZE] {
        let mut seed = [0u8; ML_DSA_SEED_SIZE];
        seed[..3].copy_from_slice(&nonce);
        let mut hasher = Shake256::default();
        hasher.update(b"OpenSK-Short-Nonce-DRBG");
        hasher.update(&nonce);
        hasher.finalize_xof().read(&mut seed[3..]);
        seed
    }

    /// Generates a new random composite signing key for the given `CompositeVariant`.
    pub fn random<E: Env>(env: &mut E, variant: CompositeVariant) -> Self {
        use rand_core::RngCore;
        loop {
            let master_seed = match variant {
                CompositeVariant::MlDsa87Es384 => {
                    let mut nonce = [0u8; 3];
                    env.rng().fill_bytes(&mut nonce);
                    Self::expand_short_nonce(nonce)
                }
                CompositeVariant::MlDsa65Es384 => {
                    let mut s = [0u8; ML_DSA_SEED_SIZE];
                    env.rng().fill_bytes(&mut s);
                    s
                }
            };
            if let Some(sk) = Self::from_master_seed(variant, master_seed) {
                return sk;
            }
        }
    }

    /// Returns the composite algorithm variant.
    pub fn variant(&self) -> CompositeVariant {
        self.variant
    }

    /// Serializes the composite public key `mldsaPK || tradPK` per
    /// `RFC 10073` §4.1 and `draft-ietf-jose-pq-composite-sigs-07` §4.1.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.variant.public_key_size());
        out.extend_from_slice(&self.mldsa.public_key_bytes());
        let (x, y) = self.trad.public_key_coordinates();
        out.push(0x04);
        out.extend_from_slice(&x);
        out.extend_from_slice(&y);
        out
    }

    /// Signs a message per `Composite-ML-DSA.Sign` (`RFC 10073` §3.2):
    /// 1. `M' = Prefix || Label || 0x00 || SHA-512(M)`
    /// 2. `mldsaSig = ML-DSA.Sign(mldsaSK, M', ctx = Label)`
    /// 3. `tradSig = ECDSA-P384-SHA384.Sign(tradSK, M')`
    /// 4. `sig = mldsaSig || tradSig`
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let label = self.variant.label();
        let m_prime = self.variant.build_message_prime(message);
        let mut sig = self.mldsa.sign_with_ctx(&m_prime, label);
        let trad_sig = self.trad.sign_der(&m_prime);
        sig.extend_from_slice(&trad_sig);
        sig
    }

    /// Exports the serialized composite private key (32-byte master seed when generated locally,
    /// or `mldsaSeed || tradSK` per `RFC 10073` §4.2).
    pub fn export(&self) -> Vec<u8> {
        if let Some(s) = self.seed {
            return s.to_vec();
        }
        let mldsa_seed = self.mldsa.export();
        let trad_raw = self.trad.export();
        let mut out = Vec::with_capacity(
            ML_DSA_SEED_SIZE
                + P384_RFC5915_PREFIX.len()
                + ES384_FIELD_SIZE
                + P384_RFC5915_SUFFIX.len(),
        );
        out.extend_from_slice(&mldsa_seed);
        out.extend_from_slice(&P384_RFC5915_PREFIX);
        out.extend_from_slice(&trad_raw);
        out.extend_from_slice(&P384_RFC5915_SUFFIX);
        out
    }

    /// Imports a composite private key from a 32-byte master seed or `mldsaSeed || tradSK`.
    ///
    /// Accepts both RFC 5915 `ECPrivateKey` DER (64 bytes) and raw 48-byte scalars for `ES384`.
    pub fn import(variant: CompositeVariant, bytes: &[u8]) -> Option<Self> {
        if bytes.len() == ML_DSA_SEED_SIZE {
            let mut master_seed = [0u8; ML_DSA_SEED_SIZE];
            master_seed.copy_from_slice(bytes);
            return Self::from_master_seed(variant, master_seed);
        }
        if bytes.len() < ML_DSA_SEED_SIZE {
            return None;
        }
        let (mldsa_bytes, trad_bytes) = bytes.split_at(ML_DSA_SEED_SIZE);
        let mldsa = MlDsaSecretKey::import(variant.mldsa_variant(), mldsa_bytes)?;
        let scalar_slice = if trad_bytes.len()
            == P384_RFC5915_PREFIX.len() + ES384_FIELD_SIZE + P384_RFC5915_SUFFIX.len()
            && trad_bytes.starts_with(&P384_RFC5915_PREFIX)
            && trad_bytes.ends_with(&P384_RFC5915_SUFFIX)
        {
            &trad_bytes[P384_RFC5915_PREFIX.len()..P384_RFC5915_PREFIX.len() + ES384_FIELD_SIZE]
        } else {
            trad_bytes
        };
        let trad = Es384SecretKey::import(scalar_slice)?;
        Some(Self {
            variant,
            mldsa,
            trad,
            seed: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::crypto::mldsa::{ML_DSA_65_SIG_SIZE, ML_DSA_87_SIG_SIZE};
    use crate::env::test::TestEnv;
    use sk_cbor as cbor;
    use sk_cbor::{cbor_array, cbor_bytes, cbor_map, cbor_text};

    fn decode_hex_ws(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut iter = s.bytes().filter(|b| !b.is_ascii_whitespace());
        while let Some(hi) = iter.next() {
            let lo = iter.next().expect("even number of hex digits");
            let h = match hi {
                b'0'..=b'9' => hi - b'0',
                b'a'..=b'f' => hi - b'a' + 10,
                b'A'..=b'F' => hi - b'A' + 10,
                _ => panic!("invalid hex char"),
            };
            let l = match lo {
                b'0'..=b'9' => lo - b'0',
                b'a'..=b'f' => lo - b'a' + 10,
                b'A'..=b'F' => lo - b'A' + 10,
                _ => panic!("invalid hex char"),
            };
            out.push((h << 4) | l);
        }
        out
    }

    fn build_cose_sig_structure(alg: i64, kid: &[u8], payload: &[u8]) -> Vec<u8> {
        let protected = cbor_map! {
            1 => alg,
            4 => kid,
        };
        let mut protected_bytes = Vec::new();
        cbor::write(protected, &mut protected_bytes).unwrap();
        let sig_structure = cbor_array![
            cbor_text!("Signature1"),
            cbor_bytes!(protected_bytes),
            cbor_bytes!(Vec::new()),
            cbor_bytes!(payload.to_vec()),
        ];
        let mut out = Vec::new();
        cbor::write(sig_structure, &mut out).unwrap();
        out
    }

    /// Official COSE test vector from `draft-ietf-jose-pq-composite-sigs-07` Appendix A.2 Figure 9
    /// (`ML-DSA-65-ES384`, `alg: -56`).
    #[test]
    fn test_ietf_cose_vector_mldsa65_es384() {
        let sk_hex = "
            0000000000000000000000000000000000000000000000000000000000000000
            303e020101043000000000000000000000000000000000000000000000000000
            0000000000000000000000000000000000000000000001a00706052b81040022
        ";
        let expected_sk_bytes = decode_hex_ws(sk_hex);
        let sk = CompositeSecretKey::import(CompositeVariant::MlDsa65Es384, &expected_sk_bytes)
            .expect("import ML-DSA-65-ES384 key");
        assert_eq!(sk.export(), expected_sk_bytes);

        let pk = sk.public_key_bytes();
        assert_eq!(pk.len(), ML_DSA_65_ES384_PK_SIZE);
        assert_eq!(
            &pk[..16],
            decode_hex_ws("424b2f267e58d5b3b44d71acfc6a656b").as_slice()
        );
        assert_eq!(
            &pk[ML_DSA_65_PK_SIZE..],
            decode_hex_ws(
                "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a
                 385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc
                 29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e
                 5f"
            )
            .as_slice()
        );

        let kid = decode_hex_ws("61ef765a64534160");
        let payload = decode_hex_ws("68656c6c6f20706f7374207175616e74756d207369676e617475726573");
        let sig_structure = build_cose_sig_structure(-56, &kid, &payload);

        let expected_m_prime = decode_hex_ws(
            "436f6d706f73697465416c676f726974686d5369676e61747572657332303235
             434f4d505349472d4d4c44534136352d45434453412d503338342d5348413531
             3200c79ec61899152e19a013da80986c8027c0089c4f410362d4a331558d420e
             d28b8c2c60b1befe5fc27b2ee0193537feee42bdd049245fbff880567dfad8f4
             6601",
        );
        let m_prime = CompositeVariant::MlDsa65Es384.build_message_prime(&sig_structure);
        assert_eq!(m_prime, expected_m_prime);

        let sig = sk.sign(&sig_structure);
        // Verify ML-DSA-65 component matches Figure 9 byte-for-byte
        assert_eq!(
            &sig[..32],
            decode_hex_ws("e19443c8b83477e64086aa057b1110fdb9e90bbe28e7c372dc8ae29e584327dd")
                .as_slice()
        );
        assert_eq!(
            &sig[ML_DSA_65_SIG_SIZE - 16..ML_DSA_65_SIG_SIZE],
            decode_hex_ws("00000000000000000000040b101a2125").as_slice()
        );
        // Verify P-384 ECDSA DER signature component over M'
        let trad_der = &sig[ML_DSA_65_SIG_SIZE..];
        let p384_vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&pk[ML_DSA_65_PK_SIZE..]).unwrap();
        let p384_sig = p384::ecdsa::Signature::from_der(trad_der).unwrap();
        use p384::ecdsa::signature::Verifier as _;
        assert!(p384_vk.verify(&m_prime, &p384_sig).is_ok());
    }

    /// Official COSE test vector from `draft-ietf-jose-pq-composite-sigs-07` Appendix A.2 Figure 10
    /// (`ML-DSA-87-ES384`, `alg: -57`).
    #[test]
    fn test_ietf_cose_vector_mldsa87_es384() {
        let sk_hex = "
            0000000000000000000000000000000000000000000000000000000000000000
            303e020101043000000000000000000000000000000000000000000000000000
            0000000000000000000000000000000000000000000001a00706052b81040022
        ";
        let expected_sk_bytes = decode_hex_ws(sk_hex);
        let sk = CompositeSecretKey::import(CompositeVariant::MlDsa87Es384, &expected_sk_bytes)
            .expect("import ML-DSA-87-ES384 key");
        assert_eq!(sk.export(), expected_sk_bytes);

        let pk = sk.public_key_bytes();
        assert_eq!(pk.len(), ML_DSA_87_ES384_PK_SIZE);
        assert_eq!(
            &pk[..16],
            decode_hex_ws("e45ffc8cc73db885dc662e62a18cd8e3").as_slice()
        );
        assert_eq!(
            &pk[ML_DSA_87_PK_SIZE..],
            decode_hex_ws(
                "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a
                 385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc
                 29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e
                 5f"
            )
            .as_slice()
        );

        let kid = decode_hex_ws("10da59a01e274d3d");
        let payload = decode_hex_ws("68656c6c6f20706f7374207175616e74756d207369676e617475726573");
        let sig_structure = build_cose_sig_structure(-57, &kid, &payload);

        let expected_m_prime = decode_hex_ws(
            "436f6d706f73697465416c676f726974686d5369676e61747572657332303235
             434f4d505349472d4d4c44534138372d45434453412d503338342d5348413531
             3200c840f916bd4558291c80b45b2bfb745759b19cf711b02abf84ba80d74b40
             21973d3da3a183e28ada2dfc047cfe759c133ddce94d7746345b844798b02db0
             915f",
        );
        let m_prime = CompositeVariant::MlDsa87Es384.build_message_prime(&sig_structure);
        assert_eq!(m_prime, expected_m_prime);

        let sig = sk.sign(&sig_structure);
        // Verify ML-DSA-87 component matches Figure 10 byte-for-byte
        assert_eq!(
            &sig[..32],
            decode_hex_ws("0743f9e50443d761268d1a3062fdd61c399a63b387c837ba6553c54702163fff")
                .as_slice()
        );
        assert_eq!(
            &sig[ML_DSA_87_SIG_SIZE - 16..ML_DSA_87_SIG_SIZE],
            decode_hex_ws("0000000000000000070e131a272a2f38").as_slice()
        );
        // Verify P-384 ECDSA DER signature component over M'
        let trad_der = &sig[ML_DSA_87_SIG_SIZE..];
        let p384_vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&pk[ML_DSA_87_PK_SIZE..]).unwrap();
        let p384_sig = p384::ecdsa::Signature::from_der(trad_der).unwrap();
        use p384::ecdsa::signature::Verifier as _;
        assert!(p384_vk.verify(&m_prime, &p384_sig).is_ok());
    }

    #[test]
    fn test_composite_variants_roundtrip() {
        let mut env = TestEnv::default();
        let variants = [
            (CompositeVariant::MlDsa65Es384, ML_DSA_65_SIG_SIZE),
            (CompositeVariant::MlDsa87Es384, ML_DSA_87_SIG_SIZE),
        ];
        let msg = b"WebAuthn / CTAP2 composite signature test payload";
        for (variant, mldsa_sig_len) in variants {
            let sk = CompositeSecretKey::random(&mut env, variant);
            let exported = sk.export();
            // Ensure exported private key fits comfortably in stateless credential IDs (<= 96 bytes)
            assert!(exported.len() <= 96);
            let sk2 = CompositeSecretKey::import(variant, &exported).unwrap();
            assert!(sk == sk2);

            let pk = sk.public_key_bytes();
            assert_eq!(pk.len(), variant.public_key_size());

            let sig = sk.sign(msg);
            assert!(sig.len() > mldsa_sig_len);
        }
    }
}
