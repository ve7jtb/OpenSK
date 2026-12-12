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

//! ECDSA over NIST P-521 with SHA-512 (`ES512`, COSE `alg: -36`).

use crate::api::rng::Rng;
use alloc::vec::Vec;
use p521::ecdsa::signature::Signer as _;
use p521::ecdsa::signature::hazmat::PrehashSigner as _;
use zeroize::Zeroizing;

/// Field coordinate and secret scalar size in bytes for NIST P-521 (521 bits = 66 bytes).
pub const ES512_FIELD_SIZE: usize = 66;

/// SHA-512 digest size in bytes used by `ES512` / `ESP512` / `ESP512-split` / `ESP512-split-ARKG`.
pub const ES512_HASH_SIZE: usize = 64;

/// NIST P-521 ECDSA signing key (`ES512`, COSE `alg: -36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Es512SecretKey {
    signing_key: p521::ecdsa::SigningKey,
}

impl Es512SecretKey {
    /// Generates a new random P-521 ECDSA signing key per FIPS 186-5 Appendix A.2.2
    /// (Key Pair Generation by Testing Candidates: draw N = 521 random bits and test `1 <= c < n`).
    #[inline(never)]
    pub fn random(rng: &mut impl Rng) -> Self {
        let mut candidate = Zeroizing::new([0u8; ES512_FIELD_SIZE]);
        loop {
            rng.fill_bytes(&mut *candidate);
            candidate[0] &= 0x01;
            if let Ok(signing_key) = p521::ecdsa::SigningKey::from_slice(&*candidate) {
                return Self { signing_key };
            }
        }
    }

    /// Returns the 66-byte big-endian `(x, y)` affine coordinates of the public key.
    #[inline(never)]
    pub fn public_key_coordinates(&self) -> ([u8; ES512_FIELD_SIZE], [u8; ES512_FIELD_SIZE]) {
        let point = self.signing_key.verifying_key().to_sec1_point(false);
        let mut x = [0u8; ES512_FIELD_SIZE];
        let mut y = [0u8; ES512_FIELD_SIZE];
        x.copy_from_slice(point.x().unwrap());
        y.copy_from_slice(point.y().unwrap());
        (x, y)
    }

    /// Signs the message using deterministic ECDSA with SHA-512 (FIPS 186-5 §6.3.1 / RFC 6979)
    /// and encodes as ASN.1 DER.
    #[inline(never)]
    pub fn sign_der(&self, message: &[u8]) -> Vec<u8> {
        let signature: p521::ecdsa::Signature = self.signing_key.sign(message);
        signature.to_der().to_bytes().into_vec()
    }

    /// Signs a pre-hashed 64-byte SHA-512 digest (`ESP512-split` / `ESP512-split-ARKG`)
    /// using deterministic ECDSA (FIPS 186-5 §6.3.1 / RFC 6979) and encodes as ASN.1 DER.
    #[inline(never)]
    pub fn sign_prehash_der(&self, prehash: &[u8; ES512_HASH_SIZE]) -> Option<Vec<u8>> {
        let signature: p521::ecdsa::Signature = self.signing_key.sign_prehash(prehash).ok()?;
        Some(signature.to_der().to_bytes().into_vec())
    }

    /// Exports the 66-byte big-endian secret scalar.
    pub fn export(&self) -> Vec<u8> {
        self.signing_key.to_bytes().to_vec()
    }

    /// Imports a P-521 signing key from its 66-byte big-endian secret scalar.
    pub fn import(bytes: &[u8]) -> Option<Self> {
        let signing_key = p521::ecdsa::SigningKey::from_slice(bytes).ok()?;
        Some(Self { signing_key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::Env;
    use crate::env::test::TestEnv;
    use alloc::vec;
    use p521::ecdsa::signature::Verifier as _;

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_es512_sign_and_verify() {
        let mut env = TestEnv::default();
        let sk = Es512SecretKey::random(env.rng());
        let exported = sk.export();
        assert_eq!(exported.len(), ES512_FIELD_SIZE);
        let sk2 = Es512SecretKey::import(&exported).unwrap();
        assert_eq!(sk, sk2);

        let (x, y) = sk.public_key_coordinates();
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&x);
        sec1.extend_from_slice(&y);
        let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();

        let msg = b"CTAP2 ES512 test message with payload exceeding 66 bytes to cover SHA-512 path end-to-end";
        let der = sk.sign_der(msg);
        assert_eq!(der, sk.sign_der(msg));
        let sig = p521::ecdsa::Signature::from_der(&der).unwrap();
        assert!(vk.verify(msg, &sig).is_ok());
    }

    /// Official RFC 6979 Appendix A.2.7 (ECDSA, 521 Bits, NIST P-521, SHA-512) Known-Answer Test.
    #[test]
    fn test_es512_rfc6979_appendix_a27_kat() {
        let d = decode_hex(
            "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75\
             CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538",
        );
        let expected_ux = decode_hex(
            "01894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD\
             371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4",
        );
        let expected_uy = decode_hex(
            "00493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A\
             28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5",
        );
        let expected_r_s = decode_hex(
            "00C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F\
             174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA\
             00617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF\
             282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A",
        );

        let sk = Es512SecretKey::import(&d).unwrap();
        let (ux, uy) = sk.public_key_coordinates();
        assert_eq!(ux.as_slice(), expected_ux.as_slice());
        assert_eq!(uy.as_slice(), expected_uy.as_slice());

        let der = sk.sign_der(b"sample");
        let sig = p521::ecdsa::Signature::from_der(&der).unwrap();
        assert_eq!(sig.to_bytes().as_slice(), expected_r_s.as_slice());

        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&ux);
        sec1.extend_from_slice(&uy);
        let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();
        assert!(vk.verify(b"sample", &sig).is_ok());
    }
}
