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

//! Pure-Rust TPM 2.0 wire-format encoder (`TPMT_PUBLIC` / `TPMS_ATTEST`) for WebAuthn §8.3
//! `fmt = "tpm"` attestation statements.

use crate::api::crypto::sha256::Sha256 as _;
use crate::ctap::data_formats::{CoseKey, SignatureAlgorithm, TpmPublicParams};
use crate::env::{Env, Sha};
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256, Sha384, Sha512};

pub const TPM_FORMAT_STR: &str = "tpm";
pub const TPM_VERSION_2_0: &str = "2.0";

const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;

const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;

pub const TPM_ECC_NIST_P256: u16 = 0x0003;
pub const TPM_ECC_NIST_P384: u16 = 0x0004;
pub const TPM_ECC_NIST_P521: u16 = 0x0005;

// fixedTPM (1<<1) | fixedParent (1<<4) | sensitiveDataOrigin (1<<5) | userWithAuth (1<<6) | sign (1<<18)
const TPMA_OBJECT_SIGN_KEY: u32 = 0x0004_0072;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpmAttestationFields {
    pub ver: String,
    pub cert_info: Vec<u8>,
    pub pub_area: Vec<u8>,
}

/// Returns whether a credential signature algorithm has a standard TPM 2.0 `TPMT_PUBLIC` encoding.
pub const fn supports_credential_algorithm(alg: SignatureAlgorithm) -> bool {
    matches!(
        alg as i64,
        -7 | -35 | -36 | -257 | -258 | -259 | -37 | -38 | -39 | -65535
    )
}

fn push_tpm2b(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Encodes a credential's COSE public key as a TCG TPM 2.0 `TPMT_PUBLIC` (`pubArea`).
pub fn encode_pub_area(cose_key: &CoseKey) -> Option<Vec<u8>> {
    match cose_key.tpm_public_params()? {
        TpmPublicParams::Ecc { curve_id, x, y } => {
            let mut out = Vec::with_capacity(24 + x.len() + y.len());
            out.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
            out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
            out.extend_from_slice(&TPMA_OBJECT_SIGN_KEY.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes()); // empty authPolicy
            // TPMS_ECC_PARMS: symmetric, scheme, curveID, kdf
            out.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
            out.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
            out.extend_from_slice(&curve_id.to_be_bytes());
            out.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
            // TPMS_ECC_POINT unique: x, y
            push_tpm2b(&mut out, x);
            push_tpm2b(&mut out, y);
            Some(out)
        }
        TpmPublicParams::Rsa { n, e } => {
            let key_bits = u16::try_from(n.len().checked_mul(8)?).ok()?;
            if e.is_empty() || e.len() > 4 {
                return None;
            }
            let mut exp_u32 = 0u32;
            for &b in e {
                exp_u32 = (exp_u32 << 8) | (b as u32);
            }
            // Per TCG TPM 2.0 Part 2 §12.2.3.5, exponent == 0 denotes the default 65537.
            let tpm_exp = if exp_u32 == 65537 { 0 } else { exp_u32 };

            let mut out = Vec::with_capacity(24 + n.len());
            out.extend_from_slice(&TPM_ALG_RSA.to_be_bytes());
            out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
            out.extend_from_slice(&TPMA_OBJECT_SIGN_KEY.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes()); // empty authPolicy
            // TPMS_RSA_PARMS: symmetric, scheme, keyBits, exponent
            out.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
            out.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
            out.extend_from_slice(&key_bits.to_be_bytes());
            out.extend_from_slice(&tpm_exp.to_be_bytes());
            // TPM2B_PUBLIC_KEY_RSA unique: n
            push_tpm2b(&mut out, n);
            Some(out)
        }
    }
}

/// Computes `extraData = Hash_{alg}(attToBeSigned)` per WebAuthn §8.3.
fn hash_for_aik_alg<E: Env>(aik_alg: i64, att_to_be_signed: &[u8]) -> Vec<u8> {
    match aik_alg {
        -35 | -258 | -38 => Sha384::digest(att_to_be_signed).to_vec(),
        -36 | -259 | -39 => Sha512::digest(att_to_be_signed).to_vec(),
        _ => Sha::<E>::digest(att_to_be_signed).to_vec(),
    }
}

/// Encodes a TCG TPM 2.0 `TPMS_ATTEST` (`certInfo`) certifying `pub_area` and binding
/// `att_to_be_signed = authData || clientDataHash` in `extraData`.
pub fn encode_cert_info<E: Env>(
    aik_alg: i64,
    att_to_be_signed: &[u8],
    pub_area: &[u8],
    firmware_version: u64,
) -> Vec<u8> {
    let extra_data = hash_for_aik_alg::<E>(aik_alg, att_to_be_signed);

    // TPM2B_NAME for certified object: nameAlg (SHA256 = 0x000B) || SHA256(pubArea)
    let pub_hash = Sha256::digest(pub_area);
    let mut obj_name = Vec::with_capacity(2 + 32);
    obj_name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    obj_name.extend_from_slice(&pub_hash);

    // Qualified signer name (deterministic AIK name)
    let signer_hash = Sha256::digest(b"FIDOnt-TPM2-AIK");
    let mut signer_name = Vec::with_capacity(2 + 32);
    signer_name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    signer_name.extend_from_slice(&signer_hash);

    let mut out = Vec::with_capacity(160 + extra_data.len());
    out.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
    out.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
    push_tpm2b(&mut out, &signer_name);
    push_tpm2b(&mut out, &extra_data);
    // TPMS_CLOCK_INFO (17 bytes): clock(8) + resetCount(4) + restartCount(4) + safe(1)
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(1u8); // safe = YES
    out.extend_from_slice(&firmware_version.to_be_bytes());
    // TPMS_CERTIFY_INFO: name, qualifiedName
    push_tpm2b(&mut out, &obj_name);
    push_tpm2b(&mut out, &obj_name);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::private_key::PrivateKey;
    use crate::env::test::TestEnv;

    #[test]
    fn test_tpm_pub_area_and_cert_info_ec_p256() {
        let mut env = TestEnv::default();
        let sk = PrivateKey::try_new(&mut env, SignatureAlgorithm::Es256).unwrap();
        let cose = sk.get_pub_key().unwrap();
        let pub_area = encode_pub_area(&cose).expect("P-256 pubArea");
        assert_eq!(&pub_area[0..2], &TPM_ALG_ECC.to_be_bytes());
        assert_eq!(&pub_area[2..4], &TPM_ALG_SHA256.to_be_bytes());
        assert_eq!(&pub_area[14..16], &TPM_ECC_NIST_P256.to_be_bytes());

        let att_tbs = b"authData||clientDataHash";
        let cert_info = encode_cert_info::<TestEnv>(-7, att_tbs, &pub_area, 260);
        assert_eq!(&cert_info[0..4], &TPM_GENERATED_VALUE.to_be_bytes());
        assert_eq!(&cert_info[4..6], &TPM_ST_ATTEST_CERTIFY.to_be_bytes());

        // Verify extraData == SHA256(att_tbs)
        let qs_len = u16::from_be_bytes([cert_info[6], cert_info[7]]) as usize;
        let ed_off = 8 + qs_len;
        let ed_len = u16::from_be_bytes([cert_info[ed_off], cert_info[ed_off + 1]]) as usize;
        assert_eq!(ed_len, 32);
        assert_eq!(
            &cert_info[ed_off + 2..ed_off + 2 + ed_len],
            Sha256::digest(att_tbs).as_slice()
        );

        // Verify TPMS_CERTIFY_INFO.name == 0x000B || SHA256(pub_area)
        let name_off = ed_off + 2 + ed_len + 17 + 8;
        let name_len = u16::from_be_bytes([cert_info[name_off], cert_info[name_off + 1]]) as usize;
        assert_eq!(name_len, 34);
        assert_eq!(
            &cert_info[name_off + 2..name_off + 4],
            &TPM_ALG_SHA256.to_be_bytes()
        );
        assert_eq!(
            &cert_info[name_off + 4..name_off + 36],
            Sha256::digest(&pub_area).as_slice()
        );
    }

    #[cfg(feature = "rs256")]
    #[test]
    fn test_tpm_pub_area_rsa_2048_default_and_custom_exponent() {
        let cose_default = CoseKey::from_rsa_public_key(
            -257,
            alloc::vec![0xAB; 256],
            alloc::vec![0x01, 0x00, 0x01],
        );
        let pa1 = encode_pub_area(&cose_default).expect("RSA-2048 pubArea");
        assert_eq!(&pa1[0..2], &TPM_ALG_RSA.to_be_bytes());
        assert_eq!(&pa1[14..16], &2048u16.to_be_bytes());
        assert_eq!(&pa1[16..20], &0u32.to_be_bytes());

        let cose_custom = CoseKey::from_rsa_public_key(
            -257,
            alloc::vec![0xAB; 256],
            alloc::vec![0x01, 0x00, 0x03],
        );
        let pa2 = encode_pub_area(&cose_custom).expect("RSA-2048 custom e pubArea");
        assert_eq!(&pa2[16..20], &65539u32.to_be_bytes());
    }
}
