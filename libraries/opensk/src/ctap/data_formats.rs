// Copyright 2019-2023 Google LLC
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

use super::status_code::Ctap2StatusCode;
use crate::api::crypto::EC_FIELD_SIZE;
use crate::api::crypto::ec_signing::EcPublicKey;
#[cfg(feature = "ed25519")]
use crate::api::crypto::ec_signing::EdPublicKey;
use crate::api::crypto::ecdh::PublicKey as _;
use crate::ctap::status_code::CtapResult;
#[cfg(feature = "ed25519")]
use crate::env::Ed25519Pk;
use crate::env::{EcdhPk, EcdsaPk, Env};
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "fuzz")]
use arbitrary::Arbitrary;
use core::convert::TryFrom;
#[cfg(test)]
use enum_iterator::IntoEnumIterator;
use sk_cbor as cbor;
use sk_cbor::{cbor_array_vec, cbor_map_options, destructure_cbor_map};

/// Helper to format byte slices in debug output with a truncated preview when
/// `suppress_crypto_bytes` is enabled.
#[derive(Clone, Copy)]
pub struct TruncatedBytes<'a>(pub &'a [u8]);

impl core::fmt::Debug for TruncatedBytes<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        #[cfg(feature = "suppress_crypto_bytes")]
        const LIMIT: usize = 16;
        #[cfg(not(feature = "suppress_crypto_bytes"))]
        const LIMIT: usize = 256;
        const PREVIEW: usize = 8;
        if self.0.len() > LIMIT {
            write!(f, "[")?;
            for (i, b) in self.0[..PREVIEW].iter().enumerate() {
                if i > 0 {
                    write!(f, ", ")?;
                }
                write!(f, "{b:02x}")?;
            }
            return write!(f, ", .. ({} bytes)]", self.0.len());
        }
        write!(f, "{:02x?}", self.0)
    }
}

// Used as the identifier for ECDSA in assertion signatures and COSE.
pub const ES256_ALGORITHM: i64 = -7;
#[cfg(any(test, feature = "ed25519"))]
pub const EDDSA_ALGORITHM: i64 = -8;
#[cfg(any(test, feature = "es384"))]
pub const ES384_ALGORITHM: i64 = -35;
#[cfg(any(test, feature = "es512"))]
pub const ES512_ALGORITHM: i64 = -36;
#[cfg(any(test, feature = "es256k"))]
pub const ES256K_ALGORITHM: i64 = -47;
#[cfg(any(test, feature = "mldsa"))]
pub const ML_DSA_44_ALGORITHM: i64 = -48;
#[cfg(any(test, feature = "mldsa"))]
pub const ML_DSA_65_ALGORITHM: i64 = -49;
#[cfg(any(test, feature = "rs256"))]
pub const PS256_ALGORITHM: i64 = -37;
#[cfg(any(test, feature = "rs256"))]
pub const PS384_ALGORITHM: i64 = -38;
#[cfg(any(test, feature = "rs256"))]
pub const PS512_ALGORITHM: i64 = -39;
#[cfg(any(test, feature = "mldsa"))]
pub const ML_DSA_87_ALGORITHM: i64 = -50;
#[cfg(any(test, feature = "ed448"))]
pub const ED448_ALGORITHM: i64 = -53;
#[cfg(any(test, feature = "pq_composite"))]
pub const ML_DSA_65_ES384_ALGORITHM: i64 = -56;
#[cfg(any(test, feature = "pq_composite"))]
pub const ML_DSA_87_ES384_ALGORITHM: i64 = -57;
// draft-ietf-cose-falcon-07 §3 Table 3 & §6.1: FN-DSA-512 = -59, FN-DSA-1024 = -60
#[cfg(any(test, feature = "fndsa"))]
pub const FN_DSA_512_ALGORITHM: i64 = -59;
#[cfg(any(test, feature = "fndsa"))]
pub const FN_DSA_1024_ALGORITHM: i64 = -60;
#[cfg(any(test, feature = "rs256"))]
pub const RS256_ALGORITHM: i64 = -257;
#[cfg(any(test, feature = "rs256"))]
pub const RS384_ALGORITHM: i64 = -258;
#[cfg(any(test, feature = "rs256"))]
pub const RS512_ALGORITHM: i64 = -259;
#[cfg(any(test, feature = "rs256"))]
pub const RS1_ALGORITHM: i64 = -65535;
#[cfg(any(test, feature = "brainpool"))]
pub const ESB384_ALGORITHM: i64 = -267;
#[cfg(any(test, feature = "brainpool"))]
pub const ESB512_ALGORITHM: i64 = -268;

/// The maximum length of a Relying Party ID, in bytes.
///
/// The WebAuthn level 3 specification requires the RP ID to be a valid domain string, which
/// RFC 1035 limits to 255 octets on the wire (or 253 bytes in presentation format).
pub(crate) const MAX_RP_ID_LENGTH: usize = 253;

// https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialrpentity
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct PublicKeyCredentialRpEntity {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub rp_icon: Option<String>,
}

impl TryFrom<cbor::Value> for PublicKeyCredentialRpEntity {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                "id" => rp_id,
                "icon" => rp_icon,
                "name" => rp_name,
            } = extract_map(cbor_value)?;
        }

        let rp_id = extract_text_string(ok_or_missing(rp_id)?)?;
        let rp_name = rp_name.map(extract_text_string).transpose()?;
        let rp_icon = rp_icon.map(extract_text_string).transpose()?;

        Ok(Self {
            rp_id,
            rp_name,
            rp_icon,
        })
    }
}

impl From<PublicKeyCredentialRpEntity> for cbor::Value {
    fn from(entity: PublicKeyCredentialRpEntity) -> Self {
        cbor_map_options! {
            "id" => entity.rp_id,
            "icon" => entity.rp_icon,
            "name" => entity.rp_name,
        }
    }
}

// https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialuserentity
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct PublicKeyCredentialUserEntity {
    pub user_id: Vec<u8>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub user_icon: Option<String>,
}

impl TryFrom<cbor::Value> for PublicKeyCredentialUserEntity {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                "id" => user_id,
                "icon" => user_icon,
                "name" => user_name,
                "displayName" => user_display_name,
            } = extract_map(cbor_value)?;
        }

        let user_id = extract_byte_string(ok_or_missing(user_id)?)?;
        let user_name = user_name.map(extract_text_string).transpose()?;
        let user_display_name = user_display_name.map(extract_text_string).transpose()?;
        let user_icon = user_icon.map(extract_text_string).transpose()?;

        Ok(Self {
            user_id,
            user_name,
            user_display_name,
            user_icon,
        })
    }
}

impl From<PublicKeyCredentialUserEntity> for cbor::Value {
    fn from(entity: PublicKeyCredentialUserEntity) -> Self {
        cbor_map_options! {
            "id" => entity.user_id,
            "icon" => entity.user_icon,
            "name" => entity.user_name,
            "displayName" => entity.user_display_name,
        }
    }
}

// https://www.w3.org/TR/webauthn/#enumdef-publickeycredentialtype
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum PublicKeyCredentialType {
    PublicKey,
    // This is the default for all strings not covered above.
    // Unknown types should be ignored, instead of returning errors.
    Unknown,
}

impl From<PublicKeyCredentialType> for cbor::Value {
    fn from(cred_type: PublicKeyCredentialType) -> Self {
        match cred_type {
            PublicKeyCredentialType::PublicKey => "public-key",
            // We should never create this credential type.
            PublicKeyCredentialType::Unknown => "unknown",
        }
        .into()
    }
}

impl TryFrom<cbor::Value> for PublicKeyCredentialType {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        let cred_type_string = extract_text_string(cbor_value)?;
        match &cred_type_string[..] {
            "public-key" => Ok(PublicKeyCredentialType::PublicKey),
            _ => Ok(PublicKeyCredentialType::Unknown),
        }
    }
}

// https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialparameters
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct PublicKeyCredentialParameter {
    pub cred_type: PublicKeyCredentialType,
    pub alg: SignatureAlgorithm,
}

impl TryFrom<cbor::Value> for PublicKeyCredentialParameter {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                "alg" => alg,
                "type" => cred_type,
            } = extract_map(cbor_value)?;
        }

        let cred_type = PublicKeyCredentialType::try_from(ok_or_missing(cred_type)?)?;
        let alg = SignatureAlgorithm::try_from(ok_or_missing(alg)?)?;
        Ok(Self { cred_type, alg })
    }
}

impl From<PublicKeyCredentialParameter> for cbor::Value {
    fn from(cred_param: PublicKeyCredentialParameter) -> Self {
        cbor_map_options! {
            "alg" => cred_param.alg,
            "type" => cred_param.cred_type,
        }
    }
}

// https://www.w3.org/TR/webauthn/#enumdef-authenticatortransport
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(IntoEnumIterator))]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum AuthenticatorTransport {
    Usb,
    Nfc,
    Ble,
    Hybrid,
    Internal,
}

impl From<AuthenticatorTransport> for cbor::Value {
    fn from(transport: AuthenticatorTransport) -> Self {
        match transport {
            AuthenticatorTransport::Usb => "usb",
            AuthenticatorTransport::Nfc => "nfc",
            AuthenticatorTransport::Ble => "ble",
            AuthenticatorTransport::Hybrid => "hybrid",
            AuthenticatorTransport::Internal => "internal",
        }
        .into()
    }
}

impl TryFrom<cbor::Value> for AuthenticatorTransport {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        let transport_string = extract_text_string(cbor_value)?;
        match &transport_string[..] {
            "usb" => Ok(AuthenticatorTransport::Usb),
            "nfc" => Ok(AuthenticatorTransport::Nfc),
            "ble" => Ok(AuthenticatorTransport::Ble),
            "hybrid" => Ok(AuthenticatorTransport::Hybrid),
            "internal" => Ok(AuthenticatorTransport::Internal),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE),
        }
    }
}

// https://www.w3.org/TR/webauthn/#dictdef-publickeycredentialdescriptor
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct PublicKeyCredentialDescriptor {
    pub key_type: PublicKeyCredentialType,
    pub key_id: Vec<u8>,
    pub transports: Option<Vec<AuthenticatorTransport>>,
}

impl core::fmt::Debug for PublicKeyCredentialDescriptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKeyCredentialDescriptor")
            .field("key_type", &self.key_type)
            .field("key_id", &TruncatedBytes(&self.key_id))
            .field("transports", &self.transports)
            .finish()
    }
}

impl TryFrom<cbor::Value> for PublicKeyCredentialDescriptor {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                "id" => key_id,
                "type" => key_type,
                "transports" => transports,
            } = extract_map(cbor_value)?;
        }

        let key_type = PublicKeyCredentialType::try_from(ok_or_missing(key_type)?)?;
        let key_id = extract_byte_string(ok_or_missing(key_id)?)?;
        let transports = match transports {
            Some(exclude_entry) => {
                let transport_vec = extract_array(exclude_entry)?;
                let mut transports = Vec::new();
                for entry in transport_vec {
                    let transport_string = extract_text_string(entry)?;
                    if let Ok(transport) =
                        AuthenticatorTransport::try_from(cbor::Value::from(transport_string))
                    {
                        transports.push(transport);
                    }
                }
                Some(transports)
            }
            None => None,
        };

        Ok(Self {
            key_type,
            key_id,
            transports,
        })
    }
}

impl From<PublicKeyCredentialDescriptor> for cbor::Value {
    fn from(desc: PublicKeyCredentialDescriptor) -> Self {
        cbor_map_options! {
            "id" => desc.key_id,
            "type" => desc.key_type,
            "transports" => desc.transports.map(|vec| cbor_array_vec!(vec)),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct MakeCredentialExtensions {
    pub hmac_secret: bool,
    pub hmac_secret_mc: Option<GetAssertionHmacSecretInput>,
    pub cred_protect: Option<CredentialProtectionPolicy>,
    pub min_pin_length: bool,
    pub cred_blob: Option<Vec<u8>>,
    pub large_blob_key: Option<bool>,
    pub third_party_payment: bool,
    pub mtc_debug: bool,
    pub preview_sign: Option<super::preview_sign::PreviewSign4Input>,
    pub preview_sign_7: Option<super::preview_sign::PreviewSign7Input>,
}

impl TryFrom<cbor::Value> for MakeCredentialExtensions {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                "credBlob" => cred_blob,
                "mtc-debug" => mtc_debug,
                "credProtect" => cred_protect,
                "hmac-secret" => hmac_secret,
                "previewSign" => preview_sign,
                "largeBlobKey" => large_blob_key,
                "minPinLength" => min_pin_length,
                "previewSign7" => preview_sign_7,
                "hmac-secret-mc" => hmac_secret_mc,
                "thirdPartyPayment" => third_party_payment,
            } = extract_map(cbor_value)?;
        }

        let hmac_secret = hmac_secret.map_or(Ok(false), extract_bool)?;
        let hmac_secret_mc = hmac_secret_mc
            .map(GetAssertionHmacSecretInput::try_from)
            .transpose()?;
        if hmac_secret_mc.is_some() && !hmac_secret {
            return Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER);
        }
        let cred_protect = cred_protect
            .map(CredentialProtectionPolicy::try_from)
            .transpose()?;
        let min_pin_length = min_pin_length.map_or(Ok(false), extract_bool)?;
        let cred_blob = cred_blob.map(extract_byte_string).transpose()?;
        let large_blob_key = large_blob_key.map(extract_bool).transpose()?;
        let third_party_payment = third_party_payment.map_or(Ok(false), extract_bool)?;
        let mtc_debug = mtc_debug.map_or(Ok(false), extract_bool)?;
        let preview_sign = preview_sign
            .map(|v| super::preview_sign::PreviewSign4Input::try_from_cbor(v, true))
            .transpose()?;
        let preview_sign_7 = preview_sign_7
            .map(|v| super::preview_sign::PreviewSign7Input::try_from_cbor(v, true))
            .transpose()?;
        if let Some(large_blob_key) = large_blob_key
            && !large_blob_key
        {
            return Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION);
        }
        Ok(Self {
            hmac_secret,
            hmac_secret_mc,
            cred_protect,
            min_pin_length,
            cred_blob,
            large_blob_key,
            third_party_payment,
            mtc_debug,
            preview_sign,
            preview_sign_7,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct GetAssertionExtensions {
    pub hmac_secret: Option<GetAssertionHmacSecretInput>,
    pub cred_blob: bool,
    pub large_blob_key: Option<bool>,
    pub third_party_payment: bool,
    pub preview_sign: Option<super::preview_sign::PreviewSign4Input>,
    pub preview_sign_7: Option<super::preview_sign::PreviewSign7Input>,
}

impl TryFrom<cbor::Value> for GetAssertionExtensions {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                "credBlob" => cred_blob,
                "hmac-secret" => hmac_secret,
                "previewSign" => preview_sign,
                "largeBlobKey" => large_blob_key,
                "previewSign7" => preview_sign_7,
                "thirdPartyPayment" => third_party_payment,
            } = extract_map(cbor_value)?;
        }

        let hmac_secret = hmac_secret
            .map(GetAssertionHmacSecretInput::try_from)
            .transpose()?;
        let cred_blob = cred_blob.map_or(Ok(false), extract_bool)?;
        let large_blob_key = large_blob_key.map(extract_bool).transpose()?;
        let third_party_payment = third_party_payment.map_or(Ok(false), extract_bool)?;
        let preview_sign = preview_sign
            .map(|v| super::preview_sign::PreviewSign4Input::try_from_cbor(v, false))
            .transpose()?;
        let preview_sign_7 = preview_sign_7
            .map(|v| super::preview_sign::PreviewSign7Input::try_from_cbor(v, false))
            .transpose()?;
        if let Some(large_blob_key) = large_blob_key
            && !large_blob_key
        {
            return Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION);
        }
        Ok(Self {
            hmac_secret,
            cred_blob,
            large_blob_key,
            third_party_payment,
            preview_sign,
            preview_sign_7,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct GetAssertionHmacSecretInput {
    pub key_agreement: CoseKey,
    pub salt_enc: Vec<u8>,
    pub salt_auth: Vec<u8>,
    pub pin_uv_auth_protocol: PinUvAuthProtocol,
}

impl TryFrom<cbor::Value> for GetAssertionHmacSecretInput {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                1 => key_agreement,
                2 => salt_enc,
                3 => salt_auth,
                4 => pin_uv_auth_protocol,
            } = extract_map(cbor_value)?;
        }

        let key_agreement = CoseKey::try_from(ok_or_missing(key_agreement)?)?;
        let salt_enc = extract_byte_string(ok_or_missing(salt_enc)?)?;
        let salt_auth = extract_byte_string(ok_or_missing(salt_auth)?)?;
        let pin_uv_auth_protocol =
            pin_uv_auth_protocol.map_or(Ok(PinUvAuthProtocol::V1), PinUvAuthProtocol::try_from)?;
        Ok(Self {
            key_agreement,
            salt_enc,
            salt_auth,
            pin_uv_auth_protocol,
        })
    }
}

// Even though options are optional, we can use the default if not present.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct MakeCredentialOptions {
    pub rk: bool,
    pub uv: bool,
}

impl TryFrom<cbor::Value> for MakeCredentialOptions {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                "rk" => rk,
                "up" => up,
                "uv" => uv,
            } = extract_map(cbor_value)?;
        }

        let rk = match rk {
            Some(options_entry) => extract_bool(options_entry)?,
            None => false,
        };
        // In CTAP2.0, the up option is supposed to always fail when present.
        if let Some(options_entry) = up
            && !extract_bool(options_entry)?
        {
            return Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION);
        }
        let uv = match uv {
            Some(options_entry) => extract_bool(options_entry)?,
            None => false,
        };
        Ok(Self { rk, uv })
    }
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct GetAssertionOptions {
    pub up: bool,
    pub uv: bool,
}

impl Default for GetAssertionOptions {
    fn default() -> Self {
        GetAssertionOptions {
            up: true,
            uv: false,
        }
    }
}

impl TryFrom<cbor::Value> for GetAssertionOptions {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                "rk" => rk,
                "up" => up,
                "uv" => uv,
            } = extract_map(cbor_value)?;
        }

        if let Some(options_entry) = rk {
            // This is only for returning the correct status code.
            extract_bool(options_entry)?;
            return Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION);
        }
        let up = match up {
            Some(options_entry) => extract_bool(options_entry)?,
            None => true,
        };
        let uv = match uv {
            Some(options_entry) => extract_bool(options_entry)?,
            None => false,
        };
        Ok(Self { up, uv })
    }
}

// https://www.w3.org/TR/webauthn/#packed-attestation
#[derive(PartialEq, Eq)]
pub struct PackedAttestationStatement {
    pub alg: i64,
    pub sig: Vec<u8>,
    pub x5c: Option<Vec<Vec<u8>>>,
    pub ecdaa_key_id: Option<Vec<u8>>,
    pub pub_key: Option<Vec<u8>>,
    pub mtc_cert: Option<super::mtc::MtcCertDescriptor>,
    pub tpm: Option<super::tpm::TpmAttestationFields>,
}

impl core::fmt::Debug for PackedAttestationStatement {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut d = f.debug_struct("PackedAttestationStatement");
        d.field("alg", &self.alg)
            .field("sig", &TruncatedBytes(&self.sig));
        if let Some(x5c) = &self.x5c {
            d.field("x5c", &format_args!("<{} certs>", x5c.len()));
        } else {
            d.field("x5c", &None::<()>);
        }
        if let Some(ecdaa) = &self.ecdaa_key_id {
            d.field("ecdaa_key_id", &TruncatedBytes(ecdaa));
        } else {
            d.field("ecdaa_key_id", &None::<()>);
        }
        if let Some(pk) = &self.pub_key {
            d.field("pub_key", &TruncatedBytes(pk));
        }
        if let Some(mtc) = &self.mtc_cert {
            d.field("mtc_cert", mtc);
        }
        if let Some(tpm) = &self.tpm {
            d.field("tpm_ver", &tpm.ver);
        }
        d.finish()
    }
}

impl From<PackedAttestationStatement> for cbor::Value {
    fn from(att_stmt: PackedAttestationStatement) -> Self {
        if att_stmt.sig.is_empty() {
            return cbor_map_options! {};
        }
        let (ver, cert_info, pub_area) = match att_stmt.tpm {
            Some(t) => (Some(t.ver), Some(t.cert_info), Some(t.pub_area)),
            None => (None, None, None),
        };
        cbor_map_options! {
            "ver" => ver,
            "alg" => att_stmt.alg,
            "sig" => att_stmt.sig,
            "x5c" => att_stmt.x5c.map(|x| cbor_array_vec!(x)),
            "pubKey" => att_stmt.pub_key,
            "mtcCert" => att_stmt.mtc_cert,
            "ecdaaKeyId" => att_stmt.ecdaa_key_id,
            "certInfo" => cert_info,
            "pubArea" => pub_area,
        }
    }
}

/// Signature algorithm identifier, as specified for COSE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum SignatureAlgorithm {
    Es256 = ES256_ALGORITHM as isize,
    #[cfg(feature = "ed25519")]
    Eddsa = EDDSA_ALGORITHM as isize,
    #[cfg(feature = "es384")]
    Es384 = ES384_ALGORITHM as isize,
    #[cfg(feature = "es512")]
    Es512 = ES512_ALGORITHM as isize,
    #[cfg(feature = "es256k")]
    Es256k = ES256K_ALGORITHM as isize,
    #[cfg(feature = "brainpool")]
    Esb384 = ESB384_ALGORITHM as isize,
    #[cfg(feature = "brainpool")]
    Esb512 = ESB512_ALGORITHM as isize,
    #[cfg(feature = "mldsa")]
    MlDsa44 = ML_DSA_44_ALGORITHM as isize,
    #[cfg(feature = "mldsa")]
    MlDsa65 = ML_DSA_65_ALGORITHM as isize,
    #[cfg(feature = "mldsa")]
    MlDsa87 = ML_DSA_87_ALGORITHM as isize,
    #[cfg(feature = "ed448")]
    Ed448 = ED448_ALGORITHM as isize,
    #[cfg(feature = "pq_composite")]
    MlDsa65Es384 = ML_DSA_65_ES384_ALGORITHM as isize,
    #[cfg(feature = "pq_composite")]
    MlDsa87Es384 = ML_DSA_87_ES384_ALGORITHM as isize,
    #[cfg(feature = "fndsa")]
    FnDsa512 = FN_DSA_512_ALGORITHM as isize,
    #[cfg(feature = "fndsa")]
    FnDsa1024 = FN_DSA_1024_ALGORITHM as isize,
    #[cfg(feature = "rs256")]
    Ps256 = PS256_ALGORITHM as isize,
    #[cfg(feature = "rs256")]
    Ps384 = PS384_ALGORITHM as isize,
    #[cfg(feature = "rs256")]
    Ps512 = PS512_ALGORITHM as isize,
    #[cfg(feature = "rs256")]
    Rs256 = RS256_ALGORITHM as isize,
    #[cfg(feature = "rs256")]
    Rs384 = RS384_ALGORITHM as isize,
    #[cfg(feature = "rs256")]
    Rs512 = RS512_ALGORITHM as isize,
    #[cfg(feature = "rs256")]
    Rs1 = RS1_ALGORITHM as isize,
    // This is the default for all numbers not covered above.
    // Unknown types should be ignored, instead of returning errors.
    Unknown = 0,
}

impl SignatureAlgorithm {
    /// Returns true if the credential algorithm is an ML-DSA, FN-DSA, or PQ composite algorithm.
    pub fn is_mldsa(self) -> bool {
        match self {
            #[cfg(feature = "mldsa")]
            SignatureAlgorithm::MlDsa44
            | SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::MlDsa87 => true,
            #[cfg(feature = "fndsa")]
            SignatureAlgorithm::FnDsa512 | SignatureAlgorithm::FnDsa1024 => true,
            #[cfg(feature = "pq_composite")]
            SignatureAlgorithm::MlDsa65Es384 | SignatureAlgorithm::MlDsa87Es384 => true,
            _ => false,
        }
    }
}

impl From<SignatureAlgorithm> for cbor::Value {
    fn from(alg: SignatureAlgorithm) -> Self {
        (alg as i64).into()
    }
}

impl From<i64> for SignatureAlgorithm {
    fn from(int: i64) -> Self {
        match int {
            ES256_ALGORITHM => SignatureAlgorithm::Es256,
            #[cfg(feature = "ed25519")]
            EDDSA_ALGORITHM => SignatureAlgorithm::Eddsa,
            #[cfg(feature = "es384")]
            ES384_ALGORITHM => SignatureAlgorithm::Es384,
            #[cfg(feature = "es512")]
            ES512_ALGORITHM => SignatureAlgorithm::Es512,
            #[cfg(feature = "es256k")]
            ES256K_ALGORITHM => SignatureAlgorithm::Es256k,
            #[cfg(feature = "brainpool")]
            ESB384_ALGORITHM => SignatureAlgorithm::Esb384,
            #[cfg(feature = "brainpool")]
            ESB512_ALGORITHM => SignatureAlgorithm::Esb512,
            #[cfg(feature = "mldsa")]
            ML_DSA_44_ALGORITHM => SignatureAlgorithm::MlDsa44,
            #[cfg(feature = "mldsa")]
            ML_DSA_65_ALGORITHM => SignatureAlgorithm::MlDsa65,
            #[cfg(feature = "mldsa")]
            ML_DSA_87_ALGORITHM => SignatureAlgorithm::MlDsa87,
            #[cfg(feature = "ed448")]
            ED448_ALGORITHM => SignatureAlgorithm::Ed448,
            #[cfg(feature = "pq_composite")]
            ML_DSA_65_ES384_ALGORITHM => SignatureAlgorithm::MlDsa65Es384,
            #[cfg(feature = "pq_composite")]
            ML_DSA_87_ES384_ALGORITHM => SignatureAlgorithm::MlDsa87Es384,
            #[cfg(feature = "fndsa")]
            FN_DSA_512_ALGORITHM => SignatureAlgorithm::FnDsa512,
            #[cfg(feature = "fndsa")]
            FN_DSA_1024_ALGORITHM => SignatureAlgorithm::FnDsa1024,
            #[cfg(feature = "rs256")]
            PS256_ALGORITHM => SignatureAlgorithm::Ps256,
            #[cfg(feature = "rs256")]
            PS384_ALGORITHM => SignatureAlgorithm::Ps384,
            #[cfg(feature = "rs256")]
            PS512_ALGORITHM => SignatureAlgorithm::Ps512,
            #[cfg(feature = "rs256")]
            RS256_ALGORITHM => SignatureAlgorithm::Rs256,
            #[cfg(feature = "rs256")]
            RS384_ALGORITHM => SignatureAlgorithm::Rs384,
            #[cfg(feature = "rs256")]
            RS512_ALGORITHM => SignatureAlgorithm::Rs512,
            #[cfg(feature = "rs256")]
            RS1_ALGORITHM => SignatureAlgorithm::Rs1,
            _ => SignatureAlgorithm::Unknown,
        }
    }
}

impl TryFrom<cbor::Value> for SignatureAlgorithm {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        extract_integer(cbor_value).map(SignatureAlgorithm::from)
    }
}

/// The credProtect extension's policies for resident credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd)]
#[cfg_attr(test, derive(IntoEnumIterator))]
#[allow(clippy::enum_variant_names)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum CredentialProtectionPolicy {
    /// The credential is always discoverable, as if it had no protection level.
    UserVerificationOptional = 0x01,
    /// The credential is discoverable with
    /// - an allowList,
    /// - an excludeList,
    /// - user verification.
    UserVerificationOptionalWithCredentialIdList = 0x02,
    /// The credentials is discoverable with user verification only.
    UserVerificationRequired = 0x03,
}

impl From<CredentialProtectionPolicy> for cbor::Value {
    fn from(policy: CredentialProtectionPolicy) -> Self {
        (policy as i64).into()
    }
}

impl TryFrom<cbor::Value> for CredentialProtectionPolicy {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        match extract_integer(cbor_value)? {
            0x01 => Ok(CredentialProtectionPolicy::UserVerificationOptional),
            0x02 => Ok(CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList),
            0x03 => Ok(CredentialProtectionPolicy::UserVerificationRequired),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE),
        }
    }
}

// https://www.w3.org/TR/webauthn/#public-key-credential-source
//
// Note that we only use the WebAuthn definition as an example. This data-structure is not specified
// by FIDO. In particular we may choose how we serialize and deserialize it.
#[derive(Clone, Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct PublicKeyCredentialSource {
    pub key_type: PublicKeyCredentialType,
    pub credential_id: Vec<u8>,
    pub wrapped_private_key: cbor::Value,
    pub rp_id: String,
    pub user_handle: Vec<u8>, // not optional, but nullable
    pub user_display_name: Option<String>,
    pub cred_protect_policy: Option<CredentialProtectionPolicy>,
    pub creation_order: u64,
    pub user_name: Option<String>,
    pub user_icon: Option<String>,
    pub cred_blob: Option<Vec<u8>>,
    pub large_blob_key: Option<Vec<u8>>,
    pub third_party_payment: bool,
}

// We serialize credentials for the persistent storage using CBOR maps. Each field of a credential
// is associated with a unique tag, implemented with a CBOR unsigned key.
enum PublicKeyCredentialSourceField {
    CredentialId = 0,
    RpId = 2,
    UserHandle = 3,
    UserDisplayName = 4,
    CredProtectPolicy = 6,
    CreationOrder = 7,
    UserName = 8,
    UserIcon = 9,
    CredBlob = 10,
    LargeBlobKey = 11,
    PrivateKey = 12,
    ThirdPartyPayment = 13,
    // When a field is removed, its tag should be reserved and not used for new fields. We document
    // those reserved tags below.
    // Reserved tags:
    // - EcdsaPrivateKey = 1,
    // - CredRandom = 5,
}

impl From<PublicKeyCredentialSourceField> for cbor::Value {
    fn from(field: PublicKeyCredentialSourceField) -> cbor::Value {
        (field as u64).into()
    }
}

impl PublicKeyCredentialSource {
    // Relying parties do not need to provide the credential ID in an allow_list if true.
    pub fn is_discoverable(&self) -> bool {
        self.cred_protect_policy.is_none()
            || self.cred_protect_policy
                == Some(CredentialProtectionPolicy::UserVerificationOptional)
    }
}

impl TryFrom<cbor::Value> for PublicKeyCredentialSource {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                PublicKeyCredentialSourceField::CredentialId => credential_id,
                PublicKeyCredentialSourceField::RpId => rp_id,
                PublicKeyCredentialSourceField::UserHandle => user_handle,
                PublicKeyCredentialSourceField::UserDisplayName => user_display_name,
                PublicKeyCredentialSourceField::CredProtectPolicy => cred_protect_policy,
                PublicKeyCredentialSourceField::CreationOrder => creation_order,
                PublicKeyCredentialSourceField::UserName => user_name,
                PublicKeyCredentialSourceField::UserIcon => user_icon,
                PublicKeyCredentialSourceField::CredBlob => cred_blob,
                PublicKeyCredentialSourceField::LargeBlobKey => large_blob_key,
                PublicKeyCredentialSourceField::PrivateKey => wrapped_private_key,
                PublicKeyCredentialSourceField::ThirdPartyPayment => third_party_payment,
            } = extract_map(cbor_value)?;
        }

        let credential_id = extract_byte_string(ok_or_missing(credential_id)?)?;
        let rp_id = extract_text_string(ok_or_missing(rp_id)?)?;
        let user_handle = extract_byte_string(ok_or_missing(user_handle)?)?;
        let user_display_name = user_display_name.map(extract_text_string).transpose()?;
        let cred_protect_policy = cred_protect_policy
            .map(CredentialProtectionPolicy::try_from)
            .transpose()?;
        let creation_order = creation_order.map_or(Ok(0), extract_unsigned)?;
        let user_name = user_name.map(extract_text_string).transpose()?;
        let user_icon = user_icon.map(extract_text_string).transpose()?;
        let cred_blob = cred_blob.map(extract_byte_string).transpose()?;
        let large_blob_key = large_blob_key.map(extract_byte_string).transpose()?;
        let wrapped_private_key = ok_or_missing(wrapped_private_key)?;
        let third_party_payment = third_party_payment.map_or(Ok(false), extract_bool)?;

        // We don't return whether there were unknown fields in the CBOR value. This means that
        // deserialization is not injective. In particular deserialization is only an inverse of
        // serialization at a given version of OpenSK. This is not a problem because:
        // 1. When a field is deprecated, its tag is reserved and never reused in future versions,
        //    including to be reintroduced with the same semantics. In other words, removing a field
        //    is permanent.
        // 2. OpenSK is never used with a more recent version of the storage. In particular, OpenSK
        //    is never rolled-back.
        // As a consequence, the unknown fields are only reserved fields and don't need to be
        // preserved.
        Ok(PublicKeyCredentialSource {
            key_type: PublicKeyCredentialType::PublicKey,
            credential_id,
            wrapped_private_key,
            rp_id,
            user_handle,
            user_display_name,
            cred_protect_policy,
            creation_order,
            user_name,
            user_icon,
            cred_blob,
            large_blob_key,
            third_party_payment,
        })
    }
}

impl From<PublicKeyCredentialSource> for cbor::Value {
    fn from(cred: PublicKeyCredentialSource) -> Self {
        cbor_map_options! {
            PublicKeyCredentialSourceField::CredentialId => Some(cred.credential_id),
            PublicKeyCredentialSourceField::RpId => Some(cred.rp_id),
            PublicKeyCredentialSourceField::UserHandle => Some(cred.user_handle),
            PublicKeyCredentialSourceField::UserDisplayName => cred.user_display_name,
            PublicKeyCredentialSourceField::CredProtectPolicy => cred.cred_protect_policy,
            PublicKeyCredentialSourceField::CreationOrder => cred.creation_order,
            PublicKeyCredentialSourceField::UserName => cred.user_name,
            PublicKeyCredentialSourceField::UserIcon => cred.user_icon,
            PublicKeyCredentialSourceField::CredBlob => cred.cred_blob,
            PublicKeyCredentialSourceField::LargeBlobKey => cred.large_blob_key,
            PublicKeyCredentialSourceField::PrivateKey => cred.wrapped_private_key,
            PublicKeyCredentialSourceField::ThirdPartyPayment => if cred.third_party_payment { Some(true) } else { None },
        }
    }
}

pub enum TpmPublicParams<'a> {
    Ecc {
        curve_id: u16,
        x: &'a [u8],
        y: &'a [u8],
    },
    Rsa {
        n: &'a [u8],
        e: &'a [u8],
    },
}

// The COSE key is used for ECDH, ECDSA (P-256/P-384), Ed25519, Ed448, ML-DSA, and RS256 public keys.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub struct CoseKey {
    x_bytes: Vec<u8>,
    y_bytes: Option<Vec<u8>>,
    #[cfg(any(feature = "mldsa", feature = "fndsa"))]
    akp_pub: Option<Vec<u8>>,
    #[cfg(feature = "rs256")]
    rsa_n: Option<Vec<u8>>,
    #[cfg(feature = "rs256")]
    rsa_e: Option<Vec<u8>>,
    algorithm: i64,
    key_type: i64,
    curve: i64,
}

impl core::fmt::Debug for CoseKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut d = f.debug_struct("CoseKey");
        d.field("algorithm", &self.algorithm)
            .field("key_type", &self.key_type)
            .field("curve", &self.curve)
            .field("x_bytes", &TruncatedBytes(&self.x_bytes))
            .field("y_bytes", &self.y_bytes.as_ref().map(|y| TruncatedBytes(y)));
        #[cfg(any(feature = "mldsa", feature = "fndsa"))]
        d.field("akp_pub", &self.akp_pub.as_ref().map(|k| TruncatedBytes(k)));
        #[cfg(feature = "rs256")]
        d.field("rsa_n", &self.rsa_n.as_ref().map(|n| TruncatedBytes(n)))
            .field("rsa_e", &self.rsa_e.as_ref().map(|e| TruncatedBytes(e)));
        d.finish()
    }
}

impl CoseKey {
    // This is the algorithm specifier for ECDH.
    // CTAP requests -25 which represents ECDH-ES + HKDF-256 here:
    // https://www.iana.org/assignments/cose/cose.xhtml#algorithms
    const ECDH_ALGORITHM: i64 = -25;
    // The parameter behind map key 1.
    const EC2_KEY_TYPE: i64 = 2;
    #[cfg(any(test, feature = "ed25519", feature = "ed448"))]
    const OKP_KEY_TYPE: i64 = 1;
    #[cfg(any(test, feature = "mldsa", feature = "fndsa"))]
    const AKP_KEY_TYPE: i64 = 7;
    #[cfg(any(test, feature = "rs256"))]
    const RSA_KEY_TYPE: i64 = 3;
    // The parameter behind map key -1.
    const P_256_CURVE: i64 = 1;
    #[cfg(any(test, feature = "es384"))]
    const P_384_CURVE: i64 = 2;
    #[cfg(any(test, feature = "es512"))]
    const P_521_CURVE: i64 = 3;

    pub fn tpm_public_params(&self) -> Option<TpmPublicParams<'_>> {
        if self.key_type == Self::EC2_KEY_TYPE {
            let y = self.y_bytes.as_deref()?;
            let curve_id = match self.curve {
                Self::P_256_CURVE => super::tpm::TPM_ECC_NIST_P256,
                #[cfg(any(test, feature = "es384"))]
                Self::P_384_CURVE => super::tpm::TPM_ECC_NIST_P384,
                #[cfg(any(test, feature = "es512"))]
                Self::P_521_CURVE => super::tpm::TPM_ECC_NIST_P521,
                _ => return None,
            };
            return Some(TpmPublicParams::Ecc {
                curve_id,
                x: &self.x_bytes,
                y,
            });
        }
        #[cfg(feature = "rs256")]
        if self.key_type == Self::RSA_KEY_TYPE {
            return Some(TpmPublicParams::Rsa {
                n: self.rsa_n.as_deref()?,
                e: self.rsa_e.as_deref()?,
            });
        }
        None
    }
    #[cfg(any(test, feature = "es256k"))]
    const SECP256K1_CURVE: i64 = 8;
    #[cfg(any(test, feature = "brainpool"))]
    const BRAINPOOL_P384R1_CURVE: i64 = 258;
    #[cfg(any(test, feature = "brainpool"))]
    const BRAINPOOL_P512R1_CURVE: i64 = 259;
    #[cfg(any(test, feature = "ed25519"))]
    const ED25519_CURVE: i64 = 6;
    #[cfg(any(test, feature = "ed448"))]
    const ED448_CURVE: i64 = 7;

    pub fn from_ecdh_public_key<E: Env>(pk: EcdhPk<E>) -> Self {
        let mut x_bytes = [0; EC_FIELD_SIZE];
        let mut y_bytes = [0; EC_FIELD_SIZE];
        pk.to_coordinates(&mut x_bytes, &mut y_bytes);
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: CoseKey::ECDH_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::P_256_CURVE,
        }
    }

    pub fn from_ecdsa_public_key<E: Env>(pk: EcdsaPk<E>) -> Self {
        let mut x_bytes = [0; EC_FIELD_SIZE];
        let mut y_bytes = [0; EC_FIELD_SIZE];
        pk.to_coordinates(&mut x_bytes, &mut y_bytes);
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: ES256_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::P_256_CURVE,
        }
    }

    #[cfg(feature = "es384")]
    pub fn from_es384_public_key(
        x_bytes: [u8; crate::api::crypto::es384::ES384_FIELD_SIZE],
        y_bytes: [u8; crate::api::crypto::es384::ES384_FIELD_SIZE],
    ) -> Self {
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: ES384_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::P_384_CURVE,
        }
    }

    #[cfg(feature = "es512")]
    pub fn from_es512_public_key(
        x_bytes: [u8; crate::api::crypto::es512::ES512_FIELD_SIZE],
        y_bytes: [u8; crate::api::crypto::es512::ES512_FIELD_SIZE],
    ) -> Self {
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: ES512_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::P_521_CURVE,
        }
    }

    #[cfg(feature = "es256k")]
    pub fn from_es256k_public_key(
        x_bytes: [u8; crate::api::crypto::es256k::ES256K_FIELD_SIZE],
        y_bytes: [u8; crate::api::crypto::es256k::ES256K_FIELD_SIZE],
    ) -> Self {
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: ES256K_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::SECP256K1_CURVE,
        }
    }

    #[cfg(feature = "brainpool")]
    pub fn from_esb384_public_key(
        x_bytes: [u8; crate::api::crypto::brainpool::ESB384_FIELD_SIZE],
        y_bytes: [u8; crate::api::crypto::brainpool::ESB384_FIELD_SIZE],
    ) -> Self {
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: ESB384_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::BRAINPOOL_P384R1_CURVE,
        }
    }

    #[cfg(feature = "brainpool")]
    pub fn from_esb512_public_key(
        x_bytes: [u8; crate::api::crypto::brainpool::ESB512_FIELD_SIZE],
        y_bytes: [u8; crate::api::crypto::brainpool::ESB512_FIELD_SIZE],
    ) -> Self {
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: ESB512_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::BRAINPOOL_P512R1_CURVE,
        }
    }

    #[cfg(feature = "ed25519")]
    pub fn from_ed25519_public_key<E: Env>(pk: Ed25519Pk<E>) -> Self {
        let mut x_bytes = [0; EC_FIELD_SIZE];
        pk.to_slice(&mut x_bytes);
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: None,
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: EDDSA_ALGORITHM,
            key_type: CoseKey::OKP_KEY_TYPE,
            curve: CoseKey::ED25519_CURVE,
        }
    }

    #[cfg(feature = "ed448")]
    pub fn from_ed448_public_key(
        pub_bytes: [u8; crate::api::crypto::ed448::ED448_KEY_SIZE],
    ) -> Self {
        CoseKey {
            x_bytes: pub_bytes.to_vec(),
            y_bytes: None,
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: ED448_ALGORITHM,
            key_type: CoseKey::OKP_KEY_TYPE,
            curve: CoseKey::ED448_CURVE,
        }
    }

    #[cfg(any(feature = "mldsa", feature = "fndsa"))]
    pub fn from_mldsa_public_key(algorithm: i64, pub_bytes: Vec<u8>) -> Self {
        CoseKey {
            x_bytes: Vec::new(),
            y_bytes: None,
            akp_pub: Some(pub_bytes),
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm,
            key_type: CoseKey::AKP_KEY_TYPE,
            curve: 0,
        }
    }

    #[cfg(feature = "rs256")]
    pub fn from_rsa_public_key(algorithm: i64, n_bytes: Vec<u8>, e_bytes: Vec<u8>) -> Self {
        CoseKey {
            x_bytes: Vec::new(),
            y_bytes: None,
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            rsa_n: Some(n_bytes),
            rsa_e: Some(e_bytes),
            algorithm,
            key_type: CoseKey::RSA_KEY_TYPE,
            curve: 0,
        }
    }

    #[cfg(feature = "rs256")]
    pub fn from_rs256_public_key(n_bytes: Vec<u8>, e_bytes: Vec<u8>) -> Self {
        Self::from_rsa_public_key(RS256_ALGORITHM, n_bytes, e_bytes)
    }

    /// Returns `true` if this key is an uncompressed EC2 key (all ECDSA curves).
    pub fn is_ec2(&self) -> bool {
        self.key_type == CoseKey::EC2_KEY_TYPE
            && self.y_bytes.as_ref().is_some_and(|y| !y.is_empty())
    }

    /// Encodes an EC2 key using RFC 9053 §7.1.1 point compression (`-3` = boolean sign bit:
    /// `false` if `y` is even, `true` if `y` is odd).
    ///
    /// **WebAuthn / CTAP2 violation**: intended strictly for negative testing of Relying Party
    /// COSE_Key decoders. Non-EC2 keys fall back to standard encoding.
    pub fn into_compressed_ec2_cbor(self) -> cbor::Value {
        if self.key_type == CoseKey::EC2_KEY_TYPE
            && let Some(ref y) = self.y_bytes
            && let Some(&last_y) = y.last()
        {
            let y_is_odd = (last_y & 1) != 0;
            return cbor_map_options! {
                1 => self.key_type,
                3 => self.algorithm,
                -1 => self.curve,
                -2 => self.x_bytes,
                -3 => y_is_odd,
            };
        }
        cbor::Value::from(self)
    }

    /// Returns the x and y coordinates, if the key is an ECDH public key.
    pub fn try_into_ecdh_public_key<E: Env>(self) -> Result<EcdhPk<E>, Ctap2StatusCode> {
        let CoseKey {
            x_bytes,
            y_bytes,
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
                akp_pub: _,
            #[cfg(feature = "rs256")]
                rsa_n: _,
            #[cfg(feature = "rs256")]
                rsa_e: _,
            algorithm,
            key_type,
            curve,
        } = self;

        // Since algorithm can be used for different COSE key types, we check
        // whether the current type is correct for ECDH. For an OpenSSH bugfix,
        // the algorithm ES256_ALGORITHM is allowed here too.
        // https://github.com/google/OpenSK/issues/90
        if algorithm != CoseKey::ECDH_ALGORITHM && algorithm != ES256_ALGORITHM {
            return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
        }
        if key_type != CoseKey::EC2_KEY_TYPE || curve != CoseKey::P_256_CURVE {
            return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
        }
        let x_bytes = <[u8; EC_FIELD_SIZE]>::try_from(x_bytes.as_slice())
            .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
        let y_bytes = y_bytes.ok_or(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
        let y_bytes = <[u8; EC_FIELD_SIZE]>::try_from(y_bytes.as_slice())
            .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
        EcdhPk::<E>::from_coordinates(&x_bytes, &y_bytes)
            .ok_or(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
    }

    #[cfg(test)]
    pub fn example_ecdh_pubkey() -> Self {
        let x_bytes = [
            0x74, 0x4A, 0x48, 0xA0, 0xDC, 0x56, 0x9A, 0x42, 0x0B, 0x3F, 0x58, 0xBF, 0xD8, 0xD9,
            0x62, 0xCF, 0x3A, 0xEA, 0xB1, 0x5A, 0x32, 0x03, 0xC1, 0xA4, 0x23, 0x8B, 0x57, 0x75,
            0x74, 0xA4, 0x29, 0x50,
        ];
        let y_bytes = [
            0xCD, 0x93, 0x26, 0x4A, 0xAF, 0x2A, 0xBA, 0xD1, 0x09, 0x3D, 0x2E, 0xD6, 0x8C, 0xC0,
            0x59, 0xB1, 0xD9, 0xAB, 0xD7, 0x81, 0x71, 0x60, 0x35, 0xFE, 0xFF, 0xE8, 0xE1, 0x94,
            0x05, 0x60, 0xA0, 0xBC,
        ];
        CoseKey {
            x_bytes: x_bytes.to_vec(),
            y_bytes: Some(y_bytes.to_vec()),
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm: CoseKey::ECDH_ALGORITHM,
            key_type: CoseKey::EC2_KEY_TYPE,
            curve: CoseKey::P_256_CURVE,
        }
    }
}

// This conversion accepts ECDH, ECDSA (P-256/P-384), Ed25519, Ed448, ML-DSA, and FN-DSA.
impl TryFrom<cbor::Value> for CoseKey {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                // This is sorted correctly, negative encoding is bigger.
                1 => key_type,
                3 => algorithm,
                -1 => curve,
                -2 => x_bytes,
                -3 => y_bytes,
            } = extract_map(cbor_value)?;
        }

        #[cfg(feature = "mldsa")]
        if matches!(
            algorithm.as_ref().cloned().map(extract_integer),
            Some(Ok(ML_DSA_44_ALGORITHM
                | ML_DSA_65_ALGORITHM
                | ML_DSA_87_ALGORITHM))
        ) {
            use crate::api::crypto::mldsa::{
                ML_DSA_44_PK_SIZE, ML_DSA_65_PK_SIZE, ML_DSA_87_PK_SIZE,
            };
            let algorithm = extract_integer(ok_or_missing(algorithm)?)?;
            let key_type = extract_integer(ok_or_missing(key_type)?)?;
            if key_type != CoseKey::AKP_KEY_TYPE {
                return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
            }
            if x_bytes.is_some() || y_bytes.is_some() {
                return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            let pub_bytes = extract_byte_string(ok_or_missing(curve)?)?;
            let expected_len = match algorithm {
                ML_DSA_44_ALGORITHM => ML_DSA_44_PK_SIZE,
                ML_DSA_65_ALGORITHM => ML_DSA_65_PK_SIZE,
                ML_DSA_87_ALGORITHM => ML_DSA_87_PK_SIZE,
                _ => unreachable!(),
            };
            if pub_bytes.len() != expected_len {
                return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            return Ok(CoseKey::from_mldsa_public_key(algorithm, pub_bytes));
        }

        #[cfg(feature = "fndsa")]
        if matches!(
            algorithm.as_ref().cloned().map(extract_integer),
            Some(Ok(FN_DSA_512_ALGORITHM | FN_DSA_1024_ALGORITHM))
        ) {
            use crate::api::crypto::fndsa::{FN_DSA_512_PK_SIZE, FN_DSA_1024_PK_SIZE};
            let algorithm = extract_integer(ok_or_missing(algorithm)?)?;
            let key_type = extract_integer(ok_or_missing(key_type)?)?;
            if key_type != CoseKey::AKP_KEY_TYPE {
                return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
            }
            if x_bytes.is_some() || y_bytes.is_some() {
                return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            let pub_bytes = extract_byte_string(ok_or_missing(curve)?)?;
            let expected_len = match algorithm {
                FN_DSA_512_ALGORITHM => FN_DSA_512_PK_SIZE,
                FN_DSA_1024_ALGORITHM => FN_DSA_1024_PK_SIZE,
                _ => unreachable!(),
            };
            if pub_bytes.len() != expected_len {
                return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            return Ok(CoseKey::from_mldsa_public_key(algorithm, pub_bytes));
        }

        #[cfg(feature = "pq_composite")]
        if matches!(
            algorithm.as_ref().cloned().map(extract_integer),
            Some(Ok(ML_DSA_65_ES384_ALGORITHM | ML_DSA_87_ES384_ALGORITHM))
        ) {
            use crate::api::crypto::composite::{ML_DSA_65_ES384_PK_SIZE, ML_DSA_87_ES384_PK_SIZE};
            let algorithm = extract_integer(ok_or_missing(algorithm)?)?;
            let key_type = extract_integer(ok_or_missing(key_type)?)?;
            if key_type != CoseKey::AKP_KEY_TYPE {
                return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
            }
            if x_bytes.is_some() || y_bytes.is_some() {
                return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            let pub_bytes = extract_byte_string(ok_or_missing(curve)?)?;
            let expected_len = match algorithm {
                ML_DSA_65_ES384_ALGORITHM => ML_DSA_65_ES384_PK_SIZE,
                ML_DSA_87_ES384_ALGORITHM => ML_DSA_87_ES384_PK_SIZE,
                _ => unreachable!(),
            };
            if pub_bytes.len() != expected_len {
                return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            return Ok(CoseKey::from_mldsa_public_key(algorithm, pub_bytes));
        }

        #[cfg(feature = "rs256")]
        if matches!(
            algorithm.as_ref().cloned().map(extract_integer),
            Some(Ok(PS256_ALGORITHM
                | PS384_ALGORITHM
                | PS512_ALGORITHM
                | RS256_ALGORITHM
                | RS384_ALGORITHM
                | RS512_ALGORITHM
                | RS1_ALGORITHM))
        ) {
            let algorithm = extract_integer(ok_or_missing(algorithm)?)?;
            let key_type = extract_integer(ok_or_missing(key_type)?)?;
            if key_type != CoseKey::RSA_KEY_TYPE {
                return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
            }
            if y_bytes.is_some() {
                return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            let n_bytes = extract_byte_string(ok_or_missing(curve)?)?;
            let e_bytes = extract_byte_string(ok_or_missing(x_bytes)?)?;
            if !matches!(n_bytes.len(), 256 | 384 | 512)
                || e_bytes.is_empty()
                || e_bytes.len() > 4
                || e_bytes[0] == 0
            {
                return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            }
            return Ok(CoseKey::from_rsa_public_key(algorithm, n_bytes, e_bytes));
        }

        let x_bytes = extract_byte_string(ok_or_missing(x_bytes)?)?;
        let y_bytes = y_bytes.map(extract_byte_string).transpose()?;
        let algorithm = extract_integer(ok_or_missing(algorithm)?)?;
        let key_type = extract_integer(ok_or_missing(key_type)?)?;
        let curve = extract_integer(ok_or_missing(curve)?)?;

        match algorithm {
            CoseKey::ECDH_ALGORITHM | ES256_ALGORITHM => {
                if x_bytes.len() != EC_FIELD_SIZE
                    || y_bytes.as_ref().is_some_and(|y| y.len() != EC_FIELD_SIZE)
                {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                if key_type != CoseKey::EC2_KEY_TYPE || curve != CoseKey::P_256_CURVE {
                    return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
                }
                if y_bytes.is_none() {
                    return Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER);
                }
            }
            #[cfg(feature = "es384")]
            ES384_ALGORITHM => {
                use crate::api::crypto::es384::ES384_FIELD_SIZE;
                if x_bytes.len() != ES384_FIELD_SIZE
                    || y_bytes
                        .as_ref()
                        .is_some_and(|y| y.len() != ES384_FIELD_SIZE)
                {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                if key_type != CoseKey::EC2_KEY_TYPE || curve != CoseKey::P_384_CURVE {
                    return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
                }
                if y_bytes.is_none() {
                    return Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER);
                }
            }
            #[cfg(feature = "es512")]
            ES512_ALGORITHM => {
                use crate::api::crypto::es512::ES512_FIELD_SIZE;
                if x_bytes.len() != ES512_FIELD_SIZE
                    || y_bytes
                        .as_ref()
                        .is_some_and(|y| y.len() != ES512_FIELD_SIZE)
                {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                if key_type != CoseKey::EC2_KEY_TYPE || curve != CoseKey::P_521_CURVE {
                    return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
                }
                if y_bytes.is_none() {
                    return Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER);
                }
            }
            #[cfg(feature = "es256k")]
            ES256K_ALGORITHM => {
                use crate::api::crypto::es256k::ES256K_FIELD_SIZE;
                if x_bytes.len() != ES256K_FIELD_SIZE
                    || y_bytes
                        .as_ref()
                        .is_some_and(|y| y.len() != ES256K_FIELD_SIZE)
                {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                if key_type != CoseKey::EC2_KEY_TYPE || curve != CoseKey::SECP256K1_CURVE {
                    return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
                }
                if y_bytes.is_none() {
                    return Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER);
                }
            }
            #[cfg(feature = "brainpool")]
            ESB384_ALGORITHM => {
                use crate::api::crypto::brainpool::ESB384_FIELD_SIZE;
                if x_bytes.len() != ESB384_FIELD_SIZE
                    || y_bytes
                        .as_ref()
                        .is_some_and(|y| y.len() != ESB384_FIELD_SIZE)
                {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                if key_type != CoseKey::EC2_KEY_TYPE || curve != CoseKey::BRAINPOOL_P384R1_CURVE {
                    return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
                }
                if y_bytes.is_none() {
                    return Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER);
                }
            }
            #[cfg(feature = "brainpool")]
            ESB512_ALGORITHM => {
                use crate::api::crypto::brainpool::ESB512_FIELD_SIZE;
                if x_bytes.len() != ESB512_FIELD_SIZE
                    || y_bytes
                        .as_ref()
                        .is_some_and(|y| y.len() != ESB512_FIELD_SIZE)
                {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                if key_type != CoseKey::EC2_KEY_TYPE || curve != CoseKey::BRAINPOOL_P512R1_CURVE {
                    return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
                }
                if y_bytes.is_none() {
                    return Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER);
                }
            }
            #[cfg(feature = "ed25519")]
            EDDSA_ALGORITHM => {
                if x_bytes.len() != EC_FIELD_SIZE {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                if key_type != CoseKey::OKP_KEY_TYPE || curve != CoseKey::ED25519_CURVE {
                    return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
                }
                if y_bytes.is_some() {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
            }
            #[cfg(feature = "ed448")]
            ED448_ALGORITHM => {
                use crate::api::crypto::ed448::ED448_KEY_SIZE;
                if x_bytes.len() != ED448_KEY_SIZE {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                if key_type != CoseKey::OKP_KEY_TYPE || curve != CoseKey::ED448_CURVE {
                    return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM);
                }
                if y_bytes.is_some() {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
            }
            _ => return Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM),
        }

        Ok(CoseKey {
            x_bytes,
            y_bytes,
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub: None,
            #[cfg(feature = "rs256")]
            rsa_n: None,
            #[cfg(feature = "rs256")]
            rsa_e: None,
            algorithm,
            key_type,
            curve,
        })
    }
}

impl From<CoseKey> for cbor::Value {
    fn from(cose_key: CoseKey) -> Self {
        let CoseKey {
            x_bytes,
            y_bytes,
            #[cfg(any(feature = "mldsa", feature = "fndsa"))]
            akp_pub,
            #[cfg(feature = "rs256")]
            rsa_n,
            #[cfg(feature = "rs256")]
            rsa_e,
            algorithm,
            key_type,
            curve,
        } = cose_key;

        #[cfg(feature = "rs256")]
        if let (Some(n), Some(e)) = (rsa_n, rsa_e) {
            return cbor_map_options! {
                1 => key_type,
                3 => algorithm,
                -1 => n,
                -2 => e,
            };
        }

        #[cfg(any(feature = "mldsa", feature = "fndsa"))]
        if let Some(pub_bytes) = akp_pub {
            return cbor_map_options! {
                1 => key_type,
                3 => algorithm,
                -1 => pub_bytes,
            };
        }

        cbor_map_options! {
            1 => key_type,
            3 => algorithm,
            -1 => curve,
            -2 => x_bytes,
            -3 => y_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum PinUvAuthProtocol {
    V1 = 1,
    V2 = 2,
}

impl TryFrom<cbor::Value> for PinUvAuthProtocol {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        match extract_unsigned(cbor_value)? {
            1 => Ok(PinUvAuthProtocol::V1),
            2 => Ok(PinUvAuthProtocol::V2),
            _ => Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(IntoEnumIterator))]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum ClientPinSubCommand {
    GetPinRetries = 0x01,
    GetKeyAgreement = 0x02,
    SetPin = 0x03,
    ChangePin = 0x04,
    GetPinToken = 0x05,
    GetPinUvAuthTokenUsingUvWithPermissions = 0x06,
    GetUvRetries = 0x07,
    GetPinUvAuthTokenUsingPinWithPermissions = 0x09,
}

impl From<ClientPinSubCommand> for cbor::Value {
    fn from(subcommand: ClientPinSubCommand) -> Self {
        (subcommand as u64).into()
    }
}

impl TryFrom<cbor::Value> for ClientPinSubCommand {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        let subcommand_int = extract_unsigned(cbor_value)?;
        match subcommand_int {
            0x01 => Ok(ClientPinSubCommand::GetPinRetries),
            0x02 => Ok(ClientPinSubCommand::GetKeyAgreement),
            0x03 => Ok(ClientPinSubCommand::SetPin),
            0x04 => Ok(ClientPinSubCommand::ChangePin),
            0x05 => Ok(ClientPinSubCommand::GetPinToken),
            0x06 => Ok(ClientPinSubCommand::GetPinUvAuthTokenUsingUvWithPermissions),
            0x07 => Ok(ClientPinSubCommand::GetUvRetries),
            0x09 => Ok(ClientPinSubCommand::GetPinUvAuthTokenUsingPinWithPermissions),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_INVALID_SUBCOMMAND),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(IntoEnumIterator))]
pub enum ConfigSubCommand {
    EnableEnterpriseAttestation = 0x01,
    ToggleAlwaysUv = 0x02,
    SetMinPinLength = 0x03,
    VendorPrototype = 0xFF,
}

impl From<ConfigSubCommand> for cbor::Value {
    fn from(subcommand: ConfigSubCommand) -> Self {
        (subcommand as u64).into()
    }
}

impl TryFrom<cbor::Value> for ConfigSubCommand {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        let subcommand_int = extract_unsigned(cbor_value)?;
        match subcommand_int {
            0x01 => Ok(ConfigSubCommand::EnableEnterpriseAttestation),
            0x02 => Ok(ConfigSubCommand::ToggleAlwaysUv),
            0x03 => Ok(ConfigSubCommand::SetMinPinLength),
            0xFF => Ok(ConfigSubCommand::VendorPrototype),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_INVALID_SUBCOMMAND),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigSubCommandParams {
    SetMinPinLength(SetMinPinLengthParams),
}

impl From<ConfigSubCommandParams> for cbor::Value {
    fn from(params: ConfigSubCommandParams) -> Self {
        match params {
            ConfigSubCommandParams::SetMinPinLength(set_min_pin_length_params) => {
                set_min_pin_length_params.into()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetMinPinLengthParams {
    pub new_min_pin_length: Option<u8>,
    pub min_pin_length_rp_ids: Option<Vec<String>>,
    pub force_change_pin: Option<bool>,
}

impl TryFrom<cbor::Value> for SetMinPinLengthParams {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                0x01 => new_min_pin_length,
                0x02 => min_pin_length_rp_ids,
                0x03 => force_change_pin,
            } = extract_map(cbor_value)?;
        }

        let new_min_pin_length = new_min_pin_length
            .map(extract_unsigned)
            .transpose()?
            .map(u8::try_from)
            .transpose()
            .map_err(|_| Ctap2StatusCode::CTAP2_ERR_PIN_POLICY_VIOLATION)?;
        let min_pin_length_rp_ids = match min_pin_length_rp_ids {
            Some(entry) => Some(
                extract_array(entry)?
                    .into_iter()
                    .map(|entry| {
                        let rp_id = extract_text_string(entry)?;
                        // An empty or longer entry is not a valid domain name, so compliant
                        // platforms never send one. Such an input is only rejected later, when
                        // storing the list fails because the serialized value is too large for
                        // the persistent store.
                        if rp_id.is_empty() || rp_id.len() > MAX_RP_ID_LENGTH {
                            return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                        }
                        Ok(rp_id)
                    })
                    .collect::<CtapResult<Vec<String>>>()?,
            ),
            None => None,
        };
        let force_change_pin = force_change_pin.map(extract_bool).transpose()?;

        Ok(Self {
            new_min_pin_length,
            min_pin_length_rp_ids,
            force_change_pin,
        })
    }
}

impl From<SetMinPinLengthParams> for cbor::Value {
    fn from(params: SetMinPinLengthParams) -> Self {
        cbor_map_options! {
            0x01 => params.new_min_pin_length.map(|u| u as u64),
            0x02 => params.min_pin_length_rp_ids.map(|vec| cbor_array_vec!(vec)),
            0x03 => params.force_change_pin,
        }
    }
}

/// The level of enterprise attestation allowed in MakeCredential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
pub enum EnterpriseAttestationMode {
    /// Enterprise attestation is restricted to a list of RP IDs. Add your
    /// enterprises domain, e.g. "example.com", to the list below.
    VendorFacilitated = 0x01,
    /// All relying parties can request an enterprise attestation. The authenticator
    /// trusts the platform to filter requests.
    PlatformManaged = 0x02,
}

impl TryFrom<u64> for EnterpriseAttestationMode {
    type Error = Ctap2StatusCode;

    fn try_from(value: u64) -> CtapResult<Self> {
        match value {
            1 => Ok(EnterpriseAttestationMode::VendorFacilitated),
            2 => Ok(EnterpriseAttestationMode::PlatformManaged),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(IntoEnumIterator))]
pub enum CredentialManagementSubCommand {
    GetCredsMetadata = 0x01,
    EnumerateRpsBegin = 0x02,
    EnumerateRpsGetNextRp = 0x03,
    EnumerateCredentialsBegin = 0x04,
    EnumerateCredentialsGetNextCredential = 0x05,
    DeleteCredential = 0x06,
    UpdateUserInformation = 0x07,
}

impl From<CredentialManagementSubCommand> for cbor::Value {
    fn from(subcommand: CredentialManagementSubCommand) -> Self {
        (subcommand as u64).into()
    }
}

impl TryFrom<cbor::Value> for CredentialManagementSubCommand {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        let subcommand_int = extract_unsigned(cbor_value)?;
        match subcommand_int {
            0x01 => Ok(CredentialManagementSubCommand::GetCredsMetadata),
            0x02 => Ok(CredentialManagementSubCommand::EnumerateRpsBegin),
            0x03 => Ok(CredentialManagementSubCommand::EnumerateRpsGetNextRp),
            0x04 => Ok(CredentialManagementSubCommand::EnumerateCredentialsBegin),
            0x05 => Ok(CredentialManagementSubCommand::EnumerateCredentialsGetNextCredential),
            0x06 => Ok(CredentialManagementSubCommand::DeleteCredential),
            0x07 => Ok(CredentialManagementSubCommand::UpdateUserInformation),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_INVALID_SUBCOMMAND),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialManagementSubCommandParameters {
    pub rp_id_hash: Option<Vec<u8>>,
    pub credential_id: Option<PublicKeyCredentialDescriptor>,
    pub user: Option<PublicKeyCredentialUserEntity>,
}

impl TryFrom<cbor::Value> for CredentialManagementSubCommandParameters {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: cbor::Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                0x01 => rp_id_hash,
                0x02 => credential_id,
                0x03 => user,
            } = extract_map(cbor_value)?;
        }

        let rp_id_hash = rp_id_hash.map(extract_byte_string).transpose()?;
        let credential_id = credential_id
            .map(PublicKeyCredentialDescriptor::try_from)
            .transpose()?;
        let user = user
            .map(PublicKeyCredentialUserEntity::try_from)
            .transpose()?;
        Ok(Self {
            rp_id_hash,
            credential_id,
            user,
        })
    }
}

impl From<CredentialManagementSubCommandParameters> for cbor::Value {
    fn from(sub_command_params: CredentialManagementSubCommandParameters) -> Self {
        cbor_map_options! {
            0x01 => sub_command_params.rp_id_hash,
            0x02 => sub_command_params.credential_id,
            0x03 => sub_command_params.user,
        }
    }
}

fn ok_or_cbor_type<T>(value_option: Option<T>) -> CtapResult<T> {
    value_option.ok_or(Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
}

pub fn extract_unsigned(cbor_value: cbor::Value) -> CtapResult<u64> {
    ok_or_cbor_type(cbor_value.extract_unsigned())
}

/// Extracts an unsigned integer that must fit in a usize.
///
/// Values that are too large would be silently truncated by a cast on platforms
/// with a smaller pointer width, so they are rejected instead.
pub fn extract_usize(cbor_value: cbor::Value) -> CtapResult<usize> {
    usize::try_from(extract_unsigned(cbor_value)?)
        .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
}

pub fn extract_integer(cbor_value: cbor::Value) -> CtapResult<i64> {
    ok_or_cbor_type(cbor_value.extract_integer())
}

pub fn extract_byte_string(cbor_value: cbor::Value) -> CtapResult<Vec<u8>> {
    ok_or_cbor_type(cbor_value.extract_byte_string())
}

pub fn extract_text_string(cbor_value: cbor::Value) -> CtapResult<String> {
    ok_or_cbor_type(cbor_value.extract_text_string())
}

pub fn extract_array(cbor_value: cbor::Value) -> CtapResult<Vec<cbor::Value>> {
    ok_or_cbor_type(cbor_value.extract_array())
}

pub fn extract_map(
    cbor_value: cbor::Value,
) -> Result<Vec<(cbor::Value, cbor::Value)>, Ctap2StatusCode> {
    ok_or_cbor_type(cbor_value.extract_map())
}

pub fn extract_bool(cbor_value: cbor::Value) -> CtapResult<bool> {
    ok_or_cbor_type(cbor_value.extract_bool())
}

pub fn ok_or_missing<T>(value_option: Option<T>) -> CtapResult<T> {
    value_option.ok_or(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER)
}

#[cfg(test)]
mod test {
    use self::Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
    use super::*;
    use crate::api::crypto::ec_signing::EcSecretKey;
    #[cfg(feature = "ed25519")]
    use crate::api::crypto::ec_signing::EdSecretKey;
    use crate::api::private_key::PrivateKey;
    use crate::api::rng::Rng;
    #[cfg(feature = "ed25519")]
    use crate::env::Ed25519Sk;
    use crate::env::test::TestEnv;
    use crate::env::{EcdsaSk, Env};
    use cbor::{
        cbor_array, cbor_bool, cbor_bytes, cbor_bytes_lit, cbor_false, cbor_int, cbor_map,
        cbor_null, cbor_text, cbor_unsigned,
    };

    #[test]
    fn test_extract_unsigned() {
        assert_eq!(extract_unsigned(cbor_int!(123)), Ok(123));
        assert_eq!(
            extract_unsigned(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_unsigned_limits() {
        assert_eq!(extract_unsigned(cbor_unsigned!(u64::MAX)), Ok(u64::MAX));
        assert_eq!(
            extract_unsigned(cbor_unsigned!((i64::MAX as u64) + 1)),
            Ok((i64::MAX as u64) + 1)
        );
        assert_eq!(extract_unsigned(cbor_int!(i64::MAX)), Ok(i64::MAX as u64));
        assert_eq!(extract_unsigned(cbor_int!(123)), Ok(123));
        assert_eq!(extract_unsigned(cbor_int!(1)), Ok(1));
        assert_eq!(extract_unsigned(cbor_int!(0)), Ok(0));
        assert_eq!(
            extract_unsigned(cbor_int!(-1)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_int!(-123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_unsigned(cbor_int!(i64::MIN)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_usize() {
        assert_eq!(extract_usize(cbor_int!(123)), Ok(123));
        assert_eq!(extract_usize(cbor_int!(0)), Ok(0));
        // The largest value that fits a 32-bit usize is still accepted.
        assert_eq!(
            extract_usize(cbor_int!(u32::MAX as i64)),
            Ok(u32::MAX as usize)
        );
        assert_eq!(
            extract_usize(cbor_int!(-1)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_usize(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_usize(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_integer() {
        assert_eq!(extract_integer(cbor_int!(123)), Ok(123));
        assert_eq!(extract_integer(cbor_int!(-123)), Ok(-123));
        assert_eq!(
            extract_integer(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_integer_limits() {
        assert_eq!(
            extract_integer(cbor_unsigned!(u64::MAX)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_integer(cbor_unsigned!((i64::MAX as u64) + 1)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_integer(cbor_int!(i64::MAX)), Ok(i64::MAX));
        assert_eq!(extract_integer(cbor_int!(123)), Ok(123));
        assert_eq!(extract_integer(cbor_int!(1)), Ok(1));
        assert_eq!(extract_integer(cbor_int!(0)), Ok(0));
        assert_eq!(extract_integer(cbor_int!(-1)), Ok(-1));
        assert_eq!(extract_integer(cbor_int!(-123)), Ok(-123));
        assert_eq!(extract_integer(cbor_int!(i64::MIN)), Ok(i64::MIN));
    }

    #[test]
    fn test_extract_byte_string() {
        assert_eq!(
            extract_byte_string(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_byte_string(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_byte_string(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_byte_string(cbor_bytes_lit!(b"")), Ok(Vec::new()));
        assert_eq!(
            extract_byte_string(cbor_bytes_lit!(b"bar")),
            Ok(b"bar".to_vec())
        );
        assert_eq!(
            extract_byte_string(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_byte_string(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_text_string() {
        assert_eq!(
            extract_text_string(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_text_string(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_text_string(cbor_text!("")), Ok(String::new()));
        assert_eq!(
            extract_text_string(cbor_text!("foo")),
            Ok(String::from("foo"))
        );
        assert_eq!(
            extract_text_string(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_text_string(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_text_string(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_array() {
        assert_eq!(
            extract_array(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_array(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_array(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_array(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_array(cbor_array![]), Ok(Vec::new()));
        assert_eq!(
            extract_array(cbor_array![
                123,
                cbor_null!(),
                "foo",
                cbor_array![],
                cbor_map! {},
            ]),
            Ok(vec![
                cbor_int!(123),
                cbor_null!(),
                cbor_text!("foo"),
                cbor_array![],
                cbor_map! {},
            ])
        );
        assert_eq!(
            extract_array(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_extract_map() {
        assert_eq!(
            extract_map(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_map(cbor_bool!(true)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_map(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_map(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_map(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_map(cbor_map! {}), Ok(Vec::new()));
        assert_eq!(
            extract_map(cbor_map! {
                1 => cbor_false!(),
                b"bin" => -42,
                "foo" => b"bar",
            }),
            Ok(vec![
                (cbor_unsigned!(1), cbor_false!()),
                (cbor_bytes_lit!(b"bin"), cbor_int!(-42)),
                (cbor_text!("foo"), cbor_bytes_lit!(b"bar")),
            ])
        );
    }

    #[test]
    fn test_extract_bool() {
        assert_eq!(
            extract_bool(cbor_int!(123)),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(extract_bool(cbor_bool!(true)), Ok(true));
        assert_eq!(extract_bool(cbor_bool!(false)), Ok(false));
        assert_eq!(
            extract_bool(cbor_text!("foo")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_bool(cbor_bytes_lit!(b"bar")),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_bool(cbor_array![]),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
        assert_eq!(
            extract_bool(cbor_map! {}),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_from_public_key_credential_rp_entity() {
        let cbor_rp_entity = cbor_map! {
            "id" => "example.com",
            "icon" => "example.com/icon.png",
            "name" => "Example",
        };
        let rp_entity = PublicKeyCredentialRpEntity::try_from(cbor_rp_entity);
        let expected_rp_entity = PublicKeyCredentialRpEntity {
            rp_id: "example.com".to_string(),
            rp_name: Some("Example".to_string()),
            rp_icon: Some("example.com/icon.png".to_string()),
        };
        assert_eq!(rp_entity, Ok(expected_rp_entity));
    }

    #[test]
    fn test_from_into_public_key_credential_user_entity() {
        let cbor_user_entity = cbor_map! {
            "id" => vec![0x1D, 0x1D, 0x1D, 0x1D],
            "icon" => "example.com/foo/icon.png",
            "name" => "foo",
            "displayName" => "bar",
        };
        let user_entity = PublicKeyCredentialUserEntity::try_from(cbor_user_entity.clone());
        let expected_user_entity = PublicKeyCredentialUserEntity {
            user_id: vec![0x1D, 0x1D, 0x1D, 0x1D],
            user_name: Some("foo".to_string()),
            user_display_name: Some("bar".to_string()),
            user_icon: Some("example.com/foo/icon.png".to_string()),
        };
        assert_eq!(user_entity, Ok(expected_user_entity));
        let created_cbor: cbor::Value = user_entity.unwrap().into();
        assert_eq!(created_cbor, cbor_user_entity);
    }

    #[test]
    fn test_from_into_public_key_credential_type() {
        let cbor_credential_type: cbor::Value = cbor_text!("public-key");
        let credential_type = PublicKeyCredentialType::try_from(cbor_credential_type.clone());
        let expected_credential_type = PublicKeyCredentialType::PublicKey;
        assert_eq!(credential_type, Ok(expected_credential_type));
        let created_cbor: cbor::Value = credential_type.unwrap().into();
        assert_eq!(created_cbor, cbor_credential_type);

        let cbor_unknown_type: cbor::Value = cbor_text!("unknown-type");
        let unknown_type = PublicKeyCredentialType::try_from(cbor_unknown_type);
        let expected_unknown_type = PublicKeyCredentialType::Unknown;
        assert_eq!(unknown_type, Ok(expected_unknown_type));
    }

    #[test]
    fn test_from_into_signature_algorithm_int() {
        let alg_int = SignatureAlgorithm::Es256 as i64;
        let signature_algorithm = SignatureAlgorithm::from(alg_int);
        assert_eq!(signature_algorithm, SignatureAlgorithm::Es256);

        #[cfg(feature = "ed25519")]
        {
            let alg_int = SignatureAlgorithm::Eddsa as i64;
            let signature_algorithm = SignatureAlgorithm::from(alg_int);
            assert_eq!(signature_algorithm, SignatureAlgorithm::Eddsa);
        }

        let unknown_alg_int = -1;
        let unknown_algorithm = SignatureAlgorithm::from(unknown_alg_int);
        assert_eq!(unknown_algorithm, SignatureAlgorithm::Unknown);
    }

    #[test]
    fn test_from_into_signature_algorithm() {
        let cbor_signature_algorithm: cbor::Value = cbor_int!(ES256_ALGORITHM);
        let signature_algorithm = SignatureAlgorithm::try_from(cbor_signature_algorithm.clone());
        let expected_signature_algorithm = SignatureAlgorithm::Es256;
        assert_eq!(signature_algorithm, Ok(expected_signature_algorithm));
        let created_cbor: cbor::Value = signature_algorithm.unwrap().into();
        assert_eq!(created_cbor, cbor_signature_algorithm);

        #[cfg(feature = "ed25519")]
        {
            let cbor_signature_algorithm: cbor::Value = cbor_int!(EDDSA_ALGORITHM);
            let signature_algorithm =
                SignatureAlgorithm::try_from(cbor_signature_algorithm.clone());
            let expected_signature_algorithm = SignatureAlgorithm::Eddsa;
            assert_eq!(signature_algorithm, Ok(expected_signature_algorithm));
            let created_cbor: cbor::Value = signature_algorithm.unwrap().into();
            assert_eq!(created_cbor, cbor_signature_algorithm);
        }

        let cbor_unknown_algorithm: cbor::Value = cbor_int!(-1);
        let unknown_algorithm = SignatureAlgorithm::try_from(cbor_unknown_algorithm);
        let expected_unknown_algorithm = SignatureAlgorithm::Unknown;
        assert_eq!(unknown_algorithm, Ok(expected_unknown_algorithm));
    }

    #[test]
    fn test_cred_protection_policy_order() {
        assert!(
            CredentialProtectionPolicy::UserVerificationOptional
                < CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList
        );
        assert!(
            CredentialProtectionPolicy::UserVerificationOptional
                < CredentialProtectionPolicy::UserVerificationRequired
        );
        assert!(
            CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList
                < CredentialProtectionPolicy::UserVerificationRequired
        );
    }

    #[test]
    fn test_from_into_cred_protection_policy() {
        let cbor_policy: cbor::Value = CredentialProtectionPolicy::UserVerificationOptional.into();
        let policy = CredentialProtectionPolicy::try_from(cbor_policy.clone());
        let expected_policy = CredentialProtectionPolicy::UserVerificationOptional;
        assert_eq!(policy, Ok(expected_policy));
        let created_cbor: cbor::Value = policy.unwrap().into();
        assert_eq!(created_cbor, cbor_policy);

        let cbor_policy_error: cbor::Value = cbor_int!(-1);
        let policy_error = CredentialProtectionPolicy::try_from(cbor_policy_error);
        let expected_error = Err(Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
        assert_eq!(policy_error, expected_error);

        for policy in CredentialProtectionPolicy::into_enum_iter() {
            let created_cbor: cbor::Value = policy.into();
            let reconstructed = CredentialProtectionPolicy::try_from(created_cbor).unwrap();
            assert_eq!(policy, reconstructed);
        }
    }

    #[test]
    fn test_from_into_authenticator_transport() {
        let cbor_authenticator_transport: cbor::Value = cbor_text!("usb");
        let authenticator_transport =
            AuthenticatorTransport::try_from(cbor_authenticator_transport.clone());
        let expected_authenticator_transport = AuthenticatorTransport::Usb;
        assert_eq!(
            authenticator_transport,
            Ok(expected_authenticator_transport)
        );
        let created_cbor: cbor::Value = authenticator_transport.unwrap().into();
        assert_eq!(created_cbor, cbor_authenticator_transport);

        for transport in AuthenticatorTransport::into_enum_iter() {
            let created_cbor: cbor::Value = transport.clone().into();
            let reconstructed = AuthenticatorTransport::try_from(created_cbor).unwrap();
            assert_eq!(transport, reconstructed);
        }
    }

    fn test_from_into_public_key_credential_parameter(
        alg_int: i64,
        signature_algorithm: SignatureAlgorithm,
    ) {
        let cbor_credential_parameter = cbor_map! {
            "alg" => alg_int,
            "type" => "public-key",
        };
        let credential_parameter =
            PublicKeyCredentialParameter::try_from(cbor_credential_parameter.clone());
        let expected_credential_parameter = PublicKeyCredentialParameter {
            cred_type: PublicKeyCredentialType::PublicKey,
            alg: signature_algorithm,
        };
        assert_eq!(credential_parameter, Ok(expected_credential_parameter));
        let created_cbor: cbor::Value = credential_parameter.unwrap().into();
        assert_eq!(created_cbor, cbor_credential_parameter);
    }

    #[test]
    fn test_from_into_ecdsa_public_key_credential_parameter() {
        test_from_into_public_key_credential_parameter(ES256_ALGORITHM, SignatureAlgorithm::Es256);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_from_into_ed25519_public_key_credential_parameter() {
        test_from_into_public_key_credential_parameter(EDDSA_ALGORITHM, SignatureAlgorithm::Eddsa);
    }

    #[test]
    fn test_from_into_public_key_credential_descriptor() {
        let cbor_credential_descriptor = cbor_map! {
            "id" => vec![0x2D, 0x2D, 0x2D, 0x2D],
            "type" => "public-key",
            "transports" => cbor_array!["usb"],
        };
        let credential_descriptor =
            PublicKeyCredentialDescriptor::try_from(cbor_credential_descriptor.clone());
        let expected_credential_descriptor = PublicKeyCredentialDescriptor {
            key_type: PublicKeyCredentialType::PublicKey,
            key_id: vec![0x2D, 0x2D, 0x2D, 0x2D],
            transports: Some(vec![AuthenticatorTransport::Usb]),
        };
        assert_eq!(credential_descriptor, Ok(expected_credential_descriptor));
        let created_cbor: cbor::Value = credential_descriptor.unwrap().into();
        assert_eq!(created_cbor, cbor_credential_descriptor);

        let cbor_unknown_transport_descriptor = cbor_map! {
            "id" => vec![0x2D, 0x2D, 0x2D, 0x2D],
            "type" => "public-key",
            "transports" => cbor_array!["usb", "hybrid", "unknown-transport"],
        };
        assert_eq!(
            PublicKeyCredentialDescriptor::try_from(cbor_unknown_transport_descriptor),
            Ok(PublicKeyCredentialDescriptor {
                key_type: PublicKeyCredentialType::PublicKey,
                key_id: vec![0x2D, 0x2D, 0x2D, 0x2D],
                transports: Some(vec![
                    AuthenticatorTransport::Usb,
                    AuthenticatorTransport::Hybrid,
                ]),
            })
        );

        let cbor_invalid_transport_descriptor = cbor_map! {
            "id" => vec![0x2D, 0x2D, 0x2D, 0x2D],
            "type" => "public-key",
            "transports" => cbor_array![123],
        };
        assert_eq!(
            PublicKeyCredentialDescriptor::try_from(cbor_invalid_transport_descriptor),
            Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
        );
    }

    #[test]
    fn test_from_make_credential_extensions() {
        let cbor_extensions = cbor_map! {
            "credBlob" => vec![0xCB],
            "mtc-debug" => true,
            "credProtect" => CredentialProtectionPolicy::UserVerificationRequired,
            "hmac-secret" => true,
            "largeBlobKey" => true,
            "minPinLength" => true,
        };
        let extensions = MakeCredentialExtensions::try_from(cbor_extensions);
        let expected_extensions = MakeCredentialExtensions {
            hmac_secret: true,
            hmac_secret_mc: None,
            cred_protect: Some(CredentialProtectionPolicy::UserVerificationRequired),
            min_pin_length: true,
            cred_blob: Some(vec![0xCB]),
            large_blob_key: Some(true),
            third_party_payment: false,
            mtc_debug: true,
            preview_sign: None,
            preview_sign_7: None,
        };
        assert_eq!(extensions, Ok(expected_extensions));
    }

    #[test]
    fn test_from_make_credential_extensions_hmac_secret_mc() {
        let cose_key = CoseKey::example_ecdh_pubkey();
        let hmac_secret_mc_cbor = cbor_map! {
            1 => cbor::Value::from(cose_key.clone()),
            2 => vec![0x02; 32],
            3 => vec![0x03; 16],
            4 => 2,
        };
        let cbor_extensions = cbor_map! {
            "hmac-secret" => true,
            "hmac-secret-mc" => hmac_secret_mc_cbor.clone(),
        };
        let extensions = MakeCredentialExtensions::try_from(cbor_extensions);
        let expected_input = GetAssertionHmacSecretInput {
            key_agreement: cose_key,
            salt_enc: vec![0x02; 32],
            salt_auth: vec![0x03; 16],
            pin_uv_auth_protocol: PinUvAuthProtocol::V2,
        };
        let expected_extensions = MakeCredentialExtensions {
            hmac_secret: true,
            hmac_secret_mc: Some(expected_input),
            ..Default::default()
        };
        assert_eq!(extensions, Ok(expected_extensions));

        // CTAP 2.3 requires "hmac-secret": true when "hmac-secret-mc" is present.
        let cbor_missing_hmac_secret = cbor_map! {
            "hmac-secret-mc" => hmac_secret_mc_cbor.clone(),
        };
        assert_eq!(
            MakeCredentialExtensions::try_from(cbor_missing_hmac_secret),
            Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER)
        );
        let cbor_false_hmac_secret = cbor_map! {
            "hmac-secret" => false,
            "hmac-secret-mc" => hmac_secret_mc_cbor,
        };
        assert_eq!(
            MakeCredentialExtensions::try_from(cbor_false_hmac_secret),
            Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER)
        );
    }

    #[test]
    fn test_from_get_assertion_extensions_default_protocol() {
        let cose_key = CoseKey::example_ecdh_pubkey();
        let cbor_extensions = cbor_map! {
            "credBlob" => true,
            "hmac-secret" => cbor_map! {
                1 => cbor::Value::from(cose_key.clone()),
                2 => vec![0x02; 32],
                3 => vec![0x03; 16],
            },
            "largeBlobKey" => true,
        };
        let extensions = GetAssertionExtensions::try_from(cbor_extensions);
        let expected_input = GetAssertionHmacSecretInput {
            key_agreement: cose_key,
            salt_enc: vec![0x02; 32],
            salt_auth: vec![0x03; 16],
            pin_uv_auth_protocol: PinUvAuthProtocol::V1,
        };
        let expected_extensions = GetAssertionExtensions {
            hmac_secret: Some(expected_input),
            cred_blob: true,
            large_blob_key: Some(true),
            third_party_payment: false,
            preview_sign: None,
            preview_sign_7: None,
        };
        assert_eq!(extensions, Ok(expected_extensions));
    }

    #[test]
    fn test_from_get_assertion_extensions_with_protocol() {
        let cose_key = CoseKey::example_ecdh_pubkey();
        let cbor_extensions = cbor_map! {
            "credBlob" => true,
            "hmac-secret" => cbor_map! {
                1 => cbor::Value::from(cose_key.clone()),
                2 => vec![0x02; 32],
                3 => vec![0x03; 16],
                4 => 2,
            },
            "largeBlobKey" => true,
        };
        let extensions = GetAssertionExtensions::try_from(cbor_extensions);
        let expected_input = GetAssertionHmacSecretInput {
            key_agreement: cose_key,
            salt_enc: vec![0x02; 32],
            salt_auth: vec![0x03; 16],
            pin_uv_auth_protocol: PinUvAuthProtocol::V2,
        };
        let expected_extensions = GetAssertionExtensions {
            hmac_secret: Some(expected_input),
            cred_blob: true,
            large_blob_key: Some(true),
            third_party_payment: false,
            preview_sign: None,
            preview_sign_7: None,
        };
        assert_eq!(extensions, Ok(expected_extensions));
        // TODO more tests, check default
    }

    #[test]
    fn test_from_make_credential_options() {
        let cbor_make_options = cbor_map! {
            "rk" => true,
            "uv" => false,
        };
        let make_options = MakeCredentialOptions::try_from(cbor_make_options);
        let expected_make_options = MakeCredentialOptions {
            rk: true,
            uv: false,
        };
        assert_eq!(make_options, Ok(expected_make_options));
    }

    #[test]
    fn test_from_get_assertion_options() {
        let cbor_get_assertion = cbor_map! {
            "up" => true,
            "uv" => false,
        };
        let get_assertion = GetAssertionOptions::try_from(cbor_get_assertion);
        let expected_get_assertion = GetAssertionOptions {
            up: true,
            uv: false,
        };
        assert_eq!(get_assertion, Ok(expected_get_assertion));
    }

    #[test]
    fn test_into_packed_attestation_statement() {
        let certificate = cbor_bytes![vec![0x5C, 0x5C, 0x5C, 0x5C]];
        let cbor_packed_attestation_statement = cbor_map! {
            "alg" => 1,
            "sig" => vec![0x55, 0x55, 0x55, 0x55],
            "x5c" => cbor_array![certificate],
            "ecdaaKeyId" => vec![0xEC, 0xDA, 0x1D],
        };
        let packed_attestation_statement = PackedAttestationStatement {
            alg: 1,
            sig: vec![0x55, 0x55, 0x55, 0x55],
            x5c: Some(vec![vec![0x5C, 0x5C, 0x5C, 0x5C]]),
            ecdaa_key_id: Some(vec![0xEC, 0xDA, 0x1D]),
            pub_key: None,
            mtc_cert: None,
            tpm: None,
        };
        let created_cbor: cbor::Value = packed_attestation_statement.into();
        assert_eq!(created_cbor, cbor_packed_attestation_statement);
    }

    #[test]
    fn test_from_into_cose_key_cbor_double_coordinates() {
        for algorithm in &[CoseKey::ECDH_ALGORITHM, ES256_ALGORITHM] {
            let cbor_value = cbor_map! {
                1 => CoseKey::EC2_KEY_TYPE,
                3 => algorithm,
                -1 => CoseKey::P_256_CURVE,
                -2 => [0u8; 32],
                -3 => [0u8; 32],
            };
            let cose_key = CoseKey::try_from(cbor_value.clone()).unwrap();
            let created_cbor_value = cbor::Value::from(cose_key);
            assert_eq!(created_cbor_value, cbor_value);
        }
    }

    #[test]
    fn test_cose_key_from_incorrect_cbor() {
        let cbor_value = cbor_map! {
            1 => CoseKey::OKP_KEY_TYPE,
            3 => ES256_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(
            cose_key,
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );

        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => EDDSA_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(
            cose_key,
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );

        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::ED25519_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(
            cose_key,
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );

        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => ES256_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 33],
            -3 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(cose_key, Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER));

        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone());
        assert_eq!(cose_key, Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER));
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_from_into_cose_key_cbor_ed25519() {
        let cbor_value = cbor_map! {
            1 => CoseKey::OKP_KEY_TYPE,
            3 => EDDSA_ALGORITHM,
            -1 => CoseKey::ED25519_CURVE,
            -2 => [0u8; 32],
        };
        let cose_key = CoseKey::try_from(cbor_value.clone()).unwrap();
        let created_cbor_value = cbor::Value::from(cose_key);
        assert_eq!(created_cbor_value, cbor_value);
    }

    #[test]
    fn test_cose_key_unknown_algorithm() {
        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            // unknown algorithm
            3 => 0,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );
    }

    #[test]
    fn test_cose_key_unknown_type() {
        let cbor_value = cbor_map! {
            // unknown type
            1 => 0,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );
    }

    #[test]
    fn test_cose_key_unknown_curve() {
        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            // unknown curve
            -1 => 0,
            -2 => [0u8; 32],
            -3 => [0u8; 32],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        );
    }

    #[test]
    fn test_cose_key_wrong_length_x() {
        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            // wrong length
            -2 => [0u8; 31],
            -3 => [0u8; 32],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn test_cose_key_wrong_length_y() {
        let cbor_value = cbor_map! {
            1 => CoseKey::EC2_KEY_TYPE,
            3 => CoseKey::ECDH_ALGORITHM,
            -1 => CoseKey::P_256_CURVE,
            -2 => [0u8; 32],
            // wrong length
            -3 => [0u8; 33],
        };
        assert_eq!(
            CoseKey::try_from(cbor_value),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn test_from_into_cose_key_ecdh() {
        let cose_key = CoseKey::example_ecdh_pubkey();
        let created_pk = cose_key
            .clone()
            .try_into_ecdh_public_key::<TestEnv>()
            .unwrap();
        let new_cose_key = CoseKey::from_ecdh_public_key::<TestEnv>(created_pk);
        assert_eq!(cose_key, new_cose_key);
    }

    #[test]
    fn test_from_cose_key_ecdsa() {
        let mut env = TestEnv::default();
        let ecdsa_sk = EcdsaSk::<TestEnv>::random(env.rng());
        let ecdsa_pk = ecdsa_sk.public_key();
        let mut x_bytes = [0u8; EC_FIELD_SIZE];
        let mut y_bytes = [0u8; EC_FIELD_SIZE];
        ecdsa_pk.to_coordinates(&mut x_bytes, &mut y_bytes);
        let cose_key = CoseKey::from_ecdsa_public_key::<TestEnv>(ecdsa_pk);
        assert_eq!(cose_key.x_bytes, x_bytes);
        assert_eq!(cose_key.y_bytes, Some(y_bytes.to_vec()));
        assert_eq!(cose_key.algorithm, ES256_ALGORITHM);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_from_cose_key_ed25519() {
        let mut env = TestEnv::default();
        let ed25519_sk = Ed25519Sk::<TestEnv>::random(env.rng());
        let ed25519_pk = ed25519_sk.public_key();
        let mut x_bytes = [0u8; EC_FIELD_SIZE];
        ed25519_pk.to_slice(&mut x_bytes);
        let cose_key = CoseKey::from_ed25519_public_key::<TestEnv>(ed25519_pk);
        assert_eq!(cose_key.x_bytes, x_bytes);
        assert_eq!(cose_key.y_bytes, None);
        assert_eq!(cose_key.algorithm, EDDSA_ALGORITHM);
    }

    #[test]
    #[cfg(feature = "es384")]
    fn test_from_cose_key_es384() {
        use crate::api::crypto::es384::Es384SecretKey;
        let mut env = TestEnv::default();
        let sk = Es384SecretKey::random(env.rng());
        let (x, y) = sk.public_key_coordinates();
        let cose_key = CoseKey::from_es384_public_key(x, y);
        assert_eq!(cose_key.x_bytes, x);
        assert_eq!(cose_key.y_bytes, Some(y.to_vec()));
        assert_eq!(cose_key.algorithm, ES384_ALGORITHM);
        let cbor_val = cbor::Value::from(cose_key.clone());
        assert_eq!(CoseKey::try_from(cbor_val), Ok(cose_key));
    }

    #[test]
    #[cfg(feature = "es512")]
    fn test_from_cose_key_es512() {
        use crate::api::crypto::es512::Es512SecretKey;
        let mut env = TestEnv::default();
        let sk = Es512SecretKey::random(env.rng());
        let (x, y) = sk.public_key_coordinates();
        let cose_key = CoseKey::from_es512_public_key(x, y);
        assert_eq!(cose_key.x_bytes, x);
        assert_eq!(cose_key.y_bytes, Some(y.to_vec()));
        assert_eq!(cose_key.algorithm, ES512_ALGORITHM);
        let cbor_val = cbor::Value::from(cose_key.clone());
        assert_eq!(CoseKey::try_from(cbor_val), Ok(cose_key));
    }

    #[test]
    #[cfg(feature = "es256k")]
    fn test_from_cose_key_es256k() {
        use crate::api::crypto::es256k::Es256kSecretKey;
        let mut env = TestEnv::default();
        let sk = Es256kSecretKey::random(env.rng());
        let (x, y) = sk.public_key_coordinates();
        let cose_key = CoseKey::from_es256k_public_key(x, y);
        assert_eq!(cose_key.x_bytes, x);
        assert_eq!(cose_key.y_bytes, Some(y.to_vec()));
        assert_eq!(cose_key.algorithm, ES256K_ALGORITHM);
        let cbor_val = cbor::Value::from(cose_key.clone());
        assert_eq!(CoseKey::try_from(cbor_val), Ok(cose_key));
    }

    #[test]
    #[cfg(feature = "brainpool")]
    fn test_from_cose_key_brainpool() {
        use crate::api::crypto::brainpool::{Esb384SecretKey, Esb512SecretKey};
        let mut env = TestEnv::default();

        let sk384 = Esb384SecretKey::random(env.rng());
        let (x384, y384) = sk384.public_key_coordinates();
        let cose384 = CoseKey::from_esb384_public_key(x384, y384);
        assert_eq!(cose384.x_bytes, x384);
        assert_eq!(cose384.y_bytes, Some(y384.to_vec()));
        assert_eq!(cose384.algorithm, ESB384_ALGORITHM);
        assert_eq!(cose384.curve, CoseKey::BRAINPOOL_P384R1_CURVE);
        let cbor384 = cbor::Value::from(cose384.clone());
        assert_eq!(CoseKey::try_from(cbor384), Ok(cose384));

        let sk512 = Esb512SecretKey::random(env.rng());
        let (x512, y512) = sk512.public_key_coordinates();
        let cose512 = CoseKey::from_esb512_public_key(x512, y512);
        assert_eq!(cose512.x_bytes, x512);
        assert_eq!(cose512.y_bytes, Some(y512.to_vec()));
        assert_eq!(cose512.algorithm, ESB512_ALGORITHM);
        assert_eq!(cose512.curve, CoseKey::BRAINPOOL_P512R1_CURVE);
        let cbor512 = cbor::Value::from(cose512.clone());
        assert_eq!(CoseKey::try_from(cbor512), Ok(cose512));
    }

    #[test]
    #[cfg(feature = "ed448")]
    fn test_from_cose_key_ed448() {
        use crate::api::crypto::ed448::Ed448SecretKey;
        let mut env = TestEnv::default();
        let sk = Ed448SecretKey::random(env.rng());
        let pk = sk.public_key_bytes();
        let cose_key = CoseKey::from_ed448_public_key(pk);
        assert_eq!(cose_key.x_bytes, pk);
        assert_eq!(cose_key.y_bytes, None);
        assert_eq!(cose_key.algorithm, ED448_ALGORITHM);
        let cbor_val = cbor::Value::from(cose_key.clone());
        assert_eq!(CoseKey::try_from(cbor_val), Ok(cose_key));
    }

    #[test]
    #[cfg(feature = "rs256")]
    fn test_from_cose_key_rs256() {
        use crate::api::crypto::rs256::Rs256SecretKey;
        let mut env = TestEnv::default();
        let sk = Rs256SecretKey::random(env.rng());
        let (n, e) = sk.public_key();
        let cose_key = CoseKey::from_rs256_public_key(n.to_vec(), e.to_vec());
        assert_eq!(cose_key.algorithm, RS256_ALGORITHM);
        assert_eq!(cose_key.key_type, CoseKey::RSA_KEY_TYPE);
        let cbor_val = cbor::Value::from(cose_key.clone());
        assert_eq!(CoseKey::try_from(cbor_val), Ok(cose_key));
    }

    #[test]
    fn test_from_pin_uv_auth_protocol() {
        let cbor_protocol: cbor::Value = cbor_int!(0x01);
        assert_eq!(
            PinUvAuthProtocol::try_from(cbor_protocol),
            Ok(PinUvAuthProtocol::V1)
        );
        let cbor_protocol: cbor::Value = cbor_int!(0x02);
        assert_eq!(
            PinUvAuthProtocol::try_from(cbor_protocol),
            Ok(PinUvAuthProtocol::V2)
        );
        let cbor_protocol: cbor::Value = cbor_int!(0x03);
        assert_eq!(
            PinUvAuthProtocol::try_from(cbor_protocol),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn test_from_into_client_pin_sub_command() {
        let cbor_sub_command: cbor::Value = cbor_int!(0x01);
        let sub_command = ClientPinSubCommand::try_from(cbor_sub_command.clone());
        let expected_sub_command = ClientPinSubCommand::GetPinRetries;
        assert_eq!(sub_command, Ok(expected_sub_command));
        let created_cbor: cbor::Value = sub_command.unwrap().into();
        assert_eq!(created_cbor, cbor_sub_command);

        for command in ClientPinSubCommand::into_enum_iter() {
            let created_cbor: cbor::Value = command.clone().into();
            let reconstructed = ClientPinSubCommand::try_from(created_cbor).unwrap();
            assert_eq!(command, reconstructed);
        }
    }

    #[test]
    fn test_from_into_config_sub_command() {
        let cbor_sub_command: cbor::Value = cbor_int!(0x01);
        let sub_command = ConfigSubCommand::try_from(cbor_sub_command.clone());
        let expected_sub_command = ConfigSubCommand::EnableEnterpriseAttestation;
        assert_eq!(sub_command, Ok(expected_sub_command));
        let created_cbor: cbor::Value = sub_command.unwrap().into();
        assert_eq!(created_cbor, cbor_sub_command);

        for command in ConfigSubCommand::into_enum_iter() {
            let created_cbor: cbor::Value = command.into();
            let reconstructed = ConfigSubCommand::try_from(created_cbor).unwrap();
            assert_eq!(command, reconstructed);
        }
    }

    #[test]
    fn test_from_set_min_pin_length_params() {
        let params = SetMinPinLengthParams {
            new_min_pin_length: Some(6),
            min_pin_length_rp_ids: Some(vec!["example.com".to_string()]),
            force_change_pin: Some(true),
        };
        let cbor_params = cbor_map! {
            0x01 => 6,
            0x02 => cbor_array!("example.com".to_string()),
            0x03 => true,
        };
        assert_eq!(cbor::Value::from(params.clone()), cbor_params);
        let reconstructed_params = SetMinPinLengthParams::try_from(cbor_params);
        assert_eq!(reconstructed_params, Ok(params));
    }

    #[test]
    fn test_from_set_min_pin_length_params_empty_rp_id() {
        let cbor_params = cbor_map! {
            0x01 => 6,
            0x02 => cbor_array!(""),
            0x03 => true,
        };
        assert_eq!(
            SetMinPinLengthParams::try_from(cbor_params),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER),
        );
    }

    #[test]
    fn test_from_set_min_pin_length_params_rp_id_too_long() {
        let cbor_params = cbor_map! {
            0x01 => 6,
            0x02 => cbor_array!("r".repeat(MAX_RP_ID_LENGTH + 1)),
            0x03 => true,
        };
        assert_eq!(
            SetMinPinLengthParams::try_from(cbor_params),
            Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER),
        );
    }

    #[test]
    fn test_from_set_min_pin_length_params_longest_rp_id() {
        let params = SetMinPinLengthParams {
            new_min_pin_length: Some(6),
            min_pin_length_rp_ids: Some(vec!["r".repeat(MAX_RP_ID_LENGTH)]),
            force_change_pin: None,
        };
        let cbor_params = cbor_map! {
            0x01 => 6,
            0x02 => cbor_array!("r".repeat(MAX_RP_ID_LENGTH)),
        };
        assert_eq!(SetMinPinLengthParams::try_from(cbor_params), Ok(params));
    }

    #[test]
    fn test_from_config_sub_command_params() {
        let set_min_pin_length_params = SetMinPinLengthParams {
            new_min_pin_length: Some(6),
            min_pin_length_rp_ids: Some(vec!["example.com".to_string()]),
            force_change_pin: Some(true),
        };
        let config_sub_command_params =
            ConfigSubCommandParams::SetMinPinLength(set_min_pin_length_params);
        let cbor_params = cbor_map! {
            0x01 => 6,
            0x02 => cbor_array!("example.com".to_string()),
            0x03 => true,
        };
        assert_eq!(cbor::Value::from(config_sub_command_params), cbor_params);
    }

    #[test]
    fn test_from_enterprise_attestation_mode() {
        assert_eq!(
            EnterpriseAttestationMode::try_from(0),
            Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION),
        );
        assert_eq!(
            EnterpriseAttestationMode::try_from(1),
            Ok(EnterpriseAttestationMode::VendorFacilitated),
        );
        assert_eq!(
            EnterpriseAttestationMode::try_from(2),
            Ok(EnterpriseAttestationMode::PlatformManaged),
        );
        assert_eq!(
            EnterpriseAttestationMode::try_from(3),
            Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION),
        );
    }

    #[test]
    fn test_from_into_cred_management_sub_command() {
        let cbor_sub_command: cbor::Value = cbor_int!(0x01);
        let sub_command = CredentialManagementSubCommand::try_from(cbor_sub_command.clone());
        let expected_sub_command = CredentialManagementSubCommand::GetCredsMetadata;
        assert_eq!(sub_command, Ok(expected_sub_command));
        let created_cbor: cbor::Value = sub_command.unwrap().into();
        assert_eq!(created_cbor, cbor_sub_command);

        for command in CredentialManagementSubCommand::into_enum_iter() {
            let created_cbor: cbor::Value = command.into();
            let reconstructed = CredentialManagementSubCommand::try_from(created_cbor).unwrap();
            assert_eq!(command, reconstructed);
        }
    }

    #[test]
    fn test_from_into_cred_management_sub_command_params() {
        let credential_id = PublicKeyCredentialDescriptor {
            key_type: PublicKeyCredentialType::PublicKey,
            key_id: vec![0x2D, 0x2D, 0x2D, 0x2D],
            transports: Some(vec![AuthenticatorTransport::Usb]),
        };
        let user_entity = PublicKeyCredentialUserEntity {
            user_id: vec![0x1D, 0x1D, 0x1D, 0x1D],
            user_name: Some("foo".to_string()),
            user_display_name: Some("bar".to_string()),
            user_icon: Some("example.com/foo/icon.png".to_string()),
        };
        let cbor_sub_command_params = cbor_map! {
            0x01 => vec![0x1D; 32],
            0x02 => credential_id.clone(),
            0x03 => user_entity.clone(),
        };
        let sub_command_params =
            CredentialManagementSubCommandParameters::try_from(cbor_sub_command_params.clone());
        let expected_sub_command_params = CredentialManagementSubCommandParameters {
            rp_id_hash: Some(vec![0x1D; 32]),
            credential_id: Some(credential_id),
            user: Some(user_entity),
        };
        assert_eq!(sub_command_params, Ok(expected_sub_command_params));
        let created_cbor: cbor::Value = sub_command_params.unwrap().into();
        assert_eq!(created_cbor, cbor_sub_command_params);
    }

    #[test]
    fn test_credential_source_cbor_round_trip() {
        let mut env = TestEnv::default();
        let private_key = PrivateKey::new_ecdsa(&mut env);
        let credential = PublicKeyCredentialSource {
            key_type: PublicKeyCredentialType::PublicKey,
            credential_id: env.rng().gen_uniform_u8x32().to_vec(),
            wrapped_private_key: private_key.to_cbor(),
            rp_id: "example.com".to_string(),
            user_handle: b"foo".to_vec(),
            user_display_name: None,
            cred_protect_policy: None,
            creation_order: 0,
            user_name: None,
            user_icon: None,
            cred_blob: None,
            large_blob_key: None,
            third_party_payment: false,
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            user_display_name: Some("Display Name".to_string()),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            cred_protect_policy: Some(CredentialProtectionPolicy::UserVerificationOptional),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            user_name: Some("name".to_string()),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            user_icon: Some("icon".to_string()),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            cred_blob: Some(vec![0xCB]),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            large_blob_key: Some(vec![0x1B]),
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential.clone())
        );

        let credential = PublicKeyCredentialSource {
            third_party_payment: true,
            ..credential
        };
        assert_eq!(
            PublicKeyCredentialSource::try_from(cbor::Value::from(credential.clone())),
            Ok(credential)
        );
    }

    #[test]
    fn test_credential_source_invalid_cbor() {
        assert!(PublicKeyCredentialSource::try_from(cbor_false!()).is_err());
        assert!(PublicKeyCredentialSource::try_from(cbor_array!(false)).is_err());
        assert!(PublicKeyCredentialSource::try_from(cbor_array!(b"foo".to_vec())).is_err());
    }
}
