// Copyright 2022-2023 Google LLC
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

use crate::api::clock::Clock;
use crate::api::connection::HidConnection;
use crate::api::crypto::Crypto;
use crate::api::crypto::ec_signing::Ecdsa;
#[cfg(feature = "ed25519")]
use crate::api::crypto::ec_signing::Ed25519;
use crate::api::crypto::ecdh::Ecdh;
use crate::api::customization::Customization;
#[cfg(feature = "fingerprint")]
use crate::api::fingerprint::Fingerprint;
use crate::api::key_store::KeyStore;
use crate::api::persist::Persist;
use crate::api::rng::Rng;
use crate::api::user_presence::UserPresence;
use crate::ctap::Channel;
use alloc::vec::Vec;

#[cfg(feature = "std")]
pub mod test;

pub type AesKey<E> = <<E as Env>::Crypto as Crypto>::Aes256;
pub type EcdhSk<E> = <<<E as Env>::Crypto as Crypto>::Ecdh as Ecdh>::SecretKey;
pub type EcdhPk<E> = <<<E as Env>::Crypto as Crypto>::Ecdh as Ecdh>::PublicKey;
pub type EcdsaSk<E> = <<<E as Env>::Crypto as Crypto>::Ecdsa as Ecdsa>::SecretKey;
pub type EcdsaPk<E> = <<<E as Env>::Crypto as Crypto>::Ecdsa as Ecdsa>::PublicKey;
pub type EcdsaSignature<E> = <<<E as Env>::Crypto as Crypto>::Ecdsa as Ecdsa>::Signature;
#[cfg(feature = "ed25519")]
pub type Ed25519Sk<E> = <<<E as Env>::Crypto as Crypto>::Ed25519 as Ed25519>::SecretKey;
#[cfg(feature = "ed25519")]
pub type Ed25519Pk<E> = <<<E as Env>::Crypto as Crypto>::Ed25519 as Ed25519>::PublicKey;
#[cfg(feature = "ed25519")]
pub type Ed25519Signature<E> = <<<E as Env>::Crypto as Crypto>::Ed25519 as Ed25519>::Signature;
pub type Sha<E> = <<E as Env>::Crypto as Crypto>::Sha256;
pub type Hmac<E> = <<E as Env>::Crypto as Crypto>::Hmac256;
pub type Hkdf<E> = <<E as Env>::Crypto as Crypto>::Hkdf256;

/// Describes what CTAP needs to function.
pub trait Env {
    /// Optional packed-only batch material for non-enterprise PQ credentials.
    /// None preserves the provisioned key and normal format selection.
    fn pq_packed_batch(&self) -> Option<crate::api::persist::Attestation> {
        None
    }

    /// Policy for an enterprise or ordinary PQ credential without client preferences.
    /// Returning None retains automatic format selection.
    fn attestation_default(
        &self,
        _enterprise: bool,
    ) -> Option<crate::ctap::preview_sign::SelectedAttestationFormat> {
        None
    }

    /// Optional TPM 2.0 AIK attestation material `(aik_wrapped_key, x5c_chain)` for `fmt = "tpm"`.
    fn tpm_attestation(&self) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
        None
    }

    /// Optional dedicated U2F (CTAP1) P-256 X.509 DER attestation fallback.
    /// Used when `AttestationId::Batch` holds an MTC container or a non-P256 key,
    /// since FIDO U2F v1.2 requires a raw X.509 DER certificate and an ECDSA P-256 signature.
    fn u2f_attestation(&self) -> Option<crate::api::persist::Attestation> {
        None
    }

    type Rng: Rng;
    type UserPresence: UserPresence;
    type Persist: Persist;
    type KeyStore: KeyStore;
    type Write: core::fmt::Write;
    type Customization: Customization;
    type HidConnection: HidConnection;
    type Clock: Clock;
    type Crypto: Crypto;
    #[cfg(feature = "fingerprint")]
    type Fingerprint: Fingerprint;

    fn rng(&mut self) -> &mut Self::Rng;
    fn user_presence(&mut self) -> &mut Self::UserPresence;
    fn persist(&mut self) -> &mut Self::Persist;
    fn key_store(&mut self) -> &mut Self::KeyStore;
    fn clock(&mut self) -> &mut Self::Clock;
    #[cfg(feature = "fingerprint")]
    fn fingerprint(&mut self) -> &mut Self::Fingerprint;

    /// Creates a write instance for debugging.
    ///
    /// This API doesn't return a reference such that drop may flush.
    /// You may implement write using the defmt or log crate, depending on your
    /// platform.
    fn write(&mut self) -> Self::Write;

    fn customization(&self) -> &Self::Customization;

    /// Optional test-device hook for completed authenticator signatures.
    /// Only assertion signatures supply an RP hash. Certificates, secure
    /// messaging and internal cryptographic operations never use this hook.
    fn response_signature(
        &self,
        _algorithm: i64,
        _assertion_rp: Option<&[u8]>,
        signature: Vec<u8>,
    ) -> Vec<u8> {
        signature
    }

    /// Optional test-device hook to adjust the `authData` flags byte (`auth_data[32]`)
    /// immediately before signing `authData || clientDataHash` (e.g. clearing `UP_FLAG`
    /// for server negative testing while keeping the signature cryptographically valid).
    fn response_auth_data_flags(
        &self,
        _is_assertion: bool,
        _rp_id_hash: Option<&[u8]>,
        flags: u8,
    ) -> u8 {
        flags
    }

    /// Optional test-device hook to encode EC2 (ECDSA) `MakeCredential` public keys using
    /// RFC 9053 §7.1.1 point compression (`-3: bool`). Returning `true` intentionally violates
    /// WebAuthn §6.5.1.1 / CTAP2 for Relying Party negative testing.
    fn compress_ec_credential_public_key(&self, _algorithm: i64, _rp_id_hash: &[u8]) -> bool {
        false
    }

    /// Optional test-device hook to override the 32-bit `signCount` field (`auth_data[33..37]`)
    /// immediately before signing `authData || clientDataHash` (e.g. rollback, equal, or zero
    /// counter negative/interop tests).
    fn response_sign_count(
        &self,
        _is_assertion: bool,
        _rp_id_hash: Option<&[u8]>,
        sign_count: u32,
    ) -> u32 {
        sign_count
    }

    /// Optional test-device hook to mutate the assembled `authData` buffer immediately before
    /// signing `authData || clientDataHash` (e.g. trailing garbage bytes, oversized `ED=1`
    /// extensions, or bad `rpIdHash` with a cryptographically valid signature).
    fn response_auth_data(
        &self,
        _is_assertion: bool,
        _rp_id_hash: Option<&[u8]>,
        auth_data: Vec<u8>,
    ) -> Vec<u8> {
        auth_data
    }

    /// Optional volatile test-device hook returning `(wrapped_private_key, x5c_chain)` for
    /// negative X.509 / enterprise packed attestation testing without mutating persistent store
    /// material. Returning `Some` overrides `fmt = "packed"` with the supplied key and `x5c`.
    fn negative_packed_attestation(
        &self,
        _rp_id_hash: &[u8],
    ) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
        None
    }

    /// I/O connection for sending HID packets.
    fn hid_connection(&mut self) -> &mut Self::HidConnection;

    /// Indicates that the last power cycle was not caused by user action.
    fn boots_after_soft_reset(&self) -> bool;

    /// Option to return a firmware version that is shown as device info.
    fn firmware_version(&self) -> Option<u64> {
        None
    }

    /// Option to process a CBOR command before standard parsing.
    ///
    /// Responses are sent on the same channel they were received. Return `None` to continue
    /// regular parsing. Parsing vendor commands may still have side effects, like dropping state
    /// from other commands.
    ///
    /// For standard commands, the format for bytes is one byte of CTAP2 command and a CBOR encoded
    /// map. To be able to reliably detect your payload, consider starting your messages with a
    /// vendor reserved command byte.
    fn process_vendor_command(&mut self, _bytes: &[u8], _channel: Channel) -> Option<Vec<u8>> {
        None
    }
}
