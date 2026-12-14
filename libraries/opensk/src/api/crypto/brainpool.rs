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

//! Pure-Rust `no_std` ECDSA over `brainpoolP384r1` (`ESB384`, COSE `alg: -267`, `crv: 258`)
//! and `brainpoolP512r1` (`ESB512`, COSE `alg: -268`, `crv: 259`) per RFC 5639, RFC 6979,
//! and RFC 9864.
//!
//! # EXPERIMENTAL — PENDING FORMAL SIDE-CHANNEL REVIEW
//!
//! **Security Notice:** This Brainpool (`ESB384` / `ESB512`) implementation is **experimental**
//! and has **not** undergone formal physical side-channel (power/EM DPA/CPA) or microarchitectural
//! audit. Keep Brainpool signing scoped to experimental, interoperability, and conformance testing
//! environments until formal side-channel review is completed.
//!
//! ## Implemented Hardening Controls
//! - **Complete Group Formulas:** Untwisted Brainpool `r1` curves have prime order ($h = 1$) and
//!   general $a \not\equiv -3 \pmod p$. Point operations use complete, exception-free homogeneous
//!   projective addition and doubling formulas from Renes, Costello, and Batina (Eurocrypt 2016,
//!   Algorithms 1 and 3) over constant-time Montgomery arithmetic (`crypto-bigint`).
//! - **Constant-Time Range & Low-S Checks:** All secret scalar/nonce range checks (`1 <= x < n`,
//!   `1 <= z < p`) and low-`S` normalization use borrow-checked limb arithmetic (`Uint::sbb` +
//!   `subtle::ConstantTimeEq` / `ConditionallySelectable`) rather than variable-time `Ord`.
//! - **Hedged RFC 6979 §3.6 + Fixed-Batch Candidate Selection:** Production signing mixes fresh
//!   per-signature RNG entropy (`extra_entropy`, RFC 6979 §3.6) into the HMAC-DRBG seed and
//!   evaluates fixed 8-candidate constant-time Step `h` batches so the ~45% (`brainpoolP384r1`) /
//!   ~33% (`brainpoolP512r1`) single-draw rejection rate does not branch per candidate or
//!   correlate deterministically with `(d, h1)`.
//! - **Projective `Z`-Blinding & Multiplicative Scalar/Inversion Blinding:** Production signing
//!   randomizes the base point representation $(G_x \cdot z : G_y \cdot z : z)$ with random
//!   $z \in [1, p - 1]$ before `[k]G`, and blinds modular inversion and secret-key multiplication
//!   with random $b \in [1, n - 1]$ via $u = k \cdot b \bmod n$ and
//!   $s = u^{-1} \cdot ((b \cdot z_h) + (b \cdot r) \cdot d) \bmod n$.

use crate::api::rng::Rng;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{Ordering, compiler_fence};
use crypto_bigint::modular::ConstMontyForm;
use crypto_bigint::{Limb, U384, U512, Uint, const_monty_params};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha384, Sha512};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// Field coordinate and secret scalar size in bytes for `brainpoolP384r1` (384 bits = 48 bytes).
pub const ESB384_FIELD_SIZE: usize = 48;

/// Field coordinate and secret scalar size in bytes for `brainpoolP512r1` (512 bits = 64 bytes).
pub const ESB512_FIELD_SIZE: usize = 64;

/// Number of RFC 6979 Step `h` candidates evaluated per constant-time batch.
/// Since `n / 2^384 ~= 0.55` (`ESB384`) and `n / 2^512 ~= 0.67` (`ESB512`), a fixed batch of 8
/// succeeds in a single branchless pass for >99.83% (`ESB384`) and >99.98% (`ESB512`) of draws.
const RFC6979_STEP_H_BATCH: usize = 8;

/// Constant-time check that `1 <= val < max` without short-circuit limb comparisons.
#[inline(always)]
fn ct_in_range_1_to_max_exclusive<const LIMBS: usize>(
    val: &Uint<LIMBS>,
    max: &Uint<LIMBS>,
) -> Choice {
    let is_nonzero = !val.ct_eq(&Uint::<LIMBS>::ZERO);
    let (_, borrow) = val.borrowing_sub(max, Limb::ZERO);
    let is_lt_max = !borrow.ct_eq(&Limb::ZERO);
    is_nonzero & is_lt_max
}

/// Volatile zeroization helper for stack-allocated `crypto_bigint::Uint` temporaries.
#[inline(always)]
fn zeroize_uint<const LIMBS: usize>(val: &mut Uint<LIMBS>) {
    // SAFETY: `val` is a valid, aligned mutable reference to a plain-old-data `Uint<LIMBS>`.
    unsafe {
        core::ptr::write_volatile(val, Uint::<LIMBS>::ZERO);
    }
    compiler_fence(Ordering::SeqCst);
}

/// Encodes positive big-endian public signature scalars `r` and `s` into canonical ASN.1 DER
/// `SEQUENCE { INTEGER r, INTEGER s }`.
fn encode_ecdsa_der(r_be: &[u8], s_be: &[u8]) -> Vec<u8> {
    fn trim_positive_int(bytes: &[u8]) -> (&[u8], bool) {
        let mut idx = 0;
        while idx + 1 < bytes.len() && bytes[idx] == 0 {
            idx += 1;
        }
        let stripped = &bytes[idx..];
        let needs_pad = (stripped[0] & 0x80) != 0;
        (stripped, needs_pad)
    }

    let (r_body, r_pad) = trim_positive_int(r_be);
    let (s_body, s_pad) = trim_positive_int(s_be);
    let r_len = r_body.len() + usize::from(r_pad);
    let s_len = s_body.len() + usize::from(s_pad);
    let seq_len = 2 + r_len + 2 + s_len;

    let mut out = Vec::with_capacity(3 + seq_len);
    out.push(0x30);
    if seq_len < 0x80 {
        out.push(seq_len as u8);
    } else {
        out.push(0x81);
        out.push(seq_len as u8);
    }

    out.push(0x02);
    out.push(r_len as u8);
    if r_pad {
        out.push(0x00);
    }
    out.extend_from_slice(r_body);

    out.push(0x02);
    out.push(s_len as u8);
    if s_pad {
        out.push(0x00);
    }
    out.extend_from_slice(s_body);
    out
}

/// Decodes canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` into fixed-width big-endian
/// `(r, s)` byte arrays.
fn decode_ecdsa_der<const N: usize>(der: &[u8]) -> Option<([u8; N], [u8; N])> {
    if der.len() < 8 || der[0] != 0x30 {
        return None;
    }
    let (seq_len, mut pos) = if (der[1] & 0x80) == 0 {
        (der[1] as usize, 2usize)
    } else if der[1] == 0x81 {
        let len = *der.get(2)? as usize;
        if len < 0x80 {
            return None;
        }
        (len, 3usize)
    } else {
        return None;
    };
    if pos + seq_len != der.len() {
        return None;
    }

    fn parse_der_uint<const N: usize>(buf: &[u8], pos: &mut usize) -> Option<[u8; N]> {
        if *buf.get(*pos)? != 0x02 {
            return None;
        }
        let int_len = *buf.get(*pos + 1)? as usize;
        if int_len == 0 || int_len >= 0x80 || *pos + 2 + int_len > buf.len() {
            return None;
        }
        let body = &buf[*pos + 2..*pos + 2 + int_len];
        *pos += 2 + int_len;
        // Reject negative integers and non-minimal leading zeros.
        if (body[0] & 0x80) != 0 {
            return None;
        }
        if body.len() > 1 && body[0] == 0x00 && (body[1] & 0x80) == 0 {
            return None;
        }
        let stripped = if body.len() > 1 && body[0] == 0x00 {
            &body[1..]
        } else {
            body
        };
        if stripped.is_empty() || stripped.len() > N {
            return None;
        }
        let mut out = [0u8; N];
        out[N - stripped.len()..].copy_from_slice(stripped);
        Some(out)
    }

    let r = parse_der_uint::<N>(der, &mut pos)?;
    let s = parse_der_uint::<N>(der, &mut pos)?;
    if pos != der.len() {
        return None;
    }
    Some((r, s))
}

macro_rules! define_brainpool_curve {
    (
        mod_name: $mod_name:ident,
        sk_name: $sk_name:ident,
        pk_name: $pk_name:ident,
        uint_ty: $Uint:ty,
        hash_ty: $Hash:ty,
        field_size: $FIELD_SIZE:expr,
        p_hex: $P_HEX:literal,
        a_hex: $A_HEX:literal,
        b_hex: $B_HEX:literal,
        b3_hex: $B3_HEX:literal,
        gx_hex: $GX_HEX:literal,
        gy_hex: $GY_HEX:literal,
        n_hex: $N_HEX:literal,
        n_half_hex: $N_HALF_HEX:literal,
    ) => {
        pub mod $mod_name {
            use super::*;

            const_monty_params!(FieldMod, $Uint, $P_HEX);
            const_monty_params!(ScalarMod, $Uint, $N_HEX);

            type Fe = ConstMontyForm<FieldMod, { <$Uint>::LIMBS }>;
            type Sc = ConstMontyForm<ScalarMod, { <$Uint>::LIMBS }>;

            const CURVE_P: $Uint = <$Uint>::from_be_hex($P_HEX);
            const CURVE_N: $Uint = <$Uint>::from_be_hex($N_HEX);
            const CURVE_N_HALF: $Uint = <$Uint>::from_be_hex($N_HALF_HEX);

            const FE_A: Fe = Fe::new(&<$Uint>::from_be_hex($A_HEX));
            const FE_B: Fe = Fe::new(&<$Uint>::from_be_hex($B_HEX));
            const FE_B3: Fe = Fe::new(&<$Uint>::from_be_hex($B3_HEX));
            const FE_GX: Fe = Fe::new(&<$Uint>::from_be_hex($GX_HEX));
            const FE_GY: Fe = Fe::new(&<$Uint>::from_be_hex($GY_HEX));

            #[derive(Clone, Copy)]
            struct ProjectivePoint {
                x: Fe,
                y: Fe,
                z: Fe,
            }

            impl ConditionallySelectable for ProjectivePoint {
                fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
                    Self {
                        x: Fe::conditional_select(&a.x, &b.x, choice),
                        y: Fe::conditional_select(&a.y, &b.y, choice),
                        z: Fe::conditional_select(&a.z, &b.z, choice),
                    }
                }
            }

            impl ProjectivePoint {
                const IDENTITY: Self = Self {
                    x: Fe::ZERO,
                    y: Fe::ONE,
                    z: Fe::ZERO,
                };

                const GENERATOR: Self = Self {
                    x: FE_GX,
                    y: FE_GY,
                    z: Fe::ONE,
                };

                /// Randomizes homogeneous projective coordinates `(X : Y : Z) -> (X*z : Y*z : Z*z)`
                /// for non-zero `z_blind in F_p^*`.
                #[inline(always)]
                fn blind_with_z(&self, z_blind: Fe) -> Self {
                    Self {
                        x: self.x * z_blind,
                        y: self.y * z_blind,
                        z: self.z * z_blind,
                    }
                }

                /// Renes–Costello–Batina (Eurocrypt 2016) Algorithm 1:
                /// Complete prime-order short-Weierstrass addition for general $a$.
                #[inline(never)]
                fn add(&self, other: &Self) -> Self {
                    let t0 = self.x * other.x;
                    let t1 = self.y * other.y;
                    let t2 = self.z * other.z;
                    let t3 = (self.x + self.y) * (other.x + other.y) - (t0 + t1);
                    let t4 = (self.x + self.z) * (other.x + other.z) - (t0 + t2);
                    let t5 = (self.y + self.z) * (other.y + other.z) - (t1 + t2);

                    let z3_init = FE_B3 * t2 + FE_A * t4;
                    let x3_init = t1 - z3_init;
                    let z3_mid = t1 + z3_init;
                    let mut y3 = x3_init * z3_mid;

                    let t1_3t0 = t0 + t0 + t0;
                    let a_t2 = FE_A * t2;
                    let t1_sum = t1_3t0 + a_t2;
                    let t4_comb = FE_B3 * t4 + FE_A * (t0 - a_t2);

                    y3 += t1_sum * t4_comb;
                    let x3 = t3 * x3_init - t5 * t4_comb;
                    let z3 = t5 * z3_mid + t3 * t1_sum;

                    Self {
                        x: x3,
                        y: y3,
                        z: z3,
                    }
                }

                /// Renes–Costello–Batina (Eurocrypt 2016) Algorithm 3:
                /// Complete prime-order short-Weierstrass doubling for general $a$.
                #[inline(never)]
                fn double(&self) -> Self {
                    let t0 = self.x.square();
                    let t1 = self.y.square();
                    let t2 = self.z.square();
                    let t3 = self.x * self.y;
                    let t3 = t3 + t3;
                    let z3 = self.x * self.z;
                    let z3 = z3 + z3;

                    let y3_init = FE_A * z3 + FE_B3 * t2;
                    let x3_init = t1 - y3_init;
                    let y3_sum = t1 + y3_init;
                    let mut y3 = x3_init * y3_sum;
                    let mut x3 = t3 * x3_init;
                    let b3_z3 = FE_B3 * z3;

                    let a_t2 = FE_A * t2;
                    let t3_mid = FE_A * (t0 - a_t2) + b3_z3;
                    let three_t0 = t0 + t0 + t0;
                    y3 += (three_t0 + a_t2) * t3_mid;

                    let two_yz = self.y * self.z;
                    let two_yz = two_yz + two_yz;
                    x3 -= two_yz * t3_mid;

                    let z3_out = two_yz * t1;
                    let z3_out = z3_out + z3_out;
                    let z3_out = z3_out + z3_out;

                    Self {
                        x: x3,
                        y: y3,
                        z: z3_out,
                    }
                }

                /// Constant-time 4-bit fixed-window scalar multiplication `[scalar]self`.
                #[inline(never)]
                fn mul(&self, scalar_be: &[u8; $FIELD_SIZE]) -> Self {
                    let mut table = [Self::IDENTITY; 16];
                    table[1] = *self;
                    table[2] = self.double();
                    let mut i = 3;
                    while i < 16 {
                        table[i] = table[i - 1].add(self);
                        i += 1;
                    }

                    let mut acc = Self::IDENTITY;
                    for &byte in scalar_be.iter() {
                        for shift in [4u8, 0u8] {
                            acc = acc.double().double().double().double();
                            let nibble = (byte >> shift) & 0x0f;
                            let mut selected = Self::IDENTITY;
                            let mut idx = 1u8;
                            while idx < 16 {
                                selected = Self::conditional_select(
                                    &selected,
                                    &table[idx as usize],
                                    nibble.ct_eq(&idx),
                                );
                                idx += 1;
                            }
                            acc = acc.add(&selected);
                        }
                    }
                    acc
                }

                /// Converts to affine coordinates `(x, y)` in `[0, p - 1]`, or `None` if identity.
                fn to_affine(self) -> Option<($Uint, $Uint)> {
                    let z_inv_opt = self.z.invert();
                    if !bool::from(z_inv_opt.is_some()) {
                        return None;
                    }
                    let z_inv = z_inv_opt.unwrap();
                    let ax = (self.x * z_inv).retrieve();
                    let ay = (self.y * z_inv).retrieve();
                    Some((ax, ay))
                }

                /// Validates and constructs an affine curve point from public big-endian `(x, y)`.
                fn from_affine_bytes(
                    x_bytes: &[u8; $FIELD_SIZE],
                    y_bytes: &[u8; $FIELD_SIZE],
                ) -> Option<Self> {
                    let x_int = <$Uint>::from_be_slice(x_bytes);
                    let y_int = <$Uint>::from_be_slice(y_bytes);
                    if x_int >= CURVE_P || y_int >= CURVE_P {
                        return None;
                    }
                    let x = Fe::new(&x_int);
                    let y = Fe::new(&y_int);
                    let rhs = x.square() * x + FE_A * x + FE_B;
                    if y.square().retrieve() != rhs.retrieve() {
                        return None;
                    }
                    Some(Self { x, y, z: Fe::ONE })
                }
            }

            /// Reduces an arbitrary `$FIELD_SIZE`-byte digest integer modulo subgroup order `n`.
            fn reduce_mod_n(int_val: &$Uint) -> $Uint {
                Sc::new(int_val).retrieve()
            }

            /// Samples a uniform non-zero field element `z in [1, p - 1]` for projective Z-blinding.
            fn sample_nonzero_fe(rng: &mut impl Rng) -> Fe {
                let mut buf = [0u8; $FIELD_SIZE];
                loop {
                    rng.fill_bytes(&mut buf);
                    let mut cand = <$Uint>::from_be_slice(&buf);
                    if bool::from(ct_in_range_1_to_max_exclusive(&cand, &CURVE_P)) {
                        let fe = Fe::new(&cand);
                        zeroize_uint(&mut cand);
                        buf.zeroize();
                        return fe;
                    }
                    zeroize_uint(&mut cand);
                }
            }

            /// Samples a uniform non-zero scalar `b in [1, n - 1]` for multiplicative blinding.
            fn sample_nonzero_sc(rng: &mut impl Rng) -> Sc {
                let mut buf = [0u8; $FIELD_SIZE];
                loop {
                    rng.fill_bytes(&mut buf);
                    let mut cand = <$Uint>::from_be_slice(&buf);
                    if bool::from(ct_in_range_1_to_max_exclusive(&cand, &CURVE_N)) {
                        let sc = Sc::new(&cand);
                        zeroize_uint(&mut cand);
                        buf.zeroize();
                        return sc;
                    }
                    zeroize_uint(&mut cand);
                }
            }

            /// Derives a secret-dependent non-zero projective Z-blinding factor for
            /// `public_key_coordinates(&self)` when no mutable RNG reference is passed.
            fn derive_deterministic_z_blind(secret_d_be: &[u8; $FIELD_SIZE]) -> Fe {
                let mut counter = 0u32;
                loop {
                    let mut mac = <Hmac<$Hash> as Mac>::new_from_slice(
                        b"OpenSK-Brainpool-Projective-Z-Blind",
                    )
                    .unwrap();
                    mac.update(secret_d_be);
                    mac.update(&counter.to_be_bytes());
                    let tag = mac.finalize().into_bytes();
                    let mut cand = <$Uint>::from_be_slice(&tag);
                    if bool::from(ct_in_range_1_to_max_exclusive(&cand, &CURVE_P)) {
                        let fe = Fe::new(&cand);
                        zeroize_uint(&mut cand);
                        return fe;
                    }
                    zeroize_uint(&mut cand);
                    counter = counter.wrapping_add(1);
                }
            }

            /// RFC 6979 §3.2 / §3.6 ECDSA nonce generator for prime order `n` (`qlen == hlen`),
            /// supporting optional §3.6 `extra_entropy` hedging and constant-time 8-candidate
            /// Step `h` batch selection.
            #[inline(never)]
            fn rfc6979_generate_k(
                secret_d_be: &[u8; $FIELD_SIZE],
                h1_digest: &[u8; $FIELD_SIZE],
                extra_entropy: Option<&[u8; $FIELD_SIZE]>,
            ) -> ([u8; $FIELD_SIZE], $Uint) {
                let mut z_int = <$Uint>::from_be_slice(h1_digest);
                let mut h1_mod_n = reduce_mod_n(&z_int).to_be_bytes();
                zeroize_uint(&mut z_int);

                let mut v = [0x01u8; $FIELD_SIZE];
                let mut k = [0x00u8; $FIELD_SIZE];

                // Step d: K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1) [|| k'])
                let mut mac = <Hmac<$Hash> as Mac>::new_from_slice(&k).unwrap();
                mac.update(&v);
                mac.update(&[0x00]);
                mac.update(secret_d_be);
                mac.update(h1_mod_n.as_ref());
                if let Some(ent) = extra_entropy {
                    mac.update(ent);
                }
                k.copy_from_slice(&mac.finalize().into_bytes());

                // Step e: V = HMAC_K(V)
                let mut mac = <Hmac<$Hash> as Mac>::new_from_slice(&k).unwrap();
                mac.update(&v);
                v.copy_from_slice(&mac.finalize().into_bytes());

                // Step f: K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1) [|| k'])
                let mut mac = <Hmac<$Hash> as Mac>::new_from_slice(&k).unwrap();
                mac.update(&v);
                mac.update(&[0x01]);
                mac.update(secret_d_be);
                mac.update(h1_mod_n.as_ref());
                if let Some(ent) = extra_entropy {
                    mac.update(ent);
                }
                k.copy_from_slice(&mac.finalize().into_bytes());
                h1_mod_n.as_mut().zeroize();

                // Step g: V = HMAC_K(V)
                let mut mac = <Hmac<$Hash> as Mac>::new_from_slice(&k).unwrap();
                mac.update(&v);
                v.copy_from_slice(&mac.finalize().into_bytes());

                // Step h: evaluate fixed batches of `RFC6979_STEP_H_BATCH` candidates in constant
                // time, selecting the first valid candidate in `[1, n - 1]`.
                loop {
                    let mut chosen = <$Uint>::ZERO;
                    let mut found = Choice::from(0u8);

                    for _ in 0..RFC6979_STEP_H_BATCH {
                        let mut mac = <Hmac<$Hash> as Mac>::new_from_slice(&k).unwrap();
                        mac.update(&v);
                        v.copy_from_slice(&mac.finalize().into_bytes());

                        let mut cand = <$Uint>::from_be_slice(&v);
                        let is_valid = ct_in_range_1_to_max_exclusive(&cand, &CURVE_N);
                        let take = is_valid & !found;
                        chosen = <$Uint>::conditional_select(&chosen, &cand, take);
                        found |= is_valid;
                        zeroize_uint(&mut cand);

                        // Advance DRBG state unconditionally across the batch (RFC 6979 §3.2 h.3).
                        let mut mac = <Hmac<$Hash> as Mac>::new_from_slice(&k).unwrap();
                        mac.update(&v);
                        mac.update(&[0x00]);
                        k.copy_from_slice(&mac.finalize().into_bytes());

                        let mut mac = <Hmac<$Hash> as Mac>::new_from_slice(&k).unwrap();
                        mac.update(&v);
                        v.copy_from_slice(&mac.finalize().into_bytes());
                    }

                    if bool::from(found) {
                        let mut k_be = [0u8; $FIELD_SIZE];
                        k_be.copy_from_slice(chosen.to_be_bytes().as_ref());
                        k.zeroize();
                        v.zeroize();
                        return (k_be, chosen);
                    }
                }
            }

            /// Experimental Brainpool ECDSA signing key (pending formal side-channel review).
            #[derive(Clone)]
            pub struct $sk_name {
                scalar_bytes: [u8; $FIELD_SIZE],
            }

            impl Drop for $sk_name {
                fn drop(&mut self) {
                    self.scalar_bytes.zeroize();
                }
            }

            impl PartialEq for $sk_name {
                fn eq(&self, other: &Self) -> bool {
                    bool::from(self.scalar_bytes.ct_eq(&other.scalar_bytes))
                }
            }

            impl Eq for $sk_name {}

            impl fmt::Debug for $sk_name {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!(stringify!($sk_name), "([REDACTED])"))
                }
            }

            impl $sk_name {
                /// Generates a new unbiased random Brainpool ECDSA signing key in `[1, n - 1]`.
                #[inline(never)]
                pub fn random(rng: &mut impl Rng) -> Self {
                    let mut buf = [0u8; $FIELD_SIZE];
                    loop {
                        rng.fill_bytes(&mut buf);
                        let mut d = <$Uint>::from_be_slice(&buf);
                        let ok = bool::from(ct_in_range_1_to_max_exclusive(&d, &CURVE_N));
                        zeroize_uint(&mut d);
                        if ok {
                            return Self { scalar_bytes: buf };
                        }
                    }
                }

                /// Returns the big-endian `(x, y)` affine coordinates of the public key.
                #[inline(never)]
                pub fn public_key_coordinates(&self) -> ([u8; $FIELD_SIZE], [u8; $FIELD_SIZE]) {
                    let z_blind = derive_deterministic_z_blind(&self.scalar_bytes);
                    let pk_point = ProjectivePoint::GENERATOR
                        .blind_with_z(z_blind)
                        .mul(&self.scalar_bytes);
                    let (ax, ay) = pk_point
                        .to_affine()
                        .expect("valid scalar in [1, n-1] cannot yield identity");
                    let mut x = [0u8; $FIELD_SIZE];
                    let mut y = [0u8; $FIELD_SIZE];
                    x.copy_from_slice(ax.to_be_bytes().as_ref());
                    y.copy_from_slice(ay.to_be_bytes().as_ref());
                    (x, y)
                }

                /// Signs `message` using hedged RFC 6979 §3.6 ECDSA with projective `Z`-blinding,
                /// multiplicative inversion/key blinding, constant-time low-S normalization, and
                /// canonical ASN.1 DER encoding.
                ///
                /// **Note:** Experimental — pending formal side-channel audit.
                #[inline(never)]
                pub fn sign_der(&self, rng: &mut impl Rng, message: &[u8]) -> Vec<u8> {
                    let mut extra_entropy = [0u8; $FIELD_SIZE];
                    loop {
                        rng.fill_bytes(&mut extra_entropy);
                        let z_blind = sample_nonzero_fe(rng);
                        let b_sc = sample_nonzero_sc(rng);
                        if let Some(der) =
                            self.sign_der_core(message, Some(&extra_entropy), z_blind, b_sc)
                        {
                            extra_entropy.zeroize();
                            return der;
                        }
                    }
                }

                /// Internal core signer shared by hedged/blinded production signing and
                /// unhedged RFC 6979 §3.2 Known-Answer Tests.
                #[inline(never)]
                fn sign_der_core(
                    &self,
                    message: &[u8],
                    extra_entropy: Option<&[u8; $FIELD_SIZE]>,
                    z_blind: Fe,
                    b_sc: Sc,
                ) -> Option<Vec<u8>> {
                    let digest = <$Hash>::digest(message);
                    let mut h1 = [0u8; $FIELD_SIZE];
                    h1.copy_from_slice(&digest);

                    let mut z_uint = <$Uint>::from_be_slice(&h1);
                    let z_sc = Sc::new(&z_uint);
                    zeroize_uint(&mut z_uint);

                    let mut d_uint = <$Uint>::from_be_slice(&self.scalar_bytes);
                    let d_sc = Sc::new(&d_uint);
                    zeroize_uint(&mut d_uint);

                    let (mut k_be, mut k_uint) =
                        rfc6979_generate_k(&self.scalar_bytes, &h1, extra_entropy);
                    h1.zeroize();

                    let blinded_gen = ProjectivePoint::GENERATOR.blind_with_z(z_blind);
                    let r_point = blinded_gen.mul(&k_be);
                    k_be.zeroize();

                    let (rx, _ry) = r_point.to_affine()?;
                    let r_sc = Sc::new(&rx);
                    let r_uint = r_sc.retrieve();
                    if bool::from(r_uint.ct_eq(&<$Uint>::ZERO)) {
                        zeroize_uint(&mut k_uint);
                        return None;
                    }

                    // Multiplicatively blind both modular inversion of `k` and secret multiplication `r * d`:
                    //   u = k * b mod n
                    //   s = u^-1 * ((b * z) + ((b * r) * d)) mod n = k^-1 * (z + r * d) mod n
                    let k_sc = Sc::new(&k_uint);
                    zeroize_uint(&mut k_uint);
                    let u_sc = k_sc * b_sc;
                    let u_inv_opt = u_sc.invert();
                    if !bool::from(u_inv_opt.is_some()) {
                        return None;
                    }
                    let u_inv = u_inv_opt.unwrap();

                    let bz_sc = b_sc * z_sc;
                    let br_sc = b_sc * r_sc;
                    let s_sc = u_inv * (bz_sc + br_sc * d_sc);
                    let s_uint = s_sc.retrieve();
                    if bool::from(s_uint.ct_eq(&<$Uint>::ZERO)) {
                        return None;
                    }

                    // Constant-time low-S normalization (`s <= (n - 1) / 2`).
                    let (_, borrow) = CURVE_N_HALF.borrowing_sub(&s_uint, Limb::ZERO);
                    let is_high_s = !borrow.ct_eq(&Limb::ZERO);
                    let neg_s = CURVE_N.wrapping_sub(&s_uint);
                    let s_norm = <$Uint>::conditional_select(&s_uint, &neg_s, is_high_s);

                    let r_bytes = r_uint.to_be_bytes();
                    let s_bytes = s_norm.to_be_bytes();
                    Some(encode_ecdsa_der(r_bytes.as_ref(), s_bytes.as_ref()))
                }

                /// Pure deterministic RFC 6979 §3.2 signer (`extra_entropy = None`, `z_blind = 1`,
                /// `b = 1`) exposed ONLY to unit tests for Known-Answer Test cross-verification.
                #[cfg(test)]
                pub(super) fn sign_der_deterministic_kat(&self, message: &[u8]) -> Vec<u8> {
                    self.sign_der_core(message, None, Fe::ONE, Sc::ONE)
                        .expect("deterministic KAT vector must produce non-zero (r, s)")
                }

                /// Exports the big-endian secret scalar.
                pub fn export(&self) -> Vec<u8> {
                    self.scalar_bytes.to_vec()
                }

                /// Imports a signing key from its big-endian secret scalar, rejecting `0` and `>= n`
                /// in constant time.
                pub fn import(bytes: &[u8]) -> Option<Self> {
                    if bytes.len() != $FIELD_SIZE {
                        return None;
                    }
                    let mut d = <$Uint>::from_be_slice(bytes);
                    let ok = bool::from(ct_in_range_1_to_max_exclusive(&d, &CURVE_N));
                    zeroize_uint(&mut d);
                    if !ok {
                        return None;
                    }
                    let mut scalar_bytes = [0u8; $FIELD_SIZE];
                    scalar_bytes.copy_from_slice(bytes);
                    Some(Self { scalar_bytes })
                }
            }

            /// Brainpool ECDSA public key used for signature verification and point validation.
            #[derive(Clone, Copy)]
            pub struct $pk_name {
                point: ProjectivePoint,
            }

            impl $pk_name {
                /// Constructs and validates an uncompressed Brainpool public key `(x, y)`.
                pub fn from_coordinates(
                    x: &[u8; $FIELD_SIZE],
                    y: &[u8; $FIELD_SIZE],
                ) -> Option<Self> {
                    let point = ProjectivePoint::from_affine_bytes(x, y)?;
                    Some(Self { point })
                }

                /// Verifies an ASN.1 DER-encoded ECDSA signature over `message`.
                pub fn verify_der(&self, message: &[u8], der_sig: &[u8]) -> bool {
                    let Some((r_bytes, s_bytes)) = decode_ecdsa_der::<$FIELD_SIZE>(der_sig) else {
                        return false;
                    };
                    let r_uint = <$Uint>::from_be_slice(&r_bytes);
                    let s_uint = <$Uint>::from_be_slice(&s_bytes);
                    if r_uint == <$Uint>::ZERO
                        || r_uint >= CURVE_N
                        || s_uint == <$Uint>::ZERO
                        || s_uint >= CURVE_N
                    {
                        return false;
                    }

                    let digest = <$Hash>::digest(message);
                    let z_sc = Sc::new(&<$Uint>::from_be_slice(&digest));
                    let r_sc = Sc::new(&r_uint);
                    let s_sc = Sc::new(&s_uint);
                    let w_sc_opt = s_sc.invert();
                    if !bool::from(w_sc_opt.is_some()) {
                        return false;
                    }
                    let w_sc = w_sc_opt.unwrap();

                    let u1_bytes = (z_sc * w_sc).retrieve().to_be_bytes();
                    let u2_bytes = (r_sc * w_sc).retrieve().to_be_bytes();
                    let mut u1_arr = [0u8; $FIELD_SIZE];
                    let mut u2_arr = [0u8; $FIELD_SIZE];
                    u1_arr.copy_from_slice(u1_bytes.as_ref());
                    u2_arr.copy_from_slice(u2_bytes.as_ref());

                    let p1 = ProjectivePoint::GENERATOR.mul(&u1_arr);
                    let p2 = self.point.mul(&u2_arr);
                    let sum = p1.add(&p2);
                    let Some((rx, _ry)) = sum.to_affine() else {
                        return false;
                    };
                    Sc::new(&rx).retrieve() == r_uint
                }
            }
        }
    };
}

// RFC 5639 §3.5: brainpoolP384r1 (COSE alg: -267 ESB384, crv: 258)
define_brainpool_curve!(
    mod_name: esb384,
    sk_name: Esb384SecretKey,
    pk_name: Esb384PublicKey,
    uint_ty: U384,
    hash_ty: Sha384,
    field_size: ESB384_FIELD_SIZE,
    p_hex: "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53",
    a_hex: "7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826",
    b_hex: "04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11",
    b3_hex: "0DFA5797686A7873A1AD1FFC44D0CD748F2679A3179677F28B982BEFBCC22880761CAB07C1935CBCB02693C4EEF0E433",
    gx_hex: "1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E",
    gy_hex: "8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315",
    n_hex: "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565",
    n_half_hex: "465C8F41519C369407AEB7BF287320EF8A97B884F6AA2B598F8B3736560212D3E79D5B57B5BFE1881DC41901748232B2",
);

// RFC 5639 §3.7: brainpoolP512r1 (COSE alg: -268 ESB512, crv: 259)
define_brainpool_curve!(
    mod_name: esb512,
    sk_name: Esb512SecretKey,
    pk_name: Esb512PublicKey,
    uint_ty: U512,
    hash_ty: Sha512,
    field_size: ESB512_FIELD_SIZE,
    p_hex: "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3",
    a_hex: "7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA",
    b_hex: "3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723",
    b3_hex: "0F0DA4791CB300D57FF4448655FE1C082D3F222F6AC3034DCC6CBD560D003E84068ABC2D1B7E9CA5B9281D35AD753A50A03EF2F6EEADEB124F72D7D4280A9C76",
    gx_hex: "81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822",
    gy_hex: "7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892",
    n_hex: "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069",
    n_half_hex: "556ECEDC6DF4E2459FEA735719E4FE03E59846D9D9E4E9076B31CE65381984382A9F2E20A654930CA0C3308CBFD608238ED8E9C0842EED6EDAC3CB414E548034",
);

pub use esb384::{Esb384PublicKey, Esb384SecretKey};
pub use esb512::{Esb512PublicKey, Esb512SecretKey};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::Env;
    use crate::env::test::TestEnv;

    fn hex_to_array<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), N * 2);
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn hex_to_vec(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_esb384_openssl_cross_verified_kat() {
        let mut d = [0u8; ESB384_FIELD_SIZE];
        for (i, b) in d.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let sk = Esb384SecretKey::import(&d).unwrap();
        let (x, y) = sk.public_key_coordinates();

        let expected_x = hex_to_array::<ESB384_FIELD_SIZE>(
            "78083585d7bc642b9899c0547604dac754db56d69ba822c40d79ba4a33e61d6486869b012305179fd4b2cac97e66cffa",
        );
        let expected_y = hex_to_array::<ESB384_FIELD_SIZE>(
            "103cc292b2d65dd9f241d6c89e9ef7793c7abc119c126a799cb664520bafdbe30b57adfd31ca35c5e6a3fdb31f99b096",
        );
        assert_eq!(x, expected_x);
        assert_eq!(y, expected_y);

        let msg = b"CTAP2 Brainpool ECDSA cross-verification test message";
        let der_sig = sk.sign_der_deterministic_kat(msg);
        let expected_rfc6979_der = hex_to_vec(
            "306502310088fba1ce521fd7f0d9cbf824c37e6783064982aa73611a639ca44b1cbdcb473e5cd7376e0c9d34cd6cb0ec556d40748602303fd90c6e95d05ea35f67630956855c6b02b96e1aa4c5d926f9379c3b347c5d6fee0b92ae4e88384a6052e0febf219338",
        );
        assert_eq!(der_sig, expected_rfc6979_der);

        let pk = Esb384PublicKey::from_coordinates(&x, &y).unwrap();
        assert!(pk.verify_der(msg, &der_sig));

        let openssl_rand_sig = encode_ecdsa_der(
            &hex_to_array::<ESB384_FIELD_SIZE>(
                "36028ca55f72ec572a4a76f2568c10ffa04b465f74cfcbd21f803e3f9c08850301e41523f72c61cb391f40e1344b16c1",
            ),
            &hex_to_array::<ESB384_FIELD_SIZE>(
                "26aa3cbfaf44b6a9667f388a4bec32be2fbd5aceacde521a7b68aefd7fc4ea55011871d74a2ed018a10b3d7a682a082f",
            ),
        );
        assert!(pk.verify_der(msg, &openssl_rand_sig));
        assert!(!pk.verify_der(b"tampered message", &der_sig));
    }

    #[test]
    fn test_esb512_openssl_cross_verified_kat() {
        let mut d = [0u8; ESB512_FIELD_SIZE];
        for (i, b) in d.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let sk = Esb512SecretKey::import(&d).unwrap();
        let (x, y) = sk.public_key_coordinates();

        let expected_x = hex_to_array::<ESB512_FIELD_SIZE>(
            "1e1195c011872592277227075a078e9f8d562c5e3facf5c4c0f07f884c8552cfe99dba89fcc30bcfb82645176c34e5a1604db7de6e4c8daed9aaefe137e2a7e9",
        );
        let expected_y = hex_to_array::<ESB512_FIELD_SIZE>(
            "173e661791f1edd270cd914e30db932ffff253c17b863bcef75f88305463123c9d75ba85c13284b8fd87f5aff78fb6c4b313cd36e3eeadb69905508521a87b30",
        );
        assert_eq!(x, expected_x);
        assert_eq!(y, expected_y);

        let msg = b"CTAP2 Brainpool ECDSA cross-verification test message";
        let der_sig = sk.sign_der_deterministic_kat(msg);
        let expected_rfc6979_der = hex_to_vec(
            "30818402403212434e70b0e334f11e48ed2997364a423857b28bc77968551bbfd664eb7366ec076ab1ef449a7d0e299291bade75b5360fd6cb5e343b3156d25d44d9f0b5e2024026f0af2d6c3f170ede247b956e85f37c2f8ae6593622267c0895d3e2c13a3eb7ce20f0f6e1b5731f6f7ac0a8bc9c55ee531f5517e43216bd7fa6780460ad61ab",
        );
        assert_eq!(der_sig, expected_rfc6979_der);

        let pk = Esb512PublicKey::from_coordinates(&x, &y).unwrap();
        assert!(pk.verify_der(msg, &der_sig));

        let openssl_rand_sig = encode_ecdsa_der(
            &hex_to_array::<ESB512_FIELD_SIZE>(
                "3b5d2396ec802b7f78e0b629c2f1080dc688945a5b5bb7df965ce4c5798166e32ab7bf84a475c4ee04c9cc312bf476fbf3b9c681f9f6ffe5b1af2e503bfe67d3",
            ),
            &hex_to_array::<ESB512_FIELD_SIZE>(
                "2855f198f87d1b4a173232feaec36d914e0f7fdc1695fba8b9ae8885b912c7a8659bbcba35a3728a2025ec335a42d7ac9db7abcc1e7bf78b4c575fb01d812a3b",
            ),
        );
        assert!(pk.verify_der(msg, &openssl_rand_sig));
        assert!(!pk.verify_der(b"tampered message", &der_sig));
    }

    #[test]
    fn test_brainpool_hedged_blinded_signing_and_boundary_ranges() {
        let mut env = TestEnv::default();

        // Exact boundary checks on constant-time range validator (0, 1, n-1, n, all-0xff).
        let n384 = hex_to_array::<ESB384_FIELD_SIZE>(
            "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565",
        );
        let mut n384_minus_1 = n384;
        n384_minus_1[ESB384_FIELD_SIZE - 1] -= 1;
        let mut one384 = [0u8; ESB384_FIELD_SIZE];
        one384[ESB384_FIELD_SIZE - 1] = 1;

        assert!(Esb384SecretKey::import(&[0u8; ESB384_FIELD_SIZE]).is_none());
        assert!(Esb384SecretKey::import(&n384).is_none());
        assert!(Esb384SecretKey::import(&[0xffu8; ESB384_FIELD_SIZE]).is_none());
        assert!(Esb384SecretKey::import(&one384).is_some());
        assert!(Esb384SecretKey::import(&n384_minus_1).is_some());

        let sk384 = Esb384SecretKey::random(env.rng());
        let exp384 = sk384.export();
        assert_eq!(exp384.len(), ESB384_FIELD_SIZE);
        assert_eq!(Esb384SecretKey::import(&exp384).unwrap(), sk384);

        let (mut x384, y384) = sk384.public_key_coordinates();
        let pk384 = Esb384PublicKey::from_coordinates(&x384, &y384).unwrap();
        let sig384_a = sk384.sign_der(env.rng(), b"hedged esb384");
        let sig384_b = sk384.sign_der(env.rng(), b"hedged esb384");
        // Hedged RFC 6979 §3.6 must produce distinct valid low-S signatures across calls.
        assert_ne!(sig384_a, sig384_b);
        assert!(pk384.verify_der(b"hedged esb384", &sig384_a));
        assert!(pk384.verify_der(b"hedged esb384", &sig384_b));
        let (_, s_a) = decode_ecdsa_der::<ESB384_FIELD_SIZE>(&sig384_a).unwrap();
        let (_, s_b) = decode_ecdsa_der::<ESB384_FIELD_SIZE>(&sig384_b).unwrap();
        let n384_half = U384::from_be_hex(
            "465C8F41519C369407AEB7BF287320EF8A97B884F6AA2B598F8B3736560212D3E79D5B57B5BFE1881DC41901748232B2",
        );
        assert!(U384::from_be_slice(&s_a) <= n384_half);
        assert!(U384::from_be_slice(&s_b) <= n384_half);
        x384[47] ^= 0x01;
        assert!(Esb384PublicKey::from_coordinates(&x384, &y384).is_none());

        let n512 = hex_to_array::<ESB512_FIELD_SIZE>(
            "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069",
        );
        let mut n512_minus_1 = n512;
        n512_minus_1[ESB512_FIELD_SIZE - 1] -= 1;
        let mut one512 = [0u8; ESB512_FIELD_SIZE];
        one512[ESB512_FIELD_SIZE - 1] = 1;

        assert!(Esb512SecretKey::import(&[0u8; ESB512_FIELD_SIZE]).is_none());
        assert!(Esb512SecretKey::import(&n512).is_none());
        assert!(Esb512SecretKey::import(&[0xffu8; ESB512_FIELD_SIZE]).is_none());
        assert!(Esb512SecretKey::import(&one512).is_some());
        assert!(Esb512SecretKey::import(&n512_minus_1).is_some());

        let sk512 = Esb512SecretKey::random(env.rng());
        let exp512 = sk512.export();
        assert_eq!(exp512.len(), ESB512_FIELD_SIZE);
        assert_eq!(Esb512SecretKey::import(&exp512).unwrap(), sk512);

        let (mut x512, y512) = sk512.public_key_coordinates();
        let pk512 = Esb512PublicKey::from_coordinates(&x512, &y512).unwrap();
        let sig512_a = sk512.sign_der(env.rng(), b"hedged esb512");
        let sig512_b = sk512.sign_der(env.rng(), b"hedged esb512");
        assert_ne!(sig512_a, sig512_b);
        assert!(pk512.verify_der(b"hedged esb512", &sig512_a));
        assert!(pk512.verify_der(b"hedged esb512", &sig512_b));
        let (_, s512_a) = decode_ecdsa_der::<ESB512_FIELD_SIZE>(&sig512_a).unwrap();
        let (_, s512_b) = decode_ecdsa_der::<ESB512_FIELD_SIZE>(&sig512_b).unwrap();
        let n512_half = U512::from_be_hex(
            "556ECEDC6DF4E2459FEA735719E4FE03E59846D9D9E4E9076B31CE65381984382A9F2E20A654930CA0C3308CBFD608238ED8E9C0842EED6EDAC3CB414E548034",
        );
        assert!(U512::from_be_slice(&s512_a) <= n512_half);
        assert!(U512::from_be_slice(&s512_b) <= n512_half);
        x512[63] ^= 0x01;
        assert!(Esb512PublicKey::from_coordinates(&x512, &y512).is_none());
    }
}
