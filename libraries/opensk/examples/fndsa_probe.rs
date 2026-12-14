// SPDX-License-Identifier: Apache-2.0
//! Release-mode measurement and interoperability harness. All inputs are public test data.
use fn_dsa::{DomainContext, HASH_ID_RAW, VerifyingKey, VerifyingKeyStandard};
use opensk::api::crypto::fndsa::{BACKEND, FnDsaSecretKey, FnDsaVariant, SELF_CHECK};
use opensk::env::{Env, test::TestEnv};
use std::time::Instant;

fn main() {
    let rounds: u32 = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "10".into())
        .parse()
        .unwrap();
    assert!(rounds > 0);
    let mut env = TestEnv::default();
    eprintln!("backend,self_check,variant,round,keygen_us,restore_us,sign_us,verify_us");
    for v in [FnDsaVariant::FnDsa512, FnDsaVariant::FnDsa1024] {
        for i in 0..rounds {
            let start = Instant::now();
            let key = FnDsaSecretKey::try_random(env.rng(), v).unwrap();
            let keygen = start.elapsed().as_micros();
            let encoded = zeroize::Zeroizing::new(key.export());
            let pk = key.public_key_bytes();
            drop(key);
            let start = Instant::now();
            let restored = FnDsaSecretKey::import(v, &encoded).unwrap();
            let restore = start.elapsed().as_micros();
            assert_eq!(restored.public_key_bytes(), pk);
            let start = Instant::now();
            let sig = restored
                .sign_with_ctx(env.rng(), b"OpenSK probe", b"kat")
                .unwrap();
            let sign = start.elapsed().as_micros();
            let start = Instant::now();
            let vk = VerifyingKeyStandard::decode(&pk).unwrap();
            assert!(vk.verify(&sig, &DomainContext(b"kat"), &HASH_ID_RAW, b"OpenSK probe"));
            let verify = start.elapsed().as_micros();
            eprintln!("{BACKEND},{SELF_CHECK},{v:?},{i},{keygen},{restore},{sign},{verify}");
            if i == 0 {
                for b in pk.iter().chain(&sig) {
                    print!("{b:02x}");
                }
                println!();
            }
        }
    }
}
