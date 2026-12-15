// Host measurements only. Prepared keys, message representatives, seeds
// and buffers are outside the timer. Rotate the order to limit drift.
extern crate std;
use super::*;
use std::{hint::black_box, time::Instant};

#[test]
#[ignore = "manual prepared signing benchmark, use release and one test thread"]
fn prepared_signing() {
    let names = [
        "binary64", "Q64", "Q32", "compact", "reuse", "roots", "stream",
    ];
    for logn in [9, 10] {
        let n = 1usize << logn;
        let mut times: [Vec<u128>; 7] = core::array::from_fn(|_| Vec::new());
        for id in 1..=3u8 {
            let mut key = vec![0; crate::sign_key_size(logn)];
            let mut pk = vec![0; crate::vrfy_key_size(logn)];
            fn_dsa_kgen::keygen_with_alloc(logn, &mut Fixture(id), &mut key, &mut pk);
            let sk = SigningKeyStandard::decode(&key).unwrap();
            let [f, g, big_f, big_g] = [&sk.f[..n], &sk.g[..n], &sk.F[..n], &sk.G[..n]];
            let basis = [f, g, big_f, big_g];
            let tree = signing::expand(basis).unwrap();
            let roots = signing::expand_roots(basis).unwrap();
            let stream = signing::expand_stream(basis).unwrap();
            let mut q64 = vec![Q64::default(); 7 * n - 4];
            let mut q32 = vec![Q32::default(); 7 * n - 4];
            let mut word = vec![compact::Word::default(); n];
            let mut limbs = vec![compact::Limbs::default(); n];
            let mut flr = vec![FLR::ZERO; 9 * n];
            let mut point = vec![0; 2 * n];
            let mut z0 = vec![0; n];
            let mut z1 = vec![0; n];
            let mut s2 = vec![0; n];
            let mut sigs = vec![vec![0; crate::signature_size(logn)]; 7];
            for round in 0..=7 {
                let seed = [id * 17 + round as u8; 40];
                let mu = [round as u8; 64];
                for offset in 0..7 {
                    let index = (offset + round) % 7;
                    let sig = &mut sigs[index];
                    let start = Instant::now();
                    let ok = if index == 0 {
                        crate::sign_inner::<SHAKE256_PRNG>(
                            logn,
                            &seed,
                            f,
                            g,
                            big_f,
                            big_g,
                            &mu,
                            sig,
                            #[cfg(not(feature = "small_context"))]
                            &sk.basis[..4 * n],
                            &mut s2,
                            &mut point,
                            &mut flr,
                        )
                    } else {
                        let mut input = [0; 41];
                        input[..40].copy_from_slice(&seed);
                        let mut accepted = false;
                        for counter in 0..27 {
                            input[40] = counter;
                            let mut s = Sampler::new(n, &input).unwrap();
                            let hm = &mut point[..n];
                            accepted = match index {
                                1 => signing::full_candidate(
                                    &mut s,
                                    basis,
                                    &mu,
                                    sig,
                                    &mut q64,
                                    hm,
                                    [&mut z0, &mut z1, &mut s2],
                                ),
                                2 => signing::full_candidate(
                                    &mut s,
                                    basis,
                                    &mu,
                                    sig,
                                    &mut q32,
                                    hm,
                                    [&mut z0, &mut z1, &mut s2],
                                ),
                                3 => compact::candidate(
                                    &mut s,
                                    basis,
                                    &tree,
                                    &mu,
                                    sig,
                                    compact::Buffers {
                                        work: &mut word,
                                        point: hm,
                                        samples: [&mut z0, &mut z1],
                                        s2: &mut s2,
                                    },
                                ),
                                _ => {
                                    let buf = compact::Reused {
                                        work: &mut limbs,
                                        point: hm,
                                        z1: &mut z1,
                                    };
                                    match index {
                                        4 => compact::reused_candidate(
                                            &mut s, basis, &tree, &mu, sig, buf,
                                        ),
                                        5 => compact::regenerate::candidate(
                                            &mut s, basis, &roots, &mu, sig, buf,
                                        ),
                                        _ => compact::stream::candidate(
                                            &mut s, basis, &stream, &mu, sig, buf,
                                        ),
                                    }
                                }
                            }
                            .unwrap();
                            if accepted {
                                break;
                            }
                        }
                        accepted
                    };
                    black_box(&*sig);
                    let elapsed = start.elapsed().as_nanos();
                    assert!(ok);
                    if round != 0 {
                        times[index].push(elapsed);
                    }
                }
                assert!(sigs.iter().all(|sig| sig == &sigs[0]));
            }
        }
        for (name, mut samples) in names.into_iter().zip(times) {
            samples.sort_unstable();
            std::println!(
                "n={n} {name} median_us={} p95_us={} count={}",
                samples[10] / 1000,
                samples[19] / 1000,
                samples.len()
            );
        }
    }
}
