// Host measurements only. Prepared keys, message representatives, seeds
// and buffers are outside the timer. Rotate the order to limit drift.
extern crate std;
use super::*;
use std::{hint::black_box, time::Instant};

#[test]
#[ignore = "manual prepared signing benchmark, use release and one test thread"]
fn prepared_signing() {
    let names = [
        "binary64",
        "Q64",
        "Q32",
        "compact",
        "reuse",
        "roots",
        "stream",
        "cached",
        "scheduled",
    ];
    for logn in [9, 10] {
        let n = 1usize << logn;
        let mut times: [Vec<u128>; 9] = core::array::from_fn(|_| Vec::new());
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
            let mut sigs = vec![vec![0; crate::signature_size(logn)]; 9];
            for round in 0..=9 {
                let seed = [id * 17 + round as u8; 40];
                let mu = [round as u8; 64];
                for offset in 0..9 {
                    let index = (offset + round) % 9;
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
                    } else if index == 8 {
                        compact::scheduled::sign(
                            basis,
                            &stream,
                            &mu,
                            &seed,
                            sig,
                            compact::Reused {
                                work: &mut limbs,
                                point: &mut point[..n],
                                z1: &mut z1,
                            },
                        )
                        .is_ok()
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
                                        6 => compact::stream::candidate(
                                            &mut s, basis, &stream, &mu, sig, buf,
                                        ),
                                        _ => compact::stream::cached_candidate(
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
                assert!(sigs[..8].iter().all(|sig| sig == &sigs[0]));
            }
        }
        for (name, mut samples) in names.into_iter().zip(times) {
            samples.sort_unstable();
            std::println!(
                "n={n} {name} median_us={} p95_us={} count={}",
                samples[13] / 1000,
                samples[25] / 1000,
                samples.len()
            );
        }
    }
}

// Exploratory paired timing, not a constant-time test. Both classes use
// identical addresses and the same public (mu,seed) within each pair.
// The host prepares the fixture and copies it before starting the timer.
#[test]
#[ignore = "manual host timing screen, run in isolation"]
fn cached_timing_screen() {
    screen(false);
}

#[test]
#[ignore = "manual host timing screen, run in isolation"]
fn scheduled_timing_screen() {
    screen(true);
}

fn screen(scheduled: bool) {
    for logn in [9, 10] {
        let n = 1usize << logn;
        let make = |id| {
            let mut key = vec![0; crate::sign_key_size(logn)];
            let mut pk = vec![0; crate::vrfy_key_size(logn)];
            fn_dsa_kgen::keygen_with_alloc(logn, &mut Fixture(id), &mut key, &mut pk);
            let sk = SigningKeyStandard::decode(&key).unwrap();
            let basis = [&sk.f[..n], &sk.g[..n], &sk.F[..n], &sk.G[..n]];
            (
                basis.map(|x| x.to_vec()),
                signing::expand_stream(basis).unwrap(),
            )
        };
        let fixtures: Vec<_> = (1..=17).map(make).collect();
        let (mut polys, mut key) = fixtures[0].clone();
        let mut work = vec![compact::Limbs::default(); n];
        let mut point = vec![0; n];
        let mut z1 = vec![0; n];
        let mut sig = vec![0; crate::signature_size(logn)];
        let mut deltas = Vec::new();
        let mut order = 0xa23189efu32;
        let mut rejects = [0; 2];
        for i in 0..136usize {
            order ^= order << 13;
            order ^= order >> 17;
            order ^= order << 5;
            let mut ns = [0.; 2];
            for j in 0..2 {
                let class = j ^ (order as usize & 1);
                let (src, k) = &fixtures[class * (1 + i % 16)];
                for (dst, src) in polys.iter_mut().zip(src) {
                    dst.copy_from_slice(src);
                }
                key.copy_from_slice(k);
                let basis = polys.each_ref().map(|p| p.as_slice());
                let mut s = Sampler::new(n, &[i as u8; 41]).unwrap();
                let mu = [i as u8; 64];
                let start = Instant::now();
                let buf = compact::Reused {
                    work: &mut work,
                    point: &mut point,
                    z1: &mut z1,
                };
                let accepted = if scheduled {
                    match compact::scheduled::sign(basis, &key, &mu, &[i as u8; 40], &mut sig, buf)
                    {
                        Ok(()) => true,
                        Err(Error::RetryLimit) => false,
                        Err(e) => panic!("{e:?}"),
                    }
                } else {
                    compact::stream::cached_candidate(&mut s, basis, &key, &mu, &mut sig, buf)
                        .unwrap()
                };
                black_box((&sig, accepted));
                ns[class] = start.elapsed().as_nanos() as f64;
                if i >= 8 && !accepted {
                    rejects[class] += 1;
                }
            }
            if i >= 8 {
                deltas.push(ns[0] - ns[1]);
            }
        }
        let count = deltas.len() as f64;
        let mean = deltas.iter().sum::<f64>() / count;
        let variance = deltas.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (count - 1.);
        std::println!(
            "n={n} pairs={count} fixed_minus_varying_us={:.2} paired_t={:.3} rejected={rejects:?}",
            mean / 1000.,
            mean / (variance / count).sqrt()
        );
    }
}

#[test]
#[ignore = "manual scheduled retry frequency screen, use release"]
fn retry_frequency() {
    for logn in [9, 10] {
        let n = 1usize << logn;
        let mut selected = [0usize; 4];
        let mut exhausted = 0;
        for id in 1..=4u8 {
            let mut key = vec![0; crate::sign_key_size(logn)];
            let mut pk = vec![0; crate::vrfy_key_size(logn)];
            fn_dsa_kgen::keygen_with_alloc(logn, &mut Fixture(id), &mut key, &mut pk);
            let sk = SigningKeyStandard::decode(&key).unwrap();
            let basis = [&sk.f[..n], &sk.g[..n], &sk.F[..n], &sk.G[..n]];
            let stream = signing::expand_stream(basis).unwrap();
            let mut work = vec![compact::Limbs::default(); n];
            let mut point = vec![0; n];
            let mut z1 = vec![0; n];
            let mut sig = vec![0; crate::signature_size(logn)];
            for i in 0..=255u8 {
                let mut seed = [0x53; 40];
                seed[..2].copy_from_slice(&[id, i]);
                let mut nonce = [0; 40];
                match compact::scheduled::sign(
                    basis,
                    &stream,
                    &[i; 64],
                    &seed,
                    &mut sig,
                    compact::Reused {
                        work: &mut work,
                        point: &mut point,
                        z1: &mut z1,
                    },
                ) {
                    Ok(()) => {
                        let counter = (0..compact::scheduled::attempt_count(n))
                            .find(|&c| {
                                Sampler::scheduled(n, &seed, c)
                                    .unwrap()
                                    .next_bytes(&mut nonce);
                                sig[1..41] == nonce
                            })
                            .unwrap();
                        selected[counter as usize] += 1;
                    }
                    Err(Error::RetryLimit) => {
                        assert!(sig.iter().all(|&b| b == 0));
                        exhausted += 1;
                    }
                    Err(e) => panic!("unexpected error {e:?}"),
                }
            }
        }
        std::println!("n={n} trials=1024 selected={selected:?} exhausted={exhausted}");
    }
}
