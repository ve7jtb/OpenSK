use super::*;
use crate::{sampler::Sampler as Reference, SigningKey, SigningKeyStandard};
use alloc::vec;
use fn_dsa_comm::shake::SHAKE256_PRNG;

fn as_float(x: FLR) -> f64 {
    f64::from_le_bytes(x.encode())
}
fn raw(x: FLR) -> i128 {
    (as_float(x) * ONE as f64) as i128
}
fn close(x: i128, y: FLR) {
    let diff = (x as f64 / ONE as f64 - as_float(y)).abs();
    assert!(diff < 1e-8, "error {diff} at {}", as_float(y));
}

#[test]
fn scalar_boundaries() {
    for x in [i128::MIN, -1, 0, 1, i128::MAX] {
        assert_eq!(arithmetic::div(x, ONE), Ok(x));
    }
    assert_eq!(arithmetic::div(i128::MIN, -ONE), Err(Error::Overflow));
    assert_eq!(arithmetic::div(i128::MAX, 1), Err(Error::Overflow));
    assert_eq!(arithmetic::div(i128::MIN, i128::MIN), Ok(ONE));
    assert_eq!(arithmetic::div(1, 0), Err(Error::DivisionByZero));
    assert_eq!(arithmetic::sqrt(-1), Err(Error::NegativeRoot));
    assert_eq!(arithmetic::sqrt(0), Ok(0));
    assert_eq!(arithmetic::sqrt(1), Ok(1 << 32));
    for (a, b) in [(1, 0), (3, 2), (5, 2), (-3, -2)] {
        assert_eq!(arithmetic::div(a, 2 * ONE), Ok(b));
    }
    assert_eq!(
        Q32::from_integer(i32::MIN).checked_div(Q32::from_integer(-1)),
        Err(Error::Overflow)
    );
    for i in 1..=512 {
        let x = FLR::scaled(i * 7381, -8);
        let y = FLR::scaled(i + 7, -4);
        let check = |a, b| {
            close(a, x / y);
            close(b, x.sqrt());
        };
        macro_rules! compare {
            ($t:ty) => {{
                let a = <$t>::from_bits(raw(x)).unwrap();
                let b = <$t>::from_bits(raw(y)).unwrap();
                check(
                    a.checked_div(b).unwrap().bits(),
                    a.checked_sqrt().unwrap().bits(),
                );
            }};
        }
        compare!(Q32);
        compare!(Q64);
    }
}

#[test]
fn gaussian_known_answers() {
    use crate::sampler::tests::*;
    let mut a = Sampler::new(512, &KAT_SAMPLER_512_SEED).unwrap();
    let mut b = Sampler::new(512, &KAT_SAMPLER_512_SEED).unwrap();
    let mut ref_s = Reference::<SHAKE256_PRNG>::new(9, &KAT_SAMPLER_512_SEED);
    let mut nonce = [0; 40];
    for s in [&mut a, &mut b] {
        s.next_bytes(&mut nonce);
        assert_eq!(nonce, KAT_SAMPLER_512_NONCE);
    }
    ref_s.next_bytes(&mut nonce);
    for i in 0..KAT_SAMPLER_512_OUT.len() {
        let mu = KAT_SAMPLER_512_MU[i];
        let inv = KAT_SAMPLER_512_INVSIGMA[i];
        let expected = ref_s.next(mu, inv);
        assert_eq!(expected, KAT_SAMPLER_512_OUT[i] as i32);
        assert_eq!(
            Q64::gaussian(&mut a, Q64(raw(mu)), Q64(raw(inv))),
            Ok(expected)
        );
        assert_eq!(
            Q32::gaussian(
                &mut b,
                Q32::store(raw(mu)).unwrap(),
                Q32::store(raw(inv)).unwrap()
            ),
            Ok(expected)
        );
    }
    for invalid in [-1, 0, ONE / 2, ONE] {
        assert_eq!(a.sample(0, invalid), Err(Error::InvalidSigma));
    }
}

#[test]
fn split_merge_and_ldl() {
    for logn in 1..=10 {
        let n = 1 << logn;
        let v: Vec<_> = inputs(n, 91).into_iter().map(FLR::from_i32).collect();
        let mut parts = vec![FLR::ZERO; n];
        let (even, odd) = parts.split_at_mut(n / 2);
        poly::poly_split_fft(logn, even, odd, &v);
        let mut merged = vec![FLR::ZERO; n];
        poly::poly_merge_fft(logn, &mut merged, even, odd);
        let mut a = vec![FLR::ZERO; n];
        a[..n / 2].fill(FLR::from_i32(512));
        let mut b = v.clone();
        let mut c = a.clone();
        poly::poly_LDL_fft(logn, &a, &mut b, &mut c);
        macro_rules! compare {
            ($t:ty) => {{
                let convert = |f: &[FLR]| -> Vec<$t> {
                    f.iter()
                        .map(|&x| <$t>::from_bits(raw(x)).unwrap())
                        .collect()
                };
                let mut buf = convert(&v);
                let mut out = convert(&a);
                <$t>::split(&buf, &mut out).unwrap();
                for i in 0..n {
                    close(out[i].bits(), parts[i]);
                }
                <$t>::merge(&out, &mut buf).unwrap();
                for i in 0..n {
                    close(buf[i].bits(), merged[i]);
                }
                let mut off = convert(&v);
                let mut diag = convert(&a);
                <$t>::ldl(&convert(&a), &mut off, &mut diag).unwrap();
                for i in 0..n {
                    close(off[i].bits(), b[i]);
                    close(diag[i].bits(), c[i]);
                }
            }};
        }
        compare!(Q32);
        compare!(Q64);
    }
    let zero = [Q32::default(); 2];
    let one = [Q32::from_integer(1); 2];
    assert_eq!(
        Q32::ldl(&zero, &mut one.clone(), &mut one.clone()),
        Err(Error::NonPositivePivot)
    );
    assert_eq!(
        Q32::ldl(&one, &mut one.clone(), &mut one.clone()),
        Err(Error::NonPositivePivot)
    );
    assert_eq!(Q32::split(&one, &mut []), Err(Error::Degree));
}

// Reproducible, public fixtures only. Key generation consumes one 32-byte seed.
struct Fixture(u8);
impl crate::CryptoRng for Fixture {}
impl crate::RngCore for Fixture {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        assert!(matches!(dst.len(), 32 | 40));
        dst.fill(self.0);
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), crate::RngError> {
        self.fill_bytes(dst);
        Ok(())
    }
}

fn reference(sk: &SigningKeyStandard, hm: &[u16], seed: &[u8]) -> (Vec<FLR>, [u8; 32]) {
    let n = hm.len();
    let logn = n.trailing_zeros();
    let mut basis = vec![FLR::ZERO; 4 * n];
    crate::compute_basis_inner(
        logn,
        &sk.f[..n],
        &sk.g[..n],
        &sk.F[..n],
        &sk.G[..n],
        &mut basis,
    );
    let mut cols = basis.chunks_exact(n);
    let (x, y, u, v) = (
        cols.next().unwrap(),
        cols.next().unwrap(),
        cols.next().unwrap(),
        cols.next().unwrap(),
    );
    let dot = |a: &[FLR], b: &[FLR], c: &[FLR], d: &[FLR]| {
        let mut left = a.to_vec();
        let mut right = b.to_vec();
        poly::poly_muladj_fft(logn, &mut left, c);
        poly::poly_muladj_fft(logn, &mut right, d);
        poly::poly_add(logn, &mut left, &right);
        left
    };
    let mut a = dot(x, y, x, y);
    let mut b = dot(x, y, u, v);
    let mut c = dot(u, v, u, v);
    let mut t0: Vec<_> = hm.iter().map(|&w| FLR::from_i32(w.into())).collect();
    poly::FFT(logn, &mut t0);
    let mut t1 = t0.clone();
    poly::poly_mul_fft(logn, &mut t0, v);
    poly::poly_mulconst(logn, &mut t0, crate::INV_Q);
    poly::poly_mul_fft(logn, &mut t1, y);
    poly::poly_mulconst(logn, &mut t1, -crate::INV_Q);
    let mut s = Reference::<SHAKE256_PRNG>::new(logn, seed);
    s.next_bytes(&mut [0; 40]);
    s.ffsamp_fft(
        &mut t0,
        &mut t1,
        &mut a,
        &mut b,
        &mut c,
        &mut vec![FLR::ZERO; 4 * n],
    );
    let mut tail = [0; 32];
    s.next_bytes(&mut tail);
    t0.extend(t1);
    (t0, tail)
}

fn fixed_tree<T: Lane + Default>(
    sk: &SigningKeyStandard,
    hm: &[u16],
    seed: &[u8],
) -> (Vec<i128>, [u8; 32]) {
    let n = hm.len();
    let mut a = vec![T::default(); n];
    let mut b = a.clone();
    let mut c = a.clone();
    let mut t0 = a.clone();
    let mut t1 = a.clone();
    signing::prepare(
        [&sk.f[..n], &sk.g[..n], &sk.F[..n], &sk.G[..n]],
        hm,
        [&mut a, &mut b, &mut c],
        [&mut t0, &mut t1],
    )
    .unwrap();
    let mut s = Sampler::new(n, seed).unwrap();
    s.next_bytes(&mut [0; 40]);
    let mut tmp = vec![T::default(); s.scratch_len()];
    tree::sample_tree(&mut s, &mut t0, &mut t1, &mut a, &mut b, &mut c, &mut tmp).unwrap();
    let mut tail = [0; 32];
    s.next_bytes(&mut tail);
    (t0.into_iter().chain(t1).map(Lane::raw).collect(), tail)
}

#[test]
fn recursive_sampler_matches_reference() {
    for logn in [9, 10] {
        let n = 1 << logn;
        for i in 1..=if cfg!(debug_assertions) { 4 } else { 32 } {
            let mut key = vec![0; crate::sign_key_size(logn)];
            let mut pk = vec![0; crate::vrfy_key_size(logn)];
            fn_dsa_kgen::keygen_with_alloc(logn, &mut Fixture(i), &mut key, &mut pk);
            let sk = SigningKeyStandard::decode(&key).unwrap();
            let basis = [&sk.f[..n], &sk.g[..n], &sk.F[..n], &sk.G[..n]];
            let roots = signing::expand_roots(basis).unwrap();
            assert_eq!(roots.len() * 8 + 4 * n, 24 * n);
            let streamed = signing::expand_stream(basis).unwrap();
            assert_eq!(streamed, &roots[n..]);
            compact::stream::compare_filter(basis, &roots);
            assert_eq!(streamed.len() * 8 + 4 * n, 16 * n);
            compact::regenerate::compare(&roots, &signing::expand(basis).unwrap(), n);
            let seed = [i; 41];
            let mut rng = Sampler::new(n, &seed).unwrap();
            let mut nonce = [0; 40];
            rng.next_bytes(&mut nonce);
            let mut hm = vec![0; n];
            fn_dsa_comm::hash_to_point(&nonce, &[i; 64], &mut hm);
            let (mut reference, tail) = reference(&sk, &hm, &seed);
            let (wide, after) = fixed_tree::<Q64>(&sk, &hm, &seed);
            let (packed, after_packed) = fixed_tree::<Q32>(&sk, &hm, &seed);
            assert_eq!(after, tail);
            assert_eq!(after_packed, tail);
            for j in 0..2 * n {
                assert_eq!(wide[j], packed[j]);
                close(wide[j], reference[j]);
            }
            let mut coefficients: Vec<_> = wide.into_iter().map(Q64).collect();
            for (r, f) in reference.chunks_mut(n).zip(coefficients.chunks_mut(n)) {
                poly::iFFT(logn, r);
                Q64::ifft(f).unwrap();
                for j in 0..n {
                    assert!((f[j].bits() - i128::from(r[j].rint()) * ONE).abs() < ONE / 2);
                }
            }
        }
    }
}

#[test]
fn short_scratch_is_rejected() {
    for n in [512, 1024] {
        let mut s = Sampler::new(n, b"scratch").unwrap();
        let mut tmp = vec![Q32::default(); s.scratch_len() - 1];
        let mut buffer = vec![Q32::default(); 5 * n];
        let mut chunks = buffer.chunks_exact_mut(n);
        let mut next = || chunks.next().unwrap();
        assert_eq!(
            Q32::sample_fft(&mut s, [next(), next()], [next(), next(), next()], &mut tmp),
            Err(Error::ScratchTooSmall)
        );
        assert!(buffer.iter().all(|v| v.bits() == 0));
    }
}

#[test]
fn division_and_sqrt_oracle() {
    use fn_dsa_comm::shake::SHAKE256;
    let mut input = SHAKE256::new();
    input.inject(b"OpenSK fixed division v1");
    input.flip();
    let mut digest = SHAKE256::new();
    for i in 0..4096 {
        let mut raw = [0; 32];
        input.extract(&mut raw);
        let x = i128::from_le_bytes(raw[..16].try_into().unwrap());
        let y = i128::from_le_bytes(raw[16..].try_into().unwrap()) >> (i % 125);
        match arithmetic::div(x, y) {
            Ok(q) => {
                digest.inject(&[1]);
                digest.inject(&q.to_le_bytes());
            }
            Err(Error::Overflow) => digest.inject(&[0]),
            Err(Error::DivisionByZero) => digest.inject(&[2]),
            _ => unreachable!(),
        }
        let a = (x >> (i % 127)).abs();
        digest.inject(&arithmetic::sqrt(a).unwrap().to_le_bytes());
    }
    digest.flip();
    let mut got = [0; 32];
    digest.extract(&mut got);
    assert_eq!(got, include!("../division.rs"));
}

#[test]
fn signature_vectors() {
    extern crate std;
    use std::io::Write;
    let mut vectors =
        std::env::var_os("FN_DSA_FIXED_VECTORS").map(|path| std::fs::File::create(path).unwrap());
    let ctx = crate::DomainContext(b"kat");
    let msg = b"OpenSK probe";
    for logn in [9, 10] {
        let n = 1 << logn;
        let len = 7 * n - 4;
        for i in 1..=if cfg!(debug_assertions) { 4 } else { 32 } {
            let mut key = vec![0; crate::sign_key_size(logn)];
            let mut pk = vec![0; crate::vrfy_key_size(logn)];
            fn_dsa_kgen::keygen_with_alloc(logn, &mut Fixture(i), &mut key, &mut pk);
            // The QEMU keygen harness supplies public deterministic pairs.
            // Check the host oracle before using the guest bytes for signing.
            if let Some(dir) = std::env::var_os("FN_DSA_QEMU_KEYS") {
                if i <= 8 {
                    let pair = std::fs::read(
                        std::path::Path::new(&dir).join(std::format!("pair-{n}-{i}.bin")),
                    )
                    .unwrap();
                    let (guest_sk, guest_pk) = pair.split_at(key.len());
                    assert_eq!(guest_sk, key);
                    assert_eq!(guest_pk, pk);
                    key.copy_from_slice(guest_sk);
                    pk.copy_from_slice(guest_pk);
                }
            }
            let mut reference = vec![0; crate::signature_size(logn)];
            let r = 255 - i;
            crate::sign_with_alloc(
                &key,
                &mut Fixture(r),
                &ctx,
                &crate::HASH_ID_RAW,
                msg,
                &mut reference,
            )
            .unwrap();
            use signing::Backend::{Cached, Compact, Full, Reused, Roots, Stream};
            macro_rules! compare {
                ($t:ty,$variant:ident,$len:expr,$lane:ty) => {{
                    let mut sig = vec![0; reference.len()];
                    let mut work = vec![<$t>::default(); $len];
                    if i == 1 {
                        assert_eq!(
                            signing::sign::<$lane>(
                                &key,
                                &[r; 40],
                                &ctx,
                                msg,
                                &mut sig,
                                $variant(&mut work[..$len - 1])
                            ),
                            Err(Error::ScratchTooSmall)
                        );
                    }
                    let trace = signing::sign::<$lane>(
                        &key,
                        &[r; 40],
                        &ctx,
                        msg,
                        &mut sig,
                        $variant(&mut work),
                    )
                    .unwrap();
                    assert!(sig == reference, "{} logn={logn} key={i}", stringify!($t));
                    if let Some(file) = vectors.as_mut() {
                        writeln!(file, "{}{}", hex::encode(&pk), hex::encode(&sig)).unwrap();
                    }
                    trace
                }};
            }
            let packed = compare!(Q32, Full, len, Q32);
            assert_eq!(packed, compare!(Q64, Full, len, Q64));
            assert_eq!(packed, compare!(compact::Word, Compact, n, Q32));
            assert_eq!(packed, compare!(compact::Limbs, Reused, n, Q32));
            assert_eq!(packed, compare!(compact::Limbs, Roots, n, Q32));
            assert_eq!(packed, compare!(compact::Limbs, Stream, n, Q32));
            assert_eq!(packed, compare!(compact::Limbs, Cached, n, Q32));
            let sk = SigningKeyStandard::decode(&key).unwrap();
            let basis = [&sk.f[..n], &sk.g[..n], &sk.F[..n], &sk.G[..n]];
            let stream = signing::expand_stream(basis).unwrap();
            let mut arena = vec![u64::MAX; 2 * n];
            let mut slot = vec![0u64; 2 * n];
            let mut hashes = [0u8; 104];
            let mut pair = key.clone();
            pair.extend_from_slice(&pk);
            for (dst, chunk) in arena[n..].iter_mut().zip(pair.chunks(8)) {
                let mut word = [0u8; 8];
                word[..chunk.len()].copy_from_slice(chunk);
                *dst = u64::from_ne_bytes(word);
            }
            crate::fixed::expansion::expand(&mut arena, &mut slot, &mut hashes).unwrap();
            assert!(arena.iter().all(|&x| x == 0));
            assert_eq!(&hashes[..64], &sk.hashed_vrfy_key);
            assert_eq!(&hashes[64..], &sk.hashed_sign_key);
            for (x, y) in slot[..n / 2]
                .iter()
                .flat_map(|x| x.to_ne_bytes())
                .zip(basis.iter().flat_map(|p| p.iter()))
            {
                assert_eq!(x as i8, *y);
            }
            assert!(slot[n / 2..]
                .iter()
                .zip(&stream)
                .all(|(&x, &y)| x as i64 == y));
            if i == 1 {
                for pos in [0, key.len() - 1, key.len()] {
                    arena.fill(0);
                    for (j, &byte) in pair.iter().enumerate() {
                        let mut word = arena[n + j / 8].to_ne_bytes();
                        word[j % 8] = byte ^ u8::from(j == pos);
                        arena[n + j / 8] = u64::from_ne_bytes(word);
                    }
                    slot.fill(u64::MAX);
                    hashes.fill(0xff);
                    assert_eq!(
                        crate::fixed::expansion::expand(&mut arena, &mut slot, &mut hashes),
                        Err(crate::fixed::Error::InvalidKey)
                    );
                    assert!(arena.iter().chain(&slot).all(|&x| x == 0));
                    assert_eq!(hashes, [0; 104]);
                }
            }
            let mu = crate::compute_mu(&sk.hashed_vrfy_key, &ctx, &crate::HASH_ID_RAW, msg);
            let mut sh = crate::SHAKE256::new();
            sh.inject(&sk.hashed_sign_key);
            sh.inject(&mu);
            sh.inject(&[r; 40]);
            sh.flip();
            let mut seed = [0; 40];
            sh.extract(&mut seed);
            if i == 1 || (i <= 8 && std::env::var_os("FN_DSA_QEMU_KEYS").is_some()) {
                if let Some(dir) = std::env::var_os("FN_DSA_ARM_FIXTURES") {
                    let mut data = vec![];
                    for poly in basis {
                        data.extend(poly.iter().map(|&v| v as u8));
                    }
                    for &v in &stream {
                        data.extend_from_slice(&v.to_le_bytes());
                    }
                    assert_eq!(data.len(), 16 * n);
                    data.extend_from_slice(&mu);
                    data.extend_from_slice(&seed);
                    data.extend_from_slice(&pk);
                    let file = if i == 1 {
                        std::format!("fixture-{n}")
                    } else {
                        std::format!("fixture-{n}-{i}")
                    };
                    std::fs::write(std::path::Path::new(&dir).join(file), data).unwrap();
                }
            }
            let count = if n == 512 { 3 } else { 4 };
            assert_eq!(compact::scheduled::attempt_count(n), count);
            let mut check_scheduled = |seed: [u8; 40], skip: u8| {
                let mut sig = vec![0; reference.len()];
                let mut work = vec![compact::Limbs::default(); n];
                let mut hm = vec![0; n];
                let mut z1 = vec![0; n];
                if skip == 0 {
                    compact::scheduled::sign(
                        basis,
                        &stream,
                        &mu,
                        &seed,
                        &mut sig,
                        compact::Reused {
                            work: &mut work,
                            point: &mut hm,
                            z1: &mut z1,
                        },
                    )
                    .unwrap();
                    assert!(
                        work.as_flattened().iter().all(|&v| v == 0)
                            && hm.iter().all(|&v| v == 0)
                            && z1.iter().all(|&v| v == 0)
                    );
                } else {
                    let mut seen = 0;
                    compact::scheduled::attempts(
                        basis,
                        &stream,
                        &mu,
                        &seed,
                        &mut sig,
                        &mut work,
                        &mut hm,
                        &mut z1,
                        &mut |counter| {
                            assert_eq!(counter, seen);
                            seen += 1;
                            counter >= skip
                        },
                    )
                    .unwrap();
                    assert_eq!(seen, count);
                }
                // Replay the new randomness schedule through the original Q64
                // tree, ordinary hash-to-point and ordinary compressor.
                let mut expected = vec![0; sig.len()];
                let mut accepted = None;
                for counter in skip..count {
                    let mut s = Sampler::scheduled(n, &seed, counter).unwrap();
                    if signing::full_candidate(
                        &mut s,
                        basis,
                        &mu,
                        &mut expected,
                        &mut vec![Q64::default(); len],
                        &mut hm,
                        [&mut vec![0; n], &mut z1, &mut vec![0; n]],
                    )
                    .unwrap()
                        && !s.exhausted
                    {
                        accepted = Some(counter);
                        break;
                    }
                }
                assert!(
                    accepted.is_some() && sig == expected,
                    "scheduled logn={logn} key={i}"
                );
                if let Some(file) = vectors.as_mut() {
                    writeln!(file, "{}{}", hex::encode(&pk), hex::encode(&sig)).unwrap();
                }
                accepted.unwrap()
            };
            check_scheduled(seed, 0);
            // Public prepared seeds chosen for a natural first rejection.
            // The independent verifier also receives the second signatures.
            if i == 1 {
                let index: u32 = if logn == 9 { 7819 } else { 306 };
                let mut retry_seed = [0; 40];
                retry_seed[..4].copy_from_slice(&index.to_le_bytes());
                assert_eq!(check_scheduled(retry_seed, 0), 1);
                // Exercise every later slot with valid signatures, even
                // when consecutive natural rejections are too rare.
                for skip in 2..count {
                    assert_eq!(check_scheduled(seed, skip), skip);
                }
            }
        }
    }
}

#[test]
fn reconstruction_checks() {
    for (v, want) in [(1, 0), (3, 2), (-1, 0), (-3, -2), (5, 2)] {
        assert_eq!(scale_down(v * (ONE / 2), 64), Ok(want));
    }
    for n in [512, 1024] {
        let mut f = vec![0i8; n];
        let zero = vec![0i8; n];
        let mut z = vec![0i16; n];
        let mut out = vec![0i16; n];
        let mut hm = vec![0u16; n];
        f[n - 1] = 1;
        z[1] = 840;
        let basis = [&f[..], &zero, &zero, &zero];
        assert_eq!(reconstruct(basis, [&z, &z], &hm, &mut out), Ok(true));
        assert_eq!(out[0], -840);
        assert_eq!(
            reconstruct(basis, [&z, &z[1..]], &hm, &mut out),
            Err(Error::Degree)
        );
        z[1] = 841;
        assert_eq!(reconstruct(basis, [&z, &z], &hm, &mut out), Ok(false));
        z.fill(0);
        hm[0] = 841;
        assert_eq!(reconstruct(basis, [&z, &z], &hm, &mut out), Ok(false));
        hm.fill(500);
        assert_eq!(reconstruct(basis, [&z, &z], &hm, &mut out), Ok(false));
    }
}

mod benchmark;
