use super::*;
use crate::{flr::FLR, poly};
use alloc::vec::Vec;

const ONE: i128 = 1 << 64;

#[test]
fn checked_rounding_and_limits() {
    for sign in [-1, 1] {
        for x in 0..16 {
            let even = (x >> 1) + ((x & 3) == 3) as i128;
            assert_eq!(mul(sign * x, ONE / 2), Ok(sign * even));
            assert_eq!(scale_down(sign * x, 1), Ok(sign * even));
        }
    }
    assert_eq!(mul(i128::MIN, ONE), Ok(i128::MIN));
    assert_eq!(mul(i128::MIN, -ONE), Err(Error::Overflow));
    assert_eq!(mul(i128::MAX, ONE), Ok(i128::MAX));
    assert_eq!(mul(i128::MAX, i128::MAX), Err(Error::Overflow));
    assert_eq!(mul(i128::MIN, 0), Ok(0));
    for x in [-(1i128 << 95), -ONE, -1, 0, 1, ONE, (1i128 << 95) - 1] {
        assert_eq!(Q32::store(x).unwrap().bits(), x);
    }
    for x in [-(1i128 << 95) - 1, 1i128 << 95] {
        assert_eq!(Q32::store(x), Err(Error::Overflow));
    }
}

#[test]
fn fractional_products_match_wide_arithmetic() {
    for x in [
        i128::MIN,
        i128::MIN + 1,
        -ONE - 1,
        -ONE,
        -3,
        -1,
        0,
        1,
        3,
        ONE - 1,
        ONE,
        i128::MAX,
    ] {
        for y in [1 - ONE, -ONE / 2, -1, 0, 1, ONE / 2, ONE - 1] {
            assert_eq!(Ok(mul_fraction(x, y)), mul(x, y));
        }
    }
    let mut seed = 0x822a_cf6d_ee31_9817u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for k in 0..16_384 {
        let a = ((i128::from(next())) << 64) | i128::from(next());
        let b = ((i128::from(next())) << 64) | i128::from(next());
        let c = i128::from(next());
        let d = i128::from(next());
        let f = if k & 1 == 0 { (-c, d) } else { (c, -d) };
        assert_eq!(complex_fraction((a, b), f), complex((a, b), f));
    }
}

#[test]
fn nordic_storage_and_errors() {
    assert_eq!(core::mem::size_of::<[Q32; 1024]>(), 12288);
    assert_eq!(core::mem::size_of::<[Q64; 1024]>(), 16384);
    assert_eq!(core::mem::size_of_val(&roots::SIN), 4088);
    assert_eq!(Q32::fft(&mut []), Err(Error::Degree));
    let mut f = [Q32::from_integer(i32::MAX); 512];
    assert_eq!(Q32::pointwise(&mut f, &[]), Err(Error::Degree));
    assert_eq!(Q32::fft(&mut f), Err(Error::Overflow));
    assert_eq!(Q64::ifft(&mut [Q64(i128::MAX); 512]), Err(Error::Overflow));
}

fn inputs(n: usize, mut state: u32) -> Vec<i32> {
    (0..n)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state as i32 >> 24).clamp(-127, 127)
        })
        .collect()
}

#[test]
fn transforms_match_reference() {
    for logn in [9, 10] {
        let n = 1usize << logn;
        for seed in 1..=16 {
            let a = inputs(n, seed);
            let mut reference: Vec<_> = a.iter().copied().map(FLR::from_i32).collect();
            let mut wide: Vec<_> = a.iter().copied().map(Q64::from_integer).collect();
            let mut packed: Vec<_> = a.iter().copied().map(Q32::from_integer).collect();
            poly::FFT(logn, &mut reference);
            Q64::fft(&mut wide).unwrap();
            Q32::fft(&mut packed).unwrap();
            for i in 0..n {
                assert_eq!(wide[i].bits(), packed[i].bits());
                let value = wide[i].bits() as f64 / ONE as f64;
                let expected = f64::from_le_bytes(reference[i].encode());
                assert!((expected - value).abs() < 1e-9);
            }
            poly::iFFT(logn, &mut reference);
            Q64::ifft(&mut wide).unwrap();
            Q32::ifft(&mut packed).unwrap();
            for i in 0..n {
                assert_eq!(wide[i].bits(), packed[i].bits());
                assert!((wide[i].bits() - i128::from(a[i]) * ONE).abs() < 1024);
                assert_eq!(reference[i].rint(), i64::from(a[i]));
            }
        }
    }
}

#[test]
fn exact_negacyclic_product() {
    for n in [512, 1024] {
        let a = inputs(n, 0xadc1);
        let b = inputs(n, 0x412e);
        // Direct multiplication in Z[X]/(X^n+1), independent of the FFT.
        let mut expected = alloc::vec![0i64;n];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                let p = i64::from(x) * i64::from(y);
                if i + j < n {
                    expected[i + j] += p;
                } else {
                    expected[i + j - n] -= p;
                }
            }
        }
        let mut f: Vec<_> = a.iter().copied().map(Q64::from_integer).collect();
        let mut g: Vec<_> = b.iter().copied().map(Q64::from_integer).collect();
        Q64::fft(&mut f).unwrap();
        Q64::fft(&mut g).unwrap();
        Q64::pointwise(&mut f, &g).unwrap();
        Q64::ifft(&mut f).unwrap();
        let mut packed: Vec<_> = a.iter().copied().map(Q32::from_integer).collect();
        let mut other: Vec<_> = b.iter().copied().map(Q32::from_integer).collect();
        Q32::fft(&mut packed).unwrap();
        Q32::fft(&mut other).unwrap();
        Q32::pointwise(&mut packed, &other).unwrap();
        Q32::ifft(&mut packed).unwrap();
        for (x, y) in f.iter().zip(packed) {
            assert_eq!(x.bits(), y.bits());
        }
        for (x, y) in f.iter().zip(expected) {
            assert!((x.bits() - i128::from(y) * ONE).abs() < ONE / 2);
        }
    }
}

#[test]
fn multiplication_oracle() {
    // Python unbounded integer oracle in tools/fixed_roots.py.
    use fn_dsa_comm::shake::SHAKE256;
    let mut input = SHAKE256::new();
    input.inject(b"OpenSK fixed products v1");
    input.flip();
    let mut digest = SHAKE256::new();
    for i in 0..4096 {
        let mut raw = [0u8; 32];
        input.extract(&mut raw);
        let x = i128::from_le_bytes(raw[..16].try_into().unwrap()) >> (i % 65);
        let y = i128::from_le_bytes(raw[16..].try_into().unwrap()) >> ((i * 29) % 65);
        match mul(x, y) {
            Ok(z) => {
                digest.inject(&[1]);
                digest.inject(&z.to_le_bytes());
            }
            Err(Error::Overflow) => digest.inject(&[0]),
            _ => unreachable!(),
        }
    }
    digest.flip();
    let mut got = [0u8; 32];
    digest.extract(&mut got);
    assert_eq!(got, include!("products.rs"));
}

mod sampling;
