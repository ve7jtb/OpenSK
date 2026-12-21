//! Exercise rare retry boundaries with a scripted word stream.
//! Compile as a standalone binary. No test hook is linked into keygen.
extern crate self as fn_dsa_comm;
#[path = "../../fn-dsa-kgen/src/gauss.rs"]
mod gauss;

pub trait PRNG {
    fn next_u16(&mut self) -> u16;
}

pub mod shake {
    use super::PRNG;

    #[allow(non_camel_case_types)]
    #[derive(Clone)]
    pub struct SHAKE256_PRNG32 {
        pub position: usize,
        pub odd_at: usize,
        pub odd_word: u16,
        pub windows: usize,
    }

    impl PRNG for SHAKE256_PRNG32 {
        fn next_u16(&mut self) -> u16 {
            let odd = self.position == self.odd_at;
            self.position += 1;
            if odd {
                self.odd_word
            } else {
                65534
            }
        }
    }

    impl SHAKE256_PRNG32 {
        pub fn keygen_fork(
            &mut self,
            work: &mut [u64],
            commit: bool,
            draw: impl FnOnce(&mut Self, &mut [u64]),
        ) {
            let start = self.position;
            draw(self, &mut work[25..]);
            if !commit {
                self.position = start;
            }
        }

        pub fn keygen_window(
            &mut self,
            prefix: usize,
            _: &mut [u64],
            choose: impl FnOnce(&[u16]) -> u8,
        ) {
            self.windows += 1;
            let start = self.position;
            let mut words = [0; 1055];
            for word in &mut words[..prefix + 32] {
                *word = self.next_u16().to_le();
            }
            let index = choose(&words[..prefix + 32]);
            assert!(index < 32);
            self.position = start + prefix + usize::from(index) + 1;
        }
    }
}

fn main() {
    // Zero-valued prefix. The chosen word yields +1 or -1 at the
    // designated proposal. Every other word yields zero.
    for (logn, cutoff) in [(9, 29543), (10, 28207)] {
        let n = 1 << logn;
        for accepted in 1usize..=129 {
            for sign in 0..=1 {
                let mut rng = shake::SHAKE256_PRNG32 {
                    position: 0,
                    odd_at: n - 2 + accepted,
                    odd_word: 2 * (cutoff - 1) + sign,
                    windows: 0,
                };
                let mut serial = rng.clone();
                let mut bounded = rng.clone();
                let mut actual = vec![0; n];
                let mut expected = vec![0; n];
                assert!(gauss::sample_compact(logn, &mut rng, &mut actual, &mut [0; 339], false));
                gauss::sample_f(logn, &mut serial, &mut expected);
                assert_eq!(actual, expected);
                assert_eq!(rng.position, n - 1 + accepted);
                assert_eq!(rng.position, serial.position);
                assert_eq!(rng.windows, 2 * accepted.div_ceil(64));

                // Fixed-budget calls consume at most 64 tails. Even an
                // early winner must execute the speculative second window.
                actual.fill(0);
                let ok = gauss::sample_compact(logn, &mut bounded, &mut actual, &mut [0; 339], true);
                assert_eq!(ok, accepted <= 64);
                assert_eq!(bounded.windows, 2);
                assert_eq!(bounded.position, n - 1 + accepted.min(64));
                if ok {
                    assert_eq!(actual, expected);
                }
            }
        }
    }
    println!("516 ordinary and 516 bounded scripted parity cases passed");
}
