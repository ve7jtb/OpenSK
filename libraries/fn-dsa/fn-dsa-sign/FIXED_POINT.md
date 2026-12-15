# Experimental fixed-point FN-DSA polynomial arithmetic and sampling

Enable `experimental_fixed` on `fn-dsa-sign` for public-input experiments.
The feature exposes `fixed::Q64` and `fixed::Q32` alongside the existing
binary64 signer. It does not change signing, key acceptance, credential
decoding, algorithm identifiers or build identity. Neither type is ready for
secret material. Overflow checks and rounding use data-dependent control flow.

## Arithmetic contract

Both formats have 64 fractional bits. Q64 stores a signed 128-bit integer.
Q32 stores a signed 96-bit integer in three 32-bit words and checks the
range on each write. Both use wide intermediates. Scalar multiplication
rounds once to nearest with ties to even. Complex multiplication rounds
each scalar product before adding or subtracting. The inverse transform
defers division by n/2 until the last stage has finished. These are provisional
choices for reproducible experiments, with no claim of FIPS 206 equivalence.

The in-place FFT accepts 512 or 1024 real coefficients and uses the same
split real/imaginary representation as the binary64 implementation.
Pointwise multiplication overwrites its first operand. All buffers belong
to the caller. On overflow, discard the partial output. A successful run
checks only that input, and does not establish bounds for arbitrary keys.

## Decomposition and sampling

Division performs 192 restoring steps, then rounds to nearest with ties
to even. Square root consumes 96 bit pairs and rounds from the exact
remainder. Split and merge take consecutive half-length spectra down to
degree two. LDL reads the real halves of the diagonal polynomials, divides
each complex component directly by the pivot and rejects nonpositive
pivots. The reference multiplies by a rounded reciprocal.

`fixed::Sampler` accepts degree 512 or 1024 and a public test seed.
The base Gaussian draw and SHAKE byte stream come from the original
sampler. Centering, variance, exponential approximation and acceptance
use integer arithmetic. The test harness consumes the same 40 nonce
bytes as the reference. Invalid scale factors and exhausted retries
(256 proposals per scalar) return errors. Discard all outputs and sampler
state after an error. Comparisons, rejection, branches and the exponent
reduction loop remain variable-time.

`sample_fft` consumes two targets and three Gram polynomials in FFT form.
It traverses the right subtree first, reusing the imaginary half of D00
for the third right diagonal. Once that subtree returns, D11 can hold
the merged sample. After updating the left target, L10 can hold the third
left diagonal. The two recursive calls reuse the same temporary slices.
Scratch is S(2) = 0 and S(n) = n + S(n/2) = 2n - 4 scalar elements.
The arithmetic and sampler allocate no heap buffers.

## nRF52840 DK budget

Firmware 260 measured 106,952 bytes of stack used out of 188,416, including
the existing 72 KiB FFT buffer. FN-DSA-1024 requested 51,213 live heap bytes
at peak out of a 66,928-byte heap, before allocator overhead. The high-water
marks can occur at different times. Avoid new heap allocations.

| Format | One 1024-element polynomial | Nine polynomials | Projected stack remaining |
|---|---:|---:|---:|
| Binary64 | 8 KiB | 72 KiB | 81,464 B measured |
| Q64 | 16 KiB | 144 KiB | 7,736 B |
| Q32 | 12 KiB | 108 KiB | 44,600 B |

Projections replace only the existing workspace and hold other stack use
constant. The prototype does not allocate a nine-polynomial buffer. The
4,088-byte sine table is read-only. With nightly-2026-06-03, release mode
and the command below, the compiler reports individual transform frames
of 352 B for Q32 and 384 B for Q64, and 136 B for complex multiplication.
These exclude callers, deeper calls, interrupts and caller-owned data.
Measure the integrated signer on hardware before choosing a layout.

### Sampling phase alone

The table above models a direct nine-polynomial replacement. The new
sampling phase needs 7n - 4 elements including targets, Gram and scratch.

| Degree | Scratch elements | Q32 total bytes | Q64 total bytes |
|---|---:|---:|---:|
| 512 | 1,020 | 42,960 | 57,280 |
| 1024 | 2,044 | 85,968 | 114,624 |

The binary64 sampler currently uses 73,728 bytes at degree 1024. The
packed layout adds 12,240 bytes for that phase. The other signing phases
still need their own lifetime analysis before shrinking the full workspace.
The Cortex-M4 compiler reports 152 B per recursive Q32 frame and 176 B
per Q64 frame, up to ten frames at degree 1024. The Gaussian scalar frame
is 264 B. These are object-file estimates for individual functions.
The fixed-point sampler has not been measured on a live board.

## Reproduction

Use a copy of the libraries directory outside the nightly root manifest
for stable Cargo, as the binary64 CI jobs do. Run from this crate.

```sh
python3 tools/fixed_roots.py --check
for profile in small_context div_emu,sqrt_emu float_emu; do
    cargo +stable test --locked --release --lib --features "$profile,experimental_fixed"
done
cargo +nightly-2026-06-03 rustc --locked --release --lib \
    --target thumbv7em-none-eabi --features experimental_fixed,div_emu,sqrt_emu,stack_scratch \
    -- -Zemit-stack-sizes --emit=obj
llvm-readobj --stack-sizes target/thumbv7em-none-eabi/release/deps/fn_dsa_sign-*.o
```

The generator checks two decimal precisions for the roots and computes a
digest of 4,096 signed products with unbounded Python integers. Tests also
compare the transforms with binary64, check both storage layouts bit for
bit and compare rounded polynomial products with direct integer convolution
modulo X^n + 1. An independent Python digest covers another 4,096
division and square-root pairs. Both layouts replay the existing 1,024
scalar sampler answers. Each release test generates 32 deterministic keys
per degree (four in debug), constructs the basis, targets and Gram matrix,
and checks complete sampling trees. The two fixed layouts must agree bit
for bit. Tests require absolute error below 1e-8 against each binary64
spectral component, matching rounded coefficients and matching subsequent
32 PRNG bytes. These checks do not validate a signature distribution.

## Next steps

1. Integrate basis preparation and signature reconstruction in a test-only
   signer. Track intermediate ranges, including the unnormalized targets,
   which currently use wide registers in the differential harness.
2. Reconcile rounding and key eligibility with the selected specification.
   Keep v1 expansion stable. A new acceptance procedure needs a distinct
   credential version. Do not silently reinterpret legacy keys.
3. Validate the sampler, retry behavior, numerical error and timing before
   integrating signing. Review constant-time code generation on each target.
   Repeat physical stack, heap and keepalive measurements on the DK.

Research background includes [fixed-point bounds](https://eprint.iacr.org/2026/1531),
[RAM-efficient Falcon](https://eprint.iacr.org/2026/1915) and the
[NIST discussion](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/7z-y5qp-W2Y/m/a11CmUsuBQAJ).
