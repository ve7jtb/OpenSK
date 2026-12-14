# FN-DSA binary64 baseline for firmware 260

The signing backend and the credential encoding have separate lifetimes.
The original 32-byte seed encoding is permanently keygen v1. It selects
SHAKE256 expansion and the existing key acceptance rules for the COSE
algorithm. Full encoded signing keys remain full length. Future keygen
rules must use a distinct tagged representation and preserve the v1 decoder.
Never retry an unrecognized encoding with a different key generator.
Do not change the COSE algorithm or the public key on import.

Old experimental credentials may use publicly distributed test keys.
Run `python3 tools/check_fndsa_registration.py public-key.bin` on raw public
key bytes from the registration. Re-register a match and revoke the old
credential. Never send the tool private credentials or device state.

## Running the checks

Use an isolated copy of the libraries directory, as in the CI workflow, to
avoid the nightly root manifest. Run these commands from libraries/opensk.

```sh
api=std,fndsa-float-hardened,fndsa-self-check
cargo test --locked --lib --features "$api"
FNDSA_EXTENDED=1 cargo test --locked --release --lib --features "$api" test_fndsa_corpus -- --ignored
cargo build --locked --release --features "$api" --example fndsa_probe
target/release/examples/fndsa_probe 100 >vectors.txt 2>times.csv
python3 tools/check_fndsa.py vectors <vectors.txt
llvm-objdump --demangle -d target/release/examples/fndsa_probe | python3 tools/check_fndsa.py hardened
```

The corpus pins public keys and randomized signatures with reproducible
test randomness against c4eef0d. It uses 100 seeds per variant by default
and 1,000 with FNDSA_EXTENDED set. These are internal regression vectors.
The Python oracle tests the draft raw message encoding independently.
The instruction scan checks linked symbols and cannot prove constant time.
Run the emulated check against the unstripped Nordic runner before flashing.

The probe writes microseconds per operation to stderr. Signing includes
self-verification when enabled. Report median, p95 and maximum per variant.
For device tests, record host monotonic intervals from command submission
through keepalives to the response, then any continuation packets. Use columns
`transport,alg,cmd,kind,gap_ms` with HID or CCID, -59 or -60, 1 or 2, and
up, processing, response or continuation. Run
`python3 tools/check_fndsa_gaps.py HID CCID <trace.csv` on Touchly2 traces,
or specify just HID for the DK. The gate rejects incomplete combinations and
intervals above 100 ms. Record flash size and measure stack and heap high
water marks on the target separately before changing the arithmetic.
