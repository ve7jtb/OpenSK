# Experimental fixed-point FN-DSA signing experiments

Enable `experimental_fixed` on `fn-dsa-sign` for public-input experiments.
The feature exposes `fixed::Q64` and `fixed::Q32` alongside the existing
binary64 signer. It does not change signing, key acceptance, credential
decoding, algorithm identifiers or build identity. Neither type is ready for
secret material. Overflow checks and rounding use data-dependent control flow.

## Experimental timing profile

Use `experimental_timing` for public fixtures only. It implies
`experimental_fixed`. The default signer, authenticator dispatch,
transport callbacks and binary64 implementation are unchanged.
Keep using the original fixed profile for the speed reference.

The profile uses 16-bit partial products for the Gaussian threshold,
distance, correction, reduction and fixed reciprocal quotient. Thumb-2
propagates the acceptance comparison borrow to a full mask. Signed
scaling rounds the arithmetic floor using the nonnegative remainder,
including for negative inputs. The restoring square root masks each
of 96 trial subtractions. The hash-to-point scan hides the take mask
from specialization. The compiler previously skipped the whole window
on rejected words. Code generation barriers alone offer no guarantee.

### Reproducing the timing checks

Run from `libraries/fn-dsa/fn-dsa-sign`. The two runners write to
different output directories. Supply each printed path to the checker.
Use the llvm-objdump installed with the cross toolchain if needed.

```sh
python3 tools/qemu/pipeline.py --timing
python3 tools/qemu/bench.py --timing
python3 tools/qemu/check_timing.py "$PIPELINE_DIR" --objdump "$LLVM_OBJDUMP"
python3 tools/qemu/check_timing.py "$SIGN_DIR" --objdump "$LLVM_OBJDUMP"
```

Both runners use the original fixed-point host oracle and independently
verify guest signatures with wrong-message controls. The checker requires
equal SysTick-off signing counts across eight integrated seeds per degree
and equal keygen counts within each public round-count group. The
standalone check holds the key and message fixed and uses two signing
seeds that select the first and second attempts. It requires equal
counts across attempts and fill patterns.

The linked instruction check covers both Thumb-2 images for each
degree. It rejects UMULL, UMLAL, SMULL, SMLAL, UMAAL, UDIV and SDIV
including conditional forms. The standalone images contain one UMULL
in Rust's decimal formatter for usize, outside signing. The integrated
images also exclude public key encoding and two public
index divides in expansion. The checker prints these exceptions. The
previous timing image fails this check.

The timing profile now splits general Q64 products into 64-bit halves
and uses the short multiplier for each partial product. The streamed
target uses balanced signed digits. Tests compare all halfword patterns
and 65,536 mixed inputs against a wide rounding oracle. Reconstruction multiplies bounded coordinates in
32 bits before widening. A descending slice cursor avoids a reciprocal
multiply for 508 signed or 256 unsigned terms per block. The shared SHAKE feature
`short_products` exchanges halfwords on two 32-bit lanes to avoid a
long multiply that LLVM previously generated from shifts.

### Scope of the measurements

QEMU counts guest instructions at 8 virtual ns each. One reported timer
tick covers five instructions. The integrated peak includes interrupts,
static storage, the shared work area and stack. The key slot is separate.
Each scalar still consumes 64 proposals. Signing always schedules three
attempts for 512 and four for 1024 on the successful test paths.

### 80 rounds with a final screening width of 96 (17 December 2026)

The solver used 0.19% fewer instructions per 1024 solve and the stack
shrank by 16 bytes. The 24 extra screens outweighed those savings.
Nordic 1024 keygen took **108.702192 s**, up 1.629012 s from the preceding
build. It exceeds the 70 s and 18,000 byte goals by 38.702192 s and
1,268 bytes. The fresh screening estimate meets the exhaustion goal.
Only the opt-in `experimental_large_budget` schedule changes. It uses
[79, 68, 70, 72, 96] for 1024 and [69, 86] for 512. Fixed solve counts
remain 15 and 6 respectively.

| Degree | Build | Nordic s | QEMU virtual s | Nordic cycles |
|---|---|---:|---:|---:|
| 1024 | Previous, width 72 | 107.073180 | 30.553059 | 6,852,683,527 |
| 1024 | Optimized, width 72 control | 106.786167 | 30.509514 | 6,834,314,708 |
| 1024 | Optimized, width 96 (final) | 108.294750 | 30.931391 | 6,930,863,957 |
| 512 | Previous | 15.285661 | 4.360239 | 978,282,309 |
| 512 | Optimized | 15.278227 | 4.359069 | 977,806,524 |

| Degree | Static bytes | Nordic stack / total bytes | QEMU with SysTick stack / total bytes |
|---|---:|---:|---:|
| 1024 | 16,576 | 2,692 / 19,268 | 2,728 / 19,304 |
| 512 | 8,384 | 2,180 / 10,564 | 2,216 / 10,600 |

Each selected build ran 20 public fixtures on Cortex-M3 QEMU and the
64 MHz nRF52840, with a separate SysTick boot per degree in QEMU. The
width 72 control used one primary fixture per degree. At the same width
the optimized 1024 build saved 0.287013 s on Nordic. Widening the last
screen added 1.916025 s on that fixture. QEMU time is
virtual. Nordic ran keygen from SRAM and resumed firmware after capture.
Peaks exclude the separately stored 16/8 KiB expanded keys, application,
transport and harness. The Nordic 1024 test image grew from 164,204 to
165,996 bytes, separate from working data.

#### Paired validation on fresh 1024 fixtures

| Last width | Screens | Exhausted / 294,912 | Estimate | One-sided 95% upper bound |
|---|---:|---:|---:|---:|
| 72 | 361 | 15 | 0.005086% | 0.007832% |
| 96 | 385 | 11 | 0.003730% | 0.006174% |

For each byte i from 0 to 47, split SHAKE256 of ASCII
`OpenSK-fixed-width96-holdout-20261217-v1` followed by i into 6,144
consecutive 32-byte seeds. Fit the ordinary candidate stream through
its first solution or the screen limit against both budgets. This model
omits speculative bounded parity refill failures. The binomial limits
assume independent representative trials. They apply to the model.
All 15 predicted tails were replayed under both full schedules. Eleven
exhausted both and cleared scratch. Four succeeded only at width 96.
The first six seeds per chunk also passed both full schedules. All
successful replays matched ordinary keygen. Independent signature checks
passed on the four recovered keys and 288 spot checks. Four differences
give limited evidence about the size of the gain. Both estimates are
below 0.01%. Prefer width 72 for latency if this evidence suffices.
Keep 96 as the experimental margin for further validation.

#### Selection and checks

Local Qwen4 reviewed the design with ntru-and-falcon-analysis and
cryptopt-verified-arithmetic-optimization. The CRT factors are constants
and the saved winner stays live across later screens, ruling out the
suggested table saving and scratch overlap. The QEMU search crossed
five carry loop unroll factors, four draw frame placements and four
combinations of unsigned CRT product elision and wrapping sum order.
Round 24 supplied the base for 27 additional frame trials. Refinement
21 isolates final encoding from the solve stack. All 160 pilot and 54
refinement signatures passed independent verification with negative
controls.

The selected Thumb-2 loop handles eight limbs per block with a scalar
tail. The last unsigned CRT product is unused and its scratch is
reinitialized before use. Signed normalization retains the product.
On fixture 71, mean guest instructions per solve fell from 186,763,285
to 186,400,403 for 1024 and 55,633,361 to 55,538,987 for 512.
Z3 checked carry bounds, decomposition and block partitioning. Arm
boundary tests covered 1,632 cases per degree. These are scoped checks.
No end-to-end arithmetic proof or CryptOpt certificate was produced.

All 40 Nordic keys matched QEMU byte for byte. Independent checks
reconstructed G and verified fG − gF = 12289 in the negacyclic ring,
the public key relation and digest, with modified-F negative controls.
Signatures were generated on QEMU. The independent verifier accepted
42 primary and interrupt vectors and two success controls and rejected
wrong messages. Host tests passed 44 large, 44 compact and 13 default.
The timing checker passed 19 tests. Instruction audits retain public
encoding, index and formatting exclusions. Successful runs had identical
cycles per degree on Nordic and matching instrumented QEMU trace hashes
within each degree. Paired success and exhaustion traces matched through
the digest. Status and cleanup remain observable. These tests cannot
establish constant time across all inputs or devices.


### 80 rounds restructuring NTRU scratch allocation (17 December 2026)

The selected solver reduced Nordic FN-DSA-1024 key generation by
1.381 seconds. **Total peak RAM stayed unchanged.** The first transform
uses half the previous temporary space, but other phases still need the
full arena. Reaching 70 seconds and 18,000 bytes on Nordic requires
another 37.073 seconds and 1,284 bytes of savings.

| Degree | Nordic seconds before → after | Reduction | Cycles per run | QEMU virtual seconds before → after |
|---|---:|---:|---:|---:|
| 1024 | 108.453808 → 107.073180 | 1.27% | 6,852,683,527 | 30.966616 → 30.553059 |
| 512 | 15.460005 → 15.285661 | 1.13% | 978,282,309 | 4.412397 → 4.360239 |

| Degree | Static bytes | Nordic stack / total | QEMU stack / total with SysTick | First descent step scratch before → after |
|---|---:|---:|---:|---:|
| 1024 | 16,576 | 2,708 / 19,284 | 2,744 / 19,320 | 12,288 → 6,144 |
| 512 | 8,384 | 2,196 / 10,580 | 2,232 / 10,616 | 6,144 → 3,072 |

The last column counts 32-bit words touched by the first step of shallow
recomputation, expressed in bytes. It is part of the arena. Peaks exclude
the separately stored 16 KiB / 8 KiB expanded keys, other firmware,
transport and benchmark infrastructure. The Nordic SRAM test image
grew by 1,024 bytes to 164,204 bytes. This image size is separate from
data RAM. The baseline is the preceding 80-round solve experiment.

#### Solver changes

After consuming the deep saved pairs, the compact solver now reuses
the tail of the same arena to retain the depth-two pair in RNS and NTT
form. It reserves 4,096 bytes for 1024 and 2,048 for 512 inside existing
scratch. For 1024 the solver creates the pair at depth five and restores
it at depths four, three and two. For 512 it creates it at depth four.
At depth two, the copy to the front releases the tail for reduction.
A separate preparation frame keeps the cache bookkeeping off the stack
during reconstruction and reduction.

The first transform folds adjacent residues in place before starting the
second polynomial. This replaces a three-polynomial workspace with one
and a half polynomials. The depth-one conversion to RNS also has its own
frame. These changes preserve the larger schedule of 15 / 6 solves,
the screening widths, acceptance checks, signing retries and encodings.
The solver changes also apply to the other compact schedules.

Local Qwen4 reviewed buffer lifetimes and recomputation. The sweep crossed
two cache depths, five first-step layouts and eight frame configurations.
Every configuration ran both degrees on Cortex-M3 QEMU with selector 2.
The 40 depth-two candidates took 30.555–30.587 virtual seconds for 1024.
The 40 depth-three candidates took 30.573–30.608. Every initial candidate
increased 1024 peak stack from 2,708 to 2,720–3,040 bytes. Eleven further
frame tests examined the depth-two layout. Refinement 6 was the fastest
tested layout that preserved the previous stack peak for both degrees.

Selector 71 was profiled separately using QEMU translation blocks from
entry to return of each compact solve, including its callees.

| Degree | Slots | Mean instructions per solve before → after | Reduction |
|---|---:|---:|---:|
| 1024 | 15 | 190,209,590 → 186,763,285 | 1.81% |
| 512 | 6 | 56,649,979 → 55,563,361 | 1.92% |

#### Timing and independent verification

The 64 MHz nRF52840 and QEMU each ran 20 primary fixtures per degree
(selectors 71–89 and 91). Each Nordic key pair matched QEMU byte for
byte. Separate Python checks verified the public key digest and the NTT
relation between secret and public polynomials. QEMU keys, expanded
slots and signatures matched the ordinary reference. Independent
verification accepted 160 pilot, 22 refinement and 44 final signatures,
with wrong-message rejection. The last group includes two additional
SysTick boots and two success controls. Nordic ran keygen only, from
SRAM, with the installed firmware resumed after each run.

All 20 successes per degree gave a single Nordic cycle count, checked
against a separate timer, and matching QEMU instruction and memory-address
trace hashes within each degree. The 1024 traces covered 3,819,132,427
instructions and 822,670,168 accesses. The 512 traces covered 545,029,868
and 122,197,790. Exhaustion and success controls matched through the
digest. Cleanup, status and external retries may still reveal failure.
These checks cannot establish constant time for every input.

The new host test compares each prepared pair with full descent, checks
the live solution prefix, poisons released storage and exercises the
short first-step buffer. It covers 16 polynomial pairs per degree.
The larger and compact host suites each passed 43 tests, default passed
12 and the instruction checker passed 19. Six images passed the scoped
instruction checks with existing public exclusions. The checker now
tracks control transfers in the separate cache preparation function.

#### Exhaustion on fresh fixtures

Each degree used 48 distinct suffix bytes and indices 6,144 through
12,287. Each seed contained a four-byte little-endian index followed
by 28 copies of the suffix. The batches below each contain 98,304
fixtures, ordered by index range. The selected schedule is unchanged.

| Degree | Failures 6144–8191 | 8192–10239 | 10240–12287 | Total / 294,912 | Observed | One-sided 95% upper bound |
|---|---:|---:|---:|---:|---:|---:|
| 1024 | 4 | 6 | 16 | 26 | 0.00882% | 0.01223% |
| 512 | 3 | 5 | 4 | 12 | 0.00407% | 0.00659% |

Both pooled rates fall below 0.01%. For 1024, the last batch alone
reached 0.01628% and the pooled upper bound exceeds the target.
The exact binomial bounds assume independent trials with a common
failure probability. Structured fixtures cannot certify production
rates. The preceding run used different seeds, so the observed increase
from 20 to 26 failures for 1024 does not establish a regression.

The model flagged 533 inputs where at least one of three schedules
would exhaust. Full replay of the selected schedule matched all
predictions. All 38 failures cleared scratch. All 495 successful
replays matched ordinary keys and passed independent signature checks
and wrong-message controls.

The next memory experiment should measure which live buffers overlap
at the high-water mark before shrinking the arena. The first transform
already fits in less space than the remaining phases. For latency,
the 15 solve calls still account for about 73% of 1024 keygen
instructions on selector 71. Meeting the Nordic target requires a
much larger improvement than the measured cache savings.

### 80 rounds reducing NTRU solve time and stack (17 December 2026)

Round 20 reduced Nordic FN-DSA-1024 key generation by **1.260 seconds**
and peak working RAM by **8 bytes**. It still needs 38.454 seconds and
1,284 bytes of further savings on Nordic to meet 70 seconds and 18,000
bytes. Both degrees stayed under 20,000 bytes in the isolated benchmark.
The 1024 static workspace alone leaves 1,424 bytes for stack under the
18,000-byte target. Further loop unrolling is unlikely to close that gap.

| Degree | Nordic seconds before → after | Nordic cycles per run | QEMU virtual seconds before → after |
|---|---:|---:|---:|
| 1024 | 109.714003 → 108.453808 | 6,941,043,742 | 31.144548 → 30.966616 |
| 512 | 15.552248 → 15.460005 | 989,440,309 | 4.424952 → 4.412397 |

| Degree | Static bytes | Nordic stack | Nordic peak | QEMU stack with SysTick | QEMU peak |
|---|---:|---:|---:|---:|---:|
| 1024 | 16,576 | 2,708 | 19,284 | 2,744 | 19,320 |
| 512 | 8,384 | 2,196 | 10,580 | 2,232 | 10,616 |

Static scratch size did not change. The saving came from the stack.
Peaks exclude separately stored 16 KiB / 8 KiB expanded keys, transport,
other firmware and benchmark infrastructure. The reference is the
previous 280-round larger schedule. It remains opt-in through
`experimental_large_budget`. Screening widths, acceptance, fixed solve
counts (15 / 6), key encoding and signing retries are unchanged.

#### Solve cost and round selection

Local Qwen4 (`qwen4-coding:latest` on Ollama) reviewed scratch lifetime
and the Thumb-2 carry chain. The experiment crossed four depth-one lane
and load orders, five loop widths and four ways of grouping the limb
products. All 80 source configurations ran both degrees on Cortex-M3
QEMU using selector 2. They produced 20 distinct timing pairs.
Rounds 20, 40, 60 and 80 tied. Round 20 keeps the original product
expressions. The selected code processes one lane at a time and uses
eight strided column steps per block followed by a scalar tail. The
column length and stride are public. A shared assembly macro keeps
the full blocks and tail identical.

| Steps per block | Pilots | Best 1024 virtual seconds | Best 512 virtual seconds |
|---:|---:|---:|---:|
| 1 | 16 | 31.148129 | 4.425570 |
| 2 | 16 | 31.094741 | 4.421594 |
| 3 | 16 | 31.031159 | 4.415428 |
| 4 | 16 | 30.999800 | 4.413387 |
| 8 | 16 | 30.966616 | 4.412397 |

A separate QEMU translation-block profile on selector 71 counted
instructions from entry to return of each `compact::solve` call,
including its callees. These are means across the fixed slots in
one key generation per image. The Nordic times above cover full keygen.

| Degree | Calls | Mean instructions per solve before → after | Reduction |
|---|---:|---:|---:|
| 1024 | 15 | 191,692,359 → 190,209,590 | 0.77% |
| 512 | 6 | 56,911,542 → 56,649,979 | 0.46% |

#### Independent checks and timing limits

The selected build ran 20 times per degree on both QEMU and the 64 MHz
nRF52840 using selectors 71–89 and 91. The board ran from SRAM and
resumed its installed firmware after each run. Each degree had a single
Nordic cycle count. A separate timer checked counter wrap. Each board
key pair matched its QEMU counterpart and passed independent SHAKE and
NTT checks. QEMU keys, expanded slots and signatures matched the ordinary
reference. An independent verifier accepted all 160 pilot signatures
and 44 final signatures, including two extra SysTick runs and two
successful controls. It rejected the wrong messages. Nordic only ran
key generation.

All 20 successes per degree had matching instruction and memory-address
trace hashes on QEMU. The totals were 3,870,827,002 instructions and
833,525,173 accesses for 1024, and 551,549,576 and 123,624,668 for 512.
The exhaustion and success controls from the 280-round experiment
matched through the digest in both degrees. Status, cleanup and caller
retries can still reveal failure. Trace equality on these fixtures does
not establish constant time for every input or physical leakage resistance.

The instruction checker now pins all eight carry chains plus the tail.
Six images passed the scoped checks with existing public exclusions.
Each Cortex-M3 degree passed 1,872 signed carry cases, covering lengths
0–25, four strides, two patterns and nine multipliers. Host tests passed
for larger (42), compact (42), default (12) and checker (19) configurations.
The expanded carry case also passed separately on the host.

#### Fresh exhaustion sample

For each degree, the experiment used 48 fresh suffix bytes. A seed
consisted of a four-byte little-endian index and 28 copies of its suffix.
After observing the first 98,304 cases, we added two more disjoint
index ranges of 98,304 cases each without changing the implementation.

| Degree | Failures 0–2047 | 2048–4095 | 4096–6143 | Total / 294,912 | Observed rate | Nominal 95% upper bound |
|---|---:|---:|---:|---:|---:|---:|
| 1024 | 7 | 2 | 11 | 20 | 0.00678% | 0.00985% |
| 512 | 5 | 4 | 3 | 12 | 0.00407% | 0.00659% |

The pooled observations meet the 0.01% goal. The last 1024 batch alone
reached 0.01119%. The one-sided exact binomial bounds assume independent
trials and a fixed sample size. The structured seeds and decision to
extend the sample after the first batch make those bounds illustrative.
The measurements do not certify a production failure rate. The prior
experiment used different inputs, so the difference in observed rates
cannot be attributed to the solver changes.

The screen and solve stream model flagged 544 inputs where at least
one of the three budgets would exhaust. Full replay of the selected
budget agreed on all 544 outcomes. The 32 failures cleared their
workspace. The 512 successes matched ordinary keys and passed independent
signature verification and wrong-message controls. Use the larger-budget
commands in the next section to rebuild the benchmark.

### 280 rounds of larger fixed-budget key generation (17 December 2026)

FN-DSA-1024 took **109.714003 seconds on Nordic** and peaked at **19,292 bytes**
there. It missed both the 70-second and 18,000-byte targets. Both degrees
stayed under 20,000 bytes and exhausted 3 of 98,304 fresh fixtures each
(0.00305%). Shortening the scans saved time at the cost of one additional
exhaustion per degree compared with the previous larger schedule.

The new schedule is opt-in through the key generator's
`experimental_large_budget` feature. The faster `experimental_compact`
schedule alone remains unchanged. Its previous Nordic times were 78.971334
and 10.524726 seconds respectively. The old larger schedule has a QEMU
baseline only. The percentages below compare the two larger schedules.

| Degree | Larger budget, QEMU virtual seconds before → after | Reduction | Nordic seconds | Nordic cycles per run |
|---|---:|---:|---:|---:|
| 1024 | 35.191701 → 31.144548 | 11.50% | 109.714003 | 7,021,696,222 |
| 512 | 5.064932 → 4.424952 | 12.64% | 15.552248 | 995,343,877 |

| Degree | Static bytes | Peak stack QEMU / Nordic | QEMU peak bytes | Nordic peak bytes |
|---|---:|---:|---:|---:|
| 1024 | 16,576 | 2,752 / 2,716 | 19,328 | 19,292 |
| 512 | 8,384 | 2,240 / 2,204 | 10,624 | 10,588 |

These peaks include keygen workspace and measured stack. They exclude
the separately stored 16 KiB / 8 KiB expanded keys, benchmark harness,
transport and other firmware. No candidate reduced the measured stack.
The worst QEMU case leaves 672 bytes below 20,000. The QEMU peak
includes an extra SysTick-enabled boot per degree. Primary timing used
interrupts off. Virtual seconds are specific to this Cortex-M3 emulator
configuration. The nRF52840 ran from SRAM at 64 MHz with a timer cross-check
for cycle counter wrap. Neither measurement predicts smart-card latency.

#### Candidate selection

Local Ollama `qwen4-coding:latest` reviewed screening widths, removing
a batch and stack use. A deterministic search (seed 2801217) generated
280 distinct schedules per degree. Each group always runs three solver
slots. The pilot harness patched only the public width words in a matching
group-count template and ran one full QEMU pipeline per candidate with
selector 2. Each ELF was checked against its template and its UART ticks
were checked against the recorded time. The final builds used Rust source.

| Degree | Groups | Pilots | QEMU range in seconds | Lowest development exhaustions | Round at that count with shortest time |
|---|---:|---:|---:|---:|---:|
| 1024 | 5 | 210 | 28.941–34.989 | 0 | 92 |
| 1024 | 4 | 70 | 26.117–31.220 | 6 | 266 |
| 512 | 2 | 280 | 4.056–4.967 | 1 | 195 |

Selection prioritized the fewest exhaustions on 98,304 stored candidate
streams per degree, then fewer screens. Round 92 uses widths
`79,68,70,72,72` (541 → 361 screens, 15 solves). Round 195 uses
`69,86` (214 → 155 screens, 6 solves). Removing a group was faster
for 1024 but increased development failures. Widths and solve counts
are fixed before key generation. There is no early exit on success.

#### Exhaustion and replay

The separate evaluation used 48 previously unused suffixes sampled
without replacement. Each seed starts with a little-endian 32-bit index
from 0 through 2047 followed by 28 copies of the suffix. The table uses
the same 98,304 inputs per degree for all three schedules.

| Degree | Faster compact | Prior larger | Selected larger | Extra failure vs prior larger (suffix, index) |
|---|---:|---:|---:|---|
| 1024 | 97 | 2 | 3 | 72, 1707 |
| 512 | 84 | 2 | 3 | 88, 280 |

All 181 inputs predicted to fail under any schedule were replayed with
each implementation. All outcomes agreed. Four failed under all three.
The independent verifier accepted signatures from the 177 recoverable
inputs and rejected wrong messages. The one-sided 95% exact binomial
upper bound for 3 in 98,304 is 0.00789% per degree **if** trials are
independent with a common failure probability. These structured fixtures
support an observed rate below 0.01%. They cannot guarantee a production
rate or rule out rare failures.

#### Timing and correctness checks

The final build ran the same 20 selectors (71–89 and 91) per degree on
QEMU and Nordic. Every Nordic encoded key pair matched QEMU byte for byte.
A separate Python check verified the public-key SHAKE digest and
`f*h = g` at each NTT point. QEMU keys, expanded slots and signatures
matched the ordinary reference on the primary fixtures. The independent
verifier checked 560 pilot signatures and 44 final signatures including
the two interrupt runs and two successful controls, with wrong-message
rejection. Nordic testing covered key generation only.

Each degree produced a single Nordic cycle count and matching QEMU
instruction and memory-address trace hashes across the 20 successes.

| Degree | Traces | Instructions | Memory accesses |
|---|---:|---:|---:|
| 1024 | 20 | 3,893,068,537 | 833,725,348 |
| 512 | 20 | 553,118,954 | 123,660,758 |

For each pair below, exhaustion and success had matching trace hashes
through the key digest.

| Degree | Index | Exhaustion / success suffix | Prefix instructions | Prefix accesses |
|---|---:|---|---:|---:|
| 1024 | 488 | 181 / 182 | 3,893,058,419 | 833,719,122 |
| 512 | 571 | 139 / 140 | 553,114,370 | 123,657,734 |

Status and cleanup remain observable. An immediate external retry could
reveal exhaustion. The samples do not prove constant time or resistance
to physical leakage. Six target images passed the scoped instruction
checks with the existing public exclusions. Host tests passed for the
larger (42), compact (42) and default (12) configurations and for the
instruction checker (19).

To reproduce the larger budget, run the first command in `fn-dsa-kgen`
and the other two in `fn-dsa-sign`. Use the ordinary `pipeline.py --timing`
output for PIPELINE_DIR and the output printed by paired.py for LARGE_DIR.

```sh
cargo +1.99.1 test --release --offline --locked --lib --features experimental_large_budget -- --include-ignored
python3 tools/qemu/paired.py "$PIPELINE_DIR" --large-budget
python3 tools/qemu/trace_paired.py "$LARGE_DIR" "$TRACE_PLUGIN" --objdump "$LLVM_OBJDUMP" --large-budget
```

### Eighty rounds of inverse FFT, CRT and modular arithmetic (17 December 2026)

The selected build cut Nordic FN-DSA-1024 key generation by 1.304 seconds.
It still exceeds 70 seconds and 18,000 bytes. None of the 80 pilots
reduced peak stack. The selected build keeps the original solve counts
and screen widths. A separate experiment below measures the latency
cost of reducing exhaustion.

| Degree | QEMU virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles per run |
|---|---:|---:|---:|
| 1024 | 22.770446 → 22.392625 | 80.275521 → 78.971334 | 5,054,165,359 |
| 512 | 3.036679 → 2.993927 | 10.667032 → 10.524726 | 673,582,485 |

| Degree | Static bytes | QEMU peak bytes | Nordic peak bytes | Peak stack bytes, QEMU / Nordic |
|---|---:|---:|---:|---:|
| 1024 | 16,576 | 19,328 | 19,292 | 2,752 / 2,716 |
| 512 | 8,384 | 10,832 | 10,796 | 2,448 / 2,412 |

Both platforms ran selectors 71 through 89 and 91 once per degree.
Cortex-M3 QEMU times are virtual. Nordic used a 64 MHz nRF52840 with
a separate microsecond timer to resolve cycle counter wrap. Each run
used SRAM and resumed installed firmware. Times exclude interrupts.
Memory includes two extra SysTick-enabled QEMU boots, one per degree.
The smallest margin below 20,000 bytes was 672 bytes. Totals exclude
the separately stored 16 KiB and 8 KiB expanded keys, benchmark code,
transport and other firmware. No whole-card measurement is available.

#### Profile and selection

QEMU instruction counts below use selector 71 before and after.
Counts cover the named functions. The profiling plugin includes
harness work in its total, so use the replay figures below for the
keygen interval alone.

| Routine | 1024 before | 1024 after | 512 before | 512 after |
|---|---:|---:|---:|---:|
| Inverse FFT stages | 330,356,181 | 329,050,935 | 42,729,720 | 42,572,484 |
| CRT reconstruction | 318,159,972 | 310,409,397 | 34,073,860 | 33,165,768 |
| Modular linear combinations | 278,795,340 | 240,623,640 | 31,418,552 | 27,139,904 |

Local Qwen4 reviewed register use, limb arithmetic and loop structure.
The largest reduction came from the modular linear combinations. The
selected implementation checks slice lengths once and handles the
first limb separately because it only produces carries. It splits
the signed product into halfwords, including the positive endpoint
2^31. CRT uses a 2,464-byte table of public multipliers computed at
compile time. Each inverse butterfly shares its rounding increment
and uses ASRS followed by RRX on Thumb-2.

Pilots 61 and 78 tied at 22.378072 virtual seconds for 1024. Pilot
63 took 22.385139 seconds with a 5,888-byte smaller linked QEMU text
section. The smaller footprint favored pilot 63. The Nordic SRAM
image grew from 161,432 to 163,992 bytes relative to the previous
build. The final code factors out the shift and keeps generic arithmetic
available. The tables above use the resulting rebuilt binaries.

#### Fixed work and exhaustion

The selected 1024 schedule runs three groups of three solves after
124, 118 and 139 screens. The 512 schedule uses four solves after 107
screens. Signing retains four and three attempts respectively. The
separate larger budget adds two groups of three solves after 80 screens
each at 1024. At 512 it uses two groups of three after 107 screens each.

| Degree | Fresh inputs | Previous failures | Selected failures | Larger budget failures | Larger budget QEMU virtual s |
|---|---:|---:|---:|---:|---:|
| 1024 | 98,304 | 101 | 101 (0.1027%) | 1 (0.0010%) | 35.191701 |
| 512 | 98,304 | 94 | 94 (0.0956%) | 2 (0.0020%) | 5.064932 |

At most nine failures in 98,304 meet the 0.01% target. Both larger budgets met this threshold on the fresh sample.

The 48 suffix bytes were drawn without replacement using a fixed seed
of 801217, excluding prior fixture groups. Each suffix fills the final
28 bytes following a four-byte little-endian index from 0 through 2,047.
The host identified tail cases by tracking the screen positions up to
the first successful solve. The previous and selected builds share the
same schedule prediction. All 195 cases predicted to exhaust any
budget were replayed through each of the three implementations. The
192 successes matched ordinary generation and their signatures passed
independent verification. Sample frequencies do not establish a
population bound below 0.01%.

The larger schedule ran 20 primary QEMU boots per degree using the same
selectors, plus one SysTick-enabled boot each. All 42 key pairs, expanded
slots and signatures matched the selected build and the signatures passed
independent verification. Each degree had one primary tick count and one
pair of instruction and address fingerprints across its 20 replays.
Peak RAM was 19,328 and 10,624 bytes. The Nordic series used the faster
selected build. The larger schedule has no physical timing measurement.
Its source and results are archived separately.

#### Verification and timing boundary

All 40 Nordic key pairs matched QEMU byte for byte. The 40 primary
QEMU keys, expanded slots and signatures matched ordinary generation.
Python checked the key digest and public-key equation at every NTT
point. The independent verifier accepted 44 final signature records
and rejected the corresponding wrong messages. These cover 42 pipeline
runs and two successful controls.

Each degree produced one Nordic cycle count, one primary QEMU tick
count and one pair of ordered instruction and data-address fingerprints.

| Degree | Full traces | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 20 | 2,799,078,180 | 616,951,533 |
| 512 | 20 | 374,240,878 | 83,806,761 |

Success and exhaustion controls matched through the public-key digest.

| Degree | Index | Failure / success suffix | Instructions through digest | Memory accesses |
|---|---:|---|---:|---:|
| 1024 | 1597 | 135 / 136 | 2,799,068,043 | 616,945,322 |
| 512 | 1435 | 11 / 12 | 374,236,258 | 83,803,721 |

The comparison excludes final output clearing and status return.
Exhaustion remains observable. A caller starting another budget can
expose that decision through latency. These checks do not prove
constant time for arbitrary inputs or rule out physical leakage.

The host passed 42 compact tests, 12 default tests and 18 instruction
checker tests. The Cortex-M3 arithmetic harness checked rounding at
wrap boundaries, 307 CRT factor pairs, signed limb endpoints and
65,536 additional signed products. It also exercised the existing
reciprocal, square, root and CRT tests. Six QEMU images passed the
instruction audit with the existing public exclusions. The checker
now pins the modular loop control flow and all four ASRS/RRX pairs.

#### All 80 pilot rounds

Each pilot used selector 2 once per degree in QEMU. All 160 signatures
passed independent verification with negative controls. Every pilot
used 2,716 and 2,412 stack bytes respectively. The tables give virtual
seconds for 1024 and 512. Each row groups four separate experiments.

* Rounds 1–20 varied rounding, shift instructions, store order and
  indexed versus chunked traversal in the inverse FFT.
* Rounds 21–40 tested CRT loop order, multiply-subtract instructions,
  public quotient factors and tables of 40 or 64 prefix products.
* Rounds 41–60 tested four signed product formulations with loop
  peeling, length checks, inlining and two-limb unrolling.
* Rounds 61–80 combined candidates and tested call boundaries. Pilots
  67 and 68 failed the existing CRT subtraction instruction check and
  were excluded from selection. Their signatures still verified.

| FFT round | 1024 / 512 | CRT round | 1024 / 512 | Linear round | 1024 / 512 | Combined round | 1024 / 512 |
|---|---:|---|---:|---|---:|---|---:|
| 1 | 22.770446 / 3.036679 | 21 | 22.743501 / 3.033784 | 41 | 22.774928 / 3.037428 | 61 | 22.378072 / 2.990081 |
| 2 | 22.770446 / 3.036679 | 22 | 22.770446 / 3.036679 | 42 | 22.770207 / 3.036625 | 62 | 22.402036 / 2.992729 |
| 3 | 22.760004 / 3.035421 | 23 | 22.757839 / 3.035892 | 43 | 22.710745 / 3.029857 | 63 | 22.385139 / 2.992829 |
| 4 | 22.816745 / 3.042649 | 24 | 22.739586 / 3.033769 | 44 | 22.562959 / 3.013338 | 64 | 22.409102 / 2.995477 |
| 5 | 22.883929 / 3.051134 | 25 | 22.757839 / 3.035892 | 45 | 22.808692 / 3.040652 | 65 | 22.386905 / 2.992315 |
| 6 | 22.770446 / 3.036679 | 26 | 22.789011 / 3.040369 | 46 | 22.542880 / 3.011251 | 66 | 22.410868 / 2.994964 |
| 7 | 22.770446 / 3.036679 | 27 | 22.789011 / 3.040369 | 47 | 22.542641 / 3.011198 | 67 | 22.416284 / 2.997184 |
| 8 | 22.752517 / 3.034323 | 28 | 22.727171 / 3.032476 | 48 | 22.465072 / 3.002450 | 68 | 22.440248 / 2.999832 |
| 9 | 22.809258 / 3.041551 | 29 | 22.708441 / 3.029414 | 49 | 22.489036 / 3.005098 | 69 | 22.385559 / 2.991179 |
| 10 | 22.898114 / 3.052941 | 30 | 22.727171 / 3.032476 | 50 | 22.591285 / 3.016588 | 70 | 22.409523 / 2.993827 |
| 11 | 23.048441 / 3.070770 | 31 | 22.740067 / 3.032536 | 51 | 22.704769 / 3.029630 | 71 | 22.411732 / 2.996093 |
| 12 | 23.048441 / 3.070770 | 32 | 22.740067 / 3.032536 | 52 | 22.717080 / 3.030954 | 72 | 22.403966 / 2.994355 |
| 13 | 22.878217 / 3.049087 | 33 | 22.711976 / 3.029945 | 53 | 22.765486 / 3.036331 | 73 | 22.385139 / 2.992829 |
| 14 | 22.934958 / 3.056315 | 34 | 22.710207 / 3.028900 | 54 | 22.725207 / 3.031783 | 74 | 22.447050 / 2.999798 |
| 15 | 22.949144 / 3.058122 | 35 | 22.711976 / 3.029945 | 55 | 22.682120 / 3.026941 | 75 | 22.424162 / 2.997497 |
| 16 | 22.857333 / 3.046571 | 36 | 22.731164 / 3.030284 | 56 | 22.532720 / 3.010368 | 76 | 22.404666 / 2.993345 |
| 17 | 22.857333 / 3.046571 | 37 | 22.731164 / 3.030284 | 57 | 22.532720 / 3.010368 | 77 | 22.396900 / 2.991607 |
| 18 | 22.821475 / 3.041859 | 38 | 22.704023 / 3.027934 | 58 | 22.679013 / 3.026620 | 78 | 22.378072 / 2.990081 |
| 19 | 22.878217 / 3.049087 | 39 | 22.701375 / 3.026666 | 59 | 22.617221 / 3.019678 | 79 | 22.439984 / 2.997050 |
| 20 | 22.924516 / 3.055057 | 40 | 22.704023 / 3.027934 | 60 | 22.599472 / 3.017765 | 80 | 22.417096 / 2.994749 |

### Twenty rounds of fixed-budget NTRU key generation (16 December 2026)

Round 18 reduced FN-DSA-1024 key generation by 1.475 seconds on Nordic.
The selected build kept the nine-solve budget and the same peak RAM.
It still exceeds both the 70-second and 18,000-byte targets. The
larger budget below measures the cost of reducing exhaustion.

| Degree | Cortex-M3 QEMU virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles per run |
|---|---:|---:|---:|
| 1024 | 23.289165 → 22.770446 | 81.750859 → 80.275521 | 5,137,633,357 |
| 512 | 3.074744 → 3.036679 | 10.759580 → 10.667032 | 682,690,023 |

| Degree | QEMU peak bytes | Nordic peak bytes | Peak stack bytes, QEMU / Nordic |
|---|---:|---:|---:|
| 1024 | 19,328 | 19,292 | 2,752 / 2,716 |
| 512 | 10,832 | 10,796 | 2,448 / 2,412 |

The final measurements used the same public selectors as the previous
series, 71 through 89 and 91. Each platform ran twenty inputs per degree.
QEMU used virtual time on Cortex-M3. Nordic used the nRF52840 at 64 MHz
with a separate timer to resolve cycle counter wrap. Keygen ran in SRAM.
The harness resumed the installed firmware after each run.

Primary timings exclude interrupts. The QEMU memory peaks include
a separate SysTick-enabled run per degree. Static storage was 16,576
and 8,384 bytes. The closest approach to the 20,000-byte ceiling left
672 bytes. The totals exclude the separately stored 16 KiB or
8 KiB expanded key, transport, other firmware and benchmark code.
They do not establish whole-card RAM consumption or Infineon latency.

#### Profile and implementation

QEMU basic-block counts for degree 1024 used selector 2 before and 71
after. The profile spans entry to key generation through the handoff
to expansion and includes harness work. The two specialized forward
FFT functions are combined below.

| Routine | Before, instructions | After, instructions |
|---|---:|---:|
| Forward FFT stages | 324,315,759 | 295,156,845 |
| CRT reconstruction | 334,602,432 | 318,159,972 |
| Forward NTT | 210,999,409 | 197,426,466 |
| Inverse NTT | 164,574,889 | 158,925,440 |
| Inverse FFT stages | 330,356,181 | 330,356,181 |
| Modular linear combinations | 278,795,340 | 278,795,340 |

Local Qwen4 reviewed screening arithmetic and the measured CRT costs.
The selected code uses a smaller signed product only for forward
transforms of bounded Gaussian draws. NTRU and inverse transforms
retain the full-width product. The bound and rounding are documented
in vect.rs. The last forward and first inverse NTT stages process
adjacent pairs. Blocks with at least four butterflies convert their
root once. CRT reconstruction uses the same quotient estimate for a
public multiplier shared by all residues at a level.

#### Twenty QEMU pilots

Each entry is one complete run per degree with selector 2. All forty
key pairs, expanded slots and signatures matched the reference bytes.
An independent verifier checked each signature and a wrong message.
Unselected pilots are performance experiments only.

| Round | Change | 1024 virtual s | 512 virtual s |
|---|---|---:|---:|
| 1 | Specialize adjacent pairs in the forward NTT. | 23.243544 | 3.066852 |
| 2 | Specialize adjacent pairs in the inverse NTT. | 23.344285 | 3.082516 |
| 3 | Combine both pair stages. | 23.298664 | 3.074623 |
| 4 | Round 3 with a conversion threshold of four. | 23.135386 | 3.050478 |
| 5 | Round 3 with a conversion threshold of eight. | 23.159305 | 3.054177 |
| 6 | Round 3 with MLS for limb reduction. | 23.298664 | 3.074623 |
| 7 | Round 6 with a separate modulus subtraction. | 23.298664 | 3.074623 |
| 8 | Round 6 with one CRT factor conversion per level. | 23.167124 | 3.055949 |
| 9 | Round 7 with one CRT factor conversion per level. | 23.167124 | 3.055949 |
| 10 | Round 7 with inline modular linear combinations. | 23.249722 | 3.068578 |
| 11 | Round 1 with a bounded high word for the screening FFT. | 23.010143 | 3.039146 |
| 12 | Round 3 with the same FFT specialization. | 23.065262 | 3.046917 |
| 13 | Round 11 with explicit signed halfword narrowing. | 23.147474 | 3.055546 |
| 14 | Round 12 with explicit signed halfword narrowing. | 23.202593 | 3.063317 |
| 15 | Round 11 with two shifted partial products. | 23.103753 | 3.050216 |
| 16 | Round 12 with two shifted partial products. | 23.158873 | 3.057988 |
| 17 | Round 4 with the bounded screening FFT. | 22.901985 | 3.022772 |
| 18 | Round 17 with the shared CRT factor conversion. | 22.770446 | 3.004099 |
| 19 | Round 18 without the adjacent inverse stage. | 22.847412 | 3.015737 |
| 20 | Round 19 with out-of-line scaled polynomial subtraction. | 22.852853 | 3.016444 |

Round 20 added 20 bytes of stack per degree. All other pilots matched
the baseline stack. The selected build also widened the 512 scan from
104 to 107 after the pilots. This explains the difference between
round 18 and final 512 timings.

#### Fixed budgets and exhaustion

The selected build uses three groups of three solves at 1024 with
screen widths 124, 118 and 139. At 512 it uses four solves after 107
screens. Signing still uses four and three attempts respectively.
The larger experimental build uses four groups of three solves with
125 screens each at 1024, and two groups of three with 100 screens
each at 512. It was tested separately in the benchmark workspace.

| Degree | Dataset | Inputs | Previous failures | Selected failures | Larger budget failures |
|---|---|---:|---:|---:|---:|
| 1024 | Development | 98,304 | 103 | 103 | 7 |
| 512 | Development | 98,304 | 75 | 72 | 1 |
| 1024 | Additional check | 8,192 | 7 | 7 | 0 |
| 512 | Additional check | 8,192 | 1 | 1 | 0 |
| 1024 | Held out | 98,304 | 98 | 98 | 11 |
| 512 | Held out | 98,304 | 82 | 81 | 1 |

On held-out inputs the selected failure rates were 0.0997% and
0.0824%. The larger budget reached 0.0112% and 0.0010% respectively.
At this sample size, at most nine failures meet the strict 0.01%
target. All 180 held-out cases that exhausted any schedule were
replayed through all three implementations. The 168 successful
recoveries matched ordinary generation and passed independent
signature verification.

In the 1024 development set, 100 of the 103 failures needed more than
nine solves. Increasing only screen widths cannot recover these keys.
The larger budget recovered 167 development keys beyond the selected
build. They matched ordinary generation and their signatures passed
independent verification. The selected 512 budget recovered three
keys relative to the previous build. The additional check used suffixes
26, 106, 171 and 245. The held-out inputs used 48 further distinct
suffixes sampled without replacement. Each fixture starts with the
little-endian index 0 through 2,047 and repeats its suffix for 28 bytes.

| Degree | Larger budget QEMU virtual s | Peak bytes, interrupts off |
|---|---:|---:|
| 1024 | 30.172610 | 19,292 |
| 512 | 4.977606 | 10,588 |

The larger budget had one QEMU pilot per variant. Both signatures
verified independently. The 20-run Nordic and QEMU series used the
faster selected build. The failure counts measure deterministic test
sets. They do not certify a population failure rate below 0.01%.

#### Verification and timing boundary

Each group of twenty had one cycle count on Nordic and one tick count
on QEMU. All forty Nordic key pairs matched QEMU byte for byte.
The forty primary QEMU outputs matched ordinary key generation,
expansion and signing. Python checked the public-key equation at
each NTT point and the key digest. The independent verifier accepted
47 records and rejected their wrong-message controls, covering
42 QEMU pipeline runs, two success controls and three recovered keys.

| Degree | Full traces | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 20 | 2,846,305,701 | 630,870,378 |
| 512 | 20 | 379,584,854 | 85,383,993 |

Ordered instruction and memory address fingerprints matched for each
degree. One matched success and exhaustion pair per degree also had
identical fingerprints up to and including the public-key digest.

| Degree | Index | Failure / success suffix | Instructions through digest | Memory accesses |
|---|---:|---|---:|---:|
| 1024 | 1597 | 135 / 136 | 2,846,295,564 | 630,864,167 |
| 512 | 1435 | 11 / 12 | 379,580,234 | 85,380,953 |

The audit pins both forward FFT specializations, the predicated NTT
operations and the CRT subtraction loop. Six QEMU images passed with
the existing public exclusions. Host tests passed for compact keygen
(40), default keygen (12) and the instruction checker (18). Cortex-M3
arithmetic checks included the new signed high-word bounds, the CRT
multipliers, 65,921 reciprocal and scaling cases, 65,536 squares and
65,536 randomized CRT cases.

The exhaustion comparison stops before clearing output and returning
status. A failure is visible and an external retry can expose another
budget through latency. These measurements do not prove constant
time or exclude power and electromagnetic leakage.

### Ten more rounds of FFT and screening optimization (16 December 2026)

The selected build saved 0.835 seconds on Nordic for FN-DSA-1024 and
0.085 seconds for FN-DSA-512. It used eight fewer stack bytes on the
board for each degree. One additional fixed screen recovered one key
per degree in the development set. Exhaustion on a separate sample of
8,192 inputs per degree was unchanged.

| Degree | Cortex-M3 QEMU virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles per run |
|---|---:|---:|---:|
| 1024 | 23.464874 → 23.289165 | 82.586212 → 81.750859 | 5,232,054,975 |
| 512 | 3.087952 → 3.074744 | 10.844465 → 10.759580 | 688,613,105 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | Peak stack bytes, QEMU / Nordic |
|---|---:|---:|---:|
| 1024 | 19,336 → 19,328 | 19,300 → 19,292 | 2,752 / 2,716 |
| 512 | 10,840 → 10,832 | 10,804 → 10,796 | 2,448 / 2,412 |

Each platform ran selectors 71 through 89 and 91 for each degree.
The baseline used a different set of inputs. Each final group of
twenty had one QEMU tick count and one Nordic cycle count. Primary
timings exclude interrupts. Two extra SysTick-enabled QEMU boots
contribute to the memory peaks. A separate microsecond timer resolved
cycle counter wrap on the 64 MHz nRF52840. Nordic ran key generation
in SRAM and resumed the installed firmware after every measurement.

Static allocation (16,576 or 8,384 bytes) plus measured stack left
at least 672 bytes below 20,000. This assumes separate storage for
the 16 KiB and 8 KiB expanded keys. Benchmark code, other firmware
and transport are excluded. These measurements cannot establish a
whole-device RAM bound on the SLC38IMA800A8.

#### Ten QEMU pilots and build selection

Each pilot used selector 2 once per degree, with interrupts disabled.
All twenty pilot signatures passed independent verification. Times are
virtual seconds. These pilots are excluded from the final series.

| Round | Change tested | 1024 s | 512 s |
|---|---|---:|---:|
| 1 | Extract bit 32 of the public root sum with SBFX and sign-extend it to a mask. | 23.222207 | 3.057402 |
| 2 | Combine the two sign corrections for the third FFT product. | 23.464874 | 3.087952 |
| 3 | Combine rounds 1 and 2. No gain over round 1. | 23.222207 | 3.057402 |
| 4 | Explicitly extract low and high halfwords as suggested by local Qwen4. | 23.307307 | 3.068105 |
| 5 | Schedule both partial product groups in inline Thumb-2 assembly. | 23.486350 | 3.090978 |
| 6 | Move the assembly into a separate function. | 24.605839 | 3.229624 |
| 7 | Use round 1 and return screening results packed in one register. | 23.222191 | 3.057404 |
| 8 | Derive the degree from the public number of slots. | 23.222207 | 3.057402 |
| 9 | Combine rounds 7 and 8. The 512 stack grew by eight bytes. | 23.222191 | 3.057406 |
| 10 | Use a unary slot count with wider screening. | 23.245317 | 3.068535 |

Round 1 preserved the independent rounding of all three FFT products.
The inverse transform checker now checks both register moves in its
two-instruction predication block. The unary slot update generated a
conditional OR on the pass bit, so the selected build retained the
original slot updates and the wider schedule.

Summing the adjacent f and g bytes in one pass reduced the screening
frame. The peak then moved to the depth-one polynomial transform.
Two preliminary Nordic measurements per degree showed a four-byte
increase over the previous baseline. Separating the conversion routines
increased the QEMU stack further. Isolating the pointwise subtraction
instead brought the interrupt-disabled stack down to 2,716 and 2,412
bytes. All final measurements use that version.

#### Fixed work and exhaustion

| Degree | Screen widths, before → after | Solves | Parity windows | Exhaustions in 90,112 development inputs | Exhaustions in 8,192 additional inputs |
|---|---|---:|---:|---:|---:|
| 1024 | 124 + 117 + 139 → 124 + 118 + 139 | 9 | 1,600 | 90 → 89 | 14 → 14 |
| 512 | 103 → 104 | 4 | 452 | 67 → 66 | 9 → 9 |

The additional inputs used a four-byte little-endian index from 0
through 2,047 followed by 28 copies of 28, 103, 172 or 246 decimal.
Both versions replayed all 180 inputs predicted to exhaust either
budget. The recovered keys (suffix 19, index 1264 for 1024 and suffix
238, index 1912 for 512) matched ordinary generation. No previous
success was lost. Width selection used the development data, so these
results do not establish a reduction in population failure probability.

The generator completes every slot and retains the first acceptable
key. It returns failure on exhaustion without starting a second budget.
Signing retains four attempts at 1024 and three at 512.

#### Independent verification and timing

All forty physical key pairs matched the corresponding QEMU bytes. The
forty primary QEMU key pairs, expanded keys and signatures also matched
ordinary generation. Python checked the public-key equation at every
transform point and verified the digest. The independent verifier
accepted 46 final signature records and rejected the corresponding
wrong messages. These cover 42 QEMU pipeline signatures, two success
controls and two host signatures made with the recovered keys.

| Degree | Full traces | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 20 | 2,911,145,682 | 644,465,796 |
| 512 | 20 | 384,343,045 | 86,441,247 |

The ordered instruction and memory address fingerprints matched across
the twenty successes per degree. These exhaustion and success controls
also matched through the public-key digest.

| Degree | Index | Failure / success suffix | Instructions through digest | Memory accesses |
|---|---:|---:|---:|---:|
| 1024 | 1597 | 135 / 136 | 2,911,135,545 | 644,459,585 |
| 512 | 1435 | 11 / 12 | 384,338,425 | 86,438,207 |

The Cortex-M3 arithmetic harness checked complex products for all
non-axis roots and their conjugates against generic multiplication.
It also checked 65,921 scaling and reciprocal cases, 65,536 squares,
and 65,536 randomized CRT cases. Host checks covered 40 compact tests,
12 default tests, 18 instruction checker tests and 1,032 scripted
parity cases. Six QEMU images passed the instruction audit with
existing public exclusions.

The exhaustion comparison ends before output clearing and status
return. Failure remains observable and a caller that launches another
budget can reveal that decision through latency. This evidence does
not prove constant time for arbitrary inputs or exclude physical
side channels.

### Ten iterations of fixed-budget key generation (16 December 2026)

FN-DSA-1024 took 0.161 seconds less on Nordic and 0.017 virtual
seconds less on QEMU. The selected build spent most of its arithmetic
savings on eleven more candidate screens at 1024 and two more at 512.
Across 90,112 deterministic inputs per degree, these screens recovered
two 1024 keys and three 512 keys. Both variants used four fewer stack
bytes on Nordic.

| Degree | Cortex-M3 QEMU virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles per run |
|---|---:|---:|---:|
| 1024 | 23.481566 → 23.464874 | 82.746813 → 82.586212 | 5,285,517,597 |
| 512 | 3.103757 → 3.087952 | 10.913799 → 10.844465 | 694,045,749 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | Peak stack bytes, QEMU / Nordic |
|---|---:|---:|---:|
| 1024 | 19,336 → 19,336 | 19,304 → 19,300 | 2,760 / 2,724 |
| 512 | 10,840 → 10,840 | 10,808 → 10,804 | 2,456 / 2,420 |

The final series used selectors 51 through 70 on both platforms.
Each degree returned identical QEMU ticks and identical Nordic cycles
across twenty successful runs per platform. The previous series used
different seeds. Primary timings exclude interrupts. Two additional
QEMU boots with SysTick enabled contribute to peak RAM. Nordic ran
key generation in SRAM on the 64 MHz nRF52840. A separate timer
resolved cycle counter wrap. The installed firmware resumed after
each run.

The largest measured static allocation plus stack left 664 bytes
below 20,000. Static buffers account for 16,576 bytes at 1024 and
8,384 at 512. The 16 KiB and 8 KiB expanded key slots require separate
storage. Benchmark code, other firmware and transport are excluded.
These measurements cannot establish whole-device RAM use on Infineon.

#### Iteration results

Each pilot used selector 2 once per degree on QEMU. Times are virtual
seconds with interrupts disabled. All twenty pilot signatures passed
independent verification. Only iteration 10 went into the final
twenty-seed series on each platform.

| Round | Change and decision | 1024 s | 512 s |
|---:|---|---:|---:|
| 1 | Use a precomputed transform multiplier for blocks of at least two butterflies. Retained. | 23.448763 | 3.098753 |
| 2 | Raise the threshold to eight. Slower. | 23.552826 | 3.114533 |
| 3 | Precompute even for a single butterfly. Slower. | 23.594771 | 3.120996 |
| 4 | Compute only the product high word, threshold four. Rejected because LLVM generated UMULL. | 22.859687 | 3.012441 |
| 5 | High word only, threshold two. Rejected for the same instruction. | 22.795444 | 3.002247 |
| 6 | Force a halfword extraction, threshold one. Slower. | 23.669378 | 3.132356 |
| 7 | Start from round 1 and scale by 12,289 with shifts and carries in registers. | 23.368654 | 3.087789 |
| 8 | Square fixed-point inputs with one doubled mixed product. | 23.272260 | 3.074497 |
| 9 | Unroll both 32-step reciprocal halves. | 23.254123 | 3.072015 |
| 10 | Remove redundant loop control, split the first FFT root into halves and widen the fixed scans. Selected. | 23.464874 | 3.087952 |

Local Qwen4 suggested computing just the high word and reusing the
public factor halves. Its proposed bound was too small. A 31-bit
residue times a 32-bit factor can approach 2^63. The selected build
retains the checked short-product implementation. The reciprocal
checker now requires both complete carry chains. The first screening
FFT stage takes signed bytes, so the sum and difference are in
[-256, 255] and each halfword product fits in signed 32 bits.

#### Exhaustion and fixed work

| Degree | Screen widths, before → after | Solves | Parity windows | Exhaustions in 81,920 development inputs | Exhaustions in 8,192 additional inputs |
|---|---|---:|---:|---:|---:|
| 1024 | 124 + 117 + 128 → 124 + 117 + 139 | 9 | 1,596 | 85 → 84 | 7 → 6 |
| 512 | 101 → 103 | 4 | 448 | 63 → 60 | 7 → 7 |

The additional inputs used a four-byte little-endian index from 0
through 2,047 followed by 28 copies of 19, 86, 165 or 238 decimal.
Both versions replayed the 162 cases predicted to exhaust either
budget. All five recovered keys matched ordinary generation and no
prior success was lost. The small counts and use of the development
data to select widths limit conclusions about the failure probability
on unseen inputs.

The generator runs all slots, keeps the first acceptable key and
returns failure on exhaustion. It never automatically launches a
second budget. Signing still schedules four attempts for 1024 and
three for 512.

#### Independent verification and timing

All forty Nordic key pairs matched QEMU byte for byte. The forty
primary QEMU key pairs, expanded slots and signatures matched ordinary
generation. Python checked the public-key equation at every transform
point and verified the digest. The independent verifier accepted
49 final records and rejected all wrong-message controls. These include
42 QEMU pipeline signatures, two success controls and five host
signatures from recovered keys. Pilot records are counted separately.

| Degree | Full traces | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 20 | 2,933,109,274 | 666,994,479 |
| 512 | 20 | 385,993,987 | 88,945,441 |

The same 20 inputs produced four distinct key-generation times on
the cached ordinary 1024 QEMU image and two on the ordinary 512 image.
The fixed-budget images produced one time per degree. This comparison
checks that the fixture set exercises variation in ordinary generation.

Ordered instruction and memory address fingerprints matched within
each group of twenty. Each exhaustion and success pair also matched
through the public-key digest.

| Degree | Index | Failure / success suffix | Instructions through digest | Memory accesses |
|---|---:|---:|---:|---:|
| 1024 | 1597 | 135 / 136 | 2,933,099,137 | 666,988,268 |
| 512 | 1435 | 11 / 12 | 385,989,367 | 88,942,401 |

The Cortex-M3 arithmetic harness checked 65,921 scaling and reciprocal
inputs and 65,536 squares, including boundary values. Host checks
passed for 40 compact tests, 12 default tests, 18 instruction checker
tests and 1,032 scripted parity cases. All six final QEMU images
passed the linked instruction audit with existing public exclusions.

The failure comparison stops before output clearing and status return.
Exhaustion remains visible and a caller that retries can reveal that
decision through latency. The measurements do not prove constant time
for arbitrary inputs or rule out physical side channels.

### Twenty-run evaluation of transform and CRT changes (16 December 2026)

On Nordic the fixed-budget generator saved 1.103 seconds for FN-DSA-1024
and 0.137 seconds for FN-DSA-512. Both variants used 20 fewer stack
bytes on the board. The wider fixed scans recovered one key per degree
in the development data. The additional sample showed no change in
exhaustion.

| Degree | Cortex-M3 QEMU virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles per run |
|---|---:|---:|---:|
| 1024 | 23.981521 → 23.481566 | 83.850053 → 82.746813 | 5,295,796,053 |
| 512 | 3.169198 → 3.103757 | 11.051233 → 10.913799 | 698,483,116 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | Peak stack bytes, QEMU / Nordic |
|---|---:|---:|---:|
| 1024 | 19,344 → 19,336 | 19,324 → 19,304 | 2,760 / 2,728 |
| 512 | 10,864 → 10,840 | 10,828 → 10,808 | 2,456 / 2,424 |

Each degree used twenty new deterministic public inputs (fixture
selectors 20 through 39) on both platforms. All twenty measurements
per degree had identical ticks on QEMU and identical cycles on Nordic.
The previous series used different inputs. Timing runs disabled
interrupts. Two extra QEMU boots with SysTick enabled contribute to
the memory peaks. A microsecond timer resolved 32-bit cycle counter
wrap on the 64 MHz nRF52840. Nordic ran key generation in SRAM and
resumed installed firmware after each measurement.

The largest measured static workspace plus stack left 664 bytes
below 20,000. Static buffers account for 16,576 bytes at 1024 and
8,384 at 512. The budget assumes separate 16 KiB and 8 KiB expanded
key slots. Code, transport and other firmware overhead are excluded.
These figures cannot establish a whole-device bound on the SLC38IMA800A8.

#### Implementation

* In long number-theoretic transform blocks, convert the public root
  from Montgomery form once and reuse its Shoup factor for at least
  four butterflies. Short blocks retain Montgomery multiplication.
  Explicit slice splits avoid compiler-generated division. The linked
  instruction audit pins both paths. The choice depends on stage length.
* In the Thumb-2 residue loop, each intermediate digit stays below
  2^31. Canonical reduction occurs after the loop. For CRT centering,
  a low-to-high borrow computes the mask for the subtraction. Local
  Qwen4 suggested tightening the subtraction. Its proposed conditional
  instructions and borrow handling were unsuitable. The implementation
  loads both operands and subtracts the masked value on every iteration.
* The public-key digest absorbs directly into the interleaved SHAKE
  state, avoiding the larger native permutation stack frame. Tests
  cover partial and exact rate blocks and both encoded key lengths.

Before the transform change, four Nordic pilots per degree took
83.780 and 11.061 seconds respectively. The latter was a regression.
Those eight measurements are excluded from the final series.

#### Fixed work and exhaustion

| Degree | Screen widths, before → after | Solves | Parity windows | Exhaustions in 73,728 development inputs | Exhaustions in 8,192 additional inputs |
|---|---|---:|---:|---:|---:|
| 1024 | 124 + 117 + 125 → 124 + 117 + 128 | 9 | 1,552 | 80 → 79 | 6 → 6 |
| 512 | 100 → 101 | 4 | 440 | 58 → 57 | 6 → 6 |

Every call runs all slots and retains the first acceptable key. The
signer still schedules four attempts at 1024 and three at 512. The
additional inputs encode indices 0 through 2,047 in little-endian order
followed by 28 copies of 23, 91, 163 or 241 decimal. Replaying the
150 possible exhaustion cases with both generator versions confirmed
the predictions and found no lost successes. Both recovered keys matched
ordinary key generation. The development data informed the chosen
widths. The observed counts do not establish a lower failure probability
on unseen inputs.

#### Independent verification and timing

All forty Nordic key pairs matched the corresponding QEMU bytes.
The forty primary QEMU pipeline outputs matched ordinary generation
for key pairs, expanded slots and signatures. Python checked the
public key equation at every transform point and verified the digest.
The independent verifier accepted 46 records and rejected every
wrong-message control. These comprised 42 QEMU pipeline records,
two success controls and two host signatures from recovered keys.

| Degree | Full traces | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 20 | 2,935,195,708 | 675,359,009 |
| 512 | 20 | 387,969,633 | 90,646,161 |

Per degree, the ordered instruction and memory address fingerprints
matched across all twenty successful inputs. Each success and exhaustion
pair below also matched through the public key digest.

| Degree | Index | Failure / success suffix | Instructions through digest | Memory accesses |
|---|---:|---:|---:|---:|
| 1024 | 1597 | 135 / 136 | 2,935,185,571 | 675,352,798 |
| 512 | 1435 | 11 / 12 | 387,965,013 | 90,643,121 |

Host tests passed for compact (39) and default (12) key generation, both common
library configurations (16 each), 18 instruction checker tests and 1,032 scripted
parity cases. The Cortex-M3 arithmetic build compared 15,092 root
products across all 308 primes against wide arithmetic and Montgomery
reduction. It also checked centered residues at digit boundaries,
strided reductions and 65,536 randomized CRT cases. Six QEMU images
passed the instruction audit with existing public exclusions.

The failure comparison ends before output clearing and status return.
Exhaustion remains observable. Automatically starting another budget
can reveal retries through latency. These checks cover the measured
builds and inputs. They cannot prove constant time on arbitrary inputs
or exclude physical side channels.

### Twenty-run evaluation of fixed-budget key generation (16 December 2026)

The revised generator reduced FN-DSA-1024 key generation by 0.316 s
on Nordic. Its measured peak fell by 16 bytes on Nordic and 32 bytes
on QEMU with interrupts. Wider fixed
screens recovered one 1024 key and five 512 keys on the development
inputs. Exhaustion on a separate 8,192 inputs per degree was unchanged.

| Degree | Cortex-M3 QEMU virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles per run |
|---|---:|---:|---:|
| 1024 | 24.222527 → 23.981521 | 84.165771 → 83.850053 | 5,366,403,388 |
| 512 | 3.193715 → 3.169198 | 11.081689 → 11.051233 | 707,278,924 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | Peak stack bytes, QEMU / Nordic |
|---|---:|---:|---:|
| 1024 | 19,376 → 19,344 | 19,340 → 19,324 | 2,768 / 2,748 |
| 512 | 10,880 → 10,864 | 10,844 → 10,828 | 2,480 / 2,444 |

Each platform ran twenty public seeds per degree, including the ten
from the preceding evaluation. Each degree had one QEMU tick count
and one Nordic cycle count across its twenty runs with interrupts
disabled. Two additional QEMU boots with SysTick enabled contribute
to the memory peaks. Nordic ran key generation in SRAM on a 64 MHz
nRF52840. A separate timer resolved cycle counter wrap. The probe
resumed installed firmware after every run.

Static workspace (16,576 or 8,384 bytes) plus measured stack left
at least 656 bytes below 20,000. This budget assumes separate storage
for the 16 KiB or 8 KiB expanded key. It excludes benchmark code,
transport and other firmware. The measurements do not establish a
whole-device bound on the SLC38IMA800A8.

#### Arithmetic and fixed work

Following a local Qwen4 review, CRT reconstruction now computes the
public Shoup factor once per prime. The Thumb-2 loop uses 16-bit
partials and maps the estimated remainder minus p into the interval
[-p, 0) before adding a reduced digit. Its loop branch uses flags
from the public index decrement. The instruction checker pins that
sequence. Separate preparation, reconstruction and reduction functions
let the intermediate NTRU steps reuse stack space.

The first Nordic pilot used 369 screens for 1024 and took 84.232 s.
The final version uses a shorter modular correction and 366 screens.
Both variants retain their full solve counts and first acceptable
key selection. Signing retains four attempts for 1024 and three for
512. No automatic second budget was added.

| Degree | Screen widths, before → after | Solves | Parity windows | Exhaustions in 65,536 development inputs | Exhaustions in 8,192 additional inputs |
|---|---|---:|---:|---:|---:|
| 1024 | 124 + 117 + 114 → 124 + 117 + 125 | 9 | 1,540 | 72 → 71 | 9 → 9 |
| 512 | 98 → 100 | 4 | 436 | 58 → 53 | 5 → 5 |

The additional inputs use indices 0 through 2,047 in little-endian
order followed by 28 copies of 16, 89, 156 or 243 decimal. Both
generator versions replayed all 144 fixtures predicted to exhaust
either budget. No previously successful fixture was lost. The
development inputs informed schedule selection, so their gains
cannot establish a lower population failure probability.

#### Independent checks and timing limits

All forty Nordic key pairs matched the corresponding QEMU bytes.
The forty primary QEMU key pairs, expanded keys and signatures
matched ordinary generation. Python independently checked the public
key equation at every transform point and checked the public key
digest. The independent verifier accepted 50 signature records
and rejected the corresponding wrong messages. This covers 42 QEMU
pipeline records, two success controls and six host signatures from
recovered keys. An initial host export used the wrong signature
length for 512. Correcting the fixture export resolved that failure.

| Degree | Full traces | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 20 | 2,997,690,107 | 688,656,853 |
| 512 | 20 | 396,149,776 | 92,745,857 |

Ordered instruction and memory address fingerprints matched across
the twenty successes per degree. The following exhaustion and success
controls also matched through the public key digest.

| Degree | Index | Failure / success suffix | Instructions through digest | Memory accesses |
|---|---:|---:|---:|---:|
| 1024 | 1597 | 135 / 136 | 2,997,679,970 | 688,650,642 |
| 512 | 1435 | 11 / 12 | 396,145,156 | 92,742,817 |

The Cortex-M3 arithmetic test compared strided reductions against
wide arithmetic across all table primes, lengths 0 through 9 and
strides 1 through 4. It also exercised 65,536 randomized CRT cases.
The host passed 37 compact tests, 10 default tests, 17 instruction
checker tests and 1,032 scripted parity cases. Six QEMU images passed
the long multiply and division audit with existing public exclusions.

Exhaustion remains visible to callers. The comparison stops before
output clearing and status return. Retrying after exhaustion can
reveal a second budget through latency. The tested traces and cycle
counts provide evidence for these builds and fixtures only. They do
not prove constant time or exclude physical side channels.

### Ten-run evaluation of CRT carry propagation (16 December 2026)

The fixed-budget generator keeps nine solves for FN-DSA-1024 and four
for FN-DSA-512. It now scans six more candidates in the first 1024 batch
and one more at 512. Each invocation completes every batch and retains
the first acceptable key. Signing still uses four and three attempts
respectively. No key format or acceptance criterion changed.

| Degree | QEMU virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles per run |
|---|---:|---:|---:|
| 1024 | 24.466702 → 24.222527 | 84.562685 → 84.165771 | 5,386,609,347 |
| 512 | 3.218101 → 3.193715 | 11.120374 → 11.081689 | 709,228,106 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | QEMU / Nordic stack bytes |
|---|---:|---:|---:|
| 1024 | 19,384 → 19,376 | 19,348 → 19,340 | 2,800 / 2,764 |
| 512 | 10,888 → 10,880 | 10,852 → 10,844 | 2,496 / 2,460 |

The ten public seeds per degree were the same as in the preceding
benchmark. Each group of ten produced identical QEMU ticks and identical
Nordic cycle counts. QEMU times use the Cortex-M3 virtual clock with
SysTick disabled. Two extra interrupt-enabled boots contribute to the RAM
peaks. Nordic measured key generation alone in SRAM on a 64 MHz nRF52840
with interrupts disabled. A separate microsecond timer resolved the cycle
counter wrap. The installed firmware resumed after each measurement.

Measured static workspace plus peak stack stayed at least 624 bytes
below 20,000. The separate 16 KiB and 8 KiB expanded slots, benchmark
code, firmware and transport overhead are outside the totals. This was
not an Infineon hardware measurement.

#### Implementation and tradeoffs

A local Qwen4 review suggested computing the CRT carry in 32-bit words.
The proposed carry omitted bit 31. The corrected implementation takes
the low-word overflow into the high word and shifts bit 31 into the
next digit's carry. A Rust-only pilot gave negligible speed improvement.
The Thumb-2 multiply-add loop keeps the multiplier halves and carry in
registers and checks public bounds before the loop. The timing checker
pins the carry sequence, including the instructions between ADDS and ADC.
The workspace and encoding assertions still check the exact lengths.
Removing their panic formatting operands reduced stack use.

A pilot with 363 screens at 1024 and 99 at 512 was faster on the
emulator but took 84.854 and 11.123 seconds on Nordic, both slower
than the previous build. The table excludes the pilot. Each target
ran the final schedule ten times per degree.

| Degree | Screen widths, before → after | Parity windows | Exhaustions on 57,344 development inputs | Exhaustions on 8,192 fresh inputs |
|---|---|---:|---:|---:|
| 1024 | 118 + 117 + 114 → 124 + 117 + 114 | 1,496 | 66 → 65 | 7 → 7 |
| 512 | 97 → 98 | 428 | 54 → 53 | 5 → 5 |

The fresh seeds contain a four-byte little-endian index from 0 through
2,047 followed by 28 repetitions of 5, 94, 177 or 232 decimal. Both
versions reproduced all 132 predicted exhaustion cases. In 130 cases
both failed and wiped the arena. The recovered 1024 key (suffix 135,
index 853) and 512 key (suffix 82, index 1383) matched ordinary
generation. No prior success was lost on the tested inputs. Exhaustions
fell from 73 to 72 and 59 to 58 per 65,536 inputs respectively. The
fresh set showed no change. A lower population failure rate remains
unproven.

#### Independent checks and timing limits

All 20 Nordic key pairs matched the corresponding QEMU bytes. The
primary QEMU pipeline outputs matched the ordinary generator's keys,
expanded slots and signatures. Python checked the public-key relation
and SHAKE digest. The independent verifier accepted 26 signature records
and rejected all wrong-message controls. They comprise 22 pipeline
records, two successful controls and two host signatures made with the
recovered keys.

| Degree | Full traces | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 10 | 3,027,815,914 | 698,715,670 |
| 512 | 10 | 399,214,416 | 93,655,081 |

Within each degree the ordered instruction and address fingerprints
matched across all ten successes. Each pair below also matched through
the public-key digest across success and exhaustion. The old 1024
control at index 853 now succeeds, so the comparison uses index 1597.

| Degree | Index | Failure / success suffix | Instructions through digest | Memory accesses |
|---|---:|---:|---:|---:|
| 1024 | 1597 | 135 / 136 | 3,027,805,777 | 698,709,459 |
| 512 | 1435 | 11 / 12 | 399,209,796 | 93,652,041 |

A separate Cortex-M3 build compared 65,536 deterministic randomized
CRT multiply and strided multiply-add cases with wide arithmetic.
The host passed 37 compact tests, 10 default tests, 16 instruction
checker tests and 1,032 scripted parity cases. All six linked images
passed the audit for long multiplies and division with the existing
public exclusions.

Exhaustion is visible at the API boundary. The paired comparison ends
before output clearing and status return. An automatic second budget
would expose that retry through latency. These results cannot prove
constant-time execution for arbitrary inputs or exclude other physical
side channels.

### Ten-run fixed-budget key generation (16 December 2026)

Each degree used ten different public seeds on both targets. Within a
degree, all ten Nordic cycle counts matched and all ten QEMU keygen
ticks matched. Two additional QEMU runs enabled SysTick to measure
interrupt overhead. Nordic measured key generation alone. QEMU also
expanded each key and signed a test message.

| Degree | QEMU virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles per run |
|---|---:|---:|---:|
| 1024 | 24.790243 → 24.466702 | 85.649395 → 84.562685 | 5,412,011,867 |
| 512 | 3.259416 → 3.218101 | 11.262545 → 11.120374 | 711,703,965 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | QEMU / Nordic stack bytes |
|---|---:|---:|---:|
| 1024 | 19,392 → 19,384 | 19,356 → 19,348 | 2,808 / 2,772 |
| 512 | 10,896 → 10,888 | 10,860 → 10,852 | 2,504 / 2,468 |

The Cortex-M3 virtual clock counts guest instructions. The table uses
SysTick off for time and includes SysTick in the RAM peaks. The nRF52840
ran the Thumb-2 benchmark from SRAM at 64 MHz with interrupts off. A
microsecond timer disambiguated cycle-counter wrap. The board resumed
its installed firmware after each run. The figures include static
workspace and measured stack. The smallest margin was 616 bytes below
20,000. Separate 16 KiB and 8 KiB expanded slots, harness code, platform
firmware and transport overhead are excluded. No Infineon device was
measured.

#### Changes and tradeoffs

The Arm polynomial update splits the signed multiplier once per column
and propagates carries with short multiplies and register shifts. The
loop uses a fixed stride and public limb count. Moving the bounds check
out of the loop reduced the number of instructions per limb. The bounded
entry point still checks the exact arena length. Omitting the two length
values from its panic diagnostic saved eight stack bytes. Separating key
encoding into another frame raised the peak in a pilot and was discarded.

The first successful candidate wins. Key generation still completes all
nine solves at 1024 and all four at 512. The 1024 final batch gains
twelve screens and the single 512 batch gains two. The signer retains
four and three attempts respectively.

| Degree | Fixed screen widths, before → after | Parity windows | Exhaustions on 49,152 development inputs | Exhaustions on 8,192 fresh inputs |
|---|---|---:|---:|---:|
| 1024 | 118 + 117 + 102 → 118 + 117 + 114 | 1,472 | 60 → 55 | 11 → 11 |
| 512 | 95 → 97 | 424 | 50 → 48 | 6 → 6 |

The development inputs are the previous combined set. Each fresh seed
starts with a four-byte little-endian index from 0 through 2,047 and
repeats 7, 83, 158 or 240 decimal in the remaining 28 bytes. Both
generators replayed all 127 predicted exhaustion cases. The 120 cases
that still exhausted cleared their work areas. All seven recovered
keys matched ordinary generation and passed expansion, signing and
independent verification. No previous success was lost. The fresh set
shows no measured reduction in exhaustion, so the combined improvements
of 71 → 66 and 56 → 54 per 57,344 inputs do not establish a lower
population failure rate.

#### Timing and correctness checks

The 1024 seeds were 2, 90, 1, 46, 26, 145, 174, 225, 3 and 4. The 512
seeds were 1, 181, 33, 2, 3, 4, 5, 6, 7 and 8. All 20 Nordic key pairs
matched QEMU byte for byte. Independent Python arithmetic checked the
public-key relation and SHAKE digest. The 20 primary QEMU pipelines
matched ordinary key generation, expansion and signature bytes.
The independent verifier accepted all 31 signature records and rejected
each wrong-message control. The records cover 22 pipeline boots, two
successful exhaustion controls and seven host signatures from recovered
keys.

| Degree | Full traces | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 10 | 3,058,337,790 | 717,418,503 |
| 512 | 10 | 402,262,621 | 95,306,299 |

Ordered instruction and address fingerprints matched within each degree.
Separate control builds used the same index and varied only
the repeated suffix within each pair. Both fingerprints matched through
the return from the public-key digest.

| Degree | Index | Failure / success suffix | Instructions through digest | Memory accesses |
|---|---:|---:|---:|---:|
| 1024 | 853 | 135 / 136 | 3,058,327,642 | 717,412,301 |
| 512 | 1435 | 11 / 12 | 402,257,978 | 95,303,259 |

The six linked ordinary, paired and bounded images passed the instruction
audit with the existing public exclusions. The checker pins the limb
carry sequence and rejects substituted loads or dropped carry operations.
The Cortex-M3 test compared signed column arithmetic with a wide integer
reference on 54 boundary combinations and 65,536 deterministic
randomized columns with signed multipliers and strides from one to four.
The host checks included 36 compact and 10 default generator tests,
15 timing checker tests and 1,032 scripted parity cases.

Exhaustion remains visible at the API boundary. Retrying a budget
automatically would reveal that retry in latency. These measurements
do not prove constant-time behavior on all inputs or exclude physical
side channels.

### Fixed-budget key generation with 31-bit products (16 December 2026)

FN-DSA-1024 key generation took **85.649395 s on Nordic**, down 3.22%.
The highest measured RAM use was **19,392 bytes** on QEMU with
interrupts enabled. The wider scans recovered ten 1024 keys and fifteen
512 keys across 49,152 public inputs per degree. Only one recovery per
degree was on inputs held out of schedule selection.

#### Key generation measurements

| Degree | QEMU Cortex-M3 virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles |
|---|---:|---:|---:|
| 1024 | 25.262128 → 24.790243 | 88.503238 → 85.649395 | 5,481,561,257 |
| 512 | 3.356497 → 3.259416 | 11.751039 → 11.262545 | 720,802,860 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | QEMU / Nordic stack bytes |
|---|---:|---:|---:|
| 1024 | 19,400 → 19,392 | 19,364 → 19,356 | 2,816 / 2,780 |
| 512 | 10,904 → 10,896 | 10,868 → 10,860 | 2,512 / 2,476 |

QEMU times use the virtual instruction clock with SysTick off. The peaks
include tests with SysTick on. The nRF52840 ran from SRAM at 64 MHz with
interrupts off. A microsecond timer resolved the 1024 cycle-counter wrap.
The installed firmware resumed after each run. These measurements cover
static workspace and observed stack. The tightest margin was 608 bytes
below 20,000. The separate 16 KiB and 8 KiB expanded key slots, harness
code, firmware and transport overhead are outside these totals. No
Infineon hardware was tested.

#### Where the savings came from

On the previous 1024 image, rebuilding coefficients by CRT took 486 million
guest instructions. The main forward and inverse FFT stages together
took 661 million. The compact Arm path now exploits the 31-bit bounds on
the CRT limbs and reduction factors. The sum of the two cross products
and the carry fits in a 32-bit register. The FFT root product propagates
two halfword carries separately, retaining the signed high word and
each original rounding. An explicit Thumb UXTH keeps LLVM from forming
a long multiply. Returning from the inverse stages before the last
butterfly saved eight stack bytes on each target and degree.

With the old scan widths, the arithmetic and stack pilot took 24.059672
and 3.212574 virtual seconds for 1024 and 512. The results above include
30 more 1024 screens and four more 512 screens. The first successful key
is retained. All batches execute, including empty slots and slots after
a winner. The ordinary generator's schedule and the signer's fixed
four and three attempts are unchanged.

| Degree | Screen widths, before → after | Solves | Fixed parity windows |
|---|---|---:|---:|
| 1024 | 88 + 117 + 102 → 118 + 117 + 102 | 9 | 1,424 |
| 512 | 91 → 95 | 4 | 416 |

Each batch stops advancing the committed stream at its last occupied
slot if full, or at the scan boundary otherwise. Widening a scan cannot
move either boundary earlier on the same valid stream. Extra speculative
draws can still exhaust parity. Under the earlier independent uniform-word
model the parity-only union bounds on the screens are 674 × 2⁻⁶⁴ and
190 × 2⁻⁶⁴ respectively. They exclude screening and solver failures.

#### Exhaustion on deterministic public inputs

| Inputs per degree | 1024 failures, before → after | 512 failures, before → after |
|---|---:|---:|
| 40,960 development streams | 51 → 42 | 59 → 45 |
| 8,192 held-out streams | 19 → 18 | 6 → 5 |
| 49,152 combined | 70 → 60 | 65 → 50 |

The development set is the preceding build's combined set. The held-out
seeds start with a four-byte little-endian index from 0 through 2,047.
The remaining 28 bytes repeat 11, 73, 152 or 249 decimal. Both bounded
generators replayed all 135 cases where either schedule predicted
exhaustion. Both versions matched all predictions. In 110 cases both
failed and cleared the arena.
All 25 recoveries matched ordinary key generation byte for byte and
have regression tests for the work counts and first key. No observed
success was lost. The held-out differences are too small to establish a
population failure rate.

#### Verification and timing limits

The 16 QEMU pipeline boots reproduced the ordinary keys, expanded
slots and signatures. The four Nordic key pairs matched QEMU exactly.
An independent Python check verified the SHAKE digest and the public
key relation at each transform point. The independent signature verifier
accepted 43 records and rejected every wrong-message control. These
include 16 pipeline records, two successful controls below and signatures
made on the host after expanding all 25 newly recovered keys.

| Degree | Traced successes | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 8 | 3,098,780,421 | 737,720,741 |
| 512 | 3 | 407,426,964 | 97,792,469 |

Ordered instruction and memory-access fingerprints matched within each
degree. Nordic cycles matched for seeds 2 and 90 at 1024 and 1 and 181
at 512. Separate QEMU builds compared exhaustion and success through
the return from the public-key digest. Only the repeated seed suffix
changed within each pair. Both fingerprints matched across outcomes.
Each failing boot returned only a 12-byte failure record.

| Degree | Index | Failure / success suffix | Instructions through digest | Memory accesses |
|---|---:|---:|---:|---:|
| 1024 | 853 | 135 / 136 | 3,098,770,273 | 737,714,539 |
| 512 | 1435 | 11 / 12 | 407,422,321 | 97,789,429 |

The final invariant check now combines the validity and exhaustion bits
before branching. The previous compiler output tested the result flag
separately before public-key reconstruction. The linked audit checks
the combined test and rejects changes to the predicated FFT register
moves. Both degrees passed in ordinary, paired and bounded modes. No
long multiply or divide was found in the protected paths. The existing
exclusions for public encoding, expansion indices and formatting remain.

The host passed 35 compact keygen tests, 10 default keygen tests and 15
timing checker tests. The standalone parity harness now passes the mode
explicitly and checks 516 ordinary and 516 bounded cases, including
first acceptance beyond tail 64. A separate Cortex-M3 build compared
FFT and CRT products with reference arithmetic, checked maximal carries
and the reduction factor bound for every prime, then reproduced the 512
pipeline output.

The caller still learns whether the budget exhausted. The comparison
across outcomes ends at the public-key digest, before output clearing
and status return. Starting a second budget on failure would expose
that retry in response time. Matching traces and cycle counts on these
fixtures cannot prove constant-time execution on every input or rule
out other physical side channels.

### Non-restoring reciprocal and wider fixed scans (previous build)

The experimental generator runs the full schedule even after the first
successful solve. The 1024 first batch grows by seven screens. The 512
batch grows by three. All other scan widths and solve counts are unchanged.
The ordinary authenticator path, signing budgets and formats are unchanged.

| Degree | Screen widths, before → after | Solves | Fixed parity windows |
|---|---|---:|---:|
| 1024 | 81 + 117 + 102 → 88 + 117 + 102 | 9 | 1,304 |
| 512 | 88 → 91 | 4 | 400 |

Four windows cover the two polynomial draws per screen, per replay
(two per solve) and in the final reconstruction. The parity-only screen
union bounds under the earlier independent uniform-word model are
614 × 2⁻⁶⁴ and 182 × 2⁻⁶⁴. These exclude screening and solver exhaustion.

#### Key generation measurements

| Degree | QEMU Cortex-M3 virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles |
|---|---:|---:|---:|
| 1024 | 25.502733 → 25.262128 | 89.575745 → 88.503238 | 5,664,207,239 |
| 512 | 3.387639 → 3.356497 | 11.899500 → 11.751039 | 752,066,489 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | QEMU / Nordic stack bytes |
|---|---:|---:|---:|
| 1024 | 19,416 → 19,400 | 19,384 → 19,364 | 2,824 / 2,788 |
| 512 | 10,920 → 10,904 | 10,888 → 10,868 | 2,520 / 2,484 |

QEMU virtual seconds use SysTick off. The peaks include interrupt-enabled
runs. Nordic ran key generation from SRAM at 64 MHz on an nRF52840 with
interrupts disabled. A microsecond timer resolved the 1024 cycle-counter
wrap. The board resumed its installed firmware after each measurement.
The totals include static workspace and measured stack and leave at least
600 bytes below 20,000. They exclude harness code, separate 16 KiB and
8 KiB expanded key slots, firmware and transport overhead. No Infineon
hardware was measured.

#### Arithmetic and stack changes

The reciprocal loop tracks the trial difference and uses the carry
from doubling it to select the next signed correction. Each bit takes
seven Thumb instructions instead of ten, with two fixed 32-bit passes.
The last inverse FFT butterfly omits a product whose root factor is zero.
The remaining two products retain their individual roundings. Montgomery
reduction forms its correction independently of the high-word carry chain.

Separating the adjoint scaling and norm accumulation from the FFTs
reduced the screening stack. Inlining the outer NTT subtraction and
the CRT multiply-add reduced the solver peak. With the old screen widths
the combined pilot took 25.077697 and 3.318773 QEMU seconds respectively.
The measurements above include the additional screens.

#### Exhaustion on deterministic public inputs

| Inputs per degree | 1024 failures, before → after | 512 failures, before → after |
|---|---:|---:|
| 32,768 earlier streams | 43 → 41 | 50 → 47 |
| 8,192 held-out streams | 11 → 10 | 12 → 12 |
| 40,960 combined | 54 → 51 | 62 → 59 |

Each extended seed starts with a four-byte little-endian index from 0
through 2,047. The other 28 bytes repeat the suffix. The earlier streams
are the combined set from the previous section below. New suffixes 31,
64, 159 and 227 (decimal) were held out of schedule selection.

All 116 cases exhausting either modeled budget were run through both
bounded generators. The six recovered keys matched ordinary generation
and passed independent public-key relation and SHAKE checks. The other
110 still exhausted. Failed calls cleared their arenas. No previous
success was lost on these sets. All six recoveries have regression tests
for exact work counts and key bytes. The held-out set gained one 1024
key and no 512 keys. The sample does not establish a population rate.

#### Verification and timing limits

The 16 QEMU boots matched the ordinary key, expansion and signature
bytes. The independent verifier accepted each signature and rejected
the wrong-message controls. The four Nordic keys matched QEMU byte for
byte and passed independent SHAKE and public-key relation checks.

| Degree | Traced successes | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 8 | 3,157,765,963 | 687,856,067 |
| 512 | 3 | 419,562,152 | 93,326,984 |

The ordered instruction and address fingerprints matched within each
degree. The Nordic cycle counts matched for seeds 2 and 90 at 1024 and
1 and 181 at 512. A separate 1024 build fixed the seed index to 1352.
Suffix 49 exhausted and 50 succeeded. Through the return from the last
reconstruction draw both recorded 3,154,905,473 instructions and
687,246,851 accesses with the same ordered fingerprints. The failing
boot emitted only the 12-byte failure record.

The linked audit covered both degrees in ordinary, paired and bounded
modes. It now checks the FFT stages and residue helper as well as fixed
slot order and parity windows. The public encoding, formatting and
expansion-index exclusions are unchanged. Use the bounded reproduction
commands below with a matching ordinary baseline. The comparison reused
ordinary UART records after checking ELF identity and extended the host
watchdog for concurrent guests.

The host suites passed 33 compact keygen tests, 10 default keygen
tests and 14 timing checker tests. An additional Cortex-M3 build
compared the assembly reciprocal against general fixed-point division
on zero, signed power-of-two boundaries and 65,536 deterministic
inputs. It then reproduced the ordinary 512 key, expansion and
signature. The instruction audit pins the seven-operation carry chain
in both halves of the reciprocal and checks the final inverse stage.

The result still reveals exhaustion. Automatically starting another
budget can expose this in response latency. Matching public-fixture
traces and cycle counts do not prove constant time for all inputs or
rule out leakage on physical devices.

### Fixed-budget screening and stack reduction (previous build)

The experimental generator keeps nine solves at 1024 and four at 512.
It uses the time saved in the FFT to screen ten more candidates at 1024
and two more at 512. The public widths are fixed before sampling. A key
found early is retained by masked selection while all remaining slots
execute. Exhaustion clears the arena and returns failure. The default
authenticator path, key formats and signing budgets are unchanged.

| Degree | Screen widths, before → after | Solves | Fixed parity windows |
|---|---|---:|---:|
| 1024 | 81 + 104 + 105 → 81 + 117 + 102 | 9 | 1,276 |
| 512 | 86 → 88 | 4 | 388 |

A full batch resumes after the last selected survivor, which can be
earlier than the scan boundary. Widths count executed screens, including
speculative work. Two windows per polynomial cover the screens, both
draws per solve and final reconstruction. Using the earlier independent
uniform-word model, the parity-only union bounds for the screens are
600 × 2⁻⁶⁴ and 176 × 2⁻⁶⁴. They exclude screening and NTRU exhaustion.

#### Key generation measurements

| Degree | QEMU Cortex-M3 virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles |
|---|---:|---:|---:|
| 1024 | 25.932118 → 25.502733 | 90.931225 → 89.575745 | 5,732,847,666 |
| 512 | 3.460089 → 3.387639 | 12.130841 → 11.899500 | 761,568,011 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | QEMU / Nordic stack bytes |
|---|---:|---:|---:|
| 1024 | 19,496 → 19,416 | 19,460 → 19,384 | 2,840 / 2,808 |
| 512 | 11,008 → 10,920 | 10,972 → 10,888 | 2,536 / 2,504 |

QEMU virtual time uses SysTick off. Peak RAM includes SysTick-on boots.
The nRF52840 ran keygen from SRAM at 64 MHz with interrupts disabled.
The independent microsecond timer resolved the DWT counter wrap at 1024.
The installed firmware resumed after each test. Static buffers and
watermarked stack are included. The harness image, separate 16 KiB and
8 KiB expanded key slots and application and transport overhead are
excluded. The highest measured total leaves 584 bytes below 20,000.
These figures are for test harnesses. No Infineon hardware was measured.

#### Where the savings came from

The first forward butterfly on integer screening inputs uses the equal
real and imaginary components of the first root. Multiplying the integer
sum and difference is exact in Q32.32. The later stages still perform the
three separately rounded products. Both FFT directions now use explicit
real and imaginary half-blocks. A pilot using zipped chunk iterators
introduced two Thumb division instructions on public lengths. Explicit
block indices removed them without changing the instruction exclusions.

The deepest stack write in the 512 pilot came from hashing the encoded
public key. The generator now resets the spent reconstruction stream and
writes the digest straight into the signing key. The residue transform
also returns before CRT reconstruction so the two stages can reuse stack
space. Tests compare FFT outputs with scalar indexing and generic complex
multiplication, and compare reused SHAKE state with fresh public-key hashes.

#### Fixed-budget exhaustion

| Corpus per degree | 1024 failures, before → after | 512 failures, before → after |
|---|---:|---:|
| 24,576 development streams | 37 → 33 | 37 → 35 |
| 8,192 held-out streams | 11 → 10 | 15 → 15 |
| 32,768 combined | 48 → 43 | 52 → 50 |

For each suffix byte, the first four seed bytes encode indices 0 through
2,047 in little-endian order and the other 28 bytes repeat the suffix.
Development suffixes were 121, 49, 167, 202, 37, 82, 151, 219, 22, 68,
139 and 208 in decimal. The held-out suffixes were 14, 57, 135 and 201.
They were excluded from width selection. All 100 inputs that exhausted
either schedule were replayed through both bounded generators. Seven
recovered keys matched ordinary generation and passed independent
public-key and digest checks. The remaining 93 still exhausted. Every
failed replay wiped its arena. No prior success was lost on these sets.

Changing the 1024 batch boundary can lose successes on other streams.
The held-out sample gained one 1024 key and no 512 keys. These small
differences do not establish a lower population exhaustion rate.

#### Verification and remaining timing risk

The 16 QEMU boots matched the ordinary key, expansion and signature
bytes. The independent verifier accepted each signature and rejected
the wrong-message controls. The four Nordic keys matched QEMU byte for
byte and passed independent SHAKE and public-key relation checks.

| Degree | Traced successes | Instructions per keygen | Memory accesses per keygen |
|---|---:|---:|---:|
| 1024 | 8 | 3,187,841,669 | 709,069,339 |
| 512 | 3 | 423,454,812 | 96,647,909 |

The ordered instruction and address fingerprints matched within each
degree. The Nordic cycle counts matched for seeds 2 and 90 at 1024 and
1 and 181 at 512. A separate 1024 build fixed the seed index to 1352.
Suffix 49 exhausted and 50 succeeded. Through the return from the last
reconstruction draw both recorded 3,184,922,799 instructions and
708,397,134 accesses with the same ordered fingerprints. The failing
boot emitted only the 12-byte failure record.

The linked audit covered both degrees in ordinary, paired and bounded
modes. It now checks the FFT stages and residue helper as well as fixed
slot order and parity windows. The public encoding, formatting and
expansion-index exclusions are unchanged. Use the bounded reproduction
commands below with a matching ordinary baseline. The comparison reused
ordinary UART records after checking ELF identity and extended the host
watchdog for concurrent guests.

The release suites passed 33 compact keygen tests including the extended
runs, 10 default keygen tests, 16 shared primitive tests and 14 timing
checker tests. The seven recovered cases have dedicated regression
coverage for key identity and exact screen and solve counts.

The final result distinguishes exhaustion from success. A caller that
automatically starts another budget can expose this event in response
latency. The measurements cover selected public fixtures on pinned
builds. They do not establish constant time for every input or exclude
power, electromagnetic or device-specific timing leakage.

### Nine fixed solves for FN-DSA-1024 (previous build)

The experimental 1024 generator now runs three batches of three solves.
The ninth solve recovers repeated-byte seed 225. Changing the batch
boundaries can also lose previously successful streams. The 512 generator
retains one batch of four solves. Neither generator returns early on
finding a key. Both retain the first valid solution and wipe the arena on
exhaustion. The experimental budget is separate from the authenticator
default. Signing still schedules four attempts at 1024 and three at 512.

| Degree | Screen widths, previous → current | Solves | Parity windows |
|---|---|---:|---:|
| 1024 | 126 + 165 → 81 + 104 + 105 | 8 → 9 | 1,236 |
| 512 | 80 → 86 | 4 → 4 | 380 |

A full batch resumes after its last selected survivor. A partial batch
continues at the scan boundary. Empty slots execute dummy work. The same
two windows per polynomial cover every screen, both replays per solve
and final reconstruction. Applying the earlier independent uniform word
model to the screens gives parity exhaustion bounds of 580 × 2⁻⁶⁴ and
172 × 2⁻⁶⁴ respectively. These bounds exclude screening and solver failure.

#### Key generation measurements

| Degree | QEMU Cortex-M3 virtual seconds, before → after | Nordic seconds, before → after | Nordic cycles |
|---|---:|---:|---:|
| 1024 | 26.591295 → 25.932118 | 91.657349 → 90.931225 | 5,819,598,417 |
| 512 | 3.733085 → 3.460089 | 12.846406 → 12.130841 | 776,373,827 |

| Degree | QEMU peak bytes, before → after | Nordic peak bytes, before → after | QEMU / Nordic stack bytes |
|---|---:|---:|---:|
| 1024 | 19,664 → 19,496 | 19,628 → 19,460 | 2,920 / 2,884 |
| 512 | 11,472 → 11,008 | 11,436 → 10,972 | 2,624 / 2,588 |

QEMU times use SysTick off. Peak RAM includes the interrupt-enabled
boots. The 1024 peak leaves 504 bytes below 20,000. The Nordic harness
ran key generation alone from SRAM on an nRF52840 at 64 MHz with
interrupts disabled. A separate microsecond timer disambiguated one
DWT counter wrap at 1024. The installed firmware resumed after each run.
RAM totals cover static workspace and measured stack. They exclude
the harness image, separate 16 KiB and 8 KiB expanded key slots and
full firmware and transport costs. No Infineon hardware was measured.

The first nine-solve pilot with 306 screens took 26.403465 virtual
seconds and 92.619319 seconds on Nordic. Reducing the total to 290
screens brought both times below the previous eight-solve build.
Degree-specific storage removes one 1024 cursor and halves the 512
saved polynomial. Mirrored coefficient pairs share a modular inversion
through a prefix product in existing scratch. Zero denominators are
isolated and masked. The solver reuses shifted columns and Montgomery
coefficients and skips unused inverse transforms on public dimensions.
More transform roots reside in read-only storage. CRT reduction uses a
public precomputed quotient factor for the radix.

#### Exhaustion on deterministic public inputs

| Inputs per degree | 1024 exhausted, before → after | 512 exhausted, before → after |
|---|---:|---:|
| 8,192 held-out streams | 19 → 12 | 25 → 15 |
| 8,192 development streams | 17 → 10 | 13 → 10 |
| 256 repeated-byte seeds | 1 → 0 | 0 → 0 |

The extended seeds use a little-endian 32-bit index from 0 through
2,047 followed by 28 identical bytes. The held-out suffixes are
0x25, 0x52, 0x97 and 0xdb. The development suffixes are 0x79, 0x31,
0xa7 and 0xca. Development results informed the schedule choice.
These are sample counts. They do not establish a population failure rate.

At 1024, the new schedule recovered nine held-out streams and lost two
that previously succeeded (suffix 0x52 at index 999 and 0x97 at 1063).
The development set also gained nine and lost two. At 512, the wider
scan gained ten held-out streams and three development streams without a
loss. The previous and current generators replayed all 78 extended
fixtures where either budget exhausted. Every successful replay matched
ordinary key generation. The independent checker recomputed the public
key relation at every transform point and checked the SHAKE digest.
Every failed replay cleared the arena.

#### Verification and timing limits

- All 16 QEMU boots reproduced the ordinary encoded key, expansion and
  signature. The independent verifier accepted the signatures and
  rejected the wrong-message controls. The four Nordic keys matched
  QEMU byte for byte and passed the independent public-key checks.
- All eight 1024 traces matched at 3,241,514,761 instructions and
  736,291,624 memory accesses. All three 512 traces matched at
  432,511,059 instructions and 100,861,003 memory accesses. Ordered
  instruction and memory-address fingerprints matched within each
  degree. Nordic cycle counts matched across seeds 2 and 90 at 1024
  and seeds 1 and 181 at 512.
- A separate 1024 fixture fixed the first four seed bytes to index 1352.
  Suffix 0x31 exhausted and 0x32 succeeded. Through the return from the
  final reconstruction draw, both recorded 3,238,586,886 instructions,
  735,615,168 memory accesses and identical ordered fingerprints.
  The failing boot emitted only the 12-byte failure record.
- The release suites passed 31 compact and 10 default keygen tests.
  All 14 timing checker tests passed. The linked audit covered both
  degrees in ordinary, paired and bounded modes, including the batch
  inverse, shifted columns, fixed slots and parity windows. Existing
  public encoding, index and formatting exclusions still apply.

Use the bounded commands in the parity section below. The timing run
reused archived ordinary boots after comparing their ELF images. Seed
225 was run separately against both images and is now part of the
bounded reproduction scripts. Only the host watchdog was extended
for concurrent runs.

Matching traces bound the evidence to these public fixtures, the pinned
compiler and the tested binaries. They do not prove constant time or
resistance to physical leakage. Exhaustion is visible. Returning failure
and silently starting another budget would expose different latencies.
Do not automatically repeat a failed call.

### Faster transforms and wider fixed scans (previous build)

The experimental generator keeps four NTRU solves per batch and runs
every slot, including dummy slots. The work saved in the transforms and
CRT reconstruction goes partly to screening more candidates. The
authenticator default, signing attempt counts and key formats are unchanged.

| Degree | Screens, previous → current | Solves | Parity windows per call |
|---|---:|---:|---:|
| 1024 | 124 + 130 → 126 + 165 | 8 | 1,232 |
| 512 | 70 → 80 | 4 | 356 |

The public scan lengths and two windows per polynomial fix the sampler
work. A full batch resumes after its fourth survivor. A partial batch
resumes at its scan boundary. Widening both 1024 scans can only extend
the reach of the schedule on a complete serial stream. Exhausting a
required parity draw still invalidates the entire call. The earlier
parity analysis gives union bounds of 582 × 2⁻⁶⁴ and 160 × 2⁻⁶⁴ for
1024 and 512 respectively under the independent uniform word model.
Those bounds exclude screening and NTRU exhaustion.

#### Arithmetic and stack changes

The NTT and inverse NTT split each public-size block into two halves
and process paired coefficients. Inlining the same short Montgomery
product keeps the modulus and factor halves available across butterflies.
CRT reduction starts with the leading limb instead of multiplying an
initial zero. The first-limb handling depends only on public lengths.
The compact lift shares the solver frame and the orthogonal norm check
uses a separate frame. Tests cover strided residues against wide
arithmetic, forward and inverse transforms, parity exhaustion, fixed
stage counts and byte-for-byte agreement with ordinary generation.

#### Key generation measurements

| Degree | QEMU virtual seconds, previous → current | Nordic seconds, previous → current | Nordic cycles |
|---|---:|---:|---:|
| 1024 | 27.764112 → 26.591295 (−4.22%) | 99.911829 → 91.657349 (−8.26%) | 5,866,070,291 |
| 512 | 3.944033 → 3.733085 (−5.35%) | 14.148824 → 12.846406 (−9.21%) | 822,169,968 |

| Degree | QEMU peak bytes, previous → current | Nordic peak bytes, previous → current | QEMU / Nordic stack bytes |
|---|---:|---:|---:|
| 1024 | 19,672 → 19,664 | 19,640 → 19,628 | 3,088 / 3,052 |
| 512 | 11,480 → 11,472 | 11,448 → 11,436 | 3,088 / 3,052 |

The Cortex-M3 QEMU times use SysTick off. Peak measurements include
SysTick on QEMU. The nRF52840 ran from SRAM at 64 MHz with interrupts
disabled. The microsecond timer resolves one DWT wrap at 1024.
Nordic times use seed 2 for 1024 and seed 1 for 512. The board resumed
its installed firmware after each run. The 1024 peak leaves 336 bytes
below 20,000. The separate 16 KiB and 8 KiB expanded key slots and
full firmware and transport overhead are outside these measurements.
No Infineon device was measured.

#### Exhaustion

| Inputs per degree | 1024 failures, previous → current | 512 failures, previous → current |
|---|---:|---:|
| 8,192 fresh extended seeds | 25 → 23 | 36 → 16 |
| 8,192 earlier extended seeds | 19 → 17 | 21 → 13 |
| 256 repeated-byte seeds | 1 → 1 | 0 → 0 |

The full new generator replayed all 61 fresh cases that exhausted
either modeled schedule. All 22 recovered keys matched ordinary generation.
The other 39 calls cleared the arena. No prior success was lost on these
sets. All 511 successes on the repeated-byte sets matched ordinary keys.

The earlier set uses suffixes 0x79, 0x31, 0xa7 and 0xca. The fresh set
uses 0x93, 0xe7, 0x5d and 0x2f. Each suffix fills 28 bytes after a
little-endian index from 0 to 2047. The serial model records survivor
positions through the first successful solve and applies each fixed
schedule to those positions. The counts are empirical.

All 40 failures on the earlier set were reproduced with the previous
bounded generator and replayed through the current one. Ten recovered
keys matched ordinary generation and passed independent SHAKE and
public-key checks. Thirty exhausted calls cleared their arenas. At 1024,
indices 412 and 2033 with suffix 0xa7 now succeed. All 17 remaining
failures needed more than eight solves, including 11 needing exactly
nine. More screening alone cannot recover those inputs.

A three-batch pilot with three solves per batch reached a ninth solve,
but changed which inputs exhausted the budget. The 64 + 96 + 92
schedule lost previously successful inputs in the development corpus.
The selected schedule retains the prior slot count and batch structure.
Repeated-byte seed 225 at 1024 still needs nine solves and emitted only
the QEMU failure record.

#### Verification and timing limits

- At 1024, all 7 QEMU traces each recorded 3,323,911,873 instructions
  and 784,002,250 memory accesses in keygen.
- At 512, all 3 QEMU traces each recorded 466,635,596 instructions
  and 110,081,624 memory accesses in keygen.
- The ordered instruction and address fingerprints matched within each
  degree. All ten instrumented UART records matched the plain boots.
- All 15 QEMU boots reproduced ordinary key, expansion and signature
  payloads. Independent signature verification and wrong-message
  controls passed. Nordic measured identical cycle counts on seeds
  2 and 90 at 1024 and 1 and 181 at 512. Each of the four keys matched
  QEMU and passed independent SHAKE and public-key relation checks
  at every NTT point.
- All 29 compact, nine default and 14 timing-audit tests passed.
  All six linked bounded, paired and ordinary images passed the audit.
  Paired and ordinary guests reproduced the seed 2 reference outputs.

The linked audit pins control transfers for both transforms and the
inlined lift. It covers the existing long-product and division checks
with the documented public-index, encoding and formatting exclusions.
The transform contains predicated register arithmetic for modular
correction. Trace equality on successful public fixtures is evidence
about those paths only. Failure is observable, and caller retries can
expose it. These measurements do not establish physical constant time.

Use the reproduction commands below with an ordinary timing baseline.
This comparison reused archived ordinary UART fixtures after checking
the corresponding ELF files byte for byte. The concurrent run extended
only the host watchdog. Guest timer settings were unchanged.

### Bounded parity and fixed-budget key generation (previous build)

The experimental bounded generator now caps each polynomial at two
32-word parity windows. Both windows run even when the first tail works.
The sampler retains the first acceptable coefficient and its exact SHAKE
position. If neither window succeeds on a required draw, a sticky flag
invalidates the result. All remaining screens, solves and reconstruction
still run. The generator wipes the arena and returns `None`. A discarded
speculative g draw after a noninvertible f does not advance the stream
or count as a required draw. Ordinary and paired generation retain their
refill behavior.

| Degree | Previous screens | Current screens | Fixed solves | Parity windows per call |
|---|---:|---:|---:|---:|
| 1024 | 124 + 124 | 124 + 130 | 8 | 1,084 |
| 512 | 68 | 70 | 4 | 316 |

The first 1024 batch still resumes after the fourth survivor or the end
of its scan, whichever comes first. The extra six screens go to the last
batch, where they can reach late candidates without changing that first
boundary. They cannot rescue a stream needing nine solves.

SHAKE alignment handles the one-word shift separately and processes the
remaining shifts in pairs of 16-bit words. FFT root sums have signed high
words in the range −2 through 1. Two masks replace a general product while
retaining all three fixed-point roundings. The seed uses the first 32
bytes of the arena and is wiped before screening. Expanding the scale
helper inline produced two long multiplies and was discarded.

#### Measured key generation

| Degree | Cortex-M3 QEMU seconds, previous → current | Nordic seconds, previous → current | Nordic cycles |
|---|---:|---:|---:|
| 1024 | 28.027507 → 27.764112 (−0.94%) | 101.339903 → 99.911829 (−1.41%) | 6,394,357,053 |
| 512 | 3.980273 → 3.944033 (−0.91%) | 14.358985 → 14.148824 (−1.46%) | 905,524,745 |

| Degree | QEMU peak bytes, previous → current | Nordic peak bytes, previous → current | QEMU / Nordic stack bytes |
|---|---:|---:|---:|
| 1024 | 19,696 → 19,672 | 19,664 → 19,640 | 3,096 / 3,064 |
| 512 | 11,504 → 11,480 | 11,472 → 11,448 | 3,096 / 3,064 |

QEMU timings are virtual seconds with SysTick off. Peak RAM includes
SysTick on QEMU. Nordic ran from SRAM on an nRF52840 at 64 MHz, with
the installed firmware resumed after each run. Both 1024 timers read
99,911,829 µs. The 512 readings differed by one microsecond while DWT
cycles matched. The timer resolves one DWT wrap at 1024. The table uses
seed 2 at 1024 and seed 1 at 512.

The worst measured 1024 peak leaves 328 bytes below 20,000. The separate
16 KiB and 8 KiB expanded key slots, firmware and transport are outside
that budget. No Infineon silicon was measured.

#### Exhaustion and parity checks

| Public inputs per degree | 1024 failures, previous → current | 512 failures, previous → current |
|---|---:|---:|
| 8,192 fresh extended seeds | 19 → 19 | 26 → 21 |
| 2,048 tuning seeds (0x5a) | 7 → 6 | 10 → 9 |
| 256 repeated-byte seeds | 1 → 1 | 0 → 0 |

Each extended set starts with a little-endian index from 0 to 2047
and repeats a suffix byte 28 times. The fresh sets use 0x79, 0x31,
0xa7 and 0xca. The model applies both budgets to the same serial
stream. Every case that exhausted either schedule was replayed through
the full new generator, including all 45 fresh cases. All five fresh
recoveries matched ordinary generation and all 40 failures cleared the
arena. No old success was lost on these fixtures. The tuning set
recovered 1024 index 323 at survivor seven, position 189. The fresh
sample showed no reduction at 1024. These counts are empirical.

Exhaustive evaluation of each packed table gives 32,768 odd outputs from
65,536 input words. Under the independent uniform word model, the chance
of missing the required parity 64 times is 2⁻⁶⁴ per polynomial. A union
bound over at most 508 required screening draws at 1024 gives 2.76 × 10⁻¹⁷
per call, and 140 draws at 512 give 7.59 × 10⁻¹⁸. This calculation only
covers parity. It does not bound NTRU or screening exhaustion.

Test-only forced rejections cover first-window failure, two-window
exhaustion and ordinary refill. The tests check the next 34 SHAKE words
after successful forced draws, exact window and stage counts, and a
zeroed arena on failure. All 511 successful keys across the two
256-seed repeated-byte sets matched the ordinary generator. The 1024
seed 225 still needs a ninth solve. QEMU emitted only the failure record.

#### Verification and timing limits

- Seven 1024 traces each executed 3,470,514,052 instructions and made
  988,295,004 memory accesses. Three 512 traces each executed 493,004,087
  instructions and made 141,272,240 accesses. Ordered instruction and
  address fingerprints matched within each degree.
- Nordic cycles matched for seeds 2 and 90 at 1024, and 1 and 181 at 512.
  All four keys passed independent SHAKE digest and public-key relation
  checks at every NTT point.
- All 15 QEMU boots matched the ordinary generator for encoded keys,
  expanded keys and signatures. Independent signature verification and
  wrong-message controls passed. The initial comparison used an older
  bounded baseline that failed on seed 90. The corrected comparison uses
  the ordinary pipeline and the saved guest UART records.
- Both integrated images passed the linked instruction audit with the
  existing public encoding, expansion index and formatting exceptions.
  The bounded sampler takes the public mode branch, calls two windows
  and normalizes the result with IT/MOVNE. The refill branch is in the
  ordinary arm. The audit checks both the call sequence and masked shifts.
- Host tests passed 28 compact, eight default, 15 common-library and
  14 timing-audit tests. Ordinary and paired guest images also passed
  the audit and reproduced seed 2 at both degrees.

These checks cover public fixtures. The final success or failure remains
observable, and an automatic caller retry would expose it. Equal traces
on the sampled successes and forced host tests do not establish physical
constant time. The authenticator default and signing retries are unchanged.
The reproduction commands below still apply. Use the ordinary
`pipeline.py --timing` output as the baseline.

### Wider fixed-budget keygen with a smaller stack (previous build)

The experimental `generate_bounded` keeps four NTRU slots per batch.
It now tests 124 candidates per batch at 1024 and 68 at 512. Moving
the scan into `screen_four` lets its temporary SHAKE cursor leave the
stack before the solves. The Thumb-2 code inlines the existing halfword
product in fixed-point and signed limb arithmetic. The extra screening
uses part of the time saved by avoiding calls and register spills.

| Degree | Previous screens | Current screens | Solves | Expanded key |
|---|---:|---:|---:|---:|
| 1024 | 2 × 112 | 2 × 124 | 8 | 16 KiB |
| 512 | 1 × 64 | 1 × 68 | 4 | 8 KiB |

The batch count, scan width and number of solves depend only on degree.
Every slot runs, including dummies. Masks retain the first valid solution
and its cursor. The next batch starts at the earlier of the scan end and
the position immediately after the fourth survivor. On the same serial
stream, neither boundary can move backward when the starting position
or width increases. This preserves keys already reached by the previous
schedule. It does not guarantee success on every input.

#### Exhaustion and correctness

| Public inputs per degree | 1024 failures, prior → current | 512 failures, prior → current |
|---|---:|---:|
| 256 repeated-byte seeds, full generators | 2 → 1 | 0 → 0 |
| 2,048 seeds, 0x5a suffix, tuning model | 7 → 7 | 15 → 10 |
| 2,048 seeds, 0xa5 suffix, tuning model | 4 → 3 | 13 → 9 |
| 2,048 fresh seeds, 0x3c suffix, model with tail replay | 8 → 7 | 12 → 7 |

All 511 successful repeated-byte keys matched ordinary generation.
Seed 90 at 1024 needed candidate 246 and now succeeds. Seed 225 needed
a ninth solve. It still exhausts the budget and the arena is wiped.
The model uses serial screening and solves, then applies each schedule
to the same survivor positions. Extended seeds start with a little-endian
32-bit index from 0 through 2047. The suffix fills the remaining 28 bytes.
The two older extended sets informed the width choice.

The fresh comparison replays all 20 inputs that exhausted either schedule
through the complete new generator. Six recovered keys matched the
ordinary generator. The 14 failures left the arena zeroed. No previous
success was lost on these sets. These are sample counts, not probability
bounds. The 1024 change on the fresh sample is one additional key.

#### Benchmarks

QEMU Cortex-M3 times are virtual seconds without SysTick. The Nordic
nRF52840 ran standalone keygen from SRAM at 64 MHz. Both targets used
degree-matched public inputs. The Nordic comparison uses seed
2 at 1024 and seed 1 at 512. The previous build exhausted seed 90.

| Degree | QEMU seconds, prior → current | Nordic seconds, prior → current | Nordic reduction | Nordic cycles |
|---|---:|---:|---:|---:|
| 1024 | 28.853058 → 28.027507 | 107.959440 → 101.339903 | 6.13% | 6,485,753,754 |
| 512 | 4.129114 → 3.980273 | 15.380878 → 14.358985 | 6.64% | 918,975,022 |

| Degree | QEMU peak bytes, prior → current | Nordic peak bytes, prior → current | QEMU / Nordic stack bytes |
|---|---:|---:|---:|
| 1024 | 19,832 → 19,696 | 19,800 → 19,664 | 3,120 / 3,088 |
| 512 | 11,640 → 11,504 | 11,608 → 11,472 | 3,120 / 3,088 |

Peak RAM includes the shared work area, static storage and stack, with
SysTick enabled for the QEMU peak. Expanded keys are separate. The
1024 run leaves 304 bytes below 20,000 before adding firmware or
transport overhead. The 1024 Nordic counter wrapped once, resolved
with the independent microsecond timer. The board resumed its installed
firmware after each run. No Infineon device was measured.

#### Timing and verification

- At 1024, the 7 QEMU replays each executed 3,503,438,388 instructions
  and made 1,003,043,844 memory accesses in keygen.
- At 512, the 3 QEMU replays each executed 497,534,098 instructions
  and made 143,456,114 memory accesses in keygen.
- Ordered instruction and address fingerprints matched within each degree.
  The inputs include the first and last winning slots. Nordic measured
  equal cycles for seeds 2 and 90 at 1024 and 1 and 181 at 512.
- All 15 QEMU boots matched ordinary generation, expansion and signing.
  Independent signature verification and wrong-message controls passed.
  All four Nordic keys matched QEMU and passed independent digest and
  public-key relation checks at every NTT point. The seed 225 QEMU
  run emitted only the failure record.
- Both Thumb images passed the linked instruction audit. The audit now
  checks the isolated scan and the four unrolled solve and save calls.
  The existing exclusions for public indices, encoding and formatting
  remain. Ordinary and paired guest builds passed their audits and
  reproduced the reference outputs on seed 2.
- Host checks passed eight default tests, 25 compact tests including the
  extended comparison, and 13 Python timing tests.

The result remains experimental. Exhaustion is observable and returns
`None` without an automatic retry. A caller retrying on failure would
expose that boundary. Rare parity refills remain possible. Equality
on these successful inputs does not establish constant time or physical
leakage resistance. The default authenticator and signing attempt counts
are unchanged.

Run from `fn-dsa-sign` with the ordinary timing pipeline and rebuilt
trace plugin described below. Set `BOUNDED_DIR` to the output directory
printed by the second command.

```sh
cargo test --manifest-path ../fn-dsa-kgen/Cargo.toml --release --locked --features experimental_compact --lib -- --include-ignored --nocapture
python3 tools/qemu/paired.py "$PIPELINE_DIR" --bounded
python3 tools/qemu/trace_paired.py "$BOUNDED_DIR" /tmp/fndsa-trace.dylib --objdump "$LLVM_OBJDUMP" --bounded
```

### Four solves per bounded batch (previous build)

The opt-in `generate_bounded` now screens once for up to four survivors,
then runs all four NTRU solves, including empty slots. The first valid
key wins by masked selection. With four survivors the next scan resumes
after the fourth. With fewer it resumes at the end of the scan. The
number of screens and solves depends only on the public degree.
There is no retry on exhaustion. The function wipes the arena and
returns `None`. A caller that retries would expose another timing boundary.

| Degree | Previous batches × screens | New batches × screens | Solves | Expanded key |
|---|---:|---:|---:|---:|
| 1024 | 4 × 60 | 2 × 112 | 8 | 16 KiB |
| 512 | 2 × 32 | 1 × 64 | 4 | 8 KiB |

At 1024 this saves 16 screens and allows up to four survivors to share
a scan. A valid key past candidate 224 can still be missed. At 512
all 64 candidates fit in a single scan. The 56-screen pilot had more
failures on the tuning set and was discarded. The compact sampler now
compares two thresholds per 32-bit addition. Each 16-bit sum is at most
65,534, so carries cannot cross between lanes. All 65,536 input words
matched scalar cut counts and signs at each degree. All 516 scripted
parity cases passed.

#### Exhaustion and key equivalence

| Corpus per degree | 1024 exhausted, before → after | 512 exhausted, before → after |
|---|---:|---:|
| 256 repeated-byte seeds, full generators | 3 → 2 | 0 → 0 |
| 2,048 tuning seeds, schedule model | 9 → 7 | 18 → 15 |
| 2,048 fresh seeds, schedule model | 6 → 4 | 18 → 13 |

In the full generator runs, the recovered 1024 key for seed 145 needed
seven survivors. Seed 90 needed 246 screens and seed 225 needed nine
solves. Both exhausted safely. All 510 successes matched the ordinary
generator byte for byte. No previously successful seed was lost in any
of these sets. This is a finite sample, not a failure bound.

The model uses actual serial screening and solves through the first
valid key and applies each schedule's cursor rules to the survivor
positions. The extended seeds start with a little-endian 32-bit index
from 0 to 2047. The remaining 28 bytes are 0x5a for tuning and 0xa5 for
the fresh set. A separate full-generator check replayed all 24 fresh
inputs that exhausted either schedule. Seven recovered keys matched
ordinary generation and 17 failures left a zero arena.

#### Time and memory

QEMU Cortex-M3 times are virtual seconds with SysTick off. Nordic
measurements used standalone SRAM keygen on the 64 MHz nRF52840.
Times compare the previous fixed budget with this revision. The board
resumed its installed firmware after each run.

| Degree | QEMU seconds | Nordic seconds | Nordic change | Nordic cycles |
|---|---:|---:|---:|---:|
| 1024 | 29.423886 → 28.853058 | 111.482367 → 107.959440 | -3.16% | 6,909,404,140 |
| 512 | 4.144355 → 4.129114 | 15.622419 → 15.380878 | -1.55% | 984,376,167 |

| Degree | QEMU stack / total bytes | Nordic stack / total bytes | QEMU RAM increase |
|---|---:|---:|---:|
| 1024 | 3,256 / 19,832 | 3,224 / 19,800 | 408 |
| 512 | 3,256 / 11,640 | 3,224 / 11,608 | 408 |

Peak RAM includes QEMU interrupt runs. The 1024 benchmark has only
168 bytes of margin below 20,000. The expanded key slot is separate.
These measurements exclude transport and other firmware overhead.
No Infineon hardware was measured. The 1024 Nordic counter wrapped
once, resolved with the independent microsecond timer.

#### Timing evidence and limitations

- At 1024, 6 QEMU boots each executed 3,606,632,257 instructions and
  made 1,160,858,493 memory accesses inside keygen.
- At 512, 3 QEMU boots each executed 516,139,194 instructions and
  made 165,757,059 memory accesses inside keygen.
- Ordered instruction and data-address fingerprints matched within each
  degree. The 1024 seeds included first-slot success, seed 145 in slot
  seven and seed 174 in slot eight. The 512 fixtures included seed 181
  in slot four. Both Nordic measurements per degree had equal cycles.
- All 14 bounded QEMU boots matched ordinary keys, expansions and
  signatures. Independent signature verification and wrong-message
  controls passed. All four Nordic keys matched QEMU and passed checks
  of the public key digest and f·h = g at every NTT point.
- Both linked images passed the Thumb audit with existing exclusions.
  The extra conditional instruction in each threshold scan handles the
  public table remainder. Rebuilt ordinary and paired guests passed
  their audits and reproduced seed 2 outputs for both degrees.
- Eight default tests, 24 compact tests, the extended schedule test
  and 12 Python timing tests passed.

The timing measurements cover successful fixtures. Failure is observable,
and the parity sampler can still refill. The measured traces do not prove
constant time or physical side-channel resistance. Signing retains four
attempts at 1024 and three at 512. Authenticator dispatch is unchanged.

#### Reproduction

Run from `fn-dsa-sign`. Supply the ordinary timing output directory as
`PIPELINE_DIR` and the new directory printed by the paired runner as
`BOUNDED_DIR`. Build the trace plugin as described below.

```sh
cargo test --manifest-path ../fn-dsa-kgen/Cargo.toml --release --locked --features experimental_compact --lib -- --include-ignored --nocapture
python3 tools/qemu/paired.py "$PIPELINE_DIR" --bounded
python3 tools/qemu/trace_paired.py "$BOUNDED_DIR" /tmp/fndsa-trace.dylib --objdump "$LLVM_OBJDUMP" --bounded
```

### Fixed retry budget for compact key generation (previous build)

**The new opt-in schedule removes the exit between retry pairs at
degree 1024. It can fail.** In 256 public fixtures, 253 succeeded at
1024 and all 256 succeeded at 512. All 509 successful encoded key pairs
matched the ordinary generator exactly. The three exhausted 1024 seeds
(90, 145 and 225) had needed five rounds previously. These counts are
observations on deterministic test data, not a bound on failure probability.

Use `compact::generate_bounded` only for experiments. It retains the
first successful SHAKE cursor and signed F using masks and finishes every
scheduled slot. Each round still performs two full NTRU solves, including
dummy slots. The smaller screen batches reduce repeated screening beyond
the second survivor. Successful callers still have to wipe the key arena.
On exhaustion the generator completes the final arithmetic with dummy
inputs, clears the entire arena and returns `None`. It never starts another
pair. A caller that retries exposes another timing boundary.

| Degree | Rounds | Screens per round | Total screens | Full solves | Exhausted |
|---|---:|---:|---:|---:|---:|
| 1024 | 4 | 60 | 240 | 8 | 3 / 256 |
| 512 | 2 | 32 | 64 | 4 | 0 / 256 |

The ordinary and paired APIs remain available. At 1024 the paired
generator finished 233 of 256 fixtures in one pair. For those common
cases the bounded schedule is slower. For two-pair wins it is faster.
At 512 the smaller batch reduced latency even for the one-pair case.
Signing still uses four attempts for 1024 and three for 512. No change
was made to authenticator dispatch or the separate 16 and 8 KiB expanded
key slots.

#### Matched public inputs

QEMU Cortex-M3 numbers are virtual seconds with SysTick off. The
nRF52840 ran keygen from SRAM at 64 MHz and resumed the installed
firmware after each measurement. The previous paired image was rerun
for 1024 seed 46 on both targets. One-pair baselines are from the
preceding paired measurements. Each time is for key generation alone.

| Degree and seed | Winning round | QEMU paired → bounded (s) | Nordic paired → bounded (s) |
|---|---:|---:|---:|
| 1024 seed 2 | 1 | 15.815228 → 29.423886 | 60.036344 → 111.482367 |
| 1024 seed 46 | 3 | 31.586887 → 29.423886 | 119.919459 → 111.482368 |
| 512 seed 1 | 1 | 4.339191 → 4.144355 | 16.384652 → 15.622419 |
| 512 seed 33 | 2 | 4.339191 → 4.144355 | 16.384652 → 15.622418 |

For the third-round 1024 win this saves 6.8% in QEMU and 7.0%
on Nordic. For the first-round 1024 win Nordic latency increases by
85.7%. The 512 Nordic reduction is 4.7%.

| Degree | QEMU stack / peak RAM (bytes) | Nordic stack / peak RAM (bytes) | Nordic cycles |
|---|---:|---:|---:|
| 1024 | 2,848 / 19,424 | 2,816 / 19,392 | 7,134,871,539 |
| 512 | 2,848 / 11,232 | 2,816 / 11,200 | 999,834,771 |

QEMU peak includes SysTick. The 1024 peak leaves 576 bytes below
20,000 before additional firmware and transport overhead. The standalone
Nordic cycle counter wrapped once at 1024. The independent microsecond
timer resolves the wrap. Both tested winners per degree had identical
cycle counts, with one microsecond of timer variation. These are small
samples. There was no test on Infineon silicon.

#### Timing checks and residual exposure

- An instrumented host test confirmed first wins in rounds 1, 2, 3 and
  4 for 1024 seeds 2, 1, 46 and 26, and rounds 1 and 2 for 512 seeds
  1 and 33. The whole QEMU keygen call had identical ordered instruction
  and data-address fingerprints across these winning positions within
  each degree. Counts were 3,677,985,685 instructions and 1,183,261,387
  accesses at 1024, and 518,044,385 and 166,435,837 at 512.
- Exhaustion is observable. The host tests checked that exhausted
  arenas were zero. The QEMU seed 90 run emitted only the harness
  failure record. There is no claim of equal success and failure times.
  Parity refills remain possible. These results do not establish
  constant-time execution or resistance to physical leakage.
- Eleven bounded QEMU boots matched the baseline key, expansion and
  signature bytes. Independent verification accepted both variants and
  rejected wrong messages. Nordic keys matched QEMU and passed the
  public-key digest and f·h = g checks at every NTT point. Both degree
  images passed linked instruction checks with the existing exclusions.
- Host results were 23 compact tests including both distributions, eight
  default tests and 12 timing audit tests. Rebuilt ordinary and paired
  guests passed the linked audits and reproduced seed 2 outputs at both
  degrees.

Reproduce from `fn-dsa-sign` with the ordinary timing run and trace plugin
described below. Use the directory printed by the second command as
`BOUNDED_DIR`.

```sh
cargo test --manifest-path ../fn-dsa-kgen/Cargo.toml --locked --release --lib --features experimental_compact bounded_distribution -- --ignored --nocapture
python3 tools/qemu/paired.py "$PIPELINE_DIR" --bounded
python3 tools/qemu/trace_paired.py "$BOUNDED_DIR" /tmp/fndsa-trace.dylib --objdump "$LLVM_OBJDUMP" --bounded
```

### Paired retry rounds and faster compact keygen (16 December 2026)

The experimental compact generator now offers two schedules. The existing
`generate` returns after the first successful round. It is faster but still
reveals the number of rounds. The opt-in `generate_paired` always finishes
both rounds of a pair before testing for success. It hides the winning
round **within a pair** on the measured fixtures. An observer can still
distinguish one pair from two or three. Neither path is constant-time
keygen. Authenticator dispatch and the default generator are unchanged.

Each round scans 76 candidates at 1024 or 38 at 512 and executes both
NTRU solves. Pair padding keeps the first valid solution and its SHAKE
cursor with masked selection. It reuses the signed F buffer and adds
144 bytes to measured peak stack. There is no hard retry cap. The rare
parity refill remains possible. The FFT uses the sign mask of each
non-axis root component while retaining general multiplication for their
sum. A Thumb-2 short product accumulates both shifted cross terms with
carry. The three fixed-point roundings in complex multiplication remain
unchanged.

#### Distribution over 256 public seeds per degree

| Degree | Prior one-round keys | New keys by winning round (1, 2, 3, 4, 5) | Keys by completed pair count (1, 2, 3) |
|---|---:|---|---|
| 1024 | 171 | 172, 61, 15, 5, 3 | 233, 20, 3 |
| 512 | 234 | 239, 17, 0, 0, 0 | 256, 0, 0 |

Both schedules returned identical encoded keys on all 512 inputs.
The paired test also checked actual screens, lifts and quotients for every
seed. At 1024, 23 of 256 keys (9.0%) needed a second pair or more.
At 512, none did on this corpus. The 84-screen pilot also had 172
one-round keys at 1024. We retained 76 to reduce the per-round cost.
These counts describe deterministic fixtures, not a leakage or failure bound.

#### Latency and RAM

QEMU Cortex-M3 times are virtual milliseconds with SysTick off. The
one-round sample uses the primary median. The two-round comparison uses
1024 seed 1 and 512 seed 33. Peak RAM in bytes includes SysTick runs.
Nordic results use standalone nRF52840 SRAM keygen at 64 MHz.

| Degree | QEMU one round, prior → new | QEMU two rounds, prior → new | QEMU one padded pair | Peak RAM, ordinary / paired |
|---|---:|---:|---:|---:|
| 1024 | 8,314.862 → 7,929.367 | 16,586.155 → 15,815.165 | 15,815.228 | 19,072 / 19,216 |
| 512 | 2,276.522 → 2,180.266 | 4,531.669 → 4,339.158 | 4,339.191 | 10,880 / 11,024 |

| Degree and seed | Winning round | Nordic seconds, prior → new | Paired seconds | Paired cycles | Peak RAM, ordinary / paired |
|---|---:|---:|---:|---:|---:|
| 1024 seed 1 | 2 | 61.279649 → 60.036145 | 60.036345 | 3,842,326,024 | 19,040 / 19,184 |
| 1024 seed 2 | 1 | 30.716019 → 30.094690 | 60.036344 | 3,842,326,024 | 19,040 / 19,184 |
| 512 seed 1 | 1 | 8.382724 → 8.229940 | 16.384652 | 1,048,617,752 | 10,848 / 10,992 |
| 512 seed 2 | 1 | 8.382725 → 8.229940 | 16.384653 | 1,048,617,752 | 10,848 / 10,992 |
| 512 seed 33 | 2 | unmeasured | 16.384652 | 1,048,617,752 | 10,848 / 10,992 |

Ordinary one-round latency fell 4.6% on QEMU and 2.0% on Nordic at
1024, and 4.2% and 1.8% respectively at 512. Padding nearly doubles
latency for first-round wins. It adds less than 1 ms on the measured
second-round win at 1024. Stack peaks were 2,496 / 2,640 bytes on QEMU
and 2,464 / 2,608 on Nordic. The largest measured total leaves 784
bytes below 20,000. The separate expanded key slots are 16 and 8 KiB.
This excludes transport and other firmware overhead. No Infineon device
was measured. The Nordic tests resumed installed firmware after each run.

#### Timing and correctness checks

- Across first- and second-round winners, the complete padded keygen
  call matched in ordered instruction and data-address fingerprints
  on QEMU. At 1024, seeds 1 and 2 executed 1,976,903,452 instructions
  with 634,379,324 accesses each. At 512, seeds 1 and 33 executed
  542,398,907 instructions with 173,942,970 accesses each. The Nordic
  checks used cycle counters. They are too small a sample for statistical
  leakage conclusions or claims about physical side channels.
- The ordinary path matched within each round count. Slot traces covered
  760 screens and 20 solves at 1024, and 304 screens and 16 solves at
  512. Extra seeds 50 and 33 respectively exercised one and zero
  initial survivors. The linked audits passed for both schedules,
  including the masked winner copy and existing public-code exclusions.
- All 36 ordinary and eight paired pipeline boots passed the independent
  signature verifier and wrong-message controls. The two extra ordinary
  signatures passed as well. All 16 ordinary key pairs, expanded fixtures
  and both vector files matched the previous build. Nordic keys matched
  QEMU and passed independent public-key digest and f·h = g checks at
  every NTT point. Signing retains four attempts at 1024 and three at
  512, with unchanged QEMU medians of 14,180.35 and 4,502.61 virtual ms.
- The isolated Thumb-2 multiplier matched 65,585 products. Host checks
  passed eight default tests, 21 compact tests including the full paired
  distribution, and 11 timing and trace regression tests.

Run from `fn-dsa-sign` after the ordinary timing pipeline. Rebuild the
trace plugin as described below. Set `PAIRED_DIR` to the directory
printed by the paired runner.

```sh
cargo test --manifest-path ../fn-dsa-kgen/Cargo.toml --locked --release --lib --features experimental_compact candidate_distribution -- --ignored --nocapture
python3 tools/qemu/paired.py "$PIPELINE_DIR"
python3 tools/qemu/trace_paired.py "$PAIRED_DIR" /tmp/fndsa-trace.dylib --objdump "$LLVM_OBJDUMP"
```

### Retry rounds and keygen cost (previous build)

**Key generation still leaks its round count.** More keys finished in
one round on the public corpus, but a second round still nearly doubles
latency. This is experimental code. Do not infer constant time, a leakage
bound or a key-generation failure probability from these measurements.

Each round scans 72 candidates at degree 1024 and 36 at degree 512,
then executes two full NTRU slots even with zero or one survivor.
Selection and the final solution check are unchanged. A retry resumes
after the second survivor, or at batch end if fewer passed. The second
SHAKE cursor now carries this position through replay, saving a third
live cursor. The fixed-numerator reciprocal uses two 32-step halves and
preserves FXR rounding. Montgomery reduction combines halfword carries
and applies a register mask on Thumb-2. Parity still uses groups of 64
proposals with a possible refill. There is no hard cap on keygen rounds.

#### Round distribution

The same 256 public seeds per degree were used for each width. Entries
count completed keys. Reproduce the histogram from `fn-dsa-kgen` with
`cargo test --release --features experimental_compact --lib candidate_distribution -- --ignored --nocapture`.

| Degree | Screens per round | 1 round | 2 | 3 | 4 | 5 | Mean rounds |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1024 | 64 (prior) | 165 | 67 | 16 | 5 | 3 | 1.492 |
| 1024 | 68 (pilot) | 167 | 65 | 16 | 5 | 3 | 1.484 |
| 1024 | 72 | 171 | 62 | 15 | 5 | 3 | 1.465 |
| 512 | 32 (prior) | 229 | 27 | 0 | 0 | 0 | 1.105 |
| 512 | 34 (pilot) | 231 | 25 | 0 | 0 | 0 | 1.098 |
| 512 | 36 | 234 | 22 | 0 | 0 | 0 | 1.086 |

The wider schedule trades extra screening for fewer retries. At 1024
the fraction needing another round fell from 35.5% to 33.2%. The 95th
percentile stayed at three rounds. At 512 the fraction fell from 10.5%
to 8.6%. These fixture results do not establish reduced information
leakage. A fixed completion schedule would also need a policy for
exhaustion and a latency budget for the extra solves.

#### Measurements

QEMU Cortex-M3 virtual milliseconds, SysTick off. The one-round column
is the median of the eight primary seeds. Seeds 1 and 8 at 1024 took two
rounds. At 512 all eight took one, so the two-round comparison uses seed
33. Peak RAM in bytes includes SysTick runs. Stack fell from 2,704 to
2,496 bytes at both degrees.

| Degree | One round before → after | Two rounds before → after | Peak RAM before → after |
|---|---:|---:|---:|
| 1024 | 8,594.58 → 8,314.86 | 17,143.29 → 16,586.16 | 19,280 → 19,072 |
| 512 | 2,365.41 → 2,276.52 | 4,708.39 → 4,531.67 | 11,088 → 10,880 |

This leaves 928 bytes below 20,000 at 1024, excluding transport and
additional firmware. Expanded keys occupy separate 16 and 8 KiB slots.
Median expansion and signing were unchanged at 429.65 and 14,180.35
virtual ms for 1024, and 209.73 and 4,502.61 for 512. Signing retains
four and three attempts respectively. No Infineon silicon was measured.

Standalone nRF52840 keygen at 64 MHz, running in SRAM. Each row is one
measurement per build. Stack fell from 2,668 to 2,464 bytes. Installed
firmware resumed after each run.

| Degree | Seed | Rounds | Seconds before → after | Cycles after | Peak RAM before → after |
|---|---:|---:|---:|---:|---:|
| 1024 | 1 | 2 | 61.838715 → 61.279649 | 3,921,897,568 | 19,244 → 19,040 |
| 1024 | 2 | 1 | 30.998222 → 30.716019 | 1,965,825,202 | 19,244 → 19,040 |
| 512 | 1 | 1 | 8.500846 → 8.382724 | 536,494,370 | 11,052 → 10,848 |
| 512 | 2 | 1 | 8.500845 → 8.382725 | 536,494,370 | 11,052 → 10,848 |

#### Validation and limits

- The integrated timing check now groups primary keygen ticks by the
  expected public round count. All samples in each group matched.
  QEMU measured 207,871,553 and 414,653,886 ticks at 1024 for one and
  two rounds, and 56,913,043 ticks at 512 for one round.
- Trace replay covered 720 screens and 20 solves at 1024, plus 288
  screens and 16 solves at 512. Instruction and data-address fingerprints
  matched within each slot and degree, including selection and final
  checks. Extra seeds 42 at 1024 and 33 at 512 exercised one and zero
  initial survivors respectively. Both took two rounds. These traces
  cover sampled regions and inputs. Nordic timing samples are too few
  for a statistical leakage test.
- All 36 pipeline boots matched the host. Both vector files and all 16
  key pairs and expanded fixtures matched the prior build byte for byte.
  Independent signature checks and wrong-message controls passed,
  including the two extra signatures. All four Nordic pairs matched
  QEMU. Independent checks covered the public-key digest and f·h = g
  at every NTT point for Nordic and the primary QEMU pairs.
- A separate Cortex-M3 test image compared 65,921 reciprocal inputs
  against general FXR division. All matched. Both linked images passed
  the instruction audit with the existing public-code exclusions.
  The host passed 19 compact tests including the distribution run,
  eight default tests and ten Python timing and trace tests.

### Faster key generation with a checked solution (previous build)

The compact generator keeps the same public round size of 64 screens
at 1024 and 32 at 512. Both NTRU slots execute every round. The first
slot's F coefficients occupy a zeroizing 1,024-byte stack buffer while
the second solve runs. A masked copy selects the first valid solution
and its SHAKE cursor. Before encoding, the generator redraws f and g,
checks the signed range of F, transforms F and recovers G with a zero
quotient. Recovery must pass its range checks. This replaces the final
full NTRU replay with a shorter consistency check. It shares recovery
code with the solver and does not provide independent fault protection.

**The number of rounds remains observable.** A round includes two full
solves even if both slots are empty. The generator repeats a round if
both fail. Additional parity groups are also possible. The changes
reduce the frequency of parity retries and avoid repeating a complete
solve on the selected secret. They do not establish constant-time key
generation or resistance to remote or physical leakage.

#### Latency and RAM

QEMU Cortex-M3 timings below are virtual milliseconds for the same eight
mode-0 seeds per degree. Peak RAM includes stack and covers all measured
modes including SysTick. The preceding build used a full final replay.

| Degree | Median before → after | Reduction | Two rounds before → after | Peak keygen RAM before → after (bytes) |
|---|---:|---:|---:|---:|
| 1024 | 11,484.28 → 8,594.58 | 25.2% | 20,059.54 → 17,143.29 | 18,232 → 19,280 |
| 512 | 3,187.64 → 2,365.41 | 25.8% | 5,529.41 → 4,708.39 | 10,040 → 11,088 |

At 1024, seeds 1 and 8 took two rounds. All eight primary 512 seeds took
one. The two-round 512 figure uses extra seed 33. Keygen is now the
pipeline peak. Stack rose from 1,656 to 2,704 bytes. The 1024 build
leaves 720 bytes below 20,000 bytes before any additional firmware or
transport costs. Expanded key slots remain separate at 16 and 8 KiB.
Signing still takes four and three attempts respectively. Its QEMU times
remain 14,180.35 and 4,502.61 virtual ms. No SLC38 hardware was measured.

Standalone nRF52840 keygen ran from SRAM at 64 MHz. Stack rose from
1,620 to 2,668 bytes. The board resumed installed firmware after each
run. The same two public seeds illustrate latency at specific round counts.

| Degree | Seed 1 before → after (s) | Seed 2 before → after (s) | Peak RAM before → after (bytes) |
|---|---:|---:|---:|
| 1024 | 72.272 → 61.839 | 41.324 → 30.998 | 18,196 → 19,244 |
| 512 | 11.419 → 8.501 | 11.419 → 8.501 | 10,004 → 11,052 |

#### Parity, retries and validation

Each parity group now processes two 32-proposal windows before checking
for exhaustion. If the first succeeds, masks preserve its coefficient
and cursor while the second window still executes. All 32,768 magnitude
inputs give exactly 16,384 odd outputs for each table. Under independent
uniform SHAKE words, the probability of exhausting one polynomial's
initial group falls from 2⁻³² to 2⁻⁶⁴. This model does not bound complete
key-generation failure or leakage.

The standalone CI harness in `tools/check_keygen_parity.rs` substitutes
a scripted stream and exercises the production sampler at first-success
positions 1 through 129, both signs and both degrees. All 516 cases
matched serial draws, consumed positions and expected window counts.
Real SHAKE reads are covered separately. Negative tests rejected zeroed
F and a corrupted high word. All 256 deterministic keys per degree
matched the reference and the previous round histogram. At 1024, 165
keys took one round, 67 took two, 16 took three, five took four and three
took five. At 512, 229 took one round and 27 took two.

Rebuild the trace plugin before using `--screens`. It checks screening,
both solves, masked selection each round and the final consistency check.
Across the primary seeds, all 640 screens and 20 solves at 1024 and
256 screens and 16 solves at 512 matched within each operation and
degree. The two solve slots had identical instruction fingerprints and
access counts. Their public cursor locations differ, so address hashes
are checked separately per slot. The selection and final check each
had a single fingerprint per degree. Extra 1024/20 and 512/33 fixtures
exercised one and zero initial survivors. The Thumb audit covers the
new selection and sign conversion, including a regression check for
predicated additions.

All 36 integrated boots passed independent signature verification and
negative controls. The two extra signatures also verified. All 16 primary
pairs, expanded fixtures and both vector files matched the previous build
byte for byte. Nordic pairs matched QEMU and passed independent checks
of the public key digest and f·h = g at every NTT point.

### Fixed screening and solve counts per key-generation round (previous build)

**The number of rounds remains observable.** Each round now runs 64
screens at degree 1024 or 32 at degree 512, then two NTRU solves. Each
polynomial tests 32 parity proposals per window, up from 16. An exhausted
window still retries. No retry cap or change to signing was introduced.

The generator retains the first two eligible SHAKE positions in order.
It advances past the second survivor, or through the entire batch when
fewer than two survive. An unused solve draws both polynomials and masks
them to the non-coprime pair f = g = 3. A separate validity bit prevents
selection. Both slots complete lift, quotient and recovery. If neither
succeeds the next round starts at the saved stream position.

The first successful cursor is replayed once to regenerate F in place.
A failed replay stops generation. This removes the 1,024-byte saved F
buffer and reduces measured keygen stack by 840 bytes after accounting
for the new state. Replay adds a solve and repeats work on the selected
secret. Physical leakage and fault resistance of that repetition remain
untested. Keep this in the experimental profile.

#### Timing and memory

The baseline is the fixed SHAKE build below. QEMU Cortex-M3 times use
eight public mode-0 seeds per degree in virtual milliseconds. Peak RAM
includes stack and takes the maximum over all modes, including SysTick.
The two additional coverage fixtures are excluded from the medians.

| Degree | Keygen median before → after | One round / two rounds including replay | Keygen peak RAM before → after (bytes) | Pipeline peak RAM (bytes) |
|---|---:|---:|---:|---:|
| 1024 | 7,026.51 → 11,484.28 | 11,484.28 / 20,059.54 | 19,072 → 18,232 | 18,616 |
| 512 | 2,346.23 → 3,187.64 | 3,187.64 / 5,529.41 | 10,880 → 10,040 | 10,424 |

At 1024, seeds 1 and 8 took two rounds. At 512, all eight took one
round and the extra seed 33 supplied the two-round measurement. Keygen
stack fell from 2,496 to 1,656 bytes. Signing now sets the pipeline peak.
Signing times stayed at 14,180.35 and 4,502.61 virtual ms respectively,
with four and three attempts and separate 16 KiB and 8 KiB expanded keys.
The 1024 pipeline leaves 1,384 bytes below 20,000 bytes before additional
platform overhead. No physical SLC38 measurements were taken.

Standalone Nordic nRF52840 keygen ran from SRAM at 64 MHz. Stack fell
from 2,460 to 1,620 bytes. The microsecond timer supplied elapsed time.
The 32-bit cycle counter wrapped once on the longest run and agreed
with the timer after wrap correction. The board resumed installed
firmware after each benchmark.

| Degree | Seed 1 before → after (s) | Seed 2 before → after (s) | Peak RAM before → after (bytes) |
|---|---:|---:|---:|
| 1024 | 39.842 → 72.272 | 27.028 → 41.324 | 19,036 → 18,196 |
| 512 | 8.407 → 11.419 | 7.191 → 11.419 | 10,844 → 10,004 |

#### Retry and trace checks

Host counts over 256 deterministic keys per degree include the final
replay. With r rounds the solver runs 2r + 1 times.

| Degree | 1 round | 2 rounds | 3 rounds | 4 rounds | 5 rounds | Solves median / p95 / max |
|---|---:|---:|---:|---:|---:|---:|
| 1024 | 165 | 67 | 16 | 5 | 3 | 3 / 7 / 11 |
| 512 | 229 | 27 | 0 | 0 | 0 | 3 / 5 / 5 |

The QEMU plugin's `--screens` option now checks screen counts, both
solve slots and replay order. Rebuild the plugin before use. Across the
eight main seeds per degree, 640 screens and 28 solves at 1024 and 256
screens and 24 solves at 512 produced one instruction fingerprint per
operation and degree. Address fingerprints matched within each slot.
The second slot accesses a different public cursor location. Extra
fixtures 1024/20 and 512/33 covered one and zero initial survivors and
matched the corresponding fingerprints. This does not prove constant
time across seeds, extra parity groups, or hardware.

All 512 reference key pairs matched. Window tests covered 6,624
combinations of prefix, offset and final position including 272 bytes
of continuation. All 36 integrated boots passed independent signature
verification with negative controls. The two additional fixture signatures
also verified. All 16 standard key pairs, expanded fixtures and both
vector files matched the baseline byte for byte. Nordic pairs matched
QEMU and passed independent digest and f·h = g checks at every NTT point.

### Fixed SHAKE reads during compact key generation (previous build)

The grouped generator now reads a fixed window for each polynomial and
uses seven masked shifts to align it. The SHAKE cursor no longer selects
a fast path, a lane address or a variable copy length in this sampler.
Each initial window performs 16 permutations at degree 1024 or eight at
512. An additional group of 16 parity proposals costs one permutation.
A mask commits the correct sponge state and word position. Speculative
draws and replay use free space in the caller's arena, including the
space above F and the quotient before recovery. No new key buffer is
needed. The signing budgets remain four attempts at 1024 and three at
512, with separate 16 KiB and 8 KiB expanded keys respectively.

**Timing scope.** The earlier grouped build and this build ran the same
eight public seeds per degree in QEMU Cortex-M3 mode 0. Each fingerprint
covers one complete screen, including both Gaussian draws, invertibility,
norm and orthogonalized norm checks. It combines the ordered guest
instruction and data-address hashes with their counts.

| Degree | Screens | Distinct fingerprints before → after | Guest instructions before | Guest instructions after |
|---|---:|---:|---:|---:|
| 1024 | 336 | 169 → 1 | 5,059,102–5,115,388 | 5,405,447 |
| 512 | 224 | 125 → 1 | 2,381,487–2,409,653 | 2,560,030 |

Whole key generation **remains variable-time**. Extra parity groups,
screening groups and pairs of NTRU solves still change the work. The
fixtures did not trigger extra parity groups in these traces. Separate
host tests exercise that path. Equal fingerprints on a finite set do
not establish constant-time hardware behavior or remote leakage bounds.
No physical SLC38 measurements were taken.

**QEMU Cortex-M3.** Times are virtual milliseconds. The median and range
use mode 0. Peak RAM includes stack and takes the maximum across all
measured modes including interrupts. Keygen stack fell from 3,040 to
2,496 bytes for both degrees. The 1024 peak leaves 928 bytes below
20,000 bytes before any additional platform overhead.

| Degree | Median keygen before → after | New keygen range | Peak RAM before → after (bytes) | Expansion median | Signing median |
|---|---:|---:|---:|---:|---:|
| 1024 | 6,931.69 → 7,026.51 | 6,507.56–14,732.88 | 19,616 → 19,072 | 429.65 | 14,180.35 |
| 512 | 2,297.01 → 2,346.23 | 2,018.50–2,346.23 | 11,424 → 10,880 | 209.73 | 4,502.61 |

**Nordic nRF52840.** Standalone key generation ran from SRAM at 64 MHz.
The two public seeds illustrate individual costs. Stack fell from 3,004
to 2,460 bytes. The board resumed its installed firmware after each run.

| Degree | Seed 1 before → after (s) | Seed 2 before → after (s) | Peak RAM before → after (bytes) |
|---|---:|---:|---:|
| 1024 | 38.681 → 39.842 | 26.712 → 27.028 | 19,580 → 19,036 |
| 512 | 8.248 → 8.407 | 7.120 → 7.191 | 11,388 → 10,844 |

**Validation.** The serial SHAKE test checked the requested window and
272 subsequent bytes for 3,312 combinations of prefix, cursor and tail.
All 256 deterministic key pairs per degree matched the reference.
All 36 integrated boots matched the host. All 16 pairs and expanded
fixtures and both signature vector files matched the preceding build
byte for byte. Independent signature verification and negative controls
passed. The Nordic pairs matched QEMU, with independent digest and
f·h = g checks at every NTT point. In both builds the instruction audit
excludes public key encoding and integer formatting. The integrated
image also excludes two public expansion index divisions.

To repeat the screening comparison, build the plugin as described under
scheduled signing and run the following against each pipeline directory.
The check expects one fingerprint per degree on the pinned fixtures.
Investigate extra parity groups separately if changing the seeds.

```sh
python3 tools/qemu/trace.py "$PIPELINE_DIR" /tmp/fndsa-trace.dylib --objdump "$LLVM_OBJDUMP" --screens
```

### Grouped parity draws and key-generation retries (previous build)

The experimental compact generator now finishes **16 tail proposals per
parity group, eight screens per screening group and two solves per NTRU
group**. The first acceptable result wins. A wholly unsuccessful group
retries without a cap. These widths are engineering choices for public
fixtures. They are independent of the fixed signing budgets of three
attempts at 512 and four at 1024. Expanded keys remain 8 and 16 KiB.

**Whole key generation is still variable-time.** Group counts, SHAKE
offsets, rate crossings and replay work can vary. In particular, two
solves need not consume the same number of screening groups. These
changes do not establish a bound on remote leakage. Keep this profile
experimental. The measurements do not cover the physical SLC38 or
additional firmware stack use.

A masked SHAKE checkpoint retains the exact stream position for the
first eligible polynomial pair. After each solve the generator saves
the first successful F in a zeroized 1,024-byte buffer and retains a
cursor to reconstruct f and g. This avoids storing a second full arena.
SHAKE continuation tests include cases that accept only the 17th or
22nd tail proposal. The host reference and compact encoded keys matched
for all 256 deterministic fixtures per degree.

| Degree | Screens median / p95 / max | Solves median / p95 / max |
|---|---:|---:|
| 1024 | 48 / 168 / 304 | 2 / 6 / 10 |
| 512 | 24 / 56 / 88 | 2 / 2 / 4 |

Counts include speculative work. Every lift ran quotient and recovery.
The following comparison uses the immediately preceding compact build
and eight public seeds per degree in Cortex-M3 QEMU mode 0. Times are
virtual milliseconds. RAM includes the stack and reports the highest
observed use across all modes, including SysTick.

| Degree | Keygen median before → after | New range | Signing | Peak RAM / stack (bytes) |
|---|---:|---:|---:|---:|
| 1024 | 3,425.34 → 6,931.69 | 6,441.12–14,505.72 | 14,180.35 | 19,616 / 3,040 |
| 512 | 1,049.78 → 2,297.01 | 1,989.60–2,297.62 | 4,502.61 | 11,424 / 3,040 |

The extra work is concentrated in key generation. The 1024 peak leaves
only 384 bytes below the 20,000-byte test ceiling. Expanded key storage
is separate. The nRF52840 ran standalone key generation from SRAM at
64 MHz on two public seeds per degree.

| Degree | Seed 1 before → after (s) | Seed 2 before → after (s) | Peak RAM / stack (bytes) |
|---|---:|---:|---:|
| 1024 | 26.774 → 38.681 | 11.894 → 26.712 | 19,580 / 3,004 |
| 512 | 7.636 → 8.248 | 3.283 → 7.120 | 11,388 / 3,004 |

Instruction and data-address fingerprints matched within each degree for
lift, quotient, recovery and masked F selection (18 calls each at 1024,
16 each at 512) and signing (eight calls each per degree). Those windows
exclude the variable SHAKE and screening work. The linked Thumb regression
check pins control transfers for the sampler, screening group and F copy.
The three predicated table tails in the sampler depend on public table
length. Review the assembly again after toolchain changes.

All 36 integrated QEMU boots matched host outputs. Both signature vector
sets passed independent verification and negative controls. Generated key
pairs, expanded fixtures and signatures matched the preceding build.
Nordic key pairs matched QEMU. Independent checks covered the public key
digest and f·h = g at every NTT point.

### Compact key generation after rejection hardening (before grouping)

**Key generation remains variable-time.** Parity redraws, SHAKE consumption,
the number of screens and the number of NTRU attempts depend on the seed.
No key-generation cap was introduced. Signing still runs three attempts at
512 and four at 1024, with separate 8 KiB and 16 KiB expanded keys.

Screening now evaluates both samples, the norm and the orthogonalized norm.
Masked SHAKE state selection preserves the original stream position.
Compact lifting accumulates failures through all depths and substitutes safe
dummy inputs for failed candidates. Quotient and recovery run on every lift.
The original failure flag vetoes acceptance. Shared scalar checks now scan
all coefficients and CRT normalization uses an opaque mask. The pinned
Thumb assembly check guards against the observed CRT sign branch and
unexpected SHAKE selection branches. Recheck after compiler changes.

| Degree | QEMU keygen median before → after (virtual ms) | After range (virtual ms) | Keygen RAM / stack (bytes) | Pipeline peak RAM (bytes) | Signing (virtual ms) |
|---|---:|---:|---:|---:|---:|
| 1024 | 3,258.95 → 3,425.34 | 2,946.33–10,199.24 | 17,976 / 1,400 | 18,616 | 14,180.35 |
| 512 | 938.69 → 1,049.78 | 863.54–2,135.08 | 9,784 / 1,400 | 10,424 | 4,502.61 |

Cortex-M3 medians use eight mode-0 public seeds per degree. RAM includes
stack. Keygen stack grew by eight bytes. Signing times and pipeline peaks
were unchanged. Virtual time does not predict physical SLC38 timing.

| Degree | Nordic keygen seed 1 before → after (s) | Seed 2 before → after (s) | Peak keygen RAM (bytes) |
|---|---:|---:|---:|
| 1024 | 17.934 → 26.774 | 11.364 → 11.894 | 17,956 |
| 512 | 4.962 → 7.636 | 3.161 → 3.283 | 9,764 |

The nRF52840 ran standalone key generation from SRAM at 64 MHz. Each
pair matched its QEMU baseline. Two seeds illustrate the cost when a
rejected lift now pays for the rest of the attempt.

Across 256 deterministic seeds per degree, screen and lift counts matched
the earlier distribution summary below. Quotient counts now equal lift
counts for every key. Separate cursor tests cover all four screening
outcomes and compare the following 272 SHAKE bytes.

For the eight mode-0 seeds per degree, QEMU instruction and data-address
fingerprints matched within each degree for the post-draw screening region
(203 observations at 1024, 93 at 512), each of lift, quotient and recovery
(10 each per degree), and signing (8 per degree). These are sampled
regression checks. They exclude the draw loops and do not establish
constant-time execution or resistance to physical leakage.

All 36 integrated boots matched host outputs and passed independent
signature verification with negative controls. The 16 distinct fixture
pairs matched the previous build byte for byte. A separate Python check
verified the public key digest and f·h = g at every NTT point.

### Scheduled signing fault handling and trace checks

The experimental scheduled signer now uses a valid dummy inverse width
when a leaf is outside the allowed interval. It consumes all 64 proposals
and records a fault. It also records out-of-range scalar and i16 results.
The timing-profile streamed update visits both spans after accumulator
overflow, then masks the invalid target to zero before the remaining tree.
These faults invalidate the entire result even if a different attempt
succeeded. The output pass touches every signature byte on success and
failure. Public length checks still precede the schedule.

This is partial hardening. The implementation assumes trusted expanded
keys. Invalid pivots, failed tree arithmetic and FFT storage errors can
still return early. The final status is observable. Neither the instruction
audit nor these public fixtures establish constant-time execution, power
resistance or end-to-end transport timing.

| Measurement | FN-DSA-512 | FN-DSA-1024 |
|---|---:|---:|
| Signing attempts | 3 | 4 |
| QEMU integrated signing, virtual ms | 4,502.609 | 14,180.349 |
| Peak integrated RAM including interrupts, bytes | 10,424 | 18,616 |
| Peak signing stack including interrupts, bytes | 2,040 | 2,040 |
| Nordic SRAM signing, cycles at 64 MHz | 1,236,323,205 | 3,785,582,379 |
| Nordic SRAM signing, seconds | 19.318 | 59.150 |
| Host width screen, 100,000 pairs, paired t | 1.611 | 1.504 |
| Host fixed vs varying key, 128 pairs, paired t | 1.379 | 0.971 |

The separate expanded key slots remain 8 and 16 KiB. Stack usage grew
104 bytes. Nordic first and second acceptance matched exactly per degree.
The independent verifier checked 36 integrated and 16 standalone QEMU
runs and four physical Nordic signatures with negative controls. The
integrated pairs, inputs and signature vectors matched commit 3785c06.

Across eight no-interrupt QEMU seeds per degree, the ordered instruction
and memory-address fingerprints matched from sign_guest through reporting.
The plugin includes access direction and size, never loaded or stored
values. Translation block boundaries alone varied between boots. The
plugin combines hashes of instruction addresses across those boundaries.
Fingerprints are regression checks subject to collisions. The static
selection check pins the masked byte update and control transfers of the
reviewed Thumb-2 build. Reinspect changes in generated code before
updating that check.

For a local QEMU with matching plugin headers on macOS, run from the
signing crate after the integrated timing run.

```sh
clang -dynamiclib -undefined dynamic_lookup -I/opt/homebrew/include \
  $(pkg-config --cflags glib-2.0) tools/qemu/trace.c -o /tmp/fndsa-trace.dylib
python3 tools/qemu/trace.py "$PIPELINE_DIR" /tmp/fndsa-trace.dylib --objdump "$LLVM_OBJDUMP"
cargo test --locked --release --lib --features experimental_timing paired_width_timing -- --ignored --nocapture --test-threads=1
cargo test --locked --release --lib --features experimental_timing held_out_histograms -- --ignored --nocapture | python3 tools/check_histograms.py
```

At zero center and minimum inverse width the earlier paired seed gave
Pearson p-values near 0.0029. Ten new seeds per degree gave 0.0370 and
0.4901. The additional held-out run used 16 disjoint seeds per degree,
100,000 samples each and the same 12 bins. The p-values were 0.09994
and 0.25079. Retain all results. A later sample cannot rule out bias.

#### Key generation before rejection hardening

Run `cargo test --release --lib --features experimental_compact candidate_distribution -- --ignored --nocapture`
in fn-dsa-kgen. Test-only counters over 256 deterministic seeds per degree
gave these candidate counts per generated key.

| Stage | 512 median / p95 / max | 1024 median / p95 / max |
|---|---:|---:|
| Screening | 9 / 39 / 53 | 27 / 127 / 246 |
| NTRU lift | 1 / 2 / 4 | 2 / 5 / 9 |
| Quotient | 1 / 1 / 2 | 1 / 1 / 2 |

Key generation remains variable-time. These data do not justify a fixed
candidate cap or a change to parity rejection. The measurements do not
bound the tail probability or the cost of individual NTRU attempts.

### Montgomery reduction and streamed updates

The compact Arm Montgomery routine forms the high word of the product of
two 31-bit residues and subtracts the high word of the matching multiple
of the modulus. Their low words cancel exactly. The two cross terms of
the correction are split before summation because the multiplier can use
all 32 bits. Both integrated images passed the linked instruction audit,
including the 43-instruction Montgomery routine. A regression test checks
64 boundary combinations for each of 308 moduli. The original calculation
still generates constant tables at compile time.

The timing version of `stream::apply` converts each pair of factors once
per span. Two balanced 12-bit digits preserve the 24 discarded bits.
Three 15-bit digits and a signed top digit carry the remaining value.
Each pair of products fits in i32. Rounding includes the previous sum's
parity and the final overflow check follows carry propagation. On seed 1,
the update loop dropped from 382.16 to 332.64 million guest instructions
for 1024 and from 71.74 to 62.61 million for 512.

#### Cortex-M3 QEMU

Virtual milliseconds, median over eight seeds without interrupts. The
previous column uses the compact short-product build immediately below.
Peak memory includes the interrupt and fill-pattern runs.

| Degree | Stage | Previous ms | Current ms | Peak RAM B | Peak stack B |
|---|---|---:|---:|---:|---:|
| 1024 | Key generation | 3,300.01 | 3,258.95 | 17,968 | 1,392 |
| 1024 | Expansion | 429.65 | 429.65 | 17,984 | 1,408 |
| 1024 | Signing | 14,634.40 | 14,238.30 | 18,512 | 1,936 |
| 512 | Key generation | 952.24 | 938.69 | 9,776 | 1,392 |
| 512 | Expansion | 209.73 | 209.73 | 9,792 | 1,408 |
| 512 | Signing | 4,584.79 | 4,511.75 | 10,320 | 1,936 |

Key generation adds 16 stack bytes. Overall peaks and the separate
16,384 / 8,192 byte key slots are unchanged. The ordered signing block
fingerprint and timer count matched across eight seeds per degree.
Key generation still retries candidates and varies by seed. These tests
do not establish constant time or resistance to remote timing analysis.

#### Nordic nRF52840

Standalone SRAM measurements in seconds at 64 MHz. Key generation used
seeds 1 and 2. First acceptance on signing attempts 1 and 2 gave identical
cycle counts within each degree. The board resumed installed firmware.

| Degree | Key generation before | Key generation after | Signing before | Signing after |
|---|---:|---:|---:|---:|
| 1024 | 18.205 / 11.766 | 17.934 / 11.364 | 60.444 | 60.011 |
| 512 | 5.105 / 3.285 | 4.962 / 3.161 | 19.554 | 19.475 |

The independent verifier checked 36 integrated and 16 standalone QEMU
runs plus four Nordic signatures and negative controls. The 16 QEMU
and four Nordic key pairs matched the baseline and passed independent
public-key hash and polynomial checks.

### Compact Arm key generation and streamed convolution

On Arm, `fn-dsa-kgen/experimental_compact` now computes wide products
from four 16-bit partial products in Montgomery arithmetic, CRT, the
integer solver and fixed-point arithmetic. The signed limb correction
keeps the full factor, including +2^31. This also affects compact Arm
builds without the signing timing feature. The default generator retains
native products. The previous 476 long multiply sites in key-generation
routines are gone. The integrated checker now requires the 17-instruction
product kernel and checks it for branches and predication.

**Key generation remains variable-time.** Final-coefficient parity
retries, the invertibility screen, norm checks and NTRU retries still
depend on the sampled candidate. Preserving the exact stream keeps the
reference keys reproducible. A fixed candidate budget would require a
separate failure analysis. The first 1024 seed spent 222.63 million of
617.60 million profiled key-generation instructions in the product helper.

For timing-profile signing, the streamed negacyclic convolution now
accumulates four radix-65536 digits in separate signed 32-bit sums. Only
the top digit is signed. At 256 terms the worst magnitude is 2,147,450,880.
Chunk boundaries depend only on the public coefficient index. A direct
128-bit convolution test exercises every wrap position for both degrees.
The seed-1 dot product fell from 113.82 to 64.68 million instructions
for 1024 and from 21.45 to 12.24 million for 512. The subsequent
`stream::apply` still costs 382.16 million instructions for 1024.

#### Cortex-M3 QEMU

Median virtual milliseconds over eight seeds per degree, interrupts off.
Peak RAM includes the interrupt runs. The separate expanded key slots
remain 16,384 and 8,192 bytes.

| Degree | Stage | Previous ms | Current ms | Peak RAM B | Peak stack B |
|---|---|---:|---:|---:|---:|
| 1024 | Key generation | 1,634.28 | 3,300.01 | 17,952 | 1,376 |
| 1024 | Expansion | 429.65 | 429.65 | 17,984 | 1,408 |
| 1024 | Signing | 15,027.56 | 14,634.40 | 18,512 | 1,936 |
| 512 | Key generation | 485.58 | 952.24 | 9,760 | 1,376 |
| 512 | Expansion | 209.73 | 209.73 | 9,792 | 1,408 |
| 512 | Signing | 4,658.47 | 4,584.79 | 10,320 | 1,936 |

Key generation ranged from 2,992.88 to 6,010.35 ms for 1024 and from
878.31 to 1,392.32 ms for 512. Signing had identical timer ticks and
ordered block fingerprints across the eight seeds per degree. This
limited test cannot establish constant time or remote leakage resistance.

#### Nordic nRF52840

Standalone SRAM runs at 64 MHz, seconds. The two key-generation values
use public seeds 1 and 2. Signing uses one key with first acceptance on
attempt 1 or 2. Both cases execute the full schedule.

| Degree | Key generation before | Key generation after | Signing before | Signing after |
|---|---:|---:|---:|---:|
| 1024 | 9.483 / 5.456 | 18.205 / 11.766 | 61.528 | 60.444 |
| 512 | 2.496 / 1.540 | 5.105 / 3.285 | 19.755 | 19.554 |

Nordic signing took the same cycle count in both acceptance cases.
The benchmark loaded code into SRAM and reset back to the installed
firmware. These results exclude USB and flash execution. All 36 integrated
and 16 standalone QEMU boots and four Nordic signing runs matched reference
vectors and passed the independent verifier with negative controls.
All 16 distinct QEMU key pairs and four Nordic pairs matched the previous
build byte for byte. An independent check recomputed the public key hash
and evaluated f·h = g at every NTT point.

### Fifth series • Keccak, reconstruction and key generation

**Scope.** Successful signing retains 64 proposals per scalar and
three attempts for 512 or four for 1024. Key generation still retries
rejected polynomials and NTRU solutions. Its timing depends on the seed.
This earlier build had 262 UMULL and 214 UMLAL sites in key generation.
The audit at the time excluded those sites.

#### Ten trials

Times below are standalone QEMU virtual milliseconds with SysTick off.
Rows 1–3 use key-generation seed 1. Each batch size was also checked
with seed 2. Rows 4–10 time signing, with a fixed key and message
and two seeds selecting different attempts. The two timings matched
within each degree in every signing trial.

| Trial | Phase | Change | 1024 ms | 512 ms |
|---:|---|---|---:|---:|
| 1 | Key generation | 16 draws per batch | 2,701.718 | 720.622 |
| 2 | Key generation | 32 draws per batch | 2,695.080 | 719.856 |
| 3 | Key generation | 64 draws per batch | 2,691.857 | 719.500 |
| 4 | Signing | One Keccak round pair per loop | 15,046.227 | 4,664.127 |
| 5 | Signing | Three pairs per loop | 15,037.344 | 4,660.796 |
| 6 | Signing | Six pairs per loop | 15,035.123 | 4,659.963 |
| 7 | Signing | 508 signed terms per partial sum | 15,028.538 | 4,658.655 |
| 8 | Signing | 32 groups per reconstruction loop | 15,027.560 | 4,658.474 |
| 9 | Signing | 8 groups per loop | 15,030.495 | 4,659.018 |
| 10 | Signing | 32 groups with computed offsets | 15,028.438 | 4,658.692 |

The selection combines trials 3, 6 and 8. Only the initial polynomial
draws are batched. Final parity retries consume one word at a time.
The reconstruction loop keeps unsigned terms in blocks of 256 and
widens each partial sum before combining blocks. The larger loops
increase integrated code and constants from 186,757 to 198,789 bytes.
This is a speed choice with a substantial storage cost for a small
signing gain. The short-products feature selects the larger Keccak loop.

#### Profile and integrated results

The profile counts executed QEMU instructions by translation-block
start address and attributes them to linked functions. Seed 1 signing
counts are shown below. Inlined work is charged to its caller.

| Degree | Function group | Before | After | Reduction |
|---|---|---:|---:|---:|
| 1024 | Interleaved Keccak | 471,754,008 | 471,198,840 | 0.118% |
| 1024 | Reconstruction | 34,946,368 | 34,000,896 | 2.705% |
| 512 | Interleaved Keccak | 176,917,950 | 176,709,750 | 0.118% |
| 512 | Reconstruction | 6,864,060 | 6,677,874 | 2.712% |

For 1024, the streamed target transform and Gaussian polynomial are
the next large signing costs after Keccak. In the first key-generation
fixture, scaled polynomial subtraction and candidate screening each
accounted for roughly 40 million instructions.

QEMU times use eight seed selectors per degree and phase. Peak RAM
includes interrupts and excludes the separate 16,384-byte or 8,192-byte
key slot. Signing stack peaked at 1,936 bytes.

| Degree | Phase | Prior median ms | Median ms | Range ms | Time saved | Peak RAM |
|---|---|---:|---:|---:|---:|---:|
| 1024 | Key generation | 1,664.137 | 1,634.283 | 1,450.776–2,960.546 | 1.794% | 17,920 |
| 1024 | Signing | 15,039.565 | 15,027.560 | 15,027.560–15,027.560 | 0.080% | 18,512 |
| 512 | Key generation | 498.051 | 485.583 | 435.769–719.474 | 2.503% | 9,728 |
| 512 | Signing | 4,661.629 | 4,658.474 | 4,658.474–4,658.474 | 0.068% | 10,320 |

#### Physical Nordic nRF52840

TIMER2 measured elapsed time in milliseconds after conversion from
microseconds. DWT measured cycles. Key generation uses public seed
selectors 1 and 2. Signing uses two seeds selecting the first and
second attempts for the same key and message. Each image ran from
SRAM with interrupts disabled. The working RAM column excludes the
separately staged code, key slot and debugger report. These tests
exclude USB transport and key expansion.

| Degree | Phase | Case | Previous ms | Final ms | Final cycles | Working RAM |
|---|---|---:|---:|---:|---:|---:|
| 1024 | Key generation | 1 | 10,571.026 | 9,483.105 | 606,918,726 | 17,900 |
| 1024 | Key generation | 2 | 5,581.844 | 5,456.274 | 349,201,556 | 17,884 |
| 1024 | Signing | 1 | 61,587.043 | 61,528.461 | 3,937,821,448 | 15,660 |
| 1024 | Signing | 2 | 61,587.042 | 61,528.461 | 3,937,821,448 | 15,660 |
| 512 | Key generation | 1 | 2,633.111 | 2,495.691 | 159,724,228 | 9,708 |
| 512 | Key generation | 2 | 1,572.458 | 1,540.152 | 98,569,765 | 9,692 |
| 512 | Signing | 1 | 19,771.042 | 19,754.831 | 1,264,309,176 | 8,908 |
| 512 | Signing | 2 | 19,771.042 | 19,754.831 | 1,264,309,176 | 8,908 |

All 16 integrated key pairs and the Nordic key pairs matched the previous
encoding. Independent Python checks evaluated f·h = g modulo 12289 at
every transform point and verified the public-key hash. A separate
Cortex-M3 test checked 9,216 signed and unsigned reconstruction
coefficients against exact Python convolutions. The compact host test
matched the reference for all 256 public seed bytes per degree.

The 36 integrated boots, 16 standalone boots and four Nordic signatures
passed independent verification with wrong-message controls. QEMU
signing ticks matched across eight seeds per degree within each interrupt
setting. The ordered signing block fingerprints also matched across
the eight primary seeds. The Nordic signing pairs gave equal cycle
counts. These observations do not prove constant-time behavior or
resistance to remote or physical leakage.

### Fourth series of ten trials

Round 8 was fastest for both variants. The sampler forms the squared
distance with signed base-65536 digits. Arithmetic shifts propagate
negative carries. The kernel adds the rounded fractional square and
the integer square with one carry between them. The cutoff shift uses
Thumb-2 register shifts for all counts from 0 through 63. Neither
operation indexes a table by the sampled value.

Standalone counts use SysTick off. Each trial starts from the listed
parent. For each degree, the two seeds selected the first and second
attempts with identical tick counts. All 40 signatures matched the
reference bytes and passed independent verification with wrong-message
controls. The initial subtract form of round 10 produced a conditional
IT instruction. The table uses its audited additive replacement.

| Round | Parent | Change | 1024 ticks | 512 ticks | Stack bytes |
|---:|---:|---|---:|---:|---:|
| 0 | — | Third series selection | 377,706,161 | 117,184,616 | 1,900 |
| 1 | 0 | Pack general word products with BFI | 378,269,771 | 117,366,479 | 1,900 |
| 2 | 1 | Pack the reduction remainder with BFI | 378,164,913 | 117,327,157 | 1,900 |
| 3 | 2 | Use register shifts for the cutoff | 377,532,491 | 117,089,999 | 1,900 |
| 4 | 3 | Compute the saturated cutoff with wrapping subtraction | 377,637,348 | 117,129,320 | 1,900 |
| 5 | 3 | Limit the signed cross term to 96 bits | 377,901,131 | 117,228,239 | 1,908 |
| 6 | 0 | Use signed digits for the cross term | 376,942,667 | 116,898,306 | 1,916 |
| 7 | 6 | Combine the cross term and square | 376,619,902 | 116,777,269 | 1,900 |
| 8 | 7 | Add the register shift to the combined square | 375,989,118 | 116,540,725 | 1,900 |
| 9 | 8 | Use wrapping cutoff subtraction with the combined square | 376,198,833 | 116,619,368 | 1,900 |
| 10 | 8 | Double the cross term at accumulation | 376,198,833 | 116,619,368 | 1,900 |

#### Integrated Cortex-M3 results

Times are virtual milliseconds with SysTick off. Peak working RAM
includes interrupts and excludes the separate expanded key slot.
Each scalar still takes 64 proposals.

| Degree | Previous ms | Final ms | Time saved | Peak RAM | Free of 20,000 | Key bytes | Attempts |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1024 | 15,108.25 | 15,039.56 | 0.45% | 18,512 | 1,488 | 16,384 | 4 |
| 512 | 4,687.38 | 4,661.63 | 0.55% | 10,320 | 9,680 | 8,192 | 3 |

Integrated code and constants shrank by 256 bytes to 186,757 bytes.
Peak stack remained 1,936 bytes. The 36 integrated and 16 standalone
runs matched the host replay and passed independent verification.
A separate Cortex-M3 test compared 16,000 squared distances covering
all z from -18 to 19 and 16,000 shifts covering all 64 counts with
exact Python integer arithmetic.

For each degree, signing ticks matched across eight seeds within each
interrupt setting. With SysTick off, translation-block visit counts
and ordered address fingerprints matched across all eight integrated
seeds and within each standalone pair. Fingerprints do not measure
data addresses or establish resistance to physical side channels.

#### Nordic nRF52840 signing

The Thumb-2 signer ran from SRAM with interrupts disabled. DWT counts
and TIMER2 times below are for a fixed key and message with two seeds
selecting different attempts. Working RAM includes 1,900 stack bytes.
Test code, debugger output and the simulated key slot occupy separate
board SRAM. These are standalone signing measurements without USB,
key generation or expansion.

| Degree | First cycles | Second cycles | Previous mean ms | First ms | Second ms | Time saved | Working RAM |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1024 | 3,941,570,708 | 3,941,570,708 | 61,675.107 | 61,587.043 | 61,587.042 | 0.14% | 15,660 |
| 512 | 1,265,346,681 | 1,265,346,681 | 19,804.066 | 19,771.042 | 19,771.042 | 0.17% | 8,908 |

All four signatures passed independent verification and matched the
reference bytes. Each pair produced identical cycle counts. The board
was reset to the installed firmware after testing. These measurements
cover two public cases per degree and do not establish constant time.

### Third series of ten trials

Round 8 won for both degrees. It inserts low halfwords with BFI, folds
carries into the high limbs of the Horner products, and inlines the
bounded distance and correction multipliers. Inlining the signed cross
term increased stack use and execution time. The selected build keeps
that operation out of line. The sampler still uses 64 proposals and
the signer still schedules three attempts for 512 and four for 1024.

Standalone timer ticks below use SysTick off. Each row starts from
its listed parent. For each degree the two fixed-key signing seeds
selected different attempts and returned equal timer counts. All 40
trial signatures matched the baseline and passed independent verification
with wrong-message controls.

| Round | Parent | Change | 1024 ticks | 512 ticks | Stack bytes |
|---:|---:|---|---:|---:|---:|
| 0 | — | Second series selection | 388,178,814 | 121,111,861 | 1,892 |
| 1 | 0 | Insert general product low halfwords | 385,452,516 | 120,089,500 | 1,892 |
| 2 | 1 | Insert bounded upper product digits | 384,613,655 | 119,774,927 | 1,892 |
| 3 | 2 | Accumulate cross terms with ADCS | 383,355,364 | 119,303,068 | 1,892 |
| 4 | 3 | Propagate the low carry in the next product | 382,097,073 | 118,831,208 | 1,892 |
| 5 | 4 | Fold the middle carry into full-width upper products | 381,363,070 | 118,555,957 | 1,892 |
| 6 | 5 | Inline the distance multiplier | 379,174,167 | 117,735,119 | 1,892 |
| 7 | 6 | Pack 16-by-64 products with BFI | 378,754,737 | 117,577,832 | 1,892 |
| 8 | 7 | Inline the correction multiplier | 377,706,161 | 117,184,616 | 1,900 |
| 9 | 7 | Inline the signed cross term instead of correction | 380,507,825 | 118,235,240 | 1,916 |
| 10 | 8 | Inline all three and specialize scale | 378,795,697 | 117,593,192 | 1,916 |

#### Integrated Cortex-M3 results

Virtual milliseconds use SysTick off. The peak includes interrupts.
Free RAM uses a 20,000-byte budget with the expanded key held separately.

| Degree | Previous ms | Final ms | Time saved | Peak RAM | Free RAM | Key bytes |
|---|---:|---:|---:|---:|---:|---:|
| 1024 | 15,527.15 | 15,108.25 | 2.70% | 18,512 | 1,488 | 16,384 |
| 512 | 4,844.47 | 4,687.38 | 3.24% | 10,320 | 9,680 | 8,192 |

Peak stack rose by 8 bytes to 1,936. Code and constants remained at
187,013 bytes. Signing ticks matched across eight seeds per degree
within each interrupt setting. All 36 integrated and 16 standalone
boots passed replay and independent verification.

Two public integrated seeds and the two standalone acceptance cases
gave matching block visit counts and matching rolling fingerprints of
the ordered QEMU block addresses within each pair. This comparison
does not cover data access patterns or establish constant time.
Separate QEMU tests matched Python integer arithmetic on 16,000
polynomial evaluations and 16,000 halfword products.

The instruction audit now bounds the kernel branch checks by ELF
function sizes. A linker padding halfword after the Horner return
decoded as BMI. The image-wide long multiply and divide scan still
examines the full disassembly with the exclusions documented above.

#### Physical nRF52840 results

The board ran the same public cases from SRAM with interrupts off.
The table gives DWT cycles for seeds selecting the first and second
attempts. TIMER2 measured elapsed time in microseconds. Working RAM
includes the 1,900-byte stack watermark. The test stores code, the
expanded key slot and debugger buffers separately in board SRAM.
The measurements cover signing alone, excluding USB and key generation.

| Degree | First cycles | Second cycles | Previous ms | First ms | Second ms | Time saved | Working RAM |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1024 | 3,947,206,804 | 3,947,206,804 | 63,171.554 | 61,675.107 | 61,675.106 | 2.37% | 15,660 |
| 512 | 1,267,460,217 | 1,267,460,217 | 20,365.234 | 19,804.066 | 19,804.066 | 2.76% | 8,908 |

All four Nordic signatures matched the baseline bytes and passed
independent verification. DWT counts were identical in each pair.
TIMER2 differed by one microsecond on 1024. The cycle counts are evidence for these
two cases only. The installed firmware resumed after the SRAM runs.

### Second series of ten trials

The baseline is the previous series' selected build (round 8). These
standalone Cortex-M3 numbers are SysTick-off timer ticks. Each row used
one key per degree, one message and two seeds that selected attempts 1
and 2. Each pair had equal ticks. All 40 signatures matched the reference
bytes and passed the independent verifier with wrong-message controls.

| Round | Parent | Change | 1024 ticks | 512 ticks | Stack bytes |
|---:|---:|---|---:|---:|---:|
| 0 | — | Previous selection | 407,025,329 | 128,179,304 | 1,884 |
| 1 | 0 | Unroll two Horner steps | 407,025,329 | 128,179,304 | 1,884 |
| 2 | 0 | Unroll four steps | 407,025,329 | 128,179,304 | 1,884 |
| 3 | 0 | Unroll all twelve steps | 407,025,329 | 128,179,304 | 1,884 |
| 4 | 0 | Use 16-bit integer limb for squared distances | 405,055,972 | 127,440,796 | 1,892 |
| 5 | 3 | Specialize the first polynomial multiply in Rust | 403,987,735 | 127,040,207 | 1,884 |
| 6 | 4 | Keep the remainder in registers across all steps | 395,273,086 | 123,772,213 | 1,892 |
| 7 | 6 | Use 48-bit bounds for the first five steps | 390,030,206 | 121,806,133 | 1,892 |
| 8 | 7 | Keep the coefficient pointer in a register | 388,771,915 | 121,334,274 | 1,892 |
| 9 | 8 | Combine cross carries before accumulation | 388,771,915 | 121,334,274 | 1,892 |
| 10 | 8 | Use the known high word of the first coefficient | 388,142,769 | 121,098,344 | 1,892 |

The compiler already unrolled the baseline. Round 10 won on both
degrees. Moving its assembly into the Thumb-2 module changed the final
instruction count slightly. The integrated results below use that final
build. The kernel uses public coefficient indices only. Ascending
coefficients bound each intermediate, so the first five operands fit
48 bits. The first coefficient has high word 4. The build checks these
assumptions. A separate QEMU run compared 16,000 kernel outputs with
exact Python integer arithmetic, including neighbors of powers of two.

### Second series integrated Cortex-M3 results

Virtual milliseconds use SysTick off. The peak includes interrupt stack
usage and excludes the expanded key slot. Free RAM uses a 20,000-byte
budget. Each of eight seeds per degree gave the same signing tick count
within each interrupt setting. The standalone first and second attempts
also matched under both stack fills.

| Degree | Previous ms | Final ms | Time saved | Peak RAM | Free RAM | Key bytes | Attempts |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1024 | 16,281.01 | 15,527.15 | 4.63% | 18,504 | 1,496 | 16,384 | 4 |
| 512 | 5,127.17 | 4,844.47 | 5.51% | 10,312 | 9,688 | 8,192 | 3 |

Peak stack rose by 8 bytes to 1,928. Code and constants grew by 2,048
bytes to 187,013. The linked instruction scan covers the new Horner
routine, including a check for branches and IT instructions. Both the
36 integrated runs and the 16 standalone runs matched the host replay
and passed independent verification.

### Physical Nordic nRF52840

The Cortex-M4 ran the Thumb-2 signer from SRAM with interrupts disabled
and public fixtures staged in a separate SRAM region. The working RAM
figure includes a 1,892-byte stack watermark and excludes test code,
the emulated key slot and the debugger's reporting area. The board
uses additional SRAM to emulate these regions. Timing covers one
standalone signing call without USB transport, key generation or
expansion. TIMER2 measured elapsed microseconds and DWT counted cycles.

| Degree | Attempt 1 cycles | Attempt 2 cycles | Difference | Attempt 1 ms | Attempt 2 ms | Working RAM |
|---|---:|---:|---:|---:|---:|---:|
| 1024 | 4,042,979,476 | 4,042,979,476 | 0 | 63,171.554 | 63,171.554 | 15,652 |
| 512 | 1,303,374,969 | 1,303,374,969 | 0 | 20,365.234 | 20,365.234 | 8,900 |

All four signatures matched the reference and passed independent
verification. This small sample cannot establish timing independence
on the device. The test used a temporary RAM image and reset the board
to the installed firmware.

### Limits of the timing evidence

Equal timer readings do not establish identical instruction traces,
memory accesses or physical cycles. On the tested public inputs, a
separate comparison of QEMU translation-block visit counts found no
differences between the two acceptance cases or between integrated
seed selectors 1 and 2 within each degree during signing. Those counts
do not establish the order of visits or the values at memory addresses.

The instruction scan applies to these particular builds. Recheck after
compiler, feature or target changes. Invalid arithmetic and input errors
can return early. Key generation is variable-work. No physical SLC38
measurement or remote leakage test has been performed. The production
HID path polls at progress checkpoints, and a host may observe both
keepalive spacing and completion time. Before deployment, evaluate
device cycles and transport timing separately, including CCID time
extensions, errors and secure-channel wrapping. Compare interleaved
fixed and variable public fixtures with the same user-presence policy.
Keep this profile isolated from credentials until those risks are addressed.

### Ten short-product trials

The reference is the timing profile at `c1fcacc`. Standalone counts
below are timer ticks with SysTick disabled. Rows 1–8 accumulate changes.
Rows 9 and 10 each start from row 8. Both alternatives lost time on both
degrees, so the selected build uses row 8. The two signing seeds for each
key selected different attempts and gave identical counts in every row.
Each round reproduced the reference signature bytes and passed independent
verification with wrong-message controls for both degrees.

| Round | Change | 1024 ticks | 512 ticks | Stack bytes |
|---:|---|---:|---:|---:|
| 0 | Reference | 464,681,035 | 147,944,092 | 1,900 |
| 1 | High half for Horner evaluation and scale, explicit Thumb MUL for low digits | 447,160,804 | 141,493,813 | 1,900 |
| 2 | 32-bit integer limb in rounded products | 443,849,598 | 140,252,111 | 1,892 |
| 3 | 16-bit factors in distance and correction | 434,951,447 | 136,915,304 | 1,892 |
| 4 | Bounded factors in Gaussian reduction | 425,917,310 | 133,527,503 | 1,892 |
| 5 | Word products for reciprocal steps and division by 12289 | 414,358,807 | 130,516,482 | 1,892 |
| 6 | Omit zero low limb in Newton refinement | 411,548,132 | 129,809,000 | 1,892 |
| 7 | High halves for quotient correction and estimation | 411,009,918 | 129,673,525 | 1,892 |
| 8 | Low 64 bits only for the log(2) multiple | 407,025,329 | 128,179,304 | 1,884 |
| 9 | Inline the high product | 409,304,343 | 129,078,172 | 1,924 |
| 10 | Recompute low word with a separate MUL | 419,552,535 | 132,818,024 | 1,884 |

Specialization depends only on the arithmetic operation. The sampler
still consumes the full proposal stream. The linked checker also tests
the high-half and halfword routines for branches and IT instructions.
Some preliminary builds let LLVM reintroduce widening multiplies after
inlining. Those builds were excluded before ranking the ten trials.

### Earlier integrated results

Times are virtual milliseconds with SysTick off. Peak RAM includes
interrupts and excludes the separate expanded key slot. Free space
uses the 20,000-byte limit.

| Degree | Reference median | Selected median | Time saved | Range width | Peak RAM | Free |
|---|---:|---:|---:|---:|---:|---:|
| 1024 | 18,587.24 | 16,281.01 | 12.41% | 0.000 | 18,496 | 1,504 |
| 512 | 5,917.76 | 5,127.17 | 13.36% | 0.000 | 10,304 | 9,696 |

Peak signing stack use fell from 1,936 to 1,920 bytes. The expanded slots
remain 8,192 and 16,384 bytes. Integrated code and constants increased
from 184,453 to 184,965 bytes. All 36 integrated runs matched the reference
key pairs, expanded inputs and signatures. Compare counts within each
harness because the standalone and integrated setup code differs.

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

### Fixed signing workspace

The table above models a direct nine-polynomial replacement. The test
signer reuses its basis and target slots and needs 7n - 4 elements including targets, Gram and scratch.

| Degree | Scratch elements | Q32 total bytes | Q64 total bytes |
|---|---:|---:|---:|
| 512 | 1,020 | 42,960 | 57,280 |
| 1024 | 2,044 | 85,968 | 114,624 |

The binary64 sampler currently uses 73,728 bytes at degree 1024. The
packed layout adds 12,240 bytes for that phase. The test harness also holds 14n bytes for the decoded basis, decode scratch,
rounded samples and s2 during sampling. This excludes encodings, hashes,
allocator overhead and call frames. It is not a firmware memory measurement.
The Cortex-M4 compiler reports 152 B per recursive Q32 frame and 176 B
per Q64 frame, up to ten frames at degree 1024. The Gaussian scalar frame
is 264 B. These are object-file estimates for individual functions.
The fixed-point sampler has not been measured on a live board.

## Signature tests and constrained reconstruction

Only test builds include signing from an encoded key. The legacy comparison uses the existing
key decoder, raw-message transcript, nonce derivation, 27-attempt limit
and compression. Five spectra become three Gram entries and two targets
in place. After sampling, both inverse transforms round to nearest with
ties to even. Samples outside i16 cause an error. This bound is checked
per input and has no general proof yet.

The experimental feature exposes `fixed::reconstruct` independently.
For each coefficient it computes s1 = hm - z0 g - z1 G and
s2 = z0 f + z1 F in Z[X]/(X^n + 1) with i64 accumulators. It checks both
infinity bounds before narrowing, checks the joint squared norm and
retains only s2. This quadratic implementation favors small working
storage and a simple oracle over throughput.

[Infineon lists](https://www.infineon.com/part/SLC38DUL800A8) the related
SLC38DUL800A8 with a 32-bit SC300, 24 kB RAM and 800 kB NVM.
For an isolated reconstruction test,
four i8 basis polynomials, two i16 samples, a u16 point and an i16 result
total 12n bytes (6 or 12 KiB). A separate encoded signature adds 666 or
1,280 bytes. The compiler reported an 88-byte reconstruction frame on
both thumbv7m-none-eabi and thumbv7em-none-eabi with the nightly below
(use -Zbuild-std=core,alloc for thumbv7m). This excludes callees, platform
services, USB buffers, interrupts and application stack. No vendor SDK,
linker map or device measurements were used.

## Compact sampling for the 24 kB target

The compact backend trades per-key nonvolatile storage and quadratic
convolutions for RAM. Only use public fixtures. Host test setup expands the
basis once using Q32. A unit point gives the root target filters. Store the
coefficient polynomials (-F + f L)/q and L, then the right and left LDL
trees in preorder, with one real pivot per leaf. This costs
n (log2(n) + 2) Q32 entries plus 4n bytes of basis. The expansion is
key-dependent and requires the same protection as the signing key.

The allocation-free `compact::candidate` starts with a counter-seeded
sampler and a message representative. It hashes the nonce, computes hm f/q,
samples z1, then computes hm ((-F + f L)/q) - z1 L for the left branch.
Both convolutions use the negacyclic ring. Each branch reuses a single
Q24.40 polynomial with checked narrowing and ties-to-even rounding.
An index rotation separates even and odd spectra in place. Adding t1 L
before visiting the right child and subtracting z1 L afterwards avoids
saving the original target. These changes alter rounding. Agreement on
the fixtures does not establish precision bounds or distributional safety.

### Reusing the final transform buffer

`compact::reused_candidate` keeps the same Q24.40 precision and tree.
It represents a word as four i16 limbs, least significant first. After
the last inverse transform it rounds coefficient i, then writes it to
limb i. The next unread word starts at limb 4(i+1), so forward compaction
preserves unread inputs. Reconstruction takes the next n limbs for s2.
This removes two separate i16 polynomials without unsafe casts. Only
the point and z1 remain live alongside the transform. Each retry starts
with a fresh sampler and overwrites the work area.

| Bytes | 512 | 1024 |
|---|---:|---:|
| Q24.40 work, then z0 and s2 | 4,096 | 8,192 |
| Point and z1 | 2,048 | 4,096 |
| Encoded signature | 666 | 1,280 |
| Sampler allowance, mu and seed | 617 | 617 |
| Provisional stack reserve | 4,096 | 4,096 |
| **Modeled RAM with reuse** | **11,523** | **18,281** |
| Previous compact modeled RAM | 13,571 | 22,377 |
| Remaining from 24,000 with reuse | 12,477 | 5,719 |
| Read-only tree and filters | 67,584 | 147,456 |
| Read-only basis | 2,048 | 4,096 |

Tests require less than 20,000 bytes with reuse, and compilation limits
sampler state to 512 bytes. For the regenerated tree the compiler reports
80 bytes per recursive walk (up to ten levels) and 112 bytes for the
separate leaf on both thumbv7m-none-eabi and thumbv7em-none-eabi.
The shared reused_inner frame is 136 bytes on both targets. These are
individual frames. The 4 KiB reserve is an assumption pending a high-water
measurement. Direct reads from protected NVM are essential. The model
excludes host decoding and expansion, application state, interrupts and
USB services. The host harness retains additional allocations for the
reference comparisons. A vendor linker map, stack watermark and latency
measurements are required before treating this as a device fit.
Never export actual signing intermediates or expanded credentials.

### Regenerating the LDL tree from one diagonal

`compact::regenerate::candidate` uses the same 12n bytes of polynomial
RAM and the same signature, state and provisional stack allowances.
It reads 5n/2 signed 64-bit words directly from protected storage.
The first two n-word polynomials are the root filters (-F+fL)/q and L
in Q8.56. The remaining n/2 words hold the real spectrum D00 in Q24.40.
Host expansion rounds ties to even and rejects out-of-range entries.
This is a test representation for trusted public fixtures. It has no
persistent credential format, authentication or migration support.

| Bytes per credential | 512 | 1024 |
|---|---:|---:|
| Two root filters | 8,192 | 16,384 |
| D00 | 2,048 | 4,096 |
| Four byte-coefficient basis polynomials | 2,048 | 4,096 |
| **Total with regeneration** | **12,288** | **24,576** |
| Prior total with stored trees | 69,632 | 151,552 |
| **Modeled signing RAM** | **11,523** | **18,281** |

These storage counts exclude container headers, integrity protection and
alignment between records. A valid basis obeys fG-gF=q, so the Gram
determinant is q² and D11=q²/D00. For adjacent bins x,y, splitting a
self-adjoint diagonal gives a pivot (x+y)/2 and a second pivot 2xy/(x+y).
The LDL multiplier is the forward twiddle times (x-y)/(x+y). Taking
reciprocals exchanges the means and reverses the multiplier sign.
The right subtree therefore follows the complementary path through
D00, applying the scaled reciprocal at the leaf. A ten-word reduction
stack handles degrees through 1024. No tree is materialized during signing.

This trades storage for repeated reductions, including variable-time
wide integer division. Work to regenerate the tree is quadratic in n.
Provisioning still uses host memory. Measure device latency, power,
stack high water and progress callback intervals before considering
integration. Rounded means and reciprocal paths can differ from direct
LDL. Fixture tests compare every factor component and leaf pivot against
the stored Q32 tree with absolute tolerances of 1e-10 and 1e-7 respectively.

### Streaming the first filter

`compact::stream::candidate` keeps the four byte-coefficient polynomials,
the Q8.56 L polynomial and the Q24.40 D00 diagonal. This is the suffix
of the earlier regenerated representation after dropping its first n
i64 entries. Key and workspace lengths are checked before drawing a nonce.

| Bytes | FN-DSA-512 | FN-DSA-1024 |
|---|---:|---:|
| Basis | 2,048 | 4,096 |
| L | 4,096 | 8,192 |
| D00 | 2,048 | 4,096 |
| **Expanded key payload** | **8,192** | **16,384** |
| Previous regenerated payload | 12,288 | 24,576 |
| **Modeled signing RAM** | **11,523** | **18,281** |

The sizes use binary KiB and exclude credential metadata, authentication
tags and storage padding. As before, the model assumes direct access to
the protected key. Host fixture generation decodes and expands outside the
device budget. There is no persistent credential migration.

For each i the signer computes coefficient i of (-F + f L)/q by negacyclic
convolution and immediately accumulates its contributions to the existing
Q24.40 target. It retains no extra polynomial. Each partial sum is checked
and rounded. This changes rounding order relative to the stored filter.
Tests check every regenerated coefficient within two Q8.56 units of the
stored filter and compare complete signatures. These are empirical checks
on public keys. They do not bound all possible partial sums or establish
constant-time behavior. The original streamed target frame was 152 bytes on both
Arm targets. The linked cached target frame is now 192 bytes on both.

### Cached signing with the same stored key

`compact::stream::cached_candidate` takes exactly the same key and buffers
as `stream::candidate`. At public subtree sizes 64 and 8 it saves 32 or 4
diagonal bins and begins a shorter reduction path. The reciprocal flag
is preserved. The iterative walk reuses both arrays across subtrees
and zeroizes them on exit. The public traversal determines all checkpoint
accesses and avoids recalculating upper reductions for every leaf.

| Signing budget in bytes | 512 | 1024 |
|---|---:|---:|
| Existing model including 4 KiB stack reserve | 11,523 | 18,281 |
| Checkpoint allowance, charged separately | 400 | 400 |
| **Conservative modeled RAM** | **11,923** | **18,681** |
| Headroom below 20,000 | 8,077 | 1,319 |
| Expanded payload including basis | 8,192 | 16,384 |

The checkpoint arrays total 288 bytes. The budget keeps the original
400-byte allowance for both checkpoints. The iterative walk now uses
one 392-byte frame including both arrays. These estimates exclude
platform services, interrupts and the host fixture generator. A
device stack watermark is still required.

### Scheduled Gaussian and signing rejection

`compact::scheduled::sign` is a separate public-fixture experiment. It
accepts the cached layout, a 64-byte message representative and a 40-byte
seed already bound to the key, message and fresh randomness by the caller.
The prefix `FXGS-v01` separates this SHAKE input from legacy streams.
The new transcript consumes different bytes even for identical inputs.
Do not reuse this test domain for credential deployment.

For each scalar, evaluate 64 proposals. Each uses the original ten-byte
base draw and an eight-byte big-endian acceptance draw. Select the first
success by mask. The top 24 bits of the bounded 72-bit exponent
and a 25-bit reciprocal give a quotient estimate at most one low.
One masked correction with the full exponent recovers the exact Q64
remainder. The last eleven proposal cutoffs fit in one limb. Scan them
all and mask the subtotal when the 79-bit input exceeds that limb.
The proposal loop keeps drawing after success. If none succeeded, carry
a placeholder through the remaining work and reject the entire candidate.
The scalar oracle compares the arithmetic, first success and exact stream
position after 1,152 bytes per draw. The Arm microcontroller path uses
four reads of 16 proposals each, initializing the block once. It evaluates
one polynomial at a time and selects each result immediately with a
mask. The Thumb-2 kernels use bounded register shifts. The portable compact path retains six masked fixed-distance
shifts. AArch64 and x86-64 use eight batches of eight and a native
shift by the clamped exponent. Both overwrite remainders with thresholds once the
Horner chains have consumed them. The final masked selection
visits proposals in stream order, including those after the first success.
The wide path keeps acceptance words in the block and stores signed
proposals in i8 (range -18 through 19). The scalar oracle checks all
cutoffs in each batch against individual wide calculations. The sampler computes the rounded fractional square
once per scalar. The remaining terms in the expanded square are even
integers in Q64 units, preserving ties to even. On 32-bit Arm the experimental fixed sampler uses
the bit-interleaved SHAKE256 stream. The ordinary PRNG used by the
floating-point signer is still the default. The interleaved stream
writes whole little-endian lanes directly into the caller's buffer.
Short reads advance the sponge cursor by exactly the bytes consumed.
The generic SHAKE extractor remains the test oracle across rate boundaries.

For valid inputs, run three complete attempts for 512 (counters 0–2)
and four for 1024 (0–3), even if the first succeeds. The public degree
determines the count. Each attempt reuses the same buffers.
Each scans 3n/2 SHAKE words for hash-to-point with masked placement and
reconstructs every coefficient. The point scan at zero-based word j
covers destinations max(0,j-n/2) through min(j,n-1). Exceeding n/2
discards guarantees underfill. Encoding reserves at least nine bits
per earlier and later coefficient, scanning only the public range of
16-bit words that can hold the current codeword in a valid signature.
Neither range depends on the acceptance count or encoded position.
The old z1 buffer stages the signature.
Masked selection keeps the first valid result. Exhausting all attempts produces
RetryLimit and a zeroed signature. The caller must handle this failure.
There is no automatic retry or fallback. The scheduled wrapper wipes the
used polynomial buffers after processing. Malformed inputs, arithmetic
errors and invalid scale factors can still exit early.

These limits are experimental engineering choices. The legacy 27-attempt
failure estimate does not apply. See the analysis below. A fixed schedule consumes much
more randomness and CPU time. Each attempt consumes 2,304n bytes from
the Gaussian PRNG in addition to its 40-byte nonce. The total proposal
stream is 3,538,944 bytes for 512 and 9,437,184 for 1024. It is consumed
incrementally.

| Scheduled signing budget in bytes | 512 | 1024 |
|---|---:|---:|
| Expanded payload including basis | 8,192 | 16,384 |
| Polynomial buffers, 12n | 6,144 | 12,288 |
| Signature | 666 | 1,280 |
| Sampler, mu and domain-separated input allowances | 625 | 625 |
| Provisional stack plus checkpoint allowance | 4,496 | 4,496 |
| Additional allowance for scalar and threshold frames | 84 | 84 |
| Additional observed stack growth with interleaved SHAKE | 152 | 152 |
| Cached ratios including frame growth | 40 | 40 |
| Gaussian arithmetic frame growth (larger of M3 and M4) | 16 | 16 |
| **Modeled signing RAM** | **12,223** | **18,981** |
| Headroom below 20,000 | 7,777 | 1,019 |

The budget keeps the previous 4 KiB reserve and allowances for the
sampler and nested frames. Interleaved SHAKE previously added
152 bytes on M3 and 144 on M4. Both degrees are charged the larger
increase. The expanded key stays in read-only storage.

### On-device key expansion and signing on Cortex-M3

From `libraries/fn-dsa/fn-dsa-sign`, run
`python3 tools/qemu/pipeline.py`. Use **public fixtures only**.
The firmware transmits test key material over UART for comparison.
It runs on QEMU MPS2 AN385 with a 20,000-byte SRAM limit. The host
supplies a seed selector and benchmark controls. Each boot generates
a pair, expands the encoded keys in the guest, locks the slot read-only
and signs the test message. The host produces its oracle data afterward.

The `fixed::expansion::expand` API consumes the 16n-byte compact
keygen arena. It expects the encoded pair at byte offset 8n and a
disjoint, aligned, writable key slot. Decoding reconstructs G, checks
the public key and its hash, and writes f, g, F and G into the first
4n bytes of the slot. The expansion computes 16 blocks of FFT bins.
For each input column it evaluates the selected side of the first
four butterflies and then the remaining stages within each block.
This preserves reference rounding while avoiding four full spectra.
The inverse transform occupies 12n bytes. The four blocks and one
column use another 3n + 384 bytes. The stored key contains the basis,
n Q8.56 coefficients of L and n/2 Q24.40 coefficients of D00.
The expansion clears the arena and also clears the slot and hashes
on error. The caller must discard any incomplete slot.

The guest derives the digest and signing seed from the returned
hashes, context, message and deterministic test randomness. The
signer runs the full three or four attempts. Stage timings exclude
UART transfers, stack fill and MPU reconfiguration. Expansion time
includes decoding, validation, packing, scratch clearing and message
preparation. The timer counts virtual instructions at eight ns each.
The three-phase column is the median of per-seed time sums.

| Degree | Keygen ms | Expansion ms | Sign ms | Three phases ms |
|---|---:|---:|---:|---:|
| 512 | 498.05 | 119.91 | 2,868.77 | 3,486.77 |
| 1024 | 1,664.14 | 244.75 | 8,556.12 | 10,465.51 |

| Degree | Slot bytes | Static RAM | Keygen peak | Expansion peak | Sign peak | Remaining |
|---|---:|---:|---:|---:|---:|---:|
| 512 | 8,192 | 8,384 | 9,616 | 9,792 | 10,216 | 9,784 |
| 1024 | 16,384 | 16,576 | 17,808 | 17,984 | 18,408 | 1,592 |

Compared with `58464ac`, median signing time fell by 64.29 ms
(0.75%) for 1024 and 18.67 ms (0.65%) for 512. All eight seeds
improved for both degrees. All 36 guest signatures matched the
baseline byte for byte. Peak signing stack use grew by 208 bytes
and code and constants grew by 2,816 bytes.

The first target shares loads across four coefficients. Unsigned
hash coefficients use blocks of at most 256 terms to keep each sum
within i32. Signed reconstruction retains 508-term blocks. Thumb-2
also swaps the middle bytes of each SHAKE output word with REV,
LSR and BFI and carries the streamed rounding bit directly into
the high sum. The number of attempts and proposals is unchanged.

The linked image uses 190,085 bytes of code and constants. All
phases pay for the same arena, input block, report and guard. The
peak stacks were 1,232, 1,408 and 1,832 bytes respectively. Separate
block-entry stack-pointer traces confirmed signing depths of
1,796 bytes without SysTick and 1,832 bytes with SysTick.

QEMU 11.1.4 ran eight distinct seeds per degree, with SysTick off
and on and a second stack fill for seed 1. Times use the eight
SysTick-off samples with the primary fill. Peaks cover all 36 boots.
The runner checks the initial key-slot protection, SRAM boundary,
stack guard and post-expansion write lock separately. It compares
all keys, digests, signing seeds and signatures with the host
implementation and runs the independent verifier with wrong-message
controls. The expansion tests also check corrupted headers, hashes
and public keys.

The slot models directly writable nonvolatile storage using a
separate MPU region. It consumes no bytes from the SRAM window.
There is no simulation of erase granularity, write latency, power
loss or retention across resets. The experiment does not establish
physical card latency, safe provisioning or side-channel resistance.

#### Ten signing trials against 58464ac

These are signing-only QEMU instruction counts for a single fixture
per degree with SysTick off. Stack is the fill watermark in bytes.
The integrated figures above include the full static workspace and
interrupt tests. All 20 experimental signatures matched the two
baseline signatures and passed independent verification with
wrong-message controls.

| Round | Parent | Change | 512 | 1024 | Stack |
|---|---|---|---:|---:|---:|
| 0 | - | Baseline (58464ac) | 360,939,065 | 1,077,521,955 | 1,588 |
| 1 | 0 | Two groups per loop | 360,589,095 | 1,075,628,420 | 1,588 |
| 2 | 0 | Four groups per loop | 360,415,070 | 1,074,686,305 | 1,588 |
| 3 | 0 | Eight groups per loop | 360,333,210 | 1,074,237,250 | 1,588 |
| 4 | 0 | Eight proposals per read | 359,740,990 | 1,074,327,090 | 1,652 |
| 5 | 0 | Sixteen proposals per read | 359,264,290 | 1,073,055,890 | 1,796 |
| 6 | 0 | Signed fraction correction | 361,347,640 | 1,078,746,660 | 1,604 |
| 7 | 6 | Separate fraction function | 365,010,230 | 1,089,713,700 | 1,580 |
| 8 | 0 | Batched hash extraction | 361,762,350 | 1,079,961,200 | 1,620 |
| 9 | 0 | Sixteen groups, shared loop tail | 360,279,605 | 1,073,952,100 | 1,588 |
| 10 | 9 | Rounds 5 and 9 combined | 358,604,830 | 1,069,486,035 | 1,796 |

Round 10 retains the four 288-byte reads and the Thumb-2 loop
over 16 groups of four samples. The public group count selects
the entry into the first pass. The cursor adjustment cancels
the skipped offsets, so each sample and basis read stays in range.
The loop applies to both unsigned targets and signed reconstruction.
The signed fraction and hash extraction experiments cost more
instructions for both degrees and were discarded.

### Compact key generation on Cortex-M3

From `libraries/fn-dsa/fn-dsa-sign`, run
`python3 tools/qemu/keygen.py`. This test exports deterministic private
keys over UART. Use public fixtures only. The experimental generator
is opt-in through `fn-dsa-kgen/experimental_compact`. The application
must clear the arena after consuming the two encoded keys.

#### Reusing transform storage after a45d83f

The compact generator uses 16n bytes including both encoded outputs.
While solving NTRU, the last 2n bytes hold f and g. The other 14n bytes
hold the integer workspace and saved resultants. The orthogonal norm
and top-level FFT quotient each use the whole arena. The generator
replays the candidate from a SHAKE cursor to restore f and g after
each transform. Rejected samples advance the persistent stream once,
including the case where f alone fails the invertibility check.

The solver recomputes two levels beyond the standard save threshold.
It transforms each correction directly in its destination residue and
uses read-only roots at depths zero and one. Three tables take 10,240
bytes of read-only storage. The linked compact image grew from 114,012
to 123,484 bytes including code and constants. The encoded outputs
begin at byte 8n. All other arena bytes are cleared before return.

| Degree | Previous peak | Static with guard | Stack peak | New peak | Saved | Below 20,000 |
|---|---:|---:|---:|---:|---:|---:|
| 512 | 10,672 | 8,384 | 1,232 | 9,616 | 1,056 | 10,384 |
| 1024 | 19,888 | 16,576 | 1,232 | 17,808 | 2,080 | 2,192 |

Peak sizes are bytes in the bare-metal harness. All 32 separate
stack-pointer traces matched the reported totals for the eight seeds
at both degrees with SysTick off and on. The compact image has a
3,072-byte minimum stack reservation. The benchmark checks measured
peaks below 10,000 bytes at 512 and 18,000 bytes at 1024.

| Degree | Previous median | New median | New range | Change |
|---|---:|---:|---:|---:|
| 512 | 487.9 ms | 498.1 ms | 438.9–746.3 ms | +2.08% |
| 1024 | 1,640.1 ms | 1,664.1 ms | 1,457.9–3,044.4 ms | +1.46% |

Times are QEMU 11.1.4 AN385 virtual milliseconds at eight nanoseconds
per instruction, using the same eight seeds with SysTick off. Replay
adds work and repeats processing of secret coefficients. Side-channel
behavior remains unassessed. The harness uses public test data only.

All 16 guest key pairs, both expanded fixtures and 517 host vectors
matched a45d83f byte for byte. The independent Python verifier checks
host and guest signatures with wrong-message controls. The first key
at each degree signs in QEMU after host expansion to 8,192 or 16,384
bytes. The RAM totals exclude expansion, persistence and signing.
On-card provisioning and physical device timing remain unmeasured.

#### Original compact layout at a45d83f

The compact generator uses 18n bytes including both outputs. The first
2n bytes hold f and g. The other 16n bytes serve as an invertibility
buffer, a pair of fixed-point spectra and a four-word-per-coefficient
NTRU workspace at different times. Orthogonalization consumes each
reciprocal immediately. The solver recomputes one extra level to leave
room for the deepest Bezout step. Intermediate transforms borrow the
subtraction buffer. At the top level, expanding coefficients backward
allows the numerator and denominator to share storage. Once F is reduced,
g replaces k. Key encoding reuses the last 8n bytes of the arena.

The reference image uses a diagnostic 64 KiB window. The compact image
enforces 20,000 bytes with the linker and MPU. Both images check faults
above RAM, on the guard and on read-only input. Mode bit 0 enables
SysTick and bit 1 chooses the complementary stack fill. The first seed
uses both fills. Run the compact image with interrupts on and off for
every seed because interrupt alignment varies with keygen retries.

| Degree | Reference peak RAM | Compact static | Compact peak stack | Compact peak RAM | Remaining |
|---|---:|---:|---:|---:|---:|
| 512 | 28,480 | 9,408 | 1,264 | 10,672 | 9,328 |
| 1024 | 54,976 | 18,624 | 1,264 | 19,888 | 112 |

These are observed peaks in bytes, including the two keys, test inputs,
report, guard and stack. A separate block-entry stack trace on seed 1
confirmed 1,228 bytes without interrupts. That seed missed the 1,264-byte
interrupt peak at 1024. The compact 1024 image reserves 1,376 bytes for
the stack. Its margin is too small to assume room for platform code,
nested interrupts or another compiler configuration.

| Degree | Reference median | Compact median | Compact range | Compact host median |
|---|---:|---:|---:|---:|
| 512 | 491.3 ms | 487.9 ms | 429.2–730.6 ms | 0.190 s |
| 1024 | 1,655.9 ms | 1,640.1 ms | 1,436.1–2,993.5 ms | 3.799 s |

The first three timing columns use QEMU 11.1.4 AN385 virtual time
at eight nanoseconds per guest instruction. Each median uses eight
public 32-byte seeds filled with byte values 1 through 8, SysTick off.
The host column includes emulator startup and UART output. Different
MPU mappings make host timings across builds difficult to compare.
Key generation has variable rejection counts. These samples establish
neither a maximum runtime nor physical SLC38IMA800A8 performance.

Each guest pair must equal the standard host generator's encoded bytes.
The signing test uses the guest pairs and expands them on the host.
The first pair for each degree also signs in QEMU with its 8,192 or
16,384 byte read-only expanded key. The independent Python verifier
checks guest and host signatures and rejects wrong messages. Timing
and RAM above exclude expansion, persistence and signing. The integrated benchmark above measures the guest computation
and models the nonvolatile key slot separately.

### Bare-metal Cortex-M3 benchmark for SLC38IMA800A8

Run the following from `libraries/fn-dsa/fn-dsa-sign` for **public
test fixtures only**.

```sh
python3 tools/qemu/bench.py
```

The runner builds two independent `thumbv7m-none-eabi` images and boots
them on [QEMU's MPS2 AN385](https://www.qemu.org/docs/master/system/arm/mps2.html).
This is a Cortex-M3 approximation for the SLC38IMA800A8 project. The
SC300 and Cortex-M3 share [Armv7-M](https://developer.arm.com/Tools%20and%20Software/Arm%20Toolchain%20for%20Embedded).
The exact IMA part's CPU configuration, available RAM, NVM mapping and
runtime reservations still require confirmation. The provisional 24 KiB
RAM and 800 KiB storage assumptions come from related SLC38 devices.
There is no Infineon cache, protected NVM, security engine, flash delay,
card OS or transport model. These ELFs are for QEMU only.

#### Setup and outputs

These runs used Python 3.15.2, Homebrew QEMU 11.1.4 (`qemu-system-arm`),
Rust 1.99.1 for host vectors and nightly-2026-06-03 with rust-src for the
firmware. Cargo uses the crate lockfile and offline cache, including the
build-std dependencies. The runner uses the Python standard library.
It copies only the crates and test sources to an isolated build directory.
No guest OS, network access or semihosting is needed.

Each run creates a directory under
`~/.local/share/opensk/qemu-slc38ima800a8/`. Use `--output PATH` to
choose a new directory. Retained files include the following.

- `sign-{512,1024}.elf` and `input-{512,1024}.bin` are the boot images
  and matching public inputs. The last saved inputs use SysTick and the
  ordinary seed.
- `runs.csv` records all timer, stack, memory and emulator wall-time
  measurements. `qemu-version.txt` identifies the emulator.
- `fixture-*`, `host.vectors` and `signatures.vectors` contain public
  regression data. To repeat the independent verification from this
  crate, set `out` to the printed directory and run
  `python3 ../../opensk/tools/check_fndsa.py vectors < "$out/signatures.vectors"`.

#### Twenty Cortex-M3 trials after b75ccf9

Trial 20 is selected. The table uses QEMU 11.1.4 AN385 with SysTick
off and the same first-accept fixture for every trial. Counts are
estimated guest instructions per complete signing schedule. The parent
column identifies the starting build. Both degrees have the same stack
fill watermark and loaded code size in bytes. Code includes read-only
data and excludes the key. All 40 trial signatures matched the baseline
bytes and passed independent Python verification with wrong-message
controls.

| Trial | Parent | Change | 512 | 1024 | Stack touched | Code |
|---:|---:|---|---:|---:|---:|---:|
| 0 |  | b75ccf9 | 369,248,160 | 1,118,871,520 | 1,812 | 70,533 |
| 1 | 0 | cache through width 4 | 369,371,895 | 1,119,201,490 | 1,796 | 70,277 |
| 2 | 0 | disable ratio caching | 369,990,145 | 1,120,850,145 | 1,780 | 68,741 |
| 3 | 0 | outer checkpoint at width 32 | 373,003,425 | 1,143,254,920 | 1,692 | 71,045 |
| 4 | 0 | inline sample | 369,254,125 | 1,118,887,660 | 1,620 | 55,941 |
| 5 | 0 | outline sample | 369,292,680 | 1,118,990,270 | 1,812 | 69,253 |
| 6 | 0 | inline finish | 369,249,690 | 1,118,875,610 | 1,812 | 70,533 |
| 7 | 4 | orient lanes 1-15 | 369,150,025 | 1,118,610,080 | 1,620 | 55,941 |
| 8 | 7 | flag dispatch | 369,089,295 | 1,118,448,170 | 1,620 | 55,685 |
| 9 | 8 | 12 rounds per loop | 368,881,095 | 1,117,893,000 | 1,620 | 64,645 |
| 10 | 8 | 24 rounds per loop | 368,776,995 | 1,117,615,420 | 1,620 | 78,213 |
| 11 | 8 | 2 rounds per loop | 369,401,595 | 1,119,280,920 | 1,620 | 53,637 |
| 12 | 8 | paired limb load | 368,302,865 | 1,114,253,865 | 1,620 | 55,685 |
| 13 | 12 | 16-term dot product | 368,259,570 | 1,113,876,395 | 1,620 | 55,941 |
| 14 | 12 | 32-term dot product | 368,320,720 | 1,113,908,650 | 1,620 | 56,197 |
| 15 | 12 | table dispatch for 8 updates | 368,282,165 | 1,114,198,620 | 1,620 | 55,685 |
| 16 | 12 | table dispatch for 16 updates | 368,134,995 | 1,113,412,955 | 1,620 | 56,709 |
| 17 | 16 | combine with 16-term dot product | 368,091,700 | 1,113,035,480 | 1,620 | 56,709 |
| 18 | 17 | 508-sample blocks | 368,010,365 | 1,112,547,900 | 1,620 | 56,709 |
| 19 | 17 | rolling reconstruction | 364,373,140 | 1,093,182,395 | 1,620 | 56,709 |
| 20 | 19 | rolling with 508-sample blocks | 364,274,970 | 1,092,608,680 | 1,620 | 56,709 |

Inlining `sample_into_work` let the compiler specialize the sampling
path. This accounted for the stack reduction and most of the code
savings. The selected permutation still executes 24 rounds in groups
of four. Orienting lanes 1 through 15 skips two unchanged rate lanes.
The squeeze routine uses the byte count flags to dispatch its short
transfers. Fully unrolling Keccak saved less than 0.08% of 1024 work
over trial 8 and added 22,528 bytes.

On the M3 at 1024, the permutation and squeeze together saved 439,492
instruction slots. Stream updates saved 5,035,216 by pairing the old
limb loads and using a 16-element loop with public-length dispatch.
The reconstruction span fell from 49,937,072 to 29,510,272 slots
including the new helper. Four adjacent outputs share a rotating
window of signed bytes. Each 508-term block has magnitude at most
508 × 32768 × 128 = 2,130,706,432, below the signed 32-bit limit.
The scalar convolution retains its 256-term blocks for unsigned inputs.
Direct M3 and M4 tests cover every group count from 0 to 127, extremes,
unaligned basis bytes, register preservation and output guards.

| Degree | Work saved | Static with guard | RAM without IRQ | RAM with SysTick | Modeled RAM |
|---|---:|---:|---:|---:|---:|
| 512 | 1.35% | 7,008 | 8,632 | 8,664 | 12,223 |
| 1024 | 2.35% | 13,760 | 15,384 | 15,416 | 18,981 |

The stack pointer reached 1,624 bytes without interrupts, four beyond
the fill watermark. With SysTick the peak fell from 1,848 to 1,656.
The model retains all previous reserves. The read-only keys are 8,192
and 16,384 bytes. Both degrees keep 64 proposals per scalar and run
their full three or four signing attempts. The QEMU matrix exercises
first and second acceptance with two fill patterns and interrupts off
and on. Guest instruction counts do not establish physical card timing,
whole-device RAM consumption or side-channel resistance.

#### Twenty Cortex-M3 trials after 8377a35

Trial 0 is the previous build. Each parent identifies the starting
build for a trial. Counts are estimated guest instructions on QEMU
11.1.4 AN385 with the primary fixture and SysTick off. The stack
column shows the fill watermark in bytes for both degrees. All 40
signatures reproduced the previous bytes and passed the independent
Python verifier and wrong-message controls.

| Trial | Parent | Change | 512 | 1024 | Stack touched |
|---:|---:|---|---:|---:|---:|
| 0 | | 8377a35 | 373,497,590 | 1,144,095,885 | 2,036 |
| 1 | 0 | Cache ratios through width 32 | 373,793,705 | 1,144,886,030 | 1,908 |
| 2 | 0 | Cache ratios through width 16 | 374,333,320 | 1,146,325,260 | 1,844 |
| 3 | 0 | 32 and 8 checkpoints | 378,105,035 | 1,170,752,230 | 1,788 |
| 4 | 0 | 32 and 4 checkpoints | 378,982,835 | 1,173,093,060 | 1,772 |
| 5 | 0 | 16 and 4 checkpoints | 387,129,680 | 1,221,057,480 | 1,636 |
| 6 | 2 | Two updates per span loop | 373,171,320 | 1,140,080,890 | 1,844 |
| 7 | 2 | Four updates per span loop | 372,590,315 | 1,136,958,700 | 1,844 |
| 8 | 2 | Eight updates per span loop | 372,309,015 | 1,135,422,155 | 1,844 |
| 9 | 8 | Eight terms per dot loop | 372,997,860 | 1,139,094,410 | 1,844 |
| 10 | 8 | Sixteen terms per dot loop | 372,785,040 | 1,137,872,535 | 1,844 |
| 11 | 8 | Six Keccak rounds per loop | 372,204,915 | 1,135,144,570 | 1,844 |
| 12 | 8 | Eight Keccak rounds per loop | 372,152,865 | 1,135,005,780 | 1,844 |
| 13 | 8 | Fuse SHAKE length and empty check | 372,236,730 | 1,135,229,400 | 1,844 |
| 14 | 13 | Convert SHAKE lanes in groups of four | 372,066,145 | 1,134,774,480 | 1,844 |
| 15 | 13 | Single rate SHAKE fast path | 371,716,290 | 1,133,841,575 | 1,844 |
| 16 | 15 | Single term Thumb dot | 370,211,610 | 1,126,158,795 | 1,844 |
| 17 | 15 | Paired Thumb dot | 369,043,465 | 1,119,898,035 | 1,844 |
| 18 | 15 | Four term Thumb dot | 368,663,280 | 1,117,835,665 | 1,844 |
| 19 | 18 | Cache ratios through width 8 | 369,631,505 | 1,120,418,025 | 1,812 |
| 20 | 19 | Eight-term dot and four-lane SHAKE with short cache | 369,248,160 | 1,118,871,520 | 1,812 |

Trial 20 combines the smaller cache in trial 19 with eight terms per
dot loop and four-lane SHAKE extraction from trial 14. It saves 32 bytes
of stack fill against the fastest 1024 trial (18) at a cost of 0.09%
more instructions. Trial 5 touched fewer stack bytes but raised 1024
work by 6.7% over baseline. The selected configuration keeps the outer
and inner checkpoints at widths 64 and 8. It retains one ratio at width
4 and two at width 8. Wider nodes recompute their factors on return.
The 28-byte cache plus 12 bytes of allowance costs 40 bytes in the RAM
model. The fixed budget test now derives this cost from the cache count.

The Keccak permutation still runs 24 rounds in groups of four. The
larger permutation loops in trials 11 and 12 delivered little benefit
for the extra code. The selected SHAKE path handles requests within
one rate block directly and converts up to four lanes per transfer.
On M3 at 1024, next_bytes and squeeze together fell from 51,697,268
to 49,546,120 instruction slots. The permutation stayed at 472,031,592.
The largest gains came from the reversed dot product and eight updates
per streamed target loop. Entry into the unrolled span depends only on
public length. Each store retains the previous rounding and overflow
checks. The direct arithmetic tests cover all eight remainders, partial
writes before overflow and 84 exact reversed products per core.

| Degree | Estimated work saved | Static with guard | RAM without IRQ | RAM with SysTick | Modeled RAM |
|---|---:|---:|---:|---:|---:|
| 512 | 1.14% | 7,008 | 8,824 | 8,856 | 12,223 |
| 1024 | 2.20% | 13,760 | 15,576 | 15,608 | 18,981 |

The stack pointer reached 1,816 bytes in the divider and 1,804 in
Keccak on the M3. Both QEMU and Unicorn confirmed the overall depth.
The fill missed four reserved bytes without interrupts. With SysTick
the peak fell from 2,072 to 1,848 bytes. The image grew by 1,280 bytes
to 70,533 excluding the read-only 8,192 or 16,384 byte key. The scalar
schedule still uses 64 proposals and signing completes three attempts
at 512 or four at 1024. The emulator does not measure physical card
latency, platform RAM use or resistance to side channels.

#### Ten stack and division trials after 5c47f9a

Each row builds on the previous trial. Counts are QEMU AN385 timer
estimates on the primary fixture without SysTick. The final column
measures bytes changed in the stack fill, which can miss reserved space.
Both degrees had the same watermark in each trial. All 20 signatures
matched the previous bytes and passed the independent verifier with
wrong-message controls.

| Trial | Change | 512 instructions | 1024 instructions | Stack touched |
|---:|---|---:|---:|---:|
| 0 | 5c47f9a | 374,519,860 | 1,147,362,005 | 2,776 |
| 1 | Pack both Q64 components | 374,508,905 | 1,147,333,320 | 2,408 |
| 2 | Separate component signs | 374,734,120 | 1,147,934,790 | 2,312 |
| 3 | Cache only the ratio | 375,277,320 | 1,149,480,880 | 2,056 |
| 4 | Pack 31 signs in one word | 375,287,315 | 1,149,507,580 | 2,040 |
| 5 | Fold parity into rounding | 375,190,545 | 1,149,102,080 | 2,040 |
| 6 | Use a 96-bit residual | 374,867,985 | 1,147,750,400 | 2,040 |
| 7 | Align Keccak round constants | 374,708,940 | 1,147,326,305 | 2,036 |
| 8 | Bound reads by available rate | 374,538,345 | 1,146,871,400 | 2,036 |
| 9 | Keep capacity lanes rotated | 373,497,590 | 1,144,095,885 | 2,036 |
| 10 | Halve inner checkpoint | 376,135,605 | 1,151,130,680 | 2,028 |

Trial 9 is the selected implementation. Trial 10 saved eight more bytes
of stack fill but increased work by 7,034,795 instructions at 1024.
The selected build reduced total work by 0.27% at 512 and 0.28% at
1024. Code size in the full matrix fell from 69,437 to 69,253 bytes,
excluding the 8 KiB or 16 KiB expanded key. The sampler still completes
64 proposals per scalar and three or four signing attempts.

The shared traversal previously stored 31 pairs of i128 components
(992 bytes). Trial 9 stored 31 low u64 words of signed Q64 ratios and
one u32 sign bitmap (252 bytes). Reconstructing the sign extension and
repeating the two root products reproduces the exact factors without
another division. The ratios and the sign word are zeroized on drop.
The planning model at that revision charged 264 bytes including frame overhead, retaining
the previous reserves and crediting only the 736-byte measured reduction.

The divider corrects a remainder below four times the denominator using
a low u64 and a high u32. After subtracting twice the divisor the high
word is in -2..3, so its sign selects the correction. The last comparison
adds the floor's parity to the residual to implement ties to even. On
each Arm profile the linked divider passed 65,665 independent integer
comparisons including 4,166 expected errors.

The Thumb-2 SHAKE256 stream keeps eight capacity lanes in the internal
orientation after padding. Only rate lanes are exposed to callers.
The constants occupy the last 192 bytes of a 256-byte aligned object.
Testing the low pointer byte after each four rounds removes the saved
end pointer. The M3 profile at 1024 counted 472,031,592 permutation
slots and 27,033,600 divider slots, previously 475,362,600 and 28,790,784.

Use 2,040 bytes for stack without interrupts. The fill showed 2,036
at Keccak, but the divider reserved four additional bytes visible in
both QEMU and Unicorn SP traces. With SysTick the peak fell from 2,808
to 2,072 bytes. The static allocations include the guard.

| Degree | Static | RAM without IRQ | Peak with IRQ | Margin below 20,000 |
|---|---:|---:|---:|---:|
| 512 | 7,008 | 9,048 | 9,080 | 10,920 |
| 1024 | 13,760 | 15,800 | 15,832 | 4,168 |

The raw runner uses the fill and IRQ depth, so its no-IRQ RAM reading
is four bytes low on this build. Use the larger SP-based totals above.
These public-fixture measurements exclude the actual card runtime.

#### Ten Keccak and Gaussian trials after 0bd3b93

The parent column names the trial used as the starting point. Trial 0
is the previous build. Each run signed the same primary fixture on QEMU
11.1.4 AN385 with SysTick off. The two instruction columns are timer
estimates. Stack is the observed peak in bytes for either degree.
All 20 trial signatures matched the baseline and passed independent
verification with wrong-message controls.

| Trial | Parent | Change | 512 | 1024 | Stack | Decision |
|---:|---:|---|---:|---:|---:|---|
| 0 | | 0bd3b93 | 385,011,835 | 1,175,340,370 | 2,800 | Baseline |
| 1 | 0 | Separate mixed SHAKE reads | 384,864,370 | 1,174,947,140 | 2,784 | Keep |
| 2 | 1 | Group whole lanes by rate | 383,985,390 | 1,172,603,190 | 2,808 | Keep |
| 3 | 2 | Separate Rust conversion | 384,699,560 | 1,174,507,620 | 2,784 | Drop |
| 4 | 2 | Move Rust product out of line | 384,627,435 | 1,174,315,320 | 2,816 | Drop |
| 5 | 2 | Thumb-2 rounded product | 378,394,350 | 1,157,693,750 | 2,792 | Keep |
| 6 | 5 | Center fractional input | 379,577,070 | 1,160,847,670 | 2,800 | Drop |
| 7 | 5 | Four Keccak rounds per loop | 377,925,900 | 1,156,444,620 | 2,792 | Keep |
| 8 | 7 | Thumb-2 lane conversion | 375,482,675 | 1,149,929,500 | 2,776 | Keep |
| 9 | 8 | Convert lanes in pairs | 374,913,075 | 1,148,410,580 | 2,776 | Keep |
| 10 | 9 | Fold two Gaussian masks into shifts | 374,519,860 | 1,147,362,005 | 2,776 | Keep |

Trial 3 recovered stack at the cost of work. Trial 8 superseded it.
Trials 4 and 6 increased both work and stack relative to their parents.
The selected build lowers estimated work 2.73% at 512 and 2.38% at 1024.
The fresh matrix build grew from 67,189 to 69,437 bytes excluding the
read-only 8 KiB and 16 KiB keys. Four rounds per loop still execute all
24 Keccak rounds. No random bytes, cutoffs or proposals are skipped.
The schedule remains three attempts at 512 and four at 1024.

At 1024 the M3 profile counted 475,362,600 Keccak slots, 52,021,100
for SHAKE extraction including the new lane kernel, and 216,465,408
for Gaussian drawing including multiplication, cutoff scan and Horner
evaluation. The new product retains both discarded words for exact
ties-to-even rounding. The direct M3 and M4 tests compare it with Python
integers on 4,292 inputs per target and test extraction for 0..17 lanes
with output guards. Emulator instruction counts alone cannot establish
physical timing or side-channel resistance.

M3 stack fell 24 bytes to 2,776 without interrupts and 2,808 with
SysTick. Independent block-entry SP sampling agreed. Static costs
including guards stayed at 7,008 and 13,760 bytes, giving interrupt
peaks of 9,816 and 16,568 bytes. The bare-metal M4 profile fell from
2,808 to 2,776 bytes. Keep the previous conservative allowances above
pending measurements with the card runtime. At 1024 the Keccak and
fixed_quotient paths now reach the same M3 peak, so further stack
savings require addressing both paths or a shared caller.

#### Keccak and Gaussian sampling after abb0b3a

QEMU 11.1.4 AN385, primary fixture, SysTick off. Changes accumulate down
the table. Each pair passed independent verification with wrong-message
controls and matched the previous Q64 signature bytes.

| Change | 512 instructions | 1024 instructions | 1024 saved per step |
|---|---:|---:|---:|
| abb0b3a | 391,458,740 | 1,192,531,635 | |
| Store the five theta masks together | 388,960,340 | 1,185,869,620 | 6,662,015 |
| Reuse live masks for the first row | 388,335,740 | 1,184,204,115 | 1,665,505 |
| Share cutoff loads and initialize counts from borrows | 387,745,915 | 1,182,631,250 | 1,572,865 |
| Compute the provisional remainder modulo 2^64 | 386,569,340 | 1,179,493,715 | 3,137,535 |
| Use the 32-bit bound on the squared proposal base | 385,011,835 | 1,175,340,370 | 4,153,345 |

The estimated work fell 1.65% and 1.44% respectively. At 1024 the
Unicorn M3 profile attributed 476,611,728 slots to Keccak and 232,423,424
to Gaussian draws, cutoff scans and Horner evaluation. The scan checks
all 18 cutoffs. The schedule remains 64 proposals per scalar and three
or four signing attempts. These are public-fixture engineering results.
Instruction counts cannot establish device latency or side-channel safety.

The 24-bit truncated input to range reduction determines the initial
quotient. A separate host check compared both ends of all 2^24 input
intervals with exact division and remainder. The unit test also checks
every exact quotient transition within the 72-bit domain.

The 67,189-byte image excludes the 8,192 or 16,384 byte read-only key.
Both stack fills and independent block-entry SP sampling measured 2,800
bytes without SysTick and 2,832 with it. Including static storage, guard
and interrupt frame, peak QEMU RAM was 9,840 and 16,592 bytes. M3 stack
grew 8 bytes and M4 stack grew 16 bytes in the bare-metal profiles.
The model at that revision charged both degrees the larger increase, leaving 59
bytes at 1024 before additional platform costs.

#### Five signing optimizations after 790270d

Each row includes all preceding changes. Counts are estimated instructions
for the primary fixture with SysTick off on QEMU 11.1.4 AN385. Each pair
of signatures matched the Q64 replay byte for byte and passed the
independent Python verifier and wrong-message checks.

| Change | FN-DSA-512 | FN-DSA-1024 | 1024 saved in this step |
|---|---:|---:|---:|
| 790270d | 397,911,170 | 1,211,310,540 | |
| Transfer five lanes together at Keccak entry and exit | 396,505,820 | 1,207,563,155 | 3,747,385 |
| Write whole SHAKE lanes as two aligned words | 396,112,590 | 1,206,514,560 | 1,048,595 |
| Group loads of Gaussian cutoffs | 393,556,685 | 1,199,698,820 | 6,815,740 |
| Process four terms per streamed dot product iteration | 393,031,605 | 1,196,725,940 | 2,972,880 |
| Load three Horner coefficients together | 391,458,740 | 1,192,531,635 | 4,194,305 |

The total reductions were 1.62% and 1.55%. Unicorn M3 attributed
484,939,248 instruction slots (40.7%) of the final 1024 run to Keccak
and 241,287,168 (20.2%) to Gaussian drawing, cutoff comparisons and
thresholds. The sampler still checks all 18 cutoffs for each of 64
proposals. The extra saved registers in the scan and Horner routines
fit below the existing peak. Both degrees still use the full schedule
of three or four signing attempts.

The final image used 67,269 bytes excluding the read-only 8,192 or
16,384 byte key. The stack watermark was 2,792 bytes without SysTick
and 2,824 with it. Block-entry SP sampling agreed. Peak RAM including
interrupts and guard was 9,832 and 16,584 bytes respectively. The
planning model at this revision used 19,925 bytes at 1024.
Multi-register loads can cost several cycles on hardware. These counts
alone cannot predict latency on the SLC38IMA800A8.

#### Thumb-2 Gaussian and streamed target profile

QEMU 11.1.4 on AN385, primary public fixture, compared with `8b71c40`.
The timer estimates below exclude SysTick. Peak RAM includes SysTick,
the alignment padding, report and MPU guard. These are emulator work
counts. The actual SLC38IMA800A8 signing time remains unknown.

| Degree | Instructions before | Instructions after | Reduction | Peak RAM | Margin below 20,000 |
|---|---:|---:|---:|---:|---:|
| 512 | 423,430,335 | 397,911,170 | 6.03% | 9,832 | 10,168 |
| 1024 | 1,306,624,540 | 1,211,310,540 | 7.29% | 16,584 | 3,416 |

The stack fell from 2,800 to 2,792 bytes without interrupts and from
2,832 to 2,824 with interrupts on both degrees. Separate QEMU block-entry
SP measurements agreed. Static costs stayed at 7,008 and 13,760 bytes.
The test image grew from 65,519 to 67,301 bytes excluding the key.
At this revision the conservative model at 1024
left only 75 bytes. The 8 KiB and 16 KiB keys remain in place.
Each scalar still uses 64 proposals, and the signer completes three
attempts at 512 and four at 1024.

The linked Unicorn M3 profiles show the following exclusive instruction
slots. The Gaussian sum includes the draw, cutoff scan and threshold
helpers, accounting for inlining. The span sum includes its wrapper.

| Component | 512 before → after | 1024 before → after |
|---|---:|---:|
| Gaussian sampling | 109,949,952 → 94,611,456 | 293,199,872 → 252,297,216 |
| Streamed target update | 33,945,525 → 23,764,854 | 180,699,036 → 126,287,688 |
| Keccak permutation | 183,268,050 unchanged | 488,686,632 unchanged |
| SHAKE extraction | 23,940,768 unchanged | 63,840,912 unchanged |

The optimized paths require little-endian bare-metal M-class Thumb-2.
The cutoff scan accumulates borrows across all 18 comparisons. The
Horner kernel propagates both cross-product carries before adding the
high product. It also handles a scale of exactly one, saturation at zero
and shifts through 63. The aligned target loop loads six factor words
together and uses the parity of the floor to set the increment at ties.
It checks signed overflow before each store. Halfword-only alignment
uses the portable update.

In addition to the QEMU matrix, `sh tools/thumb_bench.sh` directly
calls all three routines on M3 and M4. It checks callee-saved registers,
all cutoff boundaries, all shift counts, saturation, rounding ties and
overflow against Python integer calculations. All 16 QEMU outputs
matched the baseline and passed independent verification with wrong-message
controls. All three host profiles reproduced the same 517 vectors.
These public tests cannot establish constant-time behavior or physical
side-channel resistance.

#### Previous cached factors and four-coefficient reconstruction (8b71c40)

The fixed-point signer uses the same 8,192 and 16,384 byte expanded keys
and runs three and four full attempts respectively. Each scalar still
consumes 64 proposals. The following estimates use the primary public
fixture on QEMU 11.1.4 with SysTick off. The middle build isolates
reconstruction by using the original tree walk.

| Degree | Instructions at `0b51244` | Reconstruction only | Both changes | Reduction |
|---|---:|---:|---:|---:|
| 512 | 429,580,110 | 426,573,150 | 423,430,335 | 1.43% |
| 1024 | 1,329,630,640 | 1,315,009,455 | 1,306,624,540 | 1.73% |

For 1024, reconstruction saved 14.62 million instructions and caching
saved another 8.38 million. The linked test image grew from 62,575 to
65,519 bytes of code and read-only data excluding the key. The timer
counts virtual instructions. Flash and CPU behavior on the actual part
may change the tradeoff.

- Each right descent needs the same complex factors again when the
  sampled right child returns. The iterative traversal keeps one slot
  per active width from 4 through 64. The slots contain 1, 2, 4, 8 and
  16 pairs of signed Q64 values. Larger nodes regenerate their factors.
  The 992-byte cache stays on the stack and is zeroized on drop.
- Reconstruction computes four adjacent coefficients together.
  Four samples and seven basis coefficients supply sixteen products.
  Two contiguous spans cover the positive and negative contributions.
  The three samples crossing the sign boundary are handled separately.
  Widening every 256 terms bounds each signed subtotal by 2^30. The
  scalar convolution remains an oracle, including at the signed limits.

| Degree | Static including guard | Stack off / on | Peak RAM with SysTick | Below 20,000 |
|---|---:|---:|---:|---:|
| 512 | 7,008 | 2,800 / 2,832 | 9,840 | 10,160 |
| 1024 | 13,760 | 2,800 / 2,832 | 16,592 | 3,408 |

Both stack fill patterns and a separate QEMU block-entry SP trace
confirmed the 1,000-byte increase. The measured totals already include
the cache, the 32-byte guard and the test interrupt frame. The planning
model at this revision retained a larger stack allowance. Its 1024 margin was
75 bytes before any further platform costs. These measurements exclude
the Infineon runtime, nested handlers and transport buffers.

All 16 runs reproduced the previous signature bytes, including natural
first rejection and second acceptance. The independent Python verifier
checked each signature and its wrong-message control. Each of three
host profiles passed 39 tests and reproduced all 517 previous vectors.

#### Previous QEMU results with the signer from 13c1b39

| Degree | Key bytes in read-only memory | Estimated instructions, SysTick off | Estimated instructions, SysTick on | Interrupts | Peak RAM with SysTick |
|---|---:|---:|---:|---:|---:|
| 512 | 8,192 | 429,580,110 | 429,621,340 | 3,436 | 8,840 B |
| 1024 | 16,384 | 1,329,630,640 | 1,329,758,295 | 10,638 | 15,592 B |

These figures use the fixture that succeeds on the first attempt, with
three or four full attempts respectively and 64 proposals per scalar.
The timer brackets the signing call including workspace wiping.
It excludes reset, fixture preparation and UART output. With
[QEMU instruction counting](https://www.qemu.org/docs/master/devel/tcg-icount.html)
at shift 3, each instruction advances virtual time by 8 ns. The [AN385
APB timer](https://github.com/qemu/qemu/blob/master/hw/arm/mps2.c)
runs at 25 MHz, giving five instructions per tick, with endpoint
quantization. SysTick fires every 25,000 ticks when enabled.
`host_seconds` includes emulator startup and shutdown. Neither metric
predicts physical signing time or establishes constant-time execution.

| RAM accounting in bytes | 512 | 1024 |
|---|---:|---:|
| Workspace | 6,144 | 12,288 |
| Signature | 666 | 1,280 |
| Message representative and seed | 104 | 104 |
| Report, alignment and 32-byte guard | 94 | 88 |
| **Static total charged** | **7,008** | **13,760** |
| Stack without SysTick | 1,800 | 1,800 |
| Stack including SysTick | 1,832 | 1,832 |
| **Static + stack with SysTick** | **8,840** | **15,592** |
| **Remaining below 20,000** | **11,160** | **4,408** |

The runner checks every loadable ELF segment, including zero-initialized
RAM. A null allocator prevents heap use. The linker reserves at least
4,096 bytes of stack space. The table charges the deepest observed use
of that space. Keep the separate conservative estimates above when
planning integration. Any additional handlers, application state and communication buffers
must also fit the system budget.

#### Runtime checks

- The reset vector starts with SP at `0x20004e20`. The MPU allows
  20,000 bytes at `0x20000000` minus the guard, read-only code below
  `0x000c0000`, a read-only 32 KiB input window there, and two peripheral
  windows. The core's private peripheral bus provides SysTick and MPU
  control. The runner requires faults at the exact expected addresses for
  writes to the key, the first byte beyond RAM and the stack guard.
- The guest fills unused stack with 0xa5 or 0x5a before signing, checks
  SP restoration and checks that the entire workspace was cleared. It
  reports the deepest changed byte and the maximum exception entry depth
  over UART. The larger measurement determines reported RAM. Separate
  block-entry SP sampling on the two ordinary images agreed with all four
  stack measurements. These checks can still miss a transient peak.
- Each degree uses both fill patterns, with and without interrupts, for
  two seeds. The second seed selects the second attempt after a natural
  first rejection. All 16 signatures matched host Q64 replay and the
  independently derived nonce for the expected attempt. The independent
  Python verifier accepted each signature and rejected its wrong-message
  control.

### Previous scheduled signing on Cortex-M3 and Cortex-M4 (13c1b39)

Compared with `5e3ecad`, the complete fixed-point signer used
**8.07–8.95% fewer Thumb instruction slots**. Both degrees ran 64
proposals per scalar and all three or four attempts on the same public
fixtures. The expanded keys are unchanged at 8,192 and 16,384 bytes.

| Emulated core / degree | Slots at `5e3ecad` | Slots after | Reduction | Stack bytes before → after | 12n + signature + observed stack |
|---|---:|---:|---:|---:|---:|
| M3 / 512 | 471,820,310 | 429,580,108 | 8.95% | 2,128 → 1,800 | 8,610 |
| M3 / 1024 | 1,447,920,787 | 1,329,630,638 | 8.17% | 2,128 → 1,800 | 15,368 |
| M4 / 512 | 466,787,303 | 425,412,604 | 8.86% | 2,128 → 1,808 | 8,618 |
| M4 / 1024 | 1,433,661,127 | 1,318,018,998 | 8.07% | 2,128 → 1,808 | 15,376 |

Run `sh tools/thumb_bench.sh` from this crate. Unicorn counts translated
instruction slots including predicated slots. Multi-register loads count
as one slot. Hardware cycles and latency depend on the CPU, flash and
memory system. The linked benchmark text shrank from 63,051 to 61,979
bytes on M3 and from 62,455 to 61,443 bytes on M4.

The runner samples SP at translated block entries and checks the deepest
byte changed in the stack fill pattern. It charges the larger value in
its live-buffer check. The two measurements agreed for all eight runs
including the first-rejection cases. Either can miss a transient peak.
Keep the allowances in the budget above, including the historical SHAKE
allowance. **12,167 and 18,925 bytes** assume that the key can be read
in place. The 1,075 bytes remaining at 1024 must cover any additional
platform use within 20,000 bytes. These runs exclude interrupts, USB and
other firmware. Physical stack measurements are still needed.

#### In-place Keccak and fixed-point arithmetic

Each Thumb-2 permutation used 7,042 slots, down from 7,811 (9.85%).
At 26,025 and 69,396 permutations per signature, this saves 20.01 and
53.37 million slots. Keccak alone still takes 37–43% of signing work.
The streamed target span update costs another 180.70 million at 1024.

Pi maps (x,y) to (y,2x+3y) modulo five. Each chi row reads all five
input lanes before storing its results. Put output (u,v) in slot
T(u,v) = (2u+v,2u+3v). Since (2,3)T = (0,1), the five stores reuse
exactly the five slots just read. T² is the identity, so the second
round restores ordinary order. The routine loads the five theta masks
together and applies iota before storing lane zero. Its frame fell from
288 to 80 bytes, including 40 bytes of masks cleared on return. The
only conditional branch in each linked permutation repeats the round
pair twelve times.

The experimental `SHAKE256_PRNG32` now names a direct stream with the
same PRNG interface. It saves the 136-byte staging buffer. A pair of
32-bit shuffles joins each interleaved lane. The ordinary buffered
PRNG and floating-point signer are unchanged.

Regenerated diagonals reduce the first pair directly. Checkpoints limit
pending means to four for the cached traversal, down from ten. The
uncached traversal needs nine. For complex products by roots or
regenerated factors, each multiplier component has magnitude below one.
Splitting the multiplicand into its signed floor and unsigned low word
leaves just one product with a rounding remainder. Its tie decision uses
the parity of the full result. The complex sum and difference retain
overflow checks. Stored factors still use the full multiply.

The scheduled Gaussian squared distance is at most 361. Its Q64 integer
part fits in a u32. The provisional exponential remainder is below
twice ln(2), so bit 64 and one low-word comparison determine the single
correction. Neither change reduces the number of draws.

| Exclusive slots, millions | 512 before → after | 1024 before → after |
|---|---:|---:|
| Keccak permutation only, either core | 203.28 → 183.27 | 542.05 → 488.69 |
| Gaussian draw, proposal and threshold, M3 | 115.88 → 109.95 | 309.02 → 293.20 |
| Gaussian draw, proposal and threshold, M4 | 112.39 → 107.39 | 299.70 → 286.37 |
| Complex multiply, M3 | 21.61 → 12.17 | 64.83 → 36.50 |
| Complex multiply, M4 | 20.62 → 12.02 | 61.85 → 36.05 |

#### Verification and host reference

Each host release profile (`small_context`, `div_emu,sqrt_emu` and
`float_emu`) passed 38 tests and reproduced all 517 rows from
`5e3ecad`. The independent Python verifier accepted every signature
and rejected every wrong-message control. The fixed arithmetic tests
include boundary cases, 16,384 complex products against wide arithmetic
and cached tree traversal against the uncached division oracle.

On each emulated core, 32 full Keccak states matched a separate
64-bit implementation across all 25 lanes. SHAKE256 matched Python
hashlib for 12 message lengths and three output blocks. Checks cover
callee-saved registers, stack restoration, scratch clearing and guard
bytes. Host tests compare mixed reads and clones at every byte offset
from 0 through 136 against the buffered stream.

The four Arm signatures matched the baseline. For four further runs
replace the 40-byte seed at offset 16n + 64 in each fixture with the
little-endian u32 7819 (512) or 306 (1024) and 36 zeros. The first
attempt rejects and the second succeeds. These signatures matched Q64
replay and the baseline. All eight passed independent verification
including wrong-message controls. Slot totals varied slightly by seed
despite the fixed attempt count. This is experimental code without a
constant-time guarantee.

For context, two Arm64 Mac runs per revision in baseline / revised /
revised / baseline order gave these median ranges in microseconds
(27 prepared signatures per run). This host uses portable Keccak and
the wide sampler. Native binary64 stops at the first successful attempt.

| Host signer | 512 | 1024 |
|---|---:|---:|
| Scheduled at `5e3ecad` | 13,686–13,775 | 43,478–43,831 |
| Scheduled after | 12,913–13,080 | 41,065–41,650 |
| Native binary64 after | 147–150 | 290–294 |

### Previous scheduled signing measurements (5e3ecad)

The complete fixed-point signer used **9.42–10.41% fewer Thumb instruction
slots** than `80e7a53`. Both degrees reached the same 2,128-byte stack
watermark. The measurements use the same public fixture per degree, 64
Gaussian proposals per scalar and all three (512) or four (1024) attempts.

| Emulated core / degree | Slots before | Slots after | Reduction | Stack bytes before → after | 12n + signature + observed stack |
|---|---:|---:|---:|---:|---:|
| M3 / 512 | 525,561,041 | 471,820,310 | 10.23% | 2,592 → 2,128 | 8,938 |
| M3 / 1024 | 1,598,566,703 | 1,447,920,787 | 9.42% | 2,648 → 2,128 | 15,696 |
| M4 / 512 | 521,051,720 | 466,787,303 | 10.41% | 2,592 → 2,128 | 8,938 |
| M4 / 1024 | 1,585,703,539 | 1,433,661,127 | 9.59% | 2,648 → 2,128 | 15,696 |

Run `sh tools/thumb_bench.sh` from this crate with the toolchain listed
below. Unicorn 2.1.4 counts instruction slots in translated blocks,
including predicated slots. Device cycles and latency depend on the
processor and memory system. The stack watermark uses the deepest
changed byte in an area filled with 0xa5. A separate local run sampled
SP at translated block entries and agreed with all eight watermarks.
Either method can miss a transient peak.

Keep the full signing RAM estimates of **12,167 and 18,925 bytes**.
These include the previous stack and input allowances. They assume
direct access to the 8,192- and 16,384-byte read-only keys including
the basis. At degree 1024, 1,075 bytes remain below 20,000 before
platform services, interrupts or USB. The benchmark ELF text size
increased by 392 bytes on M3 and 412 bytes on M4.

#### Profile and tradeoffs

| Component, millions of slots | 512 before → after | 1024 before → after |
|---|---:|---:|
| Interleaved Keccak including wrapper, either core | 228.21 → 203.44 | 608.53 → 542.47 |
| Gaussian draw, proposal and threshold, M3 | 142.29 → 115.88 | 379.44 → 309.02 |
| Gaussian draw, proposal and threshold, M4 | 139.32 → 112.39 | 371.52 → 299.70 |
| Streamed target, either core | 45.24 → 42.54 | 240.19 → 225.64 |

The Gaussian sum includes the cutoff scan even when the compiler
emits a separate function. The target includes the dot product and
both span updates. Shared division by q and SHAKE refill conversion
are in the full totals. Keccak remains the largest cost at 37–44%.
The span update alone costs about 181 million slots for 1024.

* **Keccak.** Represent lane j as a stored word rotated by a public
  angle s[j]. Propagate the angles along the pi cycle by adding the
  rho rotation modulo 64. The cycle closes with a 40-bit offset at
  lane 3, absorbed by chi. Thumb-2 shifted operands now align the
  inputs during theta and chi. Standalone rotations move to the
  permutation boundaries. The scratch frame stays at 288 bytes.
* **Gaussian sampling.** Compare the first seven 79-bit cutoffs with
  a low 64-bit borrow and a 15-bit high part on the compact path. The
  wide path retains its original full-width comparison. For a scaled
  probability p in [0, 2^63], adding p to its saturating predecessor
  computes max(2p − 1, 0) in u64. The Thumb-2 path masks the word
  choice and shifts by 0–31. The linked proposal and threshold helpers
  on both cores contain no conditional branches. Register shift counts,
  predicated instructions, table loads and compiler choices still need
  device timing and leakage tests.
* **Tree traversal.** A path with a leading one records right and left
  descents. While unwinding, each trailing zero completes one parent.
  The cached walk keeps the two checkpoints (32 and 4 bins) in one
  392-byte frame on both targets. It retains the original progress
  calls, visits the right subtree first and wipes the bins on exit.
* **Streamed target.** Read consecutive 64-bit filter words in pairs
  and traverse the corresponding signed bytes backwards. The exact
  dot product costs 24–25% fewer slots. Its frame grows from 32 to
  40 bytes outside the sampler call chain. The order of rounded
  updates to each target coefficient is unchanged.

#### Checks

The three host release profiles each passed 37 tests and reproduced
the same 517 rows as `80e7a53`. Each linked Arm signature also matched
the baseline byte for byte. The independent Python verifier accepted
every row and rejected every wrong-message control. Tests compare the
iterative and recursive outputs before the inverse transform, plus the
next 32 random bytes, for both root polarities and degrees. They also
cover all 64 shift counts, cutoff boundaries and rounding ties.
The direct Thumb-2 SHAKE256 checks against Python hashlib cover 12
message lengths, three output blocks, register preservation, guard
bytes, stack restoration and scratch clearing.

A second emulator run exercised the natural first-rejection fixtures
from `signature_vectors`. Replace the 40 bytes at offset `16n + 64` in
a copy of each fixture with the little-endian u32 7819 (512) or 306
(1024) followed by 36 zeros. On each core, the second signature
matched the Q64 replay and the baseline, passed independent verification
and failed the wrong-message check. The stack peak stayed at 2,128
bytes. Total slots differed slightly from the primary fixture despite
the same attempt count.

For context, the Arm64 Mac uses the portable permutation and eight
proposals per batch. Two runs per revision, in baseline / revised /
revised / baseline order, gave these median ranges in microseconds
(27 prepared signatures per run).

| Host signer | 512 | 1024 |
|---|---:|---:|
| Scheduled at `80e7a53` | 13,512–13,639 | 42,570–43,211 |
| Scheduled after | 13,292–13,358 | 42,542–43,638 |
| Native binary64 after | 146–148 | 287–295 |

The 1024 host ranges overlap. Binary64 stops at the first successful
attempt. These host timings provide a reference for the workload and
cannot predict latency on a microcontroller.

### Previous Keccak and streamed target measurements (80e7a53)

Compared with `3558cab`, the complete scheduled signer used 21.6–25.2%
fewer Thumb instruction slots on the same public fixture per degree.
Each run uses 64 proposals per scalar and all three or four attempts.
The read-only expanded keys remain 8,192 and 16,384 bytes. Keep the
full RAM allowances above, including the earlier 152-byte margin.

| Core / degree | M slots before → after | Reduction | Stack bytes before → after | Workspace + signature + stack |
|---|---:|---:|---:|---:|
| M3 / 512 | 670.23 → 525.56 | 21.58% | 2,908 → 2,592 | 9,402 |
| M3 / 1024 | 2,128.52 → 1,598.57 | 24.90% | 2,964 → 2,648 | 16,216 |
| M4 / 512 | 666.30 → 521.05 | 21.80% | 2,908 → 2,592 | 9,402 |
| M4 / 1024 | 2,118.78 → 1,585.70 | 25.16% | 2,964 → 2,648 | 16,216 |

Unicorn 2.1.4 counts translated Thumb instruction slots including
predicated slots. The stack watermark tracks the deepest changed byte
in an 0xa5-filled region and can miss untouched space or identical
writes. The last column counts the 12n workspace, output signature and
observed stack. The signing RAM model separately allows for inputs,
sampler state and a larger stack reserve. It leaves 1,075 bytes at
1024 before platform services, interrupts and USB. Physical latency,
stack use and side-channel behavior still require device measurements.

| Routine, M slots | 512 before → after | 1024 before → after |
|---|---:|---:|
| Interleaved permutation, either core | 313.99 → 228.21 | 837.26 → 608.53 |
| Streamed target, M3 | 99.22 → 45.24 | 528.29 → 240.19 |
| Streamed target, M4 | 99.80 → 45.24 | 531.42 → 240.19 |

The permutation includes its wrapper. The target includes the dot
product and both span updates. Shared division by q and SHAKE refill
conversion are in the full totals. The benchmark ELF text sizes from
`llvm-size` fell from 72,247 to 62,659 bytes on M3 and from 71,087 to
62,043 on M4.

#### Interleaved permutation

Only the experimental split SHAKE stream selects the assembly. The
compiler must report little-endian bare-metal Arm with both `mclass`
and `thumb2`. Other builds use portable Rust, including compilers
that omit these target features. The ordinary SHAKE and floating-point
signer paths are unchanged.

The Thumb-2 routine reads the 24 round constants directly. It visits
columns in steps of two to compute the five theta masks, then rotates
and mixes one row at a time. The ten even/odd words stay in registers
until all five chi outputs have been written. Alternating the source
and destination each round leaves the final state in the caller's
array. The assembly frame is 288 bytes including saved registers.
It clears its 200-byte temporary state and 40-byte mask area on return.
The old linked Rust permutation used a 568-byte frame.

#### Streamed target arithmetic

For a signed Q8.56 word L, write `L = 2^32 H + U + 2^31`, where H
is the signed high word and U is the unsigned low word minus `2^31`.
Both dot products with signed bytes fit i64 since their magnitudes
are at most `1024 × 128 × 2^31`. Restore the bias once per span and
combine in i128 before scaling and dividing by q.

For either sign of each filter factor X, store
`X = frac + 2^24 mid + 2^56 high`. The low part is unsigned and
the middle word signed. The two filter magnitudes are bounded by
`(2^80 + 2^63) × 2^8 / 12289 + 1 < 2^75` and `2^71`.
This leaves at most 20 magnitude bits in the high word. Each pair
of products with u16 and i16 inputs fits i64. Include the old low
word in the parity test, propagate the rounding carry and check the
final signed high word. Every output sees the original filter order,
nearest-even rounding and overflow checks. The linked target frame
fell from 224 bytes on M3 and 240 on M4 to 192 on both. Its new
32-byte dot and 64-byte span helpers run separately.

#### Verification

The direct coefficient oracle includes extreme signed inputs for both
degrees. The update oracle compares against the wide implementation at
ties, carries and overflow boundaries and on 65,536 pseudorandom cases.
Each of the three host release profiles passed 35 tests and reproduced
the same 517 rows as `3558cab`. The independent Python verifier checked
these rows and all four Arm signatures with wrong-message controls.

After collecting the profile, the harness calls the linked Thumb-2
routine directly on each core. It checks three SHAKE256 output blocks
against Python hashlib for 12 message lengths from 0 through 1024,
including rate boundaries. It also checks r4–r11, stack restoration,
guard bytes, scratch clearing and the round constants.

On the Arm64 Mac, 27 prepared signatures per degree gave the following
times in microseconds. The host uses the portable permutation and wider
Gaussian batches. Binary64 stops at the first successful attempt.

| Backend | 512 median / p95 | 1024 median / p95 |
|---|---:|---:|
| Scheduled fixed point | 13,322 / 13,498 | 41,978 / 42,472 |
| Native binary64 | 141 / 154 | 279 / 293 |
| Emulated binary64 | 1,611 / 1,649 | 3,510 / 3,583 |

Run `sh tools/thumb_bench.sh` from this crate with Rust 1.99.1,
nightly-2026-06-03 with rust-src, a C compiler, Python 3, unicorn==2.1.4
including its C headers, and pyelftools==0.33. The optional runner
uses Unicorn's Python binding
internals to install a native block counter, so keep the pinned version.
It prints a private temporary directory containing the generated test
fixtures, linked ELFs and one CSV per image and degree. Each CSV has
exclusive slots, percent of total, address, ELF symbol and maximum
sampled stack depth from the entry SP, including callers. Aliases at
the same address share one entry. It checks workspace clearing, matches every
signature against host vectors and runs the independent Python verifier.
Use only the deterministic test fixtures. No device is flashed.

### Previous division and reconstruction benchmark (3558cab)

The scheduled path still uses three complete attempts at 512 and four
at 1024, with 64 proposals per scalar. The read-only payloads remain
8,192 and 16,384 bytes. Retain all previous RAM allowances, including
the 152 bytes for SHAKE, even though the observed stack has fallen.

The table compares the linked signer at `48993a9` with `3558cab`.
Each cell uses the same prepared public fixture per degree in Unicorn
2.1.4. The counter sums Thumb instruction slots in translated blocks,
including predicated slots. Stack is the deepest observed write into
an 0xa5-filled region including the wrapper. It can miss untouched
space and matching bytes. The last column adds the 12n workspace and
signature to that watermark. The conservative budget above also
reserves room for inputs, sampler state and additional stack use.

| Core / degree | M slots before → after | Reduction | Stack bytes before → after | Buffers + stack after |
|---|---:|---:|---:|---:|
| M3 / 512 | 743.55 → 670.23 | 9.86% | 3,236 → 2,908 | 9,718 |
| M3 / 1024 | 2,447.79 → 2,128.52 | 13.04% | 3,316 → 2,964 | 16,532 |
| M4 / 512 | 740.13 → 666.30 | 9.97% | 3,236 → 2,908 | 9,718 |
| M4 / 1024 | 2,439.88 → 2,118.78 | 13.16% | 3,316 → 2,964 | 16,532 |

Exclusive slots in millions. Reconstruction includes its old inner
closure or the new i16 product loop. The u16 loop belongs to the first
target and is excluded from these rows.

| Routine | 512 before → after | 1024 before → after |
|---|---:|---:|
| Cached tree division, M3 | 59.78 → 8.51 | 233.01 → 33.15 |
| Cached tree division, M4 | 59.78 → 8.27 | 233.01 → 32.22 |
| Reconstruction, either core | 33.37 → 12.74 | 177.06 → 65.27 |

The recursive walk passes one target slice to the adjustment helper.
A u16 holds the path marker and at most nine branch bits. Leaves sample
in place with the full Q32.64 pivot. The first target finishes before
recursion starts. Arm frame sizes for the cached limb path fell from
80 to 56 bytes per walk, 96 to 72 per leaf, and 288 to 184 for the
sampling driver. The division frame grew from 48 to 56 bytes on M3
and stayed at 48 on M4. The full watermark fell by 328 or 352 bytes.

The convolutions split at the public wrap index. The first target
and reconstruction share a reversed dot product that
widens once per 256 terms. Even the absolute worst u16 by i8 block
is bounded by 256 × 65,535 × 128 = 2,147,450,880. All block sums fit
in i32. Halves and polynomials combine in i64. Tests cover signed
minima, unsigned maxima, cancellation, block tails and rejection when
a wrapped 32-bit sum would incorrectly pass a coefficient bound.

#### Exact cached tree division

Only the cached 128/64 quotient changed. The wide reference and the
floating-point signer are unchanged. Reject zero divisors and a high
numerator word at least as large as the divisor before normalizing.
Let `s = clz(den)`, `d = den << s`, `D = d / 2^64` and `e = 1 - 2DX`.
Here `1/2 ≤ D < 1` and X approximates `1/(2D)`.

1. The Q0.32 seed is at most one unit below `3/2 - D`, so
   `|e| ≤ 1/8`. Each update rounds `DX` upwards to T and truncates
   `2X(1 - T)` downwards. With B equal to the scale, truncation by
   `ρ < 1/B` gives `e' = e² + 4DX(T - DX) + 2Dρ`. The first three
   steps use the top divisor word and add two units to the truncated
   product. Thus `0 < T - DX ≤ 2/2^32` and `DX ≤ 9/16`, giving
   `0 < e' < e² + 7/2^32`. After three steps `e < 2^-23`.
2. One Q0.64 step with the full divisor has product error at most
   `2^-64` and leaves `e < 2^-45`. For the scaled integer `x = X·2^64`,
   `r = 2^127 - d·x = 2^127·e < 2^82`. The last update adds
   `floor(x·floor(r/2^32)/2^95)`. Both factors fit u64. Dropping
   the low 32 residual bits costs less than `2^-31` of one integer
   unit in x. Including final truncation gives
   `0 < e' < 2^-90 + 2(1 + 2^-31)/2^64 < 3/2^64`.
3. The high 128 bits of `num·x` shifted right by `63 - s` give
   `floor((num/den)·(1 - e'))`. Since the quotient is below `2^64`,
   the integer estimate is exact or at most three low. Masked trials
   of twice the divisor and then the divisor recover the exact floor
   and remainder. Round once to nearest, ties to even, checking overflow.

#### Validation and host timing

The host test adds 65,536 cases spanning all normalization shifts.
A separate check of the linked routines against Python integers passed
65,665 cases per core, including both error exits and rounding overflow.
The measured builds use CLZ, shifts, integer products and predicated
instructions. The only conditional jumps in the divider handle errors.
Instruction counts cannot establish constant time, hardware cycles or
latency on an Infineon device. The emulator excludes interrupts, USB and
platform services. Continue to use public fixtures only.

The three host release profiles each reproduced all 517 baseline rows.
The four emulated signatures also matched byte for byte. The independent
Python verifier accepted each signature and rejected the wrong message.
On the Arm64 Mac, 27 prepared signatures per degree gave these median
and p95 times in microseconds. The host uses wider Gaussian batches.
Binary64 stops on success and serves as a reference.

| Backend | 512 median / p95 | 1024 median / p95 |
|---|---:|---:|
| Scheduled at `48993a9` | 18,777 / 19,323 | 65,258 / 66,013 |
| Scheduled after | 13,869 / 14,350 | 44,115 / 48,572 |
| Native binary64 | 147 / 162 | 289 / 320 |
| Emulated binary64 | 1,679 / 1,757 | 3,593 / 3,735 |

### Previous linked 32-bit Arm benchmark (48993a9)

Using the same runner and prepared inputs, the table below compares `460be59` with `48993a9`.

| Core / degree | M slots before | M slots after | Reduction | Stack bytes before → after | Buffers + stack after |
|---|---:|---:|---:|---:|---:|
| M3 / 512 | 846.99 | 743.55 | 12.21% | 3,084 → 3,236 | 10,046 |
| M3 / 1024 | 2,770.81 | 2,447.79 | 11.66% | 3,164 → 3,316 | 16,884 |
| M4 / 512 | 841.42 | 740.13 | 12.04% | 3,092 → 3,236 | 10,046 |
| M4 / 1024 | 2,751.41 | 2,439.88 | 11.32% | 3,172 → 3,316 | 16,884 |

#### Function profile

Exclusive M3 slots in millions. Inlined work is attributed to its caller.
The two permutation implementations run different work at their boundaries.
The new column below counts the interleaved permutation only. Output
conversion and ordinary hash-to-point SHAKE are included in the full totals.

| Routine | 512 before → after | 1024 before → after |
|---|---:|---:|
| Keccak permutation | 421.98 → 313.99 | 1,125.15 → 837.26 |
| Streamed polynomial target | 116.80 → 99.22 | 622.38 → 528.29 |
| Gaussian draw and evaluation | 139.93 → 142.29 | 373.14 → 379.44 |
| Fixed division | 59.78 → 59.78 | 233.01 → 233.01 |
| Reconstruction inner loop | 33.23 → 33.23 | 176.68 → 176.68 |

The permutation separates even and odd bits once after absorbing the seed.
A rotation of a lane becomes two 32-bit rotations and an optional swap
determined by the public rotation distance. The state stays interleaved
between refills. Unit tests cover all single-bit rotations, 128 differential
permutations and mixed byte reads spanning rate boundaries.

The target convolution now walks two contiguous ranges per filter tap.
Their signs switch at the public wrap point, preserving each coefficient's
rounding order. A direct wrapped-index oracle checks both degrees.
Keccak and the streamed target remain the largest costs. A different
restoring division increased instruction counts and was discarded.

The emulator places the expanded key and 104 prepared input bytes
in read-only memory. The budget above conservatively includes input
and sampler allowances. No operating system, interrupts or USB stack
run in this harness. Validate on the physical target before deployment.

### Previous host reference (460be59)

Arm64 Mac release build, median / p95 in microseconds across 27 prepared
signatures. Floating point stops on success. The wider scheduled host
path runs all attempts and differs from the Thumb implementation.

| Backend | 512 | 1024 |
|---|---:|---:|
| Native binary64 | 141 / 164 | 290 / 321 |
| Emulated binary64 | 1,596 / 1,718 | 3,445 / 3,635 |
| Scheduled fixed point | 17,894 / 18,209 | 62,574 / 63,993 |

### Previous prepared signing benchmark (b6b0b24)

Arm64 macOS host with Rust 1.99.1, release, default small_context.
Microseconds, median / nearest-rank p95. Three keys per degree with one
warm-up and nine measured signatures per key and backend, 27 samples per
cell. Order rotates. Timings include nonce generation, sampling, retries,
reconstruction and encoding from a prepared seed and message representative.
Preparation and allocation are excluded. Scheduled signing includes all
attempts and workspace wiping. The emulated row uses float_emu. Other
rows use the native build. Host results do not predict SC300 latency.

| Backend | 512 | 1024 |
|---|---:|---:|
| Native binary64 | 141 / 168 | 287 / 349 |
| Emulated binary64 | 1,597 / 1,697 | 3,452 / 3,589 |
| Q64.64 | 2,767 / 2,874 | 6,547 / 6,847 |
| Q32.64 | 2,800 / 2,917 | 6,621 / 7,098 |
| Compact | 1,533 / 1,628 | 4,887 / 5,015 |
| Compact with reuse | 1,514 / 1,630 | 4,837 / 5,048 |
| Regenerated tree | 6,460 / 6,726 | 21,985 / 22,755 |
| Streamed filter | 6,775 / 6,943 | 22,836 / 23,605 |
| Cached streamed filter | 3,371 / 3,472 | 10,327 / 10,658 |
| Scheduled baseline (e970880, rerun) | 18,846 / 19,596 | 66,226 / 68,221 |
| Scheduled, eight proposals per batch | 18,306 / 18,726 | 63,928 / 64,684 |
| Scheduled, four per batch forced on Mac | 20,625 / 20,984 | 70,740 / 71,997 |

The native Mac scheduled median fell 2.9% and 3.5% respectively.
All scheduled rows use three or four complete attempts. Other backends
stop on success. These are separate runs subject to timing variation.
Forcing WIDE to false in a scratch build exercises the lower-stack
microcontroller algorithm on the same host. It was slower there.
Device timing is unknown.

The Gaussian benchmark times 27 groups of 2n scalar calls after one
warm-up group, including SHAKE draws and all 64 proposals. Values are
nanoseconds per scalar (median / p95 of group averages).

| Gaussian sampling | 512 | 1024 |
|---|---:|---:|
| Baseline e970880 | 2,906 / 3,004 | 2,873 / 2,970 |
| Eight per batch | 2,706 / 2,849 | 2,755 / 2,813 |
| Four per batch forced on Mac | 3,295 / 3,524 | 3,157 / 3,292 |

The streamed filter, first compact target and reconstruction split
negacyclic products at the public wrap index. At that revision
reconstruction multiplied widened i32 inputs and accumulated each
pair in i64. Tests compare direct convolution,
including rejection, and exercise exact packing capacity and one-bit
overflow. All 517 vectors retained the baseline bytes across all three
release profiles and the forced four-proposal build, including late selections.

### Gaussian distribution and retry budget

Run `python3 tools/gaussian_analysis.py` from this crate. The script reads
the Rust table and constants. It assumes independent uniform SHAKE bytes,
valid inverse widths and no arithmetic or key errors.

For magnitude j, the mass for each of -j and j+1 before rejection is
(T[j] - T[j+1])/2^80 with endpoint cutoffs 2^79 and zero. Multiply by
the exact integer threshold divided by 2^64, then normalize. Selecting
the first success within 64 preserves this conditional scalar law since
each mass acquires the same geometric factor. Failure discards the whole
candidate. Conditioning on success across adaptive leaves and the final
signature checks can change the joint law.

| Scalar analysis | 512 | 1024 |
|---|---:|---:|
| Grid acceptance (rounded) | 0.5757454060 | 0.5849579175 |
| Largest grid total variation distance | 1.635e-16 | 1.642e-16 |
| Largest absolute mean error | 3.47e-16 | 3.17e-16 |
| Largest absolute variance error | 5.24e-16 | 5.56e-16 |
| Uniform acceptance lower bound (rounded down) | 0.56327 | 0.57278 |
| 64 misses for one scalar, upper bound | 9.41e-24 | 2.30e-24 |
| Any misses of all 64 in 2n scalars, upper bound | 9.64e-21 | 4.71e-21 |
| Same bound with only 32 draws | 3.15e-9 | 3.11e-9 |
| Hash-to-point underfill | 1.77e-113 | 4.75e-224 |

The 578-point grid per degree compares against a 75-digit discrete
Gaussian over -44 through 45 including ideal mass outside -18 through 19.
These discrepancies are sampled maxima. They do not bound all parameters
or account for errors in computing centers and widths from the compact key.

The uniform acceptance calculation covers the valid Q64 domain with
64 by 32 closed boxes. Rounded dss at the smallest inverse equals the
base exponent coefficient, so x cannot go negative by monotonicity.
Bound the square at the fraction endpoints and dss at the inverse
endpoints. Interval Horner evaluation encloses the polynomial, splitting
at ln(2) or using the entire remainder range for multiple crossings.
Sum the per-outcome lower masses, then take the smallest box sum p.
The union bound 2n(1-p)^64 uses the unrounded result and permits adaptive
centers. Point underfill is a separate binomial lower tail below n
successes out of 3n/2 with probability 61445/65536.

#### Whole-signature estimates

For planning only, model the 2n reconstructed coordinates as independent
centered discrete Gaussians at the degree's global sigma. Count magnitude
overflow above 840 on either half. Conditional on all magnitudes fitting,
convolve the n high-bit counts floor(abs(s2)/128) with 392 or 696 spare
bits after the nine mandatory bits per coefficient. The norm row uses
a continuous chi-square analogue separately because the events overlap.

| Model | 512 | 1024 |
|---|---:|---:|
| Magnitude overflow | 4.045e-4 | 1.227e-3 |
| Conditional packing overflow | 1.882e-7 | 9.472e-4 |
| Continuous norm tail proxy | 3.925e-6 | 1.393e-10 |
| One attempt, magnitude or packing | 4.047e-4 | 2.173e-3 |
| Two independent misses, same checks | 1.638e-7 | 4.721e-6 |
| Three independent misses | 6.627e-11 | 1.026e-8 |
| Four independent misses | 2.682e-14 | 2.228e-11 |

These powers assume the same fixed-key failure probability on fresh
counter streams. Lattice dependencies and key variation are unmodeled.
In particular, squaring the approximate 1/820 figure in src/lib.rs
would give 1.49e-6 for 1024 and misses the potential packing cost.
The scheduled path retains 64 proposals and uses three attempts at 512
and four at 1024. Under this model, the corresponding magnitude-or-packing
exhaustion estimates are 6.63e-11 and 2.23e-11 respectively.
Do not infer a production reliability or security guarantee.

Run the ignored release test `retry_frequency` with `--ignored --nocapture`.
On four deterministic keys and 256 inputs per key, the selected nonce
showed 1/1024 first rejections at 512 and 4/1024 at 1024. All recovered
on attempt two. Zero schedule exhaustions in 1024 trials only gives a one-sided
95% upper limit of about 0.00292 under an iid Bernoulli assumption.
The separate 517-row vector test preserves all 514 earlier encodings
and adds three forced late selections. The small_context, div_emu with
sqrt_emu and float_emu builds emitted identical rows.
The independent Python verifier accepted
every signature and rejected every wrong-message control.

### Side-channel assessment for public fixtures

**Keep this experimental.** Thumb-2, AArch64 and x86-64 use shifts
with data-dependent counts. Validate latency and leakage on each CPU before
considering protected use. On both Arm microcontroller targets the single-proposal threshold
helper showed no conditional loop branch in the inspected objects. The proposal
and batch loops likewise used fixed trip counts. The first build optimized the masked copy into a
skip on rejection. After making the mask opaque with core::hint::black_box,
both objects performed masked byte updates. This is a compiler-specific
observation. The [Rust documentation](https://doc.rust-lang.org/std/hint/fn.black_box.html)
provides no cryptographic guarantee for this barrier. Reinspect
the final linked firmware, especially after compiler or LTO changes.

The fixed schedule addresses proposal count, early byte comparisons,
hash rejection, norm rejection, compression and signature selection.
Conditional instructions, checked arithmetic, square root, error paths,
compiler transformations and operand-dependent power remain concerns.
The old comparison paths still have variable-time Gaussian and retry loops.
No physical timing, power, EM, fault or USB analysis was performed.

With the current three- and four-attempt limits, the Arm64 Mac screen
used eight warm-ups and 128 fixed-versus-varying pairs per degree.
After the in-place Keccak changes, the mean differences were +2.74 µs
(paired t = 0.117) for 512 and +16.00 µs (paired t = 0.328) for 1024.
Neither group had failures.
The host exercises the wide Gaussian path. This screen cannot assess
the leakage of the Thumb-2 implementation.

The historical two-attempt host screen used eight warm-ups then 128 pairs per degree. A fixed
fixture was paired with 16 cycling fixtures at the same addresses, in
pseudorandom order, with equal public seeds and mu within each pair.
Each observation timed the complete two-attempt scheduled signer.

| Degree | Fixed minus varying (µs) | Paired t | Fixed failures | Varying failures |
|---|---:|---:|---:|---:|
| 512 | -9.65 | -0.320 | 0 | 0 |
| 1024 | 17.64 | 0.359 | 0 | 0 |

This limited screen cannot establish constant time or exclude leakage.
It does not characterize rare exhaustion events or protected NVM access.

## Reproduction

Use a copy of the libraries directory outside the nightly root manifest
for stable Cargo, as the binary64 CI jobs do. Run from this crate.

```sh
python3 tools/fixed_roots.py --check
cargo +1.99.1 test --locked --release --lib --features experimental_fixed prepared_gaussian -- --ignored --nocapture --test-threads=1
cargo +1.99.1 test --locked --release --lib --features experimental_fixed scheduled_timing_screen -- --ignored --nocapture --test-threads=1
for features in experimental_fixed experimental_fixed,float_emu; do
    cargo +1.99.1 test --locked --release --lib --features "$features" prepared_signing -- --ignored --nocapture --test-threads=1
done
for profile in small_context div_emu,sqrt_emu float_emu; do
    vectors=$(mktemp)
    FN_DSA_FIXED_VECTORS="$vectors" cargo +stable test --locked --release --lib --features "$profile,experimental_fixed"
    python3 ../../opensk/tools/check_fndsa.py vectors < "$vectors"
done
cargo +nightly-2026-06-03 rustc -Zbuild-std=core,alloc --locked --release --lib \
    --target thumbv7em-none-eabi --features experimental_fixed,div_emu,sqrt_emu \
    -- -Zemit-stack-sizes --emit=obj
llvm-readobj --stack-sizes target/thumbv7em-none-eabi/release/deps/fn_dsa_sign-*.o
llvm-objdump -dr --demangle target/thumbv7em-none-eabi/release/deps/fn_dsa_sign-*.o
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

The signature test compares complete encodings against binary64 for
32 public keys per degree in release mode. Q32, Q64, compact, compact with reuse
and all three regenerated variants must match both sampled vectors,
the successful attempt counter and the next 32 stream bytes. Each also matches binary64 signature bytes. The scheduled path uses a separate
Q64 replay of its new stream with ordinary hash-to-point and compression.
The 517 rows include 64 standard fixtures with seven matching legacy
encodings and one scheduled encoding each. Two additional public seeds
exercise natural first rejection and second acceptance, one per degree.
A test-only callback rejects earlier candidates to exercise the third
slot for both degrees and the fourth for 1024. The callback cannot make
an invalid candidate valid. The test checks counter order and total
execution count, then compares each selected signature to Q64 replay.
The independent Python verifier checks every output against the original
message and a wrong message.

## Next steps

1. Establish intermediate bounds for the packed targets and i16 samples.
   Bound the joint failure probability beyond the independent model.
2. Reconcile rounding and key eligibility with the selected specification.
   Keep v1 expansion stable. A new acceptance procedure needs a distinct
   credential version. Do not silently reinterpret legacy keys.
3. Validate the sampler, retry behavior, numerical error and timing before
   integrating signing. Review constant-time code generation on each target.
   Repeat physical stack, heap and keepalive measurements on the DK.

Research background includes [fixed-point bounds](https://eprint.iacr.org/2026/1531),
[RAM-efficient Falcon](https://eprint.iacr.org/2026/1915) and the
[NIST discussion](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/7z-y5qp-W2Y/m/a11CmUsuBQAJ).
