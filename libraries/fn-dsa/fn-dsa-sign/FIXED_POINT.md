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
equal SysTick-off counts across eight integrated seeds per degree. The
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
