#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check linked signing code or verify public test vectors independently of Rust."""

import hashlib
import re
import sys


def assembly(lines, profile):
    labels = set()
    selected = False
    inline_calls = set()
    forbidden = r"\b(?:f(?:div|sqrt|madd|msub|nmadd|nmsub|mla|mls)\w*|v?(?:div|sqrt)(?:sd|pd)|v?fn?m(?:add|sub)\w*|__+aeabi_ddiv|__+divdf3|(?<!:)_?sqrt)\b"
    if profile == "emulated":
        forbidden += r"|\b(?:f(?:add|sub|mul|cvt|cmp|rint)\w*|v?(?:add|sub|mul)(?:sd|pd)|__+aeabi_d\w+|__+(?:add|sub|mul)df3)\b"
    for line in lines:
        label = re.match(r"^[0-9a-f]+ <(.+)>:", line)
        if label:
            name = label[1]
            selected = any(
                x in name for x in ("fn_dsa_sign", "FnDsaSecretKey", "fn_dsa_kgen")
            )
            if selected:
                labels.add(name)
        elif (
            selected
            and "sign_with_ctx" in name
            and re.search(r"\b(?:bl|callq?)\s", line)
            and any(term in line for term in ("ffsamp_fft", "compute_basis_inner"))
        ):
            inline_calls.update(
                term for term in ("ffsamp_fft", "compute_basis_inner") if term in line
            )
        elif selected and re.search(forbidden, line, re.I):
            raise ValueError(f"{name}: {line.strip()}")
    for group in (
        ("sign_with_ctx",),
        ("sign_with_workspace", "sign_inner"),
        ("ffsamp_fft",),
        ("poly", "compute_basis"),
    ):
        # Nordic LTO inlines the workspace into sign_with_ctx. Require
        # actual calls to both stages in that case, not only symbol names.
        if "sign_inner" in group and len(inline_calls) == 2:
            continue
        if not any(term in name for term in group for name in labels):
            raise ValueError(f"missing linked code for {group}")
    print(f"Inspected {len(labels)} linked FN-DSA symbols")


def verify(pk, sig, msg):
    # This slow test oracle uses exact Python integers and schoolbook multiplication.
    logn = pk[0]
    n = 1 << logn
    q = 12289
    if sig[0] != 0x30 + logn:
        return False
    packed = int.from_bytes(pk[1:], "little")
    h = [(packed >> (14 * i)) & 16383 for i in range(n)]
    if max(h) >= q:
        return False
    # The public key stores evaluations at bit-reversed odd powers of
    # the primitive 2n-th root. Recover coefficients by direct interpolation.
    coefficients = [0] * n
    scale = pow(n, -1, q)
    for i, value in enumerate(h):
        rev = int(format(i, f"0{logn}b")[::-1], 2)
        root = pow(7, -(2 * rev + 1) * (1024 // n), q)
        term = value * scale % q
        for j in range(n):
            coefficients[j] += term
            term = term * root % q
    h = [x % q for x in coefficients]
    bits = int.from_bytes(sig[41:], "little")
    s2 = []
    for _ in range(n):
        negative, low, bits = bits & 1, (bits >> 1) & 127, bits >> 8
        if not bits:
            return False
        high = (bits & -bits).bit_length() - 1
        bits >>= high + 1
        x = low + 128 * high
        if x > 840 or (negative and not x):
            return False
        s2.append(-x if negative else x)
    if bits:
        return False
    shake = hashlib.shake_256
    mu = shake(shake(pk).digest(64) + b"\x00\x03kat" + msg).digest(64)
    stream = shake(sig[1:41] + mu)
    length = 4 * n
    while True:
        data = stream.digest(length)
        words = (int.from_bytes(data[i : i + 2], "little") for i in range(0, length, 2))
        c = [w % q for w in words if w < 5 * q]
        if len(c) >= n:
            break
        length *= 2
    prod = [0] * (2 * n)
    for i, x in enumerate(s2):
        for j, y in enumerate(h):
            prod[i + j] += x * y
    s1 = [(c[i] - prod[i] + prod[i + n] + 6144) % q - 6144 for i in range(n)]
    return (
        max(map(abs, s1)) <= 840
        and sum(x * x for x in s1 + s2) <= {9: 34034726, 10: 70265242}[logn]
    )


def vectors(lines):
    seen = set()
    for line in lines:
        data = bytes.fromhex(line.strip())
        logn = data[0]
        size, siglen = {9: (897, 666), 10: (1793, 1280)}[logn]
        pk, sig = data[:size], data[size:]
        if (
            len(sig) != siglen
            or not verify(pk, sig, b"OpenSK probe")
            or verify(pk, sig, b"wrong")
        ):
            raise ValueError(f"failed independent verification for logn={logn}")
        seen.add(logn)
    if seen != {9, 10}:
        raise ValueError("missing variant")
    print("Verified both variants and negative controls")


if __name__ == "__main__":
    if sys.argv[1:] == ["vectors"]:
        vectors(sys.stdin)
    elif sys.argv[1:] in (["hardened"], ["emulated"]):
        assembly(sys.stdin, sys.argv[1])
    else:
        sys.exit("expected vectors, hardened or emulated")
