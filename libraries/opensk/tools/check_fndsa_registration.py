#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare raw public keys from registrations with the eight published test keys."""

import re
import sys
from pathlib import Path


def main(paths):
    fixture = (
        Path(__file__).resolve().parents[1] / "src/api/crypto/fndsa_precomputed.rs"
    )
    keys = set()
    for block in re.findall(r"\[([\s\d,]+)\]", fixture.read_text()):
        values = re.findall(r"\b\d+\b", block)
        if len(values) in (897, 1793):
            keys.add(bytes(map(int, values)))
    if len(keys) != 8 or not paths:
        sys.exit("Expected eight fixtures and at least one raw FN-DSA public key file")
    found = False
    for path in paths:
        key = Path(path).read_bytes()
        if (len(key), key[:1]) not in ((897, b"\x09"), (1793, b"\x0a")):
            sys.exit(f"{path} is not a raw FN-DSA public key")
        if key in keys:
            print(
                f"{path} matches a public test key. Re-register and revoke the old credential."
            )
            found = True
        else:
            print(f"{path} does not match the published pool.")
    return int(found)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
