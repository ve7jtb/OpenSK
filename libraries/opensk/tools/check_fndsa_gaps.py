#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Gate a complete host trace. Input is transport,alg,cmd,kind,gap_ms CSV."""

import csv
import math
import sys
from collections import defaultdict

groups = defaultdict(list)
pending = set()
completed = set()
for row in csv.DictReader(sys.stdin):
    key = row["transport"], int(row["alg"]), int(row["cmd"])
    gap = float(row["gap_ms"])
    if not math.isfinite(gap) or gap < 0:
        sys.exit("invalid interval")
    if row["kind"] in ("up", "processing"):
        pending.add(key)
    elif row["kind"] == "response":
        pending.discard(key)
        completed.add(key)
    elif row["kind"] != "continuation":
        sys.exit("invalid trace event")
    groups[key].append(gap)

expected = {(t, a, c) for t in sys.argv[1:] for a in (-59, -60) for c in (1, 2)}
if not expected or set(groups) != expected or pending or completed != expected:
    sys.exit(
        "expected complete MakeCredential and GetAssertion traces for each variant and transport"
    )
for key, gaps in sorted(groups.items()):
    gaps.sort()
    print(*key, "p95_ms", gaps[math.ceil(len(gaps) * 0.95) - 1], "max_ms", gaps[-1])
if any(max(gaps) > 100 for gaps in groups.values()):
    sys.exit("keepalive interval exceeded 100 ms")
