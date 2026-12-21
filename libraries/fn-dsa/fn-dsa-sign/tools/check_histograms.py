"""Report a fixed 12-bin Pearson screen for the held-out Gaussian samples."""
import json
import math
import re
import sys


def check(center, inverse, bins):
    count = sum(bins)
    if len(bins) != 38 or count != 1_600_000 or min(bins) < 0:
        raise ValueError("incomplete histogram")

    # Pool outcomes <= -5 and >= 6. No fitted parameters, 11 degrees of freedom.
    def group(z):
        return max(-5, min(6, z)) + 5

    weights = [math.exp(-0.5 * ((z - center) * inverse) ** 2) for z in range(-44, 46)]
    scale = count / math.fsum(weights)
    expected = [0.0] * 12
    observed = [0] * 12
    for z, weight in zip(range(-44, 46), weights):
        expected[group(z)] += weight * scale
    for z, hits in zip(range(-18, 20), bins):
        observed[group(z)] += hits
    if min(expected) < 5:
        raise ValueError("insufficient expected counts")
    statistic = sum((a - b) ** 2 / b for a, b in zip(observed, expected))
    # Upper incomplete gamma recurrence for the chi-square survival function.
    x = statistic / 2
    probability = math.erfc(math.sqrt(x))
    for a in [0.5, 1.5, 2.5, 3.5, 4.5]:
        probability += math.exp(-x) * x**a / math.gamma(a + 1)
    return statistic, probability


if __name__ == "__main__":
    rows = re.findall(r"bins (\d+) (\d+) (\d+) (\[.*?\])", sys.stdin.read())
    if sorted(row[0] for row in rows) != ["1024", "512"]:
        raise ValueError("expected one histogram for each degree")
    for n, f, inv, data in rows:
        stat, p = check(int(f) / 2**64, int(inv) / 2**64, json.loads(data))
        print(f"n={n} chi-square={stat:.5f} df=11 p={p:.5f}")
