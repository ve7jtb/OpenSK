"""Run with Python 3.10+. Integer envelopes, Decimal grid and separate iid model."""
from decimal import Decimal as D, getcontext
from pathlib import Path
import math
import re

getcontext().prec = 75
SRC = Path(__file__).resolve().parents[1] / "src"
GAUSS = (SRC / "fixed/gaussian.rs").read_text()
Q = 1 << 64
LN, BASE, MIN = (int(re.search(rf"const {k}: i128 = (\d+)", GAUSS)[1])
                 for k in ("LN2", "INV_TWO_SIGMA0_SQ", "INV_SIGMA0"))
EXP = [int(v, 16) for v in re.findall(r"0x[0-9A-Fa-f]+", GAUSS.split("const EXP:")[1].split("];")[0])]
table = (SRC / "sampler.rs").read_text().split("const GAUSS0:")[1].split("= [")[1].split("];")[0]
T = [1 << 79] + [(int(h) << 48) + (int(m) << 24) + int(l)
                 for h, m, l in re.findall(r"\[\s*(\d+),\s*(\d+),\s*(\d+)", table)] + [0]
assert len(T) == 20 and len(EXP) == 13 and all(a > b for a, b in zip(T, T[1:]))
Z = range(-18, 20)
DEN = 1 << 144  # 79 magnitude bits, one sign, 64 acceptance bits


def rnd(v, d=Q):
    q, r = divmod(v, d)
    return q + (2*r > d or (2*r == d and q % 2))


def dss(i):
    return rnd(rnd(i*i), 2)


def weights(sigma_min, a, b, lo, hi):
    """Lower masses on closed fraction and inverse intervals. Exact at singletons."""
    scale = rnd(sigma_min * lo)
    dl, dh = dss(lo), dss(hi)
    assert BASE <= dl <= dh and scale <= rnd(sigma_min * hi) <= Q
    for z in Z:
        j = max(-z, z-1)
        u, v = sorted((abs(Q*z-a), abs(Q*z-b)))  # no interior zero
        left = rnd(rnd(u*u)*dl) - j*j*BASE
        right = rnd(rnd(v*v)*dh) - j*j*BASE
        assert 0 <= left <= right < 1 << 72
        k, l = divmod(left, LN)
        s, h = divmod(right, LN)
        def bound(l, h, shift):
            low = high = EXP[0]
            for c in EXP[1:]:
                low, high = c - (high*h >> 64), c - (low*l >> 64)
                assert 0 <= low <= high <= Q//2
            return max(0, 2*(low*scale >> 64)-1) >> min(63, shift)

        if k == s:
            cutoff = bound(l, h, k)
        elif k + 1 == s:
            cutoff = min(bound(l, LN-1, k), bound(0, h, s))
        else:
            cutoff = bound(0, LN-1, s)
        yield (T[j]-T[j+1])*cutoff


def analysis(n, m):
    top = (Q*Q + Q//2)//m
    assert rnd(m*top) == Q and rnd(m*(top+1)) > Q and dss(MIN) == BASE
    fs = [i*(Q-1)//64 for i in range(65)]
    invs = [MIN + i*(top-MIN)//32 for i in range(33)]
    lower = min(sum(weights(m, a, b, lo, hi))
                for a, b in zip(fs, fs[1:]) for lo, hi in zip(invs, invs[1:]))
    fail = D(DEN-lower)/DEN
    print(n, "accept lower", float(1-fail), "64 misses", float(fail**64))
    for cap in (32, 48, 64, 80, 128):
        print("cap", cap, "candidate union", float(2*n*fail**cap))
    assert lower * 100 > (56 if n == 512 else 57) * DEN
    extrema = []
    for f in sorted(set(fs[::2] + [Q//2])):
        for inv in invs[::2]:
            w = list(weights(m, f, f, inv, inv))
            total = sum(w)
            p = [D(t)/total for t in w]
            # Omitted ideal weights beyond this interval sum to < 1e-129
            # by geometric comparison from distance 45 at inv >= MIN/Q.
            g = [(-(D((z*Q-f)*inv)/(Q*Q))**2/2).exp() for z in range(-44, 46)]
            norm = sum(g)
            ref = [g[z+44]/norm for z in Z]
            tv = (sum(abs(x-y) for x, y in zip(p, ref)) + 1-sum(ref))/2
            mean = sum(z*x for z, x in zip(Z, p))
            target = sum(z*x for z, x in zip(range(-44, 46), g))/norm
            var = sum((z-mean)**2*x for z, x in zip(Z, p))
            ideal = sum((z-target)**2*x for z, x in zip(range(-44, 46), g))/norm
            extrema.append((total/DEN, tv, abs(mean-target), abs(var-ideal)))
    accept, tv, mean, var = zip(*extrema)
    print(len(tv), "points, acceptance", min(accept), max(accept),
          "max TV, mean and variance errors", *map(float, map(max, (tv, mean, var))))
    assert max(tv) < D("1e-15")
    draws = 3*n//2
    short = sum(math.comb(draws, i)*61445**i*4091**(draws-i) for i in range(n))
    print("point underfill", short/65536**draws)


def heuristic(n, inverse):
    """Independent discrete Gaussian coordinates, not the lattice distribution."""
    sigma = Q/inverse
    mass = [1.] + [2*math.exp(-0.5*(j/sigma)**2) for j in range(1, 2501)]
    good = math.fsum(mass[:841])
    overflow = -math.expm1(2*n*math.log(good/math.fsum(mass)))
    buckets = [math.fsum(mass[j:min(j+128, 841)])/good for j in range(0, 841, 128)]
    room = 8*((666 if n == 512 else 1280)-41)-9*n
    dp = [1.]
    pack = 0.
    for _ in range(n):
        out = [0.] * min(room+1, len(dp)+6)
        for i, v in enumerate(dp):
            for j, p in enumerate(buckets):
                if i+j > room:
                    pack += v*p
                else:
                    out[i+j] += v*p
        dp = out
    u = (34034726 if n == 512 else 70265242)/(2*n*sigma**2)
    # Continuous Gaussian analogue only. Gamma(n,1) survival at n*u.
    t = n*u
    norm_proxy = math.fsum(math.exp(j*math.log(t)-t-math.lgamma(j+1)) for j in range(n))
    print("iid magnitude, conditional pack, continuous norm proxy",
          overflow, pack, norm_proxy)
    p = overflow + (1-overflow)*pack
    for attempts in (1, 2, 3, 4, 27):
        print("iid excluding norm", attempts, p**attempts)


if __name__ == "__main__":
    for degree in (512, 1024):
        minimum, inverse = map(int, re.search(rf"{degree} => \((\d+), (\d+)\)", GAUSS).groups())
        analysis(degree, minimum)
        heuristic(degree, inverse)
