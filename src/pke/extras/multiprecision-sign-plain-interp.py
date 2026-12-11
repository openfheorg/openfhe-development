#!/usr/bin/env python3
"""Plaintext analysis of plain (Lagrange, degree p/2) vs first-order Hermite (degree p-1) trigonometric
interpolation for the multi-precision sign LUTs. See multiprecision-sign-plain-interp.md."""
import numpy as np


def dft(f, p):
    return np.fft.fft(np.array([f(j) for j in range(p)], dtype=float))


def hermite1(f, p):  # AKP25 (5): Fejer weights (1 - k/p), c_0 halved
    c = dft(f, p) / p * (1 - np.arange(p) / p)
    c[0] /= 2
    return c


def plain(f, p):  # BKSS24 Sec. 3.2: Lagrange on the p-th roots of unity, folded with the conjugate
    g = dft(f, p) / p
    c = np.zeros(p // 2 + 1, complex)
    c[0] = g[0] / 2
    c[1:p // 2] = g[1:p // 2]
    c[p // 2] = g[p // 2] / 2
    return c


def ev(c, x, p):  # 2 Re(sum_k c_k z^k), z = exp(2 pi i x / p)
    k = np.arange(len(c))
    return 2 * np.real(np.exp(2j * np.pi * np.outer(x, k) / p) @ c)


def dev(c, x, p):  # derivative in x
    k = np.arange(len(c))
    return 2 * np.real(np.exp(2j * np.pi * np.outer(x, k) / p) @ (c * 2j * np.pi * k / p))


def depth(deg):  # OpenFHE GetDepthByDegree - 1 (the FBT evaluation folds one level)
    for ub, d in [(0, 0), (1, 1), (2, 2), (4, 3), (5, 4), (13, 5), (27, 6), (59, 7), (119, 8), (247, 9), (495, 10)]:
        if deg <= ub:
            return d - 1


print("1. Floor LUT (x mod p): node derivative and noise transfer max|1 - g'|/p")
for p in [16, 256]:
    for name, f in [("mod", lambda x, p=p: x % p), ("centred", lambda x, p=p: (x + p // 2) % p - p // 2)]:
        for kind, c in [("hermite", hermite1(f, p)), ("plain", plain(f, p))]:
            nodes = np.arange(p)
            err = np.max(np.abs(ev(c, nodes, p) - np.array([f(j) for j in nodes])))
            d = dev(c, nodes, p)
            print(f"  p={p:3d} {name:7s} {kind:7s} deg={len(c) - 1:3d} depth={depth(len(c) - 1)} nodeErr={err:.1e} "
                  f"max|g'|={np.max(np.abs(d)) / p:.3f}p max|1-g'|/p={np.max(np.abs(1 - d)) / p:.3f} "
                  f"max|c|={np.max(np.abs(c)):.1f}")

print("2. Exact worst-case floor-step transfer e_next = max_j |e - (g(j + e) - j)| / p")
for p in [16, 256]:
    f = lambda x, p=p: x % p
    H, P = hermite1(f, p), plain(f, p)
    for e in [2**-12, 2**-8, 2**-5, 2**-4, 2**-3, 0.25, 0.4, 0.49]:
        row = []
        for c in (H, P):
            row.append(max(np.max(np.abs(s - (ev(c, np.arange(p) + s, p) - np.arange(p)))) / p for s in (e, -e)))
        print(f"  p={p:3d} e_in={e:.5f} hermite {row[0] / e:.3f}x  plain {row[1] / e:.3f}x")

print("3. Step LUT (x mod p >= p/2): no division by p, so the error is ~max|g'| e")
for p in [16, 256]:
    f = lambda x, p=p: int(x % p >= p // 2)
    for kind, c in [("hermite", hermite1(f, p)), ("plain", plain(f, p))]:
        d = dev(c, np.arange(p), p)
        out = []
        for e in [2**-7, 2**-5, 2**-3]:
            w = max(np.max(np.abs(ev(c, np.arange(p) + s, p) - np.array([f(j) for j in range(p)]))) for s in (e, -e))
            out.append(f"e={e:.4f}->{w:.2e}")
        print(f"  p={p:3d} {kind:7s} deg={len(c) - 1:3d} nonzero={np.count_nonzero(np.abs(c) > 1e-12):3d} "
              f"max|g'|={np.max(np.abs(d)):.3f} " + " ".join(out))

print("4. Step LUT: worst-case output error for input error e (a slot fails when it reaches 1/2)")
for p in [16, 256]:
    f = lambda x, p=p: int(x % p >= p // 2)
    for kind, c in [("hermite", hermite1(f, p)), ("plain", plain(f, p))]:
        out = []
        for e in [0.1, 0.2, 0.3, 0.4, 0.45, 0.49]:
            w = max(np.max(np.abs(ev(c, np.arange(p) + s, p) - np.array([f(j) for j in range(p)]))) for s in (e, -e))
            out.append(f"{e}->{w:.3f}")
        print(f"  p={p:3d} {kind:7s} " + " ".join(out))
