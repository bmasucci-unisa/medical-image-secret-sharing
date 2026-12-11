"""Leakage of the Kanso-Ghebleh scheme below the threshold, on real images.

    python3 -m mss.leakage --images DIR [DIR ...] --t 2 3 4 6 8 --out results/leakage

This is the attack of Section 3.1 of the paper (Lemma 1 and Proposition 2),
run on actual Kanso-Ghebleh shares of the 8-bit images. A coalition of t-1
participants is drawn at random. Following the paper, it is assumed to know
the shuffling permutation (Section 3.2); it also reads m = |D| and r = |V| in
the share headers. For every block it then

  1. computes the unique block b0 with b0[t-1] = 0 consistent with its t-1
     share values (Lagrange interpolation over GF(31));
  2. lists the 31 candidates b0 + lambda*w, where w are the coefficients of
     prod_{j in T} (X - x_j) (Lemma 1);
  3. keeps the plausible candidates: every entry that comes from D (a low
     nibble) must be in 0..15, the 8 entries of L are known from m, the
     padding is 0. Entries of C (the RLE of the high nibbles) are left
     unconstrained, so the measured leakage is a lower bound.

Reported per image and t: the mean number N of plausible candidates per
block, the fraction of blocks with N = 1 (recovered exactly), the same two
quantities over the blocks made only of D values (comparable with the
simulation of Table 2 of the paper), the fraction of low nibbles D that the
coalition determines exactly, and the fraction of all pixels whose low nibble
is determined. The true block is checked to be among the candidates.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import statistics
import sys
from pathlib import Path

import numpy as np

from . import _mss, dicom_io
from .bench import is_dicom, to_8bit

P = 31


def inv_mod(a: int) -> int:
    return pow(int(a) % P, P - 2, P)


def mat_inv_mod(a: np.ndarray) -> np.ndarray:
    """Inverse of a square matrix over GF(31) (Gauss-Jordan)."""
    n = a.shape[0]
    m = np.concatenate([a % P, np.eye(n, dtype=np.int64)], axis=1).astype(np.int64)
    for c in range(n):
        piv = next(r for r in range(c, n) if m[r, c] % P)
        m[[c, piv]] = m[[piv, c]]
        m[c] = (m[c] * inv_mod(m[c, c])) % P
        for r in range(n):
            if r != c and m[r, c]:
                m[r] = (m[r] - m[r, c] * m[c]) % P
    return m[:, n:]


def poly_from_roots(xs: list[int]) -> np.ndarray:
    """Coefficients (low degree first) of prod (X - x) over GF(31)."""
    w = np.array([1], dtype=np.int64)
    for x in xs:
        w = (np.concatenate([[0], w]) - x * np.concatenate([w, [0]])) % P
    return w


def parse_share(b: bytes):
    """Header fields and the q values of a Kanso-Ghebleh share."""
    assert b[:4] == b"MSB1" and b[4] == 2, "not a Kanso-Ghebleh share"
    t, n, j = (int.from_bytes(b[o:o + 2], "little") for o in (5, 7, 9))
    x = b[11]
    m, r, q = (int.from_bytes(b[o:o + 8], "little") for o in (12, 20, 28))
    plen = int.from_bytes(b[36:44], "little")
    payload = np.frombuffer(b, dtype=np.uint8, count=plen, offset=44)
    # unpack 5-bit values, little-endian bit order
    bits = np.unpackbits(payload, bitorder="little")[: q * 5].reshape(q, 5)
    vals = (bits * (1 << np.arange(5))).sum(axis=1).astype(np.int64)
    return dict(t=t, n=n, j=j, x=x, m=m, r=r, q=q, values=vals)


def attack(shares: list[bytes], coalition: list[int], key: bytes, truth_v: np.ndarray | None = None):
    """Runs the attack with the shares of `coalition` (0-based indices)."""
    hs = [parse_share(shares[i]) for i in coalition]
    t, m, r, q = hs[0]["t"], hs[0]["m"], hs[0]["r"], hs[0]["q"]
    xs = [h["x"] for h in hs]
    k = t - 1
    # Particular solution with b[t-1] = 0: A b' = y, A = (x_j^i), i < t-1.
    A = np.array([[pow(x, i, P) for i in range(k)] for x in xs], dtype=np.int64)
    Ainv = mat_inv_mod(A)
    Y = np.stack([h["values"] for h in hs], axis=1)            # q x (t-1)
    b0 = np.zeros((q, t), dtype=np.int64)
    b0[:, :k] = (Y @ Ainv.T) % P
    w = poly_from_roots(xs)                                    # length t, w[t-1] = 1

    # What the coalition knows about each position of the shuffled vector.
    total = q * t
    perm = np.frombuffer(_mss.baseline_permutation(total, key), dtype="<u4").astype(np.int64)
    src = perm.reshape(q, t)                                   # index in V of each entry
    lo = np.zeros((q, t), dtype=np.int64)
    hi = np.full((q, t), P - 1, dtype=np.int64)
    is_d = (src >= 8) & (src < 8 + m)
    hi[is_d] = 15
    l_digits = np.array([(m // P**(7 - i)) % P for i in range(8)], dtype=np.int64)  # L, base 31, MSD first
    is_l = src < 8
    lo[is_l] = hi[is_l] = l_digits[src[is_l]]
    is_pad = src >= r
    lo[is_pad] = hi[is_pad] = 0

    count = np.zeros(q, dtype=np.int64)
    first = np.full((q, t), -1, dtype=np.int64)
    agree = np.ones((q, t), dtype=bool)
    true_ok = np.zeros(q, dtype=bool)
    for lam in range(P):
        cand = (b0 + lam * w) % P
        ok = ((cand >= lo) & (cand <= hi)).all(axis=1)
        count += ok
        sel = ok[:, None]
        unset = sel & (first < 0)
        first = np.where(unset, cand, first)
        agree &= ~(sel & (first >= 0) & (cand != first))
        if truth_v is not None:
            true_ok |= ok & (cand == truth_v[src]).all(axis=1)
    if truth_v is not None and not true_ok.all():
        raise AssertionError("the true block is not among the candidates")
    determined = agree & (first >= 0)
    pure_d = is_d.all(axis=1)
    d_det = determined & is_d
    if truth_v is not None:  # determined values are correct
        assert (first[d_det] == truth_v[src[d_det]]).all()
    n_d = int(is_d.sum())
    return {
        "t": t, "blocks": q, "mean_N": float(count.mean()), "p_exact": float((count == 1).mean()),
        "pure_d_blocks": int(pure_d.sum()),
        "pure_d_mean_N": float(count[pure_d].mean()) if pure_d.any() else None,
        "pure_d_p_exact": float((count[pure_d] == 1).mean()) if pure_d.any() else None,
        "d_values": n_d, "d_determined": float(d_det.sum() / max(n_d, 1)),
        "pixels": m, "mean_bits_left_per_block": float(np.log2(count).mean()),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--images", nargs="+", required=True)
    ap.add_argument("--t", nargs="+", type=int, default=[2, 3, 4, 6, 8, 12])
    ap.add_argument("--trials", type=int, default=3, help="random coalitions per image and t")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(a.seed)
    files = []
    for d in a.images:
        p = Path(d)
        files += sorted(f for f in (p.rglob("*") if p.is_dir() else [p]) if f.is_file() and is_dicom(f))
    rows = []
    for f in files:
        img, info = dicom_io.load_bytes(f.read_bytes())
        if info.mode != "split":
            print(f"# skip {f.name}: no native pixel data", flush=True)
            continue
        img8 = to_8bit(img)
        pix = bytes(img8.pixels)
        v, c_len = _mss.kg_encode(pix)
        v = np.frombuffer(v, dtype=np.uint8).astype(np.int64)
        for t in a.t:
            n = min(2 * t, 30)
            vpad = np.zeros((len(v) + t - 1) // t * t, dtype=np.int64)
            vpad[: len(v)] = v
            for trial in range(a.trials):
                key = os.urandom(32)
                res = _mss.baseline_share(pix, "kanso-ghebleh", t, n, key)
                coal = sorted(rng.sample(range(n), t - 1))
                st = attack(res["shares"], coal, key, truth_v=vpad)
                row = {"image": f.name, "modality": info.modality, "t": t, "n": n, "trial": trial,
                       "coalition": " ".join(str(c + 1) for c in coal), "c_over_m": c_len / len(pix), **st}
                rows.append(row)
            last = rows[-a.trials:]
            print(f"{f.name[:28]:28s} {info.modality:3s} t={t:2d}  E[N]={statistics.mean(r['mean_N'] for r in last):6.3f}"
                  f"  P[N=1]={statistics.mean(r['p_exact'] for r in last):.3f}"
                  f"  D determined={statistics.mean(r['d_determined'] for r in last):.3f}", flush=True)
    with open(out / "leakage.csv", "w", newline="") as fh:
        wr = csv.DictWriter(fh, fieldnames=list(rows[0]))
        wr.writeheader()
        wr.writerows(rows)
    write_report(rows, out / "leakage.md")
    print(f"# results in {out}")
    return 0


CLASSES = {"CT": "CT", "MR": "MRI", "CR": "X-ray", "DX": "X-ray", "MG": "Mammography"}


def write_report(rows: list[dict], path: Path) -> None:
    ts = sorted({r["t"] for r in rows})
    classes = [c for c in ["CT", "MRI", "X-ray", "Mammography"]
               if any(CLASSES.get(r["modality"]) == c for r in rows)]

    def med(c, t, key):
        per_img = {}
        for r in rows:
            if CLASSES.get(r["modality"]) == c and r["t"] == t and r[key] is not None:
                per_img.setdefault(r["image"], []).append(r[key])
        vals = [statistics.mean(v) for v in per_img.values()]
        return statistics.median(vals) if vals else float("nan")

    lines = ["# Leakage of Kanso-Ghebleh shares to t-1 participants (8-bit images)", "",
             "Median over the images of each class of the mean over random coalitions.", ""]
    for key, title, fmt in (("mean_N", "Mean number of plausible candidates per block, E[N]", "{:.2f}"),
                            ("p_exact", "Fraction of blocks recovered exactly, Pr[N=1]", "{:.3f}"),
                            ("pure_d_mean_N", "E[N] over the blocks made only of low nibbles", "{:.2f}"),
                            ("pure_d_p_exact", "Pr[N=1] over the blocks made only of low nibbles", "{:.3f}"),
                            ("d_determined", "Fraction of low nibbles D determined exactly", "{:.3f}"),
                            ("c_over_m", "|C|/m", "{:.3f}")):
        lines += [f"## {title}", "", "| Class | " + " | ".join(f"t={t}" for t in ts) + " |",
                  "|---|" + "---|" * len(ts)]
        for c in classes:
            lines.append(f"| {c} | " + " | ".join(fmt.format(med(c, t, key)) for t in ts) + " |")
        lines.append("")
    path.write_text("\n".join(lines))


if __name__ == "__main__":
    sys.exit(main())
