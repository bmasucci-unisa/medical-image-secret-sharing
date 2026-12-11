"""Aggregate benchmark results into the paper's tables, per image class.

    python3 -m mss.report RESULTS_DIR [RESULTS_DIR ...] [--out report.md]

Each RESULTS_DIR is a `bench --out` folder (with summary.csv). Images are
grouped by class (CT, MRI, X-ray = CR/DX, mammography = MG), and each value
is the median over the images of the class of the per-image medians.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from pathlib import Path

CLASSES = {"CT": "CT", "MR": "MRI", "CR": "X-ray", "DX": "X-ray", "MG": "Mammography"}
ORDER = ["CT", "MRI", "X-ray", "Mammography", "Other"]
SCHEMES = ["thien-lin", "kanso-ghebleh", "practical", "systematic", "asymptotic"]
SYSTEMATIC = ("systematic", "asymptotic")
LABEL = {"practical": "Practical", "systematic": "Practical, systematic",
         "asymptotic": "Asymptotic (FNT)",
         "thien-lin": "Thien–Lin", "kanso-ghebleh": "Kanso–Ghebleh"}


AUTH_SHARE = ("hash", "sign")
AUTH_RECON = ("verify_signature", "check_digests")
DERIVED = {  # summary column -> (operation, phases subtracted from total, or a single phase)
    "share_noauth_ms_median": ("share_ms", AUTH_SHARE),
    "reconstruct_noauth_ms_median": ("reconstruct_ms", AUTH_RECON),
    "share_nosig_ms_median": ("share_ms", ("sign",)),
    "reconstruct_nosig_ms_median": ("reconstruct_ms", ("verify_signature",)),
    "sign_ms_median": ("share_ms", "sign"),
    "hash_ms_median": ("share_ms", "hash"),
    "verify_ms_median": ("reconstruct_ms", "verify_signature"),
    "check_digests_ms_median": ("reconstruct_ms", "check_digests"),
    "compress_ms_median": ("share_ms", "compress"),
    "decompress_ms_median": ("reconstruct_ms", "decompress"),
}


def derive_from_runs(d: Path) -> dict:
    """Per-configuration medians of the DERIVED columns, from runs.jsonl.

    Lets the report separate the authentication layer also for result folders
    written before bench.py recorded these columns in summary.csv."""
    acc: dict = {}
    f = d / "runs.jsonl"
    if not f.exists():
        return {}
    for line in open(f):
        if not line.strip():
            continue
        r = json.loads(line)
        k = (r["image"], r["scheme"], r["codec"], int(r["t"]), int(r["n"]))
        for col, (op, ph) in DERIVED.items():
            tm = r.get(op) or {}
            if "total" not in tm:
                continue
            if isinstance(ph, tuple):
                v = tm["total"] - sum(tm.get(x, 0.0) for x in ph)
            elif ph in tm:
                v = tm[ph]
            else:
                continue
            acc.setdefault(k, {}).setdefault(col, []).append(v)
    return {k: {c: statistics.median(v) for c, v in cols.items()} for k, cols in acc.items()}


def load(d: Path) -> list[dict]:
    rows = list(csv.DictReader(open(d / "summary.csv")))
    derived = derive_from_runs(d)
    for r in rows:
        r["class"] = CLASSES.get(r.get("modality", ""), "Other")
        for k, v in list(r.items()):
            try:
                r[k] = float(v) if v not in ("", None) and k not in ("image", "codec") else r[k]
            except ValueError:
                pass
        r["t"], r["n"] = int(r["t"]), int(r["n"])
        for col, v in derived.get((r["image"], r["scheme"], r["codec"], r["t"], r["n"]), {}).items():
            if not isinstance(r.get(col), float):
                r[col] = float(v)
    return rows


def med(rows, key):
    xs = [r[key] for r in rows if isinstance(r.get(key), float)]
    return statistics.median(xs) if xs else None


def fmt(v, digits=2, suffix=""):
    return "n/a" if v is None else f"{v:.{digits}f}{suffix}"


def section(d: Path, rows: list[dict], codec: str) -> list[str]:
    env = json.loads((d / "env.json").read_text()) if (d / "env.json").exists() else {}
    classes = [c for c in ORDER if any(r["class"] == c for r in rows)]
    params = list(dict.fromkeys((r["t"], r["n"]) for r in rows))
    schemes = [s for s in SCHEMES if any(r["scheme"] == s for r in rows)]
    codecs = list(dict.fromkeys(r["codec"] for r in rows if r["scheme"] in ("practical", "systematic", "asymptotic")))
    out = [f"## {d.name}", "",
           f"CPU: {env.get('cpu', '?')}; {env.get('platform', '?')}; GF kernel "
           f"{env.get('versions', {}).get('gf256_kernel', '?')}; depth {env.get('depth', '?')}; "
           f"{env.get('reps', '?')} repetitions; signature {env.get('signature', '?')}.", ""]
    n_img = {c: len({r['image'] for r in rows if r['class'] == c}) for c in classes}
    out.append("Images: " + ", ".join(f"{c} {n_img[c]}" for c in classes) + ".")
    out.append("")

    def pick(c, s, t, n, cod=None):
        return [r for r in rows if r["class"] == c and r["scheme"] == s and (r["t"], r["n"]) == (t, n)
                and (s in ("thien-lin", "kanso-ghebleh") or r["codec"] == (cod or codec))]

    # Table "times"
    out += [f"### Running times (ms, median over images; proposed scheme with {codec})", ""]
    out.append("| Class | Operation | " + " | ".join(LABEL[s] for s in schemes) + " |")
    out.append("|---|---|" + "---|" * len(schemes))
    for c in classes:
        for t, n in params:
            for op, key in (("Sharing", "share_ms_median"), ("Reconstruction", "reconstruct_ms_median")):
                out.append(f"| {c} | {op}, ({t},{n}) | " +
                           " | ".join(fmt(med(pick(c, s, t, n), key)) for s in schemes) + " |")
            if any(x in schemes for x in SYSTEMATIC):
                out.append(f"| {c} | Reconstruction from the t systematic shares, ({t},{n}) | " +
                           " | ".join(fmt(med(pick(c, s, t, n), "reconstruct_systematic_ms_median"))
                                      if s in SYSTEMATIC else "" for s in schemes) + " |")
    out.append("")

    # Times without the authentication layer, and that layer alone
    out += [f"### Running times without the authentication layer (ms, median over images; "
            f"proposed scheme with {codec})", "",
            "For the proposed scheme, sharing without the share digests (SHA3-256) and the "
            "signature, and reconstruction without signature verification and digest checks. "
            "The baselines have no authentication, so their times are unchanged. This is the "
            "like-for-like comparison; the cost of authentication is in the next table.", ""]
    out.append("| Class | Operation | " + " | ".join(LABEL[s] for s in schemes) + " |")
    out.append("|---|---|" + "---|" * len(schemes))
    for c in classes:
        for t, n in params:
            for op, key in (("Sharing", "share_noauth_ms_median"),
                            ("Reconstruction", "reconstruct_noauth_ms_median")):
                out.append(f"| {c} | {op}, ({t},{n}) | " +
                           " | ".join(fmt(med(pick(c, s, t, n), key)) for s in schemes) + " |")
    out.append("")
    prop = [s for s in schemes if s not in ("thien-lin", "kanso-ghebleh")]
    if prop:
        out += [f"### Authentication layer of the proposed scheme alone (ms, median over images; "
                f"signature {env.get('signature', '?')})", ""]
        out.append("| Class | Step | " + " | ".join(LABEL[s] for s in prop) + " |")
        out.append("|---|---|" + "---|" * len(prop))
        for c in classes:
            for t, n in params:
                for lab, key in (("Share digests, SHA3-256 of n shares", "hash_ms_median"),
                                 ("Signature", "sign_ms_median"),
                                 ("Signature verification", "verify_ms_median"),
                                 ("Digest checks, t shares", "check_digests_ms_median")):
                    out.append(f"| {c} | {lab}, ({t},{n}) | " + " | ".join(
                        fmt(med(pick(c, s, t, n), key), 3) for s in prop) + " |")
        out.append("")

    # Dispersal / recovery steps alone
    out += ["### Dispersal and recovery steps alone (ms, median over images)", ""]
    out.append("| Class | Step | " + " | ".join(LABEL[s] for s in schemes) + " |")
    out.append("|---|---|" + "---|" * len(schemes))
    for c in classes:
        for t, n in params:
            out.append(f"| {c} | Dispersal, ({t},{n}) | " + " | ".join(
                fmt(med(pick(c, s, t, n), "disperse_ms_median"), 3) for s in schemes) + " |")
            out.append(f"| {c} | Recovery, random t shares, ({t},{n}) | " + " | ".join(
                fmt(med(pick(c, s, t, n), "recover_ms_median"), 3) for s in schemes) + " |")
            if any(x in schemes for x in SYSTEMATIC):
                for lab, key in (("t systematic shares", "recover_systematic_ms_median"),
                                 ("t non-systematic shares", "recover_worst_ms_median")):
                    out.append(f"| {c} | Recovery, {lab}, ({t},{n}) | " + " | ".join(
                        fmt(med(pick(c, s, t, n), key), 3) if s in SYSTEMATIC else ""
                        for s in schemes) + " |")
    out.append("")

    # Table "results": share size, t = 4
    t4 = [p for p in params if p[0] == 4] or params[:1]
    for t, n in t4:
        cols = [("thien-lin", None), ("kanso-ghebleh", None)] + [("practical", c) for c in codecs]
        cols = [(s, c) for s, c in cols if any(r["scheme"] == s for r in rows)]
        out += [f"### Share size as a percentage of the image, (t,n) = ({t},{n}) "
                "(median over images)", ""]
        out.append("| Class | " + " | ".join(
            LABEL[s] + (f" ({c})" if c else "") for s, c in cols) + " |")
        out.append("|---|" + "---|" * len(cols))
        for c in classes:
            out.append(f"| {c} | " + " | ".join(
                fmt(med(pick(c, s, t, n, cod), "share_pct_of_image"), 2, "%") for s, cod in cols) + " |")
        out.append("")
    # Codec comparison: the codec step alone, its ratio, and the totals without authentication
    if len(codecs) > 1 and any(r["scheme"] == "practical" for r in rows):
        t, n = (t4 or params)[0]
        out += [f"### Codec comparison, practical scheme, (t,n) = ({t},{n}) (median over images)", "",
                "Compression and decompression alone (ms), compression ratio (image bytes / |Z|), "
                "and sharing / reconstruction without the authentication layer (ms).", ""]
        out.append("| Class | Codec | Compress | Decompress | Ratio | Sharing | Reconstruction |")
        out.append("|---|---|---|---|---|---|---|")
        for c in classes:
            for cod in codecs:
                rs = pick(c, "practical", t, n, cod)
                out.append(f"| {c} | {cod} | {fmt(med(rs, 'compress_ms_median'))} | "
                           f"{fmt(med(rs, 'decompress_ms_median'))} | {fmt(med(rs, 'compression_ratio'))} | "
                           f"{fmt(med(rs, 'share_noauth_ms_median'))} | "
                           f"{fmt(med(rs, 'reconstruct_noauth_ms_median'))} |")
        out.append("")
    # Compression ratio per codec
    if codecs:
        out += ["### Compression ratio of the codec (image bytes / |Z|, median over images)", ""]
        out.append("| Class | " + " | ".join(codecs) + " |")
        out.append("|---|" + "---|" * len(codecs))
        for c in classes:
            out.append(f"| {c} | " + " | ".join(
                fmt(med(pick(c, "practical", *params[0], cod), "compression_ratio"))
                for cod in codecs) + " |")
        out.append("")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dirs", nargs="+")
    ap.add_argument("--codec", default="jpegls", help="codec of the proposed scheme in the time tables")
    ap.add_argument("--out", default=None, help="write Markdown here (default: stdout)")
    a = ap.parse_args(argv)
    lines = ["# Benchmark report", ""]
    for d in map(Path, a.dirs):
        if (d / "summary.csv").exists():
            lines += section(d, load(d), a.codec)
    text = "\n".join(lines) + "\n"
    if a.out:
        Path(a.out).write_text(text)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
