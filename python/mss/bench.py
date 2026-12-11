"""Benchmark harness: the proposed scheme (practical instantiation, Vandermonde
and systematic dispersal) and the Thien-Lin and Kanso-Ghebleh baselines, on
the same machine and the same images.

For every image, scheme, codec and (t, n) it measures sharing and
reconstruction from exactly t randomly chosen shares, checks that every
reconstruction is bit exact, and records the time of each phase as measured
inside the C++ core (steady clock), plus the wall time of the Python call.
For the systematic variant it also measures reconstruction from the t
systematic shares (best case) and from t non-systematic shares (worst case,
when n - t >= t).

Outputs in --out:
    runs.jsonl     one JSON object per repetition (raw data)
    phases.csv     median / mean / std / min / max per phase
    summary.csv    one row per (image, scheme, codec, t, n): times and sizes
    tables.md      Tables "times" and "results" of the paper, filled in
    env.json       machine, library versions, parameters
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

from . import _mss, dicom_io, synthetic

DEFAULT_PARAMS = [(4, 8), (32, 64)]
SWEEP_T = [2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 127]
PROPOSED = {"practical": "vandermonde", "systematic": "systematic", "asymptotic": "fermat"}
SYSTEMATIC = ("systematic", "asymptotic")  # schemes with t shares in clear
BASELINES = ("thien-lin", "kanso-ghebleh")
ALL_SCHEMES = list(PROPOSED) + list(BASELINES)
LABEL = {"practical": "Practical", "systematic": "Practical, systematic",
         "asymptotic": "Asymptotic (FNT)",
         "thien-lin": "Thien-Lin", "kanso-ghebleh": "Kanso-Ghebleh"}


def cpu_name() -> str:
    try:
        if sys.platform == "darwin":
            return subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"],
                                           text=True).strip()
        if os.path.exists("/proc/cpuinfo"):
            for line in open("/proc/cpuinfo"):
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except Exception:  # noqa: BLE001
        pass
    return platform.processor() or platform.machine()


def stats(xs: list[float]) -> dict:
    return {
        "median": statistics.median(xs), "mean": statistics.fmean(xs),
        "std": statistics.stdev(xs) if len(xs) > 1 else 0.0, "min": min(xs), "max": max(xs),
    }


def med(xs) -> float | None:
    return round(statistics.median(xs), 3) if xs else None


def parse_params(items: list[str]) -> list[tuple[int, int]]:
    out = []
    for it in items:
        t, n = (int(v) for v in it.replace(":", ",").split(","))
        if not 1 <= t <= n <= 255:
            raise SystemExit(f"invalid (t, n) = ({t}, {n}): need 1 <= t <= n <= 255")
        out.append((t, n))
    return out


def is_dicom(f: Path) -> bool:
    """Files in a folder are benchmarked only if they look like DICOM (.dcm, or the
    "DICM" marker at offset 128), so that MANIFEST.csv, README files etc. are skipped."""
    if f.suffix.lower() in (".dcm", ".dicom"):
        return True
    try:
        with open(f, "rb") as fh:
            return fh.read(132)[128:132] == b"DICM"
    except OSError:
        return False


def load_images(args) -> list[tuple[str, bytes]]:
    imgs: list[tuple[str, bytes]] = []
    for p in args.images or []:
        p = Path(p)
        files = sorted(f for f in p.rglob("*") if f.is_file() and is_dicom(f)) if p.is_dir() else [p]
        for f in files[: args.max_files] if args.max_files else files:
            imgs.append((str(f), f.read_bytes()))
    for k in (args.synthetic.split(",") if args.synthetic else []):
        imgs.append((f"synthetic:{k}", synthetic.make_bytes(k, seed=1)))
    if not imgs:
        raise SystemExit("no images: give --images PATH ... and/or --synthetic ct,mr,...")
    return imgs


def to_8bit(img: _mss.ImageData) -> _mss.ImageData:
    """The 8-bit version of an image: the 8 most significant bits of the range
    actually used (for the comparison with the 8-bit schemes)."""
    if img.bits_allocated != 16 or not img.pixels:
        return img
    a = np.frombuffer(img.pixels, dtype="<u2")
    shift = max(0, int(a.max()).bit_length() - 8)
    out = _mss.ImageData()
    out.width, out.height, out.frames = img.width, img.height, img.frames
    out.samples, out.planar, out.bits_allocated = img.samples, img.planar, 8
    out.pixels = (a >> shift).astype(np.uint8).tobytes()
    out.metadata = img.metadata
    return out


class Collector:
    """Accumulates per-phase timings of one configuration."""

    def __init__(self):
        self.t: dict[str, dict[str, list[float]]] = {}

    def add(self, op: str, timings: dict, wall: float | None = None):
        tab = self.t.setdefault(op, {})
        for ph, v in timings.items():
            tab.setdefault(ph, []).append(v)
        if wall is not None:
            tab.setdefault("wall", []).append(wall)

    def get(self, op: str, phase: str = "total") -> list[float]:
        return self.t.get(op, {}).get(phase, [])

    def minus(self, op: str, phases: tuple[str, ...]) -> list[float]:
        """Per-repetition total minus the given phases (missing phases count as 0)."""
        tab = self.t.get(op, {})
        tot = tab.get("total", [])
        return [x - sum(tab[ph][i] for ph in phases if ph in tab) for i, x in enumerate(tot)]


# Authentication layer of the proposed scheme, absent from the baselines: the
# SHA3-256 digests of the n shares and the signature over their list when
# sharing; signature verification and digest checks when reconstructing.
AUTH_SHARE = ("hash", "sign")
AUTH_RECON = ("verify_signature", "check_digests")


def run(args) -> int:
    params = parse_params(args.params) if args.params else list(DEFAULT_PARAMS)
    if args.sweep:
        params += [(t, min(2 * t, 255)) for t in SWEEP_T]
    params = list(dict.fromkeys(params))
    codecs = args.codecs.split(",")
    schemes = args.schemes.split(",")
    for s in schemes:
        if s not in ALL_SCHEMES:
            raise SystemExit(f"unknown scheme {s}; choose from {','.join(ALL_SCHEMES)}")
    if args.scalar:
        _mss.force_scalar(True)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    pub, sec = _mss.keygen(args.sig)
    env = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S %z"), "platform": platform.platform(),
        "cpu": cpu_name(), "cpu_count": os.cpu_count(), "python": sys.version.split()[0],
        "versions": dict(_mss.versions()), "signature": _mss.canonical_sig_alg(args.sig),
        "schemes": schemes, "params": params, "codecs": codecs, "depth": args.depth,
        "reps": args.reps, "warmup": args.warmup, "threads": args.threads, "pad": args.pad,
        "reconstruct_from": args.from_,
    }
    (out / "env.json").write_text(json.dumps(env, indent=2))
    print(f"# {env['cpu']} | {env['platform']} | kernel {env['versions']['gf256_kernel']} | "
          f"{env['signature']} | depth {args.depth} | reps {args.reps}", flush=True)

    rng = random.Random(args.seed)
    runs_f = open(out / "runs.jsonl", "w")
    phase_rows, summary_rows = [], []
    failures = 0

    def record(name, dinfo, ref_bytes, scheme, codec, t, n, col: Collector, sizes: dict):
        for op, tab in col.t.items():
            for ph, xs in sorted(tab.items()):
                phase_rows.append({"image": name, "scheme": scheme, "codec": codec, "t": t,
                                   "n": n, "operation": op, "phase": ph,
                                   **{f"{k}_ms": round(v, 4) for k, v in stats(xs).items()}})
        row = {
            "image": name, "modality": dinfo.modality, "depth": args.depth, "scheme": scheme,
            "codec": codec, "t": t, "n": n,
            "share_ms_median": med(col.get("share")),
            "share_ms_std": round(stats(col.get("share"))["std"], 3),
            "reconstruct_ms_median": med(col.get("reconstruct")),
            "reconstruct_ms_std": round(stats(col.get("reconstruct"))["std"], 3),
            "reconstruct_systematic_ms_median": med(col.get("reconstruct_systematic")),
            "reconstruct_worst_ms_median": med(col.get("reconstruct_worst")),
            "share_noauth_ms_median": med(col.minus("share", AUTH_SHARE)),
            "reconstruct_noauth_ms_median": med(col.minus("reconstruct", AUTH_RECON)),
            "share_nosig_ms_median": med(col.minus("share", ("sign",))),
            "reconstruct_nosig_ms_median": med(col.minus("reconstruct", ("verify_signature",))),
            "sign_ms_median": med(col.get("share", "sign")),
            "hash_ms_median": med(col.get("share", "hash")),
            "verify_ms_median": med(col.get("reconstruct", "verify_signature")),
            "check_digests_ms_median": med(col.get("reconstruct", "check_digests")),
            "disperse_ms_median": med(col.get("share", "disperse")),
            "recover_ms_median": med(col.get("reconstruct", "recover")),
            "recover_systematic_ms_median": med(col.get("reconstruct_systematic", "recover")),
            "recover_worst_ms_median": med(col.get("reconstruct_worst", "recover")),
            "image_bytes": ref_bytes, "file_bytes": dinfo.file_bytes, **sizes,
            "share_pct_of_image": round(100 * sizes["share_bytes"] / max(ref_bytes, 1), 3),
        }
        summary_rows.append(row)
        sysinfo = ""
        if row["reconstruct_systematic_ms_median"] is not None:
            sysinfo = f" (sys {row['reconstruct_systematic_ms_median']:.3f}"
            if row["reconstruct_worst_ms_median"] is not None:
                sysinfo += f", worst {row['reconstruct_worst_ms_median']:.3f}"
            sysinfo += ")"
        print(f"{Path(name).name:24s} {scheme:13s} {codec:7s} ({t:3d},{n:3d})  "
              f"share {row['share_ms_median']:9.3f} ms  reconstruct "
              f"{row['reconstruct_ms_median']:9.3f} ms{sysinfo}  share {sizes['share_bytes']:>9d} B "
              f"({row['share_pct_of_image']:.2f}%)", flush=True)

    for name, data in load_images(args):
        img, dinfo = dicom_io.load_bytes(data)
        if args.depth == "8bit":
            if dinfo.mode != "split":
                print(f"# skip {name}: no native pixel data for an 8-bit version", flush=True)
                continue
            img = to_8bit(img)
        ref_bytes = len(img.pixels) if img.pixels else len(data)

        for scheme in schemes:
            if scheme in BASELINES and dinfo.mode != "split":
                print(f"# skip {scheme} on {name}: {dinfo.reason}", flush=True)
                continue
            for codec in (codecs if scheme in PROPOSED else ["-"]):
                for (t, n) in params:
                    if scheme in BASELINES and n > _mss.baseline_max_participants(scheme):
                        print(f"{Path(name).name:24s} {scheme:13s} {codec:7s} ({t:3d},{n:3d})  "
                              f"n/a (n <= {_mss.baseline_max_participants(scheme)})", flush=True)
                        continue
                    col = Collector()
                    sizes: dict = {}
                    for rep in range(args.warmup + args.reps):
                        keep = rep >= args.warmup
                        k = n if args.from_ == "all" else t
                        chosen = sorted(rng.sample(range(n), k))
                        rec: dict = {"image": name, "scheme": scheme, "codec": codec, "t": t,
                                     "n": n, "rep": rep - args.warmup,
                                     "used_shares": [i + 1 for i in chosen]}
                        if scheme in PROPOSED:
                            t0 = time.perf_counter()
                            r = _mss.share(img, f"bench-{rep}", t, n, sec, codec=codec,
                                           pad=args.pad, threads=args.threads,
                                           dispersal=PROPOSED[scheme])
                            wall_s = (time.perf_counter() - t0) * 1e3
                            subsets = {"reconstruct": chosen}
                            if scheme in SYSTEMATIC:
                                subsets["reconstruct_systematic"] = list(range(t))
                                if n - t >= t:
                                    subsets["reconstruct_worst"] = list(range(n - t, n))
                            results = {}
                            for op, idx in subsets.items():
                                t0 = time.perf_counter()
                                rr = _mss.reconstruct([r["shares"][i] for i in idx],
                                                      r["signed_list"], pub, threads=args.threads)
                                results[op] = (rr, (time.perf_counter() - t0) * 1e3)
                            for op, (rr, wall) in results.items():
                                if args.depth == "8bit":
                                    exact = rr["ok"] and rr["image"] == img
                                else:
                                    exact = rr["ok"] and dicom_io.rebuild(rr["image"]) == data
                                if not exact:
                                    failures += 1
                                    print(f"!! {name} {scheme} {codec} ({t},{n}) {op}: not bit "
                                          f"exact: {rr['error']}", file=sys.stderr)
                                if keep:
                                    col.add(op, rr["timings"], wall)
                                    rec[op + "_ms"] = rr["timings"]
                            sizes = {"dispersed_bytes": r["y_len"], "z_bytes": r["z_len"],
                                     "share_bytes": len(r["shares"][0]),
                                     "signed_list_bytes": len(r["signed_list"]),
                                     "codec_used": r["codec_used"],
                                     "compression_ratio": round(ref_bytes / r["z_len"], 4)}
                        else:
                            key = os.urandom(32)
                            t0 = time.perf_counter()
                            r = _mss.baseline_share(img.pixels, scheme, t, n, key,
                                                    threads=args.threads)
                            wall_s = (time.perf_counter() - t0) * 1e3
                            t0 = time.perf_counter()
                            rr = _mss.baseline_reconstruct([r["shares"][i] for i in chosen], key,
                                                           threads=args.threads)
                            wall_r = (time.perf_counter() - t0) * 1e3
                            if rr["pixels"] != img.pixels:
                                failures += 1
                                print(f"!! {name} {scheme} ({t},{n}): not bit exact",
                                      file=sys.stderr)
                            if keep:
                                col.add("reconstruct", rr["timings"], wall_r)
                                rec["reconstruct_ms"] = rr["timings"]
                            sizes = {"dispersed_bytes": r["r"], "z_bytes": None,
                                     "share_bytes": len(r["shares"][0]),
                                     "signed_list_bytes": 0, "codec_used": "-",
                                     "compression_ratio": None,
                                     "rle_or_escapes": r["extra"]}
                        if keep:
                            col.add("share", r["timings"], wall_s)
                            rec["share_ms"] = r["timings"]
                            runs_f.write(json.dumps({**rec, **sizes}) + "\n")
                    record(name, dinfo, ref_bytes, scheme, codec, t, n, col, sizes)
    runs_f.close()

    for fname, rows in (("phases.csv", phase_rows), ("summary.csv", summary_rows)):
        if rows:
            keys = list(dict.fromkeys(k for r in rows for k in r))
            with open(out / fname, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=keys)
                w.writeheader()
                w.writerows(rows)
    write_tables(out / "tables.md", summary_rows, args.table_codec, env["signature"])
    print(f"# results in {out.resolve()}  ({failures} non-exact reconstructions)")
    return 1 if failures else 0


def write_tables(path: Path, rows: list[dict], codec: str, sig: str = "?") -> None:
    """Tables "times" and "results" of the paper, one block per image."""
    lines = [f"Proposed scheme with codec {codec}; times are medians in ms.", ""]
    images = list(dict.fromkeys(r["image"] for r in rows))
    for im in images:
        rs = [r for r in rows if r["image"] == im
              and (r["scheme"] in BASELINES or r["codec"] == codec)]
        schemes = [s for s in ALL_SCHEMES if any(r["scheme"] == s for r in rs)]
        params = list(dict.fromkeys((r["t"], r["n"]) for r in rs))
        if not schemes:
            continue
        lines += [f"### {Path(im).name}", "",
                  "| | " + " | ".join(LABEL[s] for s in schemes) + " |",
                  "|---|" + "---|" * len(schemes)]

        def cell(s, t, n, key, suffix=""):
            for r in rs:
                if r["scheme"] == s and (r["t"], r["n"]) == (t, n):
                    v = r[key]
                    return "n/a" if v is None else f"{v:.2f}{suffix}"
            return "n/a"

        for t, n in params:
            lines.append(f"| Sharing, ({t},{n}) | " +
                         " | ".join(cell(s, t, n, "share_ms_median") for s in schemes) + " |")
            lines.append(f"| Reconstruction, ({t},{n}) | " +
                         " | ".join(cell(s, t, n, "reconstruct_ms_median") for s in schemes) + " |")
            if any(x in schemes for x in SYSTEMATIC):
                lines.append(f"| Reconstruction from the t systematic shares, ({t},{n}) | " +
                             " | ".join(cell(s, t, n, "reconstruct_systematic_ms_median")
                                        if s in SYSTEMATIC else "" for s in schemes) + " |")
        lines += ["", "Without the authentication layer (ms): for the proposed scheme, sharing "
                  "minus the share digests and the signature, reconstruction minus signature "
                  "verification and digest checks; the baselines have no such layer:",
                  "", "| | " + " | ".join(LABEL[s] for s in schemes) + " |",
                  "|---|" + "---|" * len(schemes)]
        for t, n in params:
            lines.append(f"| Sharing, ({t},{n}) | " +
                         " | ".join(cell(s, t, n, "share_noauth_ms_median") for s in schemes) + " |")
            lines.append(f"| Reconstruction, ({t},{n}) | " + " | ".join(
                cell(s, t, n, "reconstruct_noauth_ms_median") for s in schemes) + " |")
        prop = [s for s in schemes if s in PROPOSED]
        if prop:
            lines += ["", f"Authentication layer of the proposed scheme alone (ms; signature "
                      f"{sig}):", "",
                      "| | " + " | ".join(LABEL[s] for s in prop) + " |",
                      "|---|" + "---|" * len(prop)]
            for t, n in params:
                for lab, key in (("Share digests (SHA3-256, n shares)", "hash_ms_median"),
                                 ("Signature", "sign_ms_median"),
                                 ("Signature verification", "verify_ms_median"),
                                 ("Digest checks (t shares)", "check_digests_ms_median")):
                    lines.append(f"| {lab}, ({t},{n}) | " +
                                 " | ".join(cell(s, t, n, key) for s in prop) + " |")
        lines += ["", "Dispersal and recovery steps alone (ms; the rest is codec, AES, hashing and "
                  "signature for the proposed scheme, encoding and permutation for the baselines):",
                  "", "| | " + " | ".join(LABEL[s] for s in schemes) + " |",
                  "|---|" + "---|" * len(schemes)]
        for t, n in params:
            lines.append(f"| Dispersal, ({t},{n}) | " +
                         " | ".join(cell(s, t, n, "disperse_ms_median") for s in schemes) + " |")
            lines.append(f"| Recovery, random t shares, ({t},{n}) | " +
                         " | ".join(cell(s, t, n, "recover_ms_median") for s in schemes) + " |")
            if any(x in schemes for x in SYSTEMATIC):
                lines.append(f"| Recovery, t systematic shares, ({t},{n}) | " + " | ".join(
                    cell(s, t, n, "recover_systematic_ms_median") if s in SYSTEMATIC else ""
                    for s in schemes) + " |")
                lines.append(f"| Recovery, t non-systematic shares, ({t},{n}) | " + " | ".join(
                    cell(s, t, n, "recover_worst_ms_median") if s in SYSTEMATIC else ""
                    for s in schemes) + " |")
        lines.append("")
        lines.append("Share size as a percentage of the image (pixel data):")
        lines.append("")
        for t, n in params:
            lines.append(f"* ({t},{n}): " + ", ".join(
                f"{LABEL[s]} {cell(s, t, n, 'share_pct_of_image', '%')}" for s in schemes))
        lines.append("")
    path.write_text("\n".join(lines))


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--images", nargs="*", help="DICOM files or directories")
    p.add_argument("--max-files", type=int, default=0, help="limit files per directory")
    p.add_argument("--synthetic", default=None,
                   help=f"comma-separated synthetic kinds: {','.join(synthetic.KINDS)}")
    p.add_argument("--schemes", default=",".join(ALL_SCHEMES),
                   help=f"comma-separated, from {','.join(ALL_SCHEMES)}")
    p.add_argument("--params", nargs="*", help="(t,n) pairs such as 4,8 32,64 (default)")
    p.add_argument("--sweep", action="store_true", help=f"add t in {SWEEP_T} with n = 2t")
    p.add_argument("--codecs", default="jpegls,j2k,deflate",
                   help="codecs for the proposed scheme")
    p.add_argument("--table-codec", default="jpegls", help="codec shown in tables.md")
    p.add_argument("--depth", choices=["native", "8bit"], default="native",
                   help="native bit depth, or the 8-bit version of each image")
    p.add_argument("--reps", type=int, default=10)
    p.add_argument("--warmup", type=int, default=2)
    p.add_argument("--threads", type=int, default=1, help="threads for dispersal / recovery")
    p.add_argument("--sig", default="ML-DSA-65", help="ML-DSA-44/65/87 or SLH-DSA-SHA2-128s, ...")
    p.add_argument("--pad", default="none", help="length padding: none, pow2, pow2:K, <bytes>")
    p.add_argument("--from", dest="from_", choices=["t", "all"], default="t",
                   help="reconstruct from t random shares (default) or from all n")
    p.add_argument("--scalar", action="store_true", help="disable SIMD GF(2^8) kernels")
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--out", default="results")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m mss.bench", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    add_arguments(p)
    return run(p.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
