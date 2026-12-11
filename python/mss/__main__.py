"""Command line: python -m mss {keygen,share,reconstruct,synth,bench,info}."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import _mss, bench, scheme, synthetic


def cmd_keygen(a) -> int:
    pub, sec = scheme.keygen(a.alg)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "dealer.pub").write_bytes(pub)
    (out / "dealer.sec").write_bytes(sec)
    print(f"{_mss.canonical_sig_alg(a.alg)} key pair written to {out}/dealer.pub and dealer.sec "
          "(keep dealer.sec private)")
    return 0


def cmd_share(a) -> int:
    res = scheme.share_file(a.input, a.out, t=a.t, n=a.n, secret_key=Path(a.sec).read_bytes(),
                            image_id=a.id, codec=a.codec, pad=a.pad, threads=a.threads,
                            dispersal=a.dispersal)
    i = res.info
    print(f"{a.input}: {i['dicom_mode']} ({i['dicom_note']}), codec {i['codec_used']}, "
          f"file {i['file_bytes']} B -> |Z| {i['z_bytes']} B; {a.n} shares of {i['share_bytes']} B "
          f"in {a.out} (threshold {a.t}); {res.timings['total']:.2f} ms")
    return 0


def cmd_reconstruct(a) -> int:
    shares = list(a.shares)
    if a.dir:
        shares += sorted(str(p) for p in Path(a.dir).glob("share_*.mss"))
    lst = a.list or (str(Path(a.dir) / "list.msl") if a.dir else None)
    if not lst:
        print("give --list or --dir", file=sys.stderr)
        return 2
    res = scheme.reconstruct_files(shares, lst, Path(a.pub).read_bytes(), a.out, a.threads)
    for rj in res.rejected:
        print(f"REJECTED {rj['file']} (claims share {rj['claimed_index']}): {rj['reason']}",
              file=sys.stderr)
    if not res.ok:
        print(f"reconstruction failed: {res.error}", file=sys.stderr)
        return 1
    print(f"reconstructed {a.out} from shares {res.used} in {res.timings['total']:.2f} ms")
    if res.extra.get("systematic_used"):
        print(f"  ({res.extra['systematic_used']} of them systematic)")
    return 0


def cmd_synth(a) -> int:
    for p in synthetic.write_all(a.out, a.kinds.split(",") if a.kinds else None, a.seed):
        print(p)
    return 0


def cmd_info(a) -> int:
    print(json.dumps({"versions": dict(_mss.versions()),
                      "signature_algorithms": _mss.available_sig_algs()}, indent=2))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m mss", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="generate the dealer's signing key pair")
    k.add_argument("--alg", default="ML-DSA-65", help="ML-DSA-44/65/87, SLH-DSA-SHA2-128s, ...")
    k.add_argument("--out", default="keys")
    k.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("share", help="share a DICOM (or any) file")
    s.add_argument("input")
    s.add_argument("--out", required=True, help="output directory for the shares")
    s.add_argument("--t", type=int, required=True)
    s.add_argument("--n", type=int, required=True)
    s.add_argument("--sec", required=True, help="dealer secret key (from keygen)")
    s.add_argument("--id", default=None, help="image identifier (default: file name)")
    s.add_argument("--codec", default="jpegls", choices=["jpegls", "j2k", "htj2k", "jxl", "deflate", "none"])
    s.add_argument("--pad", default="none", help="length padding: none, pow2, pow2:K, <bytes>")
    s.add_argument("--threads", type=int, default=1)
    s.add_argument("--dispersal", default="vandermonde", choices=["vandermonde", "systematic", "fermat"],
                   help="systematic: shares 1..t carry ciphertext columns in clear")
    s.set_defaults(fn=cmd_share)

    r = sub.add_parser("reconstruct", help="verify shares and reconstruct the file")
    r.add_argument("shares", nargs="*", help="share files")
    r.add_argument("--dir", help="use every share_*.mss (and list.msl) in this directory")
    r.add_argument("--list", help="signed list (list.msl)")
    r.add_argument("--pub", required=True, help="dealer public key")
    r.add_argument("--out", required=True)
    r.add_argument("--threads", type=int, default=1)
    r.set_defaults(fn=cmd_reconstruct)

    y = sub.add_parser("synth", help="write synthetic DICOM phantoms")
    y.add_argument("--out", default="synthetic")
    y.add_argument("--kinds", default=None, help=",".join(synthetic.KINDS))
    y.add_argument("--seed", type=int, default=0)
    y.set_defaults(fn=cmd_synth)

    b = sub.add_parser("bench", help="benchmark harness (see python -m mss.bench -h)")
    bench.add_arguments(b)
    b.set_defaults(fn=bench.run)

    i = sub.add_parser("info", help="library versions and signature algorithms")
    i.set_defaults(fn=cmd_info)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
