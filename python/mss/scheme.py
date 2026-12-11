"""File-level orchestration: share a DICOM (or any) file into a directory of
shares plus a signed digest list, and reconstruct it with verification.

Layout of a share directory:
    share_001.mss ... share_NNN.mss   one file per participant (sigma_j)
    list.msl                          the signed list Sigma (public)
    manifest.json                     non-secret summary (sizes, parameters)
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import _mss, dicom_io


@dataclass
class ShareOutcome:
    shares: list[bytes]
    signed_list: bytes
    info: dict
    timings: dict
    wall_ms: float


@dataclass
class ReconstructOutcome:
    ok: bool
    file_bytes: bytes | None
    error: str
    accepted: list[int]
    used: list[int]
    rejected: list[dict]
    timings: dict
    wall_ms: float = 0.0
    extra: dict = field(default_factory=dict)


def keygen(alg: str = "ML-DSA-65") -> tuple[bytes, bytes]:
    """Dealer key pair (public, secret), as serialized key files."""
    return _mss.keygen(alg)


def share_bytes(data: bytes, *, t: int, n: int, secret_key: bytes, image_id: str,
                codec: str = "jpegls", pad: str = "none", threads: int = 1,
                deflate_level: int = 6, dispersal: str = "vandermonde") -> ShareOutcome:
    img, dinfo = dicom_io.load_bytes(data)
    t0 = time.perf_counter()
    r = _mss.share(img, image_id, t, n, secret_key, codec=codec, pad=pad, threads=threads,
                   deflate_level=deflate_level, dispersal=dispersal)
    wall = (time.perf_counter() - t0) * 1e3
    info = {
        "id": image_id, "t": t, "n": n, "dispersal": dispersal, "codec_requested": codec, "codec_used": r["codec_used"],
        "coded_bits": r["coded_bits"], "pad": pad, "file_bytes": len(data),
        "pixel_bytes": dinfo.pixel_bytes, "dicom_mode": dinfo.mode, "dicom_note": dinfo.reason,
        "z_bytes": r["z_len"], "y_bytes": r["y_len"],
        "metadata_compressed": r["metadata_compressed"], "pixels_compressed": r["pixels_compressed"],
        "share_bytes": len(r["shares"][0]), "signed_list_bytes": len(r["signed_list"]),
        "kernel": _mss.kernel_name(),
    }
    return ShareOutcome(list(r["shares"]), r["signed_list"], info, dict(r["timings"]), wall)


def reconstruct_bytes(shares: list[bytes], signed_list: bytes, public_key: bytes,
                      threads: int = 1) -> ReconstructOutcome:
    t0 = time.perf_counter()
    r = _mss.reconstruct(shares, signed_list, public_key, threads=threads)
    wall = (time.perf_counter() - t0) * 1e3
    data = dicom_io.rebuild(r["image"]) if r["ok"] else None
    return ReconstructOutcome(r["ok"], data, r["error"], list(r["accepted"]), list(r["used"]),
                              list(r["rejected"]), dict(r["timings"]), wall,
                              {"systematic_used": r["systematic_used"]})


def share_file(path: str | Path, out_dir: str | Path, *, t: int, n: int, secret_key: bytes,
               image_id: str | None = None, **kw) -> ShareOutcome:
    path, out = Path(path), Path(out_dir)
    res = share_bytes(path.read_bytes(), t=t, n=n, secret_key=secret_key,
                      image_id=image_id or path.name, **kw)
    out.mkdir(parents=True, exist_ok=True)
    for j, s in enumerate(res.shares, 1):
        (out / f"share_{j:03d}.mss").write_bytes(s)
    (out / "list.msl").write_bytes(res.signed_list)
    (out / "manifest.json").write_text(json.dumps({**res.info, "timings_ms": res.timings}, indent=2))
    return res


def reconstruct_files(share_paths: list[str | Path], list_path: str | Path,
                      public_key: bytes, out_path: str | Path | None = None,
                      threads: int = 1) -> ReconstructOutcome:
    shares = [Path(p).read_bytes() for p in share_paths]
    res = reconstruct_bytes(shares, Path(list_path).read_bytes(), public_key, threads)
    for rj in res.rejected:
        rj["file"] = str(share_paths[rj["position"]])
    if res.ok and out_path is not None:
        Path(out_path).write_bytes(res.file_bytes)
    return res
