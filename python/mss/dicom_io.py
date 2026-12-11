"""DICOM <-> ImageData conversion, bit exact at the file level.

The DICOM file is split into its pixel data value (the "image" I) and
everything else (the "metadata" M): the header, any elements after the pixel
data, and the file preamble. Reconstruction puts the pixel bytes back at the
same offset, so the rebuilt file is byte-for-byte identical to the input.

Files whose pixel data are encapsulated (already compressed transfer
syntaxes), files without pixel data, and anything that is not DICOM are kept
as a single opaque blob, compressed with deflate.

metadata layout (all integers little endian):
    b"MSSDCM1" | mode u8 | ...
    mode 0 (split):  pixel_offset u64 | excess_len u64 | excess bytes | rest of file
    mode 1 (opaque): the whole file
"""

from __future__ import annotations

import io
import struct
import warnings
from dataclasses import dataclass
from pathlib import Path

from . import _mss

MAGIC = b"MSSDCM1"
MODE_SPLIT = 0
MODE_OPAQUE = 1


@dataclass
class DicomInfo:
    mode: str              # "split" or "opaque"
    reason: str            # why opaque, or a description
    file_bytes: int
    pixel_bytes: int
    rows: int = 0
    cols: int = 0
    frames: int = 0
    samples: int = 0
    bits_allocated: int = 0
    bits_stored: int = 0
    transfer_syntax: str = ""
    modality: str = ""


def _opaque(data: bytes, reason: str) -> tuple[_mss.ImageData, DicomInfo]:
    img = _mss.ImageData()
    img.metadata = MAGIC + bytes([MODE_OPAQUE]) + data
    return img, DicomInfo("opaque", reason, len(data), 0)


def _pixel_element_offset(tell: int | None, data: bytes, pixel: bytes) -> int | None:
    """Offset of the pixel data value in the file, verified byte for byte."""
    if tell is not None and data[tell:tell + len(pixel)] == pixel:
        return tell
    tag = b"\xe0\x7f\x10\x00"
    start = 0
    while True:
        i = data.find(tag, start)
        if i < 0:
            return None
        for hdr in (12, 8):  # explicit VR (tag, VR, 00 00, u32) / implicit VR (tag, u32)
            off = i + hdr
            if (struct.unpack_from("<I", data, off - 4)[0] == len(pixel)
                    and data[off:off + len(pixel)] == pixel):
                return off
        start = i + 1


def load_bytes(data: bytes) -> tuple[_mss.ImageData, DicomInfo]:
    """Split DICOM file bytes into an ImageData (pixels + metadata)."""
    import pydicom

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            ds = pydicom.dcmread(io.BytesIO(data), force=True)
            return _split(ds, data)
        except Exception as e:  # noqa: BLE001 - anything unusual is kept opaque
            return _opaque(data, f"not split ({e.__class__.__name__}: {e})")


def _split(ds, data: bytes) -> tuple[_mss.ImageData, DicomInfo]:
    if "PixelData" not in ds:
        return _opaque(data, "no pixel data")
    ts = str(getattr(getattr(ds, "file_meta", None), "TransferSyntaxUID", "") or "")
    raw = ds.get_item("PixelData")  # before conversion: still knows its file offset
    tell = getattr(raw, "value_tell", None)
    if getattr(raw, "length", 0) == 0xFFFFFFFF or getattr(raw, "is_undefined_length", False):
        return _opaque(data, f"encapsulated (compressed) pixel data, transfer syntax {ts}")
    pixel = bytes(ds.PixelData)
    off = _pixel_element_offset(tell, data, pixel)
    if off is None:
        return _opaque(data, "pixel data not found in the file")

    try:
        rows = int(ds.get("Rows", 0))
        cols = int(ds.get("Columns", 0))
        frames = int(ds.get("NumberOfFrames", 1) or 1)
        spp = int(ds.get("SamplesPerPixel", 1))
        ba = int(ds.get("BitsAllocated", 8))
        bs = int(ds.get("BitsStored", ba))
        planar = int(ds.get("PlanarConfiguration", 0)) if spp > 1 else 0
    except (TypeError, ValueError) as e:
        return _opaque(data, f"invalid image geometry ({e})")

    if ba % 8 == 0 and rows and cols:
        expected = rows * cols * frames * spp * (ba // 8)
    else:
        expected = len(pixel)  # e.g. 1-bit data: kept as-is, deflated
    if expected > len(pixel):
        return _opaque(data, "pixel data shorter than its declared geometry")
    core, excess = pixel[:expected], pixel[expected:]

    img = _mss.ImageData()
    img.width, img.height, img.frames = cols, rows, frames
    img.samples, img.bits_allocated, img.planar = spp, ba, planar
    img.pixels = core
    rest = data[:off] + data[off + len(pixel):]
    img.metadata = (MAGIC + bytes([MODE_SPLIT]) + struct.pack("<QQ", off, len(excess))
                    + excess + rest)
    info = DicomInfo("split", "native pixel data", len(data), len(core), rows, cols, frames,
                     spp, ba, bs, ts, str(ds.get("Modality", "")))
    return img, info


def load(path: str | Path) -> tuple[_mss.ImageData, DicomInfo]:
    return load_bytes(Path(path).read_bytes())


def rebuild(img: _mss.ImageData) -> bytes:
    """Inverse of load_bytes: the original file, byte for byte."""
    meta = img.metadata
    if not meta.startswith(MAGIC):
        raise ValueError("metadata was not produced by mss.dicom_io")
    mode = meta[len(MAGIC)]
    body = meta[len(MAGIC) + 1:]
    if mode == MODE_OPAQUE:
        return body
    if mode != MODE_SPLIT:
        raise ValueError("unknown metadata mode")
    off, nexcess = struct.unpack_from("<QQ", body, 0)
    excess = body[16:16 + nexcess]
    rest = body[16 + nexcess:]
    return rest[:off] + img.pixels + excess + rest[off:]
