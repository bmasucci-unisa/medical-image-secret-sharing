"""Synthetic DICOM images for testing and benchmarking.

The images are phantoms with realistic value ranges and noise, so that the
lossless codecs reach compression ratios similar to those of real data. They
are written with pydicom in Explicit VR Little Endian (uncompressed).
"""

from __future__ import annotations

import io
from pathlib import Path

import numpy as np

KINDS = {
    # name: (rows, cols, frames, samples, bits_allocated, bits_stored, modality)
    "ct": (512, 512, 1, 1, 16, 12, "CT"),
    "mr": (256, 256, 1, 1, 16, 12, "MR"),
    "mr_multiframe": (256, 256, 16, 1, 16, 12, "MR"),
    "xray": (2048, 2048, 1, 1, 16, 14, "DX"),
    "us_rgb": (480, 640, 1, 3, 8, 8, "US"),
    "ct_8bit": (512, 512, 1, 1, 8, 8, "CT"),
}


def _phantom(rows: int, cols: int, rng: np.random.Generator) -> np.ndarray:
    """A head/body-like phantom in [0, 1] with structures and noise."""
    y, x = np.mgrid[-1:1:rows * 1j, -1:1:cols * 1j]
    img = np.zeros((rows, cols))
    body = (x / 0.85) ** 2 + (y / 0.95) ** 2 < 1
    img[body] = 0.45
    shell = body & ~((x / 0.78) ** 2 + (y / 0.88) ** 2 < 1)
    img[shell] = 0.95  # bone
    for cx, cy, r, v in [(-0.35, 0.0, 0.22, 0.15), (0.35, 0.0, 0.22, 0.15),
                         (0.0, -0.45, 0.12, 0.6), (0.1, 0.4, 0.08, 0.7)]:
        img[(x - cx) ** 2 + (y - cy) ** 2 < r * r] = v
    img += 0.04 * np.sin(6 * x) * body          # smooth shading
    img += rng.normal(0, 0.012, img.shape) * body  # acquisition noise
    return np.clip(img, 0, 1)


def make_dataset(kind: str = "ct", seed: int = 0):
    import pydicom
    from pydicom.dataset import Dataset, FileMetaDataset
    from pydicom.uid import ExplicitVRLittleEndian, generate_uid

    rows, cols, frames, spp, ba, bs, modality = KINDS[kind]
    rng = np.random.default_rng(seed)
    maxv = (1 << bs) - 1
    if spp == 1:
        stack = [(_phantom(rows, cols, rng) * maxv).round() for _ in range(frames)]
        arr = np.stack(stack).astype(np.uint16 if ba == 16 else np.uint8)
    else:
        g = _phantom(rows, cols, rng)
        rgb = np.stack([g, g * 0.8 + 0.1 * rng.random(g.shape), g ** 1.5], axis=-1)
        arr = (np.clip(rgb, 0, 1) * maxv).round().astype(np.uint8)[None]
    if frames == 1:
        arr = arr[0]

    meta = FileMetaDataset()
    meta.MediaStorageSOPClassUID = {
        "CT": "1.2.840.10008.5.1.4.1.1.2", "MR": "1.2.840.10008.5.1.4.1.1.4",
        "DX": "1.2.840.10008.5.1.4.1.1.1.1", "US": "1.2.840.10008.5.1.4.1.1.6.1",
    }[modality]
    meta.MediaStorageSOPInstanceUID = generate_uid()
    meta.TransferSyntaxUID = ExplicitVRLittleEndian

    ds = Dataset()
    ds.file_meta = meta
    ds.SOPClassUID = meta.MediaStorageSOPClassUID
    ds.SOPInstanceUID = meta.MediaStorageSOPInstanceUID
    ds.StudyInstanceUID = generate_uid()
    ds.SeriesInstanceUID = generate_uid()
    ds.Modality = modality
    ds.PatientName = "Synthetic^Phantom"
    ds.PatientID = f"SYN{seed:04d}"
    ds.StudyDescription = f"Synthetic {kind} phantom"
    ds.Rows, ds.Columns = rows, cols
    if frames > 1:
        ds.NumberOfFrames = frames
    ds.SamplesPerPixel = spp
    ds.PhotometricInterpretation = "MONOCHROME2" if spp == 1 else "RGB"
    if spp > 1:
        ds.PlanarConfiguration = 0
    ds.BitsAllocated, ds.BitsStored, ds.HighBit = ba, bs, bs - 1
    ds.PixelRepresentation = 0
    if modality == "CT":
        ds.RescaleIntercept, ds.RescaleSlope = -1024, 1
    ds.PixelData = arr.tobytes()
    return ds


def make_bytes(kind: str = "ct", seed: int = 0) -> bytes:
    import pydicom

    buf = io.BytesIO()
    pydicom.dcmwrite(buf, make_dataset(kind, seed), enforce_file_format=True)
    return buf.getvalue()


def write_all(out_dir: str | Path, kinds=None, seed: int = 0) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    for k in kinds or KINDS:
        p = out / f"synthetic_{k}.dcm"
        p.write_bytes(make_bytes(k, seed))
        paths.append(p)
    return paths
