#!/usr/bin/env python3
"""Download a small, reproducible sample of public DICOM images for the benchmarks.

The images come from the NCI Imaging Data Commons (IDC), which mirrors The
Cancer Imaging Archive (TCIA) collections in a public, no-login bucket
(s3://idc-open-data, read over HTTPS). Only collections under CC BY 3.0 / 4.0
and only uncompressed transfer syntaxes (Explicit / Implicit VR Little
Endian) are used, so that every codec can be compared on native pixel data.

    pip install idc-index
    python3 scripts/fetch_public_data.py --out ../data/public

Writes <out>/<modality>/<collection>/<patient>_<series>_<instance>.dcm, plus
MANIFEST.csv (one row per file, with SHA-256) and SOURCES.md (licences and
the citations that the licences require). The selection is deterministic for
a given IDC index version (recorded in SOURCES.md).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
import urllib.request
from pathlib import Path

BUCKET = "https://idc-open-data.s3.amazonaws.com"
UNCOMPRESSED = ["Explicit VR Little Endian", "Implicit VR Little Endian"]

# (folder, collection, modality, series to take, instances per series)
PLAN = [
    ("CT", "lidc_idri", "CT", 2, 5),
    ("CT", "covid_19_ny_sbu", "CT", 2, 5),
    ("MR", "upenn_gbm", "MR", 2, 5),
    ("MR", "prostatex", "MR", 2, 5),
    ("XRAY", "covid_19_ny_sbu", "CR", 2, 1),
    ("XRAY", "covid_19_ny_sbu", "DX", 2, 1),
    ("XRAY", "covid_19_ar", "DX", 2, 1),
    ("MG", "cmmd", "MG", 2, 2),
]

# Dataset titles; the exact citation (authors, year, version) is given on the
# DOI landing page of each collection and should be copied from there.
CITATIONS = {
    "lidc_idri": "Data From LIDC-IDRI. The Cancer Imaging Archive. "
                 "https://doi.org/10.7937/K9/TCIA.2015.LO9QL9SX",
    "covid_19_ny_sbu": "Stony Brook University COVID-19 Positive Cases (COVID-19-NY-SBU). The "
                       "Cancer Imaging Archive. https://doi.org/10.7937/TCIA.BBAG-2923",
    "upenn_gbm": "Multi-parametric magnetic resonance imaging (mpMRI) scans for de novo "
                 "Glioblastoma (GBM) patients from the University of Pennsylvania Health System "
                 "(UPENN-GBM). The Cancer Imaging Archive. https://doi.org/10.7937/TCIA.709X-DN49",
    "prostatex": "ProstateX Challenge data (SPIE-AAPM-NCI PROSTATEx). The Cancer Imaging "
                 "Archive. https://doi.org/10.7937/K9TCIA.2017.MURS5CL",
    "covid_19_ar": "Chest imaging with clinical and genomic correlates representing a rural "
                   "COVID-19 positive population (COVID-19-AR). The Cancer Imaging Archive. "
                   "https://doi.org/10.7937/TCIA.2020.PY71-5978",
    "cmmd": "The Chinese Mammography Database (CMMD). The Cancer Imaging Archive. "
            "https://doi.org/10.7937/TCIA.EQDE-4B16",
}


def list_instances(series_uuid: str) -> list[str]:
    keys, token = [], None
    while True:
        url = f"{BUCKET}/?list-type=2&prefix={series_uuid}/"
        if token:
            url += "&continuation-token=" + urllib.parse.quote(token)
        xml = urllib.request.urlopen(url, timeout=60).read().decode()
        keys += re.findall(r"<Key>([^<]+\.dcm)</Key>", xml)
        m = re.search(r"<NextContinuationToken>([^<]+)</NextContinuationToken>", xml)
        if not m:
            return sorted(keys)
        token = m.group(1)


def main() -> int:
    import urllib.parse  # noqa: F401  (used in list_instances)

    from idc_index import index

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="data/public")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    client = index.IDCClient()
    df = client.index
    df = df[df.transfer_syntax_name.isin(UNCOMPRESSED)]
    rows = []
    for folder, coll, mod, nseries, ninst in PLAN:
        sel = df[(df.collection_id == coll) & (df.Modality == mod)]
        sel = sel[sel.license_short_name.str.startswith("CC BY") &
                  ~sel.license_short_name.str.contains("NC")]
        sel = sel.sort_values("SeriesInstanceUID").drop_duplicates("PatientID")
        if ninst > 1:
            sel = sel[sel.instanceCount >= ninst]
        sel = sel.head(nseries)
        for _, s in sel.iterrows():
            keys = list_instances(s.crdc_series_uuid)
            # Evenly spaced instances of the series (keys are random UUIDs, so
            # these are effectively random slices of the volume).
            step = max(1, len(keys) // ninst)
            for key in keys[::step][:ninst]:
                inst = Path(key).stem
                dest = out / folder / coll / f"{s.PatientID}_{s.crdc_series_uuid[:8]}_{inst[:8]}.dcm"
                dest.parent.mkdir(parents=True, exist_ok=True)
                if not dest.exists():
                    data = urllib.request.urlopen(f"{BUCKET}/{key}", timeout=300).read()
                    dest.write_bytes(data)
                data = dest.read_bytes()
                rows.append({
                    "file": str(dest.relative_to(out)), "collection": coll, "modality": mod,
                    "license": s.license_short_name, "doi": s.source_DOI,
                    "patient_id": s.PatientID, "series_uid": s.SeriesInstanceUID,
                    "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    "url": f"{BUCKET}/{key}",
                })
                print(f"{rows[-1]['file']}  {len(data):>10d} B", flush=True)

    with open(out / "MANIFEST.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    version = getattr(client, "get_idc_version", lambda: "unknown")()
    lines = [
        "# Public DICOM sample: sources and licences", "",
        f"Downloaded with `scripts/fetch_public_data.py` from the NCI Imaging Data Commons "
        f"(IDC data release {version}), public bucket `s3://idc-open-data`, read over HTTPS. "
        "Only collections under CC BY licences (no NC) and uncompressed transfer syntaxes "
        "were selected. Each file is listed with its SHA-256 in `MANIFEST.csv`.", "",
        "All images are de-identified by TCIA. The CC BY licences require attribution: cite the "
        "dataset of each collection used (below), TCIA (Clark et al., 2013) and IDC "
        "(Fedorov et al., 2023).", "",
        "| Folder | Collection | Modality | Files | Licence | DOI |", "|---|---|---|---|---|---|",
    ]
    seen = {}
    for r in rows:
        k = (r["collection"], r["modality"])
        seen.setdefault(k, [r, 0])[1] += 1
    for (coll, mod), (r, cnt) in seen.items():
        folder = r["file"].split("/")[0]
        lines.append(f"| {folder} | {coll} | {mod} | {cnt} | {r['license']} | "
                     f"https://doi.org/{r['doi']} |")
    lines += ["", "## Citations", "",
              "Datasets (copy the full citation, with authors and year, from each DOI page):", ""]
    for coll in dict.fromkeys(r["collection"] for r in rows):
        lines.append(f"* {CITATIONS.get(coll, coll)}")
    lines += [
        "* Clark, K., et al. (2013). The Cancer Imaging Archive (TCIA): Maintaining and "
        "Operating a Public Information Repository. Journal of Digital Imaging, 26(6), "
        "1045-1057. https://doi.org/10.1007/s10278-013-9622-7",
        "* Fedorov, A., et al. (2023). National Cancer Institute Imaging Data Commons: Toward "
        "Transparency, Reproducibility, and Scalability in Imaging Artificial Intelligence. "
        "RadioGraphics, 43(12). https://doi.org/10.1148/rg.230180",
        "", "Licences: CC BY 3.0 https://creativecommons.org/licenses/by/3.0/ , "
        "CC BY 4.0 https://creativecommons.org/licenses/by/4.0/",
    ]
    (out / "SOURCES.md").write_text("\n".join(lines) + "\n")
    print(f"{len(rows)} files, {sum(r['bytes'] for r in rows) / 1e6:.1f} MB in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
