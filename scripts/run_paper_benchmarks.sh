#!/usr/bin/env bash
# Benchmarks for the paper (Tables "times", "costs" and "results").
#
#   bash scripts/run_paper_benchmarks.sh /path/to/dicom/folder [more folders or files...]
#
# Without arguments it uses the synthetic phantoms. Results go to results/<timestamp>/,
# each run with summary.csv, phases.csv, runs.jsonl, env.json and tables.md.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$HERE/results/$(date +%Y%m%d-%H%M%S)}"
REPS="${REPS:-20}"
export PYTHONPATH="$HERE/python${PYTHONPATH:+:$PYTHONPATH}"

if [ "$#" -gt 0 ]; then
  SRC=(--images "$@")
  # For the sweep over t: one image per class (first file of each subfolder
  # of the first argument, e.g. CT/, MR/, XRAY/, MG/), to keep it short.
  SWEEP_SRC=(--images)
  if [ -d "$1" ]; then
    for d in "$1"/*/; do
      f="$(find "$d" -type f -name '*.dcm' | sort | head -1)"
      if [ -n "$f" ]; then SWEEP_SRC+=("$f"); fi
    done
  fi
  [ "${#SWEEP_SRC[@]}" -gt 1 ] || SWEEP_SRC=(--images "$@")
else
  SRC=(--synthetic ct,mr,xray,us_rgb)
  SWEEP_SRC=("${SRC[@]}")
fi
COMMON=(--reps "$REPS" --warmup 3 --threads 1)

# Optional codecs (HTJ2K via OpenJPH, JPEG XL via libjxl) are used if built.
have() { python3 -c "import sys; from mss import _mss; sys.exit(0 if _mss.codec_available('$1') else 1)"; }
NATIVE_CODECS=jpegls,j2k,deflate
ALL_CODECS=jpegls,j2k,deflate
if have htj2k; then NATIVE_CODECS=jpegls,htj2k,j2k,deflate; ALL_CODECS=jpegls,htj2k,j2k,deflate; fi
if have jxl; then ALL_CODECS=$ALL_CODECS,jxl; fi
echo "codecs: times_native $NATIVE_CODECS; codecs $ALL_CODECS"

# 1. Table "times": all five schemes, (t,n) = (4,8) and (32,64), native bit depth.
#    The proposed scheme with JPEG-LS, JPEG 2000 and deflate.
python3 -m mss bench "${SRC[@]}" "${COMMON[@]}" --params 4,8 32,64 \
  --schemes practical,systematic,asymptotic,thien-lin,kanso-ghebleh --codecs $NATIVE_CODECS \
  --depth native --out "$OUT/times_native"

# 1b. Codec comparison: practical scheme with every lossless codec built in.
python3 -m mss bench "${SRC[@]}" "${COMMON[@]}" --params 4,8 32,64 \
  --schemes practical --codecs $ALL_CODECS --depth native --out "$OUT/codecs"

# 2. The same on the 8-bit versions of the images (the setting of the original schemes).
python3 -m mss bench "${SRC[@]}" "${COMMON[@]}" --params 4,8 32,64 \
  --schemes practical,systematic,asymptotic,thien-lin,kanso-ghebleh --codecs $NATIVE_CODECS \
  --depth 8bit --out "$OUT/times_8bit"

# 3. Running time as a function of t (n = 2t), proposed scheme with JPEG-LS (and HTJ2K).
SWEEP_CODECS=jpegls
if have htj2k; then SWEEP_CODECS=jpegls,htj2k; fi
python3 -m mss bench "${SWEEP_SRC[@]}" "${COMMON[@]}" --params 4,8 --sweep \
  --schemes practical,systematic,asymptotic --codecs $SWEEP_CODECS --out "$OUT/sweep"

# 4. Practical instantiation with the portable table-lookup GF(2^8) kernel (no SIMD).
python3 -m mss bench "${SRC[@]}" "${COMMON[@]}" --params 4,8 32,64 \
  --schemes practical,systematic --codecs jpegls --scalar --out "$OUT/times_scalar"

# 4b. Leakage of Kanso-Ghebleh shares to t-1 participants (8-bit images).
if [ "$#" -gt 0 ]; then
  python3 -m mss.leakage --images "$@" --t 2 3 4 5 6 8 10 12 --trials 3 --out "$OUT/leakage"
fi

# 5. Tables per image class (CT, MRI, X-ray, mammography).
python3 -m mss.report "$OUT/times_native" "$OUT/times_8bit" "$OUT/codecs" --out "$OUT/report.md"
if have htj2k; then
  python3 -m mss.report "$OUT/times_native" "$OUT/times_8bit" "$OUT/codecs" --codec htj2k --out "$OUT/report_htj2k.md"
fi

echo "done: $OUT (tables in $OUT/report.md)"
