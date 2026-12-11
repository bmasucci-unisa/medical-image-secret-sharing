#!/usr/bin/env bash
# One-command run on macOS (Apple Silicon): install, build, test, benchmark, report.
#
#   cd ".../An efficient lossless secret sharing scheme for medical images/implementation"
#   bash scripts/run_on_mac.sh
#
# Environment variables (all optional):
#   REPS=20          repetitions per configuration (default 20)
#   DATA=<dir>       DICOM images (default: ../data/public)
#   SKIP_INSTALL=1   do not run brew / pip
#   SKIP_TESTS=1     do not run the test suites
#   QUICK=1          smoke test: REPS=2 and only the CT images
#
# Results go to ../results/mac/<date-time>/ together with machine.txt and the logs.
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"          # .../implementation
ROOT="$(cd "$HERE/.." && pwd)"                    # project folder
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$ROOT/results/mac/$STAMP"
DATA="${DATA:-$ROOT/data/public}"
REPS="${REPS:-20}"
if [ "${QUICK:-0}" = "1" ]; then REPS=2; DATA="$DATA/CT"; fi
mkdir -p "$OUT"
LOG="$OUT/run.log"
exec > >(tee -a "$LOG") 2>&1

step() { printf '\n==== %s ====\n' "$*"; }

step "Checks"
[ "$(uname -s)" = "Darwin" ] || { echo "This script is for macOS."; exit 1; }
echo "arch: $(uname -m)"
if [ ! -d "$DATA" ]; then
  echo "Image folder not found: $DATA"
  echo "Copy the project's data/public folder next to implementation/, or set DATA=..."
  exit 1
fi
command -v brew >/dev/null || {
  echo "Homebrew is missing. Install it from https://brew.sh and run this script again."; exit 1; }

if [ "${SKIP_INSTALL:-0}" != "1" ]; then
  step "Homebrew packages"
  brew install cmake ninja openssl@3 liboqs charls openjpeg pybind11 python@3.12
  # Fast lossless codecs (optional): HTJ2K and JPEG XL. If OpenJPH is not
  # available from Homebrew, CMake downloads and builds it.
  brew install openjph || echo "openjph not installed from Homebrew: CMake will fetch it"
  brew install jpeg-xl || echo "jpeg-xl not installed: the JPEG XL codec will be skipped"
fi
export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
PY="$(brew --prefix python@3.12)/bin/python3.12"
[ -x "$PY" ] || PY="$(command -v python3)"

step "Python environment ($HERE/.venv)"
if [ ! -x "$HERE/.venv/bin/python" ]; then "$PY" -m venv "$HERE/.venv"; fi
# shellcheck disable=SC1091
source "$HERE/.venv/bin/activate"
if [ "${SKIP_INSTALL:-0}" != "1" ]; then
  python -m pip install --quiet --upgrade pip
  python -m pip install --quiet -r "$HERE/requirements.txt"
fi

step "Build (Release, clean)"
cd "$HERE"
rm -rf build
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$(brew --prefix)" \
      -DPython_EXECUTABLE="$(command -v python)" 2>&1 | tee "$OUT/cmake.log" | tail -3
cmake --build build 2>&1 | tee "$OUT/build.log" | tail -3

if [ "${SKIP_TESTS:-0}" != "1" ]; then
  step "C++ tests"
  ./build/mss_tests 2>&1 | tee "$OUT/tests_cpp.log" | tail -15
  step "Python tests"
  python -m pytest python/tests -q -p no:cacheprovider 2>&1 | tee "$OUT/tests_python.log" | tail -3
fi

step "Machine"
{
  echo "date: $(date)"
  echo "model: $(sysctl -n hw.model 2>/dev/null)"
  echo "cpu: $(sysctl -n machdep.cpu.brand_string 2>/dev/null)"
  echo "cores: $(sysctl -n hw.ncpu) (performance: $(sysctl -n hw.perflevel0.physicalcpu 2>/dev/null || echo ?))"
  echo "memory: $(( $(sysctl -n hw.memsize) / 1073741824 )) GB"
  sw_vers
  echo "power: $(pmset -g batt 2>/dev/null | head -1)"
  echo "compiler: $(c++ --version | head -1)"
  PYTHONPATH="$HERE/python" python -m mss info
} | tee "$OUT/machine.txt"
KERNEL="$(PYTHONPATH="$HERE/python" python -c 'from mss import _mss; print(_mss.kernel_name())')"
echo "GF(2^8) kernel: $KERNEL"
[ "$KERNEL" = "neon" ] || [ "$(uname -m)" != "arm64" ] || echo "WARNING: expected the NEON kernel"

step "Benchmarks (REPS=$REPS, images in $DATA); keep the Mac on AC power and idle"
# caffeinate keeps the Mac awake for the whole run.
caffeinate -dimsu env OUT="$OUT" REPS="$REPS" bash "$HERE/scripts/run_paper_benchmarks.sh" "$DATA"

step "Done"
echo "Results: $OUT"
echo "Tables:  $OUT/report.md"
