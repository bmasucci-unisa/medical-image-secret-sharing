# Lossless secret sharing of medical images

This repository contains the implementation and the benchmarks of the paper

> S. De Santis and B. Masucci, *Analysis and Improvement of a Lossless Secret
> Image Sharing Scheme for Medical Images*, submitted to the Journal of Visual
> Communication and Image Representation.

Section, table, figure and algorithm numbers below refer to the submitted
version of the paper.

It implements the practical instantiation of the scheme in Section 5 of the
paper (Algorithms 1 and 2), its systematic variant (paragraph "Systematic
dispersal" of Section 7.2), the asymptotic instantiation based on Fermat
number transforms, and the two earlier schemes the paper compares against,
Thien–Lin and Kanso–Ghebleh. A single benchmark harness runs all of them on
the same images, for the tables and figures of Section 7.

This is research code, written to evaluate the scheme in the paper. It has
not been audited and is not meant for clinical use.

| Step (Algorithm 1) | Implementation |
|---|---|
| Z ← Comp(I, M), with optional length padding | `cpp/src/codec.cpp`: JPEG-LS (CharLS), lossless JPEG 2000 (OpenJPEG, reversible 5/3), lossless HTJ2K (OpenJPH, `cpp/src/codec_extra.cpp`), lossless JPEG XL (libjxl, effort 1), deflate (zlib) or none for the pixels; the metadata are always deflated |
| fresh K (32 B) and nonce ν (12 B); (Y, τ) ← AES-256-GCM_K(ν, Z; AD = (id, t, n)) | `cpp/src/crypto.cpp` (OpenSSL EVP) |
| Rabin IDA of Y over GF(2^8), blocks of t bytes, evaluated at x_1..x_n (or systematic) | `cpp/src/ida.cpp`, `cpp/src/gf256.cpp` |
| κ_j ← Shamir_{t,n}(K), bytewise over GF(2^8) | `cpp/src/shamir.cpp` |
| salts s_j (32 B), σ_j, H = SHA3-256 | `cpp/src/scheme.cpp` |
| Σ ← Sig(id, H(σ_1), …, H(σ_n)), with ML-DSA (default ML-DSA-65) or SLH-DSA | `cpp/src/crypto.cpp` (liboqs) |

Reconstruction (Algorithm 2) is in `mss::reconstruct_image` in
`cpp/src/scheme.cpp`. It first verifies Σ. It then drops every share whose
digest differs from its signed entry and names that share's owner. With at
least t valid shares, it interpolates K at 0 and inverts the t×t Vandermonde
matrix once, recovers Y, and decrypts it. If the tag check fails, the result
is ⊥. Otherwise it decompresses Z.

The finite field is the AES field, GF(2)[x]/(x^8+x^4+x^3+x+1). The default
points are x_j = j, so n ≤ 255.

## Layout

```
CMakeLists.txt              builds libmss_core, the `mss` CLI, the C++ tests, the Python module
cpp/include/mss/*.hpp       public headers (gf256, ida, fnt, shamir, crypto, codec, scheme, bytes)
cpp/src/*.cpp               the core; baselines.cpp holds Thien-Lin and Kanso-Ghebleh,
                            fnt.cpp the asymptotic instantiation (FNT over GF(2^16+1))
cpp/tools/mss_cli.cpp       C++ command line (raw images and opaque files)
cpp/tests/test_core.cpp     C++ tests (GF, IDA, systematic IDA, FNT, Shamir, GCM, codecs, baselines,
                            roundtrip, tampering)
python/bindings.cpp         pybind11 module, built as python/mss/_mss*.so
python/mss/                 orchestration: DICOM I/O, file-level API, CLI, benchmark harness
python/tests/               pytest: bit-exact DICOM roundtrips, tampering, systematic and FNT variants,
                            baselines, CLI end to end
scripts/run_paper_benchmarks.sh   the benchmark runs for the paper
```

## Dependencies

* A C++17 compiler, CMake ≥ 3.18 and preferably Ninja
* OpenSSL ≥ 3.0, for AES-256-GCM, SHA3-256 and the CSPRNG
* liboqs ≥ 0.12, for ML-DSA and SLH-DSA (developed with 0.16.0). If CMake
  cannot find liboqs, it downloads and builds liboqs 0.16.0 itself (needs git
  and network access; turn this off with `-DMSS_FETCH_LIBOQS=OFF`).
* CharLS 2.x (JPEG-LS), OpenJPEG 2.x (JPEG 2000), zlib
* Optional fast codecs: OpenJPH (HTJ2K, developed with 0.33.0) and libjxl
  ≥ 0.9 (JPEG XL). If OpenJPH is not installed, CMake
  downloads and builds OpenJPH 0.33.0 (`-DMSS_WITH_HTJ2K=OFF` turns it off).
  libjxl is used if found (`-DMSS_WITH_JXL=OFF` turns it off). A codec that
  was not built is reported by `_mss.codec_available()` and skipped by the
  benchmark scripts.
* Python ≥ 3.9 with `numpy`, `pydicom`, `pybind11` and `pytest`
  (`pip install -r requirements.txt`)

**Ubuntu / Debian**
```bash
sudo apt install build-essential cmake ninja-build git libssl-dev zlib1g-dev \
                 libcharls-dev libopenjp2-7-dev pybind11-dev python3-pip
pip install -r requirements.txt
# liboqs is not packaged on Ubuntu 24.04: CMake fetches it automatically.
```

**macOS (Homebrew)**
```bash
brew install cmake ninja openssl@3 liboqs charls openjpeg pybind11
brew install openjph jpeg-xl      # optional: HTJ2K and JPEG XL
pip3 install -r requirements.txt
export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
```
On Apple Silicon the GF(2^8) kernel uses NEON.

**Windows**: use vcpkg (`openssl liboqs charls openjpeg zlib pybind11`) and
pass `-DCMAKE_TOOLCHAIN_FILE=…/vcpkg.cmake` to CMake. This path has not been
tested.

## Build and test

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/mss_tests                       # C++ tests: 1362 checks
python3 -m pytest python/tests -q       # Python tests: 314 tests
```

The build puts the Python module into `python/mss/`. To use it, set
`PYTHONPATH=python` or `cd python` before running `python3 -m mss`.

Useful CMake options: `-DMSS_NATIVE=ON` adds `-march=native`, and
`-DMSS_BUILD_PYTHON=OFF` builds only the C++ parts. The GF(2^8) kernel is
chosen at run time (AVX2, SSSE3, NEON, or portable table lookups). To see
which one is in use, run `python3 -m mss info`.

## Usage

```bash
cd python
python3 -m mss keygen --alg ML-DSA-65 --out keys        # or --alg SLH-DSA-SHA2-128s
python3 -m mss synth --out ../synthetic                  # optional test phantoms
python3 -m mss share ../synthetic/synthetic_ct.dcm --out shares --t 4 --n 8 \
        --sec keys/dealer.sec --codec jpegls
python3 -m mss reconstruct --dir shares --pub keys/dealer.pub --out rebuilt.dcm
cmp ../synthetic/synthetic_ct.dcm rebuilt.dcm && echo bit-exact
```

`share` writes three kinds of file:

* `share_001.mss … share_NNN.mss`, one per participant
* `list.msl`, the signed list Σ, which is public
* `manifest.json`, which records sizes, parameters and timings and contains
  nothing secret

To reconstruct from particular shares, list them explicitly:
`reconstruct shares/share_002.mss shares/share_005.mss … --list shares/list.msl`.
A modified, truncated, relabelled or foreign share is reported as
`REJECTED <file> (claims share j): <reason>`. If at least t valid shares
remain, reconstruction still succeeds.

`--dispersal systematic` selects the systematic variant (next section).

`--pad` sets the length padding from Remark 3 of the paper:

* `pow2` pads Z to the next power of two.
* `pow2:K` pads to a multiple of 2^(⌊log2|Z|⌋−K), which gives 2^K length
  classes per octave.
* An integer pads to a multiple of that many bytes.

The C++ CLI (`build/mss keygen|share|reconstruct|algs`) does the same for
opaque files, and for raw pixel files given with `--raw WxHxFRAMES:SAMPLES:BITS[:PLANAR]`.

### Fast lossless codecs: HTJ2K and JPEG XL

Besides JPEG-LS (the default) and JPEG 2000, `--codec htj2k` uses
High-Throughput JPEG 2000 (ITU-T T.814 / ISO 15444-15) through OpenJPH:
reversible 5/3 wavelet, up to 5 decomposition levels, 64×64 code blocks, the
reversible colour transform for RGB, one codestream per frame. HTJ2K is a
DICOM transfer syntax (1.2.840.10008.1.2.4.201, lossless only). `--codec jxl`
uses JPEG XL lossless through libjxl at effort 1, its fast lossless mode;
JPEG XL is not a DICOM transfer syntax. Both are bit exact on every test
image, including 1×1, odd sizes, multi-frame, planar RGB and full 16-bit
data. The scheme is unchanged: any lossless codec can produce Z.

### Systematic variant

With `--dispersal systematic` (Python `dispersal="systematic"`, C++
`ShareParams::dispersal = ida::Dispersal::Systematic`) the dispersal matrix
is G = V · V_top⁻¹. Here V is the n×t Vandermonde matrix at x_j = j and V_top
is its first t rows, so the first t rows of G are the identity. Any t rows of
G are still independent, because they are t rows of V times an invertible
matrix. This is the standard systematic Reed–Solomon construction. The paper
gives a Cauchy matrix in systematic form as an example, and any MDS matrix
with an identity block works the same way.

* Shares 1..t carry the ciphertext columns in clear: share j holds bytes
  j−1, j−1+t, j−1+2t, … of Y. Since Y is encrypted, this reveals nothing
  without K. The dealer computes only the other n−t shares, which takes
  O((n−t)|Z|) operations.
* Reconstruction prefers shares 1..t when they are available. The t−s
  missing columns, where s is the number of systematic shares used, are
  solved for with one (t−s)×(t−s) inversion and t region operations per
  column, which takes O((t−s)·|Z|). With s = t, Y is a re-interleaving of
  the shares. The report gives `systematic_used`.
* Everything else is unchanged: digests, signature, AES-GCM and the
  rejection of modified shares. The share format records the dispersal form
  in one byte, so a share is self-describing. The systematic form uses the
  points x_j = j.

### Asymptotic instantiation: Fermat number transforms

With `--dispersal fermat` (Python `dispersal="fermat"`, also accepted as
`"fnt"` or `"asymptotic"`; C++ `ida::Dispersal::Fermat`) the ciphertext is
dispersed with the FNT-based Reed–Solomon code of Lin and Chung over
GF(2^16+1) = GF(65537), as in Section 7.2 of the paper. The code is in
`cpp/include/mss/fnt.hpp` and `cpp/src/fnt.cpp`. Everything else (Shamir
on K, AES-GCM, digests, signature, rejection of modified shares) is the same.

* Y is read as 16-bit symbols and cut into blocks of t symbols. With
  T = the next power of two ≥ t and N = a power of two ≥ max(2T, T·(1 +
  ⌈(n−t)/T⌉)), each block is padded with T−t zeros (shortening) and taken as
  the values of a polynomial f of degree < T on the subgroup ⟨w^{N/T}⟩ of
  N-th roots of unity, 3 being a primitive root mod 65537.
* The code is systematic: share j ≤ t holds symbol j−1 of each block in
  clear. The parity shares are evaluations of f on the cosets w^r⟨w^{N/T}⟩,
  r ≥ 1, computed one coset at a time with an inverse FNT of length T and
  one FNT of length T. Encoding costs O(n log t) per block, that is
  O((n/t)·log t·|Z|) for the image.
* Decoding from any t shares uses the erasure locator and the formal
  derivative: one inverse FNT and one FNT of length N per block, with a
  set-up shared by all blocks. That is O(log n) operations per byte of Z for
  n ≈ 2t, against O(t) for the practical instantiation. With shares 1..t,
  decoding is a copy.
* A parity symbol can equal 2^16, which does not fit in 16 bits. It is stored
  as 0 and its position is added to an exception list in the share, as the
  paper describes. Shares are ⌈|Y|/(2t)⌉·2 bytes plus 8 bytes of header and
  4 bytes per exception (about one parity symbol in 65537).
* The FNT layer itself supports n up to 2^15. The scheme keeps n ≤ 255,
  because Shamir's sharing of K is over GF(2^8) and x_j is one byte.
* Transforms run on batches of 64 blocks laid out so that each butterfly is
  a loop over contiguous memory, which the compiler vectorizes; the
  multiplication modulo 2^16+1 uses the usual (lo − hi) reduction. Blocks
  are split across `threads`.
* Not implemented: the binary-field variant of Lin, Chung and Han over
  GF(2^16) mentioned in Section 7.2 as an alternative.

The FNT is slower for small t, because each 16-bit symbol goes through a
transform of length ≥ 2T while the GF(2^8) kernels process several bytes per
vector instruction; its cost grows only with log t. Figure 2 of the paper
compares the three dispersal forms on a CT slice for t from 2 to 127.

### Leakage of Kanso–Ghebleh shares below the threshold

`python3 -m mss.leakage --images DIR --t 2 3 4 5 6 8 10 12 --trials 3 --out DIR`
runs the attack of Section 4.1 of the paper (Lemma 1, Proposition 2) on real
Kanso–Ghebleh shares of the 8-bit version of each image. A random coalition of
t−1 participants, which knows the shuffling permutation (as in the paper) and
reads m and r in the share headers, computes for every block the 31
candidates b0 + λw consistent with its shares and keeps those whose entries
from D are in 0..15 (L is known from m, padding is 0; entries from C are left
unconstrained, so the result is a lower bound on the leakage). It reports the
mean number of plausible candidates per block, the fraction of blocks and of
low nibbles determined exactly, and the same for blocks made only of low
nibbles (comparable with the simulation of Table 2). Every run checks that the
true block is among the candidates and that every determined value is
correct. Output: `leakage.csv` (one row per image, t and coalition) and
`leakage.md`.

### Baselines: Thien–Lin and Kanso–Ghebleh

`cpp/src/baselines.cpp` implements the two schemes as described in Section
3 of the paper. They are exposed in Python as
`_mss.baseline_share(pixels, "thien-lin" | "kanso-ghebleh", t, n, key)` and
`_mss.baseline_reconstruct(shares, key)`.

* **Thien–Lin, lossless version.** The pixels are permuted with the key.
  Values ≥ 250 are written as (250, v−250). Sections of t values become the
  coefficients of polynomials over GF(251), evaluated at x_j = j with
  n ≤ 250. A share value takes 1 byte.
* **Kanso–Ghebleh.** The pixels are split into nibbles, S = 16E + D. E is
  run-length coded into C: a pair (e, ℓ) for ℓ ≤ 30; for longer runs, the
  marker 32−j, then e, then the j base-31 digits of ℓ. V = ⟨L | D | C⟩, where
  L is the length of D in 8 base-31 digits. V is padded to a multiple of t
  and shuffled with the key. Each block becomes a polynomial over GF(31),
  evaluated at x_j = j with n ≤ 30. A share value takes 5 bits, packed.
* Both schemes need the permutation or shuffle key for reconstruction, as in
  the original papers. The permutation is a Fisher–Yates shuffle driven by
  AES-256-CTR under the key.
* Neither scheme has integrity protection. The RSA signatures of
  Kanso–Ghebleh's participants sit outside the scheme and are not timed.
* The share header holds (scheme, t, n, j, x_j, m, r, q).
* Dispersal and recovery use the same blocked, column-wise structure as the
  proposed scheme. The products accumulate in 32-bit lanes, auto-vectorized,
  with one reduction mod p per value. An AVX2 clone is chosen at run time on
  x86-64 Linux, so neither side gets a better instruction set.
* Both schemes are defined for 8-bit samples. On 16-bit data they process the
  little-endian bytes, which is an extension of the original schemes. For the
  comparison in their own setting, use `bench --depth 8bit`, which keeps the
  8 most significant bits of the range each image actually uses.
* In the baselines, most of the time goes into the keyed permutation, which
  makes random accesses over the whole image. The polynomial arithmetic takes
  much less.

### DICOM handling

`python/mss/dicom_io.py` splits a file into its pixel-data value (I) and
everything else (M): the header, any trailing elements, and the preamble. It
records the byte offset, so reconstruction returns the original file byte for
byte. Every file in pydicom's test-data folder, 176 in all, round-trips
exactly.

Some files are kept as one opaque blob compressed with deflate:

* files with encapsulated pixel data, meaning those already compressed with
  JPEG, JPEG 2000, RLE and so on
* files without pixel data
* files whose geometry does not match their pixel data

To compare the codecs on such a collection, decompress it first, for example
with `gdcmconv --raw` or dcmtk `dcmdjpeg`. JPEG-LS, JPEG 2000, HTJ2K and JPEG XL apply to
8- and 16-bit samples with 1 or 3 samples per pixel. Other depths, such as
1-bit and 32-bit RT dose, fall back to deflate, and the codec actually used is
recorded. The coded bit depth is the smallest that holds every stored value,
so signed data and values above BitsStored remain lossless.

## Benchmarks

```bash
cd python
python3 -m mss bench --images /data/dicom/CT /data/dicom/MR --params 4,8 32,64 \
        --schemes practical,systematic,asymptotic,thien-lin,kanso-ghebleh \
        --codecs jpegls,j2k,deflate --reps 20 --warmup 3 --out ../results/times
python3 -m mss bench --synthetic ct,mr,xray --sweep --codecs jpegls --out ../results/sweep
# or everything at once:
bash ../scripts/run_paper_benchmarks.sh /data/dicom      # REPS=20 by default
```

`--schemes` chooses among `practical` (Vandermonde dispersal), `systematic`,
`asymptotic` (FNT over GF(2^16+1)), `thien-lin` and `kanso-ghebleh`, and all
five run by default. The codecs
apply to the proposed scheme only. Kanso–Ghebleh is skipped and marked
"n/a" when n > 30. `--depth 8bit` runs every scheme on the 8-bit version of
each image.

In each repetition, the harness shares the image with fresh randomness and
reconstructs it from t shares chosen at random (`--from all` uses all n).
For the systematic and asymptotic variants it also reconstructs from the t
systematic shares, the best case, and from t non-systematic shares, the worst case,
which needs n − t ≥ t. It checks that every result is bit exact: the whole
DICOM file for the proposed scheme at native depth, the pixels and metadata
at 8 bits, and the pixels for the baselines. It exits non-zero if any run is
not exact. Times come from the C++ steady clock, phase by phase:

* sharing: `compress`, `pad`, `encrypt`, `disperse`, `shamir`, `hash`,
  `assemble`, `sign`, `total`
* reconstruction: `verify_signature`, `check_digests`, `select`, `shamir`,
  `recover`, `decrypt`, `decompress`, `total`
* baselines: `permute`, `encode`, `disperse`, `serialize` for sharing, and
  `parse`, `recover`, `decode`, `unpermute` for reconstruction
* `wall`: the whole Python call, including marshalling

Each run writes these files:

* `summary.csv`: one row per (image, scheme, codec, t, n). It has the
  median and std of the share and reconstruct times, the systematic best and
  worst cases, the dispersal and recovery steps alone, the bytes dispersed,
  the share size and the compression ratio. It also gives the share size as
  a percentage of the pixel data, which is Table 6 of the paper.
* `tables.md`: Tables 7 and 6 of the paper filled in for each image, plus a
  table of the dispersal and recovery steps alone. It uses the codec chosen
  with `--table-codec`, `jpegls` by default.
* `phases.csv`: median, mean, std, min and max of every phase
* `runs.jsonl`: raw data for every repetition, including which shares were
  used
* `env.json`: CPU, OS, library versions, GF kernel, signature algorithm and
  parameters

To aggregate one or more result folders into the paper's tables per image
class (CT, MRI, X-ray = CR/DX, mammography), run
`python3 -m mss.report results/<run>/times_native results/<run>/times_8bit --out report.md`.
Each value in the tables is the median, over the images of the class, of the
per-image medians.

The baselines have no authentication. For a like-for-like comparison the
report also gives the times of the proposed scheme without its
authentication layer (sharing minus `hash` and `sign`, reconstruction minus
`verify_signature` and `check_digests`, subtracted per repetition), and that
layer alone in a separate table. These values come from `runs.jsonl`, so the
report can be regenerated on earlier result folders. Note that the signature
itself (one ML-DSA signature per image) costs about 0.1 ms; most of the layer
is the SHA3-256 hashing of the n shares.

### One-command run on macOS

`bash scripts/run_on_mac.sh`, run from `implementation/` with `../data/public`
next to it, does the whole job: it installs the Homebrew and pip
dependencies, builds cleanly in Release (NEON on Apple Silicon), runs both
test suites, records the machine, and runs every benchmark under
`caffeinate`. It writes everything, including `report.md`, to
`../results/mac/<date-time>/`. `QUICK=1` makes a short smoke test, and
`REPS`, `SKIP_INSTALL`, `SKIP_TESTS` and `DATA` adjust the run.

### Public test images

`scripts/fetch_public_data.py` downloads a small, reproducible sample from the
NCI Imaging Data Commons (`pip install idc-index`). These are mirrors of TCIA
collections in the public bucket `s3://idc-open-data`, with no login needed.
The sample has 50 uncompressed DICOM files, 124 MB in total:

* CT: LIDC-IDRI and COVID-19-NY-SBU
* MRI: UPENN-GBM and ProstateX
* X-ray (CR/DX): COVID-19-NY-SBU and COVID-19-AR
* mammography: CMMD

All of them are under CC BY 3.0 or 4.0. The script also writes `MANIFEST.csv`,
which lists every file with its SHA-256, and `SOURCES.md`, which gives the
licences and the citations they require. In this project the sample is in
`../data/public/`.

Other options:

* `--threads K` parallelises dispersal and recovery. The paper's numbers
  should use 1.
* `--scalar` disables the SIMD kernel, leaving table lookups only, as in the
  complexity discussion of Section 7.2.
* `--sig` selects the signature algorithm.
* `--pad` applies length padding.

To get stable numbers, use a machine with no other load, AC power, and turbo
or frequency scaling fixed if possible. On Linux, pinning the run with
`taskset -c 2` also helps.

After the codec, the largest cost is hashing the n shares with SHA3-256,
which processes about n·|Z|/t bytes; dispersal, encryption, Shamir's sharing
of the key and the signature together take a few percent of the time.

## Formats

All integers are little endian.

* **Share σ_j**: `"MSS1" | ver u8 | id (u16 len + bytes) | t u16 | n u16 | j u16 | x_j u8 | dispersal u8 (0 Vandermonde, 1 systematic, 2 Fermat) | |Y| u64 | ν[12] | τ[16] | κ_j[32] | s_j[32] | payload (u64 len + bytes)`. The payload is ⌈|Y|/t⌉ bytes for the GF(2^8) forms; for the Fermat form it is `q u64 | q symbols u16 | count u32 | exception positions u32`, with q = ⌈|Y|/(2t)⌉.
  The digest H(σ_j) is the SHA3-256 of these bytes, so it covers every field.
* **Signed list Σ**: `"MSL1" | ver | alg | id | t | n | H(σ_1)…H(σ_n) | signature`.
  The signed message is `"MSS-LIST-v1" | alg | id | t | n | H(σ_1)…H(σ_n)`.
* **Associated data of GCM**: `"MSS-AAD-v1" | id | t | n`.
* **Compressed image Z**: the header documented in `cpp/include/mss/codec.hpp`
  (codec, geometry, its own length, so that padding is ignored), the deflated
  metadata, and then one coded part per frame.
* **Baseline share**: `"MSB1" | scheme u8 (1 Thien–Lin, 2 Kanso–Ghebleh) | t u16 | n u16 | j u16 | x_j u8 | m u64 | r u64 | q u64 | payload (u64 len + bytes)`.
* **Keys**: `"MSPK"` or `"MSSK" | ver | alg | key`. The verifier takes the
  algorithm from the public key and refuses a list signed with another one.

## Choices that go beyond the text of the paper

These are implementation decisions. None of them changes the scheme.

1. Besides (id, x_j, y^(j), κ_j, ν, τ, |Y|, s_j), each share also carries t,
   n, its index j and the dispersal form, so that a share is
   self-describing. The digest covers all of these fields.
2. The signature covers id, t, n, the algorithm name and the digests, not
   just id and the digests, and the message has a domain-separation prefix.
   The paper writes Sig(id, H(σ_1), …, H(σ_n)).
3. A share whose header can still be parsed is attributed to the index j it
   claims. A share that cannot be parsed at all is reported by its position
   in the input.
4. "Choose t valid shares" uses the first t valid shares in input order, or
   the systematic ones first for the systematic variant. Any t valid shares
   give the same result.
5. The default GF(2^8) kernel does not use the log/antilog tables that the
   complexity paragraph mentions. It uses split-nibble tables with
   PSHUFB/TBL (SIMD), as in ISA-L and Jerasure. `--scalar` switches to plain
   table lookups, which use a 64 KiB product table.

## Not included here

Not included: the binary-field FNT of Lin, Chung and Han over GF(2^16), the
GF(2^16) variant of the practical instantiation and the variant without
encryption. The benchmark harness is written so that they can be added as
further back ends.

## Data

The DICOM images are not part of this repository. `scripts/fetch_public_data.py`
downloads the 50 images used in the paper from the NCI Imaging Data Commons
(`pip install idc-index`) and writes `MANIFEST.csv`, with the SHA-256 of every
file, and `SOURCES.md`, with the licences of the collections and the
citations they require.

## Licence

The code is released under the MIT licence (see `LICENSE`). The libraries it
uses keep their own licences.

## Citation

If you use this code, please cite the paper above.
