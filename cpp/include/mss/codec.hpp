// Lossless compression Comp / Decomp of an image together with its metadata.
//
// The compressed object Z is self-describing:
//
//   "MSZ1" | codec u8 | width u32 | height u32 | frames u32 | samples u8 |
//   bits_allocated u8 | planar u8 | coded_bits u8 | core_len u64 |
//   metadata: raw_len u64, deflated_len u64, deflate(metadata) |
//   pixel parts: count u32, then (len u64, bytes) per part   [one per frame
//   for JPEG-LS / JPEG 2000 / HTJ2K / JPEG XL, a single part for deflate / none]
//
// core_len is the length of Z itself, so that Z can be padded with zeros to a
// fixed length (Remark "length" in the paper) and the padding is ignored.
//
// The metadata are always deflated. The pixels are coded with the selected
// codec; JPEG-LS, JPEG 2000, HTJ2K and JPEG XL apply to 8- and 16-bit samples, other layouts
// silently fall back to deflate (the codec actually used is recorded in Z).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace mss {

using Bytes = std::vector<uint8_t>;

// HTJ2K (High-Throughput JPEG 2000, OpenJPH) and JPEG XL (libjxl, lossless)
// are optional: they are available only when the library was found at build
// time (see codec_available).
enum class Codec : uint8_t { None = 0, Deflate = 1, JpegLS = 2, J2K = 3, HTJ2K = 4, JXL = 5 };

Codec codec_from_string(const std::string& s);
std::string codec_name(Codec c);
bool codec_available(Codec c);
std::string codec_library_version(Codec c);  // "not built" if unavailable

struct ImageData {
    uint32_t width = 0, height = 0, frames = 0;
    uint8_t samples = 1;         // samples per pixel (1 or 3 in DICOM)
    uint8_t bits_allocated = 8;  // 8, 16 (codecs) or anything (deflate / none)
    uint8_t planar = 0;          // DICOM Planar Configuration (only if samples > 1)
    Bytes pixels;                // frames * height * width * samples * bits_allocated/8, LE
    Bytes metadata;              // opaque (e.g. the DICOM file without its pixel data)

    size_t expected_pixel_bytes() const;
    bool operator==(const ImageData& o) const;
};

struct CompressInfo {
    Codec codec_used = Codec::None;
    uint8_t coded_bits = 0;
    size_t metadata_bytes = 0;   // compressed metadata size
    size_t pixel_bytes = 0;      // compressed pixel size
};

struct CodecOptions {
    Codec codec = Codec::JpegLS;
    int deflate_level = 6;
    int jxl_effort = 1;  // libjxl effort 1..9; 1 is the fast lossless mode
};

Bytes compress(const ImageData& img, const CodecOptions& opt, CompressInfo* info = nullptr);
ImageData decompress(const Bytes& z);

// Length padding (Remark in the paper): returns the padded length for a policy.
//   "none"  -> len
//   "pow2"  -> next power of two
//   "pow2:k" -> next multiple of 2^floor(log2(len)) / 2^k  (at most ~2^-k overhead)
//   "<N>"   -> next multiple of N bytes
size_t padded_length(size_t len, const std::string& policy);

}  // namespace mss
