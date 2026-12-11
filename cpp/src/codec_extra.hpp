// Optional fast lossless codecs: HTJ2K (High-Throughput JPEG 2000, OpenJPH)
// and JPEG XL (libjxl, lossless, effort 1). Each is compiled only when its
// library was found (MSS_HAVE_HTJ2K, MSS_HAVE_JXL); otherwise the functions
// throw std::runtime_error.
#pragma once

#include <cstddef>
#include <cstdint>

#include "mss/codec.hpp"

namespace mss::detail {

bool htj2k_available();
bool jxl_available();
std::string htj2k_version();
std::string jxl_version();

// One frame of `img` (layout given by img.samples, img.bits_allocated,
// img.planar), with `bits` significant bits per sample.
Bytes htj2k_encode(const ImageData& img, const uint8_t* frame, uint8_t bits);
void htj2k_decode(const ImageData& img, const uint8_t* src, size_t n, uint8_t* frame);
Bytes jxl_encode(const ImageData& img, const uint8_t* frame, uint8_t bits, int effort);
void jxl_decode(const ImageData& img, const uint8_t* src, size_t n, uint8_t* frame);

}  // namespace mss::detail
