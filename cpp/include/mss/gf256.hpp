// Arithmetic in GF(2^8) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1), the AES field.
//
// Scalar operations use log/antilog tables. Bulk operations ("region"
// multiply-accumulate, dst ^= c * src) use the split-nibble technique: two
// 16-entry tables per constant, looked up with PSHUFB (SSSE3/AVX2) when the CPU
// supports it, with a portable fallback based on a full 256-byte row.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mss::gf256 {

constexpr unsigned kPoly = 0x11B;  // x^8 + x^4 + x^3 + x + 1 (AES)

uint8_t mul(uint8_t a, uint8_t b) noexcept;
uint8_t inv(uint8_t a);           // throws on a == 0
uint8_t div(uint8_t a, uint8_t b);  // a / b, throws on b == 0
uint8_t pow(uint8_t a, unsigned e) noexcept;
inline uint8_t add(uint8_t a, uint8_t b) noexcept { return a ^ b; }

// dst[i] ^= c * src[i] for i < len.
void region_mul_add(uint8_t* dst, const uint8_t* src, uint8_t c, size_t len) noexcept;
// dst[i] = c * src[i] for i < len.
void region_mul(uint8_t* dst, const uint8_t* src, uint8_t c, size_t len) noexcept;

// Inverts a k x k matrix stored row-major. Throws if it is singular.
std::vector<uint8_t> invert_matrix(const std::vector<uint8_t>& m, size_t k);

// Name of the region kernel selected at run time ("avx2", "ssse3", "scalar").
const char* kernel_name() noexcept;
// Forces the portable kernel (for testing and for benchmarks without SIMD).
void force_scalar(bool on) noexcept;

}  // namespace mss::gf256
