#include "mss/gf256.hpp"

#include <array>
#include <atomic>
#include <stdexcept>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
#define MSS_X86 1
#include <immintrin.h>
#endif
#if defined(__aarch64__) || defined(_M_ARM64)
#define MSS_NEON 1
#include <arm_neon.h>
#endif

namespace mss::gf256 {
namespace {

struct Tables {
    std::array<uint8_t, 512> exp{};  // doubled to avoid a modular reduction
    std::array<int, 256> log{};
    // Full multiplication table: 64 KiB, used for the scalar region kernel.
    std::array<std::array<uint8_t, 256>, 256> mul{};
    // Split-nibble tables: lo[c][x] = c * x, hi[c][x] = c * (x << 4), x < 16.
    alignas(32) std::array<std::array<uint8_t, 16>, 256> lo{};
    alignas(32) std::array<std::array<uint8_t, 16>, 256> hi{};

    Tables() {
        // 3 (x + 1) generates the multiplicative group of the AES field.
        unsigned v = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = static_cast<uint8_t>(v);
            log[v] = i;
            unsigned w = v << 1;
            if (w & 0x100) w ^= kPoly;
            v = w ^ v;  // v * 3
        }
        for (int i = 255; i < 512; ++i) exp[i] = exp[i - 255];
        log[0] = -1;
        for (int a = 0; a < 256; ++a)
            for (int b = 0; b < 256; ++b)
                mul[a][b] = (a == 0 || b == 0) ? 0 : exp[log[a] + log[b]];
        for (int c = 0; c < 256; ++c)
            for (int x = 0; x < 16; ++x) {
                lo[c][x] = mul[c][x];
                hi[c][x] = mul[c][x << 4];
            }
    }
};

const Tables& T() {
    static const Tables t;
    return t;
}

void scalar_mul_add(uint8_t* dst, const uint8_t* src, uint8_t c, size_t len) noexcept {
    const uint8_t* row = T().mul[c].data();
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        dst[i + 0] ^= row[src[i + 0]];
        dst[i + 1] ^= row[src[i + 1]];
        dst[i + 2] ^= row[src[i + 2]];
        dst[i + 3] ^= row[src[i + 3]];
        dst[i + 4] ^= row[src[i + 4]];
        dst[i + 5] ^= row[src[i + 5]];
        dst[i + 6] ^= row[src[i + 6]];
        dst[i + 7] ^= row[src[i + 7]];
    }
    for (; i < len; ++i) dst[i] ^= row[src[i]];
}

void scalar_mul(uint8_t* dst, const uint8_t* src, uint8_t c, size_t len) noexcept {
    const uint8_t* row = T().mul[c].data();
    for (size_t i = 0; i < len; ++i) dst[i] = row[src[i]];
}

#ifdef MSS_X86
__attribute__((target("ssse3"))) void ssse3_mul_add(uint8_t* dst, const uint8_t* src, uint8_t c,
                                                     size_t len) noexcept {
    const __m128i tlo = _mm_loadu_si128(reinterpret_cast<const __m128i*>(T().lo[c].data()));
    const __m128i thi = _mm_loadu_si128(reinterpret_cast<const __m128i*>(T().hi[c].data()));
    const __m128i mask = _mm_set1_epi8(0x0f);
    size_t i = 0;
    for (; i + 16 <= len; i += 16) {
        __m128i s = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
        __m128i d = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
        __m128i l = _mm_shuffle_epi8(tlo, _mm_and_si128(s, mask));
        __m128i h = _mm_shuffle_epi8(thi, _mm_and_si128(_mm_srli_epi64(s, 4), mask));
        d = _mm_xor_si128(d, _mm_xor_si128(l, h));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), d);
    }
    if (i < len) scalar_mul_add(dst + i, src + i, c, len - i);
}

__attribute__((target("avx2"))) void avx2_mul_add(uint8_t* dst, const uint8_t* src, uint8_t c,
                                                   size_t len) noexcept {
    const __m128i lo128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(T().lo[c].data()));
    const __m128i hi128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(T().hi[c].data()));
    const __m256i tlo = _mm256_broadcastsi128_si256(lo128);
    const __m256i thi = _mm256_broadcastsi128_si256(hi128);
    const __m256i mask = _mm256_set1_epi8(0x0f);
    size_t i = 0;
    for (; i + 64 <= len; i += 64) {
        __m256i s0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        __m256i s1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i + 32));
        __m256i d0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        __m256i d1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i + 32));
        __m256i l0 = _mm256_shuffle_epi8(tlo, _mm256_and_si256(s0, mask));
        __m256i h0 = _mm256_shuffle_epi8(thi, _mm256_and_si256(_mm256_srli_epi64(s0, 4), mask));
        __m256i l1 = _mm256_shuffle_epi8(tlo, _mm256_and_si256(s1, mask));
        __m256i h1 = _mm256_shuffle_epi8(thi, _mm256_and_si256(_mm256_srli_epi64(s1, 4), mask));
        d0 = _mm256_xor_si256(d0, _mm256_xor_si256(l0, h0));
        d1 = _mm256_xor_si256(d1, _mm256_xor_si256(l1, h1));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), d0);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i + 32), d1);
    }
    for (; i + 32 <= len; i += 32) {
        __m256i s = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        __m256i l = _mm256_shuffle_epi8(tlo, _mm256_and_si256(s, mask));
        __m256i h = _mm256_shuffle_epi8(thi, _mm256_and_si256(_mm256_srli_epi64(s, 4), mask));
        d = _mm256_xor_si256(d, _mm256_xor_si256(l, h));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), d);
    }
    if (i < len) scalar_mul_add(dst + i, src + i, c, len - i);
}
#endif

#ifdef MSS_NEON
void neon_mul_add(uint8_t* dst, const uint8_t* src, uint8_t c, size_t len) noexcept {
    const uint8x16_t tlo = vld1q_u8(T().lo[c].data());
    const uint8x16_t thi = vld1q_u8(T().hi[c].data());
    const uint8x16_t mask = vdupq_n_u8(0x0f);
    size_t i = 0;
    for (; i + 16 <= len; i += 16) {
        uint8x16_t s = vld1q_u8(src + i);
        uint8x16_t d = vld1q_u8(dst + i);
        uint8x16_t l = vqtbl1q_u8(tlo, vandq_u8(s, mask));
        uint8x16_t h = vqtbl1q_u8(thi, vshrq_n_u8(s, 4));
        vst1q_u8(dst + i, veorq_u8(d, veorq_u8(l, h)));
    }
    if (i < len) scalar_mul_add(dst + i, src + i, c, len - i);
}
#endif

using MulAddFn = void (*)(uint8_t*, const uint8_t*, uint8_t, size_t) noexcept;

struct Kernel {
    MulAddFn fn;
    const char* name;
};

Kernel detect() {
#ifdef MSS_X86
    __builtin_cpu_init();
    if (__builtin_cpu_supports("avx2")) return {avx2_mul_add, "avx2"};
    if (__builtin_cpu_supports("ssse3")) return {ssse3_mul_add, "ssse3"};
#endif
#ifdef MSS_NEON
    return {neon_mul_add, "neon"};
#endif
    return {scalar_mul_add, "scalar"};
}

const Kernel& best() {
    static const Kernel k = detect();
    return k;
}

std::atomic<bool> g_force_scalar{false};

}  // namespace

uint8_t mul(uint8_t a, uint8_t b) noexcept { return T().mul[a][b]; }

uint8_t inv(uint8_t a) {
    if (a == 0) throw std::domain_error("gf256: inverse of zero");
    return T().exp[255 - T().log[a]];
}

uint8_t div(uint8_t a, uint8_t b) { return mul(a, inv(b)); }

uint8_t pow(uint8_t a, unsigned e) noexcept {
    if (e == 0) return 1;
    if (a == 0) return 0;
    return T().exp[(static_cast<unsigned>(T().log[a]) * (e % 255)) % 255];
}

void region_mul_add(uint8_t* dst, const uint8_t* src, uint8_t c, size_t len) noexcept {
    if (c == 0 || len == 0) return;
    if (c == 1) {
        for (size_t i = 0; i < len; ++i) dst[i] ^= src[i];
        return;
    }
    if (g_force_scalar.load(std::memory_order_relaxed))
        scalar_mul_add(dst, src, c, len);
    else
        best().fn(dst, src, c, len);
}

void region_mul(uint8_t* dst, const uint8_t* src, uint8_t c, size_t len) noexcept {
    scalar_mul(dst, src, c, len);
}

std::vector<uint8_t> invert_matrix(const std::vector<uint8_t>& m, size_t k) {
    if (m.size() != k * k) throw std::invalid_argument("invert_matrix: bad size");
    std::vector<uint8_t> a(m);
    std::vector<uint8_t> r(k * k, 0);
    for (size_t i = 0; i < k; ++i) r[i * k + i] = 1;
    for (size_t col = 0; col < k; ++col) {
        size_t piv = col;
        while (piv < k && a[piv * k + col] == 0) ++piv;
        if (piv == k) throw std::domain_error("invert_matrix: singular matrix");
        if (piv != col)
            for (size_t j = 0; j < k; ++j) {
                std::swap(a[piv * k + j], a[col * k + j]);
                std::swap(r[piv * k + j], r[col * k + j]);
            }
        const uint8_t s = inv(a[col * k + col]);
        for (size_t j = 0; j < k; ++j) {
            a[col * k + j] = mul(a[col * k + j], s);
            r[col * k + j] = mul(r[col * k + j], s);
        }
        for (size_t row = 0; row < k; ++row) {
            if (row == col) continue;
            const uint8_t f = a[row * k + col];
            if (f == 0) continue;
            for (size_t j = 0; j < k; ++j) {
                a[row * k + j] ^= mul(f, a[col * k + j]);
                r[row * k + j] ^= mul(f, r[col * k + j]);
            }
        }
    }
    return r;
}

const char* kernel_name() noexcept {
    return g_force_scalar.load() ? "scalar" : best().name;
}

void force_scalar(bool on) noexcept { g_force_scalar.store(on); }

}  // namespace mss::gf256
