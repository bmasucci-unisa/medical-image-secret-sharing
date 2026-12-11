// Asymptotic instantiation: information dispersal with Fermat number
// transforms (FNT) over GF(2^16 + 1), after Lin and Chung [lin2013].
//
// The ciphertext Y is read as 16-bit little-endian symbols, padded to a
// multiple of t symbols, and split into blocks of t symbols. Let T >= t and
// N >= 2T be powers of two, w a primitive N-th root of unity in GF(65537)
// and b = w^(N/T) a primitive T-th root. For every block, the T data values
// d_0..d_{T-1} (the t symbols followed by T - t zeros, "shortening") are the
// values of the polynomial f of degree < T at the points b^m:
//
//   * the code is systematic: share j <= t holds d_{j-1} = f(b^{j-1});
//   * share j > t holds f at a point of a coset w^r <b>, r >= 1. All the
//     points of one coset are evaluated together: c = IFNT_T(d) gives the
//     coefficients of f, and FNT_T(c_k w^{rk}) gives f(w^r b^m) for every m.
//     Encoding costs O((n/t) t log t) = O(n log t) per block.
//
// Decoding from any t shares (plus the T - t known zeros) uses the erasure
// locator L(x) = prod over the erased positions of (x - w^e): g = f L has
// degree < N, its values are known at every position (zero where erased), so
// g = IFNT_N(values), and for an erased data position f(w^e) = g'(w^e) /
// L'(w^e), obtained with one more FNT_N. Cost O(N log N) per block, after a
// set-up of O(T^2 + N log N) shared by all blocks; with all t systematic
// shares present, decoding is a copy.
//
// The symbol 2^16 = 65536 can appear in the parity shares only; such
// positions are listed separately in the share (as the paper describes).
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mss::fnt {

constexpr uint32_t kP = 65537;

struct Layout {
    unsigned t = 0, n = 0;
    unsigned T = 0;               // next power of two >= t
    unsigned N = 0;               // transform length, power of two, >= 2T
    std::vector<uint32_t> pos;    // pos[j]: exponent of the point of share j (0-based)
};

// Throws std::invalid_argument if no layout fits in GF(65537) (N > 65536).
Layout layout(unsigned t, unsigned n);

// Returns n serialized pieces; piece j is
//   q u64 | q symbols (u16 LE; 65536 stored as 0) | count u32 | count positions u32
// where q = ceil(len / (2t)).
std::vector<std::vector<uint8_t>> disperse(const uint8_t* data, size_t len, unsigned t, unsigned n,
                                           unsigned threads = 1);

// pieces[l] belongs to share index[l] (0-based); exactly t distinct shares.
// Returns the first len bytes.
std::vector<uint8_t> recover(const std::vector<const std::vector<uint8_t>*>& pieces,
                             const std::vector<unsigned>& index, unsigned t, unsigned n, size_t len,
                             unsigned threads = 1);

// Exposed for tests: in-place transform of length L (power of two dividing
// 65536), X[m] = sum_k x_k root^(m k) with root a primitive L-th root.
void ntt(uint32_t* a, unsigned L, bool inverse);

}  // namespace mss::fnt
