// Rabin's information dispersal algorithm over GF(2^8).
//
// The data Y are padded with zeros to a multiple of t and split into blocks
// B_1..B_q of t bytes. Participant j receives y_i^(j) = <G_j, B_i> for every
// block, where G is an n x t dispersal matrix any t rows of which are
// linearly independent:
//
//  * Vandermonde form (as in the paper): G_j = (1, x_j, ..., x_j^{t-1}), i.e.
//    y_i^(j) = f_i(x_j) with f_i(x) = sum_k B_{i,k} x^k.
//  * Systematic form: G = V * V_top^{-1}, where V is the Vandermonde matrix
//    and V_top its first t rows. The first t rows of G are the identity, so
//    share j <= t is simply column j of the blocks (bytes j-1, j-1+t, ...),
//    and only the n - t other shares need field arithmetic. Any t rows of G
//    are still independent (they are t rows of V times an invertible matrix).
//
// Recovery from any t participants inverts the relevant t x t submatrix once
// and applies it to every block. Shares that carry a column in clear
// (systematic rows) are copied, and only the t - s missing columns are solved
// for, with t region operations each: O((t - s) * t * q) for s systematic
// shares among the t used, and a plain re-interleaving when s = t.
//
// Internally the blocks are transposed into t columns so that every step is a
// "region" multiply-accumulate that the SIMD kernels of gf256 can process.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mss::ida {

// Vandermonde and Systematic are Rabin's IDA over GF(2^8) (this file);
// Fermat is the asymptotic instantiation over GF(2^16 + 1) (fnt.hpp).
enum class Dispersal : uint8_t { Vandermonde = 0, Systematic = 1, Fermat = 2 };

// n x t dispersal matrix, row-major. xs: n distinct non-zero points.
std::vector<uint8_t> dispersal_matrix(Dispersal d, const std::vector<uint8_t>& xs, unsigned t);

// Generic dispersal with an n x t matrix G (row-major). Rows that are unit
// vectors are produced by copying, without arithmetic.
std::vector<std::vector<uint8_t>> disperse_matrix(const uint8_t* data, size_t len, unsigned t,
                                                  const std::vector<uint8_t>& G, size_t n,
                                                  unsigned threads = 1);

// Generic recovery: rows is the t x t matrix formed by the rows of G of the
// t pieces used (row-major, rows[l] belongs to pieces[l]). Must be invertible.
std::vector<uint8_t> recover_matrix(const std::vector<const std::vector<uint8_t>*>& pieces,
                                    const std::vector<uint8_t>& rows, unsigned t, size_t len,
                                    unsigned threads = 1);

// Vandermonde form: returns n vectors of ceil(|data| / t) bytes each. xs must
// hold n distinct non-zero points.
std::vector<std::vector<uint8_t>> disperse(const uint8_t* data, size_t len, unsigned t,
                                           const std::vector<uint8_t>& xs, unsigned threads = 1);

// Vandermonde form: pieces[l] is held by the participant at point xs[l];
// exactly t pieces. Returns the first `len` bytes of the recovered data.
std::vector<uint8_t> recover(const std::vector<const std::vector<uint8_t>*>& pieces,
                             const std::vector<uint8_t>& xs, unsigned t, size_t len,
                             unsigned threads = 1);

// The inverse of the Vandermonde matrix for the given t points (row-major).
std::vector<uint8_t> vandermonde_inverse(const std::vector<uint8_t>& xs);

}  // namespace mss::ida
