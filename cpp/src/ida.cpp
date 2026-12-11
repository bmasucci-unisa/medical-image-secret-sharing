#include "mss/ida.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <thread>

#include "mss/gf256.hpp"

namespace mss::ida {
namespace {

// Number of blocks processed together; t * kChunk bytes of transposed data
// stay in cache while the n (or t) outputs are accumulated.
constexpr size_t kChunk = 4096;

void check_points(const std::vector<uint8_t>& xs) {
    bool seen[256] = {false};
    for (uint8_t x : xs) {
        if (x == 0) throw std::invalid_argument("ida: evaluation point 0 is not allowed");
        if (seen[x]) throw std::invalid_argument("ida: evaluation points must be distinct");
        seen[x] = true;
    }
}

template <typename F>
void parallel_chunks(size_t q, unsigned threads, F&& body) {
    const size_t nchunks = (q + kChunk - 1) / kChunk;
    if (threads <= 1 || nchunks <= 1) {
        body(size_t{0}, nchunks);
        return;
    }
    threads = static_cast<unsigned>(std::min<size_t>(threads, nchunks));
    std::vector<std::thread> pool;
    pool.reserve(threads);
    for (unsigned w = 0; w < threads; ++w) {
        const size_t a = nchunks * w / threads, b = nchunks * (w + 1) / threads;
        pool.emplace_back([&, a, b] { body(a, b); });
    }
    for (auto& th : pool) th.join();
}

// Index k if row (length t) is the unit vector e_k, else -1.
int unit_index(const uint8_t* row, unsigned t) {
    int k = -1;
    for (unsigned c = 0; c < t; ++c) {
        if (row[c] == 0) continue;
        if (row[c] != 1 || k >= 0) return -1;
        k = static_cast<int>(c);
    }
    return k;
}

// Copies blocks i0..i0+m-1 of column k out of the interleaved data.
void gather_column(const uint8_t* data, size_t len, unsigned t, unsigned k, size_t i0, size_t m,
                   uint8_t* col) {
    const size_t full = std::min(m, len / t > i0 ? len / t - i0 : 0);  // blocks without padding
    const uint8_t* src = data + i0 * t + k;
    for (size_t i = 0; i < full; ++i) col[i] = src[i * t];
    for (size_t i = full; i < m; ++i) {
        const size_t pos = (i0 + i) * t + k;
        col[i] = pos < len ? data[pos] : 0;
    }
}

// Writes column k of blocks i0..i0+m-1 back into the interleaved output.
void scatter_column(uint8_t* out, size_t len, unsigned t, unsigned k, size_t i0, size_t m,
                    const uint8_t* col) {
    const size_t full = std::min(m, len / t > i0 ? len / t - i0 : 0);
    uint8_t* dst = out + i0 * t + k;
    for (size_t i = 0; i < full; ++i) dst[i * t] = col[i];
    for (size_t i = full; i < m; ++i) {
        const size_t pos = (i0 + i) * t + k;
        if (pos < len) out[pos] = col[i];
    }
}

std::vector<uint8_t> vandermonde(const std::vector<uint8_t>& xs, unsigned t) {
    std::vector<uint8_t> v(xs.size() * t);
    for (size_t j = 0; j < xs.size(); ++j)
        for (unsigned k = 0; k < t; ++k) v[j * t + k] = gf256::pow(xs[j], k);
    return v;
}

}  // namespace

std::vector<uint8_t> dispersal_matrix(Dispersal d, const std::vector<uint8_t>& xs, unsigned t) {
    const size_t n = xs.size();
    if (t < 1 || t > n || n > 255) throw std::invalid_argument("ida: need 1 <= t <= n <= 255");
    check_points(xs);
    std::vector<uint8_t> v = vandermonde(xs, t);
    if (d == Dispersal::Vandermonde) return v;
    // G = V * V_top^{-1}
    const std::vector<uint8_t> top(v.begin(), v.begin() + static_cast<long>(t) * t);
    const std::vector<uint8_t> inv = gf256::invert_matrix(top, t);
    std::vector<uint8_t> g(n * t, 0);
    for (size_t j = 0; j < n; ++j)
        for (unsigned c = 0; c < t; ++c) {
            uint8_t acc = 0;
            for (unsigned k = 0; k < t; ++k) acc ^= gf256::mul(v[j * t + k], inv[k * t + c]);
            g[j * t + c] = acc;
        }
    return g;
}

std::vector<std::vector<uint8_t>> disperse_matrix(const uint8_t* data, size_t len, unsigned t,
                                                  const std::vector<uint8_t>& G, size_t n,
                                                  unsigned threads) {
    if (t < 1 || G.size() != n * t) throw std::invalid_argument("ida: bad dispersal matrix");
    const size_t q = (len + t - 1) / t;
    std::vector<int> unit(n);
    for (size_t j = 0; j < n; ++j) unit[j] = unit_index(&G[j * t], t);

    std::vector<std::vector<uint8_t>> out(n, std::vector<uint8_t>(q, 0));

    parallel_chunks(q, threads, [&](size_t c0, size_t c1) {
        std::vector<uint8_t> cols(static_cast<size_t>(t) * kChunk);
        for (size_t c = c0; c < c1; ++c) {
            const size_t i0 = c * kChunk;
            const size_t m = std::min(kChunk, q - i0);
            for (unsigned k = 0; k < t; ++k)
                gather_column(data, len, t, k, i0, m, cols.data() + static_cast<size_t>(k) * kChunk);
            for (size_t j = 0; j < n; ++j) {
                uint8_t* dst = out[j].data() + i0;
                if (unit[j] >= 0) {  // systematic share: a column in clear
                    std::memcpy(dst, cols.data() + static_cast<size_t>(unit[j]) * kChunk, m);
                    continue;
                }
                for (unsigned k = 0; k < t; ++k)
                    gf256::region_mul_add(dst, cols.data() + static_cast<size_t>(k) * kChunk,
                                          G[j * t + k], m);
            }
        }
    });
    return out;
}

std::vector<uint8_t> recover_matrix(const std::vector<const std::vector<uint8_t>*>& pieces,
                                    const std::vector<uint8_t>& rows, unsigned t, size_t len,
                                    unsigned threads) {
    if (pieces.size() != t || rows.size() != static_cast<size_t>(t) * t)
        throw std::invalid_argument("ida: recover needs exactly t pieces");
    const size_t q = (len + t - 1) / t;
    for (auto* p : pieces)
        if (p->size() != q) throw std::invalid_argument("ida: piece has the wrong length");

    // Columns available in clear (systematic rows) and those to solve for.
    std::vector<int> known_from(t, -1);  // column k -> piece index
    std::vector<unsigned> other_rows;    // pieces that are not unit rows
    for (unsigned l = 0; l < t; ++l) {
        const int k = unit_index(&rows[static_cast<size_t>(l) * t], t);
        if (k >= 0 && known_from[k] < 0)
            known_from[k] = static_cast<int>(l);
        else
            other_rows.push_back(l);
    }
    std::vector<unsigned> known, missing;
    for (unsigned k = 0; k < t; ++k) (known_from[k] >= 0 ? known : missing).push_back(k);
    if (missing.size() != other_rows.size()) throw std::domain_error("ida: singular selection");

    // B_M = A^{-1} (y_R + G[R][S] B_S), with A = G[R][M] (characteristic 2).
    const size_t u = missing.size(), s = known.size();
    std::vector<uint8_t> a(u * u), ainv, cm(u * s, 0);
    for (size_t r = 0; r < u; ++r)
        for (size_t c = 0; c < u; ++c) a[r * u + c] = rows[other_rows[r] * t + missing[c]];
    if (u) ainv = gf256::invert_matrix(a, u);
    for (size_t mi = 0; mi < u; ++mi)
        for (size_t si = 0; si < s; ++si) {
            uint8_t acc = 0;
            for (size_t r = 0; r < u; ++r)
                acc ^= gf256::mul(ainv[mi * u + r], rows[other_rows[r] * t + known[si]]);
            cm[mi * s + si] = acc;
        }

    std::vector<uint8_t> out(len);
    parallel_chunks(q, threads, [&](size_t c0, size_t c1) {
        std::vector<uint8_t> col(kChunk);
        for (size_t c = c0; c < c1; ++c) {
            const size_t i0 = c * kChunk;
            const size_t m = std::min(kChunk, q - i0);
            for (unsigned k : known)
                scatter_column(out.data(), len, t, k, i0, m, pieces[known_from[k]]->data() + i0);
            for (size_t mi = 0; mi < u; ++mi) {
                std::memset(col.data(), 0, m);
                for (size_t r = 0; r < u; ++r)
                    gf256::region_mul_add(col.data(), pieces[other_rows[r]]->data() + i0,
                                          ainv[mi * u + r], m);
                for (size_t si = 0; si < s; ++si)
                    gf256::region_mul_add(col.data(), pieces[known_from[known[si]]]->data() + i0,
                                          cm[mi * s + si], m);
                scatter_column(out.data(), len, t, missing[mi], i0, m, col.data());
            }
        }
    });
    return out;
}

std::vector<std::vector<uint8_t>> disperse(const uint8_t* data, size_t len, unsigned t,
                                           const std::vector<uint8_t>& xs, unsigned threads) {
    return disperse_matrix(data, len, t, dispersal_matrix(Dispersal::Vandermonde, xs, t), xs.size(),
                           threads);
}

std::vector<uint8_t> vandermonde_inverse(const std::vector<uint8_t>& xs) {
    const auto t = static_cast<unsigned>(xs.size());
    return gf256::invert_matrix(vandermonde(xs, t), t);
}

std::vector<uint8_t> recover(const std::vector<const std::vector<uint8_t>*>& pieces,
                             const std::vector<uint8_t>& xs, unsigned t, size_t len,
                             unsigned threads) {
    if (xs.size() != t) throw std::invalid_argument("ida: recover needs exactly t pieces");
    check_points(xs);
    return recover_matrix(pieces, vandermonde(xs, t), t, len, threads);
}

}  // namespace mss::ida
