#include "mss/fnt.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <stdexcept>
#include <thread>

#include "mss/bytes.hpp"

namespace mss::fnt {
namespace {

constexpr uint32_t kG = 3;  // primitive root of GF(65537)

inline uint32_t mul(uint32_t a, uint32_t b) {
    return static_cast<uint32_t>(static_cast<uint64_t>(a) * b % kP);
}
inline uint32_t add(uint32_t a, uint32_t b) {
    uint32_t s = a + b;
    return s >= kP ? s - kP : s;
}
inline uint32_t sub(uint32_t a, uint32_t b) { return a >= b ? a - b : a + kP - b; }

uint32_t power(uint32_t a, uint64_t e) {
    uint32_t r = 1;
    while (e) {
        if (e & 1) r = mul(r, a);
        a = mul(a, a);
        e >>= 1;
    }
    return r;
}
uint32_t inverse(uint32_t a) {
    if (a % kP == 0) throw std::domain_error("GF(65537): inverse of zero");
    return power(a, kP - 2);
}
uint32_t root_of_unity(unsigned L) { return power(kG, (kP - 1) / L); }

bool is_pow2(unsigned x) { return x && !(x & (x - 1)); }
unsigned next_pow2(unsigned x) {
    unsigned p = 1;
    while (p < x) p <<= 1;
    return p;
}

// Precomputed tables for transforms of one length.
struct Plan {
    unsigned L = 1;
    std::vector<uint32_t> rev, fwd, inv;  // bit reversal, twiddles w^i and w^-i (i < L/2)
    uint32_t linv = 1;

    explicit Plan(unsigned len) : L(len), rev(len), fwd(std::max(1u, len / 2)), inv(std::max(1u, len / 2)) {
        unsigned bits = 0;
        while ((1u << bits) < L) ++bits;
        for (unsigned i = 0; i < L; ++i) {
            unsigned r = 0;
            for (unsigned b = 0; b < bits; ++b)
                if (i & (1u << b)) r |= 1u << (bits - 1 - b);
            rev[i] = r;
        }
        const uint32_t w = root_of_unity(L), wi = inverse(w);
        uint32_t a = 1, b = 1;
        for (unsigned i = 0; i < L / 2; ++i) {
            fwd[i] = a;
            inv[i] = b;
            a = mul(a, w);
            b = mul(b, wi);
        }
        linv = inverse(L % kP);
    }

    void run(uint32_t* x, bool inverse_tf) const {
        for (unsigned i = 0; i < L; ++i)
            if (i < rev[i]) std::swap(x[i], x[rev[i]]);
        const std::vector<uint32_t>& tw = inverse_tf ? inv : fwd;
        for (unsigned len = 2; len <= L; len <<= 1) {
            const unsigned half = len / 2, step = L / len;
            for (unsigned i = 0; i < L; i += len)
                for (unsigned j = 0; j < half; ++j) {
                    const uint32_t u = x[i + j], v = mul(x[i + j + half], tw[j * step]);
                    x[i + j] = add(u, v);
                    x[i + j + half] = sub(u, v);
                }
        }
        if (inverse_tf)
            for (unsigned i = 0; i < L; ++i) x[i] = mul(x[i], linv);
    }
};

// ---- batched transforms: B blocks at once, stored as rows x[k * B + blk], so
// that every butterfly is a loop over blocks that the compiler vectorizes in
// 32-bit lanes (an AVX2 clone is selected at run time on x86-64 Linux).
constexpr unsigned kB = 64;

#if defined(__x86_64__) && defined(__linux__) && (defined(__GNUC__) || defined(__clang__))
#define MSS_CLONES __attribute__((target_clones("avx2", "default")))
#else
#define MSS_CLONES
#endif

// a * c mod p for a <= 65536 and c <= 65535: the product fits in 32 bits and
// 2^16 = -1 gives x = hi * 2^16 + lo = lo - hi.
inline uint32_t mulc(uint32_t a, uint32_t c) {
    const uint32_t x = a * c, lo = x & 0xFFFF, hi = x >> 16;
    return lo - hi + (lo < hi ? kP : 0);
}
// General product (either factor may be 65536 = -1).
inline uint32_t mulg(uint32_t a, uint32_t c) {
    const uint32_t r = mulc(a, c);  // a = c = 65536 wraps to 0; the result is 1
    return (a == 65536 && c == 65536) ? 1u : r;
}

MSS_CLONES void butterfly_rows(uint32_t* __restrict u, uint32_t* __restrict v, uint32_t tw, unsigned B) {
    for (unsigned i = 0; i < B; ++i) {
        const uint32_t a = u[i], b = mulc(v[i], tw);
        const uint32_t s = a + b, d = a - b + (a < b ? kP : 0);
        u[i] = s >= kP ? s - kP : s;
        v[i] = d;
    }
}
MSS_CLONES void scale_row(uint32_t* __restrict x, uint32_t c, unsigned B) {
    for (unsigned i = 0; i < B; ++i) x[i] = mulg(x[i], c);
}
MSS_CLONES void scale_row_to(uint32_t* __restrict dst, const uint32_t* __restrict x, uint32_t c, unsigned B) {
    for (unsigned i = 0; i < B; ++i) dst[i] = mulg(x[i], c);
}

void batch_run(const Plan& p, uint32_t* x, unsigned B, bool inverse_tf) {
    const unsigned L = p.L;
    for (unsigned i = 0; i < L; ++i)
        if (i < p.rev[i]) std::swap_ranges(x + i * B, x + i * B + B, x + p.rev[i] * B);
    const std::vector<uint32_t>& tw = inverse_tf ? p.inv : p.fwd;
    for (unsigned len = 2; len <= L; len <<= 1) {
        const unsigned half = len / 2, step = L / len;
        for (unsigned i = 0; i < L; i += len)
            for (unsigned j = 0; j < half; ++j)
                butterfly_rows(x + (i + j) * B, x + (i + j + half) * B, tw[j * step], B);
    }
    if (inverse_tf)
        for (unsigned i = 0; i < L; ++i) scale_row(x + i * B, p.linv, B);
}

template <typename F>
void parallel_blocks(size_t q, unsigned threads, F&& body) {
    if (threads <= 1 || q < 1024) {
        body(size_t{0}, q);
        return;
    }
    threads = static_cast<unsigned>(std::min<size_t>(threads, q / 512));
    std::vector<std::thread> pool;
    for (unsigned w = 0; w < threads; ++w) {
        const size_t a = q * w / threads, b = q * (w + 1) / threads;
        pool.emplace_back([&, a, b] { body(a, b); });
    }
    for (auto& th : pool) th.join();
}

inline uint32_t symbol_at(const uint8_t* data, size_t len, size_t s) {
    const size_t i = 2 * s;
    uint32_t v = 0;
    if (i < len) v = data[i];
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    return v;
}

std::vector<uint8_t> serialize_piece(const std::vector<uint32_t>& sym) {
    std::vector<uint32_t> exc;
    for (size_t i = 0; i < sym.size(); ++i)
        if (sym[i] == 65536) exc.push_back(static_cast<uint32_t>(i));
    Writer w;
    w.buf.reserve(8 + 2 * sym.size() + 4 + 4 * exc.size());
    w.u64(sym.size());
    const size_t at = w.buf.size();
    w.buf.resize(at + 2 * sym.size());
    uint8_t* o = w.buf.data() + at;
    for (size_t i = 0; i < sym.size(); ++i) {
        o[2 * i] = static_cast<uint8_t>(sym[i]);
        o[2 * i + 1] = static_cast<uint8_t>(sym[i] >> 8);
    }
    w.u32(static_cast<uint32_t>(exc.size()));
    for (uint32_t e : exc) w.u32(e);
    return std::move(w.buf);
}

std::vector<uint32_t> parse_piece(const std::vector<uint8_t>& b, size_t q) {
    Reader r(b);
    if (r.u64() != q) throw FormatError("FNT piece has the wrong length");
    std::vector<uint32_t> sym(q);
    const uint8_t* p = r.raw(2 * q);
    for (size_t i = 0; i < q; ++i) sym[i] = p[2 * i] | (static_cast<uint32_t>(p[2 * i + 1]) << 8);
    const uint32_t ne = r.u32();
    for (uint32_t k = 0; k < ne; ++k) {
        const uint32_t e = r.u32();
        if (e >= q || sym[e] != 0) throw FormatError("bad FNT exception list");
        sym[e] = 65536;
    }
    if (!r.done()) throw FormatError("trailing bytes in FNT piece");
    return sym;
}

}  // namespace

void ntt(uint32_t* a, unsigned L, bool inverse_tf) {
    if (!is_pow2(L) || 65536 % L) throw std::invalid_argument("ntt: bad length");
    Plan(L).run(a, inverse_tf);
}

Layout layout(unsigned t, unsigned n) {
    if (t < 1 || t > n) throw std::invalid_argument("fnt: need 1 <= t <= n");
    Layout lay;
    lay.t = t;
    lay.n = n;
    lay.T = next_pow2(t);
    const unsigned cosets = std::max(1u, (n - t + lay.T - 1) / lay.T);  // parity cosets needed
    const uint64_t need = static_cast<uint64_t>(lay.T) * (cosets + 1);
    if (need > 65536) throw std::invalid_argument("fnt: (t, n) too large for GF(65537)");
    lay.N = next_pow2(static_cast<unsigned>(need));
    const unsigned stride = lay.N / lay.T;
    lay.pos.resize(n);
    for (unsigned j = 0; j < t; ++j) lay.pos[j] = stride * j;  // systematic: f(b^j)
    for (unsigned j = t; j < n; ++j) {
        const unsigned k = j - t, r = 1 + k / lay.T, m = k % lay.T;
        lay.pos[j] = r + stride * m;  // f(w^r b^m)
    }
    return lay;
}

std::vector<std::vector<uint8_t>> disperse(const uint8_t* data, size_t len, unsigned t, unsigned n,
                                           unsigned threads) {
    const Layout lay = layout(t, n);
    const unsigned T = lay.T, N = lay.N, stride = N / T;
    const size_t nsym = (len + 1) / 2;
    const size_t q = (nsym + t - 1) / t;
    const unsigned cosets = n > t ? (n - t + T - 1) / T : 0;

    // w^(r k) for the parity cosets.
    const uint32_t w = root_of_unity(N);
    std::vector<uint32_t> twist(static_cast<size_t>(cosets + 1) * T);
    for (unsigned r = 1; r <= cosets; ++r)
        for (unsigned k = 0; k < T; ++k) twist[r * T + k] = power(w, static_cast<uint64_t>(r) * k);
    // Position -> share (or -1).
    std::vector<int> owner(N, -1);
    for (unsigned j = 0; j < n; ++j) owner[lay.pos[j]] = static_cast<int>(j);

    const Plan plan(T);
    std::vector<std::vector<uint32_t>> sym(n, std::vector<uint32_t>(q));
    parallel_blocks(q, threads, [&](size_t b0, size_t b1) {
        std::vector<uint32_t> c(static_cast<size_t>(T) * kB), tmp(c.size());
        for (size_t g0 = b0; g0 < b1; g0 += kB) {
            const unsigned B = static_cast<unsigned>(std::min<size_t>(kB, b1 - g0));
            const bool full = 2 * (g0 + B) * t <= len;  // no padding in this group
            for (unsigned m = 0; m < T; ++m) {
                uint32_t* row = c.data() + m * B;
                if (m >= t) {
                    std::fill(row, row + B, 0u);
                    continue;
                }
                if (full) {
                    const uint8_t* src = data + 2 * (g0 * t + m);
                    for (unsigned i = 0; i < B; ++i)
                        row[i] = src[2 * i * t] | (static_cast<uint32_t>(src[2 * i * t + 1]) << 8);
                } else {
                    for (unsigned i = 0; i < B; ++i) row[i] = symbol_at(data, len, (g0 + i) * t + m);
                }
                std::copy(row, row + B, sym[m].data() + g0);  // systematic share m
            }
            if (!cosets) continue;
            batch_run(plan, c.data(), B, true);  // coefficients of f, per block
            for (unsigned r = 1; r <= cosets; ++r) {
                for (unsigned k = 0; k < T; ++k)
                    scale_row_to(tmp.data() + k * B, c.data() + k * B, twist[r * T + k], B);
                batch_run(plan, tmp.data(), B, false);
                for (unsigned m = 0; m < T; ++m) {
                    const int j = owner[r + stride * m];
                    if (j >= 0) std::copy(tmp.data() + m * B, tmp.data() + m * B + B, sym[j].data() + g0);
                }
            }
        }
    });
    std::vector<std::vector<uint8_t>> out(n);
    for (unsigned j = 0; j < n; ++j) out[j] = serialize_piece(sym[j]);
    return out;
}

std::vector<uint8_t> recover(const std::vector<const std::vector<uint8_t>*>& pieces,
                             const std::vector<unsigned>& index, unsigned t, unsigned n, size_t len,
                             unsigned threads) {
    if (pieces.size() != t || index.size() != t) throw std::invalid_argument("fnt: need exactly t pieces");
    const Layout lay = layout(t, n);
    const unsigned T = lay.T, N = lay.N, stride = N / T;
    const size_t nsym = (len + 1) / 2;
    const size_t q = (nsym + t - 1) / t;

    std::vector<std::vector<uint32_t>> y(t);
    std::vector<int> have_data(t, -1);  // data position m -> piece l
    std::vector<bool> seen(n, false);
    for (unsigned l = 0; l < t; ++l) {
        if (index[l] >= n || seen[index[l]]) throw std::invalid_argument("fnt: bad share indices");
        seen[index[l]] = true;
        y[l] = parse_piece(*pieces[l], q);
        if (index[l] < t) have_data[index[l]] = static_cast<int>(l);
    }
    std::vector<unsigned> missing;
    for (unsigned m = 0; m < t; ++m)
        if (have_data[m] < 0) missing.push_back(m);

    std::vector<uint8_t> out(len);
    std::atomic<bool> bad{false};
    auto put = [&](size_t b, unsigned m, uint32_t v) {
        const size_t i = 2 * (b * t + m);
        if (v > 0xFFFF) bad = true;  // only possible with inconsistent shares
        if (i < len) out[i] = static_cast<uint8_t>(v);
        if (i + 1 < len) out[i + 1] = static_cast<uint8_t>(v >> 8);
    };

    if (missing.empty()) {  // all systematic shares: a copy
        for (size_t b = 0; b < q; ++b)
            for (unsigned m = 0; m < t; ++m) put(b, m, y[have_data[m]][b]);
        if (bad) throw FormatError("fnt: decoded value outside 16 bits");
        return out;
    }

    // Known positions: the t shares and the T - t zero (shortened) data positions.
    std::vector<uint32_t> known;
    for (unsigned l = 0; l < t; ++l) known.push_back(lay.pos[index[l]]);
    for (unsigned m = t; m < T; ++m) known.push_back(stride * m);

    // Z(x) = prod_known (x - w^p), degree T; its values and those of Z' at all w^i.
    const uint32_t w = root_of_unity(N), N_mod = N % kP;
    std::vector<uint32_t> z(N, 0), zd(N, 0);
    z[0] = 1;
    unsigned deg = 0;
    for (uint32_t p : known) {
        const uint32_t a = sub(0, power(w, p));  // -w^p
        for (unsigned k = ++deg; k > 0; --k) z[k] = add(z[k - 1], mul(z[k], a));
        z[0] = mul(z[0], a);
    }
    for (unsigned k = 1; k <= deg; ++k) zd[k - 1] = mul(z[k], k);
    const Plan planN(N);
    planN.run(z.data(), false);
    planN.run(zd.data(), false);
    // L(w^p) = N w^-p / Z'(w^p) at the received positions;
    // f(w^e) = g'(w^e) Z(w^e) w^e / N at the missing data positions.
    std::vector<uint32_t> lam(t), fac(missing.size()), mpos(missing.size());
    const uint32_t ninv = inverse(N_mod);
    for (unsigned l = 0; l < t; ++l) {
        const uint32_t p = lay.pos[index[l]];
        lam[l] = mul(mul(N_mod, power(w, N - p)), inverse(zd[p]));
    }
    for (size_t i = 0; i < missing.size(); ++i) {
        const uint32_t e = stride * missing[i];
        mpos[i] = e;
        fac[i] = mul(mul(z[e], power(w, e)), ninv);
    }

    std::vector<uint32_t> kplus(N);  // k + 1, for the formal derivative
    for (unsigned k = 0; k < N; ++k) kplus[k] = (k + 1) % kP;
    parallel_blocks(q, threads, [&](size_t b0, size_t b1) {
        std::vector<uint32_t> g(static_cast<size_t>(N) * kB);
        for (size_t g0 = b0; g0 < b1; g0 += kB) {
            const unsigned B = static_cast<unsigned>(std::min<size_t>(kB, b1 - g0));
            std::fill(g.begin(), g.begin() + static_cast<long>(N) * B, 0u);
            for (unsigned l = 0; l < t; ++l)
                scale_row_to(g.data() + lay.pos[index[l]] * B, y[l].data() + g0, lam[l], B);
            batch_run(planN, g.data(), B, true);  // coefficients of g = f L
            for (unsigned k = 0; k + 1 < N; ++k)  // g'
                scale_row_to(g.data() + k * B, g.data() + (k + 1) * B, kplus[k], B);
            std::fill(g.data() + (N - 1) * B, g.data() + N * B, 0u);
            batch_run(planN, g.data(), B, false);  // g'(w^i)
            for (unsigned i = 0; i < B; ++i) {
                const size_t blk = g0 + i;
                for (unsigned m = 0; m < t; ++m)
                    if (have_data[m] >= 0) put(blk, m, y[have_data[m]][blk]);
                for (size_t e = 0; e < missing.size(); ++e)
                    put(blk, missing[e], mulg(g[mpos[e] * B + i], fac[e]));
            }
        }
    });
    if (bad) throw FormatError("fnt: decoded value outside 16 bits");
    return out;
}

}  // namespace mss::fnt
