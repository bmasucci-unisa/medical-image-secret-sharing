#include "mss/baselines.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <thread>

#include "mss/bytes.hpp"

namespace mss::baselines {
namespace {

constexpr char kMagic[4] = {'M', 'S', 'B', '1'};
constexpr size_t kChunk = 4096;

using clock_type = std::chrono::steady_clock;

class Stopwatch {
public:
    explicit Stopwatch(Timings& t) : t_(t), last_(clock_type::now()), start_(last_) {}
    void lap(const char* phase) {
        auto now = clock_type::now();
        t_[phase] += std::chrono::duration<double, std::milli>(now - last_).count();
        last_ = now;
    }
    void total() {
        t_["total"] = std::chrono::duration<double, std::milli>(clock_type::now() - start_).count();
    }

private:
    Timings& t_;
    clock_type::time_point last_, start_;
};

template <typename F>
void parallel_chunks(size_t q, unsigned threads, F&& body) {
    const size_t nchunks = (q + kChunk - 1) / kChunk;
    if (threads <= 1 || nchunks <= 1) {
        body(size_t{0}, nchunks);
        return;
    }
    threads = static_cast<unsigned>(std::min<size_t>(threads, nchunks));
    std::vector<std::thread> pool;
    for (unsigned w = 0; w < threads; ++w) {
        const size_t a = nchunks * w / threads, b = nchunks * (w + 1) / threads;
        pool.emplace_back([&, a, b] { body(a, b); });
    }
    for (auto& th : pool) th.join();
}

// ------------------------------------------------------------ vector kernels
// The inner loops are auto-vectorized; on x86-64 Linux an AVX2 clone is
// selected at run time, as for the GF(2^8) kernels of the proposed scheme, so
// that the comparison is not biased by the instruction set.
#if defined(__x86_64__) && defined(__linux__) && (defined(__GNUC__) || defined(__clang__))
#define MSS_CLONES __attribute__((target_clones("avx2", "default")))
#else
#define MSS_CLONES
#endif

MSS_CLONES void mac_u32(uint32_t* acc, const uint8_t* src, uint32_t c, size_t m) {
    for (size_t i = 0; i < m; ++i) acc[i] += c * src[i];
}
MSS_CLONES void reduce_251(uint8_t* dst, const uint32_t* acc, size_t m) {
    for (size_t i = 0; i < m; ++i) dst[i] = static_cast<uint8_t>(acc[i] % 251u);
}
MSS_CLONES void reduce_31(uint8_t* dst, const uint32_t* acc, size_t m) {
    for (size_t i = 0; i < m; ++i) dst[i] = static_cast<uint8_t>(acc[i] % 31u);
}
template <unsigned P>
void reduce(uint8_t* dst, const uint32_t* acc, size_t m) {
    if constexpr (P == 251) reduce_251(dst, acc, m);
    else reduce_31(dst, acc, m);
}

// ------------------------------------------------------------ GF(p), p prime
template <unsigned P>
struct Fp {
    static uint32_t pow(uint32_t a, unsigned e) {
        uint32_t r = 1;
        a %= P;
        while (e) {
            if (e & 1) r = r * a % P;
            a = a * a % P;
            e >>= 1;
        }
        return r;
    }
    static uint32_t inv(uint32_t a) {
        if (a % P == 0) throw std::domain_error("GF(p): inverse of zero");
        return pow(a, P - 2);
    }
    static std::vector<uint32_t> invert(std::vector<uint32_t> a, size_t k) {
        std::vector<uint32_t> r(k * k, 0);
        for (size_t i = 0; i < k; ++i) r[i * k + i] = 1;
        for (size_t c = 0; c < k; ++c) {
            size_t piv = c;
            while (piv < k && a[piv * k + c] == 0) ++piv;
            if (piv == k) throw std::domain_error("GF(p): singular matrix");
            if (piv != c)
                for (size_t j = 0; j < k; ++j) {
                    std::swap(a[piv * k + j], a[c * k + j]);
                    std::swap(r[piv * k + j], r[c * k + j]);
                }
            const uint32_t s = inv(a[c * k + c]);
            for (size_t j = 0; j < k; ++j) {
                a[c * k + j] = a[c * k + j] * s % P;
                r[c * k + j] = r[c * k + j] * s % P;
            }
            for (size_t row = 0; row < k; ++row) {
                if (row == c || a[row * k + c] == 0) continue;
                const uint32_t f = P - a[row * k + c];
                for (size_t j = 0; j < k; ++j) {
                    a[row * k + j] = (a[row * k + j] + f * a[c * k + j]) % P;
                    r[row * k + j] = (r[row * k + j] + f * r[c * k + j]) % P;
                }
            }
        }
        return r;
    }
};

// Evaluates the polynomials of all blocks at x_1..x_n: the block matrix
// (q x t) times the Vandermonde matrix, column by column with 32-bit
// accumulators and one reduction per output value.
template <unsigned P>
std::vector<std::vector<uint8_t>> disperse_p(const uint8_t* u, size_t len, unsigned t, unsigned n,
                                             unsigned threads) {
    static_assert(static_cast<uint64_t>(P - 1) * (P - 1) * 255 < (1ull << 32), "overflow");
    const size_t q = len / t;  // len is a multiple of t
    std::vector<uint32_t> coef(static_cast<size_t>(n) * t);
    for (unsigned j = 0; j < n; ++j)
        for (unsigned k = 0; k < t; ++k) coef[j * t + k] = Fp<P>::pow(j + 1, k);
    std::vector<std::vector<uint8_t>> out(n, std::vector<uint8_t>(q));
    parallel_chunks(q, threads, [&](size_t c0, size_t c1) {
        std::vector<uint8_t> cols(static_cast<size_t>(t) * kChunk);
        std::vector<uint32_t> acc(kChunk);
        for (size_t c = c0; c < c1; ++c) {
            const size_t i0 = c * kChunk, m = std::min(kChunk, q - i0);
            for (unsigned k = 0; k < t; ++k) {
                uint8_t* col = &cols[static_cast<size_t>(k) * kChunk];
                const uint8_t* src = u + i0 * t + k;
                for (size_t i = 0; i < m; ++i) col[i] = src[i * t];
            }
            for (unsigned j = 0; j < n; ++j) {
                std::fill(acc.begin(), acc.begin() + static_cast<long>(m), 0u);
                for (unsigned k = 0; k < t; ++k)
                    mac_u32(acc.data(), &cols[static_cast<size_t>(k) * kChunk], coef[j * t + k], m);
                reduce<P>(out[j].data() + i0, acc.data(), m);
            }
        }
    });
    return out;
}

// Recovers every block from t shares at points xs: B = W^{-1} y, W inverted once.
template <unsigned P>
std::vector<uint8_t> recover_p(const std::vector<const uint8_t*>& y, const std::vector<unsigned>& xs,
                               unsigned t, size_t q, unsigned threads) {
    std::vector<uint32_t> w(static_cast<size_t>(t) * t);
    for (unsigned l = 0; l < t; ++l)
        for (unsigned k = 0; k < t; ++k) w[l * t + k] = Fp<P>::pow(xs[l], k);
    const std::vector<uint32_t> winv = Fp<P>::invert(w, t);
    std::vector<uint8_t> out(q * t);
    parallel_chunks(q, threads, [&](size_t c0, size_t c1) {
        std::vector<uint32_t> acc(kChunk);
        std::vector<uint8_t> col(kChunk);
        for (size_t c = c0; c < c1; ++c) {
            const size_t i0 = c * kChunk, m = std::min(kChunk, q - i0);
            for (unsigned k = 0; k < t; ++k) {
                std::fill(acc.begin(), acc.begin() + static_cast<long>(m), 0u);
                for (unsigned l = 0; l < t; ++l) mac_u32(acc.data(), y[l] + i0, winv[k * t + l], m);
                reduce<P>(col.data(), acc.data(), m);
                uint8_t* dst = out.data() + i0 * t + k;
                for (size_t i = 0; i < m; ++i) dst[i * t] = col[i];
            }
        }
    });
    return out;
}

// ------------------------------------------------------------ helpers
void put_base31(std::vector<uint8_t>& v, uint64_t x, unsigned digits) {
    for (unsigned d = digits; d-- > 0;) {
        uint64_t p = 1;
        for (unsigned i = 0; i < d; ++i) p *= 31;
        v.push_back(static_cast<uint8_t>(x / p % 31));
    }
}

Bytes pack5(const std::vector<uint8_t>& v) {
    Bytes out((v.size() * 5 + 7) / 8, 0);
    uint64_t acc = 0;
    unsigned bits = 0;
    size_t o = 0;
    for (uint8_t x : v) {
        acc |= static_cast<uint64_t>(x) << bits;
        bits += 5;
        while (bits >= 8) {
            out[o++] = static_cast<uint8_t>(acc);
            acc >>= 8;
            bits -= 8;
        }
    }
    if (bits) out[o] = static_cast<uint8_t>(acc);
    return out;
}

std::vector<uint8_t> unpack5(const uint8_t* p, size_t nbytes, size_t count) {
    if (nbytes < (count * 5 + 7) / 8) throw FormatError("packed share too short");
    std::vector<uint8_t> v(count);
    uint64_t acc = 0;
    unsigned bits = 0;
    size_t in = 0;
    for (size_t i = 0; i < count; ++i) {
        while (bits < 5) {
            acc |= static_cast<uint64_t>(p[in++]) << bits;
            bits += 8;
        }
        v[i] = static_cast<uint8_t>(acc & 31);
        acc >>= 5;
        bits -= 5;
    }
    return v;
}

Bytes serialize(Scheme s, unsigned t, unsigned n, unsigned j, size_t m, size_t r, size_t q,
                const Bytes& payload) {
    Writer w;
    w.buf.reserve(payload.size() + 48);
    w.raw(kMagic, 4);
    w.u8(static_cast<uint8_t>(s));
    w.u16(static_cast<uint16_t>(t));
    w.u16(static_cast<uint16_t>(n));
    w.u16(static_cast<uint16_t>(j));
    w.u8(static_cast<uint8_t>(j));  // x_j = j
    w.u64(m);
    w.u64(r);
    w.u64(q);
    w.blob64(payload);
    return std::move(w.buf);
}

struct Parsed {
    Scheme scheme;
    unsigned t, n, j, x;
    uint64_t m, r, q;
    const uint8_t* payload;
    size_t payload_len;
};

Parsed parse(const Bytes& b) {
    Reader rd(b);
    if (std::memcmp(rd.raw(4), kMagic, 4) != 0) throw FormatError("not a baseline share");
    Parsed p{};
    const uint8_t s = rd.u8();
    if (s != 1 && s != 2) throw FormatError("unknown baseline scheme");
    p.scheme = static_cast<Scheme>(s);
    p.t = rd.u16();
    p.n = rd.u16();
    p.j = rd.u16();
    p.x = rd.u8();
    p.m = rd.u64();
    p.r = rd.u64();
    p.q = rd.u64();
    p.payload_len = static_cast<size_t>(rd.u64());
    p.payload = rd.raw(p.payload_len);
    if (!rd.done()) throw FormatError("trailing bytes in baseline share");
    return p;
}

}  // namespace

// ------------------------------------------------------------ public helpers
Scheme scheme_from_string(const std::string& s) {
    if (s == "thien-lin" || s == "tl" || s == "thienlin") return Scheme::ThienLin;
    if (s == "kanso-ghebleh" || s == "kg" || s == "kansoghebleh") return Scheme::KansoGhebleh;
    throw std::invalid_argument("unknown baseline scheme: " + s + " (thien-lin, kanso-ghebleh)");
}

std::string scheme_name(Scheme s) { return s == Scheme::ThienLin ? "thien-lin" : "kanso-ghebleh"; }

unsigned max_participants(Scheme s) { return s == Scheme::ThienLin ? 250 : 30; }

std::vector<uint32_t> keyed_permutation(size_t r, const Bytes& key) {
    if (key.size() != 32) throw std::invalid_argument("permutation key must be 32 bytes");
    std::vector<uint32_t> perm(r);
    for (size_t i = 0; i < r; ++i) perm[i] = static_cast<uint32_t>(i);
    if (r < 2) return perm;
    // r - 1 random 32-bit words from AES-256-CTR(key, 0).
    std::vector<uint32_t> rnd(r - 1, 0);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                       EVP_CIPHER_CTX_free);
    const uint8_t iv[16] = {0};
    int outl = 0;
    auto* bytes = reinterpret_cast<uint8_t*>(rnd.data());
    const size_t total = rnd.size() * 4;
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr, key.data(), iv) != 1)
        throw std::runtime_error("AES-CTR init failed");
    for (size_t off = 0; off < total; off += 1u << 30) {
        const int piece = static_cast<int>(std::min<size_t>(total - off, 1u << 30));
        if (EVP_EncryptUpdate(ctx.get(), bytes + off, &outl, bytes + off, piece) != 1)
            throw std::runtime_error("AES-CTR failed");
    }
    // Fisher-Yates; index in [0, i] by multiply-shift (bias < 2^-32 * r).
    for (size_t i = r - 1; i > 0; --i) {
        const size_t k = static_cast<size_t>((static_cast<uint64_t>(rnd[i - 1]) * (i + 1)) >> 32);
        std::swap(perm[i], perm[k]);
    }
    return perm;
}

std::vector<uint8_t> kg_encode(const Bytes& s, size_t* c_len) {
    const size_t m = s.size();
    std::vector<uint8_t> v;
    v.reserve(m + m / 8 + 16);
    put_base31(v, m, 8);                                   // L
    for (uint8_t b : s) v.push_back(b & 15);               // D
    const size_t c0 = v.size();
    for (size_t i = 0; i < m;) {                           // C = RLE(E)
        const uint8_t e = s[i] >> 4;
        size_t l = 1;
        while (i + l < m && (s[i + l] >> 4) == e) ++l;
        i += l;
        if (l <= 30) {
            v.push_back(e);
            v.push_back(static_cast<uint8_t>(l));
        } else {
            unsigned j = 0;
            for (uint64_t x = l; x; x /= 31) ++j;
            if (j > 16) throw std::length_error("run too long for the Kanso-Ghebleh RLE");
            v.push_back(static_cast<uint8_t>(32 - j));
            v.push_back(e);
            put_base31(v, l, j);
        }
    }
    if (c_len) *c_len = v.size() - c0;
    return v;
}

Bytes kg_decode(const std::vector<uint8_t>& v) {
    if (v.size() < 8) throw FormatError("Kanso-Ghebleh: V too short");
    uint64_t m = 0;
    for (int i = 0; i < 8; ++i) m = m * 31 + v[i];
    if (8 + m > v.size()) throw FormatError("Kanso-Ghebleh: bad length L");
    Bytes s(m);
    for (size_t i = 0; i < m; ++i) s[i] = v[8 + i];
    size_t pos = 8 + m, out = 0;
    auto next = [&]() -> uint8_t {
        if (pos >= v.size()) throw FormatError("Kanso-Ghebleh: truncated RLE");
        return v[pos++];
    };
    while (out < m) {
        const uint8_t a = next();
        uint8_t e;
        uint64_t l;
        if (a <= 15) {
            e = a;
            l = next();
        } else {
            const unsigned j = 32u - a;
            e = next();
            l = 0;
            for (unsigned d = 0; d < j; ++d) l = l * 31 + next();
        }
        if (e > 15 || l == 0 || out + l > m) throw FormatError("Kanso-Ghebleh: bad RLE run");
        for (uint64_t k = 0; k < l; ++k) s[out++] |= static_cast<uint8_t>(e << 4);
    }
    return s;
}

// ------------------------------------------------------------ sharing
ShareOut share(Scheme sc, const Bytes& img, unsigned t, unsigned n, const Bytes& key,
               unsigned threads) {
    if (t < 1 || t > n || n > max_participants(sc))
        throw std::invalid_argument(scheme_name(sc) + ": need 1 <= t <= n <= " +
                                    std::to_string(max_participants(sc)));
    ShareOut out;
    out.m = img.size();
    Stopwatch sw(out.timings);
    std::vector<uint8_t> u;  // the sequence that is dispersed, padded to a multiple of t
    std::vector<std::vector<uint8_t>> pieces;

    if (sc == Scheme::ThienLin) {
        // 1. permute the pixels
        const auto perm = keyed_permutation(img.size(), key);
        std::vector<uint8_t> p(img.size());
        for (size_t i = 0; i < p.size(); ++i) p[i] = img[perm[i]];
        sw.lap("permute");
        // 2. E: v < 250 as is, v >= 250 as (250, v - 250)
        u.reserve(p.size() + p.size() / 32 + t);
        for (uint8_t v : p) {
            if (v < 250) {
                u.push_back(v);
            } else {
                u.push_back(250);
                u.push_back(static_cast<uint8_t>(v - 250));
                ++out.extra;
            }
        }
        out.r = u.size();
        u.resize((u.size() + t - 1) / t * t, 0);
        sw.lap("encode");
        // 3. sections of t values over GF(251)
        pieces = disperse_p<251>(u.data(), u.size(), t, n, threads);
        sw.lap("disperse");
        const size_t q = u.size() / t;
        out.shares.resize(n);
        for (unsigned j = 0; j < n; ++j)
            out.shares[j] = serialize(sc, t, n, j + 1, out.m, out.r, q, pieces[j]);
        sw.lap("serialize");
    } else {
        // Phase 1: nibbles, RLE, V = <L | D | C>
        std::vector<uint8_t> v = kg_encode(img, &out.extra);
        out.r = v.size();
        v.resize((v.size() + t - 1) / t * t, 0);
        sw.lap("encode");
        // Phase 2: shuffle, blocks, polynomials over GF(31)
        const auto perm = keyed_permutation(v.size(), key);
        u.resize(v.size());
        for (size_t i = 0; i < u.size(); ++i) u[i] = v[perm[i]];
        sw.lap("permute");
        pieces = disperse_p<31>(u.data(), u.size(), t, n, threads);
        sw.lap("disperse");
        const size_t q = u.size() / t;
        out.shares.resize(n);
        for (unsigned j = 0; j < n; ++j)
            out.shares[j] = serialize(sc, t, n, j + 1, out.m, out.r, q, pack5(pieces[j]));
        sw.lap("serialize");  // includes packing at 5 bits per value
    }
    sw.total();
    return out;
}

// ------------------------------------------------------------ reconstruction
ReconstructOut reconstruct(const std::vector<Bytes>& shares, const Bytes& key, unsigned threads) {
    ReconstructOut out;
    Stopwatch sw(out.timings);
    if (shares.empty()) throw std::invalid_argument("no shares");
    std::vector<Parsed> ps;
    for (const auto& b : shares) ps.push_back(parse(b));
    const Parsed& ref = ps[0];
    const unsigned t = ref.t;
    if (ps.size() < t) throw std::invalid_argument("fewer than t shares");
    std::vector<const uint8_t*> y(t);
    std::vector<unsigned> xs(t);
    std::vector<std::vector<uint8_t>> unpacked;
    unpacked.reserve(t);
    for (unsigned l = 0; l < t; ++l) {
        const Parsed& p = ps[l];
        if (p.scheme != ref.scheme || p.t != t || p.m != ref.m || p.r != ref.r || p.q != ref.q)
            throw FormatError("shares of different sharings");
        xs[l] = p.x;
        if (ref.scheme == Scheme::KansoGhebleh) {
            unpacked.push_back(unpack5(p.payload, p.payload_len, ref.q));
            y[l] = unpacked.back().data();
        } else {
            if (p.payload_len != ref.q) throw FormatError("bad share length");
            y[l] = p.payload;
        }
    }
    sw.lap("parse");
    const size_t q = static_cast<size_t>(ref.q);

    if (ref.scheme == Scheme::ThienLin) {
        const std::vector<uint8_t> e = recover_p<251>(y, xs, t, q, threads);
        sw.lap("recover");
        std::vector<uint8_t> p(ref.m);
        size_t k = 0;
        for (size_t i = 0; i < p.size(); ++i) {
            if (k >= ref.r) throw FormatError("Thien-Lin: E too short");
            uint8_t v = e[k++];
            if (v == 250) {
                if (k >= ref.r) throw FormatError("Thien-Lin: dangling escape");
                v = static_cast<uint8_t>(250 + e[k++]);
            } else if (v > 250) {
                throw FormatError("Thien-Lin: value outside GF(251) coding");
            }
            p[i] = v;
        }
        sw.lap("decode");
        const auto perm = keyed_permutation(p.size(), key);
        out.pixels.resize(p.size());
        for (size_t i = 0; i < p.size(); ++i) out.pixels[perm[i]] = p[i];
        sw.lap("unpermute");
    } else {
        const std::vector<uint8_t> uu = recover_p<31>(y, xs, t, q, threads);
        sw.lap("recover");
        const auto perm = keyed_permutation(uu.size(), key);
        std::vector<uint8_t> v(uu.size());
        for (size_t i = 0; i < uu.size(); ++i) v[perm[i]] = uu[i];
        sw.lap("unpermute");
        out.pixels = kg_decode(v);
        sw.lap("decode");
    }
    sw.total();
    return out;
}

}  // namespace mss::baselines
