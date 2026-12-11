// Self-contained tests of the C++ core (no test framework needed).
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#include "mss/baselines.hpp"
#include "mss/bytes.hpp"
#include "mss/codec.hpp"
#include "mss/fnt.hpp"
#include "mss/crypto.hpp"
#include "mss/gf256.hpp"
#include "mss/ida.hpp"
#include "mss/scheme.hpp"
#include "mss/shamir.hpp"

using mss::Bytes;

static int g_fail = 0, g_checks = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            ++g_fail;                                                            \
            std::fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                        \
    } while (0)

static std::mt19937_64 rng(12345);

static Bytes rand_bytes(size_t n) {
    Bytes b(n);
    for (auto& x : b) x = static_cast<uint8_t>(rng());
    return b;
}

static uint8_t slow_mul(uint8_t a, uint8_t b) {
    unsigned r = 0, aa = a;
    for (int i = 0; i < 8; ++i)
        if (b & (1 << i)) r ^= aa << i;
    for (int i = 15; i >= 8; --i)
        if (r & (1u << i)) r ^= mss::gf256::kPoly << (i - 8);
    return static_cast<uint8_t>(r);
}

static void run(const char* name, const std::function<void()>& f) {
    const int before = g_fail;
    try {
        f();
    } catch (const std::exception& e) {
        ++g_fail;
        std::fprintf(stderr, "  EXCEPTION in %s: %s\n", name, e.what());
    }
    std::fprintf(stderr, "%s %s\n", g_fail == before ? "[ ok ]" : "[FAIL]", name);
}

// ------------------------------------------------------------------ GF(2^8)
static void test_gf() {
    using namespace mss::gf256;
    bool all = true;
    for (int a = 0; a < 256; ++a)
        for (int b = 0; b < 256; ++b) all &= mul(a, b) == slow_mul(a, b);
    CHECK(all);
    CHECK(mul(0x57, 0x83) == 0xC1);  // FIPS-197 example
    for (int a = 1; a < 256; ++a) CHECK(mul(a, inv(a)) == 1);
    // SIMD kernel against the portable one.
    for (size_t len : {0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 1000, 4096, 4099}) {
        Bytes src = rand_bytes(len), d1 = rand_bytes(len), d2 = d1;
        uint8_t c = static_cast<uint8_t>(rng() | 2);
        region_mul_add(d1.data(), src.data(), c, len);
        force_scalar(true);
        region_mul_add(d2.data(), src.data(), c, len);
        force_scalar(false);
        CHECK(d1 == d2);
    }
    std::fprintf(stderr, "       (region kernel: %s)\n", kernel_name());
}

// ------------------------------------------------------------------ IDA
static void ida_case(unsigned t, unsigned n, size_t len, int trials) {
    Bytes data = rand_bytes(len);
    std::vector<uint8_t> xs(n);
    for (unsigned j = 0; j < n; ++j) xs[j] = static_cast<uint8_t>(j + 1);
    auto pieces = mss::ida::disperse(data.data(), data.size(), t, xs, 1 + (rng() % 3));
    CHECK(pieces.size() == n);
    CHECK(pieces[0].size() == (len + t - 1) / t);
    for (int tr = 0; tr < trials; ++tr) {
        std::vector<unsigned> idx(n);
        for (unsigned j = 0; j < n; ++j) idx[j] = j;
        std::shuffle(idx.begin(), idx.end(), rng);
        std::vector<const Bytes*> sel;
        std::vector<uint8_t> sx;
        for (unsigned l = 0; l < t; ++l) {
            sel.push_back(&pieces[idx[l]]);
            sx.push_back(xs[idx[l]]);
        }
        CHECK(mss::ida::recover(sel, sx, t, len, 2) == data);
    }
}

static void test_ida() {
    ida_case(1, 1, 100, 1);
    ida_case(2, 3, 0, 3);
    ida_case(2, 3, 1, 3);
    ida_case(3, 5, 1001, 10);
    ida_case(4, 8, 100003, 20);
    ida_case(16, 32, 77777, 10);
    ida_case(32, 64, 300001, 10);
    ida_case(100, 255, 54321, 3);
    ida_case(255, 255, 10000, 2);
    // Every subset of 3 out of 5.
    Bytes data = rand_bytes(5000);
    std::vector<uint8_t> xs = {1, 2, 3, 4, 5};
    auto pieces = mss::ida::disperse(data.data(), data.size(), 3, xs);
    int ok = 0;
    for (int a = 0; a < 5; ++a)
        for (int b = a + 1; b < 5; ++b)
            for (int c = b + 1; c < 5; ++c)
                ok += mss::ida::recover({&pieces[a], &pieces[b], &pieces[c]},
                                        {xs[a], xs[b], xs[c]}, 3, data.size()) == data;
    CHECK(ok == 10);
    // Non-default points.
    std::vector<uint8_t> xs2 = {7, 200, 13, 99};
    auto p2 = mss::ida::disperse(data.data(), data.size(), 2, xs2);
    CHECK(mss::ida::recover({&p2[3], &p2[1]}, {99, 200}, 2, data.size()) == data);
    bool threw = false;
    try {
        mss::ida::disperse(data.data(), data.size(), 2, {1, 1, 2});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);
}

static void test_systematic_ida() {
    using mss::ida::Dispersal;
    for (auto [t, n] : std::vector<std::pair<unsigned, unsigned>>{{1, 1}, {1, 3}, {2, 3}, {3, 5}, {4, 8}, {16, 32}, {32, 64}, {100, 255}}) {
        const size_t len = 1000 * t + 7;
        Bytes data = rand_bytes(len);
        std::vector<uint8_t> xs(n);
        for (unsigned j = 0; j < n; ++j) xs[j] = static_cast<uint8_t>(j + 1);
        const auto G = mss::ida::dispersal_matrix(Dispersal::Systematic, xs, t);
        auto pieces = mss::ida::disperse_matrix(data.data(), len, t, G, n, 2);
        // The first t shares are the columns in clear.
        bool clear = true;
        for (unsigned k = 0; k < t; ++k)
            for (size_t i = 0; i < pieces[k].size(); ++i) {
                const size_t pos = i * t + k;
                clear &= pieces[k][i] == (pos < len ? data[pos] : 0);
            }
        CHECK(clear);
        // Any t shares recover the data: all-systematic, none, and random mixes.
        std::vector<std::vector<unsigned>> subsets;
        std::vector<unsigned> first(t), last(t);
        for (unsigned l = 0; l < t; ++l) {
            first[l] = l;
            last[l] = n - 1 - l;
        }
        subsets.push_back(first);
        subsets.push_back(last);
        for (int r = 0; r < 8; ++r) {
            std::vector<unsigned> idx(n);
            for (unsigned j = 0; j < n; ++j) idx[j] = j;
            std::shuffle(idx.begin(), idx.end(), rng);
            idx.resize(t);
            subsets.push_back(idx);
        }
        for (const auto& sub : subsets) {
            std::vector<const Bytes*> sel;
            Bytes rows;
            for (unsigned j : sub) {
                sel.push_back(&pieces[j]);
                rows.insert(rows.end(), G.begin() + j * t, G.begin() + (j + 1) * t);
            }
            CHECK(mss::ida::recover_matrix(sel, rows, t, len, 2) == data);
        }
    }
}

// ------------------------------------------------------------------ Shamir
static void test_shamir() {
    for (auto [t, n] : std::vector<std::pair<unsigned, unsigned>>{{1, 1}, {2, 3}, {4, 8}, {32, 64}, {255, 255}}) {
        Bytes k = rand_bytes(32);
        std::vector<uint8_t> xs(n);
        for (unsigned j = 0; j < n; ++j) xs[j] = static_cast<uint8_t>(j + 1);
        auto sh = mss::shamir::split(k, t, xs);
        std::vector<unsigned> idx(n);
        for (unsigned j = 0; j < n; ++j) idx[j] = j;
        std::shuffle(idx.begin(), idx.end(), rng);
        std::vector<const Bytes*> sel;
        std::vector<uint8_t> sx;
        for (unsigned l = 0; l < t; ++l) {
            sel.push_back(&sh[idx[l]]);
            sx.push_back(xs[idx[l]]);
        }
        CHECK(mss::shamir::combine(sel, sx) == k);
        if (t > 1) {  // t-1 shares interpolate to something else (with overwhelming probability)
            sel.pop_back();
            sx.pop_back();
            CHECK(mss::shamir::combine(sel, sx) != k);
        }
    }
}

// ------------------------------------------------------------------ AES-GCM
static void test_gcm() {
    Bytes key = mss::crypto::random_bytes(32), nonce = mss::crypto::random_bytes(12);
    Bytes pt = rand_bytes(12345), aad = {1, 2, 3};
    uint8_t tag[16];
    Bytes ct = mss::crypto::aes_gcm_encrypt(key, nonce.data(), pt.data(), pt.size(), aad, tag);
    CHECK(ct.size() == pt.size());
    auto ok = mss::crypto::aes_gcm_decrypt(key, nonce.data(), ct.data(), ct.size(), aad, tag);
    CHECK(ok && *ok == pt);
    Bytes ct2 = ct;
    ct2[100] ^= 1;
    CHECK(!mss::crypto::aes_gcm_decrypt(key, nonce.data(), ct2.data(), ct2.size(), aad, tag));
    Bytes aad2 = {1, 2, 4};
    CHECK(!mss::crypto::aes_gcm_decrypt(key, nonce.data(), ct.data(), ct.size(), aad2, tag));
    Bytes key2 = key;
    key2[0] ^= 1;
    CHECK(!mss::crypto::aes_gcm_decrypt(key2, nonce.data(), ct.data(), ct.size(), aad, tag));
}

// ------------------------------------------------------------------ images
static mss::ImageData synth(uint32_t w, uint32_t h, uint32_t f, uint8_t spp, uint8_t bits_alloc,
                            unsigned value_bits, uint8_t planar = 0) {
    mss::ImageData img;
    img.width = w;
    img.height = h;
    img.frames = f;
    img.samples = spp;
    img.bits_allocated = bits_alloc;
    img.planar = planar;
    img.pixels.resize(img.expected_pixel_bytes());
    const uint32_t mask = value_bits >= 32 ? 0xFFFFFFFFu : ((1u << value_bits) - 1);
    const size_t bps = bits_alloc / 8;
    const size_t count = img.pixels.size() / bps;
    // A smooth "phantom" plus noise, so that the codecs actually compress.
    for (size_t i = 0; i < count; ++i) {
        const size_t pix = (i / spp) % (static_cast<size_t>(w) * h);
        const double x = double(pix % w) / w - 0.5, y = double(pix / w) / h - 0.5;
        double v = (x * x + y * y < 0.16) ? 0.6 : 0.1;
        v += 0.02 * double(rng() % 100) / 100.0;
        uint32_t s = static_cast<uint32_t>(v * mask) & mask;
        if (i % 9973 == 0) s = mask;  // extreme values
        for (size_t b = 0; b < bps; ++b) img.pixels[i * bps + b] = static_cast<uint8_t>(s >> (8 * b));
    }
    img.metadata = rand_bytes(700);
    return img;
}

static void test_codecs() {
    struct Case {
        mss::ImageData img;
        const char* what;
    };
    std::vector<Case> cases = {
        {synth(64, 48, 1, 1, 8, 8), "8-bit gray"},
        {synth(128, 96, 1, 1, 16, 12), "12-bit in 16"},
        {synth(100, 77, 1, 1, 16, 16), "full 16-bit (e.g. signed CT)"},
        {synth(33, 17, 3, 1, 16, 10), "multi-frame 10-bit"},
        {synth(40, 30, 1, 3, 8, 8, 0), "RGB interleaved"},
        {synth(40, 30, 2, 3, 8, 8, 1), "RGB planar, 2 frames"},
        {synth(1, 1, 1, 1, 16, 16), "1x1"},
        {synth(7, 5, 1, 1, 8, 1), "binary-valued 8-bit"},
        {synth(16, 16, 1, 1, 32, 32), "32-bit (falls back to deflate)"},
        {synth(513, 257, 1, 1, 16, 14), "14-bit, odd size above one code block"},
        {synth(300, 200, 1, 3, 16, 16, 0), "16-bit RGB"},
    };
    std::vector<mss::Codec> codecs = {mss::Codec::None, mss::Codec::Deflate, mss::Codec::JpegLS,
                                      mss::Codec::J2K};
    for (auto c : {mss::Codec::HTJ2K, mss::Codec::JXL}) {
        if (mss::codec_available(c)) {
            codecs.push_back(c);
            std::printf("       (codec %s %s)\n", mss::codec_name(c).c_str(),
                        mss::codec_library_version(c).c_str());
        } else {
            std::printf("       (codec %s not built: skipped)\n", mss::codec_name(c).c_str());
            bool threw = false;
            try {
                mss::CodecOptions o;
                o.codec = c;
                mss::compress(cases[0].img, o);
            } catch (const std::runtime_error&) {
                threw = true;
            }
            CHECK(threw);
        }
    }
    for (auto& c : cases) {
        for (auto codec : codecs) {
            mss::CodecOptions o;
            o.codec = codec;
            mss::CompressInfo info;
            Bytes z = mss::compress(c.img, o, &info);
            const bool same = mss::decompress(z) == c.img;
            if (!same)
                std::fprintf(stderr, "    codec %s on %s not lossless\n", mss::codec_name(codec).c_str(), c.what);
            CHECK(same);
            // Zero padding is ignored.
            z.resize(mss::padded_length(z.size(), "pow2"), 0);
            CHECK(mss::decompress(z) == c.img);
        }
    }
    // Opaque data (no pixels).
    mss::ImageData opaque;
    opaque.metadata = rand_bytes(5000);
    CHECK(mss::decompress(mss::compress(opaque, {})) == opaque);
    CHECK(mss::padded_length(1000, "none") == 1000);
    CHECK(mss::padded_length(1000, "pow2") == 1024);
    CHECK(mss::padded_length(1024, "pow2") == 1024);
    CHECK(mss::padded_length(1000, "4096") == 4096);
    CHECK(mss::padded_length(1000, "pow2:2") == 1024);  // steps of 2^9/4 = 128
    CHECK(mss::padded_length(1100, "pow2:2") == 1280);
}

// ------------------------------------------------------------------ scheme
struct Keys {
    mss::SigningKey pub, sec;
};
static Keys keys(const std::string& alg) {
    auto [p, s] = mss::generate_keys(alg);
    // Round-trip through the file format.
    return {mss::parse_key(mss::serialize_key(p, false), false),
            mss::parse_key(mss::serialize_key(s, true), true)};
}

static std::vector<Bytes> pick(const std::vector<Bytes>& all, std::vector<unsigned> idx) {
    std::vector<Bytes> r;
    for (unsigned i : idx) r.push_back(all[i]);
    return r;
}

static void test_roundtrip(const Keys& k) {
    const std::vector<std::pair<unsigned, unsigned>> params = {{1, 1}, {2, 3}, {3, 5}, {4, 8}, {8, 16}, {16, 32}, {32, 64}};
    auto img = synth(256, 200, 2, 1, 16, 12);
    for (auto codec : {"jpegls", "j2k", "deflate", "none"})
        for (auto [t, n] : params) {
            mss::ShareParams p;
            p.id = std::string("img-") + codec;
            p.t = t;
            p.n = n;
            p.codec.codec = mss::codec_from_string(codec);
            p.threads = 2;
            auto r = mss::share_image(img, p, k.sec);
            CHECK(r.shares.size() == n);
            // Share size ~ |Z|/t + overhead.
            const size_t over = r.shares[0].size() - (r.y_len + t - 1) / t;
            CHECK(over == 4 + 1 + 2 + p.id.size() + 2 + 2 + 2 + 1 + 1 + 8 + 12 + 16 + 32 + 32 + 8);
            // A random subset of exactly t shares, in random order.
            std::vector<unsigned> idx(n);
            for (unsigned j = 0; j < n; ++j) idx[j] = j;
            std::shuffle(idx.begin(), idx.end(), rng);
            idx.resize(t);
            auto rr = mss::reconstruct_image(pick(r.shares, idx), r.signed_list, k.pub, 1);
            CHECK(rr.image.has_value());
            CHECK(rr.image && *rr.image == img);
            CHECK(rr.report.rejected.empty());
            // All n shares.
            auto ra = mss::reconstruct_image(r.shares, r.signed_list, k.pub, 3);
            CHECK(ra.image && *ra.image == img);
            if (t > 1) {  // t - 1 shares are not enough
                idx.pop_back();
                auto rf = mss::reconstruct_image(pick(r.shares, idx), r.signed_list, k.pub);
                CHECK(!rf.image && !rf.report.error.empty());
            }
        }
    // Length padding.
    mss::ShareParams p;
    p.id = "padded";
    p.t = 4;
    p.n = 8;
    p.pad = "pow2";
    auto r = mss::share_image(img, p, k.sec);
    CHECK((r.y_len & (r.y_len - 1)) == 0 && r.y_len >= r.z_len);
    auto rr = mss::reconstruct_image(pick(r.shares, {7, 0, 3, 5}), r.signed_list, k.pub);
    CHECK(rr.image && *rr.image == img);
}

static bool rejected_index(const mss::ReconstructReport& rep, int j) {
    for (const auto& x : rep.rejected)
        if (x.claimed_index == j) return true;
    return false;
}

// Offsets inside a serialized share with identifier `id`.
struct Off {
    size_t t, index, x, nonce, tag, kappa, salt, payload;
};
static Off offsets(const std::string& id) {
    Off o{};
    const size_t h = 4 + 1 + 2 + id.size();
    o.t = h;
    o.index = h + 4;
    o.x = h + 6;
    o.nonce = h + 8 + 8;  // after x_j: dispersal u8, |Y| u64
    o.tag = o.nonce + 12;
    o.kappa = o.tag + 16;
    o.salt = o.kappa + 32;
    o.payload = o.salt + 32 + 8;
    return o;
}

static void test_tamper(const Keys& k) {
    auto img = synth(128, 128, 1, 1, 16, 12);
    mss::ShareParams p;
    p.id = "tamper";
    p.t = 4;
    p.n = 8;
    auto r = mss::share_image(img, p, k.sec);
    const Off o = offsets(p.id);

    // Each kind of modification of share 3 (index j = 3) is detected and reported,
    // and the remaining 7 >= t shares still reconstruct the image.
    const std::vector<std::pair<const char*, std::function<void(Bytes&)>>> edits = {
        {"payload byte", [&](Bytes& b) { b[o.payload + 10] ^= 0x01; }},
        {"last payload byte", [&](Bytes& b) { b.back() ^= 0x80; }},
        {"key share", [&](Bytes& b) { b[o.kappa] ^= 0xFF; }},
        {"salt", [&](Bytes& b) { b[o.salt + 5] ^= 1; }},
        {"nonce", [&](Bytes& b) { b[o.nonce] ^= 1; }},
        {"tag", [&](Bytes& b) { b[o.tag + 15] ^= 1; }},
        {"threshold field", [&](Bytes& b) { b[o.t] = 3; }},
        {"evaluation point", [&](Bytes& b) { b[o.x] = 9; }},
        {"truncated", [&](Bytes& b) { b.resize(b.size() - 1); }},
        {"appended byte", [&](Bytes& b) { b.push_back(0); }},
    };
    for (const auto& [what, edit] : edits) {
        auto sh = r.shares;
        edit(sh[2]);
        auto rr = mss::reconstruct_image(sh, r.signed_list, k.pub);
        const bool ok = rr.image && *rr.image == img && rejected_index(rr.report, 3) &&
                        rr.report.rejected.size() == 1 &&
                        std::find(rr.report.used.begin(), rr.report.used.end(), 3) == rr.report.used.end();
        if (!ok) std::fprintf(stderr, "    tamper case failed: %s\n", what);
        CHECK(ok);
    }

    // With exactly t shares, one of them modified: bottom, and the cheater is named.
    {
        auto sh = pick(r.shares, {0, 1, 2, 3});
        sh[1][o.payload] ^= 0x10;
        auto rr = mss::reconstruct_image(sh, r.signed_list, k.pub);
        CHECK(!rr.image && rejected_index(rr.report, 2));
    }
    // A share that claims another index (relabelled): rejected.
    {
        auto sh = r.shares;
        sh[4][o.index] = 6;  // share 5 claims to be share 6
        auto rr = mss::reconstruct_image(sh, r.signed_list, k.pub);
        CHECK(rr.image && *rr.image == img && rejected_index(rr.report, 6));
    }
    // Garbage and an exact duplicate.
    {
        auto sh = r.shares;
        sh.push_back(rand_bytes(300));
        sh.push_back(r.shares[0]);
        auto rr = mss::reconstruct_image(sh, r.signed_list, k.pub);
        CHECK(rr.image && *rr.image == img && rr.report.rejected.size() == 2);
    }
    // A share of another image with the same parameters: rejected.
    {
        auto r2 = mss::share_image(img, p, k.sec);  // same image, fresh K, salts
        auto sh = pick(r.shares, {0, 1, 2});
        sh.push_back(r2.shares[3]);
        auto rr = mss::reconstruct_image(sh, r.signed_list, k.pub);
        CHECK(!rr.image && rejected_index(rr.report, 4));
    }
    // Modified signed list: bottom.
    {
        Bytes list = r.signed_list;
        list[4 + 1 + 2 + k.sec.alg.size() + 2 + p.id.size() + 4 + 32 * 2] ^= 1;  // digest of share 3
        auto rr = mss::reconstruct_image(r.shares, list, k.pub);
        CHECK(!rr.image && !rr.report.signature_ok);
    }
    // Wrong public key: bottom.
    {
        auto other = keys(k.pub.alg);
        auto rr = mss::reconstruct_image(r.shares, r.signed_list, other.pub);
        CHECK(!rr.image && !rr.report.signature_ok);
    }
    // Without the digest check, AES-GCM alone still rejects a modified ciphertext share:
    // recover Y from tampered pieces and decrypt.
    {
        std::vector<mss::Share> s;
        for (unsigned j = 0; j < 4; ++j) s.push_back(mss::Share::parse(r.shares[j]));
        s[1].payload[5] ^= 1;
        std::vector<const Bytes*> pay, kap;
        std::vector<Bytes> ks(4);
        std::vector<uint8_t> xs;
        for (unsigned j = 0; j < 4; ++j) {
            pay.push_back(&s[j].payload);
            ks[j].assign(s[j].kappa.begin(), s[j].kappa.end());
            kap.push_back(&ks[j]);
            xs.push_back(s[j].x);
        }
        Bytes key = mss::shamir::combine(kap, xs);
        Bytes y = mss::ida::recover(pay, xs, 4, s[0].y_len);
        auto aad = mss::associated_data(p.id, 4, 8);
        CHECK(!mss::crypto::aes_gcm_decrypt(key, s[0].nonce.data(), y.data(), y.size(), aad, s[0].tag.data()));
        // ... and different associated data (id, t, n) is rejected too.
        s[1].payload[5] ^= 1;
        y = mss::ida::recover(pay, xs, 4, s[0].y_len);
        CHECK(mss::crypto::aes_gcm_decrypt(key, s[0].nonce.data(), y.data(), y.size(), aad, s[0].tag.data()));
        CHECK(!mss::crypto::aes_gcm_decrypt(key, s[0].nonce.data(), y.data(), y.size(),
                                            mss::associated_data(p.id, 3, 8), s[0].tag.data()));
        CHECK(!mss::crypto::aes_gcm_decrypt(key, s[0].nonce.data(), y.data(), y.size(),
                                            mss::associated_data("other", 4, 8), s[0].tag.data()));
    }
}

static void test_systematic_scheme(const Keys& k) {
    auto img = synth(200, 150, 1, 1, 16, 12);
    for (auto [t, n] : std::vector<std::pair<unsigned, unsigned>>{{1, 2}, {2, 3}, {4, 8}, {32, 64}}) {
        mss::ShareParams p;
        p.id = "sys";
        p.t = t;
        p.n = n;
        p.dispersal = mss::ida::Dispersal::Systematic;
        auto r = mss::share_image(img, p, k.sec);
        std::vector<unsigned> all(n), sys, worst, mixed;
        for (unsigned j = 0; j < n; ++j) all[j] = j;
        for (unsigned j = 0; j < t; ++j) sys.push_back(j);
        for (unsigned j = 0; j < t; ++j) worst.push_back(n - 1 - j);
        mixed = all;
        std::shuffle(mixed.begin(), mixed.end(), rng);
        mixed.resize(t);
        for (const auto& sub : {sys, worst, mixed, all}) {
            auto rr = mss::reconstruct_image(pick(r.shares, sub), r.signed_list, k.pub, 2);
            CHECK(rr.image && *rr.image == img);
        }
        // All n shares given: the t systematic ones are used.
        auto ra = mss::reconstruct_image(r.shares, r.signed_list, k.pub);
        CHECK(ra.report.systematic_used == static_cast<int>(t));
        if (n - t >= t) {
            auto rw = mss::reconstruct_image(pick(r.shares, worst), r.signed_list, k.pub);
            CHECK(rw.image && rw.report.systematic_used == 0);
        }
        // Tampering is still detected.
        auto sh = r.shares;
        sh[0][offsets(p.id).payload + 3] ^= 1;
        auto rt = mss::reconstruct_image(sh, r.signed_list, k.pub);
        CHECK(rejected_index(rt.report, 1) && (n - 1 < t || (rt.image && *rt.image == img)));
    }
    // Custom points are refused for the systematic form.
    mss::ShareParams p;
    p.id = "x";
    p.t = 2;
    p.n = 3;
    p.xs = {5, 6, 7};
    p.dispersal = mss::ida::Dispersal::Systematic;
    bool threw = false;
    try {
        mss::share_image(img, p, k.sec);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);
}

static void test_baselines() {
    namespace bl = mss::baselines;
    Bytes key = mss::crypto::random_bytes(32);
    // The permutation is a permutation, and depends on the key.
    auto perm = bl::keyed_permutation(10000, key);
    std::vector<uint32_t> sorted(perm);
    std::sort(sorted.begin(), sorted.end());
    bool is_perm = true;
    for (uint32_t i = 0; i < sorted.size(); ++i) is_perm &= sorted[i] == i;
    CHECK(is_perm);
    Bytes key2 = key;
    key2[0] ^= 1;
    CHECK(bl::keyed_permutation(10000, key2) != perm);
    // Kanso-Ghebleh RLE on long runs (1, 2, 3 and 4 base-31 digits).
    for (size_t run : {1, 30, 31, 960, 961, 29791, 100000}) {
        Bytes s(run, 0x37);
        s.push_back(0x80);
        size_t c = 0;
        auto v = bl::kg_encode(s, &c);
        CHECK(bl::kg_decode(v) == s);
        CHECK(std::all_of(v.begin(), v.end(), [](uint8_t x) { return x < 31; }));
    }
    // Images: random bytes (many values >= 250), a smooth synthetic image, edge cases.
    std::vector<Bytes> imgs = {rand_bytes(100001), synth(256, 256, 1, 1, 8, 8).pixels,
                               synth(64, 64, 1, 1, 16, 12).pixels, Bytes(5000, 255), Bytes(1, 7), Bytes()};
    for (auto sc : {bl::Scheme::ThienLin, bl::Scheme::KansoGhebleh}) {
        for (auto [t, n] : std::vector<std::pair<unsigned, unsigned>>{{1, 1}, {2, 3}, {4, 8}, {16, 30}, {30, 30}, {32, 64}, {250, 250}}) {
            if (n > bl::max_participants(sc)) {
                bool threw = false;
                try {
                    bl::share(sc, imgs[0], t, n, key);
                } catch (const std::invalid_argument&) {
                    threw = true;
                }
                CHECK(threw);
                continue;
            }
            for (const auto& img : imgs) {
                auto r = bl::share(sc, img, t, n, key, 2);
                CHECK(r.shares.size() == n);
                std::vector<unsigned> idx(n);
                for (unsigned j = 0; j < n; ++j) idx[j] = j;
                std::shuffle(idx.begin(), idx.end(), rng);
                idx.resize(t);
                auto rec = bl::reconstruct(pick(r.shares, idx), key, 2);
                const bool ok = rec.pixels == img;
                if (!ok) std::fprintf(stderr, "    %s (%u,%u) on %zu bytes failed\n", bl::scheme_name(sc).c_str(), t, n, img.size());
                CHECK(ok);
            }
        }
    }
    // Share sizes: Thien-Lin about m/t bytes, Kanso-Ghebleh 5 bits per value.
    auto img = synth(256, 256, 1, 1, 8, 8).pixels;
    auto tl = bl::share(bl::Scheme::ThienLin, img, 4, 8, key);
    auto kg = bl::share(bl::Scheme::KansoGhebleh, img, 4, 8, key);
    CHECK(tl.shares[0].size() == 4 + 1 + 6 + 1 + 24 + 8 + (tl.r + 3) / 4);
    CHECK(kg.shares[0].size() == 4 + 1 + 6 + 1 + 24 + 8 + ((kg.r + 3) / 4 * 5 + 7) / 8);
    CHECK(kg.r == 8 + img.size() + kg.extra);
    // A wrong key does not give the image back.
    auto bad = bl::reconstruct(pick(tl.shares, {0, 1, 2, 3}), key2);
    CHECK(bad.pixels != img);
    bool threw = false;
    try {
        auto badkg = bl::reconstruct(pick(kg.shares, {0, 1, 2, 3}), key2);
        CHECK(badkg.pixels != img);
    } catch (const mss::FormatError&) {
        threw = true;  // the RLE usually fails to parse
    }
    (void)threw;
}

static void test_fnt() {
    // Transform round trip and agreement with the definition.
    for (unsigned L : {1u, 2u, 4u, 16u, 256u}) {
        std::vector<uint32_t> a(L), b;
        for (auto& x : a) x = static_cast<uint32_t>(rng() % mss::fnt::kP);
        a[0] = 65536;
        b = a;
        mss::fnt::ntt(b.data(), L, false);
        // X[1] = sum a_k w^k with w a primitive L-th root of unity (3^(65536/L)).
        uint64_t w = 1;
        for (unsigned i = 0; i < 65536 / L; ++i) w = w * 3 % 65537;
        uint64_t acc = 0, wk = 1;
        for (unsigned k = 0; k < L; ++k) {
            acc = (acc + a[k] * wk) % 65537;
            wk = wk * w % 65537;
        }
        CHECK(L == 1 || b[1 % L] == acc);
        mss::fnt::ntt(b.data(), L, true);
        CHECK(b == a);
    }
    // Layouts: T power of two >= t, N >= 2T, positions distinct, systematic first.
    for (auto [t, n] : std::vector<std::pair<unsigned, unsigned>>{{1, 1}, {3, 5}, {4, 8}, {5, 9}, {32, 64}, {100, 255}, {256, 4096}}) {
        auto L = mss::fnt::layout(t, n);
        std::vector<uint32_t> p = L.pos;
        std::sort(p.begin(), p.end());
        CHECK(std::adjacent_find(p.begin(), p.end()) == p.end());
        CHECK(L.T >= t && (L.T & (L.T - 1)) == 0 && L.N >= 2 * L.T && L.pos.back() < L.N);
    }
    // Erasure decoding from any t shares, including shortened codes (t not a
    // power of two) and large n.
    for (auto [t, n] : std::vector<std::pair<unsigned, unsigned>>{{1, 1}, {1, 3}, {2, 3}, {3, 5}, {4, 8}, {5, 9}, {4, 4}, {16, 32}, {17, 40}, {32, 64}, {100, 255}, {64, 1000}, {256, 4096}}) {
        for (size_t len : {size_t{0}, size_t{1}, size_t{7}, size_t{1001}, size_t{60003}}) {
            Bytes d = rand_bytes(len);
            if (len == 1001) std::fill(d.begin(), d.end(), 0xFF);
            auto pieces = mss::fnt::disperse(d.data(), len, t, n, 2);
            // The first t shares carry the data in clear (systematic).
            if (len >= 2 * t && t > 1) CHECK(pieces[1][8] == d[2] && pieces[1][9] == d[3]);
            for (int tr = 0; tr < 4; ++tr) {
                std::vector<unsigned> idx(n);
                for (unsigned j = 0; j < n; ++j) idx[j] = j;
                if (tr == 1) std::reverse(idx.begin(), idx.end());
                if (tr > 1) std::shuffle(idx.begin(), idx.end(), rng);
                idx.resize(t);
                std::vector<const Bytes*> sel;
                for (unsigned j : idx) sel.push_back(&pieces[j]);
                const bool ok = mss::fnt::recover(sel, idx, t, n, len, 2) == d;
                if (!ok) std::fprintf(stderr, "    FNT (%u,%u) len %zu trial %d failed\n", t, n, len, tr);
                CHECK(ok);
            }
        }
    }
    bool threw = false;
    try {
        mss::fnt::layout(40000, 60000);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);
}

static void test_fermat_scheme(const Keys& k) {
    auto img = synth(300, 200, 1, 1, 16, 12);
    for (auto [t, n] : std::vector<std::pair<unsigned, unsigned>>{{1, 2}, {2, 3}, {3, 7}, {4, 8}, {32, 64}, {100, 255}}) {
        mss::ShareParams p;
        p.id = "fnt";
        p.t = t;
        p.n = n;
        p.dispersal = mss::ida::Dispersal::Fermat;
        auto r = mss::share_image(img, p, k.sec);
        std::vector<unsigned> sys, worst, mixed(n);
        for (unsigned j = 0; j < t; ++j) sys.push_back(j);
        for (unsigned j = 0; j < t; ++j) worst.push_back(n - 1 - j);
        for (unsigned j = 0; j < n; ++j) mixed[j] = j;
        std::shuffle(mixed.begin(), mixed.end(), rng);
        mixed.resize(t);
        for (const auto& sub : {sys, worst, mixed}) {
            auto rr = mss::reconstruct_image(pick(r.shares, sub), r.signed_list, k.pub, 2);
            CHECK(rr.image && *rr.image == img);
        }
        auto ra = mss::reconstruct_image(r.shares, r.signed_list, k.pub);
        CHECK(ra.image && ra.report.systematic_used == static_cast<int>(t));
        auto sh = r.shares;
        sh[n - 1][offsets(p.id).payload + 5] ^= 1;
        auto rt = mss::reconstruct_image(sh, r.signed_list, k.pub);
        CHECK(rejected_index(rt.report, static_cast<int>(n)));
    }
}

int main() {
    std::fprintf(stderr, "signature algorithms enabled:");
    for (const auto& a : mss::crypto::available_sig_algs()) std::fprintf(stderr, " %s", a.c_str());
    std::fprintf(stderr, "\n");
    run("GF(2^8) arithmetic and SIMD kernels", test_gf);
    run("Rabin IDA over GF(2^8)", test_ida);
    run("Rabin IDA, systematic form", test_systematic_ida);
    run("FNT over GF(2^16+1): transforms, layouts, erasure decoding", test_fnt);
    run("Shamir over GF(2^8)", test_shamir);
    run("AES-256-GCM", test_gcm);
    run("lossless codecs (none, deflate, JPEG-LS, JPEG 2000, HTJ2K, JPEG XL)", test_codecs);
    run("Thien-Lin and Kanso-Ghebleh baselines", test_baselines);
    const Keys ml = keys("ML-DSA-65");
    run("bit-exact roundtrip, ML-DSA-65, (t,n) up to (32,64)", [&] { test_roundtrip(ml); });
    run("tampered shares are rejected and their owners identified", [&] { test_tamper(ml); });
    run("systematic variant of the scheme", [&] { test_systematic_scheme(ml); });
    run("asymptotic instantiation (FNT) of the scheme", [&] { test_fermat_scheme(ml); });
    const Keys slh = keys("SLH-DSA-SHA2-128s");
    run("roundtrip and tampering with SLH-DSA-SHA2-128s", [&] { test_tamper(slh); });
    std::fprintf(stderr, "\n%d checks, %d failed\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
