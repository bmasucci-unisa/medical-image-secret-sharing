#include "mss/scheme.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <stdexcept>

#include "mss/bytes.hpp"
#include "mss/gf256.hpp"
#include "mss/fnt.hpp"
#include "mss/ida.hpp"
#include "mss/shamir.hpp"

namespace mss {
namespace {

constexpr char kShareMagic[4] = {'M', 'S', 'S', '1'};
constexpr char kListMagic[4] = {'M', 'S', 'L', '1'};
constexpr char kPubMagic[4] = {'M', 'S', 'P', 'K'};
constexpr char kSecMagic[4] = {'M', 'S', 'S', 'K'};
constexpr uint8_t kVersion = 1;

class Stopwatch {
public:
    explicit Stopwatch(Timings& t) : t_(t), last_(clock::now()) {}
    void lap(const char* phase) {
        auto now = clock::now();
        t_[phase] += std::chrono::duration<double, std::milli>(now - last_).count();
        last_ = now;
    }
    void total(const char* phase) {
        t_[phase] = std::chrono::duration<double, std::milli>(clock::now() - start_).count();
    }

private:
    using clock = std::chrono::steady_clock;
    Timings& t_;
    clock::time_point last_, start_ = clock::now();
};

void check_magic(Reader& r, const char m[4], const char* what) {
    if (std::memcmp(r.raw(4), m, 4) != 0) throw FormatError(std::string("not a ") + what);
    if (r.u8() != kVersion) throw FormatError(std::string("unsupported ") + what + " version");
}

std::vector<uint8_t> default_points(unsigned n) {
    std::vector<uint8_t> xs(n);
    for (unsigned j = 0; j < n; ++j) xs[j] = static_cast<uint8_t>(j + 1);
    return xs;
}

}  // namespace

// ----------------------------------------------------------------- keys
Bytes serialize_key(const SigningKey& k, bool secret) {
    Writer w;
    w.raw(secret ? kSecMagic : kPubMagic, 4);
    w.u8(kVersion);
    w.str16(k.alg);
    w.blob64(k.key);
    return std::move(w.buf);
}

SigningKey parse_key(const Bytes& b, bool secret) {
    Reader r(b);
    check_magic(r, secret ? kSecMagic : kPubMagic, secret ? "secret key" : "public key");
    SigningKey k;
    k.alg = r.str16();
    k.key = r.blob64();
    if (!r.done()) throw FormatError("trailing bytes in key");
    return k;
}

std::pair<SigningKey, SigningKey> generate_keys(const std::string& alg) {
    auto kp = crypto::sig_keygen(alg);
    return {SigningKey{kp.alg, kp.public_key}, SigningKey{kp.alg, kp.secret_key}};
}

// ----------------------------------------------------------------- share
Bytes Share::serialize() const {
    Writer w;
    w.buf.reserve(payload.size() + 160 + id.size());
    w.raw(kShareMagic, 4);
    w.u8(kVersion);
    w.str16(id);
    w.u16(t);
    w.u16(n);
    w.u16(index);
    w.u8(x);
    w.u8(static_cast<uint8_t>(dispersal));
    w.u64(y_len);
    w.raw(nonce.data(), nonce.size());
    w.raw(tag.data(), tag.size());
    w.raw(kappa.data(), kappa.size());
    w.raw(salt.data(), salt.size());
    w.blob64(payload);
    return std::move(w.buf);
}

Share Share::parse(const Bytes& b) {
    Reader r(b);
    check_magic(r, kShareMagic, "share");
    Share s;
    s.id = r.str16();
    s.t = r.u16();
    s.n = r.u16();
    s.index = r.u16();
    s.x = r.u8();
    const uint8_t d = r.u8();
    if (d > 2) throw FormatError("unknown dispersal form");
    s.dispersal = static_cast<ida::Dispersal>(d);
    s.y_len = r.u64();
    r.raw_into(s.nonce.data(), s.nonce.size());
    r.raw_into(s.tag.data(), s.tag.size());
    r.raw_into(s.kappa.data(), s.kappa.size());
    r.raw_into(s.salt.data(), s.salt.size());
    s.payload = r.blob64();
    if (!r.done()) throw FormatError("trailing bytes in share");
    return s;
}

int Share::peek_index(const Bytes& b) noexcept {
    try {
        Reader r(b);
        check_magic(r, kShareMagic, "share");
        r.str16();
        r.u16();
        r.u16();
        return r.u16();
    } catch (...) {
        return -1;
    }
}

Bytes SignedList::message() const {
    Writer w;
    static const char dom[] = "MSS-LIST-v1";
    w.raw(dom, sizeof dom - 1);
    w.str16(alg);
    w.str16(id);
    w.u16(t);
    w.u16(n);
    for (const auto& d : digests) w.raw(d.data(), d.size());
    return std::move(w.buf);
}

Bytes SignedList::serialize() const {
    Writer w;
    w.raw(kListMagic, 4);
    w.u8(kVersion);
    w.str16(alg);
    w.str16(id);
    w.u16(t);
    w.u16(n);
    for (const auto& d : digests) w.raw(d.data(), d.size());
    w.blob64(signature);
    return std::move(w.buf);
}

SignedList SignedList::parse(const Bytes& b) {
    Reader r(b);
    check_magic(r, kListMagic, "signed digest list");
    SignedList l;
    l.alg = r.str16();
    l.id = r.str16();
    l.t = r.u16();
    l.n = r.u16();
    l.digests.resize(l.n);
    for (auto& d : l.digests) r.raw_into(d.data(), d.size());
    l.signature = r.blob64();
    if (!r.done()) throw FormatError("trailing bytes in signed list");
    return l;
}

Bytes associated_data(const std::string& id, unsigned t, unsigned n) {
    Writer w;
    static const char dom[] = "MSS-AAD-v1";
    w.raw(dom, sizeof dom - 1);
    w.str16(id);
    w.u16(static_cast<uint16_t>(t));
    w.u16(static_cast<uint16_t>(n));
    return std::move(w.buf);
}

// ----------------------------------------------------------------- sharing
ShareResult share_compressed(Bytes z, const ShareParams& p, const SigningKey& sk) {
    if (p.t < 1 || p.t > p.n || p.n > 255) throw std::invalid_argument("need 1 <= t <= n <= 255");
    const std::vector<uint8_t> xs = p.xs.empty() ? default_points(p.n) : p.xs;
    if (xs.size() != p.n) throw std::invalid_argument("need exactly n evaluation points");
    if (p.dispersal != ida::Dispersal::Vandermonde && xs != default_points(p.n))
        throw std::invalid_argument("the systematic and Fermat forms use the points x_j = j");
    const bool fermat = p.dispersal == ida::Dispersal::Fermat;
    if (fermat) fnt::layout(p.t, p.n);  // throws if (t, n) does not fit
    const std::vector<uint8_t> G =
        fermat ? std::vector<uint8_t>{} : ida::dispersal_matrix(p.dispersal, xs, p.t);

    ShareResult res;
    Stopwatch sw(res.timings);

    // Line 1 (padding part): pad Z to an allowed length.
    res.z_len = z.size();
    z.resize(padded_length(z.size(), p.pad), 0);
    res.y_len = z.size();
    sw.lap("pad");

    // Lines 2-3: fresh K and nonce; AES-256-GCM with AD = (id, t, n).
    Bytes key = crypto::random_bytes(crypto::kKeyLen);
    const Bytes nonce = crypto::random_bytes(crypto::kNonceLen);
    uint8_t tag[crypto::kTagLen];
    const Bytes aad = associated_data(p.id, p.t, p.n);
    Bytes y = crypto::aes_gcm_encrypt(key, nonce.data(), z.data(), z.size(), aad, tag);
    crypto::cleanse(z);
    sw.lap("encrypt");

    // Lines 4-7: Rabin IDA over GF(2^8) (Vandermonde or systematic form).
    // (Asymptotic instantiation: FNT over GF(2^16 + 1) instead.)
    auto pieces = fermat ? fnt::disperse(y.data(), y.size(), p.t, p.n, p.threads)
                         : ida::disperse_matrix(y.data(), y.size(), p.t, G, p.n, p.threads);
    sw.lap("disperse");

    // Line 8: Shamir sharing of K.
    auto kappas = shamir::split(key, p.t, xs);
    crypto::cleanse(key);
    sw.lap("shamir");

    // Lines 9-12: salts and shares.
    const Bytes salts = crypto::random_bytes(crypto::kSaltLen * p.n);
    SignedList list;
    list.alg = sk.alg;
    list.id = p.id;
    list.t = static_cast<uint16_t>(p.t);
    list.n = static_cast<uint16_t>(p.n);
    list.digests.resize(p.n);
    res.shares.resize(p.n);
    double t_hash = 0;
    for (unsigned j = 0; j < p.n; ++j) {
        Share s;
        s.id = p.id;
        s.t = static_cast<uint16_t>(p.t);
        s.n = static_cast<uint16_t>(p.n);
        s.index = static_cast<uint16_t>(j + 1);
        s.x = xs[j];
        s.dispersal = p.dispersal;
        s.y_len = y.size();
        std::memcpy(s.nonce.data(), nonce.data(), crypto::kNonceLen);
        std::memcpy(s.tag.data(), tag, crypto::kTagLen);
        std::memcpy(s.kappa.data(), kappas[j].data(), crypto::kKeyLen);
        std::memcpy(s.salt.data(), salts.data() + j * crypto::kSaltLen, crypto::kSaltLen);
        crypto::cleanse(kappas[j]);
        s.payload = std::move(pieces[j]);
        res.shares[j] = s.serialize();
        auto h0 = std::chrono::steady_clock::now();
        list.digests[j] = crypto::sha3_256(res.shares[j]);
        t_hash += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - h0).count();
    }
    sw.lap("assemble");
    res.timings["assemble"] -= t_hash;
    res.timings["hash"] = t_hash;

    // Line 13: one signature over the list of digests.
    list.signature = crypto::sig_sign(sk.alg, sk.key, list.message());
    res.signed_list = list.serialize();
    sw.lap("sign");
    sw.total("total_after_compress");
    return res;
}

ShareResult share_image(const ImageData& img, const ShareParams& p, const SigningKey& sk) {
    auto t0 = std::chrono::steady_clock::now();
    CompressInfo info;
    Bytes z = compress(img, p.codec, &info);
    double t_comp = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    ShareResult r = share_compressed(std::move(z), p, sk);  // wipes Z
    r.compress_info = info;
    r.timings["compress"] = t_comp;
    r.timings["total"] = t_comp + r.timings["total_after_compress"];
    r.timings.erase("total_after_compress");
    return r;
}

// ----------------------------------------------------------------- reconstruction
ReconstructResult reconstruct_image(const std::vector<Bytes>& shares, const Bytes& signed_list,
                                    const SigningKey& pk, unsigned threads, bool decompress_image) {
    ReconstructResult out;
    ReconstructReport& rep = out.report;
    Stopwatch sw(rep.timings);
    auto fail = [&](std::string msg) -> ReconstructResult& {
        rep.error = std::move(msg);
        sw.total("total");
        return out;
    };

    // Line 1a: verify Sigma.
    SignedList list;
    try {
        list = SignedList::parse(signed_list);
    } catch (const std::exception& e) {
        return fail(std::string("signed list unreadable: ") + e.what());
    }
    if (crypto::canonical_sig_alg(list.alg) != crypto::canonical_sig_alg(pk.alg))
        return fail("signed list uses " + list.alg + " but the public key is for " + pk.alg);
    rep.signature_ok = crypto::sig_verify(pk.alg, pk.key, list.message(), list.signature);
    sw.lap("verify_signature");
    if (!rep.signature_ok) return fail("signature on the digest list does not verify");
    if (list.t < 1 || list.t > list.n || list.n > 255 || list.digests.size() != list.n)
        return fail("signed list has invalid parameters");

    // Line 1b: check every share against its signed digest; report owners.
    std::vector<Share> valid;
    std::vector<bool> seen(list.n + 1, false);
    for (size_t pos = 0; pos < shares.size(); ++pos) {
        const Bytes& b = shares[pos];
        Share s;
        try {
            s = Share::parse(b);
        } catch (const std::exception& e) {
            rep.rejected.push_back({pos, Share::peek_index(b), std::string("malformed share: ") + e.what()});
            continue;
        }
        const int j = s.index;
        if (j < 1 || j > list.n) {
            rep.rejected.push_back({pos, j, "index outside 1..n"});
            continue;
        }
        const crypto::Digest d = crypto::sha3_256(b);
        if (!crypto::equal_ct(d.data(), list.digests[j - 1].data(), d.size())) {
            rep.rejected.push_back({pos, j, "digest does not match the signed list (modified or forged share)"});
            continue;
        }
        if (s.id != list.id || s.t != list.t || s.n != list.n) {  // unreachable for an honest dealer
            rep.rejected.push_back({pos, j, "share parameters differ from the signed list"});
            continue;
        }
        if (seen[j]) {
            rep.rejected.push_back({pos, j, "duplicate of an accepted share"});
            continue;
        }
        seen[j] = true;
        rep.accepted.push_back(j);
        valid.push_back(std::move(s));
    }
    sw.lap("check_digests");

    // Line 2.
    if (valid.size() < list.t)
        return fail("only " + std::to_string(valid.size()) + " valid shares, " +
                    std::to_string(list.t) + " needed");

    // Line 3: choose t valid shares. With systematic dispersal, shares 1..t
    // (columns in clear) come first, so that as few columns as possible are
    // solved for; otherwise the input order is kept.
    const unsigned t = list.t;
    if (valid[0].dispersal != ida::Dispersal::Vandermonde)  // systematic forms
        std::stable_sort(valid.begin(), valid.end(), [t](const Share& a, const Share& b) {
            return (a.index <= t) > (b.index <= t);
        });
    std::vector<uint8_t> xs(t);
    std::vector<const std::vector<uint8_t>*> kap(t), pay(t);
    std::vector<Bytes> kap_store(t);
    const Share& ref = valid[0];
    const size_t q = (ref.y_len + t - 1) / t;
    for (unsigned l = 0; l < t; ++l) {
        const Share& s = valid[l];
        const bool fermat = ref.dispersal == ida::Dispersal::Fermat;
        if (s.y_len != ref.y_len || s.nonce != ref.nonce || s.tag != ref.tag ||
            (!fermat && s.payload.size() != q) || s.dispersal != ref.dispersal)
            return fail("inconsistent shares (dealer error)");
        xs[l] = s.x;
        kap_store[l].assign(s.kappa.begin(), s.kappa.end());
        kap[l] = &kap_store[l];
        pay[l] = &s.payload;
        rep.used.push_back(s.index);
        if (s.dispersal != ida::Dispersal::Vandermonde && s.index <= t) ++rep.systematic_used;
    }
    // Rows of the dispersal matrix for the shares used.
    std::vector<uint8_t> rows(static_cast<size_t>(t) * t);
    try {
        if (ref.dispersal == ida::Dispersal::Fermat) {
            // rows unused
        } else if (ref.dispersal == ida::Dispersal::Systematic) {
            const auto G = ida::dispersal_matrix(ida::Dispersal::Systematic, default_points(list.n), t);
            for (unsigned l = 0; l < t; ++l)
                std::memcpy(&rows[l * t], &G[(valid[l].index - 1) * t], t);
        } else {
            for (unsigned l = 0; l < t; ++l)
                for (unsigned k = 0; k < t; ++k) rows[l * t + k] = gf256::pow(xs[l], k);
        }
    } catch (const std::exception& e) {
        return fail(std::string("bad evaluation points: ") + e.what());
    }
    sw.lap("select");

    // Line 4: K by Lagrange interpolation at 0.
    Bytes key;
    try {
        key = shamir::combine(kap, xs);
    } catch (const std::exception& e) {
        return fail(std::string("key interpolation failed: ") + e.what());
    }
    for (auto& k : kap_store) crypto::cleanse(k);
    sw.lap("shamir");

    // Line 5: invert W once and recover every block.
    Bytes y;
    try {
        if (ref.dispersal == ida::Dispersal::Fermat) {
            std::vector<unsigned> idx(t);
            for (unsigned l = 0; l < t; ++l) idx[l] = valid[l].index - 1u;
            y = fnt::recover(pay, idx, t, list.n, static_cast<size_t>(ref.y_len), threads);
        } else {
            y = ida::recover_matrix(pay, rows, t, static_cast<size_t>(ref.y_len), threads);
        }
    } catch (const std::exception& e) {
        crypto::cleanse(key);
        return fail(std::string("dispersal recovery failed: ") + e.what());
    }
    sw.lap("recover");

    // Line 6: authenticated decryption.
    auto z = crypto::aes_gcm_decrypt(key, ref.nonce.data(), y.data(), y.size(),
                                     associated_data(list.id, list.t, list.n), ref.tag.data());
    crypto::cleanse(key);
    sw.lap("decrypt");
    if (!z) return fail("authenticated decryption failed (bottom)");

    // Line 7.
    if (decompress_image) {
        try {
            out.image = decompress(*z);
        } catch (const std::exception& e) {
            return fail(std::string("decompression failed: ") + e.what());
        }
        sw.lap("decompress");
    }
    out.z = std::move(z);
    sw.total("total");
    return out;
}

}  // namespace mss
