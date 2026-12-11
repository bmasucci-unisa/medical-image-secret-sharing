#include "mss/crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <oqs/oqs.h>

#include <algorithm>
#include <cctype>
#include <climits>
#include <memory>
#include <stdexcept>

namespace mss::crypto {
namespace {

[[noreturn]] void ossl_fail(const char* what) {
    unsigned long e = ERR_get_error();
    char buf[256];
    ERR_error_string_n(e, buf, sizeof buf);
    throw std::runtime_error(std::string("OpenSSL: ") + what + ": " + buf);
}

struct CtxDel {
    void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); }
    void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); }
};

struct SigDel {
    void operator()(OQS_SIG* s) const { OQS_SIG_free(s); }
};

std::unique_ptr<OQS_SIG, SigDel> open_sig(const std::string& alg) {
    const std::string name = canonical_sig_alg(alg);
    OQS_SIG* s = OQS_SIG_new(name.c_str());
    if (!s) throw std::invalid_argument("liboqs: signature algorithm not available: " + name);
    return std::unique_ptr<OQS_SIG, SigDel>(s);
}

// GCM processes at most INT_MAX bytes per EVP call.
template <typename F>
void in_pieces(size_t len, F&& f) {
    size_t off = 0;
    do {
        const size_t piece = std::min<size_t>(len - off, static_cast<size_t>(INT_MAX) & ~size_t{15});
        f(off, static_cast<int>(piece));
        off += piece;
    } while (off < len);
}

}  // namespace

Bytes random_bytes(size_t n) {
    Bytes b(n);
    if (n && RAND_bytes(b.data(), static_cast<int>(n)) != 1) ossl_fail("RAND_bytes");
    return b;
}

void cleanse(void* p, size_t n) noexcept {
    if (p && n) OPENSSL_cleanse(p, n);
}

Bytes aes_gcm_encrypt(const Bytes& key, const uint8_t* nonce, const uint8_t* pt, size_t pt_len,
                      const Bytes& aad, uint8_t tag_out[kTagLen]) {
    if (key.size() != kKeyLen) throw std::invalid_argument("aes_gcm: key must be 32 bytes");
    std::unique_ptr<EVP_CIPHER_CTX, CtxDel> ctx(EVP_CIPHER_CTX_new());
    if (!ctx) ossl_fail("EVP_CIPHER_CTX_new");
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        ossl_fail("EncryptInit");
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, kNonceLen, nullptr) != 1)
        ossl_fail("SET_IVLEN");
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce) != 1)
        ossl_fail("EncryptInit key");
    int outl = 0;
    if (!aad.empty() &&
        EVP_EncryptUpdate(ctx.get(), nullptr, &outl, aad.data(), static_cast<int>(aad.size())) != 1)
        ossl_fail("EncryptUpdate aad");
    Bytes ct(pt_len);
    if (pt_len)
        in_pieces(pt_len, [&](size_t off, int piece) {
            if (EVP_EncryptUpdate(ctx.get(), ct.data() + off, &outl, pt + off, piece) != 1)
                ossl_fail("EncryptUpdate");
        });
    if (EVP_EncryptFinal_ex(ctx.get(), ct.data() + pt_len, &outl) != 1) ossl_fail("EncryptFinal");
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, kTagLen, tag_out) != 1)
        ossl_fail("GET_TAG");
    return ct;
}

std::optional<Bytes> aes_gcm_decrypt(const Bytes& key, const uint8_t* nonce, const uint8_t* ct,
                                     size_t ct_len, const Bytes& aad, const uint8_t tag[kTagLen]) {
    if (key.size() != kKeyLen) throw std::invalid_argument("aes_gcm: key must be 32 bytes");
    std::unique_ptr<EVP_CIPHER_CTX, CtxDel> ctx(EVP_CIPHER_CTX_new());
    if (!ctx) ossl_fail("EVP_CIPHER_CTX_new");
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        ossl_fail("DecryptInit");
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, kNonceLen, nullptr) != 1)
        ossl_fail("SET_IVLEN");
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce) != 1)
        ossl_fail("DecryptInit key");
    int outl = 0;
    if (!aad.empty() &&
        EVP_DecryptUpdate(ctx.get(), nullptr, &outl, aad.data(), static_cast<int>(aad.size())) != 1)
        ossl_fail("DecryptUpdate aad");
    Bytes pt(ct_len);
    if (ct_len)
        in_pieces(ct_len, [&](size_t off, int piece) {
            if (EVP_DecryptUpdate(ctx.get(), pt.data() + off, &outl, ct + off, piece) != 1)
                ossl_fail("DecryptUpdate");
        });
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kTagLen,
                            const_cast<uint8_t*>(tag)) != 1)
        ossl_fail("SET_TAG");
    if (EVP_DecryptFinal_ex(ctx.get(), pt.data() + ct_len, &outl) != 1) {
        ERR_clear_error();
        cleanse(pt);
        return std::nullopt;
    }
    return pt;
}

Digest sha3_256(const uint8_t* data, size_t len) {
    Digest d{};
    unsigned int dl = 0;
    if (EVP_Digest(data, len, d.data(), &dl, EVP_sha3_256(), nullptr) != 1 || dl != d.size())
        ossl_fail("EVP_Digest(SHA3-256)");
    return d;
}

bool equal_ct(const uint8_t* a, const uint8_t* b, size_t n) noexcept {
    return CRYPTO_memcmp(a, b, n) == 0;
}

std::string canonical_sig_alg(const std::string& alg) {
    std::string u;
    for (char c : alg) u.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    std::string v = u;
    std::replace(v.begin(), v.end(), '_', '-');
    if (v == "ML-DSA-44" || v == "ML-DSA-65" || v == "ML-DSA-87") return v;
    // Friendly SLH-DSA names, e.g. "SLH-DSA-SHA2-128s" -> "SLH_DSA_PURE_SHA2_128S".
    if (v.rfind("SLH-DSA-", 0) == 0) {
        std::string rest = v.substr(8);
        if (rest.rfind("PURE-", 0) != 0) rest = "PURE-" + rest;
        std::string out = "SLH_DSA_" + rest;
        std::replace(out.begin(), out.end(), '-', '_');
        return out;
    }
    if (v == "SLH-DSA") return "SLH_DSA_PURE_SHA2_128S";
    return alg;
}

std::vector<std::string> available_sig_algs() {
    std::vector<std::string> v;
    for (int i = 0; i < OQS_SIG_alg_count(); ++i) {
        const char* name = OQS_SIG_alg_identifier(static_cast<size_t>(i));
        if (OQS_SIG_alg_is_enabled(name)) v.emplace_back(name);
    }
    return v;
}

KeyPair sig_keygen(const std::string& alg) {
    auto s = open_sig(alg);
    KeyPair kp;
    kp.alg = s->method_name;
    kp.public_key.resize(s->length_public_key);
    kp.secret_key.resize(s->length_secret_key);
    if (OQS_SIG_keypair(s.get(), kp.public_key.data(), kp.secret_key.data()) != OQS_SUCCESS)
        throw std::runtime_error("liboqs: keypair failed");
    return kp;
}

Bytes sig_sign(const std::string& alg, const Bytes& secret_key, const Bytes& message) {
    auto s = open_sig(alg);
    if (secret_key.size() != s->length_secret_key)
        throw std::invalid_argument("liboqs: secret key has the wrong length for " +
                                    std::string(s->method_name));
    Bytes sig(s->length_signature);
    size_t len = 0;
    if (OQS_SIG_sign(s.get(), sig.data(), &len, message.data(), message.size(),
                     secret_key.data()) != OQS_SUCCESS)
        throw std::runtime_error("liboqs: sign failed");
    sig.resize(len);
    return sig;
}

bool sig_verify(const std::string& alg, const Bytes& public_key, const Bytes& message,
                const Bytes& signature) {
    auto s = open_sig(alg);
    if (public_key.size() != s->length_public_key) return false;
    return OQS_SIG_verify(s.get(), message.data(), message.size(), signature.data(),
                          signature.size(), public_key.data()) == OQS_SUCCESS;
}

}  // namespace mss::crypto
