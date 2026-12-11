// Thin wrappers over OpenSSL (AES-256-GCM, SHA3-256, CSPRNG) and liboqs
// (ML-DSA / SLH-DSA signatures).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace mss::crypto {

using Bytes = std::vector<uint8_t>;
using Digest = std::array<uint8_t, 32>;

constexpr size_t kKeyLen = 32;
constexpr size_t kNonceLen = 12;
constexpr size_t kTagLen = 16;
constexpr size_t kSaltLen = 32;

Bytes random_bytes(size_t n);
void cleanse(void* p, size_t n) noexcept;
inline void cleanse(Bytes& b) noexcept { cleanse(b.data(), b.size()); }

// AES-256-GCM. The ciphertext has the length of the plaintext.
Bytes aes_gcm_encrypt(const Bytes& key, const uint8_t* nonce, const uint8_t* pt, size_t pt_len,
                      const Bytes& aad, uint8_t tag_out[kTagLen]);
// Returns std::nullopt (i.e. "bottom") if the tag does not verify.
std::optional<Bytes> aes_gcm_decrypt(const Bytes& key, const uint8_t* nonce, const uint8_t* ct,
                                     size_t ct_len, const Bytes& aad, const uint8_t tag[kTagLen]);

Digest sha3_256(const uint8_t* data, size_t len);
inline Digest sha3_256(const Bytes& b) { return sha3_256(b.data(), b.size()); }

// Constant-time comparison.
bool equal_ct(const uint8_t* a, const uint8_t* b, size_t n) noexcept;

// Post-quantum signatures through liboqs. `alg` is a liboqs name such as
// "ML-DSA-65" or "SLH_DSA_PURE_SHA2_128S"; a few friendly aliases are accepted
// (see canonical_sig_alg).
std::string canonical_sig_alg(const std::string& alg);
std::vector<std::string> available_sig_algs();

struct KeyPair {
    std::string alg;
    Bytes public_key;
    Bytes secret_key;
};

KeyPair sig_keygen(const std::string& alg);
Bytes sig_sign(const std::string& alg, const Bytes& secret_key, const Bytes& message);
bool sig_verify(const std::string& alg, const Bytes& public_key, const Bytes& message,
                const Bytes& signature);

}  // namespace mss::crypto
