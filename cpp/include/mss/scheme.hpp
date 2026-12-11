// The proposed scheme, practical instantiation (Algorithms 1 and 2 of the paper).
//
// Sharing (Algorithm 1):
//   Z <- Comp(I, M), padded per policy
//   K, nu <- random;  (Y, tau) <- AES-256-GCM_K(nu, Z; AD = (id, t, n))
//   y^(j) <- Rabin IDA of Y over GF(2^8) at x_j           (|Y|/t bytes each)
//   kappa_j <- Shamir_{t,n}(K) at x_j                      (32 bytes each)
//   s_j <- random 32-byte salt
//   sigma_j = (id, x_j, y^(j), kappa_j, nu, tau, |Y|, s_j)  [+ t, n, j]
//   Sigma = Sig(id, t, n, H(sigma_1), ..., H(sigma_n)),  H = SHA3-256
//
// Reconstruction (Algorithm 2): verify Sigma; drop and report every share whose
// digest differs from its entry; with >= t valid shares interpolate K, invert
// the Vandermonde matrix, recover Y, decrypt (bottom on tag failure), Decomp.
//
// Systematic variant (Section "propcomplexity"): with ShareParams::dispersal =
// Systematic the dispersal matrix has the identity in its first t rows, so
// shares 1..t carry the ciphertext columns in clear (harmless: Y is
// encrypted). Reconstruction prefers those shares when they are available.
//
// Asymptotic instantiation: with ShareParams::dispersal = Fermat the
// ciphertext is dispersed with Fermat number transforms over GF(2^16 + 1)
// (fnt.hpp), also systematic. Everything else is unchanged; n <= 255 still
// holds because the key is shared bytewise over GF(2^8).
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "mss/codec.hpp"
#include "mss/crypto.hpp"
#include "mss/ida.hpp"

namespace mss {

using Timings = std::map<std::string, double>;  // phase -> milliseconds

// ----------------------------------------------------------------- keys
struct SigningKey {
    std::string alg;
    Bytes key;
};
Bytes serialize_key(const SigningKey& k, bool secret);
SigningKey parse_key(const Bytes& b, bool secret);
// Returns (public, secret).
std::pair<SigningKey, SigningKey> generate_keys(const std::string& alg);

// ----------------------------------------------------------------- share
struct Share {
    std::string id;
    uint16_t t = 0, n = 0;
    uint16_t index = 0;  // j, 1-based position in the signed list
    uint8_t x = 0;       // evaluation point x_j, non-zero
    ida::Dispersal dispersal = ida::Dispersal::Vandermonde;
    uint64_t y_len = 0;  // |Y|
    std::array<uint8_t, crypto::kNonceLen> nonce{};
    std::array<uint8_t, crypto::kTagLen> tag{};
    std::array<uint8_t, crypto::kKeyLen> kappa{};
    std::array<uint8_t, crypto::kSaltLen> salt{};
    Bytes payload;  // y_1^(j) ... y_q^(j)

    Bytes serialize() const;
    static Share parse(const Bytes& b);  // throws FormatError
    // The index j claimed by a share whose header is readable, else -1. Used to
    // name the owner of a share that is truncated or otherwise malformed.
    static int peek_index(const Bytes& b) noexcept;
};

struct SignedList {
    std::string alg;
    std::string id;
    uint16_t t = 0, n = 0;
    std::vector<crypto::Digest> digests;  // digests[j-1] = H(sigma_j)
    Bytes signature;

    Bytes message() const;  // the signed bytes (domain-separated)
    Bytes serialize() const;
    static SignedList parse(const Bytes& b);
};

Bytes associated_data(const std::string& id, unsigned t, unsigned n);

// ----------------------------------------------------------------- API
struct ShareParams {
    std::string id;
    unsigned t = 0, n = 0;
    std::vector<uint8_t> xs;  // empty -> x_j = j (required for the systematic form)
    ida::Dispersal dispersal = ida::Dispersal::Vandermonde;
    CodecOptions codec;
    std::string pad = "none";
    unsigned threads = 1;
};

struct ShareResult {
    std::vector<Bytes> shares;  // serialized sigma_1..sigma_n
    Bytes signed_list;          // serialized Sigma
    CompressInfo compress_info;
    size_t z_len = 0;         // |Z| before padding
    size_t y_len = 0;         // |Y| = padded |Z|
    Timings timings;
};

ShareResult share_image(const ImageData& img, const ShareParams& p, const SigningKey& sk);
// Lower-level entry point used by benchmarks: shares an already compressed Z.
ShareResult share_compressed(Bytes z, const ShareParams& p, const SigningKey& sk);

struct Rejection {
    size_t position;     // position in the input list
    int claimed_index;   // j claimed by the share, -1 if unparseable
    std::string reason;
};

struct ReconstructReport {
    bool signature_ok = false;
    std::vector<int> accepted;     // indices j of shares that passed the digest check
    std::vector<int> used;         // the t indices actually used
    int systematic_used = 0;       // how many of them carry a column in clear
    std::vector<Rejection> rejected;
    std::string error;             // non-empty iff the result is bottom
    Timings timings;
};

struct ReconstructResult {
    std::optional<ImageData> image;  // nullopt = bottom
    std::optional<Bytes> z;          // the decrypted, compressed image
    ReconstructReport report;
};

ReconstructResult reconstruct_image(const std::vector<Bytes>& shares, const Bytes& signed_list,
                                    const SigningKey& pk, unsigned threads = 1,
                                    bool decompress_image = true);

}  // namespace mss
