// The two earlier schemes the paper compares against, implemented on the same
// platform for the running-time and share-size experiments.
//
//  * Thien-Lin (lossless version) [thien2002]: keyed permutation of the
//    pixels, values >= 250 written as (250, v - 250), sections of t values as
//    the coefficients of a polynomial over GF(251), evaluated at x_j = j.
//  * Kanso-Ghebleh [kanso2018]: nibble split S = 16E + D, run-length coding
//    of E into C (pairs (e, l) for l <= 30, marker 32 - j, e and j base-31
//    digits for longer runs), V = <L | D | C> with L = |D| in 8 base-31
//    digits, padding to a multiple of t, keyed shuffle, polynomials over
//    GF(31) evaluated at x_j = j <= 30. Shares are packed at 5 bits per value.
//
// Both work on bytes (8-bit samples). Applied to 16-bit data they process the
// little-endian bytes, which is an extension: the original schemes are for
// 8-bit images (use the 8-bit versions of the images for the comparison).
// The permutation / shuffle key (32 bytes) is an input of both sharing and
// reconstruction, as in the original papers; the permutation is a
// Fisher-Yates shuffle driven by AES-256-CTR under that key.
// Neither scheme has integrity protection (Kanso-Ghebleh's RSA signatures of
// the participants are outside the scheme and are not timed).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "mss/scheme.hpp"

namespace mss::baselines {

enum class Scheme : uint8_t { ThienLin = 1, KansoGhebleh = 2 };

Scheme scheme_from_string(const std::string& s);
std::string scheme_name(Scheme s);
unsigned max_participants(Scheme s);  // 250 and 30

struct ShareOut {
    std::vector<Bytes> shares;
    size_t m = 0;        // bytes of the secret image
    size_t r = 0;        // symbols dispersed, before padding (|E| or |V|)
    size_t extra = 0;    // Thien-Lin: number of escaped values; Kanso-Ghebleh: |C|
    Timings timings;
};

struct ReconstructOut {
    Bytes pixels;
    Timings timings;
};

ShareOut share(Scheme s, const Bytes& image, unsigned t, unsigned n, const Bytes& key,
               unsigned threads = 1);
// Uses the first t shares given (any t of the n). Throws on malformed input.
ReconstructOut reconstruct(const std::vector<Bytes>& shares, const Bytes& key, unsigned threads = 1);

// Exposed for tests.
std::vector<uint32_t> keyed_permutation(size_t r, const Bytes& key);
std::vector<uint8_t> kg_encode(const Bytes& image, size_t* c_len = nullptr);  // V (unpadded)
Bytes kg_decode(const std::vector<uint8_t>& v);

}  // namespace mss::baselines
