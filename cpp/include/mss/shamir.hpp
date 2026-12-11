// Shamir's (t, n) threshold scheme over GF(2^8), applied bytewise to a secret
// (here the 32-byte AES key K). Every byte gets its own polynomial with fresh
// uniformly random coefficients a_1..a_{t-1}; participant j receives the
// evaluations at x_j.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mss::shamir {

// Returns n shares, each of |secret| bytes.
std::vector<std::vector<uint8_t>> split(const std::vector<uint8_t>& secret, unsigned t,
                                        const std::vector<uint8_t>& xs);

// Lagrange interpolation at 0 from exactly t shares at distinct points.
std::vector<uint8_t> combine(const std::vector<const std::vector<uint8_t>*>& shares,
                             const std::vector<uint8_t>& xs);

}  // namespace mss::shamir
