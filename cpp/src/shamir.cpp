#include "mss/shamir.hpp"

#include <stdexcept>

#include "mss/crypto.hpp"
#include "mss/gf256.hpp"

namespace mss::shamir {

std::vector<std::vector<uint8_t>> split(const std::vector<uint8_t>& secret, unsigned t,
                                        const std::vector<uint8_t>& xs) {
    const size_t n = xs.size();
    if (t < 1 || t > n || n > 255) throw std::invalid_argument("shamir: need 1 <= t <= n <= 255");
    const size_t L = secret.size();
    // coeffs[b * (t-1) + (d-1)] = a_d for byte b
    std::vector<uint8_t> coeffs = crypto::random_bytes(L * (t - 1));
    std::vector<std::vector<uint8_t>> out(n, std::vector<uint8_t>(L));
    for (size_t j = 0; j < n; ++j) {
        const uint8_t x = xs[j];
        if (x == 0) throw std::invalid_argument("shamir: point 0 is not allowed");
        for (size_t b = 0; b < L; ++b) {
            // Horner: a_{t-1} x^{t-1} + ... + a_1 x + s
            uint8_t acc = 0;
            for (unsigned d = t - 1; d >= 1; --d)
                acc = gf256::mul(acc, x) ^ coeffs[b * (t - 1) + (d - 1)];
            out[j][b] = gf256::mul(acc, x) ^ secret[b];
        }
    }
    crypto::cleanse(coeffs);
    return out;
}

std::vector<uint8_t> combine(const std::vector<const std::vector<uint8_t>*>& shares,
                             const std::vector<uint8_t>& xs) {
    const size_t t = xs.size();
    if (shares.size() != t || t == 0) throw std::invalid_argument("shamir: bad share count");
    const size_t L = shares[0]->size();
    // Lagrange basis at 0: lambda_l = prod_{m != l} x_m / (x_m - x_l); in GF(2^k), - is ^.
    std::vector<uint8_t> lambda(t);
    for (size_t l = 0; l < t; ++l) {
        uint8_t num = 1, den = 1;
        for (size_t m = 0; m < t; ++m) {
            if (m == l) continue;
            if (xs[m] == xs[l]) throw std::invalid_argument("shamir: repeated point");
            num = gf256::mul(num, xs[m]);
            den = gf256::mul(den, xs[m] ^ xs[l]);
        }
        lambda[l] = gf256::div(num, den);
    }
    std::vector<uint8_t> s(L, 0);
    for (size_t l = 0; l < t; ++l) {
        if (shares[l]->size() != L) throw std::invalid_argument("shamir: share length mismatch");
        for (size_t b = 0; b < L; ++b) s[b] ^= gf256::mul(lambda[l], (*shares[l])[b]);
    }
    return s;
}

}  // namespace mss::shamir
