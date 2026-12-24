#pragma once
#include <CommonCrypto/CommonDigest.h>
#include <array>
#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <string>

inline std::string sha256(const void* ptr, size_t n) {
    if (n > UINT32_MAX) throw std::runtime_error("reference input too large");
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(ptr, static_cast<CC_LONG>(n), hash);
    std::string text(sizeof(hash) * 2, '0');
    constexpr char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(hash); ++i) {
        text[2*i] = digits[hash[i] >> 4];
        text[2*i + 1] = digits[hash[i] & 15];
    }
    return text;
}

// Count on-disk bytes including PE padding, matching the scanner's definition.
inline double entropy(const uint8_t* src, size_t size) {
    if (size < 2) return 0;
    std::array<size_t, 256> counts{};
    for (size_t i = 0; i < size; ++i) ++counts[src[i]];
    double result = 0;
    for (auto count : counts) {
        if (!count) continue;
        double p = static_cast<double>(count) / size;
        result -= p * std::log2(p);
    }
    return std::round(result * 1000.) / 1000.;
}
