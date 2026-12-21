#ifndef PQCUDA_MLKEM_SUPPORT_H
#define PQCUDA_MLKEM_SUPPORT_H
#include <array>
#include <vector>
#include <cstdint>
#include <cstddef>
#include "fips202_cpu/fips202.h"

namespace pqcuda_mlkem {
inline void wipe(void *p, size_t n) {
    volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
    while (n--) *v++ = 0;
}
struct SecretBytes : std::vector<uint8_t> {
    using std::vector<uint8_t>::vector;
    ~SecretBytes() { wipe(data(), size()); }
};
template<size_t N> struct SecretArray : std::array<uint8_t, N> {
    ~SecretArray() { wipe(this->data(), N); }
};
inline uint8_t different(const uint8_t *a, const uint8_t *b, size_t n) {
    uint32_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= a[i] ^ b[i];
    return static_cast<uint8_t>((diff + 255) >> 8);
}
// FIPS 203 section 7.2: ByteEncode_12(ByteDecode_12(t)) == t.
inline bool valid_ek(const uint8_t *ek) {
    unsigned invalid = 0;
    for (size_t p = 0; p < 1536; p += 3) {
        const unsigned x = ek[p] | ((ek[p + 1] & 15u) << 8);
        const unsigned y = (ek[p + 1] >> 4) | (unsigned(ek[p + 2]) << 4);
        invalid |= unsigned(x >= 3329) | unsigned(y >= 3329);
    }
    return invalid == 0;
}
inline bool valid_dk(const uint8_t *dk) {
    SecretArray<32> h{};
    sha3_256(h.data(), dk + 1536, 1568);
    return different(h.data(), dk + 3104, 32) == 0;
}
inline void rejection_key(uint8_t *out, const uint8_t *dk, const uint8_t *ct) {
    SecretArray<1600> input{};
    for (size_t i = 0; i < 32; ++i) input[i] = dk[3136 + i];
    for (size_t i = 0; i < 1568; ++i) input[32 + i] = ct[i];
    shake256(out, 32, input.data(), input.size());
}
}
#endif
