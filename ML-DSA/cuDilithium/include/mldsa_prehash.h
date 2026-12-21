#pragma once

#include <openssl/evp.h>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace mldsa {
// FIPS 204 Algorithms 4 and 5. Pass bytes[0..length) as MldsaInput::formatted.
struct PrehashMessage {
    uint8_t bytes[2 + 255 + 11 + 64];
    size_t length = 0;

    bool prepare(const char *name, const uint8_t *message, size_t size, const uint8_t *ctx, size_t ctx_len) {
        length = 0;
        if (!name || (!message && size) || ctx_len > 255 || (!ctx && ctx_len))
            return false;

        struct Algorithm {
            const char *name;
            const EVP_MD *(*digest)();
            uint8_t oid;
            size_t xof_size;
        };
        static const Algorithm algorithms[] = {
            {"SHA2-256", EVP_sha256, 1, 0},
            {"SHA2-384", EVP_sha384, 2, 0},
            {"SHA2-512", EVP_sha512, 3, 0},
            {"SHA2-224", EVP_sha224, 4, 0},
            {"SHA2-512/224", EVP_sha512_224, 5, 0},
            {"SHA2-512/256", EVP_sha512_256, 6, 0},
            {"SHA3-224", EVP_sha3_224, 7, 0},
            {"SHA3-256", EVP_sha3_256, 8, 0},
            {"SHA3-384", EVP_sha3_384, 9, 0},
            {"SHA3-512", EVP_sha3_512, 10, 0},
            {"SHAKE-128", EVP_shake128, 11, 32},
            {"SHAKE-256", EVP_shake256, 12, 64},
        };
        for (const auto &alg : algorithms) {
            if (std::strcmp(name, alg.name)) continue;
            const uint8_t oid[] = {0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,alg.oid};
            bytes[0] = 1;
            bytes[1] = static_cast<uint8_t>(ctx_len);
            if (ctx_len) std::memcpy(bytes + 2, ctx, ctx_len);
            std::memcpy(bytes + 2 + ctx_len, oid, sizeof oid);
            auto *out = bytes + 2 + ctx_len + sizeof oid;
            EVP_MD_CTX *md = EVP_MD_CTX_new();
            if (!md) return false;
            unsigned written = 0;
            bool ok = EVP_DigestInit_ex(md, alg.digest(), nullptr) == 1 &&
                      (!size || EVP_DigestUpdate(md, message, size) == 1) &&
                      (alg.xof_size ? EVP_DigestFinalXOF(md, out, alg.xof_size)
                                    : EVP_DigestFinal_ex(md, out, &written)) == 1;
            EVP_MD_CTX_free(md);
            if (!ok) return false;
            length = (out - bytes) + (alg.xof_size ? alg.xof_size : written);
            return true;
        }
        return false;
    }
};
} // namespace mldsa
