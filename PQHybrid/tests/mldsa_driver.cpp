// Test executable only. Resolve the RNG here instead of pulling the OS RNG
// object from the static archive. Production libraries have no seed setter.
#include "pqcuda.h"
#include "mldsa_input.h"
#include <algorithm>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
using Bytes = std::vector<uint8_t>;
static Bytes entropy;

extern "C" int pqcuda_random_bytes(uint8_t *out, size_t size) {
    if (entropy.size() != size) return 0;
    std::memcpy(out, entropy.data(), size);
    entropy.clear();
    return 1;
}

int sign_internal(signature_mode, uint8_t *, size_t, size_t *,
    const uint8_t *, size_t, const uint8_t *, size_t, size_t, MldsaOptions);
int verify_internal(signature_mode, const uint8_t *, size_t,
    const uint8_t *, size_t, const uint8_t *, size_t, size_t, MldsaOptions);

static Bytes read_hex() {
    std::string hex;
    std::cin >> hex;
    Bytes b;
    if (hex != "-")
        for (size_t i = 0; i < hex.size(); i += 2)
            b.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return b;
}

#define CHECK(expr) do { if (!(expr)) { std::cerr << "Failed line " << __LINE__ << ": " #expr << '\n'; return 1; } } while (0)

static int edges() {
    for (auto mode : {PQCUDA_MLDSA_44, PQCUDA_MLDSA_65, PQCUDA_MLDSA_87}) {
        const size_t p = public_key_bytes(mode);
        const size_t s = secret_key_bytes(mode);
        const size_t n = signature_bytes(mode);
        const size_t k = mode / 10, omega = mode == 44 ? 80 : mode == 65 ? 55 : 75;
        Bytes pk(p), sk(s), sig(n), context(256, 0xab);
        size_t length = 0;
        CHECK(keypair(mode, pk.data(), p, sk.data(), s) != 0);
        entropy.assign(32, 0x42);
        CHECK(!keypair(mode, pk.data(), p, sk.data(), s));
        CHECK(sign(mode, sig.data(), n, &length, nullptr, 0, sk.data(), s) != 0);
        auto check_sign = [&](size_t c) {
            return sign_ctx(mode, sig.data(), n, &length, nullptr, 0,
                                         sk.data(), s, context.data(), c, 1);
        };
        auto check_verify = [&](size_t c, size_t bytes, size_t pub) {
            return verify_ctx(mode, sig.data(), bytes, nullptr, 0,
                                           pk.data(), pub, context.data(), c);
        };
        CHECK(check_sign(256) != 0 && !check_sign(255) && length == n);
        CHECK(!check_verify(255, n, p) && check_verify(256, n, p) && check_verify(0, n, p));
        CHECK(check_verify(255, n-1, p) && check_verify(255, n, p-1));
        CHECK(!check_sign(0) && !check_verify(0, n, p));
        sig[8*k-1] ^= 1;
        CHECK(check_verify(0, n, p));
        sig[8*k-1] ^= 1;
        const Bytes valid = sig;
        auto hint = n-k-omega;
        sig[n-k] = omega+1;
        CHECK(check_verify(0, n, p));
        sig = valid;
        sig[n-k] = 2;
        sig[hint] = sig[hint+1] = 1;
        CHECK(check_verify(0, n, p));
        sig = valid;
        std::fill(sig.begin()+hint, sig.end(), 0);
        sig[hint] = sig[hint+32] = 1;
        CHECK(check_verify(0, n, p));

        auto check_hash_verify = [&](const char *alg, size_t c) {
            return hash_verify(mode, sig.data(), n, nullptr, 0, pk.data(), p,
                                            context.data(), c, alg);
        };
        sig = valid;
        CHECK(check_hash_verify("SHA2-256", 0) != 0);
        CHECK(!hash_sign(mode, sig.data(), n, &length, nullptr, 0,
              sk.data(), s, context.data(), 255, "SHA2-256", 1));
        CHECK(!check_hash_verify("SHA2-256", 255) && check_verify(255, n, p));
        CHECK(check_hash_verify("SHA3-256", 255) && check_hash_verify("SHA2-256", 0));
        CHECK(check_hash_verify("unknown", 255) == -2 && check_hash_verify("SHA2-256", 256) == -2);

        // Exercise both the full execution queue and speculative tail.
        for (size_t count : {1u, 3u, 5u, 2049u}) {
            Bytes pubs(count*p), keys(count*s), signatures(count*n);
            entropy.assign(32*count, 0x42);
            CHECK(!keypair_batch(mode, pubs.data(), pubs.size(),
                                               keys.data(), keys.size(), count));
            for (size_t i = 0; i < count; ++i) {
                CHECK(std::equal(pk.begin(), pk.end(), pubs.begin()+i*p));
                CHECK(std::equal(sk.begin(), sk.end(), keys.begin()+i*s));
            }
            for (size_t v : {0u, 1u}) {
                size_t profile[7] = {v,v,v,v,v,v,v};
                CHECK(!apply_launch_profile(mode, profile, 7));
                entropy.assign(32*count, 0);
                CHECK(!sign_batch_ctx(mode, signatures.data(), signatures.size(),
                      &length, nullptr, 0, keys.data(), keys.size(), count, nullptr, 0, 0));
                CHECK(entropy.empty());
                for (size_t i = 0; i < count; ++i)
                    CHECK(std::equal(valid.begin(), valid.end(), signatures.begin()+i*n));
                CHECK(!verify_batch_ctx(mode, signatures.data(), n, nullptr, 0,
                      pubs.data(), pubs.size(), count, nullptr, 0));
            }
        }
        std::cout << "ML-DSA-" << mode << " edge cases passed" << std::endl;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && std::string(argv[1]) == "--edges") return edges();
    int set, input, deterministic;
    std::string op, alg;
    while (std::cin >> set >> op >> input >> deterministic >> alg) {
        auto mode = static_cast<signature_mode>(set);
        entropy = read_hex();
        auto pk = read_hex(), sk = read_hex(), msg = read_hex(), ctx = read_hex(), sig = read_hex();
        int expected;
        if (!(std::cin >> expected)) return 2;
        MldsaOptions opts{ctx.data(), ctx.size(), deterministic != 0, static_cast<MldsaInput>(input)};
        bool ok;
        if (op == "keyGen") {
            Bytes p(pk.size()), s(sk.size());
            ok = !keypair(mode, p.data(), p.size(), s.data(), s.size()) &&
                 p == pk && s == sk;
        } else if (op == "sigGen") {
            Bytes out(sig.size());
            size_t n = 0;
            int rc = alg != "-" ? hash_sign(mode, out.data(), out.size(), &n,
                msg.data(), msg.size(), sk.data(), sk.size(), ctx.data(), ctx.size(), alg.c_str(), deterministic)
                : input ? sign_internal(mode, out.data(), out.size(), &n,
                msg.data(), msg.size(), sk.data(), sk.size(), 1, opts)
                : sign_ctx(mode, out.data(), out.size(), &n,
                msg.data(), msg.size(), sk.data(), sk.size(), ctx.data(), ctx.size(), deterministic);
            ok = !rc && n == sig.size() && out == sig;
        } else {
            int rc = alg != "-" ? hash_verify(mode, sig.data(), sig.size(),
                msg.data(), msg.size(), pk.data(), pk.size(), ctx.data(), ctx.size(), alg.c_str())
                : input ? verify_internal(mode, sig.data(), sig.size(),
                msg.data(), msg.size(), pk.data(), pk.size(), 1, opts)
                : verify_ctx(mode, sig.data(), sig.size(),
                msg.data(), msg.size(), pk.data(), pk.size(), ctx.data(), ctx.size());
            ok = rc != -2 && (rc == 0) == expected;
        }
        std::cout << (ok && entropy.empty() ? "PASS" : "FAIL") << std::endl;
    }
}
