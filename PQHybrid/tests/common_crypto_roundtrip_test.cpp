#include "pqcuda.h"
#include <cuda_runtime.h>
#include <cstdio>
#include <vector>
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); return 1; } } while (0)
int main() {
    int devices = 0;
    if (cudaGetDeviceCount(&devices) != cudaSuccess || !devices) return 77;
    constexpr size_t batch = 3;
    std::vector<uint8_t> pk(batch * PQCUDA_MLKEM1024_PUBLIC_KEY_BYTES);
    std::vector<uint8_t> sk(batch * PQCUDA_MLKEM1024_SECRET_KEY_BYTES);
    std::vector<uint8_t> ct(batch * PQCUDA_MLKEM1024_CIPHERTEXT_BYTES);
    std::vector<uint8_t> ss(batch * PQCUDA_MLKEM1024_SHARED_SECRET_BYTES), recovered(ss.size());
    CHECK(kem_keypair_batch(pk.data(), (batch) * 1568u, sk.data(), (batch) * 3168u, batch) == 0);
    CHECK(encapsulate_batch(ct.data(), (batch) * 1568u, ss.data(), (batch) * 32u, pk.data(), (batch) * 1568u, batch) == 0);
    CHECK(decapsulate_batch(recovered.data(), (batch) * 32u, ct.data(), (batch) * 1568u, sk.data(), (batch) * 3168u, batch) == 0);
    CHECK(ss == recovered);
    ct[0] ^= 1;
    CHECK(decapsulate_batch(recovered.data(), (batch) * 32u, ct.data(), (batch) * 1568u, sk.data(), (batch) * 3168u, batch) == 0);
    CHECK(ss != recovered);
    for (auto mode : {PQCUDA_MLDSA_44, PQCUDA_MLDSA_65, PQCUDA_MLDSA_87}) {
        const size_t pk_size = public_key_bytes(mode) * batch;
        const size_t sk_size = secret_key_bytes(mode) * batch;
        const size_t sig_item = signature_bytes(mode);
        pk.resize(pk_size); sk.resize(sk_size);
        std::vector<uint8_t> sig(sig_item * batch), messages(169 * batch, 0x42);
        size_t sig_length = 0;
        CHECK(keypair_batch(mode, pk.data(), pk.size(), sk.data(), sk.size(), batch) == 0);
        CHECK(sign_batch(mode, sig.data(), sig.size(), &sig_length,
            messages.data(), 169, sk.data(), sk.size(), batch) == 0);
        CHECK(sig_length == sig_item);
        CHECK(verify_batch(mode, sig.data(), sig_length,
            messages.data(), 169, pk.data(), pk.size(), batch) == 0);
        messages[0] ^= 1;
        CHECK(verify_batch(mode, sig.data(), sig_length,
            messages.data(), 169, pk.data(), pk.size(), batch) != 0);
    }
    std::puts("PASS: ML-KEM and ML-DSA-44/65/87 sign/verify, including modified inputs");
    return 0;
}
