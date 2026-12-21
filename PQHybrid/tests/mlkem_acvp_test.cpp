#include "pqcuda.h"
#include "mlkem_acvp_vectors.h"
#include <cuda_runtime.h>
#include <cstdio>
#include <cstring>
#include <algorithm>

extern "C" int test_keygen(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, size_t);
extern "C" int test_encaps(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, size_t);
// Override confined to this executable. Production links the OS RNG instead.
static std::vector<std::vector<uint8_t>> entropy;
static size_t entropy_index = 0;
extern "C" int pqcuda_random_bytes(uint8_t *out, size_t size) {
    if (entropy_index == entropy.size() || entropy[entropy_index].size() != size) return 0;
    std::memcpy(out, entropy[entropy_index].data(), size); ++entropy_index;
    return 1;
}
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); return 1; } } while(0)
using Bytes = std::vector<uint8_t>;
static Bytes pack(const std::vector<const AcvpCase *> &cases, size_t field, size_t batch) {
    Bytes result;
    for (size_t i = 0; i < batch; ++i) {
        const auto &part = cases[i % cases.size()]->fields[field];
        result.insert(result.end(), part.begin(), part.end());
    }
    return result;
}
int main(int argc, char **argv) {
    CHECK(argc == 2);
    const auto vectors = read_acvp(argv[1]);
    std::vector<const AcvpCase *> kg, enc, dec;
    for (const auto &v : vectors) {
        if (v.type == "keygen") kg.push_back(&v);
        if (v.type == "encapsulation") enc.push_back(&v);
        if (v.type == "decapsulation") dec.push_back(&v);
    }
    Bytes ek(1568), dk(3168), c(1568), k(32);
    // Validation and RNG failure must occur before any GPU work.
    CHECK(kem_keypair(ek.data(),1567,dk.data(),dk.size()) == ERROR_INPUT);
    CHECK(kem_keypair(ek.data(),ek.size(),dk.data(),dk.size()) == ERROR_RANDOM);
    CHECK(encapsulate(c.data(),c.size(),k.data(),k.size(),ek.data(),ek.size()) == ERROR_RANDOM);
    CHECK(decapsulate(k.data(),k.size(),c.data(),1567,dk.data(),dk.size()) == ERROR_INPUT);
    CHECK(kem_keypair_batch(ek.data(),ek.size(),dk.data(),dk.size(),0) == ERROR_INPUT);
    CHECK(kem_keypair_batch(ek.data(),ek.size(),dk.data(),dk.size(),size_t(-1)) == ERROR_INPUT);
    for (const auto &v : vectors) {
        if (v.type == "encapsulationKeyCheck" && !v.flag)
            CHECK(encapsulate(c.data(),c.size(),k.data(),k.size(),v.fields[0].data(),1568) == ERROR_INPUT);
        if (v.type == "decapsulationKeyCheck" && !v.flag)
            CHECK(decapsulate(k.data(),k.size(),c.data(),c.size(),v.fields[0].data(),3168) == ERROR_INPUT);
    }
    std::puts("PASS: public API lengths, invalid keys, RNG failure before GPU use");
    int devices = 0;
    if (cudaGetDeviceCount(&devices) != cudaSuccess || !devices) return 77;
    std::vector<size_t> blocks(tuned_kernel_count(),32);
    // Every official vector is first tested as a single request.
    for (const auto &v : vectors) {
        if (v.type == "keygen") {
            CHECK(test_keygen(ek.data(),dk.data(),v.fields[0].data(),v.fields[1].data(),1) == 0);
            CHECK(ek == v.fields[2]); CHECK(dk == v.fields[3]);
        } else if (v.type == "encapsulation") {
            CHECK(test_encaps(c.data(),k.data(),v.fields[1].data(),v.fields[0].data(),1) == 0);
            CHECK(c == v.fields[3]); CHECK(k == v.fields[4]);
            CHECK(decapsulate(k.data(),32,c.data(),1568,v.fields[2].data(),3168) == 0);
            CHECK(k == v.fields[4]);
        } else if (v.type == "decapsulation") {
            CHECK(decapsulate(k.data(),32,v.fields[1].data(),1568,v.fields[0].data(),3168) == 0);
            CHECK(k == v.fields[2]);
        }
    }
    CHECK(kem_apply_launch_profile(blocks.data(),blocks.size()) == 0);
    // Different inputs in one batch, including a partial last block and repeats.
    for (size_t batch : {size_t(2),size_t(25),size_t(33)}) {
        Bytes d=pack(kg,0,batch),z=pack(kg,1,batch), expected_ek=pack(kg,2,batch),expected_dk=pack(kg,3,batch);
        ek.resize(batch*1568); dk.resize(batch*3168); c.resize(batch*1568); k.resize(batch*32);
        CHECK(test_keygen(ek.data(),dk.data(),d.data(),z.data(),batch) == 0);
        CHECK(ek == expected_ek); CHECK(dk == expected_dk);
        // Also test the actual operational RNG -> batch path.
        entropy={d,z}; entropy_index=0;
        CHECK(kem_keypair_batch(ek.data(),ek.size(),dk.data(),dk.size(),batch) == 0);
        CHECK(entropy_index == 2); CHECK(ek == expected_ek); CHECK(dk == expected_dk);
        Bytes m=pack(enc,0,batch); ek=pack(enc,1,batch); dk=pack(enc,2,batch);
        CHECK(test_encaps(c.data(),k.data(),ek.data(),m.data(),batch) == 0);
        CHECK(c == pack(enc,3,batch)); CHECK(k == pack(enc,4,batch));
        entropy={m}; entropy_index=0;
        CHECK(encapsulate_batch(c.data(),c.size(),k.data(),k.size(),ek.data(),ek.size(),batch) == 0);
        CHECK(entropy_index == 1); CHECK(c == pack(enc,3,batch)); CHECK(k == pack(enc,4,batch));
        CHECK(decapsulate_batch(k.data(),k.size(),c.data(),c.size(),dk.data(),dk.size(),batch) == 0);
        CHECK(k == pack(enc,4,batch));
        dk=pack(dec,0,batch); c=pack(dec,1,batch);
        CHECK(decapsulate_batch(k.data(),k.size(),c.data(),c.size(),dk.data(),dk.size(),batch) == 0);
        CHECK(k == pack(dec,2,batch));
        // Invalid last item must fail the entire batch, including before RNG use.
        ek=pack(enc,1,batch); ek[(batch-1)*1568]=0xff; ek[(batch-1)*1568+1]|=0x0f;
        CHECK(encapsulate_batch(c.data(),c.size(),k.data(),k.size(),ek.data(),ek.size(),batch) == ERROR_INPUT);
        dk.back()^=1; dk[(batch-1)*3168+3104]^=1;
        CHECK(decapsulate_batch(k.data(),k.size(),c.data(),c.size(),dk.data(),dk.size(),batch) == ERROR_INPUT);
    }
    // Benchmark tuning selects a valid new-algorithm kernel profile.
    entropy={Bytes(33*32,0x11),Bytes(33*32,0x22),Bytes(33*32,0x33)};
    entropy_index=0;
    CHECK(tune_launch_profile(33) == 0);
    CHECK(entropy_index == 3);
    Bytes tuned_d=pack(kg,0,33), tuned_z=pack(kg,1,33);
    ek.resize(33*1568);dk.resize(33*3168);
    CHECK(test_keygen(ek.data(),dk.data(),tuned_d.data(),tuned_z.data(),33) == 0);
    CHECK(ek == pack(kg,2,33));CHECK(dk == pack(kg,3,33));
    // Operational single-entry wrappers use the same algorithms.
    ek.resize(1568);dk.resize(3168);c.resize(1568);k.resize(32);
    entropy={kg[0]->fields[0],kg[0]->fields[1]};entropy_index=0;
    CHECK(kem_keypair(ek.data(),1568,dk.data(),3168) == 0);
    CHECK(ek == kg[0]->fields[2]);CHECK(dk == kg[0]->fields[3]);
    entropy={enc[0]->fields[0]};entropy_index=0;
    CHECK(encapsulate(c.data(),1568,k.data(),32,enc[0]->fields[1].data(),1568) == 0);
    CHECK(c == enc[0]->fields[3]);CHECK(k == enc[0]->fields[4]);
    std::puts("PASS: all NIST ACVP ML-KEM-1024 keygen(25), encaps(25), decaps(10), singles and batches 2/25/33");
}
