// Test-only transport for the JSON KeyGen runner. No production RNG is linked.
#include "pqcuda.h"
#include <cuda_runtime.h>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
extern "C" int test_keygen(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, size_t);
extern "C" int pqcuda_random_bytes(uint8_t *, size_t) { return 0; }
struct Input { int id; std::array<uint8_t,32> d, z; };
static unsigned nibble(char c) {
    if (c >= '0' && c <= '9') return c-'0';
    if (c >= 'a' && c <= 'f') return c-'a'+10;
    if (c >= 'A' && c <= 'F') return c-'A'+10;
    throw std::runtime_error("invalid hex input");
}
static std::array<uint8_t,32> seed(const std::string &s) {
    if (s.size()!=64) throw std::runtime_error("d/z must be 32 bytes");
    std::array<uint8_t,32> result{};
    for (size_t i=0;i<32;++i) result[i]=(nibble(s[2*i])<<4)|nibble(s[2*i+1]);
    return result;
}
static void hex(std::ostream &out, const uint8_t *data, size_t size) {
    static const char digits[]="0123456789abcdef";
    for (size_t i=0;i<size;++i) out << digits[data[i]>>4] << digits[data[i]&15];
}
int main(int argc, char **argv) {
    try {
        if (argc!=3) throw std::runtime_error("Usage: driver input.txt output.txt");
        std::ifstream in(argv[1]);
        std::string magic; size_t count=0;
        if (!(in>>magic>>count) || magic!="PQCUDA_KEYGEN_V1" || !count || count>1024)
            throw std::runtime_error("invalid test input header");
        std::vector<Input> inputs;
        for (size_t i=0;i<count;++i) {
            int id;std::string d,z;
            if (!(in>>id>>d>>z)) throw std::runtime_error("truncated input");
            inputs.push_back({id,seed(d),seed(z)});
        }
        std::string extra;
        if (in>>extra) throw std::runtime_error("unexpected extra input");
        int devices=0;
        if (cudaGetDeviceCount(&devices)!=cudaSuccess || !devices) {
            std::cerr<<"SKIP: CUDA GPU unavailable\n";return 77;
        }
        std::ofstream out(argv[2]);
        if (!out) throw std::runtime_error("cannot open result file");
        auto run=[&](const char *mode,size_t batch,size_t base) {
            std::vector<uint8_t> d(batch*32),z(batch*32),ek(batch*1568),dk(batch*3168);
            for (size_t i=0;i<batch;++i) {
                const auto &v=inputs[(base+i)%inputs.size()];
                for (size_t j=0;j<32;++j) {d[i*32+j]=v.d[j];z[i*32+j]=v.z[j];}
            }
            if (test_keygen(ek.data(),dk.data(),d.data(),z.data(),batch))
                throw std::runtime_error("CUDA KeyGen failed");
            for (size_t i=0;i<batch;++i) {
                out<<mode<<' '<<batch<<' '<<i<<' '<<inputs[(base+i)%inputs.size()].id<<' ';
                hex(out,ek.data()+i*1568,1568);out<<' ';
                hex(out,dk.data()+i*3168,3168);out<<'\n';
            }
        };
        for (size_t i=0;i<count;++i) run("single",1,i);
        for (size_t batch : {size_t(2),count,count+8}) run("batch",batch,0);
        out.close();
        if (!out) throw std::runtime_error("result file write failed");
        return 0;
    } catch (const std::exception &e) {std::cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
}
