// Test-only executable: deterministic m is supplied by the JSON test runner.
// The OS RNG and production shared/static libraries are not modified.
#include "pqcuda.h"
#include <cuda_runtime.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
using Bytes = std::vector<uint8_t>;
static const Bytes *pending_entropy = nullptr;
static bool entropy_used = false;
extern "C" int pqcuda_random_bytes(uint8_t *out, size_t size) {
    if (!pending_entropy || entropy_used || pending_entropy->size() != size) return 0;
    std::memcpy(out, pending_entropy->data(), size);
    entropy_used = true;
    return 1;
}
struct Input { std::string op; int id; Bytes a, b; };
static unsigned nibble(char c) {
    if (c >= '0' && c <= '9') return c-'0';
    if (c >= 'a' && c <= 'f') return c-'a'+10;
    if (c >= 'A' && c <= 'F') return c-'A'+10;
    throw std::runtime_error("invalid hex input");
}
static Bytes unhex(const std::string &s, size_t size) {
    if (size==0 && s=="-") return {};
    if (s.size()!=size*2) throw std::runtime_error("invalid input byte length");
    Bytes result(size);
    for (size_t i=0;i<size;++i) result[i]=(nibble(s[2*i])<<4)|nibble(s[2*i+1]);
    return result;
}
static void hex(std::ostream &out, const uint8_t *data, size_t size) {
    static const char digits[]="0123456789abcdef";
    for (size_t i=0;i<size;++i) out<<digits[data[i]>>4]<<digits[data[i]&15];
}
int main(int argc, char **argv) {
    try {
        if (argc!=3) throw std::runtime_error("Usage: driver input.txt output.txt");
        std::ifstream in(argv[1]);
        std::string magic; size_t count=0;
        if (!(in>>magic>>count) || magic!="PQCUDA_ENCAPDECAP_V1" || !count || count>4096)
            throw std::runtime_error("invalid input header");
        std::vector<Input> inputs;
        for (size_t i=0;i<count;++i) {
            std::string op,a,b;int id;
            if (!(in>>op>>id>>a>>b)) throw std::runtime_error("truncated input");
            Input v{op,id,{}, {}};
            if (op=="encapsulation") {v.a=unhex(a,1568);v.b=unhex(b,32);}
            else if (op=="decapsulation") {v.a=unhex(a,3168);v.b=unhex(b,1568);}
            else if (op=="encapsulationKeyCheck" || op=="decapsulationKeyCheck") {
                if (a.size()>131072) throw std::runtime_error("oversized key-check input");
                v.a=unhex(a,a=="-"?0:a.size()/2);
                if (b!="-") throw std::runtime_error("unexpected key-check second input");
            } else throw std::runtime_error("unknown operation");
            inputs.push_back(std::move(v));
        }
        std::string extra;
        if (in>>extra) throw std::runtime_error("unexpected extra input");
        int devices=0;
        if (cudaGetDeviceCount(&devices)!=cudaSuccess || !devices) {
            std::cerr<<"SKIP: CUDA GPU unavailable\n";return 77;
        }
        std::ofstream out(argv[2]);
        if (!out) throw std::runtime_error("cannot open results file");
        auto run=[&](const char *mode,const std::vector<const Input *> &items) {
            const size_t batch=items.size();
            const auto &op=items[0]->op;
            Bytes a,b,c(batch*1568),k(batch*32);
            for (const auto *v:items) {
                if (v->op!=op) throw std::runtime_error("mixed operation batch");
                a.insert(a.end(),v->a.begin(),v->a.end());
                b.insert(b.end(),v->b.begin(),v->b.end());
            }
            const bool key_check=op=="encapsulationKeyCheck" || op=="decapsulationKeyCheck";
            if (key_check && batch!=1) throw std::runtime_error("key checks must be individual");
            int rc;
            if (op=="encapsulation" || op=="encapsulationKeyCheck") {
                if (key_check) b.assign(32,0x42);
                pending_entropy=&b;entropy_used=false;
                if (std::string(mode)=="single")
                    rc=encapsulate(c.data(),c.size(),k.data(),k.size(),a.data(),a.size());
                else
                    rc=encapsulate_batch(c.data(),c.size(),k.data(),k.size(),a.data(),a.size(),batch);
                pending_entropy=nullptr;
                if (rc==0 && !entropy_used) throw std::runtime_error("encapsulation did not consume m");
                if (rc==ERROR_INPUT && entropy_used)
                    throw std::runtime_error("invalid key consumed randomness");
            } else {
                if (key_check) b.assign(1568,0);
                if (std::string(mode)=="single")
                    rc=decapsulate(k.data(),k.size(),b.data(),b.size(),a.data(),a.size());
                else
                    rc=decapsulate_batch(k.data(),k.size(),b.data(),b.size(),a.data(),a.size(),batch);
            }
            for (size_t i=0;i<batch;++i) {
                out<<mode<<' '<<batch<<' '<<i<<' '<<items[i]->id<<' '<<op<<' '<<rc<<' ';
                if (!key_check && rc==0 && op=="encapsulation") hex(out,c.data()+i*1568,1568);
                else out<<'-';
                out<<' ';
                if (!key_check && rc==0) hex(out,k.data()+i*32,32);
                else out<<'-';
                out<<'\n';
            }
        };
        for (const auto &v:inputs) run("single",{&v});
        for (const std::string op : {"encapsulation","decapsulation"}) {
            std::vector<const Input *> group;
            for (const auto &v:inputs) if (v.op==op) group.push_back(&v);
            if (group.empty()) throw std::runtime_error("missing operation group");
            for (size_t batch : {size_t(2),group.size(),group.size()+8}) {
                std::vector<const Input *> items;
                for (size_t i=0;i<batch;++i) items.push_back(group[i%group.size()]);
                run("batch",items);
            }
        }
        out.close();
        if (!out) throw std::runtime_error("result write failed");
        return 0;
    } catch (const std::exception &e) {std::cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
}
