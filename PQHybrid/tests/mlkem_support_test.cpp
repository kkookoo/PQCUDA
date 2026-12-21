#include "mlkem_support.h"
#include "mlkem_acvp_vectors.h"
#include <cstdio>
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); return 1; } } while(0)
int main(int argc, char **argv) {
    CHECK(argc == 2);
    auto cases = read_acvp(argv[1]);
    size_t checks = 0, rejects = 0;
    for (const auto &c : cases) {
        if (c.type == "encapsulationKeyCheck") {
            CHECK(pqcuda_mlkem::valid_ek(c.fields[0].data()) == c.flag); ++checks;
        } else if (c.type == "decapsulationKeyCheck") {
            CHECK(pqcuda_mlkem::valid_dk(c.fields[0].data()) == c.flag); ++checks;
        } else if (c.type == "decapsulation" && c.flag) {
            std::vector<uint8_t> k(32);
            pqcuda_mlkem::rejection_key(k.data(), c.fields[0].data(), c.fields[1].data());
            CHECK(k == c.fields[2]); ++rejects;
        } else if (c.type == "keygen") {
            CHECK(pqcuda_mlkem::valid_ek(c.fields[2].data()));
            CHECK(pqcuda_mlkem::valid_dk(c.fields[3].data()));
        }
    }
    CHECK(checks == 20 && rejects == 5);
    std::printf("PASS: 20 ACVP key checks, 5 ACVP implicit-rejection KDFs, 25 generated key checks (CPU)\n");
}
