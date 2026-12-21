#pragma once
#include <cstdint>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
struct AcvpCase {
    std::string type;
    int id;
    std::vector<std::vector<uint8_t>> fields;
    bool flag = false;
};
inline std::vector<AcvpCase> read_acvp(const char *path) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("cannot open ACVP file");
    std::vector<AcvpCase> cases;
    std::string line;
    while (std::getline(file, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream row(line);
        AcvpCase c{};
        row >> c.type >> c.id;
        const int count = c.type == "keygen" ? 4 : c.type == "encapsulation" ? 5 :
                          c.type == "decapsulation" ? 3 : 1;
        for (int f = 0; f < count; ++f) {
            std::string hex;
            if (!(row >> hex) || hex.size() % 2) throw std::runtime_error("bad hex field");
            std::vector<uint8_t> bytes;
            for (size_t i = 0; i < hex.size(); i += 2)
                bytes.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
            c.fields.push_back(std::move(bytes));
        }
        if (count == 1 || c.type == "decapsulation") row >> c.flag;
        if (!row) throw std::runtime_error("truncated ACVP row");
        const std::vector<size_t> sizes = c.type == "keygen" ? std::vector<size_t>{32,32,1568,3168} :
            c.type == "encapsulation" ? std::vector<size_t>{32,1568,3168,1568,32} :
            c.type == "decapsulation" ? std::vector<size_t>{3168,1568,32} :
            std::vector<size_t>{c.type == "encapsulationKeyCheck" ? size_t(1568) : size_t(3168)};
        for (size_t f = 0; f < sizes.size(); ++f)
            if (c.fields[f].size() != sizes[f]) throw std::runtime_error("invalid ACVP field length");
        cases.push_back(std::move(c));
    }
    if (cases.size() != 80) throw std::runtime_error("expected all 80 ACVP cases");
    return cases;
}
