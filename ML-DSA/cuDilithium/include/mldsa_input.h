#pragma once
#include <stddef.h>
#include <stdint.h>

// Internal interfaces take M' or a precomputed representative, never both.
enum class MldsaInput { pure, formatted, mu };
struct MldsaOptions {
    const uint8_t *context = nullptr;
    size_t length = 0;
    bool deterministic = false;
    MldsaInput input = MldsaInput::pure;
    size_t prefix() const { return input == MldsaInput::pure ? 2 + length : 0; }
};
