#pragma once
#include "params.h"
#include "fips202/fips202.cuh"

// Each warp owns a sponge and a single rate block. Compact accepted
// coefficients in stream order, including the last partial warp.
template<bool matrix>
static __device__ void sample_poly(int32_t *out, uint8_t *buf, const uint8_t *input) {
    constexpr unsigned rate = matrix ? SHAKE128_RATE : SHAKE256_RATE;
    constexpr unsigned count = matrix ? rate / 3 : 2 * rate;
    gpu_keccak sponge;
    auto state = sponge.absorb_once<rate, 0x1f>(input, (matrix ? SEEDBYTES : CRHBYTES) + 2);
    unsigned used = 0;
    const unsigned lane = threadIdx.x;
    while (used < DILITHIUM_N) {
        __syncwarp();
        sponge.squeezeblocks<rate>(state, buf, 1);
        __syncwarp();
        for (unsigned base = 0; base < count && used < DILITHIUM_N; base += 32) {
            unsigned i = base + lane;
            bool ok = i < count;
            int value = 0;
            if (ok && matrix) {
                value = buf[3*i] | (buf[3*i+1] << 8) | ((buf[3*i+2] & 127) << 16);
                ok = value < DILITHIUM_Q;
            } else if (ok) {
                int t = (buf[i/2] >> (4*(i%2))) & 15;
                ok = t < (ETA == 2 ? 15 : 9);
                value = ETA - (ETA == 2 ? t % 5 : t);
            }
            unsigned mask = __ballot_sync(0xffffffff, ok);
            unsigned index = used + __popc(mask & ((1u << lane) - 1));
            if (ok && index < DILITHIUM_N) out[index] = value;
            used += __popc(mask);
        }
    }
    __syncwarp();
}

static __device__ void sample_ball(int32_t *c, uint8_t *buf, const uint8_t *seed) {
    gpu_keccak sponge;
    auto state = sponge.absorb_once<SHAKE256_RATE, 0x1f>(seed, CTILDEBYTES);
    for (unsigned i = threadIdx.x; i < DILITHIUM_N; i += 32) c[i] = 0;
    unsigned i = DILITHIUM_N - TAU;
    uint64_t signs = 0;
    bool first = true;
    while (i < DILITHIUM_N) {
        __syncwarp();
        sponge.squeezeblocks<SHAKE256_RATE>(state, buf, 1);
        __syncwarp();
        if (threadIdx.x == 0) {
            if (first) signs = *reinterpret_cast<uint64_t *>(buf);
            for (unsigned pos = first ? 8 : 0; pos < SHAKE256_RATE && i < DILITHIUM_N; ++pos) {
                unsigned b = buf[pos];
                if (b > i) continue;
                c[i++] = c[b];
                c[b] = 1 - 2 * int(signs & 1);
                signs >>= 1;
            }
        }
        first = false;
        i = __shfl_sync(0xffffffff, i, 0);
    }
    __syncwarp();
}
