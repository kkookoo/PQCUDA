/*
 * Copyright 2022-2023 [Anonymous].
 *
 * This file is part of cuDilithium.
 *
 * cuDilithium is free software: you can redistribute it and/or modify it under the terms of the GNU General Public
 * License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later
 * version.
 *
 * cuDilithium is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied
 * warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with cuDilithium.
 * If not, see <https://www.gnu.org/licenses/>.
 */

#include "keypair.cuh"

#include "fips202/fips202.cuh"
#include "ntt.cuh"
#include "params.h"
#include "sampling.cuh"
#include "reduce.cuh"
#include "rounding.cuh"

__global__ void gpu_keypair(uint8_t *g_pk_rho, uint8_t *g_pk_t1_packed,
                            uint8_t *g_sk_rho, uint8_t *g_sk_key, uint8_t *g_sk_tr,
                            uint8_t *g_sk_s1_packed, uint8_t *g_sk_s2_packed, uint8_t *g_sk_t0_packed,
                            int32_t *g_t1, size_t keypair_mem_pool_pitch) {
    __shared__ __align__(8) uint8_t s_seedbuf[SHAKE256_RATE];// 2 * SEEDBYTES + CRHBYTES
    __shared__ __align__(8) uint8_t s_buf_gena[SHAKE128_RATE];
    __shared__ __align__(8) uint8_t s_buf_gens_in[CRHBYTES + 2 + 6];// pad 6 to align to 8 bytes
    __shared__ __align__(8) uint8_t s_buf_gens_out[SHAKE256_RATE];

    __shared__ int32_t s_tmp[DILITHIUM_N + 32];
    __shared__ int32_t s_tmp2[DILITHIUM_N + 32];

    int32_t regs[8];

    s_seedbuf[threadIdx.x] = g_sk_rho[blockIdx.x * keypair_mem_pool_pitch + threadIdx.x];
    if (threadIdx.x == 0) {
        s_seedbuf[SEEDBYTES] = DILITHIUM_K;
        s_seedbuf[SEEDBYTES + 1] = DILITHIUM_L;
    }
    __syncwarp();
    shake<SHAKE256_RATE, 0x1f>(s_seedbuf, 1, s_seedbuf, SEEDBYTES + 2);
    __syncwarp();

    uint8_t *s_rho = s_seedbuf;
    uint8_t *s_rhoprime = s_rho + SEEDBYTES;
    uint8_t *s_key = s_rhoprime + CRHBYTES;

    // copy s_rho to g_pk_rho
    g_pk_rho[blockIdx.x * keypair_mem_pool_pitch + threadIdx.x] = s_rho[threadIdx.x];
    // copy s_rho to g_sk_rho
    g_sk_rho[blockIdx.x * keypair_mem_pool_pitch + threadIdx.x] = s_rho[threadIdx.x];
    // copy s_key to g_sk_key
    g_sk_key[blockIdx.x * keypair_mem_pool_pitch + threadIdx.x] = s_key[threadIdx.x];
    // copy s_rhoprime to s_buf_gens_in
    s_buf_gens_in[threadIdx.x] = s_rhoprime[threadIdx.x];
    s_buf_gens_in[threadIdx.x + 32] = s_rhoprime[threadIdx.x + 32];
    __syncwarp();

    // expand A
    for (unsigned int l = 0; l < DILITHIUM_L; ++l) {
        // use rhoprime to sample s1 to s_tmp
        // padding two bytes
        if (threadIdx.x == 0) {
            s_buf_gens_in[CRHBYTES + 0] = l & 0xFF;
            s_buf_gens_in[CRHBYTES + 1] = (l >> 8) & 0xFF;
        }
        __syncwarp();
        sample_poly<false>(s_tmp, s_buf_gens_out, s_buf_gens_in);
        __syncwarp();
        // pack s1 into g_sk_s1_packed
        uint8_t *g_sk_s1_packed_l = g_sk_s1_packed + blockIdx.x * keypair_mem_pool_pitch + l * POLYETA_PACKEDBYTES;
#if ETA == 2
        for (size_t i = 0; i < 8; i++)
            regs[i] = ETA - s_tmp[8 * threadIdx.x + i];
        g_sk_s1_packed_l[3 * threadIdx.x + 0] = (regs[0] >> 0) | (regs[1] << 3) | (regs[2] << 6);
        g_sk_s1_packed_l[3 * threadIdx.x + 1] = (regs[2] >> 2) | (regs[3] << 1) | (regs[4] << 4) | (regs[5] << 7);
        g_sk_s1_packed_l[3 * threadIdx.x + 2] = (regs[5] >> 1) | (regs[6] << 2) | (regs[7] << 5);
#elif ETA == 4
        for (size_t i = threadIdx.x; i < DILITHIUM_N / 2; i += 32) {
            regs[0] = ETA - s_tmp[2 * i + 0];
            regs[1] = ETA - s_tmp[2 * i + 1];
            g_sk_s1_packed_l[i] = regs[0] | (regs[1] << 4);
        }
#endif
        __syncwarp();
        // compute ntt(s1) into s_tmp
        for (size_t i = 0; i < 8; i++)
            regs[i] = s_tmp[i * 32 + threadIdx.x];
        ntt_inner(regs, s_tmp);
        for (size_t i = 0; i < 8; i++)
            s_tmp[8 * threadIdx.x + i] = regs[i];
        __syncwarp();

        for (unsigned int k = 0; k < DILITHIUM_K; ++k) {
            // use g_t1 to accumulate A * s1
            int32_t *g_t1_k = g_t1 + blockIdx.x * keypair_mem_pool_pitch / sizeof(int32_t) + k * DILITHIUM_N;
            s_buf_gena[threadIdx.x] = s_rho[threadIdx.x];
            if (threadIdx.x == 0) {
                s_buf_gena[SEEDBYTES] = (k << 8) + l;
                s_buf_gena[SEEDBYTES + 1] = k;
            }
            __syncwarp();
            sample_poly<true>(s_tmp2, s_buf_gena, s_buf_gena);
            __syncwarp();
            for (size_t i = 0; i < 8; ++i) {
                g_t1_k[32 * i + threadIdx.x] += gpu_montgomery_multiply(s_tmp2[i * 32 + threadIdx.x], s_tmp[i * 32 + threadIdx.x]);
            }
            __syncwarp();
        }
        __syncwarp();
    }

    for (unsigned int k = 0; k < DILITHIUM_K; ++k) {
        // use rhoprime to sample s2 to s_tmp
        // padding two bytes
        if (threadIdx.x == 0) {
            s_buf_gens_in[CRHBYTES + 0] = (DILITHIUM_L + k) & 0xFF;
            s_buf_gens_in[CRHBYTES + 1] = (DILITHIUM_L + k) >> 8;
        }
        __syncwarp();
        sample_poly<false>(s_tmp, s_buf_gens_out, s_buf_gens_in);
        __syncwarp();
        // pack s2 into g_sk_s2_packed
        uint8_t *g_sk_s2_packed_k = g_sk_s2_packed + blockIdx.x * keypair_mem_pool_pitch + k * POLYETA_PACKEDBYTES;
#if ETA == 2
        for (size_t i = 0; i < 8; i++)
            regs[i] = ETA - s_tmp[8 * threadIdx.x + i];
        g_sk_s2_packed_k[3 * threadIdx.x + 0] = (regs[0] >> 0) | (regs[1] << 3) | (regs[2] << 6);
        g_sk_s2_packed_k[3 * threadIdx.x + 1] = (regs[2] >> 2) | (regs[3] << 1) | (regs[4] << 4) | (regs[5] << 7);
        g_sk_s2_packed_k[3 * threadIdx.x + 2] = (regs[5] >> 1) | (regs[6] << 2) | (regs[7] << 5);
#elif ETA == 4
        for (size_t i = threadIdx.x; i < DILITHIUM_N / 2; i += 32) {
            regs[0] = ETA - s_tmp[2 * i + 0];
            regs[1] = ETA - s_tmp[2 * i + 1];
            g_sk_s2_packed_k[i] = regs[0] | (regs[1] << 4);
        }
#endif
        __syncwarp();

        int32_t *g_t1_k = g_t1 + blockIdx.x * keypair_mem_pool_pitch / sizeof(int32_t) + k * DILITHIUM_N;
        for (size_t i = 0; i < 8; ++i) {
            regs[i] = g_t1_k[8 * threadIdx.x + i];
            regs[i] = reduce32(regs[i]);
        }
        invntt_inner(regs, s_tmp2);

        for (size_t i = 0; i < 8; ++i) {
            // add s2 to t1
            regs[i] += s_tmp[i * 32 + threadIdx.x];
            regs[i] = caddq(regs[i]);
            s_tmp[i * 32 + threadIdx.x] = power2round(&s_tmp2[i * 32 + threadIdx.x], regs[i]);
            // after that, s_tmp stores t1, s_tmp2 stores t0
        }
        __syncwarp();

        // pack t1 into g_pk_t1_packed
        uint8_t *g_sk_t1_packed_k = g_pk_t1_packed + blockIdx.x * keypair_mem_pool_pitch + k * POLYT1_PACKEDBYTES;
        for (size_t i = threadIdx.x; i < DILITHIUM_N / 4; i += 32) {
            g_sk_t1_packed_k[5 * i + 0] = (s_tmp[4 * i + 0] >> 0);
            g_sk_t1_packed_k[5 * i + 1] = (s_tmp[4 * i + 0] >> 8) | (s_tmp[4 * i + 1] << 2);
            g_sk_t1_packed_k[5 * i + 2] = (s_tmp[4 * i + 1] >> 6) | (s_tmp[4 * i + 2] << 4);
            g_sk_t1_packed_k[5 * i + 3] = (s_tmp[4 * i + 2] >> 4) | (s_tmp[4 * i + 3] << 6);
            g_sk_t1_packed_k[5 * i + 4] = (s_tmp[4 * i + 3] >> 2);
        }
        __syncwarp();

        // pack t0 into g_sk_t0_packed
        uint8_t *g_sk_t0_packed_k = g_sk_t0_packed + blockIdx.x * keypair_mem_pool_pitch + k * POLYT0_PACKEDBYTES;
        for (size_t i = 0; i < 8; ++i)
            regs[i] = (1 << (DILITHIUM_D - 1)) - s_tmp2[8 * threadIdx.x + i];
        g_sk_t0_packed_k[13 * threadIdx.x + 0] = regs[0];
        g_sk_t0_packed_k[13 * threadIdx.x + 1] = regs[0] >> 8;
        g_sk_t0_packed_k[13 * threadIdx.x + 1] |= regs[1] << 5;
        g_sk_t0_packed_k[13 * threadIdx.x + 2] = regs[1] >> 3;
        g_sk_t0_packed_k[13 * threadIdx.x + 3] = regs[1] >> 11;
        g_sk_t0_packed_k[13 * threadIdx.x + 3] |= regs[2] << 2;
        g_sk_t0_packed_k[13 * threadIdx.x + 4] = regs[2] >> 6;
        g_sk_t0_packed_k[13 * threadIdx.x + 4] |= regs[3] << 7;
        g_sk_t0_packed_k[13 * threadIdx.x + 5] = regs[3] >> 1;
        g_sk_t0_packed_k[13 * threadIdx.x + 6] = regs[3] >> 9;
        g_sk_t0_packed_k[13 * threadIdx.x + 6] |= regs[4] << 4;
        g_sk_t0_packed_k[13 * threadIdx.x + 7] = regs[4] >> 4;
        g_sk_t0_packed_k[13 * threadIdx.x + 8] = regs[4] >> 12;
        g_sk_t0_packed_k[13 * threadIdx.x + 8] |= regs[5] << 1;
        g_sk_t0_packed_k[13 * threadIdx.x + 9] = regs[5] >> 7;
        g_sk_t0_packed_k[13 * threadIdx.x + 9] |= regs[6] << 6;
        g_sk_t0_packed_k[13 * threadIdx.x + 10] = regs[6] >> 2;
        g_sk_t0_packed_k[13 * threadIdx.x + 11] = regs[6] >> 10;
        g_sk_t0_packed_k[13 * threadIdx.x + 11] |= regs[7] << 3;
        g_sk_t0_packed_k[13 * threadIdx.x + 12] = regs[7] >> 5;
        __syncwarp();
    }

    // tr = H(rho, t1)
    // reuse s_buf_gens_out
    shake<SHAKE256_RATE, 0x1f>(s_buf_gens_out, 1, g_pk_rho + blockIdx.x * keypair_mem_pool_pitch, CRYPTO_PUBLICKEYBYTES);
    __syncwarp();
    // write tr to g_sk_tr
    for (unsigned i = threadIdx.x; i < TRBYTES; i += 32)
        g_sk_tr[blockIdx.x * keypair_mem_pool_pitch + i] = s_buf_gens_out[i];
}
