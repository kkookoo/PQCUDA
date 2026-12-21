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

#include "api.cuh"
#include "../../../common/randombytes/pqcuda_random.h"
#include <cstring>
#include <memory>
#include <new>

#include "fips202/fips202.cuh"
#include "keypair.cuh"
#include "params.h"
#include "sign.cuh"
#include "util.cuh"
#include "verify.cuh"

namespace {
// The pools may be slices assigned to different streams. Clear only our
// rows, after the final copy on the same stream, including on early returns.
struct PoolWipe {
    uint8_t *data;
    size_t pitch, rows;
    cudaStream_t stream;
    ~PoolWipe() { cudaMemsetAsync(data, 0, pitch * rows, stream); }
};

bool upload_random(uint8_t *dst, size_t pitch, size_t rows, cudaStream_t stream) {
    if (!rows || rows > 65536) return false;
    const size_t bytes = RNDBYTES * rows;
    std::unique_ptr<uint8_t[]> buf(new(std::nothrow) uint8_t[bytes]);
    if (!buf) return false;
    bool ok = pqcuda_random_bytes(buf.get(), bytes) &&
        cudaMemcpy2DAsync(dst, pitch, buf.get(), RNDBYTES, RNDBYTES, rows,
                          cudaMemcpyHostToDevice, stream) == cudaSuccess &&
        cudaStreamSynchronize(stream) == cudaSuccess;
    volatile uint8_t *wipe = buf.get();
    for (size_t i = 0; i < bytes; ++i) wipe[i] = 0;
    return ok;
}

bool upload_messages(uint8_t *dst, size_t pitch, const uint8_t *m, size_t stride,
                     size_t length, size_t rows, MldsaOptions opts, cudaStream_t stream) {
    const size_t prefix = opts.prefix();
    if (prefix) {
        std::unique_ptr<uint8_t[]> headers(new(std::nothrow) uint8_t[prefix * rows]);
        if (!headers) return false;
        for (size_t i = 0; i < rows; ++i) {
            auto h = headers.get() + prefix * i;
            h[0] = 0;
            h[1] = static_cast<uint8_t>(opts.length);
            if (opts.length) memcpy(h + 2, opts.context, opts.length);
        }
        if (cudaMemcpy2DAsync(dst, pitch, headers.get(), prefix, prefix, rows,
                              cudaMemcpyHostToDevice, stream) != cudaSuccess ||
            cudaStreamSynchronize(stream) != cudaSuccess) return false;
    }
    return length == prefix || cudaMemcpy2DAsync(dst + prefix, pitch, m, stride,
        length - prefix, rows, cudaMemcpyHostToDevice, stream) == cudaSuccess;
}


int selected_kernel_variants[DILITHIUM_TUNE_STAGE_COUNT] = {
        1, // notmp_shake_new_kernel
        1, // polyvec_matrix_expand_opt_kernel
        2, // unpack_fuse_ntt_radix2_opt_kernel
        1, // compute_y_opt_kernel
        1, // compute_w_128t_kernel
        0, // compute_cp_kernel
        1  // rej_loop_128t_kernel
};

const int kernel_variant_counts[DILITHIUM_TUNE_STAGE_COUNT] = {2, 2, 3, 2, 2, 2, 2};

const char *const tuning_stage_names[DILITHIUM_TUNE_STAGE_COUNT] = {
        "shake", "matrix_expand", "unpack_ntt", "compute_y",
        "compute_w", "compute_cp", "rejection_loop"
};

int measured_tuning_stage = -1;
float measured_tuning_ms = 0.0f;
cudaEvent_t tuning_start_event = nullptr;
cudaEvent_t tuning_stop_event = nullptr;

bool valid_tuning_stage(int stage)
{
    return stage >= 0 && stage < DILITHIUM_TUNE_STAGE_COUNT;
}

void tuning_start(int stage, cudaStream_t stream)
{
    if (stage == measured_tuning_stage)
        cudaEventRecord(tuning_start_event, stream);
}

void tuning_stop(int stage, cudaStream_t stream)
{
    if (stage != measured_tuning_stage) return;
    cudaEventRecord(tuning_stop_event, stream);
    cudaEventSynchronize(tuning_stop_event);
    float milliseconds = 0.0f;
    cudaEventElapsedTime(&milliseconds, tuning_start_event, tuning_stop_event);
    measured_tuning_ms += milliseconds;
}

} // namespace

int crypto_sign_set_kernel_variant(int stage, int variant)
{
    if (!valid_tuning_stage(stage) || variant < 0 ||
        variant >= kernel_variant_counts[stage]) return -1;
    selected_kernel_variants[stage] = variant;
    return 0;
}

int crypto_sign_get_kernel_variant(int stage)
{
    return valid_tuning_stage(stage) ? selected_kernel_variants[stage] : -1;
}

int crypto_sign_kernel_variant_count(int stage)
{
    return valid_tuning_stage(stage) ? kernel_variant_counts[stage] : 0;
}

const char *crypto_sign_tuning_stage_name(int stage)
{
    return valid_tuning_stage(stage) ? tuning_stage_names[stage] : nullptr;
}

const char *crypto_sign_kernel_variant_name(int stage, int variant)
{
    if (!valid_tuning_stage(stage) || variant < 0 || variant >= kernel_variant_counts[stage]) return nullptr;
    switch (stage) {
    case DILITHIUM_TUNE_SHAKE:
        return variant == 0 ? "notmp_shake_kernel" : "notmp_shake_new_kernel";
    case DILITHIUM_TUNE_MATRIX_EXPAND:
        return variant == 0 ? "polyvec_matrix_expand_kernel" : "polyvec_matrix_expand_opt_kernel";
    case DILITHIUM_TUNE_UNPACK_NTT:
        if (variant == 0) return "unpack_fuse_ntt_kernel";
        return variant == 1 ? "unpack_fuse_ntt_radix2_kernel" : "unpack_fuse_ntt_radix2_opt_kernel";
    case DILITHIUM_TUNE_COMPUTE_Y:
        return variant == 0 ? "compute_y_kernel" : "compute_y_opt_kernel";
    case DILITHIUM_TUNE_COMPUTE_W:
        return variant == 0 ? "compute_w_32t_kernel" : "compute_w_128t_kernel";
    case DILITHIUM_TUNE_COMPUTE_CP:
        return variant == 0 ? "compute_cp_kernel" : "compute_cp_opt_kernel";
    case DILITHIUM_TUNE_REJECTION:
        return variant == 0 ? "rej_loop_32t_kernel" : "rej_loop_128t_kernel";
    default:
        return nullptr;
    }
}

int crypto_sign_tuning_begin(int stage)
{
    if (!valid_tuning_stage(stage) || measured_tuning_stage >= 0) return -1;
    if (cudaEventCreate(&tuning_start_event) != cudaSuccess) return -1;
    if (cudaEventCreate(&tuning_stop_event) != cudaSuccess)
    {
        cudaEventDestroy(tuning_start_event);
        tuning_start_event = nullptr;
        return -1;
    }
    measured_tuning_ms = 0.0f;
    measured_tuning_stage = stage;
    return 0;
}

float crypto_sign_tuning_end()
{
    const float result = measured_tuning_stage >= 0 ? measured_tuning_ms : -1.0f;
    measured_tuning_stage = -1;
    measured_tuning_ms = 0.0f;
    if (tuning_start_event) cudaEventDestroy(tuning_start_event);
    if (tuning_stop_event) cudaEventDestroy(tuning_stop_event);
    tuning_start_event = nullptr;
    tuning_stop_event = nullptr;
    return result;
}

int crypto_sign_keypair(uint8_t *pk, uint8_t *sk, uint8_t *d_keypair_mem_pool, size_t keypair_mem_pool_pitch, size_t batch_size, cudaStream_t stream)
{
    if (!pk || !sk || !d_keypair_mem_pool || !batch_size || batch_size > 65536) return -1;
    size_t byte_size = ALIGN_TO_256_BYTES(CRYPTO_PUBLICKEYBYTES) +// pk
                       ALIGN_TO_256_BYTES(CRYPTO_SECRETKEYBYTES); // sk

    // pk
    uint8_t *d_pk = d_keypair_mem_pool;
    uint8_t *d_pk_rho = d_pk + 0;
    uint8_t *d_pk_t1 = d_pk_rho + SEEDBYTES;

    // sk
    uint8_t *d_sk = d_keypair_mem_pool + ALIGN_TO_256_BYTES(CRYPTO_PUBLICKEYBYTES);
    uint8_t *d_sk_rho = d_sk + 0;
    uint8_t *d_sk_key = d_sk_rho + SEEDBYTES;
    uint8_t *d_sk_tr = d_sk_key + SEEDBYTES;
    uint8_t *d_sk_s1_packed = d_sk_tr + TRBYTES;
    uint8_t *d_sk_s2_packed = d_sk_s1_packed + DILITHIUM_L * POLYETA_PACKEDBYTES;
    uint8_t *d_sk_t0_packed = d_sk_s2_packed + DILITHIUM_K * POLYETA_PACKEDBYTES;

    // As
    if (keypair_mem_pool_pitch < byte_size + DILITHIUM_K * DILITHIUM_N * sizeof(int32_t)) return -1;
    PoolWipe wipe{d_keypair_mem_pool, keypair_mem_pool_pitch, batch_size, stream};
    auto *d_t1 = (int32_t *) (d_keypair_mem_pool + byte_size);
    if (cudaMemset2DAsync(d_t1, keypair_mem_pool_pitch, 0, DILITHIUM_K * DILITHIUM_N * sizeof(int32_t), batch_size, stream) != cudaSuccess) return -1;

    // Thread per Block = 32, Block per Grid = batch_size, 블록 수 만큼 처리 실행(키 생성)
    if (!upload_random(d_sk_rho, keypair_mem_pool_pitch, batch_size, stream)) return -1;
    gpu_keypair<<<batch_size, 32, 0, stream>>>(d_pk_rho, d_pk_t1, d_sk_rho, d_sk_key, d_sk_tr, d_sk_s1_packed, d_sk_s2_packed, d_sk_t0_packed, d_t1, keypair_mem_pool_pitch);

    if (cudaGetLastError() != cudaSuccess) return -1;
    if (cudaMemcpy2DAsync(pk, CRYPTO_PUBLICKEYBYTES, d_pk, keypair_mem_pool_pitch, CRYPTO_PUBLICKEYBYTES, batch_size, cudaMemcpyDeviceToHost, stream) != cudaSuccess) return -1;
    if (cudaMemcpy2DAsync(sk, CRYPTO_SECRETKEYBYTES, d_sk, keypair_mem_pool_pitch, CRYPTO_SECRETKEYBYTES, batch_size, cudaMemcpyDeviceToHost, stream) != cudaSuccess) return -1;

    return 0;
}

int crypto_sign_signature(uint8_t *sig, size_t sig_pitch, size_t *siglen,
                          const uint8_t *m, size_t m_pitch, size_t mlen,
                          const uint8_t *sk,
                          uint8_t *d_sign_mem_pool, size_t d_sign_mem_pool_pitch,
                          uint8_t *d_temp_mem_pool, size_t d_temp_mem_pool_pitch,
                          task_lut &lut, size_t exec_threshold, size_t batch_size, cudaStream_t stream, MldsaOptions options)
                          {
    if (options.length > 255 || (options.length && !options.context) ||
        (options.input == MldsaInput::mu && mlen != CRHBYTES) ||
        batch_size == 0 || batch_size > 65536 || mlen > SIZE_MAX - 65536 || !exec_threshold || exec_threshold > 8192) return -1;
    if (!sk || !sig || !siglen || sig_pitch < CRYPTO_BYTES || (!m && mlen) || m_pitch < mlen ||
        lut.sign_lut.size() != batch_size || !d_sign_mem_pool || !d_temp_mem_pool) return -1;
    mlen += options.prefix();


    uint8_t *d_sig = d_sign_mem_pool + 0;
    uint8_t *d_seed = d_sig;
    uint8_t *d_z_packed = d_seed + CTILDEBYTES;
    uint8_t *d_hint = d_z_packed + DILITHIUM_L * POLYZ_PACKEDBYTES;

    uint8_t *d_sk = d_sig + ALIGN_TO_256_BYTES(CRYPTO_BYTES);
    uint8_t *d_sk_rho = d_sk;
    uint8_t *d_sk_key = d_sk_rho + SEEDBYTES;
    uint8_t *d_sk_tr = d_sk_key + SEEDBYTES;
    uint8_t *d_sk_s1_packed = d_sk_tr + TRBYTES;
    uint8_t *d_sk_s2_packed = d_sk_s1_packed + DILITHIUM_L * POLYETA_PACKEDBYTES;
    uint8_t *d_sk_t0_packed = d_sk_s2_packed + DILITHIUM_K * POLYETA_PACKEDBYTES;

    uint8_t *d_rho = d_sk + ALIGN_TO_256_BYTES(CRYPTO_SECRETKEYBYTES);

    // tr || m
    uint8_t *d_tr = d_rho + ALIGN_TO_256_BYTES(SEEDBYTES);
    uint8_t *d_m = d_tr + TRBYTES;

    // key || rnd || mu || w1(packed)
    uint8_t *d_key = d_tr + ALIGN_TO_256_BYTES(TRBYTES + mlen);
    uint8_t *d_mu = d_key + SEEDBYTES + RNDBYTES;
    uint8_t *d_w1_packed = d_mu + CRHBYTES;

    uint8_t *d_rhoprime = d_key + ALIGN_TO_256_BYTES(SEEDBYTES + RNDBYTES + CRHBYTES + DILITHIUM_K * POLYW1_PACKEDBYTES);

    size_t byte_size = ALIGN_TO_256_BYTES(CRYPTO_BYTES) +                                           // sig
                       ALIGN_TO_256_BYTES(CRYPTO_SECRETKEYBYTES) +                                  // sk
                       ALIGN_TO_256_BYTES(SEEDBYTES) +                                              // d_rho
                       ALIGN_TO_256_BYTES(TRBYTES + mlen) +                                       // d_tr || d_m
                       ALIGN_TO_256_BYTES(SEEDBYTES + RNDBYTES + CRHBYTES + DILITHIUM_K * POLYW1_PACKEDBYTES) +
                       // d_key || rnd || d_mu || d_w1_packed
                       ALIGN_TO_256_BYTES(CRHBYTES);                                                // d_rhoprime

    const size_t sign_bytes = byte_size + (DILITHIUM_K * DILITHIUM_L + 3 * DILITHIUM_L +
        4 * DILITHIUM_K + 1) * DILITHIUM_N * sizeof(int32_t);
    const size_t temp_bytes = ALIGN_TO_256_BYTES(CRYPTO_BYTES) +
        ALIGN_TO_256_BYTES(CRHBYTES + DILITHIUM_K * POLYW1_PACKEDBYTES) +
        (2 * DILITHIUM_L + 2 * DILITHIUM_K + 1) * DILITHIUM_N * sizeof(int32_t);
    if (d_sign_mem_pool_pitch < sign_bytes || d_temp_mem_pool_pitch < temp_bytes) return -1;
    PoolWipe wipe_sign{d_sign_mem_pool, d_sign_mem_pool_pitch, batch_size, stream};
    PoolWipe wipe_temp{d_temp_mem_pool, d_temp_mem_pool_pitch, exec_threshold, stream};
    auto *d_mat = (int32_t *) (d_sign_mem_pool + byte_size);
    int32_t *d_s1 = d_mat + DILITHIUM_K * DILITHIUM_L * DILITHIUM_N;
    int32_t *d_y = d_s1 + DILITHIUM_L * DILITHIUM_N;
    int32_t *d_z = d_y + DILITHIUM_L * DILITHIUM_N;
    int32_t *d_t0 = d_z + DILITHIUM_L * DILITHIUM_N;
    int32_t *d_s2 = d_t0 + DILITHIUM_K * DILITHIUM_N;
    int32_t *d_w1 = d_s2 + DILITHIUM_K * DILITHIUM_N;
    int32_t *d_w0 = d_w1 + DILITHIUM_K * DILITHIUM_N;
    int32_t *d_cp = d_w0 + DILITHIUM_K * DILITHIUM_N;

//    CUDATimer timer_sign("sign");
//    timer_sign.start();

    if (!upload_messages(d_m, d_sign_mem_pool_pitch, m, m_pitch, mlen, batch_size, options, stream)) return -1;
    if (cudaMemcpy2DAsync(d_sk, d_sign_mem_pool_pitch, sk, CRYPTO_SECRETKEYBYTES, CRYPTO_SECRETKEYBYTES, batch_size, cudaMemcpyHostToDevice, stream) != cudaSuccess) return -1;

    if (cudaMemcpy2DAsync(d_rho, d_sign_mem_pool_pitch, d_sk_rho, d_sign_mem_pool_pitch, SEEDBYTES, batch_size, cudaMemcpyDeviceToDevice, stream) != cudaSuccess) return -1;
    if (cudaMemcpy2DAsync(d_tr, d_sign_mem_pool_pitch, d_sk_tr, d_sign_mem_pool_pitch, TRBYTES, batch_size, cudaMemcpyDeviceToDevice, stream) != cudaSuccess) return -1;
    if (cudaMemcpy2DAsync(d_key, d_sign_mem_pool_pitch, d_sk_key, d_sign_mem_pool_pitch, SEEDBYTES, batch_size, cudaMemcpyDeviceToDevice, stream) != cudaSuccess) return -1;

//    CUDATimer timer_rej_loop("rej_loop");
//    timer_rej_loop.start();

    /* Compute CRH(tr, msg) */
    //    CUDATimer timer_shake_kernel("shake_kernel");
    //    for (size_t i = 0; i < 1000; i++) {
    //        timer_shake_kernel.start();
    //        notmp_shake_kernel<SHAKE256_RATE><<<batch_size, dim3(32, 1), SHAKE256_RATE, stream>>>(
    //                d_mu, d_sign_mem_pool_pitch, CRHBYTES, d_tr, d_sign_mem_pool_pitch, TRBYTES + mlen, batch_size);
    tuning_start(DILITHIUM_TUNE_SHAKE, stream);
    if (options.input == MldsaInput::mu) {
        if (cudaMemcpy2DAsync(d_mu, d_sign_mem_pool_pitch, d_m, d_sign_mem_pool_pitch,
                              CRHBYTES, batch_size, cudaMemcpyDeviceToDevice, stream) != cudaSuccess) return -1;
    } else if (selected_kernel_variants[DILITHIUM_TUNE_SHAKE] == 0)
    {
        notmp_shake_kernel<SHAKE256_RATE><<<batch_size, dim3(32, 1), SHAKE256_RATE, stream>>>(d_mu, d_sign_mem_pool_pitch, CRHBYTES, d_tr, d_sign_mem_pool_pitch, TRBYTES + mlen, batch_size);
    } else {
        notmp_shake_new_kernel<SHAKE256_RATE, 0x1f><<<(batch_size + 3) / 4, dim3(32, 4), SHAKE256_RATE, stream>>>(d_mu, d_sign_mem_pool_pitch, CRHBYTES, d_tr, d_sign_mem_pool_pitch, TRBYTES + mlen, batch_size);
    }
    tuning_stop(DILITHIUM_TUNE_SHAKE, stream);
    //        cudaStreamSynchronize(stream);
    //        timer_shake_kernel.stop();
    //    }

    uint8_t *rnd = d_key + SEEDBYTES;
    if (options.deterministic) {
        if (cudaMemset2DAsync(rnd, d_sign_mem_pool_pitch, 0, RNDBYTES, batch_size, stream) != cudaSuccess) return -1;
    } else if (!upload_random(rnd, d_sign_mem_pool_pitch, batch_size, stream)) return -1;

    tuning_start(DILITHIUM_TUNE_SHAKE, stream);
    if (selected_kernel_variants[DILITHIUM_TUNE_SHAKE] == 0)
    {
        notmp_shake_kernel<SHAKE256_RATE><<<batch_size, dim3(32, 1), SHAKE256_RATE, stream>>>(d_rhoprime, d_sign_mem_pool_pitch, CRHBYTES, d_key, d_sign_mem_pool_pitch, SEEDBYTES + RNDBYTES + CRHBYTES, batch_size);
    } else {
        notmp_shake_new_kernel<SHAKE256_RATE, 0x1f><<<(batch_size + 3) / 4, dim3(32, 4), SHAKE256_RATE, stream>>>(d_rhoprime, d_sign_mem_pool_pitch, CRHBYTES, d_key, d_sign_mem_pool_pitch, SEEDBYTES + RNDBYTES + CRHBYTES, batch_size);
    }
    tuning_stop(DILITHIUM_TUNE_SHAKE, stream);


    //    CUDATimer timer_mat_expand("mat_expand");
    //    timer_mat_expand.start();
    /* Expand matrix and transform vectors */
    //    polyvec_matrix_expand_kernel<<<batch_size, 32, 0, stream>>>(d_mat, d_rho, d_sign_mem_pool_pitch);
    tuning_start(DILITHIUM_TUNE_MATRIX_EXPAND, stream);
    if (selected_kernel_variants[DILITHIUM_TUNE_MATRIX_EXPAND] == 0)
    {
        polyvec_matrix_expand_kernel<<<batch_size, 32, 0, stream>>>(d_mat, d_rho, d_sign_mem_pool_pitch);
    } else
    {
        polyvec_matrix_expand_opt_kernel<<<(batch_size + 3) / 4, dim3(32, 4), 0, stream>>>(d_mat, d_rho, d_sign_mem_pool_pitch, batch_size);
    }
    tuning_stop(DILITHIUM_TUNE_MATRIX_EXPAND, stream);
    //    timer_mat_expand.stop();

    //    CUDATimer timer_ntt("ntt");
    //    timer_ntt.start();
    //    //    ntt_radix8_kernel<DILITHIUM_L><<<batch_size, 32, 0, stream>>>(d_s1, d_sign_mem_pool_pitch);
    //    ntt_radix2_kernel<DILITHIUM_L><<<batch_size, 128, 0, stream>>>(d_s1, d_sign_mem_pool_pitch);
    //    timer_ntt.stop();

    //    CUDATimer timer_unpack("unpack_fuse_ntt");

    //    timer_unpack.start();
    //    unpack_fuse_ntt_kernel<DILITHIUM_L, POLYETA_PACKEDBYTES><<<batch_size, 32, 0, stream>>>(d_s1, d_sk_s1_packed, d_sign_mem_pool_pitch);
    //    unpack_fuse_ntt_kernel<DILITHIUM_K, POLYETA_PACKEDBYTES><<<batch_size, 32, 0, stream>>>(d_s2, d_sk_s2_packed, d_sign_mem_pool_pitch);
    //    unpack_fuse_ntt_kernel<DILITHIUM_K, POLYT0_PACKEDBYTES><<<batch_size, 32, 0, stream>>>(d_t0, d_sk_t0_packed, d_sign_mem_pool_pitch);

    //    unpack_fuse_ntt_radix2_kernel<<<batch_size, 128, 0, stream>>>(
    //            d_s1, d_s2, d_t0,
    //            d_sk_s1_packed, d_sk_s2_packed, d_sk_t0_packed,
    //            d_sign_mem_pool_pitch);

    tuning_start(DILITHIUM_TUNE_UNPACK_NTT, stream);
    if (selected_kernel_variants[DILITHIUM_TUNE_UNPACK_NTT] == 0)
    {
        unpack_fuse_ntt_kernel<DILITHIUM_L, POLYETA_PACKEDBYTES><<<batch_size, 32, 0, stream>>>(d_s1, d_sk_s1_packed, d_sign_mem_pool_pitch);
        unpack_fuse_ntt_kernel<DILITHIUM_K, POLYETA_PACKEDBYTES><<<batch_size, 32, 0, stream>>>(d_s2, d_sk_s2_packed, d_sign_mem_pool_pitch);
        unpack_fuse_ntt_kernel<DILITHIUM_K, POLYT0_PACKEDBYTES><<<batch_size, 32, 0, stream>>>(d_t0, d_sk_t0_packed, d_sign_mem_pool_pitch);
    } else if (selected_kernel_variants[DILITHIUM_TUNE_UNPACK_NTT] == 1)
    {
        unpack_fuse_ntt_radix2_kernel<<<batch_size, 128, 0, stream>>>(d_s1, d_s2, d_t0, d_sk_s1_packed, d_sk_s2_packed, d_sk_t0_packed, d_sign_mem_pool_pitch);
    } else
    {
        unpack_fuse_ntt_radix2_opt_kernel<<<batch_size, 128, 0, stream>>>(d_s1, d_s2, d_t0, d_sk_s1_packed, d_sk_s2_packed, d_sk_t0_packed, d_sign_mem_pool_pitch);
    }
    tuning_stop(DILITHIUM_TUNE_UNPACK_NTT, stream);
    //    cudaStreamSynchronize(stream);
    //    timer_unpack.stop();

    // temp pool

    uint8_t *d_temp_sig = d_temp_mem_pool + 0;
    uint8_t *d_temp_seed = d_temp_sig;
    uint8_t *d_temp_z_packed = d_temp_seed + CTILDEBYTES;
    uint8_t *d_temp_hint = d_temp_z_packed + DILITHIUM_L * POLYZ_PACKEDBYTES;

    uint8_t *d_temp_mu = d_temp_sig + ALIGN_TO_256_BYTES(CRYPTO_BYTES);
    uint8_t *d_temp_w1_packed = d_temp_mu + CRHBYTES;

    byte_size = ALIGN_TO_256_BYTES(CRYPTO_BYTES) +                              // sig
                ALIGN_TO_256_BYTES(CRHBYTES + DILITHIUM_K * POLYW1_PACKEDBYTES);// d_mu || d_w1_packed

    auto *d_temp_y = (int32_t *) (d_temp_mem_pool + byte_size);
    int32_t *d_temp_z = d_temp_y + DILITHIUM_L * DILITHIUM_N;
    int32_t *d_temp_w0 = d_temp_z + DILITHIUM_L * DILITHIUM_N;
    int32_t *d_temp_w1 = d_temp_w0 + DILITHIUM_K * DILITHIUM_N;
    int32_t *d_temp_cp = d_temp_w1 + DILITHIUM_K * DILITHIUM_N;

    //    CUDATimer timer_cp("compute_cp");
    //    CUDATimer timer_w("compute_w");
    //        CUDATimer timer_y("compute_y");
    //    CUDATimer timer_rej_loop("timer_rej_loop");

    for (auto &i: lut.sign_lut)
    {
        i.done_flag = 0;
        i.nonce = 0;
    }

// ExpandMask uses a 16-bit nonce. Never wrap, including speculative
// candidates. A full queue is processed in ascending nonce order.
rej:

    // repeatedly use sign_lut to fill exec_lut
    size_t exec_idx = 0;
    for (size_t sign_idx = 0; sign_idx < batch_size; sign_idx++)
    {
        if (lut.sign_lut[sign_idx].done_flag == 0)
        {
            if (lut.sign_lut[sign_idx].nonce >= 65536 / DILITHIUM_L) return -1;
            lut.h_exec_lut[exec_idx++] = (sign_idx << 16) | (lut.sign_lut[sign_idx].nonce++);
            if (exec_idx == exec_threshold)
            {
                // exec_lut is full
                break;
            }
        }
    }

    if (exec_idx == exec_threshold)
    {
        // exec_lut is full
        if (cudaMemcpyAsync(lut.d_exec_lut, lut.h_exec_lut, sizeof(uint32_t) * exec_threshold, cudaMemcpyHostToDevice, stream) != cudaSuccess) return -1;
        if (cudaMemsetAsync(lut.d_done_lut, 0, sizeof(uint8_t) * exec_threshold, stream) != cudaSuccess) return -1;

        //        timer_y.start();
        //        compute_y_kernel<<<exec_threshold, 32, 0, stream>>>(
        //                d_y,
        //                d_rhoprime,
        //                lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch);

//        CUDATimer timer_y("compute_y");
//        timer_y.start();
        tuning_start(DILITHIUM_TUNE_COMPUTE_Y, stream);
        if (selected_kernel_variants[DILITHIUM_TUNE_COMPUTE_Y] == 0)
        {
            compute_y_kernel<<<exec_threshold, 32, 0, stream>>>(d_y, d_rhoprime, lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch);
        } else
        {
            compute_y_opt_kernel<<<(exec_threshold + 3) / 4, dim3(32, 4), 0, stream>>>(d_y, d_rhoprime, lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch, exec_threshold);
        }
        tuning_stop(DILITHIUM_TUNE_COMPUTE_Y, stream);
//        cudaStreamSynchronize(stream);
//        timer_y.stop();

        //        cudaStreamSynchronize(stream);
        //        timer_y.stop();

        //        timer_w.start();
        //                compute_w_32t_kernel<<<exec_threshold, 32, 0, stream>>>(
        //                        d_z, d_w0, d_w1, d_w1_packed,
        //                        d_y, d_mat,
        //                        d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch);

//        CUDATimer timer_w("compute_w");
//        timer_w.start();
        tuning_start(DILITHIUM_TUNE_COMPUTE_W, stream);
        if (selected_kernel_variants[DILITHIUM_TUNE_COMPUTE_W] == 0)
        {
            compute_w_32t_kernel<<<exec_threshold, 32, 0, stream>>>(d_z, d_w0, d_w1, d_w1_packed, d_y, d_mat, lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch);
        } else
        {
            compute_w_128t_kernel<<<exec_threshold, 128, 0, stream>>>(d_w0, d_w1, d_w1_packed, d_y, d_mat, lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch);
        }
        tuning_stop(DILITHIUM_TUNE_COMPUTE_W, stream);
//        cudaStreamSynchronize(stream);
//        timer_w.stop();

//        CUDATimer timer_cp("compute_cp");
//        timer_cp.start();
        tuning_start(DILITHIUM_TUNE_COMPUTE_CP, stream);
        if (selected_kernel_variants[DILITHIUM_TUNE_COMPUTE_CP] == 0)
        {
            compute_cp_kernel<<<exec_threshold, 32, 0, stream>>>(d_cp, d_mu, d_seed, d_mu, lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch);
        } else
        {
            compute_cp_opt_kernel<<<(exec_threshold + 3) / 4, dim3(32, 4), 0, stream>>>(d_cp, d_mu, d_seed, d_mu, lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch, exec_threshold);
        }
        tuning_stop(DILITHIUM_TUNE_COMPUTE_CP, stream);
//        cudaStreamSynchronize(stream);
//        timer_cp.stop();

        //        compute_cp_opt_kernel<<<(exec_threshold + 3) / 4, dim3(32, 4), 0, stream>>>(
        //                d_cp, d_mu,
        //                d_seed,
        //                d_mu,
        //                lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch, exec_threshold);


        //        rej_loop_32t_kernel<<<exec_threshold, 32, 0, stream>>>(
        //                d_y, d_z, d_w0, d_w1, d_cp,
        //                d_z_packed, d_hint,
        //                d_done_lut,
        //                d_s1, d_s2, d_t0,
        //                d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch);

//        CUDATimer timer_rej("rej");
//        timer_rej.start();
        tuning_start(DILITHIUM_TUNE_REJECTION, stream);
        if (selected_kernel_variants[DILITHIUM_TUNE_REJECTION] == 0)
        {
            rej_loop_32t_kernel<<<exec_threshold, 32, 0, stream>>>(d_y, d_z, d_w0, d_w1, d_cp, d_z_packed, d_hint, lut.d_done_lut, d_s1, d_s2, d_t0, lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch);
        } else
        {
            rej_loop_128t_kernel<<<exec_threshold, 128, 0, stream>>>(d_y, d_z, d_w0, d_w1, d_cp, d_z_packed, d_hint, lut.d_done_lut, d_s1, d_s2, d_t0, lut.d_exec_lut, d_sign_mem_pool_pitch, d_sign_mem_pool_pitch);
        }
        tuning_stop(DILITHIUM_TUNE_REJECTION, stream);
//        cudaStreamSynchronize(stream);
//        timer_rej.stop();

        if (cudaMemcpyAsync(lut.h_done_lut, lut.d_done_lut, sizeof(uint8_t) * exec_threshold, cudaMemcpyDeviceToHost, stream) != cudaSuccess) return -1;
        if (cudaStreamSynchronize(stream) != cudaSuccess) return -1;

        // update sign_lut
        for (size_t i = 0; i < exec_threshold; i++)
        {
            if (lut.h_done_lut[i])
            {
                // copy result to sign_lut
                size_t sign_idx = lut.h_exec_lut[i] >> 16;
                lut.sign_lut[sign_idx].done_flag = 1;
            }
        }
    } else
    {
        // exec_lut is not full, need to predict nonce to fulfill it
        do {
            for (size_t sign_idx = 0; sign_idx < batch_size; sign_idx++)
            {
                if (lut.sign_lut[sign_idx].done_flag == 0)
                {
                    if (lut.sign_lut[sign_idx].nonce >= 65536 / DILITHIUM_L) return -1;
                    lut.h_exec_lut[exec_idx++] = (sign_idx << 16) | (lut.sign_lut[sign_idx].nonce++);
                    if (exec_idx == exec_threshold)
                    {
                        // exec_lut is full
                        break;
                    }
                }
            }
        } while (exec_idx < exec_threshold);

        if (cudaMemset2DAsync(d_temp_hint, d_temp_mem_pool_pitch, 0, POLYVECH_PACKEDBYTES, exec_threshold, stream) != cudaSuccess) return -1;
        if (cudaMemcpyAsync(lut.d_exec_lut, lut.h_exec_lut, sizeof(uint32_t) * exec_threshold, cudaMemcpyHostToDevice, stream) != cudaSuccess) return -1;
        if (cudaMemsetAsync(lut.d_done_lut, 0, sizeof(uint8_t) * exec_threshold, stream) != cudaSuccess) return -1;

        //        compute_y_kernel<<<exec_threshold, 32, 0, stream>>>(
        //                d_temp_y,
        //                d_rhoprime,
        //                lut.d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch);

        tuning_start(DILITHIUM_TUNE_COMPUTE_Y, stream);
        if (selected_kernel_variants[DILITHIUM_TUNE_COMPUTE_Y] == 0)
        {
            compute_y_kernel<<<exec_threshold, 32, 0, stream>>>(d_temp_y, d_rhoprime, lut.d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch);
        } else
        {
            compute_y_opt_kernel<<<(exec_threshold + 3) / 4, dim3(32, 4), 0, stream>>>(d_temp_y, d_rhoprime, lut.d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch, exec_threshold);
        }
        tuning_stop(DILITHIUM_TUNE_COMPUTE_Y, stream);

        //        compute_w_32t_kernel<<<exec_threshold, 32, 0, stream>>>(
        //                d_temp_z, d_temp_w0, d_temp_w1, d_temp_w1_packed,
        //                d_temp_y, d_mat,
        //                d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch);

        tuning_start(DILITHIUM_TUNE_COMPUTE_W, stream);
        if (selected_kernel_variants[DILITHIUM_TUNE_COMPUTE_W] == 0)
        {
            compute_w_32t_kernel<<<exec_threshold, 32, 0, stream>>>(d_temp_z, d_temp_w0, d_temp_w1, d_temp_w1_packed, d_temp_y, d_mat, lut.d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch);
        } else
        {
            compute_w_128t_kernel<<<exec_threshold, 128, 0, stream>>>(d_temp_w0, d_temp_w1, d_temp_w1_packed, d_temp_y, d_mat, lut.d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch);
        }
        tuning_stop(DILITHIUM_TUNE_COMPUTE_W, stream);

        tuning_start(DILITHIUM_TUNE_COMPUTE_CP, stream);
        if (selected_kernel_variants[DILITHIUM_TUNE_COMPUTE_CP] == 0)
        {
            compute_cp_kernel<<<exec_threshold, 32, 0, stream>>>(d_temp_cp, d_temp_mu, d_temp_seed, d_mu, lut.d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch);
        } else
        {
            compute_cp_opt_kernel<<<(exec_threshold + 3) / 4, dim3(32, 4), 0, stream>>>(d_temp_cp, d_temp_mu, d_temp_seed, d_mu, lut.d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch, exec_threshold);
        }
        tuning_stop(DILITHIUM_TUNE_COMPUTE_CP, stream);

        //        rej_loop_32t_kernel<<<exec_threshold, 32, 0, stream>>>(
        //                d_temp_y, d_temp_z, d_temp_w0, d_temp_w1, d_temp_cp,
        //                d_temp_z_packed, d_temp_hint,
        //                d_done_lut,
        //                d_s1, d_s2, d_t0,
        //                d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch);

        tuning_start(DILITHIUM_TUNE_REJECTION, stream);
        if (selected_kernel_variants[DILITHIUM_TUNE_REJECTION] == 0)
        {
            rej_loop_32t_kernel<<<exec_threshold, 32, 0, stream>>>(d_temp_y, d_temp_z, d_temp_w0, d_temp_w1, d_temp_cp, d_temp_z_packed, d_temp_hint, lut.d_done_lut, d_s1, d_s2, d_t0, lut.d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch);
        } else
        {
            rej_loop_128t_kernel<<<exec_threshold, 128, 0, stream>>>(d_temp_y, d_temp_z, d_temp_w0, d_temp_w1, d_temp_cp, d_temp_z_packed, d_temp_hint, lut.d_done_lut, d_s1, d_s2, d_t0, lut.d_exec_lut, d_sign_mem_pool_pitch, d_temp_mem_pool_pitch);
        }
        tuning_stop(DILITHIUM_TUNE_REJECTION, stream);

        if (cudaMemcpyAsync(lut.h_done_lut, lut.d_done_lut, sizeof(uint8_t) * exec_threshold, cudaMemcpyDeviceToHost, stream) != cudaSuccess) return -1;

        if (cudaStreamSynchronize(stream) != cudaSuccess) return -1;

        // copy done signatures to output buffer
        size_t copy_count = 0;
        for (exec_idx = 0; exec_idx < exec_threshold; exec_idx++)
        {
            if (lut.h_done_lut[exec_idx])
            {
                // check if this signature has a smaller correct nonce this round
                size_t sign_idx = lut.h_exec_lut[exec_idx] >> 16;
                if (copy_count == 0)
                {
                    // copy this signature
                    lut.h_copy_lut[copy_count].exec_idx = exec_idx;
                    lut.h_copy_lut[copy_count++].sign_idx = sign_idx;
                    continue;
                } else
                {
                    size_t loop = copy_count;
                    for (size_t i = 0; i < loop; i++)
                    {
                        if (lut.h_copy_lut[i].sign_idx == sign_idx)
                        {
                            break;
                        }
                        if (i == loop - 1)
                        {
                            // copy this signature
                            lut.h_copy_lut[copy_count].exec_idx = exec_idx;
                            lut.h_copy_lut[copy_count++].sign_idx = sign_idx;
                        }
                    }
                }
            }
        }

        if (copy_count == 0)
        {
            // no signature is done this round
            goto rej;
        }

        if (cudaMemcpyAsync(lut.d_copy_lut, lut.h_copy_lut, sizeof(copy_lut_element) * copy_count, cudaMemcpyHostToDevice, stream) != cudaSuccess) return -1;

        // launch copy kernel
        sig_copy_kernel<<<copy_count, 96, 0, stream>>>(d_sig, d_sign_mem_pool_pitch, d_temp_sig, d_temp_mem_pool_pitch, lut.d_copy_lut);

        // update sign_lut
        for (size_t copy_idx = 0; copy_idx < copy_count; copy_idx++)
        {
            lut.sign_lut[lut.h_copy_lut[copy_idx].sign_idx].done_flag = 1;
        }
    }

//    cudaStreamSynchronize(stream);
//    timer_rej_loop.stop();

    // check if all done
    for (auto &e: lut.sign_lut)
    {
        if (e.done_flag == 0)
        {
            goto rej;
        }
    }

    if (cudaGetLastError() != cudaSuccess) return -1;
    if (cudaMemcpy2DAsync(sig, sig_pitch, d_sig, d_sign_mem_pool_pitch, CRYPTO_BYTES, batch_size, cudaMemcpyDeviceToHost, stream) != cudaSuccess) return -1;

    *siglen = CRYPTO_BYTES;

//    cudaStreamSynchronize(stream);
//    timer_sign.stop();

    return 0;
}

void crypto_sign_verify(int *ret, const uint8_t *sig, size_t sig_pitch, size_t siglen, const uint8_t *m, size_t m_pitch, size_t mlen, const uint8_t *pk, uint8_t *d_verify_mem_pool, size_t verify_mem_pool_pitch, size_t batch_size, cudaStream_t stream, MldsaOptions options)
{

    if (!ret) return;
    for (size_t i = 0; i < batch_size; ++i) ret[i] = -1;
    if (!sig || sig_pitch < CRYPTO_BYTES || !pk || !d_verify_mem_pool ||
        (mlen && !m) || m_pitch < mlen) return;
    if (options.length > 255 || (options.length && !options.context) ||
        (options.input == MldsaInput::mu && mlen != CRHBYTES) ||
        batch_size == 0 || batch_size > 65536 || mlen > SIZE_MAX - 65536 || siglen != CRYPTO_BYTES)
    {
        return;
    }

    mlen += options.prefix();
    size_t byte_size = ALIGN_TO_256_BYTES(CRYPTO_BYTES) +                               // sig
                       ALIGN_TO_256_BYTES(CRYPTO_PUBLICKEYBYTES) +                      // pk (rho || t1(packed))
                       ALIGN_TO_256_BYTES(TRBYTES + mlen) +                           // muprime || m
                       ALIGN_TO_256_BYTES(CRHBYTES + DILITHIUM_K * POLYW1_PACKEDBYTES) +// mu || w1_prime_packed
                       ALIGN_TO_256_BYTES(CTILDEBYTES);                                   // c_tilde

    if (verify_mem_pool_pitch < byte_size + (DILITHIUM_K * DILITHIUM_L + DILITHIUM_L +
        3 * DILITHIUM_K + 1) * DILITHIUM_N * sizeof(int32_t) + sizeof(int)) return;
    PoolWipe wipe{d_verify_mem_pool, verify_mem_pool_pitch, batch_size, stream};
    uint8_t *d_sig = d_verify_mem_pool + 0;
    uint8_t *d_c = d_sig + 0;
    uint8_t *d_z_packed = d_c + CTILDEBYTES;
    uint8_t *d_h_packed = d_z_packed + DILITHIUM_L * POLYZ_PACKEDBYTES;

    uint8_t *d_pk = d_sig + ALIGN_TO_256_BYTES(CRYPTO_BYTES);
    uint8_t *d_rho = d_pk + 0;
    uint8_t *d_t1_packed = d_rho + SEEDBYTES;

    uint8_t *d_muprime = d_pk + ALIGN_TO_256_BYTES(CRYPTO_PUBLICKEYBYTES);
    uint8_t *d_m = d_muprime + TRBYTES;

    uint8_t *d_mu = d_muprime + ALIGN_TO_256_BYTES(TRBYTES + mlen);
    uint8_t *d_w1prime_packed = d_mu + CRHBYTES;

    uint8_t *d_ctilde = d_mu + ALIGN_TO_256_BYTES(CRHBYTES + DILITHIUM_K * POLYW1_PACKEDBYTES);

    auto *d_mat = (int32_t *) (d_verify_mem_pool + byte_size);
    int32_t *d_z = d_mat + DILITHIUM_K * DILITHIUM_L * DILITHIUM_N;
    int32_t *d_t1 = d_z + DILITHIUM_L * DILITHIUM_N;
    int32_t *d_w1prime = d_t1 + DILITHIUM_K * DILITHIUM_N;
    int32_t *d_h = d_w1prime + DILITHIUM_K * DILITHIUM_N;
    int32_t *d_cp = d_h + DILITHIUM_K * DILITHIUM_N;
    int *d_ret = d_cp + DILITHIUM_N;

    if (cudaMemset2DAsync(d_h, verify_mem_pool_pitch, 0, DILITHIUM_K * DILITHIUM_N * sizeof(int32_t), batch_size, stream) != cudaSuccess) return;
    if (cudaMemset2DAsync(d_ret, verify_mem_pool_pitch, -1, sizeof(int), batch_size, stream) != cudaSuccess) return;

    if (cudaMemcpy2DAsync(d_sig, verify_mem_pool_pitch, sig, sig_pitch, CRYPTO_BYTES, batch_size, cudaMemcpyHostToDevice, stream) != cudaSuccess) return;
    if (!upload_messages(d_m, verify_mem_pool_pitch, m, m_pitch, mlen, batch_size, options, stream)) {
        return;
    }
    if (cudaMemcpy2DAsync(d_pk, verify_mem_pool_pitch, pk, CRYPTO_PUBLICKEYBYTES, CRYPTO_PUBLICKEYBYTES, batch_size, cudaMemcpyHostToDevice, stream) != cudaSuccess) return;

    gpu_verify<<<batch_size, 32, 0, stream>>>(d_ret, d_c, d_z_packed, d_h_packed, d_rho, d_t1_packed, d_muprime, d_m, d_mu, d_w1prime_packed, d_ctilde, d_mat, d_z, d_t1, d_w1prime, d_h, d_cp, mlen, verify_mem_pool_pitch, options.input == MldsaInput::mu);

    if (cudaGetLastError() != cudaSuccess) return;
    if (cudaMemcpy2DAsync(ret, sizeof(int), d_ret, verify_mem_pool_pitch, sizeof(int), batch_size, cudaMemcpyDeviceToHost, stream) != cudaSuccess) return;
}
