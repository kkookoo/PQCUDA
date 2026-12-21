#include "pqcuda.h"
#include "benchmark_policy.h"
#include "mlkem_support.h"
using pqcuda_mlkem::SecretBytes;
using pqcuda_mlkem::SecretArray;
#include "pqcuda_random.h"

#include "indcpa.h"
#include "params.h"

#include <cuda_runtime.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cmath>
#include <cstring>
#include <vector>

#include "fips202_cpu/fips202.h"

int SELECTED_GPU = GPU_V100;

namespace {

void conditional_move(uint8_t *destination, const uint8_t *source,
                      size_t size, uint8_t condition) {
    const uint8_t mask = static_cast<uint8_t>(-condition);
    for (size_t i = 0; i < size; ++i)
        destination[i] ^= mask & (destination[i] ^ source[i]);
}

struct KyberGpuContext {
    poly_set4 set{};
    cudaStream_t stream{};
    bool initialized{true};
    std::array<std::pair<void *, size_t>, 32> allocations{};
    size_t allocation_count = 0;
    template<class T> bool allocate(T **pointer, size_t bytes) {
        if (!initialized || allocation_count == allocations.size() ||
            cudaMalloc(reinterpret_cast<void **>(pointer), bytes) != cudaSuccess) {
            initialized = false;
            return false;
        }
        allocations[allocation_count++] = {*pointer, bytes};
        return true;
    }

    explicit KyberGpuContext(size_t capacity) {
        if (cudaStreamCreate(&stream) != cudaSuccess) initialized = false;
        allocate(&set.a, sizeof(poly));
        allocate(&set.b, sizeof(poly));
        allocate(&set.c, sizeof(poly));
        allocate(&set.d, sizeof(poly));
        allocate(&set.av, sizeof(polyvec));
        allocate(&set.bv, sizeof(polyvec));
        allocate(&set.cv, sizeof(polyvec));
        allocate(&set.dv, sizeof(polyvec));
        allocate(&set.ev, sizeof(polyvec));
        allocate(&set.fv, sizeof(polyvec));
        allocate(&set.AV, sizeof(polyvec) * KYBER_K);
        allocate(&set.seed, KYBER_SYMBYTES * 2 * capacity);
        allocate(&set.large_buffer_a, LARGE_BUFFER_SZ * capacity);
        allocate(&set.large_buffer_b, LARGE_BUFFER_SZ * capacity);
    }

    bool finish() noexcept {
        bool ok = true;
        // Every allocation is owned immediately, including partial/error paths.
        if (stream && cudaStreamSynchronize(stream) != cudaSuccess) ok = false;
        for (size_t i = 0; i < allocation_count; ++i) {
            const auto allocation = allocations[i];
            if (cudaMemsetAsync(allocation.first, 0, allocation.second, stream) != cudaSuccess)
                ok = false;
        }
        if (cudaStreamSynchronize(stream) != cudaSuccess) ok = false;
        for (size_t i = 0; i < allocation_count; ++i)
            if (cudaFree(allocations[i].first) != cudaSuccess) ok = false;
        allocation_count = 0;
        if (stream && cudaStreamDestroy(stream) != cudaSuccess) ok = false;
        stream = nullptr;
        return ok;
    }
    ~KyberGpuContext() { if (allocation_count || stream) finish(); }

    bool valid() const { return initialized; }
};

bool valid_batch(size_t batch) {
    return batch > 0 && batch <= N_TESTS;
}

int cpa_keypair_batch(uint8_t *pk, uint8_t *sk, const uint8_t *d, size_t batch) {
    KyberGpuContext context(batch);
    uint8_t *d_pk = nullptr, *d_sk = nullptr, *d_random = nullptr;
    if (!context.valid() ||
        !context.allocate(&d_pk, batch * KYBER_PUBLICKEYBYTES) ||
        !context.allocate(&d_sk, batch * KYBER_INDCPA_SECRETKEYBYTES) ||
        !context.allocate(&d_random, batch * KYBER_SYMBYTES)) return -1;
    if (cudaMemcpyAsync(d_random, d, batch * KYBER_SYMBYTES,
                    cudaMemcpyHostToDevice, context.stream) != cudaSuccess) return -1;
    indcpa_keypair(static_cast<int>(batch), &context.set, d_pk, d_sk, d_random,
                   context.stream);
    if (indcpa_last_launch_error() != cudaSuccess) return -1;
    if (cudaMemcpyAsync(pk, d_pk, batch * KYBER_PUBLICKEYBYTES, cudaMemcpyDeviceToHost,
                    context.stream) != cudaSuccess) return -1;
    if (cudaMemcpyAsync(sk, d_sk, batch * KYBER_INDCPA_SECRETKEYBYTES,
                    cudaMemcpyDeviceToHost, context.stream) != cudaSuccess) return -1;
    const cudaError_t result = cudaStreamSynchronize(context.stream);
    const bool erased = context.finish();
    return result == cudaSuccess && erased ? 0 : -1;
}

int cpa_encrypt_batch(uint8_t *ct, const uint8_t *message, const uint8_t *pk,
                      const uint8_t *coins, size_t batch) {
    KyberGpuContext context(batch);
    uint8_t *d_ct = nullptr, *d_message = nullptr, *d_pk = nullptr,
            *d_coins = nullptr;
    if (!context.valid() || !context.allocate(&d_ct, batch * KYBER_CIPHERTEXTBYTES) ||
        !context.allocate(&d_message, batch * KYBER_SYMBYTES) ||
        !context.allocate(&d_pk, batch * KYBER_PUBLICKEYBYTES) ||
        !context.allocate(&d_coins, batch * KYBER_SYMBYTES)) return -1;
    if (cudaMemcpyAsync(d_message, message, batch * KYBER_SYMBYTES, cudaMemcpyHostToDevice,
                    context.stream) != cudaSuccess) return -1;
    if (cudaMemcpyAsync(d_pk, pk, batch * KYBER_PUBLICKEYBYTES, cudaMemcpyHostToDevice,
                    context.stream) != cudaSuccess) return -1;
    if (cudaMemcpyAsync(d_coins, coins, batch * KYBER_SYMBYTES, cudaMemcpyHostToDevice,
                    context.stream) != cudaSuccess) return -1;
    indcpa_enc(static_cast<int>(batch), &context.set, d_ct, d_message, d_pk,
               d_coins, context.stream);
    if (indcpa_last_launch_error() != cudaSuccess) return -1;
    if (cudaMemcpyAsync(ct, d_ct, batch * KYBER_CIPHERTEXTBYTES, cudaMemcpyDeviceToHost,
                    context.stream) != cudaSuccess) return -1;
    const cudaError_t result = cudaStreamSynchronize(context.stream);
    const bool erased = context.finish();
    return result == cudaSuccess && erased ? 0 : -1;
}

int cpa_decrypt_batch(uint8_t *message, const uint8_t *ct, const uint8_t *sk,
                      size_t batch) {
    KyberGpuContext context(batch);
    uint8_t *d_message = nullptr, *d_ct = nullptr, *d_sk = nullptr;
    if (!context.valid() || !context.allocate(&d_message, batch * KYBER_SYMBYTES) ||
        !context.allocate(&d_ct, batch * KYBER_CIPHERTEXTBYTES) ||
        !context.allocate(&d_sk, batch * KYBER_INDCPA_SECRETKEYBYTES)) return -1;
    if (cudaMemcpyAsync(d_ct, ct, batch * KYBER_CIPHERTEXTBYTES, cudaMemcpyHostToDevice,
                    context.stream) != cudaSuccess) return -1;
    if (cudaMemcpyAsync(d_sk, sk, batch * KYBER_INDCPA_SECRETKEYBYTES,
                    cudaMemcpyHostToDevice, context.stream) != cudaSuccess) return -1;
    indcpa_dec(static_cast<int>(batch), &context.set, d_message, d_ct, d_sk,
               context.stream);
    if (indcpa_last_launch_error() != cudaSuccess) return -1;
    if (cudaMemcpyAsync(message, d_message, batch * KYBER_SYMBYTES,
                    cudaMemcpyDeviceToHost,
                    context.stream) != cudaSuccess) return -1;
    const cudaError_t result = cudaStreamSynchronize(context.stream);
    const bool erased = context.finish();
    return result == cudaSuccess && erased ? 0 : -1;
}

} // namespace

extern "C" int set_launch_config(
    size_t block_count, size_t threads_per_block) {
    if (block_count == 0 || threads_per_block == 0 ||
        threads_per_block > 1024) return -1;
    indcpa_set_launch_config(static_cast<int>(block_count),
                             static_cast<int>(threads_per_block));
    return 0;
}

namespace {

constexpr double KYBER_PRACTICAL_THROUGHPUT_RATIO = PQCUDA_BENCHMARK_THROUGHPUT_RATIO;
constexpr std::array<int, 8> KYBER_TUNING_BLOCK_SIZES = {
    16, 32, 64, 128, 192, 256, 512, 1024};

struct KyberKernelMeasurement {
    int block_size;
    int grid_size;
    int operation_count;
    double cumulative_latency_ms;
    double latency_per_operation_us;
    double throughput;
};

using KyberKernelMeasurementLists =
    std::array<std::vector<KyberKernelMeasurement>, INDCPA_KERNEL_COUNT>;

KyberKernelMeasurementLists last_tuning_measurements;
std::array<KyberKernelMeasurement, INDCPA_KERNEL_COUNT>
    last_practical_best{};
size_t last_tuned_batch = 0;
bool tuning_results_available = false;

struct KyberTuningWorkspace {
    size_t capacity;
    KyberGpuContext gpu;
    uint8_t *d_public_key{};
    uint8_t *d_secret_key{};
    uint8_t *d_ciphertext{};
    uint8_t *d_message{};
    uint8_t *d_decrypted{};
    uint8_t *d_coins{};
    uint8_t *d_randomness{};
    SecretBytes message;
    SecretBytes decrypted;
    SecretBytes coins;
    SecretBytes randomness;
    bool initialized{};

    explicit KyberTuningWorkspace(size_t requested_capacity)
        : capacity(requested_capacity),
          gpu(requested_capacity),
          message(requested_capacity * KYBER_SYMBYTES),
          decrypted(requested_capacity * KYBER_SYMBYTES),
          coins(requested_capacity * KYBER_SYMBYTES),
          randomness(requested_capacity * KYBER_SYMBYTES) {
        if (!gpu.valid() ||
            !gpu.allocate(&d_public_key,
                          requested_capacity * KYBER_PUBLICKEYBYTES) ||
            !gpu.allocate(&d_secret_key,
                          requested_capacity *
                              KYBER_INDCPA_SECRETKEYBYTES) ||
            !gpu.allocate(&d_ciphertext,
                          requested_capacity * KYBER_CIPHERTEXTBYTES) ||
            !gpu.allocate(&d_message,
                          requested_capacity * KYBER_SYMBYTES) ||
            !gpu.allocate(&d_decrypted,
                          requested_capacity * KYBER_SYMBYTES) ||
            !gpu.allocate(&d_coins,
                          requested_capacity * KYBER_SYMBYTES) ||
            !gpu.allocate(&d_randomness,
                          requested_capacity * 2 * KYBER_SYMBYTES) ||
            !pqcuda_random_bytes(message.data(), message.size()) ||
            !pqcuda_random_bytes(coins.data(), coins.size()) ||
            !pqcuda_random_bytes(randomness.data(), randomness.size()))
            return;

        if (cudaMemcpyAsync(d_message, message.data(), message.size(),
                            cudaMemcpyHostToDevice, gpu.stream) !=
                cudaSuccess ||
            cudaMemcpyAsync(d_coins, coins.data(), coins.size(),
                            cudaMemcpyHostToDevice, gpu.stream) !=
                cudaSuccess ||
            cudaMemcpyAsync(d_randomness, randomness.data(),
                            randomness.size(), cudaMemcpyHostToDevice,
                            gpu.stream) != cudaSuccess)
            return;
        initialized = cudaStreamSynchronize(gpu.stream) == cudaSuccess;
    }

    bool run(int operation_count) {
        if (!initialized || operation_count <= 0 ||
            static_cast<size_t>(operation_count) > capacity)
            return false;
        indcpa_keypair(operation_count, &gpu.set, d_public_key,
                       d_secret_key, d_randomness, gpu.stream);
        if (indcpa_last_launch_error() != cudaSuccess) return false;
        indcpa_enc(operation_count, &gpu.set, d_ciphertext, d_message,
                   d_public_key, d_coins, gpu.stream);
        if (indcpa_last_launch_error() != cudaSuccess) return false;
        indcpa_dec(operation_count, &gpu.set, d_decrypted, d_ciphertext,
                   d_secret_key, gpu.stream);
        if (indcpa_last_launch_error() != cudaSuccess) return false;
        return cudaStreamSynchronize(gpu.stream) == cudaSuccess;
    }

    bool verify(int operation_count) {
        const size_t bytes =
            static_cast<size_t>(operation_count) * KYBER_SYMBYTES;
        if (cudaMemcpyAsync(decrypted.data(), d_decrypted, bytes,
                            cudaMemcpyDeviceToHost, gpu.stream) !=
                cudaSuccess ||
            cudaStreamSynchronize(gpu.stream) != cudaSuccess)
            return false;
        return std::memcmp(message.data(), decrypted.data(), bytes) == 0;
    }
};

bool benchmark_kyber_launch_config(KyberTuningWorkspace &workspace, int operation_count, int block_size, KyberKernelMeasurementLists &measurements) 
{
    const int grid_size = (operation_count + block_size - 1) / block_size;
    std::array<std::array<float, PQCUDA_BENCHMARK_SAMPLE_RUNS>, INDCPA_KERNEL_COUNT> samples{};
    std::array<bool, INDCPA_KERNEL_COUNT> eligible{};

    bool has_eligible_kernel = false;
    for (int kernel = 0; kernel < INDCPA_KERNEL_COUNT; ++kernel) 
    {
        const int maximum = indcpa_get_kernel_max_block_size(kernel);
        if (maximum < 0) return false;
        eligible[kernel] = block_size <= maximum;
        has_eligible_kernel = has_eligible_kernel || eligible[kernel];
    }
    if (!has_eligible_kernel) return true;

    // Warm up this candidate at the requested batch without timing it.
    for (int kernel = 0; kernel < INDCPA_KERNEL_COUNT; ++kernel) {
        if (eligible[kernel] &&
            indcpa_set_kernel_block_size(kernel, block_size) != 0)
            return false;
    }
    for (int run = 0; run < PQCUDA_BENCHMARK_WARMUP_RUNS; ++run) {
        if (!workspace.run(operation_count) ||
            !workspace.verify(operation_count)) return false;
    }

    for (int trial = 0; trial < PQCUDA_BENCHMARK_SAMPLE_RUNS; ++trial) 
    {
        if (indcpa_tuning_begin(block_size) != 0) return false;
        const bool pipeline_ok = workspace.run(operation_count);
        for (int kernel = 0; kernel < INDCPA_KERNEL_COUNT; ++kernel) 
        {
            if (!eligible[kernel]) continue;
            samples[kernel][trial] = indcpa_tuning_total_ms(kernel);
        }
        indcpa_tuning_end();
        if (!pipeline_ok) return false;
        for (int kernel = 0; kernel < INDCPA_KERNEL_COUNT; ++kernel) 
        {
            if (eligible[kernel] &&
                (!std::isfinite(samples[kernel][trial]) ||
                 samples[kernel][trial] < 0.0f))
                return false;
        }
        if (!workspace.verify(operation_count)) return false;
    }

    for (int kernel = 0; kernel < INDCPA_KERNEL_COUNT; ++kernel) 
    {
        if (!eligible[kernel]) continue;
        std::sort(samples[kernel].begin(), samples[kernel].end());
        const double cumulative_latency_ms =
            (samples[kernel][(PQCUDA_BENCHMARK_SAMPLE_RUNS - 1) / 2] +
             samples[kernel][PQCUDA_BENCHMARK_SAMPLE_RUNS / 2]) / 2.0;
        if (cumulative_latency_ms <= 0.0) return false;
        const double latency_per_operation_us = cumulative_latency_ms * 1000.0 / operation_count;
        const double throughput = static_cast<double>(operation_count) * 1000.0 / cumulative_latency_ms;
        measurements[kernel].push_back({block_size, grid_size, operation_count, cumulative_latency_ms, latency_per_operation_us, throughput});
    }
    return true;
}

} // namespace

extern "C" size_t kem_max_batch_size(void)
{
    return N_TESTS;
}

extern "C" int tune_launch_profile(size_t batch_size)
{
    if (!valid_batch(batch_size)) return -1;

    int device = 0;
    cudaDeviceProp properties{};
    if (cudaGetDevice(&device) != cudaSuccess || cudaGetDeviceProperties(&properties, device) != cudaSuccess)
        return -1;

    KyberTuningWorkspace workspace(batch_size);
    if (!workspace.initialized) return -1;

    KyberKernelMeasurementLists measurements;
    tuning_results_available = false;
    last_tuned_batch = 0;
    for (auto &kernel_measurements : last_tuning_measurements)
        kernel_measurements.clear();

    // Disable the legacy all-kernel override while collecting per-kernel data.
    indcpa_set_launch_config(0, 0);
    for (int block_size : KYBER_TUNING_BLOCK_SIZES) 
    {
        if (block_size > properties.maxThreadsPerBlock) continue;
        if (!benchmark_kyber_launch_config(workspace, static_cast<int>(batch_size), block_size, measurements))
            return -1;
    }

    for (int kernel = 0; kernel < INDCPA_KERNEL_COUNT; ++kernel) {
        if (measurements[kernel].empty()) return -1;
        std::sort(measurements[kernel].begin(), measurements[kernel].end(),
                  [](const KyberKernelMeasurement &left,
                     const KyberKernelMeasurement &right) {
                      if (left.block_size != right.block_size)
                          return left.block_size < right.block_size;
                      return left.grid_size < right.grid_size;
                  });
        const auto best_it = std::min_element(
            measurements[kernel].begin(), measurements[kernel].end(),
            [](const KyberKernelMeasurement &left,
               const KyberKernelMeasurement &right) {
                return left.cumulative_latency_ms < right.cumulative_latency_ms;
            });
        const KyberKernelMeasurement *practical_best = &*best_it;

        if (indcpa_set_kernel_block_size(kernel, practical_best->block_size) != 0)
            return -1;
        last_practical_best[kernel] = *practical_best;
    }

    last_tuning_measurements = measurements;
    last_tuned_batch = batch_size;
    tuning_results_available = true;
    return 0;
}

extern "C" void print_tuned_kernel_details(void)
{
    if (!tuning_results_available) 
    {
        std::printf("No Kyber kernel tuning results are available.\n");
        return;
    }

    std::printf("\nKyber1024 per-kernel tuning details (batch=%zu)\n", last_tuned_batch);

    for (int kernel = 0; kernel < INDCPA_KERNEL_COUNT; ++kernel) 
    {
        const auto maximum_it = std::max_element(
            last_tuning_measurements[kernel].begin(),
            last_tuning_measurements[kernel].end(),
            [](const KyberKernelMeasurement &left,
               const KyberKernelMeasurement &right) {
                return left.throughput < right.throughput;
            });
        const double threshold = maximum_it->throughput * KYBER_PRACTICAL_THROUGHPUT_RATIO;

        std::printf("\n%s: configurations within 95%% of maximum "
                    "throughput (>= %.3f (ops/s))\n",
                    indcpa_get_kernel_name(kernel), threshold);
        std::printf("+--------+--------+-------------+---------------------+"
                    "-----------------+--------------------+\n"
                    "| Grid   | Block  | Batch       | Median total (ms)   |"
                    " Latency/op (us) | Throughput (ops/s) |\n"
                    "+--------+--------+-------------+---------------------+"
                    "-----------------+--------------------+\n");
        for (const KyberKernelMeasurement &measurement :
             last_tuning_measurements[kernel]) {
            if (measurement.throughput < threshold) continue;
            std::printf("| %6d | %6d | %11d | %19.6f | %15.6f |"
                        " %18.3f |\n",
                        measurement.grid_size, measurement.block_size,
                        measurement.operation_count,
                        measurement.cumulative_latency_ms,
                        measurement.latency_per_operation_us,
                        measurement.throughput);
        }
        std::printf("+--------+--------+-------------+---------------------+"
                    "-----------------+--------------------+\n");
        const KyberKernelMeasurement &practical_best =
            last_practical_best[kernel];
        std::printf("BEST MEDIAN: grid=%d, block=%d, batch=%d, "
                    "median cumulative time (ms)=%.6f, throughput (ops/s)=%.3f\n",
                    practical_best.grid_size, practical_best.block_size,
                    practical_best.operation_count,
                    practical_best.cumulative_latency_ms,
                    practical_best.throughput);
    }
}

extern "C" int export_tuning_csv(const char *path) {
    if (!path || !tuning_results_available) return -1;
    FILE *file = std::fopen(path, "w");
    if (!file) return -1;
    std::fprintf(file, "kernel,batch,block,grid,median_total_ms,throughput_ops_s\n");
    for (int kernel = 0; kernel < INDCPA_KERNEL_COUNT; ++kernel) {
        for (const auto &m : last_tuning_measurements[kernel]) {
            std::fprintf(file, "%s,%d,%d,%d,%.9f,%.6f\n", indcpa_get_kernel_name(kernel), m.operation_count, m.block_size, m.grid_size, m.cumulative_latency_ms, m.throughput);
        }
    }
    const bool failed = std::ferror(file) != 0;
    return std::fclose(file) == 0 && !failed ? 0 : -1;
}

extern "C" int kem_apply_launch_profile(const size_t *blocks, size_t count) {
    if (!blocks || count != INDCPA_KERNEL_COUNT) return -1;
    for (size_t i = 0; i < count; ++i) {
        const int maximum = indcpa_get_kernel_max_block_size(static_cast<int>(i));
        if (maximum <= 0 || blocks[i] == 0 || blocks[i] > static_cast<size_t>(maximum)) return -1;
    }
    indcpa_set_launch_config(0, 0);
    for (size_t i = 0; i < count; ++i)
        if (indcpa_set_kernel_block_size(static_cast<int>(i), static_cast<int>(blocks[i])) != 0) return -1;
    return 0;
}

extern "C" size_t tuned_kernel_count(void) {
    return INDCPA_KERNEL_COUNT;
}

extern "C" const char *tuned_kernel_name(size_t kernel_index) {
    return kernel_index < INDCPA_KERNEL_COUNT ? indcpa_get_kernel_name(static_cast<int>(kernel_index)) : nullptr;
}

extern "C" size_t tuned_kernel_threads(size_t kernel_index) {
    if (kernel_index >= INDCPA_KERNEL_COUNT) return 0;
    const int threads = indcpa_get_kernel_block_size(static_cast<int>(kernel_index));
    return threads > 0 ? static_cast<size_t>(threads) : 0;
}

static int keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *d, const uint8_t *z, size_t batch) {
    SecretBytes cpa_sk(batch * KYBER_INDCPA_SECRETKEYBYTES);
    if (cpa_keypair_batch(pk, cpa_sk.data(), d, batch) != 0) return -1;
    for (size_t i = 0; i < batch; ++i) {
        uint8_t *dk = sk + i * KYBER_SECRETKEYBYTES;
        const uint8_t *ek = pk + i * KYBER_PUBLICKEYBYTES;
        std::memcpy(dk, cpa_sk.data() + i * KYBER_INDCPA_SECRETKEYBYTES, KYBER_INDCPA_SECRETKEYBYTES);
        std::memcpy(dk + KYBER_INDCPA_SECRETKEYBYTES, ek, KYBER_PUBLICKEYBYTES);
        sha3_256(dk + KYBER_SECRETKEYBYTES - 64, ek, KYBER_PUBLICKEYBYTES);
        std::memcpy(dk + KYBER_SECRETKEYBYTES - 32, z + i * 32, 32);
    }
    return 0;
}

static int encaps_internal(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *m, size_t batch) {
    SecretBytes coins(batch * 32), keys(batch * 32);
    
    for (size_t i = 0; i < batch; ++i) {
        SecretArray<64> input{}, kr{};
        std::memcpy(input.data(), m + i * 32, 32);
        sha3_256(input.data() + 32, pk + i * KYBER_PUBLICKEYBYTES, KYBER_PUBLICKEYBYTES);
        sha3_512(kr.data(), input.data(), input.size());
        std::memcpy(keys.data() + i * 32, kr.data(), 32);
        std::memcpy(coins.data() + i * 32, kr.data() + 32, 32);
    }
    
    if (cpa_encrypt_batch(ct, m, pk, coins.data(), batch) != 0) return -1;
    std::memcpy(ss, keys.data(), keys.size());
    
    return 0;
}

static int decaps_internal(uint8_t *ss, const uint8_t *ct,
                           const uint8_t *sk, size_t batch) {
    SecretBytes cpa_sk(batch * KYBER_INDCPA_SECRETKEYBYTES);
    SecretBytes public_keys(batch * KYBER_PUBLICKEYBYTES);
    SecretBytes messages(batch * KYBER_SYMBYTES);
    SecretBytes coins(batch * KYBER_SYMBYTES);
    SecretBytes prekeys(batch * KYBER_SYMBYTES);
    SecretBytes comparisons(batch * KYBER_CIPHERTEXTBYTES);

    for (size_t i = 0; i < batch; ++i) {
        const uint8_t *item_sk = sk + i * KYBER_SECRETKEYBYTES;
        std::memcpy(cpa_sk.data() + i * KYBER_INDCPA_SECRETKEYBYTES, item_sk,
                    KYBER_INDCPA_SECRETKEYBYTES);
        std::memcpy(public_keys.data() + i * KYBER_PUBLICKEYBYTES,
                    item_sk + KYBER_INDCPA_SECRETKEYBYTES, KYBER_PUBLICKEYBYTES);
    }

    if (cpa_decrypt_batch(messages.data(), ct, cpa_sk.data(), batch) != 0)
        return -1;

    for (size_t i = 0; i < batch; ++i) {
        SecretArray<2 * KYBER_SYMBYTES> buffer{}, kr{};
        std::memcpy(buffer.data(), messages.data() + i * KYBER_SYMBYTES,
                    KYBER_SYMBYTES);
        std::memcpy(buffer.data() + KYBER_SYMBYTES,
                    sk + i * KYBER_SECRETKEYBYTES + KYBER_SECRETKEYBYTES - 2 * KYBER_SYMBYTES,
                    KYBER_SYMBYTES);
        sha3_512(kr.data(), buffer.data(), buffer.size());
        std::memcpy(prekeys.data() + i * KYBER_SYMBYTES, kr.data(), KYBER_SYMBYTES);
        std::memcpy(coins.data() + i * KYBER_SYMBYTES, kr.data() + KYBER_SYMBYTES,
                    KYBER_SYMBYTES);
    }

    if (cpa_encrypt_batch(comparisons.data(), messages.data(),
                          public_keys.data(), coins.data(), batch) != 0) return -1;

    for (size_t i = 0; i < batch; ++i) {
        const uint8_t *item_sk = sk + i * KYBER_SECRETKEYBYTES;
        const uint8_t *item_ct = ct + i * KYBER_CIPHERTEXTBYTES;
        SecretArray<KYBER_SYMBYTES> fallback{};

        pqcuda_mlkem::rejection_key(fallback.data(), item_sk, item_ct);
        const uint8_t different = pqcuda_mlkem::different(
            comparisons.data() + i * KYBER_CIPHERTEXTBYTES, item_ct,
            KYBER_CIPHERTEXTBYTES);
        conditional_move(prekeys.data() + i * KYBER_SYMBYTES, fallback.data(),
                         KYBER_SYMBYTES, different);
    }
    std::memcpy(ss, prekeys.data(), prekeys.size());
    return 0;
}

static bool exact_size(size_t size, size_t item_size, size_t batch) {
    return valid_batch(batch) && size == item_size * batch;
}

extern "C" int kem_keypair_batch(uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len, size_t batch) {
    if (!pk || !sk || !exact_size(pk_len, 1568, batch) || !exact_size(sk_len, 3168, batch)) return ERROR_INPUT;
    try {
        SecretBytes d(batch * 32), z(batch * 32);
        if (!pqcuda_random_bytes(d.data(), d.size()) || !pqcuda_random_bytes(z.data(), z.size())) return ERROR_RANDOM;
        return keypair_internal(pk, sk, d.data(), z.data(), batch);
    } catch (...) { return ERROR_RUNTIME; }
}

extern "C" int encapsulate_batch(uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len, const uint8_t *pk, size_t pk_len, size_t batch) {
    if (!ct || !ss || !pk || !exact_size(ct_len, 1568, batch) || !exact_size(ss_len, 32, batch) || !exact_size(pk_len, 1568, batch))
        return ERROR_INPUT;
    unsigned invalid = 0;
    for (size_t i = 0; i < batch; ++i)
        invalid |= !pqcuda_mlkem::valid_ek(pk + i * 1568);
    if (invalid) return ERROR_INPUT;
    try {
        SecretBytes m(batch * 32);
        if (!pqcuda_random_bytes(m.data(), m.size())) return ERROR_RANDOM;
        return encaps_internal(ct, ss, pk, m.data(), batch);
    } catch (...) { return ERROR_RUNTIME; }
}

extern "C" int decapsulate_batch(uint8_t *ss, size_t ss_len, const uint8_t *ct, size_t ct_len, const uint8_t *sk, size_t sk_len, size_t batch) {
    if (!ss || !ct || !sk || !exact_size(ss_len, 32, batch) || !exact_size(ct_len, 1568, batch) || !exact_size(sk_len, 3168, batch))
        return ERROR_INPUT;
    unsigned invalid = 0;
    for (size_t i = 0; i < batch; ++i)
        invalid |= !pqcuda_mlkem::valid_dk(sk + i * 3168);
    if (invalid) return ERROR_INPUT;
    try { return decaps_internal(ss, ct, sk, batch); }
    catch (...) { return ERROR_RUNTIME; }
}

extern "C" int kem_keypair(uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len) {
    return kem_keypair_batch(pk, pk_len, sk, sk_len, 1);
}
extern "C" int encapsulate(uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len, const uint8_t *pk, size_t pk_len) {
    return encapsulate_batch(ct, ct_len, ss, ss_len, pk, pk_len, 1);
}
extern "C" int decapsulate(uint8_t *ss, size_t ss_len, const uint8_t *ct, size_t ct_len, const uint8_t *sk, size_t sk_len) {
    return decapsulate_batch(ss, ss_len, ct, ct_len, sk, sk_len, 1);
}

#ifdef PQCUDA_MLKEM_TESTING
// Only linked into the test executable. Not part of the installed API.
extern "C" int test_keygen(uint8_t *pk, uint8_t *sk,
    const uint8_t *d, const uint8_t *z, size_t batch) {
    if (!valid_batch(batch)) return ERROR_INPUT;
    return keypair_internal(pk, sk, d, z, batch);
}
extern "C" int test_encaps(uint8_t *ct, uint8_t *ss,
    const uint8_t *pk, const uint8_t *m, size_t batch) {
    if (!valid_batch(batch)) return ERROR_INPUT;
    return encaps_internal(ct, ss, pk, m, batch);
}
#endif
