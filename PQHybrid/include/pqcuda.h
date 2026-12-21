#pragma once

  #include <stddef.h>
  #include <stdint.h>

  /* Define PQCUDA_STATIC when linking the static archive directly.
   * CMake's PQCUDA::pqcuda_static target supplies this automatically. */
  #if defined(_WIN32) && !defined(PQCUDA_STATIC)
  #  ifdef PQCUDA_BUILD_SHARED
  #    define PQCUDA_API __declspec(dllexport)
  #  else
  #    define PQCUDA_API __declspec(dllimport)
  #  endif
  #else
  #  define PQCUDA_API
  #endif

  #ifdef __cplusplus
  extern "C" {
  #endif

  typedef enum signature_mode {
      PQCUDA_MLDSA_44 = 44,
      PQCUDA_MLDSA_65 = 65,
      PQCUDA_MLDSA_87 = 87
  } signature_mode;

  #define PQCUDA_MLDSA44_PUBLIC_KEY_BYTES 1312u
  #define PQCUDA_MLDSA44_SECRET_KEY_BYTES 2560u
  #define PQCUDA_MLDSA44_SIGNATURE_BYTES 2420u
  #define PQCUDA_MLDSA65_PUBLIC_KEY_BYTES 1952u
  #define PQCUDA_MLDSA65_SECRET_KEY_BYTES 4032u
  #define PQCUDA_MLDSA65_SIGNATURE_BYTES 3309u
  #define PQCUDA_MLDSA87_PUBLIC_KEY_BYTES 2592u
  #define PQCUDA_MLDSA87_SECRET_KEY_BYTES 4896u
  #define PQCUDA_MLDSA87_SIGNATURE_BYTES 4627u

  #define PQCUDA_MLKEM1024_PUBLIC_KEY_BYTES 1568u
  #define PQCUDA_MLKEM1024_SECRET_KEY_BYTES 3168u
  #define PQCUDA_MLKEM1024_CIPHERTEXT_BYTES 1568u
  #define PQCUDA_MLKEM1024_SHARED_SECRET_BYTES 32u

  /* API v2: legacy Kyber symbols are removed; all crypto lengths are exact
     total byte counts (batch_size * item size). Buffers must not overlap.
     Output buffers are unspecified on error. Rejection returns success. */
  #define PQCUDA_ALGORITHM_MLKEM1024 "ML-KEM-1024-FIPS203"
  #define PQCUDA_ALGORITHM_KYBER1024_LEGACY "Kyber1024-round2"
  enum { SUCCESS = 0, ERROR_RUNTIME = -1, ERROR_INPUT = -2, ERROR_RANDOM = -3 };
  PQCUDA_API int kem_keypair(uint8_t *ek, size_t ek_len, uint8_t *dk, size_t dk_len);
  PQCUDA_API int encapsulate(uint8_t *c, size_t c_len, uint8_t *k, size_t k_len, const uint8_t *ek, size_t ek_len);
  PQCUDA_API int decapsulate(uint8_t *k, size_t k_len, const uint8_t *c, size_t c_len, const uint8_t *dk, size_t dk_len);

  PQCUDA_API int set_launch_config(size_t block_count, size_t threads_per_block);

  PQCUDA_API size_t kem_max_batch_size(void);
  PQCUDA_API int tune_launch_profile(size_t batch_size);
  PQCUDA_API void print_tuned_kernel_details(void);
  /* Write all measurements from the last tuning run (overwrites path). */
  PQCUDA_API int export_tuning_csv(const char *path);
  /* Restore kernel blocks in tuned_kernel_name order; grid follows batch size. */
  PQCUDA_API int kem_apply_launch_profile(const size_t *blocks, size_t count);
  PQCUDA_API size_t tuned_kernel_count(void);
  PQCUDA_API const char *tuned_kernel_name(size_t kernel_index);
  PQCUDA_API size_t tuned_kernel_threads(size_t kernel_index);

  PQCUDA_API int kem_keypair_batch(uint8_t *ek, size_t ek_len, uint8_t *dk, size_t dk_len, size_t batch_size);
  PQCUDA_API int encapsulate_batch(uint8_t *c, size_t c_len, uint8_t *k, size_t k_len, const uint8_t *ek, size_t ek_len, size_t batch_size);
  PQCUDA_API int decapsulate_batch(uint8_t *k, size_t k_len, const uint8_t *c, size_t c_len, const uint8_t *dk, size_t dk_len, size_t batch_size);

  PQCUDA_API int sign_verify(const uint8_t *message, size_t message_length);

  PQCUDA_API int sign_verify_mode(signature_mode mode, const uint8_t *message, size_t message_length);

  /* Snapshot/restore sign variants in tuned_stage_name order. Exact stage count required. */
  PQCUDA_API int get_launch_profile(signature_mode mode, size_t *variants, size_t count);
  PQCUDA_API int apply_launch_profile(signature_mode mode, const size_t *variants, size_t count);
  PQCUDA_API size_t max_batch_size(void);
  PQCUDA_API int tune_sign_kernels(
      signature_mode mode,
      size_t batch_size
  );
  PQCUDA_API size_t tuned_stage_count(signature_mode mode);
  typedef struct pqcuda_launch_config {
      const char *kernel_name;
      size_t grid_x;
      size_t block_x;
      size_t block_y;
  } pqcuda_launch_config;

  /* Snapshot the current sign-stage variant and its launch shape. Repeated
   * rejection stages use the internal execution capacity, not batch_size. */
  PQCUDA_API int tuned_launch_config(
      signature_mode mode, size_t stage_index, size_t batch_size,
      pqcuda_launch_config *config);
  PQCUDA_API const char *tuned_stage_name(
      signature_mode mode,
      size_t stage_index
  );
  PQCUDA_API const char *tuned_variant_name(
      signature_mode mode,
      size_t stage_index
  );

  PQCUDA_API int keypair(
      signature_mode mode,
      uint8_t *public_key,
      size_t public_key_size,
      uint8_t *secret_key,
      size_t secret_key_size
  );

  PQCUDA_API int keypair_batch(
      signature_mode mode,
      uint8_t *public_keys,
      size_t public_keys_size,
      uint8_t *secret_keys,
      size_t secret_keys_size,
      size_t batch_size
  );

  /* HashML-DSA accepts the original message and an ACVP hashAlg string.
     Returns -2 for preprocessing errors, 0 on success, -1 otherwise. */
  PQCUDA_API int hash_sign(
      signature_mode mode, uint8_t *signature, size_t capacity, size_t *length,
      const uint8_t *message, size_t size, const uint8_t *sk, size_t sk_size,
      const uint8_t *ctx, size_t ctx_len, const char *hash_alg, int deterministic);
  PQCUDA_API int hash_verify(
      signature_mode mode, const uint8_t *signature, size_t length,
      const uint8_t *message, size_t size, const uint8_t *pk, size_t pk_size,
      const uint8_t *ctx, size_t ctx_len, const char *hash_alg);

  /* Pure ML-DSA. One context shared across the batch, maximum 255 bytes.
     deterministic = 0 selects hedged signing (default), 1 selects zero rnd.
     Signature length is per item. Key and output capacities are totals. */
  PQCUDA_API int sign_ctx(signature_mode mode, uint8_t *signature, size_t signature_capacity, size_t *signature_length, const uint8_t *message, size_t message_length, const uint8_t *secret_key, size_t secret_key_size, const uint8_t *ctx, size_t ctx_len, int deterministic);
  PQCUDA_API int sign_batch_ctx(signature_mode mode, uint8_t *signatures, size_t signatures_size, size_t *signature_length, const uint8_t *messages, size_t message_length, const uint8_t *secret_keys, size_t secret_keys_size, size_t batch_size, const uint8_t *ctx, size_t ctx_len, int deterministic);
  PQCUDA_API int verify_ctx(signature_mode mode, const uint8_t *signature, size_t signature_length, const uint8_t *message, size_t message_length, const uint8_t *public_key, size_t public_key_size, const uint8_t *ctx, size_t ctx_len);
  PQCUDA_API int verify_batch_ctx(signature_mode mode, const uint8_t *signatures, size_t signature_length, const uint8_t *messages, size_t message_length, const uint8_t *public_keys, size_t public_keys_size, size_t batch_size, const uint8_t *ctx, size_t ctx_len);

  PQCUDA_API int sign(
      signature_mode mode,
      uint8_t *signature,
      size_t signature_capacity,
      size_t *signature_length,
      const uint8_t *message,
      size_t message_length,
      const uint8_t *secret_key,
      size_t secret_key_size
  );

  PQCUDA_API int sign_batch(
      signature_mode mode,
      uint8_t *signatures,
      size_t signatures_size,
      size_t *signature_length,
      const uint8_t *messages,
      size_t message_length,
      const uint8_t *secret_keys,
      size_t secret_keys_size,
      size_t batch_size
  );

  PQCUDA_API int verify(
      signature_mode mode,
      const uint8_t *signature,
      size_t signature_length,
      const uint8_t *message,
      size_t message_length,
      const uint8_t *public_key,
      size_t public_key_size
  );

  PQCUDA_API int verify_batch(
      signature_mode mode,
      const uint8_t *signatures,
      size_t signature_length,
      const uint8_t *messages,
      size_t message_length,
      const uint8_t *public_keys,
      size_t public_keys_size,
      size_t batch_size
  );

  PQCUDA_API size_t public_key_bytes(signature_mode mode);
  PQCUDA_API size_t secret_key_bytes(signature_mode mode);
  PQCUDA_API size_t signature_bytes(signature_mode mode);

  #ifdef __cplusplus
  }
  #endif
