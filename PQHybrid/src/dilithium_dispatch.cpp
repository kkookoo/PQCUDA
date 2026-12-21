#include "mldsa_prehash.h"
#include "mldsa_input.h"
#include "pqcuda.h"

extern "C" int impl2_sign_verify(const uint8_t *, size_t);
extern "C" int impl3_sign_verify(const uint8_t *, size_t);
extern "C" int impl5_sign_verify(const uint8_t *, size_t);

#define DECLARE_MODE_API(mode) \
extern "C" int impl##mode##_keypair(uint8_t *, uint8_t *); \
extern "C" int impl##mode##_sign( \
    uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *); \
extern "C" int impl##mode##_verify( \
    const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *); \
extern "C" int impl##mode##_keypair_batch( \
    uint8_t *, uint8_t *, size_t); \
extern "C" int impl##mode##_sign_batch( \
    uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *, size_t, MldsaOptions); \
extern "C" int impl##mode##_verify_batch( \
    const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, MldsaOptions); \
extern "C" int impl##mode##_tune_sign_kernels(size_t); \
extern "C" size_t impl##mode##_tuned_stage_count(void); \
extern "C" const char *impl##mode##_tuned_stage_name(size_t); \
extern "C" int impl##mode##_tuned_launch_config( \
    size_t, size_t, pqcuda_launch_config *); \
extern "C" const char *impl##mode##_tuned_variant_name(size_t); \
extern "C" int impl##mode##_get_launch_profile(size_t *, size_t); \
extern "C" int impl##mode##_apply_launch_profile(const size_t *, size_t)

DECLARE_MODE_API(2);
DECLARE_MODE_API(3);
DECLARE_MODE_API(5);

#undef DECLARE_MODE_API

extern "C" int get_launch_profile(
    signature_mode mode, size_t *variants, size_t count) {
    switch (mode) {
    case PQCUDA_MLDSA_44: return impl2_get_launch_profile(variants, count);
    case PQCUDA_MLDSA_65: return impl3_get_launch_profile(variants, count);
    case PQCUDA_MLDSA_87: return impl5_get_launch_profile(variants, count);
    default: return -1;
    }
}

extern "C" int apply_launch_profile(
    signature_mode mode, const size_t *variants, size_t count) {
    switch (mode) {
    case PQCUDA_MLDSA_44: return impl2_apply_launch_profile(variants, count);
    case PQCUDA_MLDSA_65: return impl3_apply_launch_profile(variants, count);
    case PQCUDA_MLDSA_87: return impl5_apply_launch_profile(variants, count);
    default: return -1;
    }
}

extern "C" int tuned_launch_config(
    signature_mode mode, size_t stage, size_t batch,
    pqcuda_launch_config *config) {
    if (!config || batch == 0 || batch > max_batch_size()) return -1;
    switch (mode) {
    case PQCUDA_MLDSA_44:
        return impl2_tuned_launch_config(stage, batch, config);
    case PQCUDA_MLDSA_65:
        return impl3_tuned_launch_config(stage, batch, config);
    case PQCUDA_MLDSA_87:
        return impl5_tuned_launch_config(stage, batch, config);
    default: return -1;
    }
}

extern "C" int sign_verify_mode(signature_mode mode, const uint8_t *message, size_t message_length)
{
    if (message == nullptr && message_length != 0) {
        return -1;
    }

    switch (mode) {
    case PQCUDA_MLDSA_44:
        return impl2_sign_verify(message, message_length);
    case PQCUDA_MLDSA_65:
        return impl3_sign_verify(message, message_length);
    case PQCUDA_MLDSA_87:
        return impl5_sign_verify(message, message_length);
    default:
        return -1;
    }
}

extern "C" int sign_verify(const uint8_t *message, size_t message_length)
{
    return sign_verify_mode(
        PQCUDA_MLDSA_44, message, message_length);
}

extern "C" size_t max_batch_size(void)
{
    return 32768;
}

extern "C" int tune_sign_kernels(signature_mode mode, size_t batch_size)
{
    if (batch_size == 0 || batch_size > max_batch_size()) return -1;
    switch (mode) {
    case PQCUDA_MLDSA_44:
        return impl2_tune_sign_kernels(batch_size);
    case PQCUDA_MLDSA_65:
        return impl3_tune_sign_kernels(batch_size);
    case PQCUDA_MLDSA_87:
        return impl5_tune_sign_kernels(batch_size);
    default:
        return -1;
    }
}

extern "C" size_t tuned_stage_count(signature_mode mode)
{
    switch (mode) {
    case PQCUDA_MLDSA_44:
        return impl2_tuned_stage_count();
    case PQCUDA_MLDSA_65:
        return impl3_tuned_stage_count();
    case PQCUDA_MLDSA_87:
        return impl5_tuned_stage_count();
    default:
        return 0;
    }
}

extern "C" const char *tuned_stage_name(signature_mode mode, size_t stage_index)
{
    switch (mode) {
    case PQCUDA_MLDSA_44:
        return impl2_tuned_stage_name(stage_index);
    case PQCUDA_MLDSA_65:
        return impl3_tuned_stage_name(stage_index);
    case PQCUDA_MLDSA_87:
        return impl5_tuned_stage_name(stage_index);
    default:
        return nullptr;
    }
}

extern "C" const char *tuned_variant_name(signature_mode mode, size_t stage_index)
{
    switch (mode) {
    case PQCUDA_MLDSA_44:
        return impl2_tuned_variant_name(stage_index);
    case PQCUDA_MLDSA_65:
        return impl3_tuned_variant_name(stage_index);
    case PQCUDA_MLDSA_87:
        return impl5_tuned_variant_name(stage_index);
    default:
        return nullptr;
    }
}

extern "C" size_t public_key_bytes(signature_mode mode)
{
    switch (mode) {
    case PQCUDA_MLDSA_44: return PQCUDA_MLDSA44_PUBLIC_KEY_BYTES;
    case PQCUDA_MLDSA_65: return PQCUDA_MLDSA65_PUBLIC_KEY_BYTES;
    case PQCUDA_MLDSA_87: return PQCUDA_MLDSA87_PUBLIC_KEY_BYTES;
    default: return 0;
    }
}

extern "C" size_t secret_key_bytes(signature_mode mode)
{
    switch (mode) {
    case PQCUDA_MLDSA_44: return PQCUDA_MLDSA44_SECRET_KEY_BYTES;
    case PQCUDA_MLDSA_65: return PQCUDA_MLDSA65_SECRET_KEY_BYTES;
    case PQCUDA_MLDSA_87: return PQCUDA_MLDSA87_SECRET_KEY_BYTES;
    default: return 0;
    }
}

extern "C" size_t signature_bytes(signature_mode mode)
{
    switch (mode) {
    case PQCUDA_MLDSA_44: return PQCUDA_MLDSA44_SIGNATURE_BYTES;
    case PQCUDA_MLDSA_65: return PQCUDA_MLDSA65_SIGNATURE_BYTES;
    case PQCUDA_MLDSA_87: return PQCUDA_MLDSA87_SIGNATURE_BYTES;
    default: return 0;
    }
}

extern "C" int keypair(signature_mode mode, uint8_t *public_key, size_t public_key_size, uint8_t *secret_key, size_t secret_key_size)
{
    if (public_key == nullptr || secret_key == nullptr ||
        public_key_size != public_key_bytes(mode) ||
        secret_key_size != secret_key_bytes(mode)) return -1;
    switch (mode) {
    case PQCUDA_MLDSA_44: return impl2_keypair(public_key, secret_key);
    case PQCUDA_MLDSA_65: return impl3_keypair(public_key, secret_key);
    case PQCUDA_MLDSA_87: return impl5_keypair(public_key, secret_key);
    default: return -1;
    }
}

extern "C" int keypair_batch(signature_mode mode, uint8_t *public_keys, size_t public_keys_size, uint8_t *secret_keys, size_t secret_keys_size, size_t batch_size)
{
    if (public_keys == nullptr || secret_keys == nullptr || batch_size == 0 || batch_size > max_batch_size() ||
        public_keys_size != public_key_bytes(mode) * batch_size ||
        secret_keys_size != secret_key_bytes(mode) * batch_size)
        return -1;
    switch (mode) {
    case PQCUDA_MLDSA_44:
        return impl2_keypair_batch(public_keys, secret_keys, batch_size);
    case PQCUDA_MLDSA_65:
        return impl3_keypair_batch(public_keys, secret_keys, batch_size);
    case PQCUDA_MLDSA_87:
        return impl5_keypair_batch(public_keys, secret_keys, batch_size);
    default: return -1;
    }
}

int sign_internal(signature_mode mode, uint8_t *signatures, size_t signatures_size, size_t *signature_length, const uint8_t *messages, size_t message_length, const uint8_t *secret_keys, size_t secret_keys_size, size_t batch_size, MldsaOptions options)
{
    const size_t signature_size = signature_bytes(mode);
    if (signatures == nullptr || signature_length == nullptr ||
        (messages == nullptr && message_length != 0) || secret_keys == nullptr ||
        batch_size == 0 || batch_size > max_batch_size() || signatures_size != signature_size * batch_size ||
        secret_keys_size != secret_key_bytes(mode) * batch_size)
        return -1;
    switch (mode) {
    case PQCUDA_MLDSA_44:
        return impl2_sign_batch(signatures, signature_length, messages, message_length, secret_keys, batch_size, options);
    case PQCUDA_MLDSA_65:
        return impl3_sign_batch(signatures, signature_length, messages, message_length, secret_keys, batch_size, options);
    case PQCUDA_MLDSA_87:
        return impl5_sign_batch(signatures, signature_length, messages, message_length, secret_keys, batch_size, options);
    default: return -1;
    }
}

extern "C" int sign_ctx(signature_mode mode, uint8_t *signature, size_t signature_capacity, size_t *signature_length, const uint8_t *message, size_t message_length, const uint8_t *secret_key, size_t secret_key_size, const uint8_t *ctx, size_t ctx_len, int deterministic) {
    if (ctx_len > 255 || (ctx_len && !ctx) || (deterministic != 0 && deterministic != 1)) return -1;
    if (signature_capacity < signature_bytes(mode)) return -1;
    return sign_internal(mode, signature, signature_bytes(mode), signature_length, message, message_length, secret_key, secret_key_size, 1,
        {ctx, ctx_len, deterministic != 0});
}

extern "C" int sign(signature_mode mode, uint8_t *signature, size_t signature_capacity, size_t *signature_length, const uint8_t *message, size_t message_length, const uint8_t *secret_key, size_t secret_key_size) {
    return sign_ctx(mode, signature, signature_capacity, signature_length, message, message_length, secret_key, secret_key_size, nullptr, 0, 0);
}

extern "C" int sign_batch_ctx(signature_mode mode, uint8_t *signatures, size_t signatures_size, size_t *signature_length, const uint8_t *messages, size_t message_length, const uint8_t *secret_keys, size_t secret_keys_size, size_t batch_size, const uint8_t *ctx, size_t ctx_len, int deterministic) {
    if (ctx_len > 255 || (ctx_len && !ctx) || (deterministic != 0 && deterministic != 1)) return -1;
    return sign_internal(mode, signatures, signatures_size, signature_length, messages, message_length, secret_keys, secret_keys_size, batch_size,
        {ctx, ctx_len, deterministic != 0});
}

extern "C" int sign_batch(signature_mode mode, uint8_t *signatures, size_t signatures_size, size_t *signature_length, const uint8_t *messages, size_t message_length, const uint8_t *secret_keys, size_t secret_keys_size, size_t batch_size) {
    return sign_batch_ctx(mode, signatures, signatures_size, signature_length, messages, message_length, secret_keys, secret_keys_size, batch_size, nullptr, 0, 0);
}

int verify_internal(signature_mode mode, const uint8_t *signatures, size_t signature_length, const uint8_t *messages, size_t message_length, const uint8_t *public_keys, size_t public_keys_size, size_t batch_size, MldsaOptions options)
{
    if (signatures == nullptr || (messages == nullptr && message_length != 0) ||
        public_keys == nullptr || batch_size == 0 || batch_size > max_batch_size() ||
        signature_length != signature_bytes(mode) ||
        public_keys_size != public_key_bytes(mode) * batch_size)
        return -1;
    switch (mode) {
    case PQCUDA_MLDSA_44:
        return impl2_verify_batch(signatures, signature_length, messages, message_length, public_keys, batch_size, options);
    case PQCUDA_MLDSA_65:
        return impl3_verify_batch(signatures, signature_length, messages, message_length, public_keys, batch_size, options);
    case PQCUDA_MLDSA_87:
        return impl5_verify_batch(signatures, signature_length, messages, message_length, public_keys, batch_size, options);
    default: return -1;
    }
}

extern "C" int verify_ctx(signature_mode mode, const uint8_t *signature, size_t signature_length, const uint8_t *message, size_t message_length, const uint8_t *public_key, size_t public_key_size, const uint8_t *ctx, size_t ctx_len) {
    if (ctx_len > 255 || (ctx_len && !ctx)) return -1;
    return verify_internal(mode, signature, signature_length, message, message_length, public_key, public_key_size, 1,
        {ctx, ctx_len, false});
}

extern "C" int verify(signature_mode mode, const uint8_t *signature, size_t signature_length, const uint8_t *message, size_t message_length, const uint8_t *public_key, size_t public_key_size) {
    return verify_ctx(mode, signature, signature_length, message, message_length, public_key, public_key_size, nullptr, 0);
}

extern "C" int verify_batch_ctx(signature_mode mode, const uint8_t *signatures, size_t signature_length, const uint8_t *messages, size_t message_length, const uint8_t *public_keys, size_t public_keys_size, size_t batch_size, const uint8_t *ctx, size_t ctx_len) {
    if (ctx_len > 255 || (ctx_len && !ctx)) return -1;
    return verify_internal(mode, signatures, signature_length, messages, message_length, public_keys, public_keys_size, batch_size,
        {ctx, ctx_len, false});
}

extern "C" int verify_batch(signature_mode mode, const uint8_t *signatures, size_t signature_length, const uint8_t *messages, size_t message_length, const uint8_t *public_keys, size_t public_keys_size, size_t batch_size) {
    return verify_batch_ctx(mode, signatures, signature_length, messages, message_length, public_keys, public_keys_size, batch_size, nullptr, 0);
}

extern "C" int hash_sign(
    signature_mode mode, uint8_t *signature, size_t capacity, size_t *length,
    const uint8_t *message, size_t size, const uint8_t *sk, size_t sk_size,
    const uint8_t *ctx, size_t ctx_len, const char *hash_alg, int deterministic)
{
    const size_t n = signature_bytes(mode);
    if (!n || capacity < n || (deterministic != 0 && deterministic != 1)) return -1;
    mldsa::PrehashMessage m;
    if (!m.prepare(hash_alg, message, size, ctx, ctx_len)) return -2;
    return sign_internal(mode, signature, n, length, m.bytes, m.length,
        sk, sk_size, 1, {nullptr, 0, deterministic != 0, MldsaInput::formatted});
}

extern "C" int hash_verify(
    signature_mode mode, const uint8_t *signature, size_t length,
    const uint8_t *message, size_t size, const uint8_t *pk, size_t pk_size,
    const uint8_t *ctx, size_t ctx_len, const char *hash_alg)
{
    mldsa::PrehashMessage m;
    if (!m.prepare(hash_alg, message, size, ctx, ctx_len)) return -2;
    return verify_internal(mode, signature, length, m.bytes, m.length,
        pk, pk_size, 1, {nullptr, 0, false, MldsaInput::formatted});
}
