#include "Crypto.h"
#include "CryptoBackend.h"
#include "monocypher/monocypher.h"

#include <cstring>

#if defined(LMCP_CRYPTO_PSA)
#include <psa/crypto.h>
#if !defined(PSA_WANT_KEY_TYPE_AES) || !defined(PSA_WANT_ALG_CCM)
#error "LMCP needs AES-CCM from PSA Crypto. On ESP-IDF, enable CONFIG_MBEDTLS_AES_C and CONFIG_MBEDTLS_CCM_C."
#endif
#if !defined(PSA_WANT_ALG_HKDF) || !defined(PSA_WANT_ALG_SHA_256)
#error "LMCP needs HKDF-SHA256 from PSA Crypto. Enable PSA_WANT_ALG_HKDF and PSA_WANT_ALG_SHA_256."
#endif
#else
#include "mbedtls/ccm.h"
#include "mbedtls/md.h"
#include "mbedtls-hkdf/lmcp_hkdf.h"
#if !defined(MBEDTLS_CCM_C) || !defined(MBEDTLS_AES_C)
#error "LMCP needs AES-CCM from Mbed TLS. On ESP-IDF, enable CONFIG_MBEDTLS_AES_C and CONFIG_MBEDTLS_CCM_C."
#endif
#if !defined(MBEDTLS_MD_C)
#error "LMCP needs the Mbed TLS message-digest module (MBEDTLS_MD_C) for HMAC-SHA256."
#endif
#endif

namespace LMCP {
namespace crypto {

#if defined(LMCP_CRYPTO_PSA)

namespace {
// psa_crypto_init() may be called repeatedly; later calls do nothing.
bool psaReady() { return psa_crypto_init() == PSA_SUCCESS; }

const psa_algorithm_t CCM_ALGORITHM = PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, CCM_TAG_SIZE);

// The key is volatile and destroyed by the caller after one operation.
bool importKey(const std::uint8_t (&key)[AES_KEY_SIZE], psa_key_id_t& id) {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, 8 * AES_KEY_SIZE);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attributes, CCM_ALGORITHM);
    const bool ok = psa_import_key(&attributes, key, AES_KEY_SIZE, &id) == PSA_SUCCESS;
    psa_reset_key_attributes(&attributes);
    return ok;
}
} // namespace

const char* backendName() { return "PSA Crypto"; }

bool hkdfSha256(const std::uint8_t* salt, std::size_t saltSize,
                const std::uint8_t* secret, std::size_t secretSize,
                const std::uint8_t* info, std::size_t infoSize,
                std::uint8_t* output, std::size_t outputSize) {
    if (output == nullptr) return false;
    bool ok = psaReady() && (saltSize == 0 || salt != nullptr) &&
              (secretSize == 0 || secret != nullptr) && (infoSize == 0 || info != nullptr);
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    // The salt step is optional; leaving it out selects the RFC 5869 default.
    ok = ok && psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256)) == PSA_SUCCESS;
    ok = ok && (saltSize == 0 || psa_key_derivation_input_bytes(
        &operation, PSA_KEY_DERIVATION_INPUT_SALT, salt, saltSize) == PSA_SUCCESS);
    ok = ok && psa_key_derivation_input_bytes(
        &operation, PSA_KEY_DERIVATION_INPUT_SECRET, secret, secretSize) == PSA_SUCCESS;
    ok = ok && psa_key_derivation_input_bytes(
        &operation, PSA_KEY_DERIVATION_INPUT_INFO, info, infoSize) == PSA_SUCCESS;
    ok = ok && psa_key_derivation_output_bytes(&operation, output, outputSize) == PSA_SUCCESS;
    psa_key_derivation_abort(&operation);
    if (!ok) crypto_wipe(output, outputSize);
    return ok;
}

bool ccmEncrypt(const std::uint8_t (&key)[AES_KEY_SIZE],
                const std::uint8_t (&nonce)[CCM_NONCE_SIZE],
                const std::uint8_t* aad, std::size_t aadSize,
                const std::uint8_t* plaintext, std::size_t size,
                std::uint8_t* ciphertext, std::uint8_t (&tag)[CCM_TAG_SIZE]) {
    if (size > CCM_MAX_DATA_SIZE || (size != 0 && (plaintext == nullptr || ciphertext == nullptr)) ||
        (aadSize != 0 && aad == nullptr) || !psaReady()) return false;
    // PSA returns the ciphertext followed by the tag in one buffer.
    std::uint8_t sealed[CCM_MAX_DATA_SIZE + CCM_TAG_SIZE];
    std::size_t sealedSize = 0;
    psa_key_id_t id = 0;
    bool ok = importKey(key, id);
    ok = ok && psa_aead_encrypt(id, CCM_ALGORITHM, nonce, CCM_NONCE_SIZE, aad, aadSize,
                                plaintext, size, sealed, sizeof(sealed), &sealedSize) == PSA_SUCCESS &&
         sealedSize == size + CCM_TAG_SIZE;
    if (id != 0) psa_destroy_key(id);
    if (ok) {
        if (size != 0) std::memcpy(ciphertext, sealed, size);
        std::memcpy(tag, sealed + size, CCM_TAG_SIZE);
    } else {
        if (size != 0 && ciphertext != nullptr) crypto_wipe(ciphertext, size);
        crypto_wipe(tag, CCM_TAG_SIZE);
    }
    crypto_wipe(sealed, sizeof(sealed));
    return ok;
}

bool ccmDecrypt(const std::uint8_t (&key)[AES_KEY_SIZE],
                const std::uint8_t (&nonce)[CCM_NONCE_SIZE],
                const std::uint8_t* aad, std::size_t aadSize,
                const std::uint8_t* ciphertext, std::size_t size,
                const std::uint8_t (&tag)[CCM_TAG_SIZE], std::uint8_t* plaintext) {
    if (size > CCM_MAX_DATA_SIZE || (size != 0 && (plaintext == nullptr || ciphertext == nullptr)) ||
        (aadSize != 0 && aad == nullptr) || !psaReady()) return false;
    // LMCP stores the counter between ciphertext and tag, so join them here.
    std::uint8_t sealed[CCM_MAX_DATA_SIZE + CCM_TAG_SIZE];
    if (size != 0) std::memcpy(sealed, ciphertext, size);
    std::memcpy(sealed + size, tag, CCM_TAG_SIZE);
    std::uint8_t opened[CCM_MAX_DATA_SIZE];
    std::size_t openedSize = 0;
    psa_key_id_t id = 0;
    bool ok = importKey(key, id);
    ok = ok && psa_aead_decrypt(id, CCM_ALGORITHM, nonce, CCM_NONCE_SIZE, aad, aadSize,
                                sealed, size + CCM_TAG_SIZE, opened, sizeof(opened),
                                &openedSize) == PSA_SUCCESS && openedSize == size;
    if (id != 0) psa_destroy_key(id);
    if (ok && size != 0) std::memcpy(plaintext, opened, size);
    else if (!ok && size != 0) crypto_wipe(plaintext, size);
    crypto_wipe(sealed, sizeof(sealed));
    crypto_wipe(opened, sizeof(opened));
    return ok;
}

#else // LMCP_CRYPTO_MBEDTLS

const char* backendName() { return "Mbed TLS"; }

bool hkdfSha256(const std::uint8_t* salt, std::size_t saltSize,
                const std::uint8_t* secret, std::size_t secretSize,
                const std::uint8_t* info, std::size_t infoSize,
                std::uint8_t* output, std::size_t outputSize) {
    if (output == nullptr) return false;
    const mbedtls_md_info_t* sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    const bool ok = sha256 != nullptr && (secretSize == 0 || secret != nullptr) &&
        lmcp_mbedtls_hkdf(sha256, saltSize == 0 ? nullptr : salt, saltSize, secret, secretSize,
                          info, infoSize, output, outputSize) == 0;
    if (!ok) crypto_wipe(output, outputSize);
    return ok;
}

bool ccmEncrypt(const std::uint8_t (&key)[AES_KEY_SIZE],
                const std::uint8_t (&nonce)[CCM_NONCE_SIZE],
                const std::uint8_t* aad, std::size_t aadSize,
                const std::uint8_t* plaintext, std::size_t size,
                std::uint8_t* ciphertext, std::uint8_t (&tag)[CCM_TAG_SIZE]) {
    if (size > CCM_MAX_DATA_SIZE || (size != 0 && (plaintext == nullptr || ciphertext == nullptr)) ||
        (aadSize != 0 && aad == nullptr)) return false;
    std::uint8_t encrypted[CCM_MAX_DATA_SIZE];
    mbedtls_ccm_context context;
    mbedtls_ccm_init(&context);
    const bool ok = mbedtls_ccm_setkey(&context, MBEDTLS_CIPHER_ID_AES, key, 8 * AES_KEY_SIZE) == 0 &&
        mbedtls_ccm_encrypt_and_tag(&context, size, nonce, CCM_NONCE_SIZE, aad, aadSize,
                                    plaintext, encrypted, tag, CCM_TAG_SIZE) == 0;
    mbedtls_ccm_free(&context);
    if (ok && size != 0) std::memcpy(ciphertext, encrypted, size);
    if (!ok) {
        if (size != 0) crypto_wipe(ciphertext, size);
        crypto_wipe(tag, CCM_TAG_SIZE);
    }
    crypto_wipe(encrypted, sizeof(encrypted));
    return ok;
}

bool ccmDecrypt(const std::uint8_t (&key)[AES_KEY_SIZE],
                const std::uint8_t (&nonce)[CCM_NONCE_SIZE],
                const std::uint8_t* aad, std::size_t aadSize,
                const std::uint8_t* ciphertext, std::size_t size,
                const std::uint8_t (&tag)[CCM_TAG_SIZE], std::uint8_t* plaintext) {
    if (size > CCM_MAX_DATA_SIZE || (size != 0 && (plaintext == nullptr || ciphertext == nullptr)) ||
        (aadSize != 0 && aad == nullptr)) return false;
    std::uint8_t opened[CCM_MAX_DATA_SIZE];
    mbedtls_ccm_context context;
    mbedtls_ccm_init(&context);
    const bool ok = mbedtls_ccm_setkey(&context, MBEDTLS_CIPHER_ID_AES, key, 8 * AES_KEY_SIZE) == 0 &&
        mbedtls_ccm_auth_decrypt(&context, size, nonce, CCM_NONCE_SIZE, aad, aadSize,
                                 ciphertext, opened, tag, CCM_TAG_SIZE) == 0;
    mbedtls_ccm_free(&context);
    if (ok && size != 0) std::memcpy(plaintext, opened, size);
    else if (!ok && size != 0) crypto_wipe(plaintext, size);
    crypto_wipe(opened, sizeof(opened));
    return ok;
}

#endif

} // namespace crypto
} // namespace LMCP
