#pragma once

#include <cstddef>
#include <cstdint>

// The symmetric primitives LMCP takes from the board's Mbed TLS. Everything
// else in LMCP calls these functions instead of Mbed TLS directly, so one
// file decides which Mbed TLS interface is used:
//
// - Mbed TLS 4 and later (Arduino-ESP32 4.x): the PSA Crypto API, because the
//   older ccm.h and md.h HMAC functions are private there.
// - Mbed TLS 2 and 3 (Arduino-ESP32 2.x and 3.x): the ccm.h functions, with
//   the bundled copy of Mbed TLS HKDF, because board packages often build
//   Mbed TLS without MBEDTLS_HKDF_C.
//
// Define LMCP_CRYPTO_PSA or LMCP_CRYPTO_MBEDTLS to choose a backend instead.
// If the board's Mbed TLS lacks a required feature, the build stops with an
// error that names the setting to enable. Both backends produce identical
// bytes, so nodes built on different board packages interoperate.

namespace lmcp {
namespace crypto {

constexpr std::size_t AES_KEY_SIZE = 16;
constexpr std::size_t CCM_NONCE_SIZE = 12;
constexpr std::size_t CCM_TAG_SIZE = 12;
// LMCP never protects more than one 255-byte packet at once.
constexpr std::size_t CCM_MAX_DATA_SIZE = 255;

// A short description of the backend in use, for local logs.
const char* backendName();

// HKDF-SHA256 from RFC 5869. A zero-length salt uses the RFC default.
// On failure the output is cleared and false is returned.
bool hkdfSha256(const std::uint8_t* salt, std::size_t saltSize,
                const std::uint8_t* secret, std::size_t secretSize,
                const std::uint8_t* info, std::size_t infoSize,
                std::uint8_t* output, std::size_t outputSize);

// AES-128-CCM with a 12-byte nonce and a 12-byte tag. The ciphertext has the
// same size as the plaintext. Plaintext and ciphertext may be the same buffer.
// On failure the ciphertext and tag are cleared and false is returned.
bool ccmEncrypt(const std::uint8_t (&key)[AES_KEY_SIZE],
                const std::uint8_t (&nonce)[CCM_NONCE_SIZE],
                const std::uint8_t* aad, std::size_t aadSize,
                const std::uint8_t* plaintext, std::size_t size,
                std::uint8_t* ciphertext, std::uint8_t (&tag)[CCM_TAG_SIZE]);

// Checks the tag and decrypts. On failure the plaintext is cleared and false
// is returned, so unauthenticated bytes are never left in the output.
bool ccmDecrypt(const std::uint8_t (&key)[AES_KEY_SIZE],
                const std::uint8_t (&nonce)[CCM_NONCE_SIZE],
                const std::uint8_t* aad, std::size_t aadSize,
                const std::uint8_t* ciphertext, std::size_t size,
                const std::uint8_t (&tag)[CCM_TAG_SIZE], std::uint8_t* plaintext);

} // namespace crypto
} // namespace lmcp
