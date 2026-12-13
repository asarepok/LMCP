#include "internal/Crypto.h"
#include "internal/CryptoBackend.h"
#include "mbedtls/ccm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "unity.h"

#include <cstdint>
#include <cstring>

// Built twice: against lmcp (Mbed TLS 2/3 functions with the bundled HKDF)
// and lmcp_psa (PSA Crypto). The computer's full Mbed TLS 3.6 serves as the
// reference, so both backends must produce the same bytes as it does.

namespace {

std::size_t fromHex(const char* hex, std::uint8_t* out) {
    std::size_t n = 0;
    for (; hex[2 * n] != '\0'; ++n) {
        auto nibble = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
        out[n] = static_cast<std::uint8_t>(nibble(hex[2 * n]) << 4 | nibble(hex[2 * n + 1]));
    }
    return n;
}

void fillPattern(std::uint8_t* bytes, std::size_t size, std::uint8_t start) {
    for (std::size_t i = 0; i < size; ++i) bytes[i] = static_cast<std::uint8_t>(start + 13 * i);
}

void test_backend_matches_build_choice() {
#if defined(LMCP_CRYPTO_PSA)
    TEST_ASSERT_EQUAL_STRING("PSA Crypto", lmcp::crypto::backendName());
#else
    TEST_ASSERT_EQUAL_STRING("Mbed TLS", lmcp::crypto::backendName());
#endif
}

// RFC 5869 SHA-256 cases, copied from Mbed TLS tests/suites/test_suite_hkdf.data.
// The third case has an empty salt and info.
void test_hkdf_matches_rfc5869_vectors() {
    struct Case { const char* ikm; const char* salt; const char* info; const char* okm; };
    const Case cases[] = {
        {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "000102030405060708090a0b0c",
         "f0f1f2f3f4f5f6f7f8f9",
         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"},
        {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
         "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
         "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
         "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"},
        {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "",
         "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"},
    };
    for (const Case& c : cases) {
        std::uint8_t ikm[128], salt[128], info[128], expected[128], okm[128];
        const std::size_t ikmSize = fromHex(c.ikm, ikm), saltSize = fromHex(c.salt, salt);
        const std::size_t infoSize = fromHex(c.info, info), okmSize = fromHex(c.okm, expected);
        TEST_ASSERT_TRUE(lmcp::crypto::hkdfSha256(salt, saltSize, ikm, ikmSize,
                                                  info, infoSize, okm, okmSize));
        TEST_ASSERT_EQUAL_MEMORY(expected, okm, okmSize);
    }
}

void test_hkdf_matches_full_mbedtls() {
    const mbedtls_md_info_t* sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    std::uint8_t secret[32], salt[32], info[6];
    fillPattern(secret, sizeof(secret), 1);
    fillPattern(salt, sizeof(salt), 0xa0);
    fillPattern(info, sizeof(info), 0);
    for (std::size_t length = 1; length <= 100; ++length) {
        std::uint8_t ours[100]{}, reference[100]{};
        TEST_ASSERT_TRUE(lmcp::crypto::hkdfSha256(salt, sizeof(salt), secret, sizeof(secret),
                                                  info, sizeof(info), ours, length));
        TEST_ASSERT_EQUAL_INT(0, mbedtls_hkdf(sha256, salt, sizeof(salt), secret, sizeof(secret),
                                              info, sizeof(info), reference, length));
        TEST_ASSERT_EQUAL_MEMORY(reference, ours, length);
    }
}

void test_hkdf_rejects_invalid_requests() {
    std::uint8_t secret[32]{}, output[8];
    TEST_ASSERT_FALSE(lmcp::crypto::hkdfSha256(nullptr, 0, secret, sizeof(secret),
                                               nullptr, 0, nullptr, sizeof(output)));
    // RFC 5869 limits the output to 255 hash blocks.
    static std::uint8_t tooLong[255 * 32 + 1];
    std::memset(tooLong, 0xaa, sizeof(tooLong));
    TEST_ASSERT_FALSE(lmcp::crypto::hkdfSha256(nullptr, 0, secret, sizeof(secret),
                                               nullptr, 0, tooLong, sizeof(tooLong)));
    for (std::uint8_t byte : tooLong) TEST_ASSERT_EQUAL_HEX8(0, byte);
}

// Every packet body size LMCP can send, with the 10 protected header bytes.
void test_ccm_matches_full_mbedtls_for_every_size() {
    std::uint8_t key[lmcp::crypto::AES_KEY_SIZE], nonce[lmcp::crypto::CCM_NONCE_SIZE], aad[10];
    fillPattern(key, sizeof(key), 0x40);
    fillPattern(nonce, sizeof(nonce), 0x10);
    fillPattern(aad, sizeof(aad), 0x01);
    mbedtls_ccm_context reference;
    mbedtls_ccm_init(&reference);
    TEST_ASSERT_EQUAL_INT(0, mbedtls_ccm_setkey(&reference, MBEDTLS_CIPHER_ID_AES, key, 128));
    for (std::size_t size = 0; size <= lmcp::crypto::CCM_MAX_DATA_SIZE; ++size) {
        std::uint8_t plain[255], ours[255], expected[255], opened[255];
        std::uint8_t tag[12], expectedTag[12];
        fillPattern(plain, size, static_cast<std::uint8_t>(size));
        TEST_ASSERT_TRUE(lmcp::crypto::ccmEncrypt(key, nonce, aad, sizeof(aad), plain, size, ours, tag));
        TEST_ASSERT_EQUAL_INT(0, mbedtls_ccm_encrypt_and_tag(&reference, size, nonce, sizeof(nonce),
                                                             aad, sizeof(aad), plain, expected,
                                                             expectedTag, sizeof(expectedTag)));
        if (size != 0) TEST_ASSERT_EQUAL_MEMORY(expected, ours, size);
        TEST_ASSERT_EQUAL_MEMORY(expectedTag, tag, sizeof(tag));
        TEST_ASSERT_TRUE(lmcp::crypto::ccmDecrypt(key, nonce, aad, sizeof(aad), ours, size, tag, opened));
        if (size != 0) TEST_ASSERT_EQUAL_MEMORY(plain, opened, size);
    }
    mbedtls_ccm_free(&reference);
}

// A failed check must not leave unauthenticated plaintext in the output.
void expectRejected(const std::uint8_t (&key)[16], const std::uint8_t (&nonce)[12],
                    const std::uint8_t* aad, const std::uint8_t* sealed,
                    const std::uint8_t (&tag)[12]) {
    std::uint8_t opened[20];
    std::memset(opened, 0xaa, sizeof(opened));
    TEST_ASSERT_FALSE(lmcp::crypto::ccmDecrypt(key, nonce, aad, 10, sealed, sizeof(opened), tag, opened));
    for (std::uint8_t byte : opened) TEST_ASSERT_EQUAL_HEX8(0, byte);
}

void test_ccm_rejects_any_change() {
    std::uint8_t key[16], nonce[12], aad[10], plain[20], sealed[20], tag[12];
    fillPattern(key, sizeof(key), 3);
    fillPattern(nonce, sizeof(nonce), 5);
    fillPattern(aad, sizeof(aad), 7);
    fillPattern(plain, sizeof(plain), 9);
    TEST_ASSERT_TRUE(lmcp::crypto::ccmEncrypt(key, nonce, aad, sizeof(aad), plain, sizeof(plain), sealed, tag));

    sealed[4] ^= 1; expectRejected(key, nonce, aad, sealed, tag); sealed[4] ^= 1;
    tag[11] ^= 1; expectRejected(key, nonce, aad, sealed, tag); tag[11] ^= 1;
    aad[0] ^= 1; expectRejected(key, nonce, aad, sealed, tag); aad[0] ^= 1;
    nonce[11] ^= 1; expectRejected(key, nonce, aad, sealed, tag); nonce[11] ^= 1;
    key[0] ^= 1; expectRejected(key, nonce, aad, sealed, tag); key[0] ^= 1;

    std::uint8_t opened[20];
    TEST_ASSERT_TRUE(lmcp::crypto::ccmDecrypt(key, nonce, aad, sizeof(aad), sealed, sizeof(sealed), tag, opened));
    TEST_ASSERT_EQUAL_MEMORY(plain, opened, sizeof(plain));
}

void test_ccm_encrypts_in_place_and_limits_size() {
    std::uint8_t key[16]{}, nonce[12]{}, aad[10]{}, buffer[256], copy[256], separate[256], tag[12], tag2[12];
    fillPattern(buffer, sizeof(buffer), 0x22);
    std::memcpy(copy, buffer, sizeof(copy));
    TEST_ASSERT_TRUE(lmcp::crypto::ccmEncrypt(key, nonce, aad, sizeof(aad), copy, 100, separate, tag));
    TEST_ASSERT_TRUE(lmcp::crypto::ccmEncrypt(key, nonce, aad, sizeof(aad), buffer, 100, buffer, tag2));
    TEST_ASSERT_EQUAL_MEMORY(separate, buffer, 100);
    TEST_ASSERT_EQUAL_MEMORY(tag, tag2, sizeof(tag));
    // One more byte than a whole packet is refused.
    TEST_ASSERT_FALSE(lmcp::crypto::ccmEncrypt(key, nonce, aad, sizeof(aad), copy, 256, separate, tag));
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_backend_matches_build_choice);
    RUN_TEST(test_hkdf_matches_rfc5869_vectors);
    RUN_TEST(test_hkdf_matches_full_mbedtls);
    RUN_TEST(test_hkdf_rejects_invalid_requests);
    RUN_TEST(test_ccm_matches_full_mbedtls_for_every_size);
    RUN_TEST(test_ccm_rejects_any_change);
    RUN_TEST(test_ccm_encrypts_in_place_and_limits_size);
    return UNITY_END();
}
