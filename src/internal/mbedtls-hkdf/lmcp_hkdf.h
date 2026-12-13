#pragma once

// HKDF from Mbed TLS 3.6.8 under LMCP names. Board packages such as
// Arduino-ESP32 build Mbed TLS without MBEDTLS_HKDF_C, so mbedtls_hkdf() is
// missing there. These functions need only the HMAC functions that every
// Mbed TLS build provides. See README.md in this directory.

#include <stddef.h>
#include "mbedtls/md.h"

#ifdef __cplusplus
extern "C" {
#endif

// Same inputs, outputs and error codes as mbedtls_hkdf().
int lmcp_mbedtls_hkdf(const mbedtls_md_info_t *md, const unsigned char *salt,
                      size_t salt_len, const unsigned char *ikm, size_t ikm_len,
                      const unsigned char *info, size_t info_len,
                      unsigned char *okm, size_t okm_len);
int lmcp_mbedtls_hkdf_extract(const mbedtls_md_info_t *md,
                              const unsigned char *salt, size_t salt_len,
                              const unsigned char *ikm, size_t ikm_len,
                              unsigned char *prk);
int lmcp_mbedtls_hkdf_expand(const mbedtls_md_info_t *md, const unsigned char *prk,
                             size_t prk_len, const unsigned char *info,
                             size_t info_len, unsigned char *okm, size_t okm_len);

#ifdef __cplusplus
}
#endif
