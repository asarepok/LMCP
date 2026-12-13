#ifndef LMCP_CRYPTO_BACKEND_H
#define LMCP_CRYPTO_BACKEND_H

/* Chooses how LMCP calls Mbed TLS. Shared by C and C++ files. See Crypto.h. */

#include "mbedtls/version.h"

#if defined(LMCP_CRYPTO_PSA) && defined(LMCP_CRYPTO_MBEDTLS)
#error "Define only one of LMCP_CRYPTO_PSA and LMCP_CRYPTO_MBEDTLS."
#endif

#if !defined(LMCP_CRYPTO_PSA) && !defined(LMCP_CRYPTO_MBEDTLS)
#if MBEDTLS_VERSION_MAJOR >= 4
#define LMCP_CRYPTO_PSA 1
#else
#define LMCP_CRYPTO_MBEDTLS 1
#endif
#endif

#endif
