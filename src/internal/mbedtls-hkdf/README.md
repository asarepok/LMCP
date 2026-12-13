HKDF from Mbed TLS 3.6.8, from https://github.com/Mbed-TLS/mbedtls (`library/hkdf.c`).

Board packages such as Arduino-ESP32 2.0.x build Mbed TLS without `MBEDTLS_HKDF_C`,
so `mbedtls_hkdf()` is not available on the device. This copy uses only the HMAC
functions that every Mbed TLS 2 and 3 build provides. See `../Crypto.h` for how LMCP
chooses between this copy and PSA Crypto.

Changes from the original file:

- `#include "common.h"` is removed, and the `MBEDTLS_HKDF_C` guard is replaced by
  `LMCP_CRYPTO_MBEDTLS` from `../CryptoBackend.h`. The board's Mbed TLS often does
  not define `MBEDTLS_HKDF_C`. Mbed TLS 4 makes the HMAC functions this file uses
  private, so LMCP uses PSA Crypto's HKDF there and this file builds to nothing.
- The functions are renamed with an `lmcp_` prefix so they cannot clash with a
  board package that does include HKDF.
- `lmcp_hkdf.h` declares the renamed functions.

The function bodies are unchanged. The computer tests check this copy against the
RFC 5869 SHA-256 test vectors from Mbed TLS's `test_suite_hkdf.data` and against
`mbedtls_hkdf()` from the full Mbed TLS build.

See LICENSE for the original licence. LMCP uses this file under Apache-2.0.
