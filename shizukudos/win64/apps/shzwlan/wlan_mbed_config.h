/* SPDX-License-Identifier: GPL-2.0-only
 * Mbed TLS configuration of shzwlan.exe: the primitives of WPA2/WPA3-Personal only (HMAC-SHA1/SHA-256, PBKDF2, AES,
 * AES-CMAC, AES key unwrap, P-256 arithmetic). No TLS, no X.509, no entropy or DRBG of its own (random numbers are
 * the kernel's, shz_rand.h). On Windows/Shizuku the allocator is the process heap. */
#ifndef SHZ_WLAN_MBED_CONFIG_H
#define SHZ_WLAN_MBED_CONFIG_H

#define MBEDTLS_HAVE_ASM
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#ifdef _WIN32
#define MBEDTLS_PLATFORM_NO_STD_FUNCTIONS
#define MBEDTLS_PLATFORM_CALLOC_MACRO wl_mbed_calloc
#define MBEDTLS_PLATFORM_FREE_MACRO wl_mbed_free
#include <stddef.h>
void *wl_mbed_calloc(size_t n, size_t m);
void wl_mbed_free(void *p);
#endif

#define MBEDTLS_AES_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_CMAC_C
#define MBEDTLS_NIST_KW_C
#define MBEDTLS_MD_C
#define MBEDTLS_SHA1_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_PKCS5_C
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM

#endif
