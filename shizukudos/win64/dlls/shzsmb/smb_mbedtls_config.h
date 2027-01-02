/* SPDX-License-Identifier: GPL-2.0-only
 * Mbed TLS configuration of shzsmb.dll: primitives only (no TLS, no X.509, no public keys). Used by win64/tools/smbcrypto.py
 * and by host_tests/.
 */
#ifndef SMB_MBEDTLS_CONFIG_H
#define SMB_MBEDTLS_CONFIG_H
#define MBEDTLS_HAVE_ASM
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_NO_STD_FUNCTIONS
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_PLATFORM_CALLOC_MACRO smb_mbed_calloc
#define MBEDTLS_PLATFORM_FREE_MACRO smb_mbed_free
#define MBEDTLS_AES_C
#define MBEDTLS_AESNI_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_CMAC_C
#define MBEDTLS_CCM_C
#define MBEDTLS_GCM_C
#define MBEDTLS_MD_C
#define MBEDTLS_MD5_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA384_C
#define MBEDTLS_SHA512_C
#include <stddef.h>
void *smb_mbed_calloc(size_t count, size_t size);
void smb_mbed_free(void *p);
#endif
