/* SPDX-License-Identifier: GPL-2.0-only
 * Interfaces between the parts of secur32's Schannel package.
 */
#ifndef SHZ_TLS_INTERNAL_H
#define SHZ_TLS_INTERNAL_H
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#define MBEDTLS_ERR_SSL_HW_ACCEL_FAILED_ (-0x7F80)      /* what a failed system RNG returns into the library */

/* tls_port.c */
int shz_tls_engine_start(void);                          /* locks + PSA; 0 on failure */
int shz_tls_random(void *ctx, unsigned char *out, size_t len);

/* trust.c: the bundled public roots plus the certificates of the Windows ROOT stores */
int shz_tls_load_trust(mbedtls_x509_crt *chain);         /* returns the number of anchors parsed */
#endif
