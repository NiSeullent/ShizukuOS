/* SPDX-License-Identifier: GPL-2.0-only
 * Mbed TLS mutex type (MBEDTLS_THREADING_ALT): a slim reader/writer lock used exclusively (tls_port.c).
 */
#ifndef SHZ_THREADING_ALT_H
#define SHZ_THREADING_ALT_H
typedef struct mbedtls_threading_mutex_t { void *srw; } mbedtls_threading_mutex_t;
#endif
