/* SPDX-License-Identifier: GPL-2.0-only
 * The platform functions tls_config.h names for Mbed TLS (implemented in tls_port.c).
 */
#ifndef SHZ_TLS_PORT_H
#define SHZ_TLS_PORT_H
#include <stddef.h>

void *shz_tls_calloc(size_t count, size_t size);
void shz_tls_free(void *block);
long long shz_tls_time(long long *out);         /* seconds since 1970 (UTC) */
#endif
