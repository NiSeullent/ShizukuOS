/* SPDX-License-Identifier: GPL-2.0-only
 * The platform hooks of the shared Mbed TLS configuration (win64/dlls/secur32/tls_config.h) for the Sandbox program. */
#include <windows.h>
#include <bcrypt.h>
#include <stdarg.h>
#include <stddef.h>
#include <psa/crypto.h>

void *shz_tls_calloc(size_t n, size_t size)
{
    if (size && n > (size_t)-1 / size) return NULL;
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n && size ? n * size : 1);
}

void shz_tls_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

/* Every random byte comes from the system generator; there is no fallback. */
psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context, uint8_t *output,
                                             size_t output_size, size_t *output_length)
{
    (void)context;
    if (output_size > 0x100000 || BCryptGenRandom(NULL, output, (ULONG)output_size, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    *output_length = output_size;
    return PSA_SUCCESS;
}

/* Mbed TLS builds its Windows snprintf wrapper although nothing configured formats text. */
int vsnprintf_s(char *s, size_t size, size_t count, const char *format, va_list arg)
{
    (void)count; (void)format; (void)arg;
    if (s && size) s[0] = 0;
    return -1;
}
