/* SPDX-License-Identifier: GPL-2.0-only
 * Mbed TLS platform layer of secur32.dll: memory from the process heap, UTC time from the system clock, slim locks,
 * and every random byte from the system generator (BCryptGenRandom -> kernel64/krandom.c). There is no fallback: if the
 * system generator fails, the handshake fails.
 */
#include "nt.h"
#include <bcrypt.h>
#include <string.h>
#include "tls_internal.h"
#include <mbedtls/threading.h>
#include <mbedtls/platform_time.h>
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>

void *shz_tls_calloc(size_t count, size_t size)
{
    if (size && count > (size_t)-1 / size) return 0;
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, count * size);
}

void shz_tls_free(void *block) { if (block) HeapFree(GetProcessHeap(), 0, block); }

/* ---------------------------------------------------------------- time */
#define EPOCH_DIFFERENCE_100NS 116444736000000000ull       /* 1601-01-01 .. 1970-01-01 */

static uint64_t unix_100ns(void)
{
    FILETIME ft;
    uint64_t t;
    GetSystemTimeAsFileTime(&ft);
    t = (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
    return t > EPOCH_DIFFERENCE_100NS ? t - EPOCH_DIFFERENCE_100NS : 0;
}

long long shz_tls_time(long long *out)
{
    const long long t = (long long)(unix_100ns() / 10000000u);
    if (out) *out = t;
    return t;
}

mbedtls_ms_time_t mbedtls_ms_time(void) { return (mbedtls_ms_time_t)GetTickCount64(); }

/* Broken-down UTC time for the certificate validity check. */
struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *tt, struct tm *tm_buf)
{
    FILETIME ft;
    SYSTEMTIME st;
    uint64_t t;
    if (!tt || !tm_buf || *tt < 0) return 0;
    t = (uint64_t)*tt * 10000000u + EPOCH_DIFFERENCE_100NS;
    ft.dwLowDateTime = (DWORD)t;
    ft.dwHighDateTime = (DWORD)(t >> 32);
    if (!FileTimeToSystemTime(&ft, &st)) return 0;
    memset(tm_buf, 0, sizeof *tm_buf);
    tm_buf->tm_year = st.wYear - 1900;
    tm_buf->tm_mon = st.wMonth - 1;
    tm_buf->tm_mday = st.wDay;
    tm_buf->tm_hour = st.wHour;
    tm_buf->tm_min = st.wMinute;
    tm_buf->tm_sec = st.wSecond;
    tm_buf->tm_wday = st.wDayOfWeek;
    return tm_buf;
}

/* ---------------------------------------------------------------- locks */
static void mutex_init(mbedtls_threading_mutex_t *m) { InitializeSRWLock((PSRWLOCK)&m->srw); }
static void mutex_free(mbedtls_threading_mutex_t *m) { (void)m; }
static int mutex_lock(mbedtls_threading_mutex_t *m) { AcquireSRWLockExclusive((PSRWLOCK)&m->srw); return 0; }
static int mutex_unlock(mbedtls_threading_mutex_t *m) { ReleaseSRWLockExclusive((PSRWLOCK)&m->srw); return 0; }

/* ---------------------------------------------------------------- randomness */
int shz_tls_random(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    while (len) {
        const ULONG n = len > 0x10000 ? 0x10000 : (ULONG)len;
        if (BCryptGenRandom(0, out, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return MBEDTLS_ERR_SSL_HW_ACCEL_FAILED_;
        out += n;
        len -= n;
    }
    return 0;
}

psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context, uint8_t *output,
                                             size_t output_size, size_t *output_length)
{
    (void)context;
    if (shz_tls_random(0, output, output_size)) return PSA_ERROR_INSUFFICIENT_ENTROPY;
    *output_length = output_size;
    return PSA_SUCCESS;
}

/* ---------------------------------------------------------------- one-time library setup */
static INIT_ONCE engine_once = INIT_ONCE_STATIC_INIT;
static int engine_ok;

static BOOL CALLBACK engine_setup(PINIT_ONCE once, PVOID param, PVOID *context)
{
    (void)once; (void)param; (void)context;
    mbedtls_threading_set_alt(mutex_init, mutex_free, mutex_lock, mutex_unlock);
    engine_ok = psa_crypto_init() == PSA_SUCCESS;
    return TRUE;
}

int shz_tls_engine_start(void)
{
    InitOnceExecuteOnce(&engine_once, engine_setup, 0, 0);
    return engine_ok;
}
