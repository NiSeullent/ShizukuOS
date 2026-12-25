/* SPDX-License-Identifier: GPL-2.0-only
 * The few C-library functions Mbed TLS and schannel.c need that ntdll.dll does not export (this DLL links no CRT).
 */
#include <stdarg.h>
#include <stddef.h>
#include <string.h>

void *memchr(const void *s, int c, size_t n)
{
    const unsigned char *p = s;
    for (; n; --n, ++p) if (*p == (unsigned char)c) return (void *)p;
    return 0;
}

char *strchr(const char *s, int c)
{
    for (;; ++s) {
        if (*s == (char)c) return (char *)s;
        if (!*s) return 0;
    }
}

char *strstr(const char *haystack, const char *needle)
{
    const size_t n = strlen(needle);
    if (!n) return (char *)haystack;
    for (; *haystack; ++haystack) {
        size_t i = 0;
        while (i < n && haystack[i] == needle[i]) ++i;
        if (i == n) return (char *)haystack;
    }
    return 0;
}

/* Mbed TLS compiles its Windows snprintf wrapper even though nothing that formats text is configured (no error strings,
 * certificate descriptions or debug output are used). It answers "did not fit" with an empty string. */
int vsnprintf_s(char *s, size_t size, size_t count, const char *format, va_list arg)
{
    (void)count; (void)format; (void)arg;
    if (s && size) s[0] = 0;
    return -1;
}
