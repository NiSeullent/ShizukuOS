/* SPDX-License-Identifier: GPL-2.0-only */
/* The part of the C runtime that mingw-w64 normally takes from its own static libraries. The graphics libraries link
 * against the Shizuku ucrtbase instead (-nostdlib), which exports the UCRT __stdio_common_* entry points but not the
 * printf/scanf-family wrappers around them. Linked from a static archive so none of these names is re-exported by the
 * library DLLs. No <stdio.h> here: its inline wrappers would collide with these definitions. */
#include <stdarg.h>
#include <stddef.h>

typedef struct shim_file shim_file;
int __stdio_common_vsprintf(unsigned long long, char *, size_t, const char *, void *, va_list);
int __stdio_common_vsscanf(unsigned long long, const char *, size_t, const char *, void *, va_list);
int __stdio_common_vfprintf(unsigned long long, shim_file *, const char *, void *, va_list);
int __stdio_common_vfscanf(unsigned long long, shim_file *, const char *, void *, va_list);
shim_file *__acrt_iob_func(unsigned);
shim_file *fopen(const char *, const char *);
int _open(const char *, int, ...);
int _close(int);
int _read(int, void *, unsigned);
int _write(int, const void *, unsigned);
double sin(double);
double cos(double);
float sinf(float);
float cosf(float);
__declspec(noreturn) void abort(void);
__declspec(dllimport) void OutputDebugStringA(const char *);

#define SHIM_LEGACY_NULL_TERMINATION 1ull /* sprintf, _vsnprintf */
#define SHIM_STANDARD_SNPRINTF 2ull       /* C99 snprintf: always terminate, return the needed length */

int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap)
{
    return __stdio_common_vsprintf(SHIM_STANDARD_SNPRINTF, buf, cap, fmt, 0, ap);
}

int snprintf(char *buf, size_t cap, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return r;
}

int sprintf(char *buf, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vsprintf(SHIM_LEGACY_NULL_TERMINATION, buf, (size_t)-1, fmt, 0, ap);
    va_end(ap);
    return r;
}

int sscanf(const char *buf, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vsscanf(0, buf, (size_t)-1, fmt, 0, ap);
    va_end(ap);
    return r;
}

int fprintf(shim_file *f, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vfprintf(0, f, fmt, 0, ap);
    va_end(ap);
    return r;
}

int printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vfprintf(0, __acrt_iob_func(1), fmt, 0, ap);
    va_end(ap);
    return r;
}

int fscanf(shim_file *f, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vfscanf(0, f, fmt, 0, ap);
    va_end(ap);
    return r;
}

void _assert(const char *message, const char *file, unsigned line)
{
    char text[512];
    snprintf(text, sizeof text, "assertion failed: %s (%s:%u)\n", message, file, line);
    OutputDebugStringA(text);
    abort();
}
/* <assert.h> declares _assert dllimport, so callers go through this pointer instead of the function */
void (*shim_imp_assert)(const char *, const char *, unsigned) __asm__("__imp__assert") = _assert;

/* built with -fno-builtin, so the compiler cannot fold these two calls back into a call to sincos itself */
void sincos(double x, double *s, double *c)
{
    *s = sin(x);
    *c = cos(x);
}

void sincosf(float x, float *s, float *c)
{
    *s = sinf(x);
    *c = cosf(x);
}

/* POSIX spellings used by zlib's gzio and minizip */
int open(const char *path, int flags, ...)
{
    va_list ap;
    va_start(ap, flags);
    int mode = va_arg(ap, int);
    va_end(ap);
    return _open(path, flags, mode);
}
int close(int fd) { return _close(fd); }
int read(int fd, void *buf, unsigned n) { return _read(fd, buf, n); }
int write(int fd, const void *buf, unsigned n) { return _write(fd, buf, n); }
shim_file *fopen64(const char *name, const char *mode) { return fopen(name, mode); }
