/* SPDX-License-Identifier: GPL-2.0-only
 * msvcrt.dll: the entry points of the classic C runtime that differ from the universal one. mingw-w64's default start-up
 * code imports these; the rest of the runtime is forwarded to ucrtbase.dll (module.json).
 *
 * The classic FILE is a different structure from ucrtbase's stream, so the three standard streams handed out by
 * __iob_func are placeholders that fprintf, vfprintf and fwrite translate back. Any other stream is ucrtbase's. */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#define DLLAPI __declspec(dllexport)
#define UCRT __declspec(dllimport)

typedef void (*crt_fn)(void);
typedef struct { char *ptr; int cnt; char *base; int flag, file, charbuf, bufsiz; char *tmpfname; } msvcrt_file;

int _commode;
int _fmode;
char **__initenv;

UCRT int _configure_narrow_argv(int mode);
UCRT int _initialize_narrow_environment(void);
UCRT int *__p___argc(void);
UCRT char ***__p___argv(void);
UCRT char ***__p__environ(void);
UCRT void _set_app_type(int type);
UCRT int _crt_atexit(crt_fn fn);
UCRT __declspec(noreturn) void _exit(int code);
UCRT void *__acrt_iob_func(unsigned index);
UCRT int __stdio_common_vfprintf(uint64_t options, void *stream, const char *format, void *locale, va_list args);
UCRT size_t __cdecl fwrite(const void *data, size_t size, size_t count, void *stream);

static msvcrt_file g_iob[3] = { { 0, 0, 0, 0, 0, 0, 0, 0 }, { 0, 0, 0, 0, 1, 0, 0, 0 }, { 0, 0, 0, 0, 2, 0, 0, 0 } };

/* A placeholder becomes the standard stream it stands for. Any other pointer is already a ucrtbase stream: a program can
 * open a file through ucrtbase and, depending on its link order, write to it through msvcrt.fwrite. */
static void *stream_of(msvcrt_file *f)
{
    unsigned i;
    for (i = 0; i < 3; ++i)
        if (f == &g_iob[i]) return __acrt_iob_func(i);
    return f;
}

DLLAPI msvcrt_file *__cdecl __iob_func(void) { return g_iob; }

DLLAPI int __cdecl __getmainargs(int *argc, char ***argv, char ***env, int expand_wildcards, void *startup)
{
    (void)startup;
    if (_configure_narrow_argv(expand_wildcards ? 2 : 1) || _initialize_narrow_environment()) return -1;
    *argc = *__p___argc();
    *argv = *__p___argv();
    *env = __initenv = *__p__environ();
    return 0;
}

DLLAPI void __cdecl __set_app_type(int type) { _set_app_type(type); }

DLLAPI void __cdecl _amsg_exit(int code) { (void)code; _exit(255); }

DLLAPI crt_fn __cdecl _onexit(crt_fn fn) { return _crt_atexit(fn) ? 0 : fn; }

DLLAPI int __cdecl vfprintf(msvcrt_file *f, const char *format, va_list args)
{
    return __stdio_common_vfprintf(0, stream_of(f), format, 0, args);
}

DLLAPI int __cdecl fprintf(msvcrt_file *f, const char *format, ...)
{
    va_list args;
    int n;
    va_start(args, format);
    n = vfprintf(f, format, args);
    va_end(args);
    return n;
}

DLLAPI size_t __cdecl shz_msvcrt_fwrite(const void *data, size_t size, size_t count, msvcrt_file *f)
{
    return fwrite(data, size, count, stream_of(f));
}
