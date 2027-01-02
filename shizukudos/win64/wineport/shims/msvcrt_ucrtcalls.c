/* SPDX-License-Identifier: GPL-2.0-only
 * Linked into msvcrt.dll only. The shared Wine glue (winecrt0) is compiled against the universal CRT headers, so its
 * debug output calls two ucrtbase-style entry points; msvcrt is its own C runtime and provides them on its own stdio. */
#include <stdarg.h>
#include <stddef.h>

typedef struct _iobuf FILE_;
typedef void *locale_;

/* msvcrt's own functions (file.c, wcs.c) */
struct shz_iobuf { char *ptr; int cnt; char *base; int flag, file, charbuf, bufsiz; char *tmpfname; };
extern struct shz_iobuf *__cdecl __iob_func(void);
extern int __cdecl _vsnprintf_l(char *, size_t, const char *, locale_, va_list);
extern int __cdecl _vscprintf_l(const char *, locale_, va_list);

FILE_ *__cdecl __acrt_iob_func(unsigned int i)
{
    return (FILE_ *)&__iob_func()[i];
}

int __cdecl __stdio_common_vsprintf(unsigned long long options, char *buf, size_t len, const char *format,
                                    locale_ locale, va_list args)
{
    va_list count_args;
    int n;
    if (!(options & 2)) return _vsnprintf_l(buf, len, format, locale, args);    /* legacy behaviour: -1 if truncated */
    va_copy(count_args, args);                                                  /* C99 snprintf behaviour */
    n = _vscprintf_l(format, locale, count_args);
    va_end(count_args);
    if (buf && len) {
        _vsnprintf_l(buf, len, format, locale, args);
        if (n < 0 || (size_t)n >= len) buf[len - 1] = 0;
    }
    return n;
}
