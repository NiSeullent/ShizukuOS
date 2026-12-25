/* SPDX-License-Identifier: GPL-2.0-only
 * The process command line split by shell32's CommandLineToArgvW rules (quotes and backslash escapes), as UTF-8, for
 * console programs whose arguments carry quoted text (ShzStart's argv only splits at spaces and whole-argument quotes).
 * Link with shell32. */
#ifndef SHZARGS_H
#define SHZARGS_H
#include <windows.h>
#include <shellapi.h>
#include "shzcrt.h"

static inline char **shz_args(int *argc)
{
    int n = 0, i;
    LPWSTR *w = CommandLineToArgvW(GetCommandLineW(), &n);
    char **a;
    *argc = 0;
    if (!w) return 0;
    a = calloc((size_t)n + 1, sizeof *a);
    for (i = 0; a && i < n; ++i) {
        const int len = WideCharToMultiByte(CP_UTF8, 0, w[i], -1, 0, 0, 0, 0);
        a[i] = malloc((size_t)len + 1);
        if (!a[i]) return 0;
        WideCharToMultiByte(CP_UTF8, 0, w[i], -1, a[i], len, 0, 0);
    }
    LocalFree(w);
    if (a) *argc = n;
    return a;
}
#endif
