/* SPDX-License-Identifier: GPL-2.0-only
 * The few POSIX names FFmpeg's libavutil refers to that mingw-w64 takes from its own static runtime. */
#include <windows.h>
#include <errno.h>
#include <stdio.h>
#include <sys/time.h>
#include <unistd.h>

int __cdecl mkstemp(char *name_template);

int __cdecl mkstemp(char *name_template)
{
    (void)name_template;
    errno = EACCES;               /* nothing in the engine creates temporary files */
    return -1;
}

FILE *__cdecl fdopen(int fd, const char *mode) { return _fdopen(fd, mode); }
int __cdecl isatty(int fd) { (void)fd; return 0; }

int __cdecl gettimeofday(struct timeval *tv, void *tz)
{
    FILETIME ft;
    unsigned long long t;
    (void)tz;
    GetSystemTimeAsFileTime(&ft);
    t = ((unsigned long long)ft.dwHighDateTime << 32 | ft.dwLowDateTime) - 116444736000000000ull;
    tv->tv_sec = (long)(t / 10000000u);
    tv->tv_usec = (long)(t / 10u % 1000000u);
    return 0;
}

int __cdecl usleep(useconds_t us) { Sleep((DWORD)((us + 999u) / 1000u)); return 0; }
