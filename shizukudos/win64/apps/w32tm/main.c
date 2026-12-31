/* SPDX-License-Identifier: GPL-2.0-only
 * w32tm: sets the clock from a network time server (SNTP, RFC 4330). Certificate validity checks are only as good as the
 * clock, and a PC's RTC is often wrong (dead battery, local time).
 *
 *   w32tm /resync [server[:port]]     one query, sets the clock when it is off by more than half a second
 *   w32tm /service                    Kernel64 starts this with the desktop: queries after 30 s, then every 6 hours
 *
 * SNTP is not authenticated. Someone on the network path can lie about the time; the floor below stops a lie from
 * reviving certificates that expired before this build was made.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <string.h>
#include "shzcrt.h"

#define NTP_TO_UNIX 2208988800ull
#define UNIX_TO_FILETIME 11644473600ull
#define FLOOR_FILETIME 134116992000000000ull            /* 2026-01-01 */

__declspec(dllimport) BOOLEAN NTAPI SystemFunction036(PVOID buffer, ULONG length);     /* RtlGenRandom */

static const char *const default_servers[] = { "time.cloudflare.com", "pool.ntp.org" };

static ULONGLONG now_filetime(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return (ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
}

static ULONGLONG ntp_to_filetime(const unsigned char *p)
{
    unsigned long long sec = (unsigned long)p[0] << 24 | (unsigned long)p[1] << 16 | (unsigned long)p[2] << 8 | p[3];
    const unsigned long long frac = (unsigned long)p[4] << 24 | (unsigned long)p[5] << 16 | (unsigned long)p[6] << 8 | p[7];
    if (sec < 0x80000000ull)
        sec += 0x100000000ull;                          /* NTP era 1, from 2036 */
    return (sec - NTP_TO_UNIX + UNIX_TO_FILETIME) * 10000000ull + (frac * 10000000ull >> 32);
}

/* 0: *offset is the correction in 100 ns units. */
static int query(const char *host, const char *port, long long *offset)
{
    struct addrinfo hints, *res = 0, *a;
    unsigned char req[48], rsp[68];
    LARGE_INTEGER freq, start, end;
    int result = -1;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, port, &hints, &res))
        return -1;
    for (a = res; a && result; a = a->ai_next) {
        SOCKET s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        DWORD timeout = 3000;
        ULONGLONG t1, t2, t3, t4;
        int n;
        if (s == INVALID_SOCKET)
            continue;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout);
        memset(req, 0, sizeof req);
        req[0] = 0x23;                                  /* LI 0, version 4, client */
        SystemFunction036(req + 40, 8);                 /* a random transmit stamp: the reply must echo it */
        if (connect(s, a->ai_addr, (int)a->ai_addrlen) == 0) {
            QueryPerformanceFrequency(&freq);
            t1 = now_filetime();
            QueryPerformanceCounter(&start);
            if (send(s, (const char *)req, sizeof req, 0) == sizeof req) {
                n = recv(s, (char *)rsp, sizeof rsp, 0);
                QueryPerformanceCounter(&end);
                t4 = t1 + (ULONGLONG)((end.QuadPart - start.QuadPart) * 10000000ll / freq.QuadPart);
                if (n >= 48 && (rsp[0] >> 6) != 3 && (rsp[0] & 7) == 4 && rsp[1] >= 1 && rsp[1] <= 15 &&
                    !memcmp(rsp + 24, req + 40, 8) && t4 - t1 < 40000000ull) {
                    t2 = ntp_to_filetime(rsp + 32);
                    t3 = ntp_to_filetime(rsp + 40);
                    if (t3 >= FLOOR_FILETIME && t3 >= t2) {
                        *offset = ((long long)(t2 - t1) + (long long)(t3 - t4)) / 2;
                        result = 0;
                    }
                }
            }
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    return result;
}

static int set_clock(long long offset)
{
    const ULONGLONG t = now_filetime() + (ULONGLONG)offset;
    FILETIME ft;
    SYSTEMTIME st;
    ft.dwLowDateTime = (DWORD)t;
    ft.dwHighDateTime = (DWORD)(t >> 32);
    return FileTimeToSystemTime(&ft, &st) && SetSystemTime(&st) ? 0 : -1;
}

/* spec: "host", "host:port" or 0 for the default list. */
static int resync(const char *spec)
{
    char host[256];
    const char *port = "123";
    long long offset = 0;
    unsigned i;
    int got = -1;
    if (spec) {
        char *colon;
        snprintf(host, sizeof host, "%s", spec);
        colon = strrchr(host, ':');
        if (colon && colon == strchr(host, ':')) {      /* a bare IPv6 address has several colons: no port there */
            *colon = 0;
            port = colon + 1;
        }
        got = query(host, port, &offset);
    } else {
        for (i = 0; i < sizeof default_servers / sizeof default_servers[0] && got; ++i)
            got = query(default_servers[i], port, &offset);
    }
    if (got) {
        printf("w32tm: no usable time server\n");
        return 1;
    }
    printf("w32tm: the clock is off by %lld ms\n", offset / 10000);
    if (offset > 5000000 || offset < -5000000) {
        if (set_clock(offset)) {
            printf("w32tm: cannot set the clock: error %lu\n", (unsigned long)GetLastError());
            return 1;
        }
        printf("w32tm: clock set\n");
    }
    return 0;
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    if (argc < 2 || (strcmp(argv[1], "/resync") && strcmp(argv[1], "/service"))) {
        printf("usage: w32tm /resync [server[:port]] | /service\n");
        return 2;
    }
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return 1;
    if (!strcmp(argv[1], "/resync"))
        return resync(argc > 2 ? argv[2] : 0);
    DWORD wait = 30000, retry = 60000;
    for (;;) {
        Sleep(wait);
        if (resync(0)) {
            wait = retry;                               /* offline: try again, less and less often */
            retry = retry < 1800000 ? retry * 2 : 3600000;
        } else {
            wait = 6 * 3600 * 1000;
            retry = 60000;
        }
    }
}
