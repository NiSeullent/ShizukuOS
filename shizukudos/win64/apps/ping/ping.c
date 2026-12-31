/* SPDX-License-Identifier: GPL-2.0-only
 * ping.exe: ICMP/ICMPv6 echo through the IP Helper API (IcmpSendEcho, Icmp6SendEcho2).
 * ping [-4] [-6] [-t] [-n count] [-l size] [-w timeout_ms] host. Without -4/-6 the first address getaddrinfo returns is used.
 * The reply's TTL is not shown: the kernel does not report it. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include "shzargs.h"

static unsigned long number(const char *s, int *ok)
{
    unsigned long v = 0;
    *ok = *s != 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9' || v > 100000000ul) { *ok = 0; return 0; }
        v = v * 10 + (unsigned)(*s - '0');
    }
    return v;
}

static int usage(void)
{
    printf("Usage: ping [-4] [-6] [-t] [-n count] [-l size] [-w timeout] target\n");
    return 1;
}

int main(void)
{
    int argc = 0, i, forever = 0, ok, family = AF_UNSPEC, v6;
    char **argv = shz_args(&argc);
    const char *target = 0;
    unsigned long count = 4, size = 32, timeout = 4000, sent = 0, received = 0, seq;
    unsigned long min = ~0ul, max = 0, total = 0;
    struct addrinfo hints, *res = 0;
    WSADATA wsa;
    IPAddr dst = 0;
    struct sockaddr_in6 dst6;
    HANDLE h;
    char text[64];
    static unsigned char reply[sizeof(ICMPV6_ECHO_REPLY) + sizeof(ICMP_ECHO_REPLY) + 8192 + 16];
    static unsigned char data[8192];

    for (i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if ((*a == '-' || *a == '/') && a[1] && !a[2]) {
            const char c = a[1] | 32;
            if (c == 't') { forever = 1; continue; }
            if (c == '4') { family = AF_INET; continue; }
            if (c == '6') { family = AF_INET6; continue; }
            if ((c == 'n' || c == 'l' || c == 'w') && i + 1 < argc) {
                const unsigned long v = number(argv[++i], &ok);
                if (!ok) return usage();
                if (c == 'n') count = v; else if (c == 'l') size = v; else timeout = v;
                continue;
            }
            return usage();
        }
        if (target) return usage();
        target = a;
    }
    if (!target || !count || size > 8192) return usage();

    if (WSAStartup(MAKEWORD(2, 2), &wsa)) { printf("ping: no network stack\n"); return 1; }
    memset(&hints, 0, sizeof hints);
    hints.ai_family = family;
    if (getaddrinfo(target, 0, &hints, &res) || !res ||
        getnameinfo(res->ai_addr, (socklen_t)res->ai_addrlen, text, sizeof text, 0, 0, NI_NUMERICHOST)) {
        printf("Ping request could not find host %s.\n", target);
        return 1;
    }
    v6 = res->ai_family == AF_INET6;
    memset(&dst6, 0, sizeof dst6);
    if (v6) memcpy(&dst6, res->ai_addr, sizeof dst6);
    else dst = ((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
    h = v6 ? Icmp6CreateFile() : IcmpCreateFile();
    if (h == INVALID_HANDLE_VALUE) { printf("ping: cannot open ICMP (error %u)\n", (unsigned)GetLastError()); return 1; }
    printf("\nPinging %s [%s] with %u bytes of data:\n", target, text, (unsigned)size);
    for (seq = 0; forever || seq < count; ++seq) {
        const ULONGLONG start = GetTickCount64();
        DWORD n;
        ++sent;
        n = v6 ? Icmp6SendEcho2(h, 0, 0, 0, 0, &dst6, data, (WORD)size, 0, reply, sizeof reply, timeout)
               : IcmpSendEcho(h, dst, data, (WORD)size, 0, reply, sizeof reply, timeout);
        if (n && v6) {
            const ICMPV6_ECHO_REPLY *r = (const ICMPV6_ECHO_REPLY *)reply;    /* RoundTripTime is at the Windows offset */
            const unsigned rtt = r->RoundTripTime;
            ++received;
            if (rtt < min) min = rtt;
            if (rtt > max) max = rtt;
            total += rtt;
            printf("Reply from %s: time%s%ums\n", text, rtt ? "=" : "<", rtt ? rtt : 1);
        } else if (n) {
            const ICMP_ECHO_REPLY *r = (const ICMP_ECHO_REPLY *)reply;
            ++received;
            if (r->RoundTripTime < min) min = r->RoundTripTime;
            if (r->RoundTripTime > max) max = r->RoundTripTime;
            total += r->RoundTripTime;
            printf("Reply from %s: bytes=%u time%s%ums\n", text, (unsigned)r->DataSize, r->RoundTripTime ? "=" : "<",
                   r->RoundTripTime ? (unsigned)r->RoundTripTime : 1);
        } else {
            const DWORD e = GetLastError();
            if (e == 11010) printf("Request timed out.\n");
            else if (e == 11002) printf("Destination net unreachable.\n");
            else if (e == 11003) printf("Destination host unreachable.\n");
            else printf("PING: transmit failed. General failure. (%u)\n", (unsigned)e);
        }
        if (forever || seq + 1 < count) {
            const ULONGLONG used = GetTickCount64() - start;
            if (used < 1000) Sleep((DWORD)(1000 - used));
        }
    }
    printf("\nPing statistics for %s:\n    Packets: Sent = %u, Received = %u, Lost = %u (%u%% loss),\n", text, (unsigned)sent,
           (unsigned)received, (unsigned)(sent - received), (unsigned)((sent - received) * 100 / sent));
    if (received)
        printf("Approximate round trip times in milli-seconds:\n    Minimum = %ums, Maximum = %ums, Average = %ums\n",
               (unsigned)min, (unsigned)max, (unsigned)(total / received));
    IcmpCloseHandle(h);
    return received ? 0 : 1;
}
