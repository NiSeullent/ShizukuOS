/* SPDX-License-Identifier: GPL-2.0-only
 * IPv6 through ws2_32 / iphlpapi / winhttp and the kernel stack. The loopback part needs no NIC. With a NIC the test looks
 * at what the network offers: no router advertisement (link-local only: global destinations must fail at once), QEMU's
 * SLIRP router (fec0::/64) or the scripted router + host of tests/run_k64_net6.py (2001:db8:1::/64), where DNS over IPv6,
 * UDP, TCP, path MTU discovery and the IPv6-to-IPv4 fallback are exercised on the wire. Exit 0 = every check passed. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "nettest.h"
#include <winhttp.h>
#include <iphlpapi.h>
#include <icmpapi.h>

struct ip6_addr_info { unsigned char addr[16]; unsigned char prefix_len, state, origin, pad; ULONG preferred_secs, valid_secs; };
struct net6_info {                              /* NtShzNetQuery(6), kernel64/net.h struct shz_net6_info */
    ULONG flags, naddr, ndns, mtu, hop_limit, router_secs;
    struct ip6_addr_info addr[8];
    unsigned char gateway[16];
    unsigned char dns[2][16];
    ULONG rx, tx, bad_csum, dropped, ns_tx, na_tx, rs_tx, ra_rx;
};

static int net6_query(struct net6_info *in)
{
    ULONG ret = 0;
    memset(in, 0, sizeof *in);
    return NtShzNetQuery(6, in, sizeof *in, &ret) == 0 && ret == sizeof *in;
}

static struct sockaddr_in6 sa6(const char *text, unsigned short port, ULONG scope)
{
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(port);
    a.sin6_scope_id = scope;
    if (inet_pton(AF_INET6, text, &a.sin6_addr) != 1) { printf("FAIL: inet_pton %s\n", text); ++g_bad; }
    return a;
}
static struct sockaddr_in sa4(const char *text, unsigned short port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = inet_addr(text);
    return a;
}
static const char *text_of(const void *sa)
{
    static char buf[4][80];
    static int k;
    char *b = buf[k++ & 3];
    const int len = ((const struct sockaddr *)sa)->sa_family == AF_INET6 ? (int)sizeof(struct sockaddr_in6) : (int)sizeof(struct sockaddr_in);
    if (getnameinfo(sa, len, b, 80, 0, 0, NI_NUMERICHOST)) strcpy(b, "?");
    return b;
}

static void set_timeouts(SOCKET s, DWORD ms)
{
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof ms);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&ms, sizeof ms);
}

static SOCKET tcp6_listener(const char *addr, int v6only, unsigned short *port)
{
    SOCKET l = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in6 a = sa6(addr, 0, 0);
    int len = sizeof a;
    DWORD off = 0;
    if (l == INVALID_SOCKET) return l;
    if (!v6only && setsockopt(l, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof off)) return INVALID_SOCKET;
    if (bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 8) || getsockname(l, (struct sockaddr *)&a, &len))
        return INVALID_SOCKET;
    *port = ntohs(a.sin6_port);
    return l;
}

/* An echo of `total` patterned bytes: a helper thread echoes on the accepted socket, this thread sends and receives. */
struct echo_arg { SOCKET s; };
static DWORD WINAPI echo_thread(void *p)
{
    struct echo_arg *a = p;
    static char buf[2][8192];
    static LONG next;
    char *b = buf[InterlockedIncrement(&next) & 1];
    for (;;) {
        const int n = recv(a->s, b, sizeof buf[0], 0);
        if (n <= 0 || send_all(a->s, b, n) != n) break;
    }
    shutdown(a->s, SD_SEND);
    return 0;
}

struct send_arg { SOCKET s; int total; };
static DWORD WINAPI send_thread(void *p)
{
    struct send_arg *a = p;
    static unsigned char chunk[4096];
    int done = 0;
    while (done < a->total) {
        const int n = a->total - done > (int)sizeof chunk ? (int)sizeof chunk : a->total - done;
        fill_pat(chunk, (size_t)n, (unsigned long long)done);
        if (send_all(a->s, chunk, n) != n) break;
        done += n;
    }
    shutdown(a->s, SD_SEND);
    return 0;
}

/* Sends `total` bytes and receives them back while sending; 1 = every byte matched and the stream then ended. */
static int round_trip(SOCKET s, int total)
{
    static unsigned char in[4096];
    struct send_arg a = { s, total };
    HANDLE t = CreateThread(0, 0, send_thread, &a, 0, 0);
    int got = 0, ok = 1, n, i;
    set_timeouts(s, 30000);
    while ((n = recv(s, (char *)in, sizeof in, 0)) > 0) {
        for (i = 0; i < n; ++i) ok &= in[i] == pat((unsigned long long)(got + i));
        got += n;
    }
    ok &= n == 0 && got == total && WaitForSingleObject(t, 20000) == WAIT_OBJECT_0;
    CloseHandle(t);
    return ok;
}

static void echo_pair(SOCKET listener, SOCKET client, struct sockaddr_storage *peer, int bytes, const char *what)
{
    int plen = sizeof *peer, ok = 0;
    struct echo_arg ea;
    HANDLE t;
    memset(peer, 0, sizeof *peer);
    ea.s = accept(listener, (struct sockaddr *)peer, &plen);
    if (ea.s != INVALID_SOCKET) {
        set_timeouts(ea.s, 30000);
        t = CreateThread(0, 0, echo_thread, &ea, 0, 0);
        ok = round_trip(client, bytes);
        WaitForSingleObject(t, 20000);
        CloseHandle(t);
        closesocket(ea.s);
    }
    CHECK(ok, "%s: %d bytes echoed over TCP and verified", what, bytes);
}

/* ---------------------------------------------------------------- loopback */
static void test_tcp_loopback(void)
{
    unsigned short port = 0, dport = 0;
    SOCKET l, c, s;
    struct sockaddr_in6 to, name;
    struct sockaddr_in to4, name4;
    struct sockaddr_storage peer;
    DWORD v = 7, off = 0;
    int len, rc, err;

    s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    len = sizeof v;
    CHECK(s != INVALID_SOCKET && getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&v, &len) == 0 && v == 1,
          "a new AF_INET6 socket has IPV6_V6ONLY on (Windows default), value %u", (unsigned)v);
    to4 = sa4("127.0.0.1", 9);
    rc = connect(s, (struct sockaddr *)&to4, sizeof to4);
    err = WSAGetLastError();
    CHECK(rc == SOCKET_ERROR && (err == WSAEFAULT || err == WSAEAFNOSUPPORT), "a sockaddr_in on an AF_INET6 socket is refused (%d)", err);
    to = sa6("::ffff:127.0.0.1", 9, 0);
    rc = connect(s, (struct sockaddr *)&to, sizeof to);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAENETUNREACH, "a v6-only socket cannot reach a v4-mapped address (%d)", WSAGetLastError());
    closesocket(s);

    l = tcp6_listener("::1", 1, &port);
    CHECK(l != INVALID_SOCKET && port, "listen on [::1]:%u", port);
    c = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    to = sa6("::1", port, 0);
    CHECK(connect(c, (struct sockaddr *)&to, sizeof to) == 0, "connect to [::1]:%u (%d)", port, WSAGetLastError());
    len = sizeof name;
    CHECK(getpeername(c, (struct sockaddr *)&name, &len) == 0 && len == sizeof name && name.sin6_family == AF_INET6 &&
          !strcmp(text_of(&name), "::1") && ntohs(name.sin6_port) == port, "getpeername is [::1]:%u", ntohs(name.sin6_port));
    echo_pair(l, c, &peer, 300000, "[::1]");
    CHECK(peer.ss_family == AF_INET6 && !strcmp(text_of(&peer), "::1"), "accept reports the peer as %s", text_of(&peer));
    closesocket(c);
    c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    to4 = sa4("127.0.0.1", port);
    rc = connect(c, (struct sockaddr *)&to4, sizeof to4);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAECONNREFUSED, "127.0.0.1 does not reach a [::1] listener (%d)", WSAGetLastError());
    closesocket(c);
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    to4 = sa4("0.0.0.0", port);
    CHECK(bind(s, (struct sockaddr *)&to4, sizeof to4) == 0, "0.0.0.0:%u can be bound beside a v6-only listener (%d)", port, WSAGetLastError());
    closesocket(s);
    closesocket(l);

    l = tcp6_listener("::", 0, &dport);
    CHECK(l != INVALID_SOCKET, "dual-stack listener on [::]:%u", dport);
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    to4 = sa4("0.0.0.0", dport);
    rc = bind(s, (struct sockaddr *)&to4, sizeof to4);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEADDRINUSE, "0.0.0.0 on the dual-stack port is WSAEADDRINUSE (%d)", WSAGetLastError());
    closesocket(s);
    c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    to4 = sa4("127.0.0.1", dport);
    CHECK(connect(c, (struct sockaddr *)&to4, sizeof to4) == 0, "an IPv4 client connects to the dual-stack listener (%d)", WSAGetLastError());
    len = sizeof name4;
    CHECK(getpeername(c, (struct sockaddr *)&name4, &len) == 0 && name4.sin_family == AF_INET, "the IPv4 client sees an IPv4 peer");
    echo_pair(l, c, &peer, 100000, "v4 -> dual-stack");
    CHECK(peer.ss_family == AF_INET6 && !strcmp(text_of(&peer), "::ffff:127.0.0.1"), "the IPv4 peer appears as %s", text_of(&peer));
    closesocket(c);
    c = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    to = sa6("::1", dport, 0);
    CHECK(connect(c, (struct sockaddr *)&to, sizeof to) == 0, "an IPv6 client connects to the dual-stack listener");
    echo_pair(l, c, &peer, 50000, "v6 -> dual-stack");
    closesocket(c);
    rc = setsockopt(l, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof off);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "IPV6_V6ONLY cannot change after bind");
    closesocket(l);

    /* one socket, two families: a non-blocking connect to a closed port on ::1 is refused */
    c = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    to = sa6("::1", 1, 0);
    rc = connect(c, (struct sockaddr *)&to, sizeof to);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAECONNREFUSED, "a closed port on ::1 refuses (%d)", WSAGetLastError());
    closesocket(c);
}

static void test_udp_loopback(void)
{
    static unsigned char out[65536], in[65536];
    static const int sizes[] = { 1, 1400, 16300, 30000, 65527 };
    SOCKET a = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP), b = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in6 bound = sa6("::1", 0, 0), from, to;
    int len = sizeof bound, flen, i, n, rc;
    DWORD big = 262144;
    CHECK(a != INVALID_SOCKET && b != INVALID_SOCKET && bind(b, (struct sockaddr *)&bound, sizeof bound) == 0 &&
          getsockname(b, (struct sockaddr *)&bound, &len) == 0, "UDP socket bound to [::1]:%u", ntohs(bound.sin6_port));
    setsockopt(b, SOL_SOCKET, SO_RCVBUF, (const char *)&big, sizeof big);
    set_timeouts(a, 5000);
    set_timeouts(b, 5000);
    for (i = 0; i < (int)(sizeof sizes / sizeof sizes[0]); ++i) {
        n = sizes[i];
        fill_pat(out, (size_t)n, (unsigned)i);
        rc = sendto(a, (const char *)out, n, 0, (struct sockaddr *)&bound, sizeof bound);
        flen = sizeof from;
        memset(in, 0, (size_t)n);
        CHECK(rc == n && recvfrom(b, (char *)in, sizeof in, 0, (struct sockaddr *)&from, &flen) == n && !memcmp(in, out, (size_t)n) &&
              from.sin6_family == AF_INET6 && !strcmp(text_of(&from), "::1"), "UDP ::1 datagram of %d bytes (%d)", n, WSAGetLastError());
    }
    rc = sendto(a, (const char *)out, 65528, 0, (struct sockaddr *)&bound, sizeof bound);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE, "65528 bytes is WSAEMSGSIZE (%d)", WSAGetLastError());
    to = sa6("::1", 1, 0);                                  /* nothing listens: ICMPv6 port unreachable */
    closesocket(a);
    a = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    set_timeouts(a, 3000);
    CHECK(connect(a, (struct sockaddr *)&to, sizeof to) == 0 && send(a, "x", 1, 0) == 1, "UDP send to a closed port");
    rc = recv(a, (char *)in, sizeof in, 0);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET, "... is reported as WSAECONNRESET (%d)", WSAGetLastError());
    closesocket(a);
    closesocket(b);
}

static void test_names(void)
{
    struct addrinfo hints, *res = 0, *ai;
    char text[80], serv[16];
    struct sockaddr_in6 s = sa6("fe80::1", 80, 2);
    int rc, i;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo("localhost", "80", &hints, &res);
    CHECK(rc == 0 && res && res->ai_family == AF_INET6 && !strcmp(text_of(res->ai_addr), "::1") && res->ai_next &&
          res->ai_next->ai_family == AF_INET && !strcmp(text_of(res->ai_next->ai_addr), "127.0.0.1") && !res->ai_next->ai_next,
          "getaddrinfo(localhost): ::1 then 127.0.0.1 (RFC 6724 order), rc %d", rc);
    if (res) freeaddrinfo(res);
    hints.ai_family = AF_INET6;
    rc = getaddrinfo("fe80::1%2", 0, &hints, &res);
    CHECK(rc == 0 && res && ((struct sockaddr_in6 *)res->ai_addr)->sin6_scope_id == 2, "getaddrinfo(fe80::1%%2) keeps the zone");
    if (res) freeaddrinfo(res);
    hints.ai_flags = AI_V4MAPPED;
    res = 0;
    rc = getaddrinfo("127.0.0.1", 0, &hints, &res);
    CHECK(rc == 0 && res && res->ai_family == AF_INET6 && !strcmp(text_of(res->ai_addr), "::ffff:127.0.0.1"), "AI_V4MAPPED, rc %d", rc);
    if (res) freeaddrinfo(res);
    hints.ai_flags = AI_PASSIVE;
    hints.ai_family = AF_UNSPEC;
    res = 0;
    rc = getaddrinfo(0, "443", &hints, &res);
    for (i = 0, ai = res; ai; ai = ai->ai_next) ++i;
    CHECK(rc == 0 && i == 2 && res->ai_family == AF_INET6, "passive lookup gives [::] and 0.0.0.0");
    if (res) freeaddrinfo(res);
    CHECK(getnameinfo((struct sockaddr *)&s, sizeof s, text, sizeof text, serv, sizeof serv, NI_NUMERICHOST | NI_NUMERICSERV) == 0 &&
          !strcmp(text, "fe80::1%2") && !strcmp(serv, "80"), "getnameinfo gives fe80::1%%2 port 80: %s", text);
}

static DWORD ping6(const struct sockaddr_in6 *dst, WORD size, ULONG *rtt)
{
    static unsigned char reply[9000];
    static unsigned char data[8192];
    struct sockaddr_in6 d = *dst;
    HANDLE h = Icmp6CreateFile();
    const DWORD n = Icmp6SendEcho2(h, 0, 0, 0, 0, &d, data, size, 0, reply, sizeof reply, 4000);
    const DWORD err = n ? 0 : GetLastError();
    if (rtt) *rtt = n ? ((ICMPV6_ECHO_REPLY *)reply)->RoundTripTime : 0;
    IcmpCloseHandle(h);
    return n ? 0 : err ? err : 1;
}

/* ---------------------------------------------------------------- WinHTTP */
static DWORD WINAPI http_server(void *p)
{
    SOCKET l = (SOCKET)p;
    static char req[2048];
    static const char resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    SOCKET c = accept(l, 0, 0);
    if (c == INVALID_SOCKET) return 0;
    set_timeouts(c, 10000);
    if (recv(c, req, sizeof req - 1, 0) > 0) send_all(c, resp, (int)sizeof resp - 1);
    shutdown(c, SD_SEND);
    recv(c, req, sizeof req, 0);
    closesocket(c);
    return 1;
}

/* GET http://host:port/ ; returns the status code, or 0 with the elapsed time in *ms. */
static DWORD http_get(const wchar_t *host, unsigned short port, DWORD *ms)
{
    const ULONGLONG t0 = GetTickCount64();
    HINTERNET s, c = 0, r = 0;
    DWORD status = 0, len = sizeof status;
    s = WinHttpOpen(L"t_net_ipv6", WINHTTP_ACCESS_TYPE_NO_PROXY, 0, 0, 0);
    if (s) WinHttpSetTimeouts(s, 10000, 10000, 10000, 10000);
    if (s) c = WinHttpConnect(s, host, port, 0);
    if (c) r = WinHttpOpenRequest(c, L"GET", L"/", 0, 0, 0, 0);
    if (r && WinHttpSendRequest(r, 0, 0, 0, 0, 0, 0) && WinHttpReceiveResponse(r, 0))
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, 0, &status, &len, 0);
    if (!status) printf("WinHTTP error %u\n", (unsigned)GetLastError());
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    if (s) WinHttpCloseHandle(s);
    *ms = (DWORD)(GetTickCount64() - t0);
    return status;
}

/* A one-request HTTP server on `bind_to`, then a GET of http://host:port/. */
static void http_case(const struct sockaddr *bind_to, int blen, const wchar_t *host, const char *what, DWORD limit_ms)
{
    struct sockaddr_storage a;
    int len = sizeof a;
    DWORD ms = 0, status;
    SOCKET l = socket(bind_to->sa_family, SOCK_STREAM, IPPROTO_TCP);
    HANDLE t;
    unsigned short port;
    if (bind(l, bind_to, blen) || listen(l, 4) || getsockname(l, (struct sockaddr *)&a, &len)) {
        CHECK(0, "%s: server socket (%d)", what, WSAGetLastError());
        closesocket(l);
        return;
    }
    port = ntohs(a.ss_family == AF_INET6 ? ((struct sockaddr_in6 *)&a)->sin6_port : ((struct sockaddr_in *)&a)->sin_port);
    t = CreateThread(0, 0, http_server, (void *)l, 0, 0);
    status = http_get(host, port, &ms);
    CHECK(status == 200 && ms < limit_ms, "%s: status %u after %u ms", what, (unsigned)status, (unsigned)ms);
    closesocket(l);
    WaitForSingleObject(t, 10000);
    CloseHandle(t);
}

static void test_http_loopback(void)
{
    struct sockaddr_in a4 = sa4("127.0.0.1", 0);
    struct sockaddr_in6 a6 = sa6("::1", 0, 0);
    http_case((struct sockaddr *)&a4, sizeof a4, L"localhost", "WinHTTP localhost falls back from ::1 to 127.0.0.1", 5000);
    http_case((struct sockaddr *)&a6, sizeof a6, L"localhost", "WinHTTP localhost reaches a ::1 server", 5000);
    http_case((struct sockaddr *)&a6, sizeof a6, L"[::1]", "WinHTTP with an IPv6 literal", 5000);
}

/* ---------------------------------------------------------------- the wire */
static int in_prefix(const unsigned char *a, const char *prefix64)
{
    unsigned char p[16];
    inet_pton(AF_INET6, prefix64, p);
    return !memcmp(a, p, 8);
}

/* TCP echo through the scripted host on `port`. */
static int tcp_echo6(const struct sockaddr_in6 *to, int bytes, char *local, size_t cap)
{
    SOCKET s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in6 me;
    int len = sizeof me, ok = 0;
    set_timeouts(s, 30000);
    if (connect(s, (const struct sockaddr *)to, sizeof *to) == 0) {
        if (local && getsockname(s, (struct sockaddr *)&me, &len) == 0) snprintf(local, cap, "%s", text_of(&me));
        ok = round_trip(s, bytes);
    } else {
        printf("connect error %d\n", WSAGetLastError());
    }
    closesocket(s);
    return ok;
}

static void test_unroutable(void)
{
    SOCKET s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in6 to = sa6("2001:db8:ffff::1", 80, 0);
    ULONGLONG t0 = GetTickCount64();
    int rc = connect(s, (struct sockaddr *)&to, sizeof to);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAENETUNREACH && GetTickCount64() - t0 < 1000,
          "without a router a global IPv6 destination fails at once with WSAENETUNREACH (%d, %llu ms)", WSAGetLastError(), GetTickCount64() - t0);
    closesocket(s);
    s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    rc = sendto(s, "x", 1, 0, (struct sockaddr *)&to, sizeof to);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAENETUNREACH, "... and so does sendto (%d)", WSAGetLastError());
    closesocket(s);
    CHECK(ping6(&to, 8, 0) != 0, "... and ping");
}

static void test_scripted_network(const struct net6_info *in)
{
    static unsigned char buf[8192], out[8192];
    static const int sizes[] = { 1, 1232, 1233, 4000 };
    struct sockaddr_in6 host = sa6("2001:db8:1::99", 17005, 0), from;
    struct addrinfo hints, *res = 0;
    struct net6_info after;
    char local[80] = "";
    SOCKET s;
    ULONG rtt = 0;
    ULONGLONG t0;
    DWORD ms = 0, status;
    int i, n, rc, flen;

    CHECK(ping6(&host, 32, &rtt) == 0, "ping 2001:db8:1::99 (32 bytes), %u ms", (unsigned)rtt);
    CHECK(ping6(&host, 3000, &rtt) == 0, "ping 2001:db8:1::99 (3000 bytes, fragmented both ways)");
    s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    set_timeouts(s, 8000);
    for (i = 0; i < (int)(sizeof sizes / sizeof sizes[0]); ++i) {
        n = sizes[i];
        fill_pat(out, (size_t)n, (unsigned)i * 7u);
        rc = sendto(s, (const char *)out, n, 0, (struct sockaddr *)&host, sizeof host);
        flen = sizeof from;
        CHECK(rc == n && recvfrom(s, (char *)buf, sizeof buf, 0, (struct sockaddr *)&from, &flen) == n && !memcmp(buf, out, (size_t)n) &&
              ntohs(from.sin6_port) == 17005, "UDP echo with the host, %d bytes (%d)", n, WSAGetLastError());
    }
    closesocket(s);
    s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    set_timeouts(s, 8000);
    host.sin6_port = htons(9);
    CHECK(connect(s, (struct sockaddr *)&host, sizeof host) == 0 && send(s, "x", 1, 0) == 1, "UDP to a closed host port");
    rc = recv(s, (char *)buf, sizeof buf, 0);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET, "... the ICMPv6 port unreachable gives WSAECONNRESET (%d)", WSAGetLastError());
    closesocket(s);

    host.sin6_port = htons(17001);
    CHECK(tcp_echo6(&host, 200000, local, sizeof local), "TCP echo with the host, 200000 bytes");
    CHECK(!strncmp(local, "2001:db8:1:", 11), "the source address is the SLAAC global address: %s", local);
    host.sin6_port = htons(17010);                          /* the host answers Packet Too Big once */
    CHECK(tcp_echo6(&host, 100000, 0, 0), "TCP survives a Packet Too Big (path MTU 1280)");
    host = sa6("fe80::99", 17001, 2);
    CHECK(tcp_echo6(&host, 20000, 0, 0), "TCP to the host's link-local address with zone 2");

    host = sa6("2001:db8:2::1", 80, 0);                     /* the router reports: no route */
    s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    t0 = GetTickCount64();
    rc = connect(s, (struct sockaddr *)&host, sizeof host);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAENETUNREACH && GetTickCount64() - t0 < 3000,
          "ICMPv6 no-route fails the connect (%d, %llu ms)", WSAGetLastError(), GetTickCount64() - t0);
    closesocket(s);

    /* DNS over IPv6 (the RDNSS server of the advertisement): AAAA sorted before A */
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo("dual.v6.test", "80", &hints, &res);
    CHECK(rc == 0 && res && res->ai_family == AF_INET6 && !strcmp(text_of(res->ai_addr), "2001:db8:1::dead") && res->ai_next &&
          res->ai_next->ai_family == AF_INET && !strcmp(text_of(res->ai_next->ai_addr), "127.0.0.1"),
          "getaddrinfo(dual.v6.test) asks the RDNSS server and orders AAAA before A (rc %d, %s)", rc, res ? text_of(res->ai_addr) : "-");
    if (res) freeaddrinfo(res);
    /* 2001:db8:1::dead answers neighbor discovery but drops every packet: WinHTTP must not wait for it */
    {
        struct sockaddr_in a4 = sa4("127.0.0.1", 0);
        http_case((struct sockaddr *)&a4, sizeof a4, L"dual.v6.test", "WinHTTP falls back to IPv4 when IPv6 is silently dropped", 4000);
    }
    status = http_get(L"v6only.v6.test", 17080, &ms);
    CHECK(status == 200, "WinHTTP GET over IPv6 from the host: status %u", (unsigned)status);

    net6_query(&after);
    CHECK(after.naddr <= 8 && !memcmp(after.gateway, in->gateway, 16), "after the hostile packets of the host: %u addresses, same router",
          (unsigned)after.naddr);
    CHECK(ping6(&(struct sockaddr_in6){ .sin6_family = AF_INET6, .sin6_addr = { { { 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99 } } } }, 8, 0) == 0,
          "the host is still reachable");
}

static void test_wire(void)
{
    struct shz_net_info v4;
    struct net6_info in;
    struct sockaddr_in6 a;
    const unsigned char *mac;
    ULONG i;
    ULONGLONG t0;
    int ll = -1, global = -1;

    if (!net_require_nic(&v4)) return;
    mac = v4.mac;
    t0 = GetTickCount64();
    for (;;) {                                              /* DAD, router solicitation, DAD of the SLAAC address */
        ll = global = -1;
        if (!net6_query(&in)) { CHECK(0, "NtShzNetQuery(6)"); return; }
        for (i = 0; i < in.naddr; ++i) {
            if (in.addr[i].state != 2) continue;
            if (in.addr[i].origin == 1) ll = (int)i;
            else if (in.addr[i].origin == 2) global = (int)i;
        }
        if ((ll >= 0 && global >= 0 && (in.flags & 2)) || GetTickCount64() - t0 > 7000) break;
        Sleep(100);
    }
    CHECK(ll >= 0 && in.addr[ll].addr[0] == 0xfe && in.addr[ll].addr[1] == 0x80 && in.addr[ll].prefix_len == 64,
          "a preferred link-local address");
    if (ll < 0) return;
    CHECK(!(in.addr[ll].addr[11] == 0xff && in.addr[ll].addr[12] == 0xfe) && memcmp(in.addr[ll].addr + 13, mac + 3, 3),
          "its interface identifier does not show the MAC (RFC 7217)");
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_scope_id = 2;
    memcpy(&a.sin6_addr, in.addr[ll].addr, 16);
    CHECK(ping6(&a, 32, 0) == 0, "ping our own link-local address %s", text_of(&a));
    if (global < 0 || !(in.flags & 2)) {
        printf("NOTE: no router advertisement received (ra_rx %u)\n", (unsigned)in.ra_rx);
        test_unroutable();
        return;
    }
    printf("NOTE: router advertisement: %u address(es), router lifetime %u s, %u DNS, mtu %u\n", (unsigned)in.naddr, (unsigned)in.router_secs,
           (unsigned)in.ndns, (unsigned)in.mtu);
    memcpy(&a.sin6_addr, in.gateway, 16);
    CHECK(ping6(&a, 56, 0) == 0, "ping the router %s", text_of(&a));
    if (in_prefix(in.addr[global].addr, "fec0::")) {        /* QEMU user networking */
        struct sockaddr_in6 h = sa6("fec0::2", 0, 0);
        CHECK(ping6(&h, 56, 0) == 0, "ping the SLIRP host fec0::2");
    } else if (in_prefix(in.addr[global].addr, "2001:db8:1::")) {
        test_scripted_network(&in);
    }
}

int main(void)
{
    WSADATA wsa;
    unsigned long long before[4], after[4];
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) { printf("FAIL: WSAStartup\n"); return 1; }
    net_census(before);
    test_tcp_loopback();
    test_udp_loopback();
    test_names();
    CHECK(ping6(&(struct sockaddr_in6){ .sin6_family = AF_INET6, .sin6_addr = { { { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } } } }, 32, 0) == 0,
          "ping ::1");
    test_http_loopback();
    test_wire();
    Sleep(1500);
    net_census(after);
    CHECK(after[3] <= before[3] + 1, "no socket objects leaked (%llu before, %llu after)", before[3], after[3]);
    printf(g_bad ? "t_net_ipv6: FAILED\n" : "t_net_ipv6: all checks passed\n");
    WSACleanup();
    return g_bad != 0;
}
