/* SPDX-License-Identifier: GPL-2.0-only
 * nslookup.exe: a DNS query over UDP (RFC 1035).
 *   nslookup [-type=A|AAAA|CNAME|MX|NS|PTR|SOA|TXT] [-port=N] [-timeout=seconds] name-or-address [server]
 * Without a server the first one of the IP configuration is asked (an IPv4 server, else an IPv6 one). Without -type both
 * A and AAAA records are asked for; an address argument does a PTR query (in-addr.arpa / ip6.arpa). Truncated (TC)
 * answers are reported, not retried over TCP. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include "shzargs.h"

enum { T_A = 1, T_NS = 2, T_CNAME = 5, T_SOA = 6, T_PTR = 12, T_MX = 15, T_TXT = 16, T_AAAA = 28 };

static int ieqn(const char *a, const char *b, size_t n)
{
    while (n--) {
        char x = *a++, y = *b++;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return 0;
        if (!x) break;
    }
    return 1;
}

static unsigned be16(const unsigned char *p) { return (unsigned)p[0] << 8 | p[1]; }
static unsigned be32(const unsigned char *p) { return (unsigned)be16(p) << 16 | be16(p + 2); }

/* The reverse-lookup name of a numeric address; 0 when `s` is not one. */
static int reverse_name(const char *s, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    unsigned char ip[16];
    int i;
    size_t n = 0;
    if (inet_pton(AF_INET, s, ip) == 1) {
        snprintf(out, cap, "%u.%u.%u.%u.in-addr.arpa", ip[3], ip[2], ip[1], ip[0]);
        return 1;
    }
    if (inet_pton(AF_INET6, s, ip) != 1 || cap < 16 * 4 + sizeof "ip6.arpa") return 0;
    for (i = 15; i >= 0; --i) {
        out[n++] = hex[ip[i] & 15]; out[n++] = '.';
        out[n++] = hex[ip[i] >> 4]; out[n++] = '.';
    }
    memcpy(out + n, "ip6.arpa", sizeof "ip6.arpa");
    return 1;
}

static int encode_name(const char *name, unsigned char *q, int cap)
{
    int n = 0;
    while (*name) {
        int len = 0;
        while (name[len] && name[len] != '.') ++len;
        if (!len || len > 63 || n + len + 2 > cap) return -1;
        q[n++] = (unsigned char)len;
        memcpy(q + n, name, (size_t)len);
        n += len;
        name += len;
        if (*name == '.') ++name;
    }
    q[n++] = 0;
    return n;
}

/* The (possibly compressed) name at *off as text; *off moves past it. 0 on a malformed packet. */
static int get_name(const unsigned char *p, int len, int *off, char *out, int cap)
{
    int at = *off, n = 0, jumps = 0, end = -1;
    for (;;) {
        unsigned c;
        if (at >= len) return 0;
        c = p[at];
        if ((c & 0xc0) == 0xc0) {
            if (at + 1 >= len || ++jumps > 32) return 0;
            if (end < 0) end = at + 2;
            at = (int)(((c & 0x3f) << 8) | p[at + 1]);
            continue;
        }
        if (c & 0xc0) return 0;
        ++at;
        if (!c) break;
        if (at + (int)c > len || n + (int)c + 2 > cap) return 0;
        if (n) out[n++] = '.';
        while (c--) {
            const unsigned char ch = p[at++];
            out[n++] = ch > 0x20 && ch < 0x7f ? (char)ch : '?';
        }
    }
    out[n] = 0;
    *off = end < 0 ? at : end;
    return 1;
}

static void print_record(const unsigned char *p, int len, int at, const char *owner, unsigned type, unsigned rdlen)
{
    const unsigned char *d = p + at;
    char name[300];
    int off = at;
    if (type == T_A && rdlen == 4) {
        printf("Name:    %s\nAddress:  %u.%u.%u.%u\n", owner, d[0], d[1], d[2], d[3]);
    } else if (type == T_AAAA && rdlen == 16) {
        if (inet_ntop(AF_INET6, d, name, sizeof name)) printf("Name:    %s\nAddress:  %s\n", owner, name);
    } else if ((type == T_CNAME || type == T_NS || type == T_PTR) && get_name(p, len, &off, name, sizeof name)) {
        printf("%s\t%s = %s\n", owner, type == T_CNAME ? "canonical name" : type == T_NS ? "nameserver" : "name", name);
    } else if (type == T_MX && rdlen > 2 && (off = at + 2, get_name(p, len, &off, name, sizeof name))) {
        printf("%s\tMX preference = %u, mail exchanger = %s\n", owner, be16(d), name);
    } else if (type == T_TXT) {
        unsigned i = 0;
        printf("%s\ttext =\n", owner);
        while (i < rdlen) {
            unsigned n = d[i++];
            char t[256];
            unsigned k;
            if (n > rdlen - i) n = rdlen - i;
            for (k = 0; k < n; ++k) t[k] = d[i + k] >= 0x20 && d[i + k] < 0x7f ? (char)d[i + k] : '?';
            t[n] = 0;
            printf("        \"%s\"\n", t);
            i += n;
        }
    } else if (type == T_SOA && get_name(p, len, &off, name, sizeof name)) {
        char mail[300];
        if (get_name(p, len, &off, mail, sizeof mail) && off + 20 <= len)
            printf("%s\n        primary name server = %s\n        responsible mail addr = %s\n        serial  = %u\n", owner, name, mail,
                   be32(p + off));
    }
}

/* Sends one question and waits for the matching answer: its length, or -1 on a timeout or a refused port. */
static int ask(SOCKET s, const char *name, unsigned type, unsigned timeout, unsigned char *answer, int cap)
{
    static unsigned char query[512];
    static unsigned seq;
    const unsigned id = (GetTickCount() ^ (GetCurrentProcessId() << 7) ^ (++seq << 11)) & 0xffff;
    int qlen, tries;
    memset(query, 0, 12);
    query[0] = (unsigned char)(id >> 8); query[1] = (unsigned char)id;
    query[2] = 0x01;                                                    /* recursion desired */
    query[5] = 1;                                                       /* one question */
    qlen = encode_name(name, query + 12, sizeof query - 16);
    if (qlen < 0) return -2;
    qlen += 12;
    query[qlen++] = 0; query[qlen++] = (unsigned char)type; query[qlen++] = 0; query[qlen++] = 1;
    for (tries = 0; tries < 2; ++tries) {
        const ULONGLONG start = GetTickCount64();
        if (send(s, (const char *)query, qlen, 0) != qlen) return -1;
        while (GetTickCount64() - start < (ULONGLONG)timeout * 1000) {
            fd_set fds;
            struct timeval tv = { 0, 100000 };
            int got;
            FD_ZERO(&fds);
            FD_SET(s, &fds);
            if (select(0, &fds, 0, 0, &tv) <= 0) continue;
            got = recv(s, (char *)answer, cap, 0);
            if (got < 0) return -1;                                     /* ICMP port unreachable */
            if (got >= 12 && be16(answer) == id && (answer[2] & 0x80)) return got;
        }
    }
    return -1;
}

/* Prints the answer section; the number of records, or -1 when the packet is malformed. */
static int print_answers(const unsigned char *p, int n, int *authority_printed)
{
    char owner[300];
    unsigned qd = be16(p + 4), an = be16(p + 6), k;
    int off = 12;
    for (k = 0; k < qd; ++k) {
        if (!get_name(p, n, &off, owner, sizeof owner)) return -1;
        off += 4;
    }
    if (p[2] & 2) printf("(the answer was truncated)\n");
    if (an && !(p[2] & 4) && !*authority_printed) { printf("Non-authoritative answer:\n"); *authority_printed = 1; }
    for (k = 0; k < an; ++k) {
        unsigned rtype, rdlen;
        if (!get_name(p, n, &off, owner, sizeof owner) || off + 10 > n) return -1;
        rtype = be16(p + off);
        rdlen = be16(p + off + 8);
        off += 10;
        if (off + (int)rdlen > n) return -1;
        print_record(p, n, off, owner, rtype, rdlen);
        off += (int)rdlen;
    }
    return (int)an;
}

/* The first configured DNS server as text: IPv4, else IPv6. */
static int default_server(char *out, size_t cap)
{
    ULONG sz = 0;
    FIXED_INFO *fi = 0;
    IP_ADAPTER_ADDRESSES *list, *a;
    if (GetNetworkParams(0, &sz) == ERROR_BUFFER_OVERFLOW && (fi = malloc(sz)) != 0 && GetNetworkParams(fi, &sz) == ERROR_SUCCESS &&
        fi->DnsServerList.IpAddress.String[0]) {
        snprintf(out, cap, "%s", fi->DnsServerList.IpAddress.String);
        return 1;
    }
    sz = 0;
    if (GetAdaptersAddresses(AF_INET6, 0, 0, 0, &sz) != ERROR_BUFFER_OVERFLOW || (list = malloc(sz)) == 0 ||
        GetAdaptersAddresses(AF_INET6, 0, 0, list, &sz) != NO_ERROR) return 0;
    for (a = list; a; a = a->Next)
        if (a->FirstDnsServerAddress &&
            !getnameinfo(a->FirstDnsServerAddress->Address.lpSockaddr, a->FirstDnsServerAddress->Address.iSockaddrLength, out, (DWORD)cap, 0, 0, NI_NUMERICHOST))
            return 1;
    return 0;
}

static int usage(void)
{
    printf("Usage: nslookup [-type=A|AAAA|CNAME|MX|NS|PTR|SOA|TXT] [-port=N] [-timeout=seconds] name [server]\n");
    return 1;
}

int main(void)
{
    static const struct { const char *n; unsigned t; } types[] = {
        { "A", T_A }, { "AAAA", T_AAAA }, { "CNAME", T_CNAME }, { "MX", T_MX }, { "NS", T_NS }, { "PTR", T_PTR },
        { "SOA", T_SOA }, { "TXT", T_TXT } };
    static unsigned char answer[4096];
    static char server_text[80], configured[80], ptr[96];
    char **argv;
    const char *name = 0, *server = 0;
    unsigned type = 0, port = 53, timeout = 2, rcode, k, both;
    char service[8];
    struct addrinfo hints, *res = 0;
    WSADATA wsa;
    SOCKET s;
    int argc = 0, i, n, records = 0, got, authority = 0;

    argv = shz_args(&argc);
    for (i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (*a == '-') {
            if (ieqn(a, "-type=", 6) || ieqn(a, "-q=", 3)) {
                const char *v = a + (a[2] == '=' ? 3 : 6);
                for (k = 0; k < 8 && !(ieqn(v, types[k].n, 8)); ++k) ;
                if (k == 8) return usage();
                type = types[k].t;
            } else if (ieqn(a, "-port=", 6) || ieqn(a, "-timeout=", 9)) {
                const char *v = a + (ieqn(a, "-port=", 6) ? 6 : 9);
                unsigned x = 0;
                while (*v >= '0' && *v <= '9' && x < 100000) x = x * 10 + (unsigned)(*v++ - '0');
                if (*v || !x || x > 65535) return usage();
                if (ieqn(a, "-port=", 6)) port = x; else timeout = x > 60 ? 60 : x;
            } else {
                return usage();
            }
        } else if (!name) {
            name = a;
        } else if (!server) {
            server = a;
        } else {
            return usage();
        }
    }
    if (!name) return usage();
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) { printf("nslookup: no network stack\n"); return 1; }

    if (!server) {
        if (!default_server(configured, sizeof configured)) { printf("*** No DNS server is configured.\n"); return 1; }
        server = configured;
    }
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    snprintf(service, sizeof service, "%u", port);
    if (getaddrinfo(server, service, &hints, &res) || !res ||
        getnameinfo(res->ai_addr, (socklen_t)res->ai_addrlen, server_text, sizeof server_text, 0, 0, NI_NUMERICHOST)) {
        printf("*** Can't find the server address for %s\n", server);
        return 1;
    }
    printf("Server:  %s\nAddress:  %s\n\n", server, server_text);

    if ((!type || type == T_PTR) && reverse_name(name, ptr, sizeof ptr)) {
        name = ptr;
        type = T_PTR;
    }
    both = !type;
    if (!type) type = T_A;

    s = socket(res->ai_family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET || connect(s, res->ai_addr, (int)res->ai_addrlen)) { printf("*** Cannot reach %s\n", server_text); return 1; }
    n = ask(s, name, type, timeout, answer, sizeof answer);
    if (n == -2) { printf("*** Invalid name: %s\n", name); return 1; }
    if (n < 0) {
        printf("*** Request to %s timed out or was refused\n", server_text);
        return 1;
    }
    rcode = answer[3] & 15;
    if (rcode) {
        printf("*** %s can't find %s: %s\n", server_text, name,
               rcode == 3 ? "Non-existent domain" : rcode == 2 ? "Server failed" : rcode == 5 ? "Query refused" : "Format error");
        return 1;
    }
    records = print_answers(answer, n, &authority);
    if (records < 0) goto malformed;
    if (both) {
        n = ask(s, name, T_AAAA, timeout, answer, sizeof answer);     /* a missing AAAA answer is not an error */
        if (n >= 0 && !(answer[3] & 15)) {
            got = print_answers(answer, n, &authority);
            if (got > 0) records += got;
        }
    }
    closesocket(s);
    if (!records) { printf("*** No %s records available for %s\n", type == T_A ? "address" : "such", name); return 1; }
    return 0;
malformed:
    printf("*** Malformed answer from %s\n", server_text);
    return 1;
}
