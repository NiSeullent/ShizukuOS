/* SPDX-License-Identifier: GPL-2.0-only
 * nslookup.exe: a DNS query over UDP (RFC 1035).
 *   nslookup [-type=A|AAAA|CNAME|MX|NS|PTR|SOA|TXT] [-port=N] [-timeout=seconds] name-or-address [server]
 * Without a server the first one of the IP configuration is asked. Truncated (TC) answers are reported, not retried over
 * TCP. */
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

/* "a.b.c.d" -> 1; the bytes in out */
static int parse_ip(const char *s, unsigned char out[4])
{
    int i;
    for (i = 0; i < 4; ++i) {
        unsigned v = 0, d = 0;
        while (*s >= '0' && *s <= '9' && d < 4) { v = v * 10 + (unsigned)(*s++ - '0'); ++d; }
        if (!d || v > 255 || *s != (i < 3 ? '.' : 0)) return 0;
        if (i < 3) ++s;
        out[i] = (unsigned char)v;
    }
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
        printf("Name:    %s\nAddress:  %x:%x:%x:%x:%x:%x:%x:%x\n", owner, be16(d), be16(d + 2), be16(d + 4), be16(d + 6),
               be16(d + 8), be16(d + 10), be16(d + 12), be16(d + 14));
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
    static unsigned char query[512], answer[4096];
    char **argv, server_text[64] = { 0 }, ptr[64], owner[300];
    const char *name = 0, *server = 0;
    unsigned type = 0, port = 53, timeout = 2, id, rcode, qd, an, k;
    unsigned char ip[4];
    struct sockaddr_in to;
    struct addrinfo hints, *res = 0;
    WSADATA wsa;
    SOCKET s;
    int argc = 0, i, qlen, n = -1, off, tries;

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
        ULONG sz = 0;
        FIXED_INFO *fi = 0;
        if (GetNetworkParams(0, &sz) == ERROR_BUFFER_OVERFLOW && (fi = malloc(sz)) != 0 && GetNetworkParams(fi, &sz) == ERROR_SUCCESS &&
            fi->DnsServerList.IpAddress.String[0])
            server = fi->DnsServerList.IpAddress.String;
        if (!server) { printf("*** No DNS server is configured.\n"); return 1; }
    }
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    if (getaddrinfo(server, 0, &hints, &res) || !res) { printf("*** Can't find the server address for %s\n", server); return 1; }
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons((u_short)port);
    to.sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
    {
        const unsigned char *b = (const unsigned char *)&to.sin_addr;
        snprintf(server_text, sizeof server_text, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    }
    printf("Server:  %s\nAddress:  %s\n\n", server, server_text);

    if (parse_ip(name, ip) && (!type || type == T_PTR)) {
        snprintf(ptr, sizeof ptr, "%u.%u.%u.%u.in-addr.arpa", ip[3], ip[2], ip[1], ip[0]);
        name = ptr;
        type = T_PTR;
    }
    if (!type) type = T_A;

    id = (GetTickCount() ^ (GetCurrentProcessId() << 7)) & 0xffff;
    memset(query, 0, 12);
    query[0] = (unsigned char)(id >> 8); query[1] = (unsigned char)id;
    query[2] = 0x01;                                                    /* recursion desired */
    query[5] = 1;                                                       /* one question */
    qlen = encode_name(name, query + 12, sizeof query - 16);
    if (qlen < 0) { printf("*** Invalid name: %s\n", name); return 1; }
    qlen += 12;
    query[qlen++] = 0; query[qlen++] = (unsigned char)type; query[qlen++] = 0; query[qlen++] = 1;

    s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET || connect(s, (struct sockaddr *)&to, sizeof to)) { printf("*** Cannot reach %s\n", server_text); return 1; }
    for (tries = 0; tries < 2 && n < 0; ++tries) {
        const ULONGLONG start = GetTickCount64();
        if (send(s, (const char *)query, qlen, 0) != qlen) break;
        while (GetTickCount64() - start < (ULONGLONG)timeout * 1000) {
            fd_set fds;
            struct timeval tv = { 0, 100000 };
            int got;
            FD_ZERO(&fds);
            FD_SET(s, &fds);
            if (select(0, &fds, 0, 0, &tv) <= 0) continue;
            got = recv(s, (char *)answer, sizeof answer, 0);
            if (got < 0) { tries = 2; break; }                          /* ICMP port unreachable */
            if (got >= 12 && be16(answer) == id && (answer[2] & 0x80)) { n = got; break; }
        }
    }
    closesocket(s);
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
    qd = be16(answer + 4);
    an = be16(answer + 6);
    off = 12;
    for (k = 0; k < qd; ++k) {
        if (!get_name(answer, n, &off, owner, sizeof owner)) goto malformed;
        off += 4;
    }
    if (answer[2] & 2) printf("(the answer was truncated)\n");
    if (!an) { printf("*** No %s records available for %s\n", type == T_A ? "address" : "such", name); return 1; }
    if (!(answer[2] & 4)) printf("Non-authoritative answer:\n");
    for (k = 0; k < an; ++k) {
        unsigned rtype, rdlen;
        if (!get_name(answer, n, &off, owner, sizeof owner) || off + 10 > n) goto malformed;
        rtype = be16(answer + off);
        rdlen = be16(answer + off + 8);
        off += 10;
        if (off + (int)rdlen > n) goto malformed;
        print_record(answer, n, off, owner, rtype, rdlen);
        off += (int)rdlen;
    }
    return 0;
malformed:
    printf("*** Malformed answer from %s\n", server_text);
    return 1;
}
