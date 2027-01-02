/* SPDX-License-Identifier: GPL-2.0-only
 * The network behind the virtual card: a private 10.0.2.0/24 with this process as its router, using ordinary host
 * sockets. The guest is 10.0.2.15 (given by DHCP), the router 10.0.2.2, the name server 10.0.2.3 (forwarded to the
 * host's). TCP connections and UDP exchanges the guest starts are relayed; nothing outside can reach the guest, and the
 * guest cannot reach the host's loopback. Ping is answered by the router only. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include "vmm.h"

#define GW_IP 0x0a000202u
#define DNS_IP 0x0a000203u
#define GUEST_IP 0x0a00020fu
#define NMASK 0xffffff00u
#define TCP_CONNS 64
#define UDP_FLOWS 64
#define BUF 65536u
#define MSS 1460u

static const uint8_t gw_mac[6] = { 0x52, 0x54, 0x00, 0x12, 0x35, 0x02 };
static uint8_t guest_mac[6];
static uint32_t dns_server;                              /* host byte order; 0 = none known */
static int ready;

enum { T_FREE, T_CONNECTING, T_SYNACK, T_OPEN };
typedef struct {
    int state;
    uint16_t gport, dport;
    uint32_t daddr;
    SOCKET s;
    uint32_t snd_una, snd_nxt, rcv_nxt, window;
    uint8_t *out;                                        /* to the guest: bytes from snd_una on */
    uint8_t *in;                                         /* from the guest, not yet accepted by the socket */
    uint32_t out_len, in_len;
    int guest_fin, host_eof, fin_sent, shut;
    uint64_t sent_ns, used_ns;
} tcp_t;
typedef struct { int used; uint16_t gport, dport; uint32_t daddr; SOCKET s; uint64_t used_ns; } udp_t;

static tcp_t tcp[TCP_CONNS];
static udp_t udp[UDP_FLOWS];
static uint8_t frame[ETH_MAX + 64];
static uint16_t ip_ident;

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void wr16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32(uint8_t *p, uint32_t v) { wr16(p, v >> 16); wr16(p + 2, v); }

static uint32_t sum(const uint8_t *p, uint32_t n, uint32_t s)
{
    while (n > 1) { s += rd16(p); p += 2; n -= 2; }
    if (n) s += (uint32_t)p[0] << 8;
    return s;
}

static uint16_t fold(uint32_t s)
{
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

void nat_init(void)
{
    WSADATA wsa;
    static uint8_t info[8192];
    ULONG len = sizeof info;
    ready = WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    FIXED_INFO *fi = (FIXED_INFO *)info;
    if (GetNetworkParams(fi, &len) == ERROR_SUCCESS) {
        const unsigned long a = inet_addr(fi->DnsServerList.IpAddress.String);
        if (a != INADDR_NONE && a) dns_server = ntohl(a);
    }
    if (dns_server >> 24 == 127) dns_server = 0;
}

/* ---------------------------------------------------------------- frames to the guest */
static int send_ip(uint32_t src, uint32_t dst, uint8_t proto, uint32_t len /* payload already at frame + 34 */)
{
    memcpy(frame, guest_mac, 6);
    memcpy(frame + 6, gw_mac, 6);
    wr16(frame + 12, 0x0800);
    uint8_t *ip = frame + 14;
    ip[0] = 0x45; ip[1] = 0;
    wr16(ip + 2, 20 + len);
    wr16(ip + 4, ++ip_ident);
    wr16(ip + 6, 0x4000);
    ip[8] = 64; ip[9] = proto;
    wr16(ip + 10, 0);
    wr32(ip + 12, src);
    wr32(ip + 16, dst);
    wr16(ip + 10, fold(sum(ip, 20, 0)));
    return vnet_rx(frame, 34 + len);
}

static uint32_t pseudo(uint32_t src, uint32_t dst, uint8_t proto, uint32_t len)
{
    return (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) + proto + len;
}

static int send_udp(uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, const uint8_t *data, uint32_t n)
{
    if (n > ETH_MAX - 42) return 0;
    uint8_t *u = frame + 34;
    if (data != u + 8) memmove(u + 8, data, n);
    wr16(u, sport); wr16(u + 2, dport); wr16(u + 4, 8 + n); wr16(u + 6, 0);
    uint16_t c = fold(sum(u, 8 + n, pseudo(src, dst, 17, 8 + n)));
    wr16(u + 6, c ? c : 0xffff);
    return send_ip(src, dst, 17, 8 + n);
}

static int send_tcp(uint32_t src, uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags,
                    uint32_t window, const uint8_t *data, uint32_t n)
{
    uint8_t *t = frame + 34;
    const uint32_t hdr = (flags & 2) ? 24 : 20;
    if (n) memcpy(t + hdr, data, n);
    wr16(t, sport); wr16(t + 2, dport); wr32(t + 4, seq); wr32(t + 8, ack);
    t[12] = (uint8_t)(hdr << 2); t[13] = flags;
    wr16(t + 14, window > 65535 ? 65535 : window);
    wr32(t + 16, 0);
    if (flags & 2) { t[20] = 2; t[21] = 4; wr16(t + 22, MSS); }
    wr16(t + 16, fold(sum(t, hdr + n, pseudo(src, GUEST_IP, 6, hdr + n))));
    return send_ip(src, GUEST_IP, 6, hdr + n);
}

/* ---------------------------------------------------------------- TCP */
static void tcp_close(tcp_t *c)
{
    if (c->state == T_FREE) return;
    if (c->s != INVALID_SOCKET) closesocket(c->s);
    free(c->out);
    free(c->in);
    memset(c, 0, sizeof *c);
}

static int tcp_send(tcp_t *c, uint32_t seq, uint8_t flags, const uint8_t *data, uint32_t n)
{
    return send_tcp(c->daddr, c->dport, c->gport, seq, c->rcv_nxt, flags, BUF - c->in_len, data, n);
}

/* everything the window allows from the buffer, then the FIN */
static void tcp_output(tcp_t *c)
{
    if (c->state != T_OPEN) return;
    for (;;) {
        const uint32_t flight = c->snd_nxt - c->snd_una;
        if (c->fin_sent || flight >= c->out_len) break;
        uint32_t n = c->out_len - flight;
        if (flight >= c->window) break;
        if (n > c->window - flight) n = c->window - flight;
        if (n > MSS) n = MSS;
        if (tcp_send(c, c->snd_nxt, 0x18, c->out + flight, n)) break;   /* no receive buffer: later */
        c->snd_nxt += n;
        c->sent_ns = plat_ns();
    }
    if (c->host_eof && !c->fin_sent && c->snd_nxt - c->snd_una >= c->out_len) {
        if (!tcp_send(c, c->snd_nxt, 0x11, 0, 0)) {
            ++c->snd_nxt;
            c->fin_sent = 1;
            c->sent_ns = plat_ns();
        }
    }
}

static void tcp_pump(tcp_t *c)
{
    if (c->state == T_CONNECTING) {
        fd_set w, e;
        struct timeval zero = { 0, 0 };
        FD_ZERO(&w); FD_ZERO(&e);
        FD_SET(c->s, &w); FD_SET(c->s, &e);
        if (select(0, 0, &w, &e, &zero) <= 0) {
            if (plat_ns() - c->used_ns > 20000000000ull) { tcp_send(c, c->snd_nxt, 0x14, 0, 0); tcp_close(c); }
            return;
        }
        int err = 0, len = sizeof err;
        getsockopt(c->s, SOL_SOCKET, SO_ERROR, (char *)&err, &len);
        if (FD_ISSET(c->s, &e) || err) { tcp_send(c, c->snd_nxt, 0x14, 0, 0); tcp_close(c); return; }
        c->state = T_SYNACK;
        tcp_send(c, c->snd_una, 0x12, 0, 0);
        c->snd_nxt = c->snd_una + 1;
        c->sent_ns = plat_ns();
        return;
    }
    if (c->state == T_SYNACK) {
        if (plat_ns() - c->sent_ns > 1000000000ull) { tcp_send(c, c->snd_una, 0x12, 0, 0); c->sent_ns = plat_ns(); }
        return;
    }
    if (c->in_len) {
        const int n = send(c->s, (const char *)c->in, (int)c->in_len, 0);
        if (n > 0) {
            const int was_full = c->in_len > BUF - 2 * MSS;
            memmove(c->in, c->in + n, c->in_len - n);
            c->in_len -= n;
            if (was_full) tcp_send(c, c->snd_nxt, 0x10, 0, 0);  /* the window opened */
        } else if (WSAGetLastError() != WSAEWOULDBLOCK) {
            tcp_send(c, c->snd_nxt, 0x14, 0, 0);
            tcp_close(c);
            return;
        }
    }
    if (c->guest_fin && !c->in_len && !c->shut) { shutdown(c->s, SD_SEND); c->shut = 1; }
    if (!c->host_eof && c->out_len < BUF) {
        const int n = recv(c->s, (char *)c->out + c->out_len, (int)(BUF - c->out_len), 0);
        if (n > 0) c->out_len += n;
        else if (!n) c->host_eof = 1;
        else if (WSAGetLastError() != WSAEWOULDBLOCK) {
            tcp_send(c, c->snd_nxt, 0x14, 0, 0);
            tcp_close(c);
            return;
        }
    }
    if (c->snd_nxt != c->snd_una && plat_ns() - c->sent_ns > 300000000ull) {   /* go back to the oldest byte */
        c->snd_nxt = c->snd_una;
        c->fin_sent = 0;
        c->sent_ns = plat_ns();
    }
    tcp_output(c);
    if (c->guest_fin && c->fin_sent && c->snd_una == c->snd_nxt) tcp_close(c);
}

static void tcp_from_guest(uint32_t daddr, const uint8_t *t, uint32_t len)
{
    if (len < 20) return;
    const uint16_t gport = rd16(t), dport = rd16(t + 2);
    const uint32_t seq = rd32(t + 4), ack = rd32(t + 8), hdr = (t[12] >> 4) * 4u;
    const uint8_t flags = t[13];
    if (hdr < 20 || hdr > len) return;
    const uint8_t *data = t + hdr;
    uint32_t n = len - hdr;
    tcp_t *c = 0, *slot = 0, *oldest = 0;
    for (unsigned i = 0; i < TCP_CONNS; ++i) {
        tcp_t *k = &tcp[i];
        if (k->state == T_FREE) { if (!slot) slot = k; continue; }
        if (k->gport == gport && k->dport == dport && k->daddr == daddr) { c = k; break; }
        if (!oldest || k->used_ns < oldest->used_ns) oldest = k;
    }
    if ((flags & 0x12) == 0x02) {                               /* SYN: a new connection */
        if (c) tcp_close(c);
        else if (!slot) tcp_close(oldest);
        c = c ? c : slot ? slot : oldest;
        c->gport = gport; c->dport = dport; c->daddr = daddr;
        c->rcv_nxt = seq + 1;
        c->snd_una = c->snd_nxt = (uint32_t)(plat_ns() >> 10);
        c->window = rd16(t + 14);
        c->used_ns = plat_ns();
        c->out = malloc(BUF);
        c->in = malloc(BUF);
        c->s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        c->state = T_CONNECTING;
        u_long nonblock = 1;
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(dport);
        a.sin_addr.s_addr = htonl(daddr);
        if (!c->out || !c->in || c->s == INVALID_SOCKET || ioctlsocket(c->s, FIONBIO, &nonblock) ||
            (connect(c->s, (struct sockaddr *)&a, sizeof a) && WSAGetLastError() != WSAEWOULDBLOCK)) {
            tcp_send(c, c->snd_nxt, 0x14, 0, 0);
            tcp_close(c);
        }
        return;
    }
    if (!c) {
        if (!(flags & 0x04))
            send_tcp(daddr, dport, gport, (flags & 0x10) ? ack : 0, seq + n + ((flags & 1) != 0), 0x14, 0, 0, 0);
        return;
    }
    c->used_ns = plat_ns();
    if (flags & 0x04) { tcp_close(c); return; }
    if (c->state == T_CONNECTING) return;                       /* a retransmitted SYN */
    c->window = rd16(t + 14);
    if (flags & 0x10) {
        const uint32_t acked = ack - c->snd_una;
        if (c->state == T_SYNACK) {
            if (acked != 1) return;
            c->state = T_OPEN;
            c->snd_una = ack;
        } else if (acked && acked <= c->out_len + 1) {          /* up to the FIN, even if we have since gone back */
            const uint32_t bytes = acked > c->out_len ? c->out_len : acked;
            memmove(c->out, c->out + bytes, c->out_len - bytes);
            c->out_len -= bytes;
            c->snd_una = ack;
            if ((int32_t)(c->snd_nxt - c->snd_una) < 0) c->snd_nxt = c->snd_una;
            if (acked > bytes) c->fin_sent = 1;
            c->sent_ns = plat_ns();
        }
    }
    if (n || (flags & 0x01)) {
        if (seq == c->rcv_nxt && !c->guest_fin && c->state == T_OPEN) {
            if (n > BUF - c->in_len) n = BUF - c->in_len;
            else if (flags & 0x01) c->guest_fin = 1;
            memcpy(c->in + c->in_len, data, n);
            c->in_len += n;
            c->rcv_nxt += n + (c->guest_fin ? 1 : 0);
        }
        tcp_send(c, c->snd_nxt, 0x10, 0, 0);
    }
    tcp_pump(c);
}

/* ---------------------------------------------------------------- UDP, DHCP, DNS */
static void dhcp(const uint8_t *d, uint32_t n)
{
    if (n < 240 || d[0] != 1 || rd32(d + 236) != 0x63825363u) return;
    uint8_t type = 0;
    for (uint32_t i = 240; i + 1 < n && d[i] != 255; ) {
        if (!d[i]) { ++i; continue; }
        if (d[i] == 53 && i + 2 < n) type = d[i + 2];
        i += 2u + d[i + 1];
    }
    if (type != 1 && type != 3) return;                         /* DISCOVER, REQUEST */
    static uint8_t r[300];
    memset(r, 0, sizeof r);
    r[0] = 2; r[1] = 1; r[2] = 6;
    memcpy(r + 4, d + 4, 4);
    memcpy(r + 10, d + 10, 2);
    wr32(r + 16, GUEST_IP);
    wr32(r + 20, GW_IP);
    memcpy(r + 28, d + 28, 16);
    wr32(r + 236, 0x63825363u);
    uint8_t *o = r + 240;
#define OPT32(code, v) do { *o++ = code; *o++ = 4; wr32(o, v); o += 4; } while (0)
    *o++ = 53; *o++ = 1; *o++ = type == 1 ? 2 : 5;
    OPT32(54, GW_IP);
    OPT32(51, 86400);
    OPT32(1, NMASK);
    OPT32(3, GW_IP);
    OPT32(6, DNS_IP);
#undef OPT32
    *o++ = 255;
    send_udp(GW_IP, 67, 0xffffffffu, 68, r, sizeof r);
}

static void udp_from_guest(uint32_t daddr, const uint8_t *u, uint32_t len)
{
    if (len < 8) return;
    const uint16_t gport = rd16(u), dport = rd16(u + 2);
    uint32_t n = rd16(u + 4);
    if (n < 8 || n > len) return;
    n -= 8;
    if (dport == 67) { dhcp(u + 8, n); return; }
    uint32_t real = daddr;
    if (daddr == DNS_IP && dport == 53) {
        if (!dns_server) return;
        real = dns_server;
    } else if ((daddr & NMASK) == (GW_IP & NMASK) || daddr >> 24 == 127 || daddr >= 0xe0000000u)
        return;
    udp_t *f = 0, *slot = 0, *oldest = 0;
    for (unsigned i = 0; i < UDP_FLOWS; ++i) {
        udp_t *k = &udp[i];
        if (!k->used) { if (!slot) slot = k; continue; }
        if (k->gport == gport && k->dport == dport && k->daddr == daddr) { f = k; break; }
        if (!oldest || k->used_ns < oldest->used_ns) oldest = k;
    }
    if (!f) {
        f = slot ? slot : oldest;
        if (f->used) closesocket(f->s);
        f->used = 0;
        f->s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        u_long nonblock = 1;
        if (f->s == INVALID_SOCKET) return;
        ioctlsocket(f->s, FIONBIO, &nonblock);
        f->used = 1;
        f->gport = gport; f->dport = dport; f->daddr = daddr;
    }
    f->used_ns = plat_ns();
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(dport);
    a.sin_addr.s_addr = htonl(real);
    sendto(f->s, (const char *)u + 8, (int)n, 0, (struct sockaddr *)&a, sizeof a);
}

void nat_from_guest(const uint8_t *f, uint32_t len)
{
    if (len < 14) return;
    memcpy(guest_mac, f + 6, 6);
    const uint16_t type = rd16(f + 12);
    if (type == 0x0806 && len >= 42) {                          /* ARP */
        const uint8_t *a = f + 14;
        const uint32_t target = rd32(a + 24);
        if (rd16(a + 6) != 1 || (target != GW_IP && target != DNS_IP)) return;
        memcpy(frame, guest_mac, 6);
        memcpy(frame + 6, gw_mac, 6);
        wr16(frame + 12, 0x0806);
        uint8_t *r = frame + 14;
        memcpy(r, a, 6);
        wr16(r + 6, 2);
        memcpy(r + 8, gw_mac, 6);
        wr32(r + 14, target);
        memcpy(r + 18, a + 8, 10);
        vnet_rx(frame, 42);
        return;
    }
    if (type != 0x0800 || len < 34) return;
    const uint8_t *ip = f + 14;
    const uint32_t ihl = (ip[0] & 15) * 4u, total = rd16(ip + 2);
    if ((ip[0] >> 4) != 4 || ihl < 20 || total < ihl || total > len - 14 || (rd16(ip + 6) & 0x3fff)) return;
    const uint32_t dst = rd32(ip + 16), n = total - ihl;
    const uint8_t *p = ip + ihl;
    if (ip[9] == 17) udp_from_guest(dst, p, n);
    else if (ip[9] == 6 && ready) {
        if ((dst & NMASK) != (GW_IP & NMASK) && dst >> 24 != 127 && dst < 0xe0000000u) tcp_from_guest(dst, p, n);
    } else if (ip[9] == 1 && n >= 8 && p[0] == 8 && (dst == GW_IP || dst == DNS_IP) && n <= ETH_MAX - 34) {
        uint8_t *r = frame + 34;
        memcpy(r, p, n);
        r[0] = 0;
        wr16(r + 2, 0);
        wr16(r + 2, fold(sum(r, n, 0)));
        send_ip(dst, GUEST_IP, 1, n);
    }
}

void nat_poll(void)
{
    static uint8_t data[2048];
    if (!ready) return;
    for (unsigned i = 0; i < TCP_CONNS; ++i)
        if (tcp[i].state != T_FREE) tcp_pump(&tcp[i]);
    const uint64_t now = plat_ns();
    for (unsigned i = 0; i < UDP_FLOWS; ++i) {
        udp_t *f = &udp[i];
        if (!f->used) continue;
        for (unsigned k = 0; k < 8; ++k) {
            const int n = recv(f->s, (char *)data, sizeof data, 0);
            if (n <= 0) break;
            f->used_ns = now;
            send_udp(f->daddr, f->dport, GUEST_IP, f->gport, data, (uint32_t)n);
        }
        if (now - f->used_ns > 60000000000ull) { closesocket(f->s); f->used = 0; }
    }
}
