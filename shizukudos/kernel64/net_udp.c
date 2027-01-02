/* SPDX-License-Identifier: GPL-2.0-only
 * UDP (RFC 768, over IPv4 and IPv6): checksum generation/verification (mandatory over IPv6, RFC 8200 8.1), demultiplexing to
 * datagram sockets (including dual-stack AF_INET6 sockets), ICMP port-unreachable for closed ports (RFC 1122 4.1.3.5), and
 * asynchronous ICMP errors delivered to the sending socket (reported on Windows as WSAECONNRESET on the next receive).
 * Limits: no application multicast, one delivery per datagram (the best matching socket), no IPv6 jumbograms.
 */
#include "net.h"

void udp_input(const ip6_t *src, const ip6_t *dst, const uint8_t *seg, uint32_t len, const uint8_t *ip_pkt, uint32_t ip_len)
{
    uint16_t sport, dport, ulen, csum;
    const int v4 = ip6_is_v4(dst);
    const int bcast = v4 ? ip_is_broadcast(ip6_to4(dst)) : ip6_is_multicast(dst);
    sock_t *s, *best = 0;
    int best_score = -1;
    NSTAT(NS_UDP_RX);
    if (len < 8)
        return;
    sport = rd16(seg);
    dport = rd16(seg + 2);
    ulen = rd16(seg + 4);
    csum = rd16(seg + 6);
    if (ulen < 8 || ulen > len)
        return;
    len = ulen;
    if ((!v4 && !csum) || (csum && csum_fold(net_csum_pseudo(src, dst, IPPROTO_UDP_, len) + csum_add(0, seg, len)) != 0)) {
        NSTAT(NS_UDP_BAD_CSUM);
        return;
    }
    if (v4 && dport == 68 && dhcp_input(ip6_to4(src), seg + 8, len - 8))
        return;
    if (!v4 && bcast)
        return;                                             /* no IPv6 group can be joined by a socket */
    for (s = g_socks; s; s = s->next) {
        int score;
        if (s->type != SK_DGRAM || s->dead || !s->bound || s->lport != dport)
            continue;
        score = sock_local_score(s, dst);                   /* < 0: bound elsewhere (also excludes broadcast) */
        if (score < 0)
            continue;
        if (s->connected && (!ip6_eq(&s->rip, src) || s->rport != sport))
            continue;
        score += s->connected ? 4 : 0;
        if (score > best_score) { best = s; best_score = score; }
    }
    if (!net_fw_udp_in(best, src, sport, dport, bcast))
        return;                                             /* unsolicited: no answer, not even port unreachable */
    if (!best) {
        if (!bcast && ip_pkt)
            net_send_port_unreach(src, ip_pkt, ip_len);
        return;
    }
    if (best->dq_bytes + (len - 8) > best->rcvbuf || best->dq_count >= 256)
        return;                                             /* receive buffer full: datagram dropped, like a real stack */
    {
        dgram_t *d = kmalloc(sizeof *d + (len - 8));
        if (!d)
            return;
        d->next = 0;
        d->src = *src;
        d->sport = sport;
        d->len = (uint16_t)(len - 8);
        memcpy(d->data, seg + 8, len - 8);
        if (best->dq_tail) best->dq_tail->next = d; else best->dq_head = d;
        best->dq_tail = d;
        best->dq_bytes += len - 8;
        ++best->dq_count;
    }
    sock_notify(best);
}

static int32_t udp_emit(const ip6_t *src, const ip6_t *dst, uint16_t sport, uint16_t dport, const uint8_t *data, uint32_t len)
{
    uint8_t *u = g_l4;
    uint16_t sum;
    if (len > (ip6_is_v4(dst) ? 65507u : 65527u))
        return NET_ERR(WSAEMSGSIZE);
    wr16(u, sport); wr16(u + 2, dport); wr16(u + 4, (uint16_t)(len + 8)); wr16(u + 6, 0);
    memcpy(u + 8, data, len);
    sum = csum_fold(net_csum_pseudo(src, dst, IPPROTO_UDP_, len + 8) + csum_add(0, u, len + 8));
    wr16(u + 6, sum ? sum : 0xffff);
    NSTAT(NS_UDP_TX);
    return net_output(IPPROTO_UDP_, src, dst, u, len + 8);
}

/* DHCP only: a fixed IPv4 source (possibly 0.0.0.0) and optionally the limited broadcast. */
int32_t udp_send_raw(ip4_t src, ip4_t dst, uint16_t sport, uint16_t dport, const uint8_t *data, uint32_t len, int limited_broadcast)
{
    const ip6_t s = ip6_mapped(src), d = ip6_mapped(limited_broadcast ? 0xffffffffu : dst);
    uint8_t *u = g_l4;
    uint16_t sum;
    if (len > 65507)
        return NET_ERR(WSAEMSGSIZE);
    if (!limited_broadcast)
        return udp_emit(&s, &d, sport, dport, data, len);
    wr16(u, sport); wr16(u + 2, dport); wr16(u + 4, (uint16_t)(len + 8)); wr16(u + 6, 0);
    memcpy(u + 8, data, len);
    sum = csum_fold(net_csum_pseudo(&s, &d, IPPROTO_UDP_, len + 8) + csum_add(0, u, len + 8));
    wr16(u + 6, sum ? sum : 0xffff);
    NSTAT(NS_UDP_TX);
    return ip_output_broadcast(IPPROTO_UDP_, src, u, len + 8);
}

int32_t udp_send(sock_t *s, const ip6_t *dip, uint16_t dport, const uint8_t *data, uint32_t len)
{
    const int v4 = ip6_is_v4(dip);
    ip6_t src = s->lip;
    int32_t st;
    if (ip6_is_null(dip) || !dport)
        return NET_ERR(WSAEADDRNOTAVAIL);
    if (v4 ? s->family == SHZ_AF_INET6 && s->v6only : s->family != SHZ_AF_INET6)
        return NET_ERR(WSAENETUNREACH);
    if (v4 && ip_is_broadcast(ip6_to4(dip)) && !s->broadcast)
        return NET_ERR(WSAEACCES);
    if (!ip6_is_null(&src) && ip6_is_v4(&src) != v4)
        return NET_ERR(WSAENETUNREACH);                     /* bound to an address of the other family */
    if (ip6_is_null(&src)) {
        st = net_route_src(dip, &src, 0);
        if (st)
            return st;
    }
    net_fw_udp_sent(s, dip, dport);
    return udp_emit(&src, dip, s->lport, dport, data, len);
}

int udp_port_bound(uint16_t port)
{
    const sock_t *s;
    for (s = g_socks; s; s = s->next)
        if (s->type == SK_DGRAM && !s->dead && s->bound && s->lport == port)
            return 1;
    return 0;
}

void udp_icmp_error(uint16_t sport, const ip6_t *dst, uint16_t dport, int32_t err)
{
    sock_t *s;
    for (s = g_socks; s; s = s->next)
        if (s->type == SK_DGRAM && !s->dead && s->bound && s->lport == sport &&
            (!s->connected || (ip6_eq(&s->rip, dst) && s->rport == dport))) {
            s->err = err;
            sock_notify(s);
            return;
        }
}
