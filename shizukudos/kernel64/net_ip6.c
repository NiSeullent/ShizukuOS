/* SPDX-License-Identifier: GPL-2.0-only
 * IPv6 (RFC 8200) and ICMPv6 (RFC 4443): input with bounded extension header walking, fragment reassembly (RFC 8200 4.5,
 * overlaps discarded as in RFC 5722), output with source fragmentation, echo, ICMPv6 errors in both directions and path
 * MTU discovery (RFC 8201). Neighbor discovery and address configuration are in net_ip6_nd.c.
 *
 * Why this parses packets in the kernel: it is the IP layer. Demultiplexing to sockets, TCP and the neighbor cache live
 * here, so the headers must be read before anything can be handed to a process. Every read is bounds checked against the
 * received length; tests/test_net_ip6_host.py feeds it malformed and random packets under ASan/UBSan.
 */
#include "net.h"

uint32_t g_ip6stat[N6_COUNT];

#define EXT_MAX 8                                /* extension headers in one packet */
#define PMTU_N 8
#define PMTU_MS 600000u                          /* RFC 8201 4: try a larger size again after 10 minutes */
#define R6_N 3
#define R6_MS 60000u                             /* RFC 8200 4.5 */
#define ICMP6_ERRS_PER_SEC 50

typedef struct { ip6_t dst; uint32_t mtu; uint64_t until; } pmtu_t;
static pmtu_t pmtu[PMTU_N];
typedef struct {
    int used, dead;
    ip6_t src, dst;
    uint32_t id;
    uint8_t next;
    uint64_t deadline;
    uint8_t *buf;
    uint32_t total, high, got_units;
    uint8_t bitmap[1024];                        /* one bit per 8-byte unit */
} reasm6_t;
static reasm6_t reasm[R6_N];
#define OUT6_SIZE (ETH_HLEN + LO_MTU + 64)
static uint8_t *g_out6;                             /* outgoing packet under construction; heap, not bss */
static uint64_t err_window;
static unsigned err_count;

/* What the chain walk knows about the datagram it is in. */
typedef struct {
    ip6_t src, dst;
    uint8_t hlim, fragmented;
    const uint8_t *smac;                         /* NULL: loopback */
    const uint8_t *pkt;                          /* the original packet, NULL after reassembly */
    uint32_t pkt_len;
} in6_t;

uint16_t ip6_csum(const ip6_t *src, const ip6_t *dst, uint8_t next, const uint8_t *data, uint32_t len)
{
    return csum_fold(csum_add(csum_add(csum_add(0, src->b, 16), dst->b, 16), data, len) + next + (len >> 16) + (len & 0xffff));
}

/* ---------------------------------------------------------------- path MTU */
void ip6_flush_pmtu(void) { memset(pmtu, 0, sizeof pmtu); }

static uint32_t path_mtu(const ip6_t *dst)
{
    const uint32_t link = nd6_link_mtu();
    unsigned i;
    for (i = 0; i < PMTU_N; ++i)
        if (pmtu[i].mtu && net_now() < pmtu[i].until && ip6_eq(&pmtu[i].dst, dst))
            return pmtu[i].mtu < link ? pmtu[i].mtu : link;
    return link;
}

static void pmtu_learn(const ip6_t *dst, uint32_t mtu)
{
    pmtu_t *e = 0;
    unsigned i;
    if (mtu < IP6_MIN_MTU || mtu >= path_mtu(dst))
        return;                                  /* RFC 8201 4: never below 1280, never raised by a message */
    for (i = 0; i < PMTU_N; ++i) {
        if (pmtu[i].mtu && ip6_eq(&pmtu[i].dst, dst)) { e = &pmtu[i]; break; }
        if (!e || pmtu[i].until < e->until) e = &pmtu[i];
    }
    e->dst = *dst;
    e->mtu = mtu;
    e->until = net_now() + PMTU_MS;
}

/* ---------------------------------------------------------------- output */
int32_t ip6_route_src(const ip6_t *dst, ip6_t *src, uint32_t *mtu)
{
    ip6_t s, hop;
    if (ip6_is_any(dst) || ip6_is_v4(dst))
        return NET_ERR(WSAENETUNREACH);
    if (ip6_is_loopback(dst) || nd6_is_local(dst)) {
        if (src) *src = *dst;
        if (mtu) *mtu = LO_MTU;
        return 0;
    }
    if (!g_net.nic_present || (ip6_is_multicast(dst) && (dst->b[1] & 15) != 2))
        return NET_ERR(WSAENETUNREACH);          /* only link-scope multicast: there is no multicast routing */
    if (!nd6_select_source(dst, &s))
        return NET_ERR(WSAENETUNREACH);          /* e.g. a global destination and only a link-local address */
    if (!ip6_is_multicast(dst) && nd6_nexthop(dst, &hop))
        return NET_ERR(WSAENETUNREACH);
    if (src) *src = s;
    if (mtu) *mtu = path_mtu(dst);
    return 0;
}

static void build_header(uint8_t *h, uint8_t next, uint8_t hlim, const ip6_t *src, const ip6_t *dst, uint32_t plen)
{
    wr32(h, 0x60000000u);
    wr16(h + 4, (uint16_t)plen);
    h[6] = next;
    h[7] = hlim;
    memcpy(h + 8, src->b, 16);
    memcpy(h + 24, dst->b, 16);
}

int32_t ip6_output(uint8_t next, const ip6_t *src, const ip6_t *dst, const uint8_t *payload, uint32_t len, uint8_t hlim,
                   int hbh_alert)
{
    static const uint8_t alert[8] = {0, 0, 5, 2, 0, 0, 1, 0};       /* router alert (MLD) + PadN */
    uint8_t *pkt;
    ip6_t s, hop;
    uint32_t mtu, hl = IP6_HLEN, off;
    int lo;
    int32_t st;
    KASSERT(net_lock_held());
    if (ip6_is_any(dst) || ip6_is_v4(dst) || (src && ip6_is_v4(src)))
        return NET_ERR(WSAENETUNREACH);
    if (!g_out6 && !(g_out6 = kmalloc_large(OUT6_SIZE)))
        return NET_ERR(WSAENOBUFS);
    pkt = g_out6 + ETH_HLEN;
    lo = ip6_is_loopback(dst) || nd6_is_local(dst);
    hop = *dst;
    if (lo) {
        s = src && !ip6_is_any(src) ? *src : *dst;
        mtu = LO_MTU;
    } else {
        if (!g_net.nic_present || (ip6_is_multicast(dst) && (dst->b[1] & 15) != 2))
            return NET_ERR(WSAENETUNREACH);
        if (src && ip6_is_loopback(src))
            return NET_ERR(WSAENETUNREACH);      /* ::1 never leaves the host */
        if (src)
            s = *src;                            /* may be :: (duplicate address detection, router solicitation) */
        else if (!nd6_select_source(dst, &s))
            return NET_ERR(WSAENETUNREACH);
        if (!ip6_is_multicast(dst) && (st = nd6_nexthop(dst, &hop)) != 0)
            return st;
        mtu = ip6_is_multicast(dst) ? nd6_link_mtu() : path_mtu(dst);
    }
    if (!hlim)
        hlim = nd6_hop_limit();
    if (hbh_alert)
        hl += sizeof alert;
    if (len > 65535 - (hbh_alert ? sizeof alert : 0))     /* the 16-bit payload length (also after reassembly) */
        return NET_ERR(WSAEMSGSIZE);
    if (hl + len <= mtu) {
        build_header(pkt, hbh_alert ? 0 : next, hlim, &s, dst, hl - IP6_HLEN + len);
        if (hbh_alert) {
            memcpy(pkt + IP6_HLEN, alert, sizeof alert);
            pkt[IP6_HLEN] = next;
        }
        memcpy(pkt + hl, payload, len);
        ++g_ip6stat[N6_TX];
        if (lo) {
            net_lo_push(pkt, hl + len);
            return 0;
        }
        return nd6_transmit(&hop, pkt, hl + len);
    }
    if (hbh_alert)
        return NET_ERR(WSAEMSGSIZE);
    {   /* source fragmentation (RFC 8200 4.5); routers never fragment IPv6 */
        static uint32_t frag_id;
        const uint32_t per = (mtu - IP6_HLEN - 8) & ~7u;
        if (!frag_id)
            frag_id = net_rand32();
        ++frag_id;
        for (off = 0; off < len; off += per) {
            const uint32_t n = len - off > per ? per : len - off;
            const int more = off + n < len;
            build_header(pkt, 44, hlim, &s, dst, 8 + n);
            pkt[IP6_HLEN] = next;
            pkt[IP6_HLEN + 1] = 0;
            wr16(pkt + IP6_HLEN + 2, (uint16_t)(off | (more ? 1 : 0)));
            wr32(pkt + IP6_HLEN + 4, frag_id);
            memcpy(pkt + IP6_HLEN + 8, payload + off, n);
            ++g_ip6stat[N6_TX];
            if (lo)
                net_lo_push(pkt, IP6_HLEN + 8 + n);
            else if ((st = nd6_transmit(&hop, pkt, IP6_HLEN + 8 + n)) != 0)
                return st;
        }
    }
    return 0;
}

int32_t ip6_send_echo(const ip6_t *dst, uint16_t id, uint16_t seq, uint32_t payload_len)
{
    ip6_t src;
    uint32_t i;
    const int32_t st = ip6_route_src(dst, &src, 0);
    if (st)
        return st;
    g_l4[0] = 128; g_l4[1] = 0; wr16(g_l4 + 2, 0); wr16(g_l4 + 4, id); wr16(g_l4 + 6, seq);
    for (i = 0; i < payload_len; ++i)
        g_l4[8 + i] = (uint8_t)('a' + i % 23);
    wr16(g_l4 + 2, ip6_csum(&src, dst, IPPROTO_ICMPV6_, g_l4, 8 + payload_len));
    return ip6_output(IPPROTO_ICMPV6_, &src, dst, g_l4, 8 + payload_len, 0, 0);
}

/* RFC 4443 2.4: errors are rate limited, never answer an error, a multicast source, or (except where allowed) multicast. */
static void icmp6_send_error(uint8_t type, uint8_t code, uint32_t param, const ip6_t *to, const ip6_t *orig_dst,
                             const uint8_t *orig, uint32_t orig_len, int multicast_ok)
{
    static uint8_t m[IP6_MIN_MTU - IP6_HLEN];
    uint32_t n = orig_len;
    ip6_t src;
    const uint64_t now = net_now();
    if (!orig || ip6_is_any(to) || ip6_is_multicast(to) || (ip6_is_multicast(orig_dst) && !multicast_ok))
        return;
    if (now - err_window >= 1000) { err_window = now; err_count = 0; }
    if (err_count++ >= ICMP6_ERRS_PER_SEC)
        return;
    if (ip6_is_multicast(orig_dst)) {
        if (!nd6_select_source(to, &src))
            return;
    } else {
        src = *orig_dst;
    }
    if (n > sizeof m - 8)
        n = sizeof m - 8;
    m[0] = type; m[1] = code; wr16(m + 2, 0); wr32(m + 4, param);
    memcpy(m + 8, orig, n);
    wr16(m + 2, ip6_csum(&src, to, IPPROTO_ICMPV6_, m, 8 + n));
    ip6_output(IPPROTO_ICMPV6_, &src, to, m, 8 + n, 0, 0);
}

void ip6_send_port_unreach(const ip6_t *to, const uint8_t *orig, uint32_t orig_len)
{
    ip6_t od;
    if (!orig || orig_len < IP6_HLEN)
        return;
    memcpy(od.b, orig + 24, 16);
    icmp6_send_error(1, 4, 0, to, &od, orig, orig_len, 0);
}

/* ---------------------------------------------------------------- ICMPv6 input */
/* An error about a packet we sent; `q` is the quoted packet. Nothing is trusted beyond its bounds, and a change of state
 * needs the quoted flow to exist (RFC 5927 style). */
static void icmp6_error_in(uint8_t type, uint8_t code, uint32_t param, const uint8_t *q, uint32_t ql)
{
    ip6_t qsrc, qdst;
    uint32_t off = IP6_HLEN, mtu = 0;
    uint8_t next;
    int32_t err;
    if (ql < IP6_HLEN || (q[0] >> 4) != 6)
        return;
    memcpy(qsrc.b, q + 8, 16);
    memcpy(qdst.b, q + 24, 16);
    if (!ip6_is_loopback(&qsrc) && !nd6_is_local(&qsrc))
        return;                                  /* we did not send that */
    next = q[6];
    if (next == 44 && ql >= off + 8 && !(rd16(q + off + 2) & 0xfff8)) {
        next = q[off];
        off += 8;
    }
    if (ql < off + 8)
        return;
    if (type == 2) {
        mtu = param;
        if (mtu < IP6_MIN_MTU || ip6_is_multicast(&qdst))
            return;
        err = NET_ERR(WSAEMSGSIZE);
    } else if (type == 1) {
        err = code == 4 ? NET_ERR(WSAECONNRESET) : code == 0 ? NET_ERR(WSAENETUNREACH) : NET_ERR(WSAEHOSTUNREACH);
    } else {
        err = NET_ERR(WSAEHOSTUNREACH);
    }
    if (next == IPPROTO_UDP_) {
        if (mtu) {
            if (udp_port_bound(rd16(q + off)))
                pmtu_learn(&qdst, mtu);
        } else {
            udp_icmp_error(rd16(q + off), &qdst, rd16(q + off + 2), err);
        }
    } else if (next == IPPROTO_TCP_) {
        const int32_t terr = type == 1 && code == 4 ? NET_ERR(WSAECONNREFUSED) : err;
        if (tcp_icmp6_error(&qsrc, rd16(q + off), &qdst, rd16(q + off + 2), rd32(q + off + 4), mtu, terr) && mtu)
            pmtu_learn(&qdst, mtu);
    } else if (next == IPPROTO_ICMPV6_ && q[off] == 128) {
        if (mtu) {
            if (net_ping_pending(rd16(q + off + 4), rd16(q + off + 6)))
                pmtu_learn(&qdst, mtu);
        }
        net_ping_error(rd16(q + off + 4), rd16(q + off + 6), err);
    }
}

static void icmp6_input(const in6_t *in, const uint8_t *p, uint32_t len)
{
    if (len < 4)
        return;
    if (ip6_csum(&in->src, &in->dst, IPPROTO_ICMPV6_, p, len)) {
        ++g_ip6stat[N6_BAD_CSUM];
        return;
    }
    switch (p[0]) {
    case 128:                                    /* echo request: unicast only, as Windows does by default */
        if (p[1] || len < 8 || len > LO_MTU - 128 || ip6_is_multicast(&in->dst) || ip6_is_any(&in->src) ||
            !net_fw_echo_in(IPPROTO_ICMPV6_, !in->smac))
            return;
        memcpy(g_l4, p, len);
        g_l4[0] = 129;
        wr16(g_l4 + 2, 0);
        wr16(g_l4 + 2, ip6_csum(&in->dst, &in->src, IPPROTO_ICMPV6_, g_l4, len));
        ip6_output(IPPROTO_ICMPV6_, &in->dst, &in->src, g_l4, len, 0, 0);
        break;
    case 129:
        if (!p[1] && len >= 8)
            net_ping_reply(&in->src, rd16(p + 4), rd16(p + 6));
        break;
    case 1: case 2: case 3: case 4:
        if (len >= 8)
            icmp6_error_in(p[0], p[1], rd32(p + 4), p + 8, len - 8);
        break;
    case 130: case 134: case 135: case 136:      /* MLD query, RA, NS, NA */
        if (in->smac && !in->fragmented)         /* RFC 6980: fragmented neighbor discovery is ignored */
            nd6_input(p[0], p[1], &in->src, &in->dst, in->hlim, p, len, in->smac);
        break;
    default:                                     /* RS (we are a host), MLD reports, redirects: ignored */
        break;
    }
}

/* ---------------------------------------------------------------- extension headers */
static void walk(in6_t *in, const uint8_t *d, uint32_t len, uint32_t off, uint8_t next);

/* Options of a Hop-by-Hop or Destination Options header at d[off], `hl` bytes. 0 = the packet must be discarded. */
static int options_ok(const in6_t *in, const uint8_t *d, uint32_t off, uint32_t hl)
{
    uint32_t i = off + 2;
    const uint32_t end = off + hl;
    while (i < end) {
        const uint8_t type = d[i];
        uint32_t l;
        if (type == 0) { ++i; continue; }        /* Pad1 */
        if (i + 2 > end)
            return 0;
        l = d[i + 1];
        if (i + 2 + l > end)
            return 0;
        if (type != 1 && type != 5) {            /* PadN and router alert are understood */
            const unsigned action = type >> 6;
            if (action) {
                if (action == 2 || (action == 3 && !ip6_is_multicast(&in->dst)))
                    icmp6_send_error(4, 2, i, &in->src, &in->dst, in->pkt, in->pkt_len, 1);
                return 0;
            }
        }
        i += 2 + l;
    }
    return 1;
}

static void reasm6_free(reasm6_t *r)
{
    if (r->buf)
        kfree(r->buf);
    memset(r, 0, sizeof *r);
}

/* The fragment header is at d[off]; d is the original packet. */
static void fragment_in(in6_t *in, const uint8_t *d, uint32_t len, uint32_t off)
{
    const uint8_t next = d[off];
    const uint16_t fo = rd16(d + off + 2);
    const uint32_t at = fo & 0xfff8, id = rd32(d + off + 4), dl = len - off - 8;
    const int more = fo & 1;
    const uint8_t *data = d + off + 8;
    uint32_t first, last, u, set = 0;
    reasm6_t *r = 0;
    unsigned i;
    if (!dl || (more && (dl & 7)) || at + dl > 65535) {
        ++g_ip6stat[N6_DROP];
        return;
    }
    for (i = 0; i < R6_N; ++i)
        if (reasm[i].used && reasm[i].id == id && ip6_eq(&reasm[i].src, &in->src) && ip6_eq(&reasm[i].dst, &in->dst)) {
            r = &reasm[i];
            break;
        }
    if (!r) {
        for (i = 0; i < R6_N; ++i)
            if (!reasm[i].used) { r = &reasm[i]; break; }
        if (!r) {                                /* table full: evict the oldest */
            r = &reasm[0];
            for (i = 1; i < R6_N; ++i)
                if (reasm[i].deadline < r->deadline) r = &reasm[i];
            reasm6_free(r);
        }
        r->buf = kmalloc(65536);
        if (!r->buf) { memset(r, 0, sizeof *r); return; }
        r->used = 1; r->src = in->src; r->dst = in->dst; r->id = id;
        r->deadline = net_now() + R6_MS;
    }
    if (r->dead)
        return;
    first = at / 8;
    last = (at + dl + 7) / 8;
    for (u = first; u < last; ++u)
        if (r->bitmap[u >> 3] & (1u << (u & 7)))
            ++set;
    if (set == last - first && !memcmp(r->buf + at, data, dl) && (more || r->total == at + dl))
        return;                                  /* an exact duplicate is harmless */
    if (set || (r->total && (at + dl > r->total || (more && at + dl == r->total) || !more)) || (!more && r->high > at + dl)) {
        r->dead = 1;                             /* RFC 5722: overlap or contradiction discards the whole datagram */
        ++g_ip6stat[N6_DROP];
        return;
    }
    memcpy(r->buf + at, data, dl);
    for (u = first; u < last; ++u)
        r->bitmap[u >> 3] |= (uint8_t)(1u << (u & 7));
    r->got_units += last - first;
    if (at + dl > r->high)
        r->high = at + dl;
    if (!more)
        r->total = at + dl;
    if (!at)
        r->next = next;
    if (r->total && r->got_units == (r->total + 7) / 8) {
        uint8_t *buf = r->buf;
        const uint32_t total = r->total;
        const uint8_t nx = r->next;
        r->buf = 0;
        reasm6_free(r);
        in->fragmented = 1;
        in->pkt = 0;
        in->pkt_len = 0;
        walk(in, buf, total, 0, nx);
        kfree(buf);
    }
}

/* `next` describes the header at d[off]. For an unfragmented packet d is the packet (off == 40 at first). */
static void walk(in6_t *in, const uint8_t *d, uint32_t len, uint32_t off, uint8_t next)
{
    unsigned count = 0;
    int first = !in->fragmented;
    for (;;) {
        switch (next) {
        case 0:                                  /* Hop-by-Hop: only right after the IPv6 header */
            if (!first)
                goto drop;
            /* fall through */
        case 60: {                               /* Destination Options */
            uint32_t hl;
            if (off + 8 > len)
                goto drop;
            hl = ((uint32_t)d[off + 1] + 1) * 8;
            if (hl > len - off || !options_ok(in, d, off, hl))
                goto drop;
            next = d[off];
            off += hl;
            break;
        }
        case 43: {                               /* Routing: we are never an intermediate node (RFC 8200 4.4, RFC 5095) */
            uint32_t hl;
            if (off + 8 > len)
                goto drop;
            hl = ((uint32_t)d[off + 1] + 1) * 8;
            if (hl > len - off)
                goto drop;
            if (d[off + 3]) {
                icmp6_send_error(4, 0, in->pkt ? off + 2 : 0, &in->src, &in->dst, in->pkt, in->pkt_len, 0);
                goto drop;
            }
            next = d[off];
            off += hl;
            break;
        }
        case 44:                                 /* Fragment */
            if (off + 8 > len || in->fragmented)
                goto drop;
            if (!(rd16(d + off + 2) & 0xfff9)) { /* atomic fragment (RFC 6946): processed in isolation */
                in->fragmented = 1;
                next = d[off];
                off += 8;
                break;
            }
            fragment_in(in, d, len, off);
            return;
        case 59:                                 /* No Next Header */
            return;
        case IPPROTO_ICMPV6_:
            icmp6_input(in, d + off, len - off);
            return;
        case IPPROTO_UDP_:
            udp_input(&in->src, &in->dst, d + off, len - off, in->pkt, in->pkt_len);
            return;
        case IPPROTO_TCP_:
            tcp_input(&in->src, &in->dst, d + off, len - off);
            return;
        default:                                 /* AH/ESP (no IPsec) and anything unknown */
            if (next != 50 && next != 51 && (!in->smac || !net_fw_active()))
                icmp6_send_error(4, 1, 0, &in->src, &in->dst, in->pkt, in->pkt_len, 0);
            goto drop;
        }
        first = 0;
        if (++count > EXT_MAX)
            goto drop;
    }
drop:
    ++g_ip6stat[N6_DROP];
}

void ip6_input(const uint8_t *p, uint32_t len, const uint8_t *smac)
{
    in6_t in;
    uint32_t plen;
    ++g_ip6stat[N6_RX];
    if (len < IP6_HLEN || (p[0] >> 4) != 6)
        goto drop;
    plen = rd16(p + 4);
    if (plen > len - IP6_HLEN)
        goto drop;                               /* truncated; jumbograms are not supported */
    memset(&in, 0, sizeof in);
    memcpy(in.src.b, p + 8, 16);
    memcpy(in.dst.b, p + 24, 16);
    in.hlim = p[7];
    in.smac = smac;
    in.pkt = p;
    in.pkt_len = IP6_HLEN + plen;                /* strip Ethernet padding */
    /* A v4-mapped address on the wire must never reach a dual-stack socket as if it were IPv4 (RFC 4942 2.2). */
    if (ip6_is_multicast(&in.src) || ip6_is_v4(&in.src) || ip6_is_v4(&in.dst) || ip6_is_any(&in.dst))
        goto drop;
    if (smac) {
        if (ip6_is_loopback(&in.src) || ip6_is_loopback(&in.dst) || (ip6_is_multicast(&in.dst) && (in.dst.b[1] & 15) < 2) ||
            nd6_is_local(&in.src) || !nd6_accepts_dst(&in.dst))
            goto drop;
    } else if (!ip6_is_loopback(&in.dst) && !nd6_is_local(&in.dst)) {
        goto drop;
    }
    walk(&in, p, in.pkt_len, IP6_HLEN, p[6]);
    return;
drop:
    ++g_ip6stat[N6_DROP];
}

void ip6_timers(uint64_t now)
{
    unsigned i;
    for (i = 0; i < R6_N; ++i)
        if (reasm[i].used && now >= reasm[i].deadline)
            reasm6_free(&reasm[i]);
    for (i = 0; i < PMTU_N; ++i)
        if (pmtu[i].mtu && now >= pmtu[i].until)
            memset(&pmtu[i], 0, sizeof pmtu[i]);
    nd6_timers(now);
}
