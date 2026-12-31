/* SPDX-License-Identifier: GPL-2.0-only
 * IPv6 neighbor discovery (RFC 4861), stateless address autoconfiguration (RFC 4862) with stable random interface
 * identifiers (RFC 7217: no MAC address visible in any IPv6 address), duplicate address detection, router solicitation
 * with backoff (RFC 7559), router advertisements (default routers, on-link prefixes, lifetimes, hop limit, MTU, RDNSS
 * of RFC 8106), the neighbor cache, default source address selection (a subset of RFC 6724) and the MLDv1 reports
 * (RFC 2710) switches need to forward the solicited-node groups.
 * Not implemented: redirects, temporary addresses (RFC 8981), DHCPv6 (the M/O flags are ignored), router preferences.
 * In the kernel for the same reason as net_ip6.c: it is part of the IP layer. All options are length checked before use.
 */
#include "net.h"

#define NEIGH_N 16
#define NEIGH_PEND 3
#define ROUTER_N 4
#define PREFIX_N 8
#define RDNSS_N 2
#define MCAST_TRIES 3
#define REACHABLE_MS 30000u
#define RETRANS_MS 1000u
#define DELAY_MS 5000u
#define DAD_MAX 3                                /* RFC 7217 6: give up after this many collisions */
#define RS_INTERVAL_MS 4000u
#define RS_MAX_MS 3600000u

enum { ND_FREE = 0, ND_INCOMPLETE, ND_REACHABLE, ND_STALE, ND_DELAY, ND_PROBE };
typedef struct {
    ip6_t ip;
    uint8_t mac[6];
    uint8_t state, tries, router;
    uint64_t deadline, used;
    uint8_t *pend[NEIGH_PEND];
    uint16_t pend_len[NEIGH_PEND];
} neigh_t;
typedef struct {
    ip6_t ip;
    uint8_t state, origin, plen, dad_sent, collisions;
    uint64_t dad_at, preferred_until, valid_until;       /* 0 = forever */
} addr_t;
typedef struct { ip6_t ip; uint64_t until; } router_t;
typedef struct { ip6_t prefix; uint8_t plen; uint64_t until; } prefix_t;
typedef struct { ip6_t ip; uint64_t until; } rdnss_t;

static neigh_t neigh[NEIGH_N];
static addr_t addrs[SHZ_IP6_MAX_ADDR];
static router_t routers[ROUTER_N];
static prefix_t prefixes[PREFIX_N];
static rdnss_t rdnss[RDNSS_N];
static uint32_t link_mtu = NET_MTU, retrans_ms = RETRANS_MS, reachable_ms = REACHABLE_MS;
static uint8_t cur_hop_limit = 64, iid_secret[16], started;
static unsigned rs_count;
static uint64_t rs_at, mld_answered_at;

static const ip6_t all_nodes = {{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
static const ip6_t all_routers = {{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
static const ip6_t unspecified;

uint32_t nd6_link_mtu(void) { return link_mtu; }
uint8_t nd6_hop_limit(void) { return cur_hop_limit; }

/* ---------------------------------------------------------------- helpers */
static uint64_t until_of(uint32_t secs) { return secs == 0xffffffffu ? 0 : net_now() + (uint64_t)secs * 1000; }
static int usable(const addr_t *a) { return a->state == SHZ_IP6_PREFERRED || a->state == SHZ_IP6_DEPRECATED; }

static ip6_t solicited_node(const ip6_t *a)
{
    ip6_t g = {{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 0}};
    memcpy(g.b + 13, a->b + 13, 3);
    return g;
}

static int prefix_match(const ip6_t *a, const ip6_t *b, unsigned bits)
{
    unsigned i;
    for (i = 0; i < bits / 8; ++i)
        if (a->b[i] != b->b[i])
            return 0;
    return !(bits & 7) || !((a->b[i] ^ b->b[i]) >> (8 - (bits & 7)));
}

static unsigned common_bits(const ip6_t *a, const ip6_t *b)
{
    unsigned i, n = 0;
    for (i = 0; i < 16; ++i) {
        uint8_t x = (uint8_t)(a->b[i] ^ b->b[i]);
        if (!x) { n += 8; continue; }
        while (!(x & 0x80)) { ++n; x = (uint8_t)(x << 1); }
        break;
    }
    return n;
}

static addr_t *addr_find(const ip6_t *a)
{
    unsigned i;
    for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i)
        if (addrs[i].state && ip6_eq(&addrs[i].ip, a))
            return &addrs[i];
    return 0;
}

static addr_t *linklocal_addr(void)
{
    unsigned i;
    for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i)
        if (usable(&addrs[i]) && ip6_is_linklocal(&addrs[i].ip))
            return &addrs[i];
    return 0;
}

int nd6_is_local(const ip6_t *a)
{
    const addr_t *e = addr_find(a);
    return e && usable(e);
}

int nd6_accepts_dst(const ip6_t *dst)
{
    unsigned i;
    if (!ip6_is_multicast(dst))
        return nd6_is_local(dst);                /* a tentative address receives nothing but the multicast ND */
    if (ip6_eq(dst, &all_nodes))
        return 1;
    for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i)
        if (addrs[i].state && addrs[i].state != SHZ_IP6_DUPLICATE) {
            const ip6_t g = solicited_node(&addrs[i].ip);
            if (ip6_eq(dst, &g))
                return 1;
        }
    return 0;
}

int nd6_have_routable_address(void)
{
    unsigned i;
    for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i)
        if (usable(&addrs[i]) && !ip6_is_linklocal(&addrs[i].ip))
            return 1;
    return 0;
}

static int is_ula(const ip6_t *a) { return (a->b[0] & 0xfe) == 0xfc; }

int nd6_select_source(const ip6_t *dst, ip6_t *src)
{
    const int link_scope = ip6_is_linklocal(dst) || (ip6_is_multicast(dst) && (dst->b[1] & 15) <= 2);
    int best = -1;
    unsigned i;
    for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i) {
        const addr_t *a = &addrs[i];
        int score;
        if (!usable(a) || ip6_is_linklocal(&a->ip) != link_scope)
            continue;                            /* scope must match: a link-local source cannot leave the link */
        score = (ip6_eq(&a->ip, dst) ? 4000 : 0) + (a->state == SHZ_IP6_PREFERRED ? 2000 : 0) +
                (is_ula(&a->ip) == is_ula(dst) ? 1000 : 0) + (int)common_bits(&a->ip, dst);
        if (score > best) {
            best = score;
            *src = a->ip;
        }
    }
    return best >= 0;
}

/* ---------------------------------------------------------------- message transmission */
static void nd_send(const ip6_t *src, const ip6_t *dst, uint8_t *msg, uint32_t len, uint8_t hlim, int alert)
{
    wr16(msg + 2, 0);
    wr16(msg + 2, ip6_csum(src, dst, IPPROTO_ICMPV6_, msg, len));
    ip6_output(IPPROTO_ICMPV6_, src, dst, msg, len, hlim, alert);
}

static void mld_report(const ip6_t *group)
{
    uint8_t m[24];
    const addr_t *ll = linklocal_addr();
    memset(m, 0, sizeof m);
    m[0] = 131;
    memcpy(m + 8, group->b, 16);
    nd_send(ll ? &ll->ip : &unspecified, group, m, sizeof m, 1, 1);
}

/* src NULL: duplicate address detection (from ::, no source link-layer option). */
static void send_ns(const ip6_t *target, const ip6_t *dst, const ip6_t *src)
{
    uint8_t m[32];
    memset(m, 0, sizeof m);
    m[0] = 135;
    memcpy(m + 8, target->b, 16);
    if (src) {
        m[24] = 1; m[25] = 1;
        memcpy(m + 26, g_net.mac, 6);
    }
    ++g_ip6stat[N6_NS_TX];
    nd_send(src ? src : &unspecified, dst, m, src ? 32 : 24, 255, 0);
}

static void send_na(const ip6_t *dst, const ip6_t *target, int solicited)
{
    uint8_t m[32];
    memset(m, 0, sizeof m);
    m[0] = 136;
    m[4] = (uint8_t)((solicited ? 0x40 : 0) | 0x20);             /* S, O */
    memcpy(m + 8, target->b, 16);
    m[24] = 2; m[25] = 1;
    memcpy(m + 26, g_net.mac, 6);
    ++g_ip6stat[N6_NA_TX];
    nd_send(target, dst, m, sizeof m, 255, 0);
}

static void send_rs(void)
{
    uint8_t m[16];
    const addr_t *ll = linklocal_addr();
    memset(m, 0, sizeof m);
    m[0] = 133;
    if (ll) {
        m[8] = 1; m[9] = 1;
        memcpy(m + 10, g_net.mac, 6);
    }
    ++g_ip6stat[N6_RS_TX];
    nd_send(ll ? &ll->ip : &unspecified, &all_routers, m, ll ? 16 : 8, 255, 0);
}

/* ---------------------------------------------------------------- neighbor cache */
static void neigh_drop(neigh_t *n)
{
    unsigned i;
    for (i = 0; i < NEIGH_PEND; ++i)
        if (n->pend[i])
            kfree(n->pend[i]);
    memset(n, 0, sizeof *n);
}

void nd6_flush_neighbors(void)
{
    unsigned i;
    for (i = 0; i < NEIGH_N; ++i)
        neigh_drop(&neigh[i]);
}

static router_t *router_find(const ip6_t *ip);

static neigh_t *neigh_find(const ip6_t *ip)
{
    unsigned i;
    for (i = 0; i < NEIGH_N; ++i)
        if (neigh[i].state && ip6_eq(&neigh[i].ip, ip))
            return &neigh[i];
    return 0;
}

/* The least recently used entry is recycled. The (at most ROUTER_N, first come) default routers go last, so a flood of
 * solicitations or advertisements from made-up addresses does not push the real router out of the cache. */
static neigh_t *neigh_alloc(const ip6_t *ip)
{
    neigh_t *best = 0;
    unsigned i;
    int best_kept = 0;
    for (i = 0; i < NEIGH_N; ++i) {
        int kept;
        if (!neigh[i].state) { best = &neigh[i]; break; }
        kept = router_find(&neigh[i].ip) != 0;
        if (!best || kept < best_kept || (kept == best_kept && neigh[i].used < best->used)) {
            best = &neigh[i];
            best_kept = kept;
        }
    }
    neigh_drop(best);
    best->ip = *ip;
    best->used = net_now();
    return best;
}

static void eth_emit(const uint8_t mac[6], uint8_t *pkt, uint32_t len)
{
    memcpy(pkt - ETH_HLEN, mac, 6);
    memcpy(pkt - ETH_HLEN + 6, g_net.mac, 6);
    wr16(pkt - 2, 0x86dd);
    net_eth_tx(pkt - ETH_HLEN, len + ETH_HLEN);
}

static void neigh_flush_pending(neigh_t *n)
{
    static uint8_t f[ETH_HLEN + NET_MTU + 16];
    unsigned i;
    for (i = 0; i < NEIGH_PEND; ++i) {
        if (!n->pend[i])
            continue;
        if (n->pend_len[i] <= NET_MTU) {
            memcpy(f + ETH_HLEN, n->pend[i], n->pend_len[i]);
            eth_emit(n->mac, f + ETH_HLEN, n->pend_len[i]);
        }
        kfree(n->pend[i]);
        n->pend[i] = 0;
    }
}

/* A link-layer address learned from a solicitation or advertisement we were not waiting for (RFC 4861 7.2.3, 6.3.4). */
static neigh_t *neigh_learn(const ip6_t *ip, const uint8_t mac[6])
{
    neigh_t *n = neigh_find(ip);
    if (!n) {
        n = neigh_alloc(ip);
        memcpy(n->mac, mac, 6);
        n->state = ND_STALE;
    } else if (n->state == ND_INCOMPLETE || memcmp(n->mac, mac, 6)) {
        memcpy(n->mac, mac, 6);
        n->state = ND_STALE;
        neigh_flush_pending(n);
    }
    return n;
}

static void solicit(neigh_t *n, int unicast)
{
    ip6_t src;
    const ip6_t g = solicited_node(&n->ip);
    if (!nd6_select_source(&n->ip, &src)) {
        const addr_t *ll = linklocal_addr();
        if (!ll)
            return;
        src = ll->ip;
    }
    send_ns(&n->ip, unicast ? &n->ip : &g, &src);
}

int32_t nd6_transmit(const ip6_t *nexthop, uint8_t *pkt, uint32_t len)
{
    neigh_t *n;
    unsigned i;
    if (!g_net.nic_present)
        return NET_ERR(WSAENETUNREACH);
    if (ip6_is_multicast(nexthop)) {             /* RFC 2464 7: 33:33 + the low 32 bits of the group */
        uint8_t mac[6] = {0x33, 0x33, 0, 0, 0, 0};
        memcpy(mac + 2, nexthop->b + 12, 4);
        eth_emit(mac, pkt, len);
        return 0;
    }
    n = neigh_find(nexthop);
    if (n && n->state != ND_INCOMPLETE) {
        n->used = net_now();
        if (n->state == ND_STALE) {
            n->state = ND_DELAY;
            n->deadline = net_now() + DELAY_MS;
        }
        eth_emit(n->mac, pkt, len);
        return 0;
    }
    if (!n) {
        n = neigh_alloc(nexthop);
        n->state = ND_INCOMPLETE;
    }
    for (i = 0; i < NEIGH_PEND && n->pend[i]; ++i)
        ;
    if (i == NEIGH_PEND) {                       /* full: drop the oldest */
        kfree(n->pend[0]);
        for (i = 0; i + 1 < NEIGH_PEND; ++i) { n->pend[i] = n->pend[i + 1]; n->pend_len[i] = n->pend_len[i + 1]; }
        n->pend[NEIGH_PEND - 1] = 0;
        i = NEIGH_PEND - 1;
    }
    n->pend[i] = kmalloc(len);                   /* copied before soliciting: that reuses the output buffer */
    if (n->pend[i]) {
        memcpy(n->pend[i], pkt, len);
        n->pend_len[i] = (uint16_t)len;
    }
    if (!n->tries) {
        n->tries = 1;
        n->deadline = net_now() + retrans_ms;
        solicit(n, 0);
    }
    return 0;                                    /* sent when the advertisement arrives */
}

/* ---------------------------------------------------------------- routing */
static router_t *router_find(const ip6_t *ip)
{
    unsigned i;
    for (i = 0; i < ROUTER_N; ++i)
        if (routers[i].until && ip6_eq(&routers[i].ip, ip))
            return &routers[i];
    return 0;
}

static const router_t *default_router(void)
{
    const router_t *any = 0;
    unsigned i;
    for (i = 0; i < ROUTER_N; ++i) {
        const neigh_t *n;
        if (!routers[i].until || net_now() >= routers[i].until)
            continue;
        n = neigh_find(&routers[i].ip);
        if (n && n->state != ND_INCOMPLETE)
            return &routers[i];                  /* a router known to be there (RFC 4861 6.3.6) */
        if (!any)
            any = &routers[i];
    }
    return any;
}

int32_t nd6_nexthop(const ip6_t *dst, ip6_t *hop)
{
    const router_t *r;
    unsigned i;
    if (ip6_is_linklocal(dst) || ip6_is_multicast(dst)) {
        *hop = *dst;
        return 0;
    }
    for (i = 0; i < PREFIX_N; ++i)
        if (prefixes[i].plen && prefix_match(&prefixes[i].prefix, dst, prefixes[i].plen)) {
            *hop = *dst;
            return 0;
        }
    r = default_router();
    if (!r)
        return NET_ERR(WSAENETUNREACH);
    *hop = r->ip;
    return 0;
}

const ip6_t *nd6_rdnss(unsigned i)
{
    unsigned k;
    for (k = 0; k < RDNSS_N; ++k)
        if (rdnss[k].until && net_now() < rdnss[k].until && !i--)
            return &rdnss[k].ip;
    return 0;
}

/* ---------------------------------------------------------------- addresses */
#define ROTL64(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND do { v0 += v1; v1 = ROTL64(v1, 13); v1 ^= v0; v0 = ROTL64(v0, 32); v2 += v3; v3 = ROTL64(v3, 16); v3 ^= v2; \
                      v0 += v3; v3 = ROTL64(v3, 21); v3 ^= v0; v2 += v1; v1 = ROTL64(v1, 17); v1 ^= v2; v2 = ROTL64(v2, 32); } while (0)
static uint64_t le64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; --i)
        v = (v << 8) | p[i];
    return v;
}
/* SipHash-2-4 (Aumasson and Bernstein, public domain reference algorithm): the keyed function F of RFC 7217. */
static uint64_t siphash(const uint8_t key[16], const uint8_t *m, uint32_t len)
{
    const uint64_t k0 = le64(key), k1 = le64(key + 8);
    uint64_t v0 = k0 ^ 0x736f6d6570736575ull, v1 = k1 ^ 0x646f72616e646f6dull, v2 = k0 ^ 0x6c7967656e657261ull,
             v3 = k1 ^ 0x7465646279746573ull, last = (uint64_t)len << 56;
    uint32_t i;
    for (; len >= 8; len -= 8, m += 8) {
        const uint64_t w = le64(m);
        v3 ^= w; SIPROUND; SIPROUND; v0 ^= w;
    }
    for (i = 0; i < len; ++i)
        last |= (uint64_t)m[i] << (8 * i);
    v3 ^= last; SIPROUND; SIPROUND; v0 ^= last;
    v2 ^= 0xff; SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}

/* The interface identifier: a function of a per-boot random secret, the prefix, the interface and a collision counter.
 * The same network gives the same address until reboot; different networks give unrelated ones. */
static ip6_t make_address(const ip6_t *prefix, unsigned collisions)
{
    ip6_t a = *prefix;
    uint8_t in[15];
    uint64_t h;
    unsigned i;
    memcpy(in, prefix->b, 8);
    memcpy(in + 8, g_net.mac, 6);
    for (;; ++collisions) {
        in[14] = (uint8_t)collisions;
        h = siphash(iid_secret, in, sizeof in);
        if (h && (h >> 7) != 0xfdffffffffffffffull >> 7)         /* avoid the reserved identifiers of RFC 5453 */
            break;
    }
    for (i = 0; i < 8; ++i)
        a.b[8 + i] = (uint8_t)(h >> (56 - 8 * i));
    return a;
}

static void dad_start(addr_t *a)
{
    const ip6_t g = solicited_node(&a->ip);
    a->state = SHZ_IP6_TENTATIVE;
    a->dad_sent = 0;
    a->dad_at = net_now() + net_rand32() % 200;
    mld_report(&g);                              /* join before probing (RFC 4862 5.4.2) */
}

static void duplicate(addr_t *a)
{
    ip6_t p = a->ip;
    if (++a->collisions < DAD_MAX) {
        memset(p.b + 8, 0, 8);
        a->ip = make_address(&p, a->collisions);
        dad_start(a);
        return;
    }
    a->state = SHZ_IP6_DUPLICATE;
    kprintf("K64 net: IPv6 address collision, giving up on this prefix\n");
}

static void add_address(const ip6_t *prefix, uint8_t origin, uint64_t preferred_until, uint64_t valid_until)
{
    unsigned i;
    for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i)
        if (!addrs[i].state) {
            addr_t *a = &addrs[i];
            memset(a, 0, sizeof *a);
            a->ip = make_address(prefix, 0);
            a->origin = origin;
            a->plen = 64;
            a->preferred_until = preferred_until;
            a->valid_until = valid_until;
            dad_start(a);
            return;
        }
}

static void add_linklocal(void)
{
    ip6_t p;
    memset(&p, 0, sizeof p);
    p.b[0] = 0xfe; p.b[1] = 0x80;
    add_address(&p, SHZ_IP6_ORIGIN_LINKLOCAL, 0, 0);
}

/* ---------------------------------------------------------------- start / reset */
static void defaults(void)
{
    link_mtu = NET_MTU;
    retrans_ms = RETRANS_MS;
    reachable_ms = REACHABLE_MS;
    cur_hop_limit = 64;
    rs_count = 0;
    rs_at = 0;
}

void nd6_start(void)
{
    if (started || !g_net.nic_present)
        return;
    started = 1;
    krandom_get(iid_secret, sizeof iid_secret);
    defaults();
    add_linklocal();
}

void nd6_reset(void)
{
    if (!started) {
        nd6_start();
        return;
    }
    nd6_flush_neighbors();
    memset(addrs, 0, sizeof addrs);
    memset(routers, 0, sizeof routers);
    memset(prefixes, 0, sizeof prefixes);
    memset(rdnss, 0, sizeof rdnss);
    ip6_flush_pmtu();
    defaults();
    add_linklocal();
    net_wake_all();
}

/* ---------------------------------------------------------------- received messages */
/* Every option has a non-zero length that fits (RFC 4861 4.6); returns the first of `type`, at least `min` bytes long. */
static int options_valid(const uint8_t *o, uint32_t len)
{
    while (len) {
        uint32_t l;
        if (len < 2)
            return 0;
        l = (uint32_t)o[1] * 8;
        if (!l || l > len)
            return 0;
        o += l;
        len -= l;
    }
    return 1;
}

static const uint8_t *option(const uint8_t *o, uint32_t len, uint8_t type, uint32_t min)
{
    while (len >= 8) {
        const uint32_t l = (uint32_t)o[1] * 8;
        if (o[0] == type && l >= min)
            return o;
        o += l;
        len -= l;
    }
    return 0;
}

static void prefix_option(const uint8_t *o)
{
    const uint8_t plen = o[2], flags = o[3];
    const uint32_t valid = rd32(o + 4), preferred = rd32(o + 8);
    ip6_t p;
    unsigned i;
    memcpy(p.b, o + 16, 16);
    if (plen > 128 || !plen || preferred > valid || ip6_is_linklocal(&p) || ip6_is_multicast(&p) || ip6_is_v4(&p) ||
        ip6_is_any(&p))
        return;
    if (flags & 0x80) {                                          /* on-link */
        prefix_t *e = 0, *spare = 0;
        for (i = 0; i < PREFIX_N; ++i) {
            if (prefixes[i].plen == plen && prefix_match(&prefixes[i].prefix, &p, plen)) e = &prefixes[i];
            else if (!prefixes[i].plen && !spare) spare = &prefixes[i];
        }
        if (!e) e = spare;
        if (e) {
            if (!valid) {
                memset(e, 0, sizeof *e);
            } else {
                e->prefix = p;
                e->plen = plen;
                e->until = until_of(valid);
            }
        }
    }
    if ((flags & 0x40) && plen == 64) {                          /* autonomous: RFC 4862 5.5.3 */
        const uint64_t now = net_now();
        addr_t *a = 0;
        for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i)
            if (addrs[i].state && addrs[i].origin == SHZ_IP6_ORIGIN_RA && prefix_match(&addrs[i].ip, &p, 64))
                a = &addrs[i];
        if (!a) {
            if (valid) {
                memset(p.b + 8, 0, 8);
                add_address(&p, SHZ_IP6_ORIGIN_RA, until_of(preferred), until_of(valid));
            }
            return;
        }
        {   /* an unauthenticated RA must not be able to expire an address in less than two hours */
            const uint64_t remaining = a->valid_until ? (a->valid_until > now ? a->valid_until - now : 0) : ~0ull;
            const uint64_t got = valid == 0xffffffffu ? ~0ull : (uint64_t)valid * 1000;
            if (got > 7200000ull || got > remaining)
                a->valid_until = until_of(valid);
            else if (remaining > 7200000ull)
                a->valid_until = now + 7200000ull;
        }
        a->preferred_until = preferred ? until_of(preferred) : now;
        if (a->state == SHZ_IP6_DEPRECATED && preferred)
            a->state = SHZ_IP6_PREFERRED;
    }
}

static void rdnss_option(const uint8_t *o)
{
    const uint32_t l = (uint32_t)o[1] * 8, life = rd32(o + 4);
    uint32_t off;
    for (off = 8; off + 16 <= l; off += 16) {
        ip6_t a;
        rdnss_t *e = 0;
        unsigned i;
        memcpy(a.b, o + off, 16);
        if (ip6_is_multicast(&a) || ip6_is_any(&a) || ip6_is_v4(&a) || ip6_is_loopback(&a))
            continue;
        for (i = 0; i < RDNSS_N; ++i)
            if (rdnss[i].until && ip6_eq(&rdnss[i].ip, &a))
                e = &rdnss[i];
        for (i = 0; !e && i < RDNSS_N; ++i)
            if (!rdnss[i].until || net_now() >= rdnss[i].until)
                e = &rdnss[i];
        if (!e)
            continue;
        e->ip = a;
        e->until = life == 0xffffffffu ? ~0ull : life ? net_now() + (uint64_t)life * 1000 : 0;
    }
}

static void ra_input(const ip6_t *src, const uint8_t *m, uint32_t len)
{
    const uint8_t *o;
    uint32_t lifetime, reach, retrans, off;
    router_t *r;
    unsigned i;
    if (len < 16 || !ip6_is_linklocal(src) || !options_valid(m + 16, len - 16))
        return;
    ++g_ip6stat[N6_RA_RX];
    if (m[4])
        cur_hop_limit = m[4];
    lifetime = rd16(m + 6);
    reach = rd32(m + 8);
    retrans = rd32(m + 12);
    if (reach && reach <= 3600000u)
        reachable_ms = reach;
    if (retrans)
        retrans_ms = retrans < 100 ? 100 : retrans > 60000 ? 60000 : retrans;
    r = router_find(src);
    if (!lifetime) {
        if (r)
            memset(r, 0, sizeof *r);
    } else {
        for (i = 0; !r && i < ROUTER_N; ++i)
            if (!routers[i].until || net_now() >= routers[i].until)
                r = &routers[i];
        if (r) {
            r->ip = *src;
            r->until = net_now() + (uint64_t)lifetime * 1000;
        }
    }
    if ((o = option(m + 16, len - 16, 1, 8)) != 0)
        neigh_learn(src, o + 2)->router = 1;
    if ((o = option(m + 16, len - 16, 5, 8)) != 0) {
        const uint32_t mtu = rd32(o + 4);
        if (mtu >= IP6_MIN_MTU && mtu <= NET_MTU)
            link_mtu = mtu;
    }
    for (off = 16; off + 8 <= len; off += (uint32_t)m[off + 1] * 8) {
        const uint32_t l = (uint32_t)m[off + 1] * 8;
        if (m[off] == 3 && l == 32)
            prefix_option(m + off);
        else if (m[off] == 25 && l >= 24)
            rdnss_option(m + off);
    }
    net_wake_all();
}

static void ns_input(const ip6_t *src, const ip6_t *dst, const uint8_t *m, uint32_t len, const uint8_t *smac)
{
    ip6_t target;
    addr_t *a;
    const uint8_t *o;
    const int dad = ip6_is_any(src);
    if (len < 24 || !options_valid(m + 24, len - 24))
        return;
    memcpy(target.b, m + 8, 16);
    o = option(m + 24, len - 24, 1, 8);
    if (ip6_is_multicast(&target))
        return;
    if (dad) {                                   /* RFC 4861 7.1.1 */
        const ip6_t g = solicited_node(&target);
        if (o || !ip6_eq(dst, &g))
            return;
    }
    a = addr_find(&target);
    if (!a || a->state == SHZ_IP6_DUPLICATE)
        return;
    if (a->state == SHZ_IP6_TENTATIVE) {
        if (dad && memcmp(smac, g_net.mac, 6))
            duplicate(a);                        /* somebody else is probing the same address */
        return;
    }
    if (dad) {
        send_na(&all_nodes, &target, 0);
        return;
    }
    if (o)
        neigh_learn(src, o + 2);
    send_na(src, &target, 1);
}

static void na_input(const ip6_t *dst, const uint8_t *m, uint32_t len)
{
    ip6_t target;
    addr_t *a;
    neigh_t *n;
    const uint8_t *o;
    uint8_t flags;
    if (len < 24 || !options_valid(m + 24, len - 24))
        return;
    flags = m[4];
    memcpy(target.b, m + 8, 16);
    if (ip6_is_multicast(&target) || (ip6_is_multicast(dst) && (flags & 0x40)))
        return;
    a = addr_find(&target);
    if (a) {
        if (a->state == SHZ_IP6_TENTATIVE)
            duplicate(a);
        return;                                  /* nobody else's advertisement changes our own address */
    }
    n = neigh_find(&target);
    if (!n)
        return;                                  /* unsolicited advertisements create no entries */
    o = option(m + 24, len - 24, 2, 8);
    if (n->state == ND_INCOMPLETE) {
        if (!o)
            return;
        memcpy(n->mac, o + 2, 6);
        n->state = (flags & 0x40) ? ND_REACHABLE : ND_STALE;
        n->deadline = net_now() + reachable_ms;
        n->tries = 0;
        neigh_flush_pending(n);
    } else {
        const int differs = o && memcmp(n->mac, o + 2, 6);
        if (differs && !(flags & 0x20)) {        /* no override: only doubt what we have */
            if (n->state == ND_REACHABLE)
                n->state = ND_STALE;
            return;
        }
        if (differs)
            memcpy(n->mac, o + 2, 6);
        if (flags & 0x40) {
            n->state = ND_REACHABLE;
            n->deadline = net_now() + reachable_ms;
            n->tries = 0;
        } else if (differs) {
            n->state = ND_STALE;
        }
    }
    if (n->router && !(flags & 0x80)) {          /* it stopped being a router */
        router_t *r = router_find(&target);
        if (r)
            memset(r, 0, sizeof *r);
    }
    n->router = (flags & 0x80) != 0;
}

void nd6_input(uint8_t type, uint8_t code, const ip6_t *src, const ip6_t *dst, uint8_t hlim, const uint8_t *m, uint32_t len,
               const uint8_t *smac)
{
    if (!started || code)
        return;
    if (type == 130) {                           /* MLD query: report the groups we are in */
        unsigned i;
        if (hlim != 1 || len < 24 || !ip6_is_linklocal(src))
            return;
        if (mld_answered_at && net_now() - mld_answered_at < 1000)
            return;                              /* each query draws one report per address: at most once a second */
        mld_answered_at = net_now();
        for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i)
            if (addrs[i].state && addrs[i].state != SHZ_IP6_DUPLICATE) {
                const ip6_t g = solicited_node(&addrs[i].ip);
                mld_report(&g);
            }
        return;
    }
    if (hlim != 255)
        return;                                  /* it crossed a router: not from this link */
    if (type == 134)
        ra_input(src, m, len);
    else if (type == 135)
        ns_input(src, dst, m, len, smac);
    else if (type == 136)
        na_input(dst, m, len);
}

/* ---------------------------------------------------------------- timers */
void nd6_timers(uint64_t now)
{
    unsigned i;
    if (!started)
        return;
    for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i) {
        addr_t *a = &addrs[i];
        if (!a->state)
            continue;
        if (a->valid_until && now >= a->valid_until) {
            memset(a, 0, sizeof *a);
            continue;
        }
        if (a->state == SHZ_IP6_PREFERRED && a->preferred_until && now >= a->preferred_until)
            a->state = SHZ_IP6_DEPRECATED;
        if (a->state == SHZ_IP6_TENTATIVE && now >= a->dad_at) {
            if (!a->dad_sent) {
                const ip6_t g = solicited_node(&a->ip);
                a->dad_sent = 1;
                a->dad_at = now + retrans_ms;
                send_ns(&a->ip, &g, 0);
            } else {
                a->state = a->preferred_until && now >= a->preferred_until ? SHZ_IP6_DEPRECATED : SHZ_IP6_PREFERRED;
                if (ip6_is_linklocal(&a->ip))
                    rs_at = now;
                net_wake_all();
            }
        }
    }
    for (i = 0; i < ROUTER_N; ++i)
        if (routers[i].until && now >= routers[i].until)
            memset(&routers[i], 0, sizeof routers[i]);
    for (i = 0; i < PREFIX_N; ++i)
        if (prefixes[i].plen && prefixes[i].until && now >= prefixes[i].until)
            memset(&prefixes[i], 0, sizeof prefixes[i]);
    for (i = 0; i < NEIGH_N; ++i) {
        neigh_t *n = &neigh[i];
        if (n->state == ND_REACHABLE && now >= n->deadline) {
            n->state = ND_STALE;
        } else if (n->state == ND_DELAY && now >= n->deadline) {
            n->state = ND_PROBE;
            n->tries = 1;
            n->deadline = now + retrans_ms;
            solicit(n, 1);
        } else if ((n->state == ND_INCOMPLETE || n->state == ND_PROBE) && now >= n->deadline) {
            if (n->tries >= MCAST_TRIES) {
                const ip6_t ip = n->ip;
                const int was = n->state;
                neigh_drop(n);
                if (was == ND_INCOMPLETE)
                    tcp_host_unreachable(&ip);
            } else {
                ++n->tries;
                n->deadline = now + retrans_ms;
                solicit(n, n->state == ND_PROBE);
            }
        }
    }
    /* Solicit routers until one answers (three probes 4 s apart, then ever more rarely, up to hourly). */
    /* At least one even when an advertisement already arrived (RFC 4861 6.3.7). */
    if (rs_at && now >= rs_at && (!rs_count || !default_router()) && linklocal_addr()) {
        uint64_t wait = RS_INTERVAL_MS;
        if (++rs_count > 3)
            wait = rs_count - 3 >= 10 ? RS_MAX_MS : (uint64_t)RS_INTERVAL_MS << (rs_count - 3);
        rs_at = now + (wait > RS_MAX_MS ? RS_MAX_MS : wait);
        send_rs();
    }
}

void nd6_get_info(struct shz_net6_info *out)
{
    const uint64_t now = net_now();
    const router_t *r = default_router();
    const ip6_t *d;
    unsigned i, n = 0;
    memset(out, 0, sizeof *out);
    for (i = 0; i < SHZ_IP6_MAX_ADDR; ++i) {
        const addr_t *a = &addrs[i];
        struct shz_ip6_addr_info *o = &out->addr[n];
        if (!a->state)
            continue;
        memcpy(o->addr, a->ip.b, 16);
        o->prefix_len = a->plen;
        o->state = a->state;
        o->origin = a->origin;
        o->preferred_secs = !a->preferred_until ? 0xffffffffu : a->preferred_until > now ? (uint32_t)((a->preferred_until - now) / 1000) : 0;
        o->valid_secs = !a->valid_until ? 0xffffffffu : a->valid_until > now ? (uint32_t)((a->valid_until - now) / 1000) : 0;
        ++n;
    }
    out->naddr = n;
    out->flags = (nd6_have_routable_address() ? 1u : 0) | (r ? 2u : 0);
    out->mtu = link_mtu;
    out->hop_limit = cur_hop_limit;
    if (r) {
        memcpy(out->gateway, r->ip.b, 16);
        out->router_secs = (uint32_t)((r->until - now) / 1000);
    }
    for (i = 0; i < 2 && (d = nd6_rdnss(i)) != 0; ++i) {
        memcpy(out->dns[i], d->b, 16);
        out->ndns = i + 1;
    }
    out->rx = g_ip6stat[N6_RX];
    out->tx = g_ip6stat[N6_TX];
    out->bad_csum = g_ip6stat[N6_BAD_CSUM];
    out->dropped = g_ip6stat[N6_DROP];
    out->ns_tx = g_ip6stat[N6_NS_TX];
    out->na_tx = g_ip6stat[N6_NA_TX];
    out->rs_tx = g_ip6stat[N6_RS_TX];
    out->ra_rx = g_ip6stat[N6_RA_RX];
}
