/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of kernel64/net_ip6.c and net_ip6_nd.c (compiled unchanged, with a stub proc_internal.h) under ASan/UBSan:
 * fixed hostile inputs with their expected effect, then random and mutated packets with valid checksums.
 * Run: python3 shizukudos/tests/test_net_ip6_host.py */
#include <stdio.h>
#include <stdlib.h>
#include "net.h"

/* ---------------------------------------------------------------- stubs for the rest of the stack */
net_cfg_t g_net;
static uint8_t l4_store[NET_L4_MAX + 128];
uint8_t *g_l4 = l4_store;
static uint64_t now_ms = 1000;
static uint32_t rng = 12345;
static unsigned tx_frames, delivered_udp, delivered_tcp, live_allocs;
static uint8_t last_tx[2048];
static uint32_t last_tx_len;

uint64_t net_now(void) { return now_ms; }
uint32_t net_rand32(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }
void krandom_get(void *p, size_t n) { uint8_t *b = p; while (n--) *b++ = (uint8_t)net_rand32(); }
void *kmalloc(size_t n) { ++live_allocs; return malloc(n); }
void *kzalloc(size_t n) { ++live_allocs; return calloc(1, n); }
void *kmalloc_large(uint64_t n) { return calloc(1, n); }         /* the two buffers are allocated once and kept */
void kfree(void *p) { if (p) --live_allocs; free(p); }
int net_lock_held(void) { return 1; }
void net_wake_all(void) { }
uint32_t csum_add(uint32_t s, const void *p, uint32_t n)
{
    const uint8_t *b = p;
    for (; n >= 2; n -= 2, b += 2) s += ((uint32_t)b[0] << 8) | b[1];
    if (n) s += (uint32_t)b[0] << 8;
    return s;
}
uint16_t csum_fold(uint32_t s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return (uint16_t)~s; }
void net_lo_push(const uint8_t *p, uint32_t len) { volatile uint8_t x = 0; uint32_t i; for (i = 0; i < len; ++i) x ^= p[i]; }
int net_eth_tx(const uint8_t *f, uint32_t len)
{
    ++tx_frames;
    last_tx_len = len < sizeof last_tx ? len : sizeof last_tx;
    memcpy(last_tx, f, last_tx_len);
    return 0;
}
static void touch(const uint8_t *p, uint32_t len) { volatile uint8_t x = 0; uint32_t i; for (i = 0; i < len; ++i) x ^= p[i]; }
void udp_input(const ip6_t *s, const ip6_t *d, const uint8_t *seg, uint32_t len, const uint8_t *pkt, uint32_t plen)
{
    (void)s; (void)d; touch(seg, len); if (pkt) touch(pkt, plen); ++delivered_udp;
}
void tcp_input(const ip6_t *s, const ip6_t *d, const uint8_t *seg, uint32_t len) { (void)s; (void)d; touch(seg, len); ++delivered_tcp; }
void udp_icmp_error(uint16_t sp, const ip6_t *d, uint16_t dp, int32_t e) { (void)sp; (void)d; (void)dp; (void)e; }
int udp_port_bound(uint16_t p) { return p & 1; }
int tcp_icmp6_error(const ip6_t *l, uint16_t lp, const ip6_t *r, uint16_t rp, uint32_t seq, uint32_t mtu, int32_t err)
{
    (void)l; (void)r; (void)seq; (void)mtu; (void)err; return (lp ^ rp) & 1;
}
void tcp_host_unreachable(const ip6_t *h) { (void)h; }
void net_ping_reply(const ip6_t *s, uint16_t id, uint16_t seq) { (void)s; (void)id; (void)seq; }
void net_ping_error(uint16_t id, uint16_t seq, int32_t e) { (void)id; (void)seq; (void)e; }
int net_ping_pending(uint16_t id, uint16_t seq) { return (id ^ seq) & 1; }
int net_fw_active(void) { return 0; }                          /* net_fw.c is not part of this test */
int net_fw_echo_in(uint8_t proto, int loopback) { (void)proto; (void)loopback; return 1; }

/* ---------------------------------------------------------------- packet construction */
static int bad;
#define CHECK(c, m) do { if (!(c)) { printf("FAIL: %s (line %d)\n", m, __LINE__); ++bad; } } while (0)

static const uint8_t PEER_MAC[6] = {0x52, 0x56, 0, 0, 0, 0x99};
static ip6_t LL_PEER = {{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99}};
static ip6_t ALL = {{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
static ip6_t prefix_of(uint8_t n) { ip6_t p = {{0x20, 0x01, 0x0d, 0xb8, 0, n}}; return p; }

/* Feeds one packet from the wire, in a buffer of exactly its size so ASan sees any overread. */
static void feed(const uint8_t *pkt, uint32_t len)
{
    uint8_t *copy = malloc(len ? len : 1);
    memcpy(copy, pkt, len);
    ip6_input(copy, len, PEER_MAC);
    free(copy);
}

static uint32_t packet(uint8_t *out, const ip6_t *src, const ip6_t *dst, uint8_t next, uint8_t hlim, const uint8_t *pl, uint32_t len)
{
    wr32(out, 0x60000000u);
    wr16(out + 4, (uint16_t)len);
    out[6] = next;
    out[7] = hlim;
    memcpy(out + 8, src->b, 16);
    memcpy(out + 24, dst->b, 16);
    memcpy(out + 40, pl, len);
    return 40 + len;
}

static void icmp(const ip6_t *src, const ip6_t *dst, uint8_t hlim, uint8_t type, uint8_t code, const uint8_t *body, uint32_t len)
{
    static uint8_t m[2048], p[2100];
    m[0] = type; m[1] = code; m[2] = m[3] = 0;
    memcpy(m + 4, body, len);
    wr16(m + 2, ip6_csum(src, dst, 58, m, 4 + len));
    feed(p, packet(p, src, dst, 58, hlim, m, 4 + len));
}

/* RA body (after type/code/checksum): one autonomous on-link prefix per entry of `pfx`. */
static uint32_t ra_body(uint8_t *b, uint16_t lifetime, const uint8_t *pfx, unsigned np, int slla)
{
    uint32_t n = 12;
    unsigned i;
    memset(b, 0, 12);
    b[0] = 64;
    wr16(b + 2, lifetime);
    if (slla) { b[n] = 1; b[n + 1] = 1; memcpy(b + n + 2, PEER_MAC, 6); n += 8; }
    for (i = 0; i < np; ++i) {
        ip6_t p = prefix_of(pfx[i]);
        memset(b + n, 0, 32);
        b[n] = 3; b[n + 1] = 4; b[n + 2] = 64; b[n + 3] = 0xc0;
        wr32(b + n + 4, 86400); wr32(b + n + 8, 14400);
        memcpy(b + n + 16, p.b, 16);
        n += 32;
    }
    return n;
}

static void run(uint64_t ms) { uint64_t end = now_ms + ms; while (now_ms < end) { now_ms += 100; ip6_timers(now_ms); } }
static struct shz_net6_info info(void) { struct shz_net6_info in; nd6_get_info(&in); return in; }
static ip6_t own_ll(void)
{
    struct shz_net6_info in = info();
    ip6_t a;
    unsigned i;
    memset(&a, 0, sizeof a);
    for (i = 0; i < in.naddr; ++i)
        if (in.addr[i].origin == SHZ_IP6_ORIGIN_LINKLOCAL) memcpy(a.b, in.addr[i].addr, 16);
    return a;
}

static void fixed_cases(void)
{
    uint8_t b[2048], pl[2048], pkt[2100];
    uint8_t one = 1;
    uint32_t n;
    ip6_t me, global = {{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x66}};
    struct shz_net6_info in;
    unsigned i, before;

    nd6_start();
    run(3000);
    me = own_ll();
    CHECK(!ip6_is_any(&me) && nd6_is_local(&me), "link-local address after DAD");

    n = ra_body(b, 1800, &one, 1, 1);
    icmp(&LL_PEER, &ALL, 64, 134, 0, b, n);
    CHECK(info().naddr == 1 && !(info().flags & 2), "RA with hop limit 64 ignored");
    icmp(&global, &ALL, 255, 134, 0, b, n);
    CHECK(info().naddr == 1 && !(info().flags & 2), "RA from a global source ignored");
    icmp(&LL_PEER, &ALL, 255, 134, 1, b, n);
    CHECK(info().naddr == 1, "RA with code 1 ignored");
    b[12 + 8 + 1] = 0;                                    /* prefix option length 0 */
    icmp(&LL_PEER, &ALL, 255, 134, 0, b, n);
    CHECK(info().naddr == 1 && !(info().flags & 2), "RA with a zero-length option ignored entirely");
    n = ra_body(b, 1800, &one, 1, 1);
    {   /* atomic fragment in front of an RA (RFC 6980) */
        static uint8_t m[2048];
        m[0] = 58; m[1] = 0; wr16(m + 2, 0); wr32(m + 4, 7);
        m[8] = 134; m[9] = 0; wr16(m + 10, 0); memcpy(m + 12, b, n);
        wr16(m + 10, ip6_csum(&LL_PEER, &ALL, 58, m + 8, 4 + n));
        feed(pkt, packet(pkt, &LL_PEER, &ALL, 44, 255, m, 12 + n));
        CHECK(info().naddr == 1 && !(info().flags & 2), "fragmented RA ignored");
    }
    icmp(&LL_PEER, &ALL, 255, 134, 0, b, n);
    run(3000);
    CHECK(info().naddr == 2 && (info().flags & 3) == 3, "a good RA gives an address and a router");

    for (i = 0; i < 500; ++i) {                           /* flood: routers, prefixes, addresses stay bounded */
        uint8_t p = (uint8_t)(2 + i % 250);
        ip6_t s = LL_PEER;
        s.b[13] = 1; s.b[14] = (uint8_t)(i >> 8); s.b[15] = (uint8_t)i;
        n = ra_body(b, 1800, &p, 1, i & 1);
        icmp(&s, &ALL, 255, 134, 0, b, n);
    }
    run(3000);
    in = info();
    CHECK(in.naddr <= SHZ_IP6_MAX_ADDR, "address table bounded");
    CHECK(!memcmp(in.gateway, LL_PEER.b, 16), "the first router survives the flood");
    for (i = 0; i < 2000; ++i) {                          /* solicitations from made-up sources */
        ip6_t s = LL_PEER, sn = {{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff}};
        s.b[13] = 2; s.b[14] = (uint8_t)(i >> 8); s.b[15] = (uint8_t)i;
        memcpy(sn.b + 13, me.b + 13, 3);
        memset(b, 0, 4); memcpy(b + 4, me.b, 16); b[20] = 1; b[21] = 1; memcpy(b + 22, PEER_MAC, 6);
        icmp(&s, &sn, 255, 135, 0, b, 28);
    }
    CHECK(!memcmp(info().gateway, LL_PEER.b, 16), "router still there after a solicitation flood");

    /* MLD queries are answered at most once a second */
    memset(b, 0, 20);
    now_ms += 5000;
    before = tx_frames;
    for (i = 0; i < 100; ++i) icmp(&LL_PEER, &ALL, 1, 130, 0, b, 20);
    CHECK(tx_frames - before <= SHZ_IP6_MAX_ADDR, "MLD query flood rate limited");

    /* ICMPv6 errors are rate limited */
    now_ms += 5000;
    before = tx_frames;
    for (i = 0; i < 500; ++i) {
        pl[0] = 59; pl[1] = 0; pl[2] = 0x80; pl[3] = 4; pl[4] = pl[5] = pl[6] = pl[7] = 0;    /* unknown option, action 10 */
        feed(pkt, packet(pkt, &LL_PEER, &me, 60, 64, pl, 8));
    }
    CHECK(tx_frames - before <= 50, "ICMPv6 parameter problem errors rate limited");

    /* overlapping fragments discard the datagram (RFC 5722) */
    {
        static const uint8_t frag[3][2] = { {0, 1}, {1, 1}, {2, 0} };    /* offsets in units of 16 bytes: the second overlaps */
        before = delivered_udp;
        for (i = 0; i < 3; ++i) {
            const uint16_t off = i == 0 ? 0 : i == 1 ? 8 : 32;
            memset(pl, 0, sizeof pl);
            pl[0] = 17; wr16(pl + 2, (uint16_t)(off | frag[i][1])); wr32(pl + 4, 99);
            feed(pkt, packet(pkt, &LL_PEER, &me, 44, 64, pl, 8 + 16));
        }
        CHECK(delivered_udp == before, "overlapping fragments are not delivered");
        for (i = 0; i < 2; ++i) {                        /* and a clean pair is */
            memset(pl, 0, sizeof pl);
            pl[0] = 17; wr16(pl + 2, (uint16_t)(i ? 16 : 1)); wr32(pl + 4, 100);
            feed(pkt, packet(pkt, &LL_PEER, &me, 44, 64, pl, 8 + 16));
        }
        CHECK(delivered_udp == before + 1, "two clean fragments are reassembled");
    }
    /* link reset forgets everything */
    nd6_reset();
    CHECK(info().naddr == 1 && !(info().flags & 3) && !info().ndns, "nd6_reset leaves only a new tentative link-local");
    run(3000);
}

static ip6_t random_addr(const ip6_t *me)
{
    ip6_t a;
    unsigned i;
    switch (net_rand32() % 6) {
    case 0: return *me;
    case 1: return LL_PEER;
    case 2: return ALL;
    case 3: a = prefix_of(1); a.b[15] = (uint8_t)net_rand32(); return a;
    case 4: memset(&a, 0, sizeof a); return a;
    default: for (i = 0; i < 16; ++i) a.b[i] = (uint8_t)net_rand32(); if (net_rand32() & 1) { a.b[0] = 0xfe; a.b[1] = 0x80; } return a;
    }
}

static void fuzz(unsigned rounds)
{
    static const uint8_t types[] = { 1, 2, 3, 4, 128, 129, 130, 133, 134, 135, 136 };
    static const uint8_t nexts[] = { 0, 6, 17, 43, 44, 50, 58, 59, 60, 200 };
    static uint8_t pl[2048], pkt[2100], b[2048];
    unsigned r;
    for (r = 0; r < rounds; ++r) {
        ip6_t me = own_ll(), src = random_addr(&me), dst = random_addr(&me);
        uint32_t len = net_rand32() % (r % 7 ? 160 : 1400), i, n;
        const unsigned kind = net_rand32() % 4;
        for (i = 0; i < len; ++i) pl[i] = (uint8_t)(net_rand32() % (net_rand32() & 1 ? 8 : 256));
        if (net_rand32() % 3) dst = net_rand32() & 1 ? me : ALL;
        if (kind == 0) {                                 /* random extension header chain */
            for (i = 0; i + 8 <= len; i += 8) { pl[i] = nexts[net_rand32() % sizeof nexts]; if (net_rand32() % 4) pl[i + 1] = 0; }
            if (len >= 8 && net_rand32() & 1) { wr16(pl + 2, (uint16_t)(net_rand32() % 64 * 8 + (net_rand32() & 1))); wr32(pl + 4, net_rand32() % 4); }
            feed(pkt, packet(pkt, &src, &dst, nexts[net_rand32() % sizeof nexts], (uint8_t)net_rand32(), pl, len));
        } else if (kind == 1) {                          /* ICMPv6 with a valid checksum */
            const uint8_t t = types[net_rand32() % sizeof types];
            if (t <= 4 && len >= 52) {                   /* an error quoting one of our packets */
                pl[4] = 0x60; memcpy(pl + 12, me.b, 16); if (net_rand32() & 1) pl[10] = nexts[net_rand32() % sizeof nexts];
                if (t == 2) wr32(pl, 1000 + net_rand32() % 1000);
            }
            icmp(&src, &dst, net_rand32() % 4 ? 255 : (uint8_t)net_rand32(), t, net_rand32() % 4 ? 0 : (uint8_t)net_rand32(), pl, len);
        } else if (kind == 2) {                          /* a mutated valid RA / NS / NA */
            const unsigned which = net_rand32() % 3;
            uint8_t p = (uint8_t)(net_rand32() % 12);
            if (which == 0) {
                n = ra_body(b, (uint16_t)net_rand32(), &p, 1, 1);
                b[n] = 25; b[n + 1] = 3; memset(b + n + 2, 0, 22); wr32(b + n + 4, net_rand32()); b[n + 8] = 0x20; n += 24;
                b[n] = 5; b[n + 1] = 1; wr16(b + n + 2, 0); wr32(b + n + 4, net_rand32() % 3000); n += 8;
            } else {
                memset(b, 0, 28); b[0] = (uint8_t)net_rand32(); memcpy(b + 4, me.b, 16); b[20] = (uint8_t)which; b[21] = 1; n = 28;
                if (net_rand32() & 1) memcpy(b + 4, LL_PEER.b, 16);
            }
            for (i = net_rand32() % 4; i; --i) b[net_rand32() % n] = (uint8_t)net_rand32();
            if (net_rand32() % 8 == 0) n = net_rand32() % (n + 1);
            icmp(net_rand32() % 4 ? &LL_PEER : &src, which == 0 ? &ALL : &me, 255, (uint8_t)(134 + which), 0, b, n);
        } else {                                         /* raw bytes, sometimes with a plausible header */
            len += 40;
            for (i = 0; i < len; ++i) pkt[i] = (uint8_t)net_rand32();
            if (net_rand32() & 1) { pkt[0] = 0x60; wr16(pkt + 4, (uint16_t)(net_rand32() % (len - 39))); memcpy(pkt + 24, me.b, 16); }
            feed(pkt, net_rand32() % 16 ? len : net_rand32() % len);
        }
        if (r % 64 == 0) { run(200); }
        if (r % 4096 == 0) { run(net_rand32() % 100000); nd6_reset(); run(3000); n = ra_body(b, 1800, (const uint8_t *)"\1", 1, 1); icmp(&LL_PEER, &ALL, 255, 134, 0, b, n); }
        {   /* traffic towards the neighbor cache: resolution, pending queues, fragmentation */
            if (r % 16 == 0) {
                ip6_t to = random_addr(&me);
                const uint32_t size = net_rand32() % 4000;
                ip6_output(17, 0, &to, g_l4 + 60000, size, 0, 0);
            }
        }
        CHECK(info().naddr <= SHZ_IP6_MAX_ADDR, "address table bounded");
        if (bad > 10) return;
    }
}

int main(int argc, char **argv)
{
    const unsigned rounds = argc > 1 ? (unsigned)strtoul(argv[1], 0, 10) : 200000;
    g_net.nic_present = 1;
    memcpy(g_net.mac, "\x52\x54\x00\x12\x34\x56", 6);
    fixed_cases();
    printf("fixed hostile cases: %s\n", bad ? "FAIL" : "ok");
    fuzz(rounds);
    printf("fuzz: %u rounds, %u frames sent, %u UDP and %u TCP payloads delivered\n", rounds, tx_frames, delivered_udp, delivered_tcp);
    nd6_flush_neighbors();
    now_ms += 10000000;
    ip6_timers(now_ms);                                   /* expires reassemblies */
    CHECK(live_allocs == 0, "no leaked kernel allocations");
    printf(bad ? "FAIL\n" : "PASS\n");
    return bad != 0;
}
