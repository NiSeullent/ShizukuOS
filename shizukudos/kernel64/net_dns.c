/* SPDX-License-Identifier: GPL-2.0-only
 * Stub DNS resolver (RFC 1035, RFC 3596): A and AAAA queries over UDP (IPv4 or IPv6 transport) to the DHCP servers and the
 * router-advertised (RFC 8106) ones, with retransmission (1 s, 2 s, 4 s) rotating through them, CNAME chains inside one
 * response, name compression, response validation (source address/port, transaction id, QR bit, question echo), a 16-entry
 * positive cache honouring the record TTL (capped at 1 h) and a 30 s negative cache. When both types are wanted they are
 * queried in parallel and the second gets one extra second once the first has answered; AAAA is only asked of the configured
 * servers when the host has a routable IPv6 address. "localhost" and dotted-decimal literals are answered locally.
 * The resolver is in the kernel because it predates the IPv6 work there (NtShzNetResolve); the response parser is bounds
 * checked and host-tested with hostile input. Not implemented: TCP fallback for truncated responses (the addresses that did
 * fit are used), search lists, EDNS, DNSSEC, /etc/hosts.
 */
#include "net.h"

#define DNS_CACHE_N 16
#define DNS_TYPE_A 1
#define DNS_TYPE_AAAA 28
typedef struct {
    char name[128];
    ip6_t addr[DNS_MAX_ADDR];
    uint8_t n, qtype;
    int32_t neg;                                    /* 0 = positive entry, else the cached error */
    ip6_t server;                                   /* the entry answers queries to this server:port only (zero: configured) */
    uint16_t port;
    uint64_t expires;
    uint8_t used;
} dns_ent_t;
static dns_ent_t cache[DNS_CACHE_N];

void dns_flush_cache(void) { memset(cache, 0, sizeof cache); }

static char lc(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

static int parse_dotted(const char *s, ip4_t *out)
{
    uint32_t v = 0, parts = 0, cur = 0, digits = 0;
    for (;; ++s) {
        if (*s >= '0' && *s <= '9') {
            cur = cur * 10 + (uint32_t)(*s - '0');
            if (++digits > 3 || cur > 255) return 0;
        } else if (*s == '.' || *s == 0) {
            if (!digits) return 0;
            v = (v << 8) | cur;
            ++parts; cur = 0; digits = 0;
            if (!*s) break;
        } else {
            return 0;
        }
    }
    if (parts != 4)
        return 0;
    *out = v;
    return 1;
}

/* Decodes the (possibly compressed) name at `off` into dotted lowercase text; *next is the offset after the name field. */
static int dns_name(const uint8_t *p, uint32_t len, uint32_t off, char *out, uint32_t cap, uint32_t *next)
{
    uint32_t o = 0, hops = 0;
    int jumped = 0;
    for (;;) {
        uint32_t l;
        if (off >= len) return -1;
        l = p[off];
        if ((l & 0xc0) == 0xc0) {
            if (off + 1 >= len) return -1;
            if (!jumped) *next = off + 2;
            jumped = 1;
            off = ((l & 0x3f) << 8) | p[off + 1];
            if (++hops > 16) return -1;
            continue;
        }
        if (l & 0xc0) return -1;
        ++off;
        if (l == 0) {
            if (!jumped) *next = off;
            if (o && out[o - 1] == '.') --o;
            if (o >= cap) return -1;
            out[o] = 0;
            return 0;
        }
        if (off + l > len || o + l + 1 >= cap) return -1;
        while (l--) out[o++] = lc((char)p[off++]);
        out[o++] = '.';
    }
}

static uint32_t encode_query(uint8_t *q, uint16_t id, const char *name, uint16_t qtype)
{
    uint32_t o = 12, i = 0;
    memset(q, 0, 12);
    wr16(q, id);
    wr16(q + 2, 0x0100);                            /* RD */
    wr16(q + 4, 1);
    while (name[i]) {
        uint32_t st = o++, l = 0;
        while (name[i] && name[i] != '.') { q[o++] = (uint8_t)name[i++]; ++l; }
        q[st] = (uint8_t)l;
        if (name[i] == '.') ++i;
    }
    q[o++] = 0;
    wr16(q + o, qtype); wr16(q + o + 2, 1);         /* QCLASS IN */
    return o + 4;
}

/* Parses a response to `qname`/`qtype`. Returns 0 with the records of that type, or a NET_ERR(). */
static int32_t parse_response(const uint8_t *p, uint32_t len, uint16_t id, const char *qname, uint16_t qtype, ip6_t *addr,
                              unsigned *n_out, uint32_t *ttl_out)
{
    uint16_t flags, qd, an;
    uint32_t off = 12, i, pass, ttl_min = 0xffffffffu;
    char cur[256], owner[256], target[256];
    uint32_t rr_off[48], rr_type[48], rr_rdlen[48], rr_rdoff[48], rr_ttl[48];
    unsigned nrr = 0, n = 0;
    if (len < 12 || rd16(p) != id)
        return NET_ERR(WSANO_RECOVERY);
    flags = rd16(p + 2);
    if (!(flags & 0x8000))
        return NET_ERR(WSANO_RECOVERY);             /* not a response */
    qd = rd16(p + 4);
    an = rd16(p + 6);
    switch (flags & 15) {
    case 0: break;
    case 3: return NET_ERR(WSAHOST_NOT_FOUND);      /* NXDOMAIN */
    case 2: return NET_ERR(WSATRY_AGAIN);           /* SERVFAIL */
    default: return NET_ERR(WSANO_RECOVERY);
    }
    if (qd != 1)
        return NET_ERR(WSANO_RECOVERY);
    if (dns_name(p, len, off, owner, sizeof owner, &off) || strcmp(owner, qname) || off + 4 > len ||
        rd16(p + off) != qtype || rd16(p + off + 2) != 1)
        return NET_ERR(WSANO_RECOVERY);              /* the question is not the one we asked */
    off += 4;
    for (i = 0; i < an && nrr < 48; ++i) {
        uint32_t next;
        if (dns_name(p, len, off, owner, sizeof owner, &next) || next + 10 > len)
            break;
        rr_off[nrr] = off;
        rr_type[nrr] = rd16(p + next);
        rr_ttl[nrr] = rd32(p + next + 4);
        rr_rdlen[nrr] = rd16(p + next + 8);
        rr_rdoff[nrr] = next + 10;
        if (rr_rdoff[nrr] + rr_rdlen[nrr] > len)
            break;
        off = rr_rdoff[nrr] + rr_rdlen[nrr];
        ++nrr;
    }
    {
        uint32_t k = 0;
        while (qname[k] && k < sizeof cur - 1) { cur[k] = qname[k]; ++k; }
        cur[k] = 0;
    }
    for (pass = 0; pass < 8; ++pass) {              /* follow CNAMEs: owner == cur -> cur = target */
        int changed = 0;
        for (i = 0; i < nrr; ++i) {
            uint32_t nx;
            if (rr_type[i] != 5 || dns_name(p, len, rr_off[i], owner, sizeof owner, &nx) || strcmp(owner, cur))
                continue;
            if (dns_name(p, len, rr_rdoff[i], target, sizeof target, &nx))
                continue;
            if (strcmp(target, cur)) {
                uint32_t k = 0;
                while (target[k] && k < sizeof cur - 1) { cur[k] = target[k]; ++k; }
                cur[k] = 0;
                changed = 1;
            }
            if (rr_ttl[i] < ttl_min) ttl_min = rr_ttl[i];
        }
        if (!changed)
            break;
    }
    for (i = 0; i < nrr && n < DNS_MAX_ADDR; ++i) {
        uint32_t nx;
        if (rr_type[i] != qtype || rr_rdlen[i] != (qtype == DNS_TYPE_A ? 4u : 16u) ||
            dns_name(p, len, rr_off[i], owner, sizeof owner, &nx) || strcmp(owner, cur))
            continue;
        if (qtype == DNS_TYPE_A) {
            addr[n] = ip6_mapped(rd32(p + rr_rdoff[i]));
        } else {
            memcpy(addr[n].b, p + rr_rdoff[i], 16);
            if (ip6_is_v4(&addr[n]) || ip6_is_null(&addr[n]) || ip6_is_multicast(&addr[n]))
                continue;                           /* a mapped or unusable AAAA must not turn into an IPv4 destination */
        }
        ++n;
        if (rr_ttl[i] < ttl_min) ttl_min = rr_ttl[i];
    }
    if (!n)
        return NET_ERR(WSANO_DATA);                 /* the name exists but has no record of this type */
    *n_out = n;
    *ttl_out = ttl_min == 0xffffffffu ? 60 : ttl_min;
    return 0;
}

static dns_ent_t *cache_find(const char *name, uint8_t qtype, const ip6_t *server, uint16_t port)
{
    unsigned i;
    const uint64_t now = net_now();
    for (i = 0; i < DNS_CACHE_N; ++i)
        if (cache[i].used && now < cache[i].expires && cache[i].qtype == qtype && cache[i].port == port &&
            ip6_eq(&cache[i].server, server) && !strcmp(cache[i].name, name))
            return &cache[i];
    return 0;
}

static void cache_put(const char *name, uint8_t qtype, const ip6_t *server, uint16_t port, const ip6_t *addr, unsigned n,
                      int32_t neg, uint32_t ttl_s)
{
    dns_ent_t *e = 0;
    unsigned i;
    const uint64_t now = net_now();
    for (i = 0; i < DNS_CACHE_N; ++i) {
        if (cache[i].used && cache[i].qtype == qtype && cache[i].port == port && ip6_eq(&cache[i].server, server) &&
            !strcmp(cache[i].name, name)) { e = &cache[i]; break; }
        if (!e && (!cache[i].used || now >= cache[i].expires)) e = &cache[i];
    }
    if (!e) e = &cache[net_rand32() % DNS_CACHE_N];
    memset(e, 0, sizeof *e);
    for (i = 0; name[i] && i < sizeof e->name - 1; ++i) e->name[i] = name[i];
    e->n = (uint8_t)n;
    for (i = 0; i < n; ++i) e->addr[i] = addr[i];
    e->neg = neg;
    e->qtype = qtype;
    e->server = *server;
    e->port = port;
    e->expires = now + (uint64_t)(ttl_s > 3600 ? 3600 : ttl_s) * 1000;
    e->used = 1;
}

/* One record type of a lookup in progress. */
typedef struct {
    uint16_t id;
    uint8_t qtype, done, asked;
    int32_t status;
    uint32_t ttl;
    unsigned n;
    ip6_t addr[DNS_MAX_ADDR];
} dns_query_t;

static unsigned dns_servers(const ip6_t *server, ip6_t *out)
{
    unsigned n = 0, i;
    const ip6_t *r;
    if (server) { out[0] = *server; return 1; }
    for (i = 0; i < 2; ++i)
        if (g_net.dns[i])
            out[n++] = ip6_mapped(g_net.dns[i]);
    for (i = 0; i < 2; ++i)
        if ((r = nd6_rdnss(i)) != 0)
            out[n++] = *r;
    return n;
}

/* Sends the unanswered queries and collects answers until the timeout of this attempt. Lock held. */
static void dns_attempt(sock_t *s, const char *name, dns_query_t *q, unsigned nq, const ip6_t *server, uint16_t port,
                        uint32_t timeout_ms, int last_server, int32_t *hard_error)
{
    uint8_t msg[300], resp[1500];
    uint64_t deadline = net_now() + timeout_ms;
    unsigned i, pending = 0;
    for (i = 0; i < nq; ++i) {
        uint32_t qlen;
        int32_t st;
        q[i].asked = 0;
        if (q[i].done)
            continue;
        do
            q[i].id = (uint16_t)net_rand32();
        while (i && q[i].id == q[0].id);
        qlen = encode_query(msg, q[i].id, name, q[i].qtype);
        NSTAT(NS_DNS_QUERY);
        st = udp_send(s, server, port, msg, qlen);
        if (st) {                                   /* no route to this server (e.g. no IPv6): the next one may work */
            q[i].status = st == NET_ERR(WSAENETUNREACH) ? NET_ERR(WSATRY_AGAIN) : st;
            continue;
        }
        q[i].asked = 1;
        ++pending;
    }
    while (pending) {
        uint32_t rl = 0;
        ip6_t from;
        uint16_t fport = 0;
        const uint64_t now = net_now();
        int32_t rs;
        memset(&from, 0, sizeof from);
        rs = ksock_recvfrom(s, resp, sizeof resp, &rl, &from, &fport, deadline > now ? (uint32_t)(deadline - now) : 1);
        if (rs) {
            const int unreachable = rs == NET_ERR(WSAECONNRESET) || rs == NET_ERR(WSAENETUNREACH) || rs == NET_ERR(WSAEHOSTUNREACH);
            for (i = 0; i < nq; ++i)
                if (!q[i].done && q[i].asked)
                    q[i].status = (rs == NET_ERR(WSAETIMEDOUT) || unreachable) ? NET_ERR(WSATRY_AGAIN) : rs;
            if (rs != NET_ERR(WSAETIMEDOUT) && (!unreachable || last_server))
                *hard_error = 1;                    /* interrupted, or ICMP says the only server is not there */
            return;
        }
        if (!ip6_eq(&from, server) || fport != port || rl < 12)
            continue;                               /* not the answer to our query: ignore it, keep waiting */
        for (i = 0; i < nq; ++i)
            if (!q[i].done && q[i].asked && rd16(resp) == q[i].id)
                break;
        if (i == nq)
            continue;
        q[i].status = parse_response(resp, rl, q[i].id, name, q[i].qtype, q[i].addr, &q[i].n, &q[i].ttl);
        q[i].asked = 0;
        --pending;
        if (q[i].status != NET_ERR(WSATRY_AGAIN)) {
            q[i].done = 1;                          /* SERVFAIL is retried, every other verdict is final */
            if (!q[i].status && pending) {
                const uint64_t grace = net_now() + 1000;
                if (grace < deadline) deadline = grace;
            }
        }
    }
}

int32_t dns_resolve(const char *name_in, unsigned want, ip6_t *out, unsigned max, unsigned *count, const ip6_t *server, uint16_t port)
{
    char name[256];
    uint32_t n = 0, i, labels_len = 0;
    ip4_t lit;
    ip6_t key, servers[4];
    dns_query_t *q;
    unsigned nq = 0, nsrv, attempt, k, j;
    int32_t st = NET_ERR(WSATRY_AGAIN), hard = 0, verdict = 0;
    static const uint32_t timeouts[3] = {1000, 2000, 4000};
    static const ip6_t loop6 = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    sock_t *s = 0;
    *count = 0;
    for (i = 0; name_in[i]; ++i) {
        if (n >= 253) return NET_ERR(WSAHOST_NOT_FOUND);
        name[n++] = lc(name_in[i]);
    }
    if (n && name[n - 1] == '.') --n;
    name[n] = 0;
    if (!n)
        return NET_ERR(WSAHOST_NOT_FOUND);
    for (i = 0; i <= n; ++i) {                      /* labels must be 1..63 bytes */
        if (i == n || name[i] == '.') {
            if (!labels_len || labels_len > 63) return NET_ERR(WSAHOST_NOT_FOUND);
            labels_len = 0;
        } else {
            ++labels_len;
        }
    }
    if (!strcmp(name, "localhost")) {
        if ((want & DNS_WANT_AAAA) && *count < max) out[(*count)++] = loop6;
        if ((want & DNS_WANT_A) && *count < max) out[(*count)++] = ip6_mapped(IP4(127, 0, 0, 1));
        return *count ? 0 : NET_ERR(WSANO_DATA);
    }
    if (parse_dotted(name, &lit)) {
        if (!(want & DNS_WANT_A) || !max) return NET_ERR(WSANO_DATA);
        out[0] = ip6_mapped(lit); *count = 1; return 0;
    }
    if (net_ensure_init())
        return NET_ERR(WSAENETDOWN);
    q = kzalloc(2 * sizeof *q);
    if (!q)
        return NET_ERR(WSAENOBUFS);
    net_lock();
    memset(&key, 0, sizeof key);
    if (server) key = *server;
    if (!port) port = 53;
    if (!server) port = 53;
    if (!server && (want & DNS_WANT_A) && (want & DNS_WANT_AAAA) && !nd6_have_routable_address())
        want &= ~DNS_WANT_AAAA;                     /* answers that nothing could use (as Windows does) */
    if (want & DNS_WANT_AAAA) q[nq++].qtype = DNS_TYPE_AAAA;
    if (want & DNS_WANT_A) q[nq++].qtype = DNS_TYPE_A;
    nsrv = dns_servers(server, servers);
    for (k = 0, j = 0; k < nq; ++k) {
        dns_ent_t *e = cache_find(name, q[k].qtype, &key, port);
        q[k].status = NET_ERR(WSATRY_AGAIN);
        if (e && nsrv) {
            NSTAT(NS_DNS_CACHE_HIT);
            q[k].done = 1;
            q[k].status = e->neg;
            q[k].n = e->n;
            for (i = 0; i < e->n; ++i) q[k].addr[i] = e->addr[i];
            ++j;
        }
    }
    if (j < nq && nsrv) {
        unsigned cached_from = 0;
        for (k = 0; k < nq; ++k)
            if (q[k].done) cached_from |= 1u << k;
        s = sock_new(SK_DGRAM, 1);
        if (!s) { net_unlock(); kfree(q); return NET_ERR(WSAENOBUFS); }
        s->family = SHZ_AF_INET6;
        s->v6only = 0;
        s->lport = sock_alloc_port(SK_DGRAM);
        s->bound = 1;
        for (attempt = 0; attempt < 3 && !hard; ++attempt) {
            unsigned open = 0, answered = 0, need_a = 0;
            for (k = 0; k < nq; ++k) {
                if (!q[k].done) { ++open; need_a |= q[k].qtype == DNS_TYPE_A; }
                else if (!q[k].status) ++answered;
            }
            if (!open || (answered && attempt && !need_a))
                break;                              /* A answered and AAAA stayed silent: do not stall on it */
            dns_attempt(s, name, q, nq, &servers[attempt % nsrv], port, timeouts[attempt], nsrv == 1, &hard);
        }
        sock_close_kernel(s);
        for (k = 0; k < nq; ++k) {
            if (cached_from & (1u << k))
                continue;
            if (q[k].done && !q[k].status)
                cache_put(name, q[k].qtype, &key, port, q[k].addr, q[k].n, 0, q[k].ttl);
            else if (q[k].status == NET_ERR(WSAHOST_NOT_FOUND) || q[k].status == NET_ERR(WSANO_DATA))
                cache_put(name, q[k].qtype, &key, port, 0, 0, q[k].status, 30);  /* RFC 2308 (fixed 30 s: no SOA parsing) */
            else if (nq == 2 && q[k].qtype == DNS_TYPE_AAAA && !q[k].done && q[1 - k].done && !q[1 - k].status)
                cache_put(name, q[k].qtype, &key, port, 0, 0, NET_ERR(WSANO_DATA), 30);
        }
    }
    for (k = 0; k < nq; ++k) {
        if (!q[k].status) {
            for (i = 0; i < q[k].n && *count < max; ++i) out[(*count)++] = q[k].addr[i];
        } else if (q[k].status == NET_ERR(WSAHOST_NOT_FOUND)) {
            verdict = q[k].status;
        } else if (q[k].status == NET_ERR(WSANO_DATA)) {
            if (!verdict) verdict = q[k].status;
        } else {
            st = q[k].status;
        }
    }
    net_unlock();
    kfree(q);
    if (*count)
        return 0;
    return verdict ? verdict : st;
}
