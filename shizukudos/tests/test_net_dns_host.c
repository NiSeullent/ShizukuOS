/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of the DNS response parser of kernel64/net_dns.c (compiled unchanged) under ASan/UBSan: record types that must
 * not become destinations, then random and mutated responses. Run through test_net_ip6_host.py. */
#include <stdio.h>
#include <stdlib.h>
#include "net_dns.c"

net_cfg_t g_net;
static uint32_t rng = 7;
uint32_t net_rand32(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }

static int bad;
#define CHECK(c, m) do { if (!(c)) { printf("FAIL: %s (line %d)\n", m, __LINE__); ++bad; } } while (0)

static uint32_t response(uint8_t *p, uint16_t qtype, const uint8_t *rdata, uint16_t rdlen)
{
    uint32_t n = encode_query(p, 0x1234, "h.test", qtype);
    wr16(p + 2, 0x8180);
    wr16(p + 6, 1);
    wr16(p + n, 0xc00c); wr16(p + n + 2, qtype); wr16(p + n + 4, 1); wr32(p + n + 6, 60); wr16(p + n + 10, rdlen);
    memcpy(p + n + 12, rdata, rdlen);
    return n + 12 + rdlen;
}

static int32_t parse(const uint8_t *p, uint32_t len, uint16_t qtype, ip6_t *addr, unsigned *n)
{
    uint8_t *copy = malloc(len ? len : 1);                  /* exact size: ASan sees any overread */
    uint32_t ttl = 0;
    int32_t st;
    memcpy(copy, p, len);
    *n = 0;
    st = parse_response(copy, len, 0x1234, "h.test", qtype, addr, n, &ttl);
    free(copy);
    return st;
}

int main(void)
{
    static uint8_t p[2048];
    static const uint8_t good[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1};
    static const uint8_t mcast[16] = {0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t zero[16];
    ip6_t addr[DNS_MAX_ADDR];
    unsigned n, r, i;
    uint32_t len;
    len = response(p, DNS_TYPE_AAAA, good, 16);
    CHECK(!parse(p, len, DNS_TYPE_AAAA, addr, &n) && n == 1 && !memcmp(addr[0].b, good, 16), "AAAA record");
    len = response(p, DNS_TYPE_AAAA, mapped, 16);
    CHECK(parse(p, len, DNS_TYPE_AAAA, addr, &n) && !n, "v4-mapped AAAA rejected");
    len = response(p, DNS_TYPE_AAAA, mcast, 16);
    CHECK(parse(p, len, DNS_TYPE_AAAA, addr, &n) && !n, "multicast AAAA rejected");
    len = response(p, DNS_TYPE_AAAA, zero, 16);
    CHECK(parse(p, len, DNS_TYPE_AAAA, addr, &n) && !n, "unspecified AAAA rejected");
    len = response(p, DNS_TYPE_AAAA, good, 4);
    CHECK(parse(p, len, DNS_TYPE_AAAA, addr, &n) && !n, "short AAAA rejected");
    len = response(p, DNS_TYPE_A, good, 4);
    CHECK(!parse(p, len, DNS_TYPE_A, addr, &n) && n == 1 && ip6_is_v4(&addr[0]), "A record is mapped");
    for (r = 0; r < 300000; ++r) {
        if (r & 1) {                                        /* a mutated good answer */
            len = response(p, r & 2 ? DNS_TYPE_A : DNS_TYPE_AAAA, good, r & 2 ? 4 : 16);
            for (i = net_rand32() % 8 + 1; i; --i) p[net_rand32() % len] = (uint8_t)net_rand32();
            if (!(net_rand32() % 4)) len = net_rand32() % (len + 1);
        } else {                                            /* noise behind a matching header and question */
            const uint32_t q = encode_query(p, 0x1234, "h.test", r & 2 ? DNS_TYPE_A : DNS_TYPE_AAAA);
            wr16(p + 2, 0x8180);
            wr16(p + 6, (uint16_t)(net_rand32() % 80));
            len = q + net_rand32() % (r % 5 ? 120 : 1400);
            for (i = q; i < len; ++i) p[i] = (uint8_t)(net_rand32() % (net_rand32() & 1 ? 16 : 256));
            for (i = q; i + 2 < len; i += 1 + net_rand32() % 20)
                if (!(net_rand32() % 3)) { p[i] = 0xc0; p[i + 1] = (uint8_t)(net_rand32() % len); }
        }
        parse(p, len, r & 2 ? DNS_TYPE_A : DNS_TYPE_AAAA, addr, &n);
        CHECK(n <= DNS_MAX_ADDR, "address count bounded");
        if (bad > 10) break;
    }
    printf("DNS parser: %u random responses, %s\n", r, bad ? "FAIL" : "PASS");
    return bad != 0;
}
