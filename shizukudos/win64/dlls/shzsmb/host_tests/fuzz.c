/* SPDX-License-Identifier: GPL-2.0-only
 * Deterministic mutation fuzzing: the whole client runs against a recorded server (an unsigned guest session, so mutated
 * bytes reach every parser) with random damage, and the standalone parsers get random and mutated input.
 * usage: fuzz transcript iterations [seed] */
#include "platform.h"
#include "../smb_crypto.h"
#include "../ntlm.h"
#include "../smb2.h"
#include "../srvsvc.h"

static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)(rng >> 16); }

typedef struct { const uint8_t *p; size_t n, at; } replay_t;
static int r_send(void *c, const void *p, size_t n) { (void)c; (void)p; (void)n; return 0; }
static int r_recv(void *c, void *p, size_t n)
{
    replay_t *r = (replay_t *)c;
    if (n > r->n - r->at) return -1;
    memcpy(p, r->p + r->at, n);
    r->at += n;
    return 0;
}

static int entry(void *ctx, const smb_dirent *e)
{
    uint32_t i, sum = 0;
    for (i = 0; i < e->name_len; ++i) sum += e->name[i];
    *(uint32_t *)ctx += sum + (uint32_t)e->size;
    return 0;
}
static void share(void *ctx, const smb_share_info *s) { *(uint32_t *)ctx += (uint32_t)(smb_wlen(s->name) + smb_wlen(s->remark)); }

static int reached[8];

static void client(const uint8_t *data, size_t n)
{
    replay_t r = { data, n, 0 };
    smb_transport io = { &r, r_send, r_recv };
    smb_conn c;
    smb_tree t;
    smb_file d, f;
    smb_credentials cr;
    uint32_t st, sum = 0, got;
    char buf[64];
    int k;
    memset(&cr, 0, sizeof cr);
    cr.user = (const uint16_t *)u""; cr.domain = (const uint16_t *)u""; cr.workstation = (const uint16_t *)u"HOSTTEST"; cr.target_name = (const uint16_t *)u"cifs/shztest";
    deterministic = 1;
    det_state = 1;
    smb2_init(&c, &io, 0, 0x311, 0x311);
    st = smb2_negotiate(&c);
    if (!st) { ++reached[0]; st = smb2_session_setup(&c, &cr); }
    if (!st) { ++reached[1]; st = smb2_tree_connect(&c, (const uint16_t *)u"\\\\127.0.0.1\\public", &t); }
    if (!st) { ++reached[2]; st = smb2_create(&c, &t, (const uint16_t *)u"", 0x00100081u, 0, 7, 1, 1, &d); }
    if (!st) {
        ++reached[3];
        for (k = 0; k < 8 && !(st = smb2_query_directory(&c, &t, &d, (const uint16_t *)u"*", k == 0, entry, &sum)); ++k) { }
        if (st == SMB_STATUS_NO_MORE_FILES) ++reached[4];
        smb2_close(&c, &t, &d);
        if (!smb2_create(&c, &t, (const uint16_t *)u"readme.txt", 0x00120089u, 0, 7, 1, 0x40, &f)) {
            if (!smb2_read(&c, &t, &f, 0, buf, sizeof buf, &got)) ++reached[5];
            smb2_close(&c, &t, &f);
        }
    }
    if (!c.dead) { smb2_tree_disconnect(&c, &t); smb2_logoff(&c); }
    smb2_destroy(&c);
}

int main(int argc, char **argv)
{
    static uint8_t base[1 << 16];
    size_t n;
    long i, iterations;
    FILE *f;
    if (argc < 3) return 2;
    f = fopen(argv[1], "rb");
    if (!f) return 2;
    n = fread(base, 1, sizeof base, f);
    fclose(f);
    iterations = atol(argv[2]);
    if (argc > 3) rng ^= (uint64_t)atol(argv[3]) * 0x2545f4914f6cdd1dull;
    client(base, n);
    if (!reached[5]) { printf("the unmodified transcript does not replay (%d %d %d %d %d %d)\n", reached[0], reached[1], reached[2], reached[3], reached[4], reached[5]); return 1; }
    memset(reached, 0, sizeof reached);

    for (i = 0; i < iterations; ++i) {
        /* exact-size heap copy, so any over-read is seen */
        size_t len = rnd() % 4 == 0 ? rnd() % (n + 1) : n, k;
        uint8_t *m = (uint8_t *)malloc(len ? len : 1);
        const unsigned edits = 1 + rnd() % 6;
        memcpy(m, base, len);
        for (k = 0; k < edits && len; ++k) {
            const size_t at = rnd() % len;
            switch (rnd() % 6) {
            case 0: m[at] ^= (uint8_t)(1 << (rnd() % 8)); break;
            case 1: m[at] = (uint8_t)rnd(); break;
            case 2: if (at + 2 <= len) smb_p16(m + at, rnd() & 1 ? 0xffff : (uint16_t)rnd()); break;
            case 3: if (at + 4 <= len) smb_p32(m + at, rnd() & 1 ? 0xffffffffu : (uint32_t)len - rnd() % 64); break;
            case 4: if (at + 4 <= len) smb_p32(m + at, rnd() % 256); break;
            default: if (at + 8 <= len) { smb_p32(m + at, 0xfffffff0u + rnd() % 16); smb_p32(m + at + 4, 0x7fffffffu); } break;
            }
        }
        client(m, len);
        free(m);
    }
    printf("replay: %ld mutated sessions; passed negotiate %d, session %d, tree %d, open %d, full listing %d, read %d\n",
           iterations, reached[0], reached[1], reached[2], reached[3], reached[4], reached[5]);

    {   /* parsers on their own: random bytes and mutated valid inputs */
        static const uint8_t chal_head[48] = { 'N','T','L','M','S','S','P',0, 2,0,0,0, 0,0,0,0, 56,0,0,0, 0x33,0x82,0x8a,0xe2 };
        static const uint16_t nm[] = { 'u', 0 };
        uint8_t key[16] = { 1 }, sk[16];
        uint32_t sum = 0;
        ntlm_auth_in in;
        int kx;
        memset(&in, 0, sizeof in);
        in.user = in.domain = in.workstation = in.target_name = nm;
        in.ntowf = key;
        for (i = 0; i < iterations; ++i) {
            size_t len = rnd() % 200, k;
            uint8_t *m = (uint8_t *)malloc(len ? len : 1), *out = 0;
            const uint8_t *tok;
            size_t ol, tl;
            for (k = 0; k < len; ++k) m[k] = rnd() & 1 ? 0 : (uint8_t)rnd();
            smb2_parse_directory(m, len, entry, &sum);
            if (len >= 4 && (rnd() & 1)) { smb_p32(m, 1); if (len >= 24) { smb_p32(m + 4, 1); smb_p32(m + 8, 1); smb_p32(m + 12, rnd() % 4); smb_p32(m + 16, 1); smb_p32(m + 20, smb_le32(m + 12)); } }
            srvsvc_parse(m, len, share, &sum);
            if (len > 2 && (rnd() & 1)) { m[0] = 0xa1; m[1] = (uint8_t)(len - 2); if (len > 4) { m[2] = 0x30; m[3] = (uint8_t)(len - 4); } }
            if (!spnego_unwrap(m, len, &tok, &tl) && tl) sum += tok[0] + tok[tl - 1];
            if (len >= 48) {
                memcpy(m, chal_head, rnd() & 1 ? 48 : 24);
                if (rnd() & 1) { smb_p16(m + 40, (uint16_t)(rnd() % (len - 40))); smb_p32(m + 44, 48); }
            }
            if (!ntlm_authenticate(m, len, &in, &out, &ol, sk, &kx)) free(out);
            free(m);
        }
        printf("parsers: %ld inputs each (checksum %u)\n", iterations, sum);
    }
    return 0;
}
