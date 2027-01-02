/* SPDX-License-Identifier: GPL-2.0-only
 * The client core against a real server over BSD sockets.
 * usage: interop host port user password   (the server's shares: share, public (guest), secret (encryption required)) */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include "platform.h"
#include "../smb_crypto.h"
#include "../ntlm.h"
#include "../smb2.h"
#include "../srvsvc.h"

static int fails, checks;
#define CHECK(c, ...) do { ++checks; if (!(c)) { ++fails; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const char *g_host, *g_port, *g_user, *g_password;

typedef struct { int fd; int tamper_at, replies; FILE *record; int framed; } link_t;   /* tamper_at: flip a byte in that reply */

static int l_send(void *ctx, const void *p, size_t n)
{
    link_t *l = (link_t *)ctx;
    while (n) {
        ssize_t r = send(l->fd, p, n, 0);
        if (r <= 0) return -1;
        p = (const char *)p + r;
        n -= (size_t)r;
    }
    return 0;
}

static int l_recv(void *ctx, void *p, size_t n)
{
    link_t *l = (link_t *)ctx;
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(l->fd, (char *)p + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    if (l->record) fwrite(p, 1, n, l->record);
    if (n != 4 && ++l->replies == l->tamper_at) ((uint8_t *)p)[n - 1] ^= 1;
    return 0;
}

static int dial(link_t *l)
{
    struct sockaddr_in a;
    struct timeval tv = { 10, 0 };
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)atoi(g_port));
    inet_pton(AF_INET, g_host, &a.sin_addr);
    l->fd = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(l->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return connect(l->fd, (struct sockaddr *)&a, sizeof a);
}

typedef struct { link_t l; smb_conn c; smb_tree t; } session_t;

/* user 0 = anonymous */
static uint32_t open_session(session_t *s, const char *share, const char *user, const char *password, uint32_t opt,
                             uint16_t dmin, uint16_t dmax, int tamper)
{
    smb_transport io;
    smb_credentials cr;
    uint8_t key[16];
    char upper[64], unc[128];
    size_t i;
    uint32_t st;
    FILE *record = s->l.record;
    memset(s, 0, sizeof *s);
    s->l.record = record;
    s->l.tamper_at = tamper;
    if (dial(&s->l)) return SMB_E_IO;
    io.ctx = &s->l; io.send = l_send; io.recv = l_recv;
    smb2_init(&s->c, &io, opt, dmin, dmax);
    memset(&cr, 0, sizeof cr);
    cr.workstation = u16("HOSTTEST");
    cr.domain = u16("");
    cr.target_name = u16("cifs/shztest");
    if (user) {
        for (i = 0; user[i] && i < 63; ++i) upper[i] = user[i] >= 'a' && user[i] <= 'z' ? user[i] - 32 : user[i];
        upper[i] = 0;
        ntlm_ntowfv2(u16(password), u16(upper), u16(""), key);
        cr.user = u16(user);
        cr.ntowf = key;
    } else cr.user = u16("");
    st = smb2_negotiate(&s->c);
    if (!st) st = smb2_session_setup(&s->c, &cr);
    if (!st && share) {
        snprintf(unc, sizeof unc, "\\\\%s\\%s", g_host, share);
        st = smb2_tree_connect(&s->c, u16(unc), &s->t);
    }
    return st;
}

static void close_session(session_t *s)
{
    if (!s->c.dead) { smb2_tree_disconnect(&s->c, &s->t); smb2_logoff(&s->c); }
    close(s->l.fd);
    smb2_destroy(&s->c);
}

typedef struct { const char *want; unsigned count; int found; uint64_t size; } find_t;
static int find_entry(void *ctx, const smb_dirent *e)
{
    find_t *f = (find_t *)ctx;
    uint32_t i;
    ++f->count;
    for (i = 0; i < e->name_len; ++i) if ((uint8_t)f->want[i] != e->name[i] || !f->want[i]) return 0;
    if (!f->want[i]) { f->found = 1; f->size = e->size; }
    return 0;
}

static uint32_t list(session_t *s, const char *dir, find_t *f)
{
    smb_file d;
    uint32_t st = smb2_create(&s->c, &s->t, u16(dir), 0x00100081u, 0, 7, 1, 1, &d);
    int restart = 1;
    if (st) return st;
    while (!(st = smb2_query_directory(&s->c, &s->t, &d, u16("*"), restart, find_entry, f))) restart = 0;
    smb2_close(&s->c, &s->t, &d);
    return st == SMB_STATUS_NO_MORE_FILES ? 0 : st;
}

#define BIG (5u * 1024 * 1024 + 123)
static void file_battery(const char *share, const char *label, uint32_t opt, uint16_t dmin, uint16_t dmax, int expect_encrypt)
{
    session_t s = { 0 };
    smb_file f, d;
    uint8_t *out = (uint8_t *)malloc(BIG), *back = (uint8_t *)malloc(BIG);
    uint32_t st, n, off;
    find_t find = { "big.bin", 0, 0, 0 };
    size_t i;
    st = open_session(&s, share, g_user, g_password, opt, dmin, dmax, 0);
    CHECK(!st, "%s: connect status %08x", label, st);
    if (st) goto done;
    printf("  %s: dialect %04x signing %d encrypt %d cipher %d\n", label, s.c.dialect, s.c.signing, s.c.encrypt || s.t.encrypt, s.c.cipher);
    CHECK(s.c.signing, "%s: not signing", label);
    CHECK((s.c.encrypt || s.t.encrypt) == expect_encrypt, "%s: encryption state", label);
    st = smb2_create(&s.c, &s.t, u16("t_dir"), 0x00100080u, 0, 7, 2, 1, &d);
    CHECK(!st, "%s: mkdir %08x", label, st);
    if (!st) smb2_close(&s.c, &s.t, &d);
    for (i = 0; i < BIG; ++i) out[i] = (uint8_t)(i * 31 + (i >> 11));
    st = smb2_create(&s.c, &s.t, u16("t_dir\\big.bin"), 0x00120196u, 0x80, 7, 5, 0x40, &f);
    CHECK(!st, "%s: create %08x", label, st);
    for (off = 0; !st && off < BIG; off += n) st = smb2_write(&s.c, &s.t, &f, off, out + off, BIG - off, &n);
    CHECK(!st && off == BIG, "%s: write %08x at %u", label, st, off);
    st = smb2_close(&s.c, &s.t, &f);
    st = smb2_create(&s.c, &s.t, u16("t_dir\\big.bin"), 0x00120089u, 0, 7, 1, 0x40, &f);
    CHECK(!st && f.size == BIG, "%s: reopen %08x size %llu", label, st, (unsigned long long)f.size);
    for (off = 0; !st && off < BIG; off += n) {
        st = smb2_read(&s.c, &s.t, &f, off, back + off, BIG - off, &n);
        if (!st && !n) break;
    }
    CHECK(!st && off == BIG && !memcmp(out, back, BIG), "%s: read back %08x %u", label, st, off);
    st = smb2_read(&s.c, &s.t, &f, BIG, back, 100, &n);
    CHECK(st == SMB_STATUS_END_OF_FILE, "%s: read past end %08x", label, st);
    smb2_close(&s.c, &s.t, &f);
    st = list(&s, "t_dir", &find);
    CHECK(!st && find.found && find.size == BIG, "%s: list %08x found %d count %u", label, st, find.found, find.count);
    /* rename, stat, delete */
    st = smb2_create(&s.c, &s.t, u16("t_dir\\big.bin"), 0x00110080u, 0, 7, 1, 0, &f);
    CHECK(!st, "%s: open for rename %08x", label, st);
    if (!st) {
        uint8_t info[64] = { 0 };
        const uint16_t *nn = u16("t_dir\\moved.bin");
        smb_p32(info + 16, 30);
        memcpy(info + 20, nn, 30);
        st = smb2_set_info(&s.c, &s.t, &f, 10, info, 50);
        CHECK(!st, "%s: rename %08x", label, st);
        smb2_close(&s.c, &s.t, &f);
    }
    st = smb2_create(&s.c, &s.t, u16("t_dir"), 0x00110080u, 0, 7, 1, 1, &d);
    if (!st) {
        const uint8_t one = 1;
        st = smb2_set_info(&s.c, &s.t, &d, 13, &one, 1);
        CHECK(st == 0xC0000101u, "%s: rmdir of non-empty %08x", label, st);
        smb2_close(&s.c, &s.t, &d);
    }
    for (i = 0; i < 2; ++i) {
        st = smb2_create(&s.c, &s.t, u16(i ? "t_dir" : "t_dir\\moved.bin"), 0x00110080u, 0, 7, 1, i ? 1 : 0x40, &f);
        if (!st) {
            const uint8_t one = 1;
            st = smb2_set_info(&s.c, &s.t, &f, 13, &one, 1);
            smb2_close(&s.c, &s.t, &f);
        }
        CHECK(!st, "%s: delete %zu %08x", label, i, st);
    }
    st = smb2_create(&s.c, &s.t, u16("t_dir"), 0x00100080u, 0, 7, 1, 0, &f);
    CHECK(st == 0xC0000034u, "%s: deleted dir still there %08x", label, st);
done:
    close_session(&s);
    free(out);
    free(back);
}

static unsigned seen_share, seen_hidden, seen_total;
static void one_share(void *ctx, const smb_share_info *si)
{
    char n[64];
    int i;
    (void)ctx;
    for (i = 0; si->name[i] && i < 63; ++i) n[i] = (char)si->name[i];
    n[i] = 0;
    ++seen_total;
    printf("  share %-10s type %08x\n", n, si->type);
    if (!strcmp(n, "share")) seen_share = 1;
    if (!strcmp(n, "hidden$")) seen_hidden = 1;
}

int main(int argc, char **argv)
{
    session_t s = { 0 };
    uint32_t st;
    find_t find = { "readme.txt", 0, 0, 0 };
    static const struct { const char *name; uint16_t d; } dialects[] = { { "2.1", 0x210 }, { "3.0", 0x300 }, { "3.0.2", 0x302 }, { "3.1.1", 0x311 } };
    unsigned i;
    int tamper;
    if (argc < 5) return 2;
    g_host = argv[1]; g_port = argv[2]; g_user = argv[3]; g_password = argv[4];

    if (argc > 5) {                                       /* record an anonymous session for the fuzzer */
        deterministic = 1;
        det_state = 1;
        s.l.record = fopen(argv[5], "wb");
        st = open_session(&s, "public", 0, 0, 0, 0x311, 0x311, 0);
        CHECK(!st, "record: connect %08x", st);
        if (!st) {
            smb_file f;
            char buf[64];
            uint32_t n;
            list(&s, "", &find);
            if (!smb2_create(&s.c, &s.t, u16("readme.txt"), 0x00120089u, 0, 7, 1, 0x40, &f)) {
                smb2_read(&s.c, &s.t, &f, 0, buf, sizeof buf, &n);
                smb2_close(&s.c, &s.t, &f);
            }
        }
        close_session(&s);
        fclose(s.l.record);
        s.l.record = 0;
        deterministic = 0;
        printf("record: %d checks, %d failed\n", checks, fails);
        return fails != 0;
    }

    for (i = 0; i < 4; ++i) {
        char label[32];
        snprintf(label, sizeof label, "signed %s", dialects[i].name);
        file_battery("share", label, 0, dialects[i].d, dialects[i].d, 0);
        if (dialects[i].d >= 0x300) {
            snprintf(label, sizeof label, "sealed %s", dialects[i].name);
            file_battery("share", label, SMB_OPT_ENCRYPT, dialects[i].d, dialects[i].d, 1);
        }
    }
    file_battery("secret", "share requiring encryption", 0, 0, 0, 1);
    st = open_session(&s, "secret", g_user, g_password, 0, 0x210, 0x210, 0);
    CHECK(st, "encrypted share over 2.1 should be refused (%08x)", st);
    close_session(&s);
    st = open_session(&s, "share", g_user, g_password, SMB_OPT_ENCRYPT, 0x210, 0x210, 0);
    CHECK(st == SMB_E_NOENCRYPT, "encryption required with 2.1: %08x", st);
    close_session(&s);

    st = open_session(&s, "share", g_user, "wrong-password", 0, 0, 0, 0);
    CHECK(st == 0xC000006Du, "wrong password: %08x", st);
    close_session(&s);
    st = open_session(&s, "nosuch", g_user, g_password, 0, 0, 0, 0);
    CHECK(st == 0xC00000CCu, "missing share: %08x", st);
    close_session(&s);

    /* unknown user: Samba maps it to guest; a password logon must not silently become guest */
    st = open_session(&s, "public", "nobody-here", "x", 0, 0, 0, 0);
    CHECK(st == SMB_E_GUEST, "guest downgrade must be refused: %08x", st);
    close_session(&s);
    st = open_session(&s, "public", "guest", "", SMB_OPT_ALLOW_GUEST, 0, 0, 0);
    CHECK(!st && !s.c.signing, "guest logon: %08x signing %d", st, s.c.signing);
    if (!st) { st = list(&s, "", &find); CHECK(!st && find.found, "guest list %08x", st); }
    close_session(&s);
    find.found = 0;
    st = open_session(&s, "public", 0, 0, 0, 0, 0, 0);
    CHECK(!st, "anonymous logon: %08x", st);
    if (!st) { st = list(&s, "", &find); CHECK(!st && find.found, "anonymous list %08x", st); }
    close_session(&s);
    st = open_session(&s, "share", 0, 0, 0, 0, 0, 0);
    CHECK(st == 0xC0000022u, "anonymous on a private share: %08x", st);
    close_session(&s);

    /* a modified reply must be noticed: replies 1 = negotiate, 2 = challenge, 3 = session success, 4 = tree connect */
    for (i = 0; i < 4; ++i)
        for (tamper = 2; tamper <= 4; ++tamper) {
            st = open_session(&s, "share", g_user, g_password, 0, dialects[i].d, dialects[i].d, tamper);
            if (!st) {
                find_t f2 = { "x", 0, 0, 0 };
                st = list(&s, "", &f2);
            }
            CHECK(st, "%s: tampered reply %d accepted", dialects[i].name, tamper);
            close_session(&s);
        }
    st = open_session(&s, "share", g_user, g_password, 0, 0x311, 0x311, 1);
    CHECK(st, "3.1.1: tampered negotiate accepted");
    close_session(&s);
    st = open_session(&s, "share", g_user, g_password, SMB_OPT_ENCRYPT, 0, 0, 4);
    CHECK(st == SMB_E_SIGNATURE, "tampered sealed reply: %08x", st);
    close_session(&s);

    for (i = 0; i < 4; ++i) {
        st = open_session(&s, "IPC$", g_user, g_password, 0, dialects[i].d, dialects[i].d, 0);
        CHECK(!st, "IPC$ %s: %08x", dialects[i].name, st);
        if (!st) {
            seen_share = seen_hidden = seen_total = 0;
            st = srvsvc_enum(&s.c, &s.t, u16(g_host), one_share, 0);
            CHECK(!st && seen_share && seen_hidden && seen_total >= 5, "share list %s: %08x total %u", dialects[i].name, st, seen_total);
        }
        close_session(&s);
    }
    printf("interop: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
