/* SPDX-License-Identifier: GPL-2.0-only
 * The Sandbox vault (vault.h). Every integer on disk is little endian. */
#include "vault.h"
#include <string.h>
#include <stdlib.h>
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define CHUNK 65536u
#define TAG 16u
#define SLOT 92u                                /* salt[32] iv[12] wrapped[32] tag[16] */
#define H_SEQ 16u
#define H_ID 24u
#define H_ITER 40u
#define H_PRESENT 44u
#define H_SLOT0 48u
#define H_MAC (H_SLOT0 + 2u * SLOT)             /* 232 */
#define H_SUM (H_MAC + 32u)
#define H_SIZE (H_SUM + 32u)                    /* 296 */
#define I_HEAD 60u                              /* magic[8] version seq[8] vault_id[16] iv[12] plain_len[8] + pad */
#define B_HEAD 40u                              /* magic[8] salt[32] */
#define E_FIXED 40u                             /* path_len flags pad size mtime id[16] */
#define ITER_MIN 1000u                          /* the app asks for VAULT_ITERATIONS; tests for fewer */
#define ITER_MAX 10000000u
#define INDEX_MAX (16u + VAULT_FILES_MAX * (E_FIXED + VAULT_PATH_MAX))

static const char MAGIC_HDR[8] = { 'S', 'H', 'Z', 'V', 'L', 'T', '0', '1' };
static const char MAGIC_IDX[8] = { 'S', 'H', 'Z', 'I', 'D', 'X', '0', '1' };
static const char MAGIC_BLB[8] = { 'S', 'H', 'Z', 'B', 'L', 'B', '0', '1' };
static const char B32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

typedef struct { uint8_t (*id)[16]; uint32_t n, cap; } idlist;

struct vault {
    vault_io io;
    uint8_t master[32], index_key[32], blob_key[32];
    uint8_t header[H_SIZE];
    uint64_t header_seq, index_seq;
    vault_entry *files;
    uint32_t count, cap;
    vault_settings settings;
    idlist retired, dead;                       /* dropped since the last commit / by the last commit */
    int dirty;
};

/* ------------------------------------------------------------------------------------------------ small things */
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t get64(const uint8_t *p) { return (uint64_t)get32(p) | (uint64_t)get32(p + 4) << 32; }
static void wipe(void *p, size_t n) { if (p) mbedtls_platform_zeroize(p, n); }

static int hmac(const uint8_t *key, size_t key_len, const void *data, size_t n, uint8_t out[32])
{
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, key_len, data, n, out) ? VAULT_EIO : VAULT_OK;
}

static int sha256(const void *data, size_t n, uint8_t out[32])
{
    return mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), data, n, out) ? VAULT_EIO : VAULT_OK;
}

/* PBKDF2-HMAC-SHA256 (RFC 8018), one 32-byte block. */
static int pbkdf2(const void *password, size_t n, const uint8_t salt[32], uint32_t iterations, uint8_t out[32])
{
    mbedtls_md_context_t md;
    uint8_t u[32], block[4] = { 0, 0, 0, 1 };
    uint32_t i;
    unsigned k;
    int bad;
    mbedtls_md_init(&md);
    bad = mbedtls_md_setup(&md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1) ||
          mbedtls_md_hmac_starts(&md, password, n) || mbedtls_md_hmac_update(&md, salt, 32) ||
          mbedtls_md_hmac_update(&md, block, 4) || mbedtls_md_hmac_finish(&md, u);
    memcpy(out, u, 32);
    for (i = 1; i < iterations && !bad; ++i) {
        bad = mbedtls_md_hmac_reset(&md) || mbedtls_md_hmac_update(&md, u, 32) || mbedtls_md_hmac_finish(&md, u);
        for (k = 0; k < 32; ++k) out[k] ^= u[k];
    }
    mbedtls_md_free(&md);
    wipe(u, sizeof u);
    return bad ? VAULT_EIO : VAULT_OK;
}

static int gcm_key(mbedtls_gcm_context *g, const uint8_t key[32])
{
    mbedtls_gcm_init(g);
    return mbedtls_gcm_setkey(g, MBEDTLS_CIPHER_ID_AES, key, 256) ? VAULT_EIO : VAULT_OK;
}

static int seal(mbedtls_gcm_context *g, const uint8_t iv[12], const uint8_t *aad, size_t aad_len, const uint8_t *in,
                size_t n, uint8_t *out, uint8_t tag[TAG])
{
    return mbedtls_gcm_crypt_and_tag(g, MBEDTLS_GCM_ENCRYPT, n, iv, 12, aad, aad_len, in, out, TAG, tag) ? VAULT_EIO : VAULT_OK;
}

static int unseal(mbedtls_gcm_context *g, const uint8_t iv[12], const uint8_t *aad, size_t aad_len, const uint8_t *in,
                  size_t n, uint8_t *out, const uint8_t tag[TAG])
{
    return mbedtls_gcm_auth_decrypt(g, n, iv, 12, aad, aad_len, tag, TAG, in, out) ? VAULT_ECORRUPT : VAULT_OK;
}

static int read_full(const vault_io *io, void *f, void *buf, uint32_t n)
{
    uint32_t got = 0;
    while (got < n) {
        const int r = io->read(io->ctx, f, (uint8_t *)buf + got, n - got);
        if (r < 0) return -1;
        if (!r) break;
        got += (uint32_t)r;
    }
    return (int)got;
}

static int write_file(const vault_io *io, const char *name, const void *a, uint32_t an, const void *b, uint32_t bn)
{
    void *f = io->open(io->ctx, name, 1);
    int bad;
    if (!f) return VAULT_EIO;
    bad = io->write(io->ctx, f, a, an) || (bn && io->write(io->ctx, f, b, bn)) || io->flush(io->ctx, f);
    io->close(io->ctx, f);
    return bad ? VAULT_EIO : VAULT_OK;
}

static void slot_name(char out[9], const char *kind, uint64_t seq)
{
    memcpy(out, kind, 3);
    out[3] = (char)('0' + (seq & 1));
    memcpy(out + 4, ".bin", 5);
}

static void blob_name(char out[38], const uint8_t id[16])
{
    static const char hex[] = "0123456789abcdef";
    unsigned i;
    out[0] = 'b';
    for (i = 0; i < 16; ++i) { out[1 + 2 * i] = hex[id[i] >> 4]; out[2 + 2 * i] = hex[id[i] & 15]; }
    memcpy(out + 33, ".bin", 5);
}

static int id_push(idlist *l, const uint8_t id[16])
{
    if (l->n == l->cap) {
        const uint32_t cap = l->cap ? l->cap * 2 : 32;
        uint8_t (*p)[16] = malloc((size_t)cap * 16);
        if (!p) return VAULT_ENOMEM;              /* the blob then stays until the next open collects it */
        if (l->n) memcpy(p, l->id, (size_t)l->n * 16);
        free(l->id);
        l->id = p;
        l->cap = cap;
    }
    memcpy(l->id[l->n++], id, 16);
    return VAULT_OK;
}

int vault_path_ok(const char *path)
{
    size_t i, start = 0;
    if (!path || !*path) return 0;
    for (i = 0;; ++i) {
        const unsigned char c = (unsigned char)path[i];
        if (i >= VAULT_PATH_MAX) return 0;
        if (c == '/' || !c) {
            const size_t n = i - start;
            if (!n || (n == 1 && path[start] == '.') || (n == 2 && path[start] == '.' && path[start + 1] == '.')) return 0;
            if (!c) return 1;
            start = i + 1;
        } else if (c < 0x20 || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
            return 0;
    }
}

/* ------------------------------------------------------------------------------------------------ header */
static int header_read(const vault_io *io, unsigned slot, uint8_t h[H_SIZE])
{
    char name[9];
    uint8_t sum[32];
    void *f;
    int n;
    slot_name(name, "hdr", slot);
    f = io->open(io->ctx, name, 0);
    if (!f) return 0;
    n = read_full(io, f, h, H_SIZE);
    io->close(io->ctx, f);
    return n == H_SIZE && !memcmp(h, MAGIC_HDR, 8) && get32(h + 8) == 1 && get32(h + 12) == H_SIZE &&
           !sha256(h, H_SUM, sum) && !memcmp(sum, h + H_SUM, 32);
}

/* The intact header with the highest sequence number. */
static int header_best(const vault_io *io, uint8_t best[H_SIZE])
{
    uint8_t h[H_SIZE];
    unsigned i;
    int found = 0;
    for (i = 0; i < 2; ++i)
        if (header_read(io, i, h) && (!found || get64(h + H_SEQ) > get64(best + H_SEQ))) {
            memcpy(best, h, H_SIZE);
            found = 1;
        }
    return found;
}

int vault_exists(const vault_io *io)
{
    static const char *const names[2] = { "hdr0.bin", "hdr1.bin" };
    unsigned i;
    for (i = 0; i < 2; ++i) {
        void *f = io->open(io->ctx, names[i], 0);
        uint8_t m[8];
        int n = 0;
        if (!f) continue;
        n = read_full(io, f, m, 8);
        io->close(io->ctx, f);
        if (n == 8 && !memcmp(m, MAGIC_HDR, 8)) return 1;
    }
    return 0;
}

/* AAD of a wrapped key: magic..vault_id, the iteration count and which slot it is. */
static void wrap_aad(const uint8_t h[H_SIZE], unsigned slot, uint8_t aad[29])
{
    memcpy(aad, h, 12);
    memcpy(aad + 12, h + H_ID, 16);
    aad[28] = (uint8_t)slot;
}

static int slot_wrap(const vault_io *io, uint8_t h[H_SIZE], unsigned slot, const void *secret, size_t n, const uint8_t master[32])
{
    uint8_t *s = h + H_SLOT0 + slot * SLOT, kek[32], aad[33];
    mbedtls_gcm_context g;
    int st;
    if (io->random(io->ctx, s, 44)) return VAULT_EIO;              /* salt and IV */
    wrap_aad(h, slot, aad);
    memcpy(aad + 29, h + H_ITER, 4);
    st = pbkdf2(secret, n, s, get32(h + H_ITER), kek);
    if (!st) st = gcm_key(&g, kek);
    if (!st) {
        st = seal(&g, s + 32, aad, sizeof aad, master, 32, s + 44, s + 76);
        mbedtls_gcm_free(&g);
    }
    wipe(kek, sizeof kek);
    return st;
}

static int slot_unwrap(const uint8_t h[H_SIZE], unsigned slot, const void *secret, size_t n, uint8_t master[32])
{
    const uint8_t *s = h + H_SLOT0 + slot * SLOT;
    uint8_t kek[32], aad[33];
    mbedtls_gcm_context g;
    int st;
    wrap_aad(h, slot, aad);
    memcpy(aad + 29, h + H_ITER, 4);
    st = pbkdf2(secret, n, s, get32(h + H_ITER), kek);
    if (!st) st = gcm_key(&g, kek);
    if (!st) {
        st = unseal(&g, s + 32, aad, sizeof aad, s + 44, 32, master, s + 76) ? VAULT_EAUTH : VAULT_OK;
        mbedtls_gcm_free(&g);
    }
    wipe(kek, sizeof kek);
    return st;
}

static int subkey(const uint8_t master[32], const char *label, uint8_t out[32])
{
    return hmac(master, 32, label, strlen(label), out);
}

static int header_mac(const uint8_t master[32], const uint8_t h[H_SIZE], uint8_t out[32])
{
    uint8_t key[32];
    int st = subkey(master, "shz-vault header", key);
    if (!st) st = hmac(key, 32, h, H_MAC, out);
    wipe(key, sizeof key);
    return st;
}

/* Writes h with the next sequence number, to the slot that number selects. */
static int header_write(const vault_io *io, uint8_t h[H_SIZE], const uint8_t master[32], uint64_t seq)
{
    char name[9];
    int st;
    put64(h + H_SEQ, seq);
    st = header_mac(master, h, h + H_MAC);
    if (!st) st = sha256(h, H_SUM, h + H_SUM);
    slot_name(name, "hdr", seq);
    if (!st) st = write_file(io, name, h, H_SIZE, 0, 0);
    return st;
}

/* 160 random bits as 32 base32 characters in groups of four. */
static int recovery_make(const vault_io *io, char out[VAULT_RECOVERY_CHARS], uint8_t raw[32])
{
    uint8_t bytes[20];
    unsigned i, k = 0;
    if (io->random(io->ctx, bytes, sizeof bytes)) return VAULT_EIO;
    for (i = 0; i < 32; ++i) {
        const unsigned bit = i * 5, byte = bit / 8;
        const uint32_t two = (uint32_t)bytes[byte] << 8 | (byte + 1 < 20 ? bytes[byte + 1] : 0);
        raw[i] = (uint8_t)B32[(two >> (11 - bit % 8)) & 31];
        if (i && i % 4 == 0) out[k++] = '-';
        out[k++] = (char)raw[i];
    }
    out[k] = 0;
    wipe(bytes, sizeof bytes);
    return VAULT_OK;
}

/* 1 when `text` reads as a recovery key; `raw` receives its 32 characters. */
static int recovery_parse(const char *text, size_t n, uint8_t raw[32])
{
    size_t i, k = 0;
    for (i = 0; i < n; ++i) {
        char c = text[i];
        if (c == '-' || c == ' ') continue;
        if (c >= 'a' && c <= 'z') c = (char)(c - 32);
        if (!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')) || k == 32) return 0;
        raw[k++] = (uint8_t)c;
    }
    return k == 32;
}

/* ------------------------------------------------------------------------------------------------ index */
static int reserve(vault *v, uint32_t need)
{
    vault_entry *p;
    uint32_t cap = v->cap ? v->cap : 32;
    if (need > VAULT_FILES_MAX) return VAULT_ELIMIT;
    if (need <= v->cap) return VAULT_OK;
    while (cap < need) cap *= 2;
    p = malloc((size_t)cap * sizeof *p);
    if (!p) return VAULT_ENOMEM;
    if (v->count) memcpy(p, v->files, (size_t)v->count * sizeof *p);
    wipe(v->files, (size_t)v->cap * sizeof *p);
    free(v->files);
    v->files = p;
    v->cap = cap;
    return VAULT_OK;
}

static int index_write(vault *v, uint64_t seq)
{
    size_t len = 16, at = 16;
    uint8_t head[I_HEAD], *plain, *out;
    mbedtls_gcm_context g;
    char name[9];
    uint32_t i;
    int st;
    for (i = 0; i < v->count; ++i) len += E_FIXED + strlen(v->files[i].path);
    plain = malloc(len);
    out = malloc(len + TAG);
    if (!plain || !out) { free(plain); free(out); return VAULT_ENOMEM; }
    put32(plain, v->count);
    put32(plain + 4, v->settings.autolock_seconds);
    put32(plain + 8, v->settings.flags);
    put32(plain + 12, 0);
    for (i = 0; i < v->count; ++i) {
        const vault_entry *e = &v->files[i];
        const uint32_t n = (uint32_t)strlen(e->path);
        uint8_t *p = plain + at;
        put32(p, n | (uint32_t)e->flags << 16);
        put32(p + 4, 0);
        put64(p + 8, e->size);
        put64(p + 16, e->mtime);
        memcpy(p + 24, e->id, 16);
        memcpy(p + E_FIXED, e->path, n);
        at += E_FIXED + n;
    }
    memset(head, 0, sizeof head);
    memcpy(head, MAGIC_IDX, 8);
    put32(head + 8, 1);
    put64(head + 12, seq);
    memcpy(head + 20, v->header + H_ID, 16);
    put64(head + 48, len);
    st = v->io.random(v->io.ctx, head + 36, 12) ? VAULT_EIO : gcm_key(&g, v->index_key);
    if (!st) {
        st = seal(&g, head + 36, head, I_HEAD, plain, len, out, out + len);
        mbedtls_gcm_free(&g);
    }
    slot_name(name, "idx", seq);
    if (!st) st = write_file(&v->io, name, head, I_HEAD, out, (uint32_t)len + TAG);
    wipe(plain, len);
    free(plain);
    free(out);
    return st;
}

/* Decrypts one index slot into a fresh buffer. 1: it is this vault's and authentic. */
static int index_read(vault *v, unsigned slot, uint8_t **plain_out, size_t *len_out, uint64_t *seq_out)
{
    uint8_t head[I_HEAD], *data = 0, *plain = 0;
    mbedtls_gcm_context g;
    char name[9];
    void *f;
    uint64_t len = 0;
    int ok = 0;
    slot_name(name, "idx", slot);
    f = v->io.open(v->io.ctx, name, 0);
    if (!f) return 0;
    if (read_full(&v->io, f, head, I_HEAD) == I_HEAD && !memcmp(head, MAGIC_IDX, 8) && get32(head + 8) == 1 &&
        !memcmp(head + 20, v->header + H_ID, 16) && (len = get64(head + 48)) >= 16 && len <= INDEX_MAX) {
        data = malloc((size_t)len + TAG);
        plain = malloc((size_t)len);
        if (data && plain && read_full(&v->io, f, data, (uint32_t)len + TAG) == (int)(len + TAG) &&
            !gcm_key(&g, v->index_key)) {
            ok = !unseal(&g, head + 36, head, I_HEAD, data, (size_t)len, plain, data + len);
            mbedtls_gcm_free(&g);
        }
    }
    v->io.close(v->io.ctx, f);
    free(data);
    if (!ok) { free(plain); return 0; }
    *plain_out = plain;
    *len_out = (size_t)len;
    *seq_out = get64(head + 12);
    return 1;
}

static int index_parse(vault *v, const uint8_t *plain, size_t len)
{
    const uint32_t count = get32(plain);
    size_t at = 16;
    uint32_t i;
    int st = reserve(v, count);
    if (st) return st;
    v->settings.autolock_seconds = get32(plain + 4);
    v->settings.flags = get32(plain + 8);
    for (i = 0; i < count; ++i) {
        vault_entry *e = &v->files[i];
        const uint8_t *p = plain + at;
        uint32_t n;
        if (len - at < E_FIXED) return VAULT_ECORRUPT;
        n = get32(p) & 0xffff;
        if (n >= VAULT_PATH_MAX || len - at - E_FIXED < n) return VAULT_ECORRUPT;
        memset(e, 0, sizeof *e);
        e->flags = (uint16_t)(get32(p) >> 16);
        e->size = get64(p + 8);
        e->mtime = get64(p + 16);
        memcpy(e->id, p + 24, 16);
        memcpy(e->path, p + E_FIXED, n);
        e->committed = 1;
        if (strlen(e->path) != n || !vault_path_ok(e->path)) return VAULT_ECORRUPT;
        at += E_FIXED + n;
        v->count = i + 1;
    }
    return at == len ? VAULT_OK : VAULT_ECORRUPT;
}

/* ------------------------------------------------------------------------------------------------ collection */
typedef struct { const vault *v; idlist keep, found; } gc_t;

static int hex_digit(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static void gc_entry(void *arg, const char *name)
{
    gc_t *gc = arg;
    uint8_t id[16];
    unsigned i;
    if (name[0] != 'b' || strlen(name) != 37 || strcmp(name + 33, ".bin")) return;
    for (i = 0; i < 16; ++i) {
        const int hi = hex_digit(name[1 + 2 * i]), lo = hex_digit(name[2 + 2 * i]);
        if (hi < 0 || lo < 0) return;
        id[i] = (uint8_t)(hi << 4 | lo);
    }
    id_push(&gc->found, id);
}

/* Removes blobs that neither index slot names: what an interrupted write left behind. */
static void collect(vault *v, const uint8_t *other, size_t other_len)
{
    gc_t gc;
    uint32_t i, k;
    size_t at = 16;
    int st = VAULT_OK;
    memset(&gc, 0, sizeof gc);
    for (i = 0; i < v->count && !st; ++i) st = id_push(&gc.keep, v->files[i].id);
    for (i = 0; other && i < get32(other) && !st && other_len - at >= E_FIXED; ++i) {
        const uint32_t n = get32(other + at) & 0xffff;
        if (other_len - at - E_FIXED < n) break;
        st = id_push(&gc.keep, other + at + 24);
        at += E_FIXED + n;
    }
    if (!st && !v->io.list(v->io.ctx, gc_entry, &gc))
        for (i = 0; i < gc.found.n; ++i) {
            char name[38];
            for (k = 0; k < gc.keep.n && memcmp(gc.keep.id[k], gc.found.id[i], 16); ++k) {}
            if (k < gc.keep.n) continue;
            blob_name(name, gc.found.id[i]);
            v->io.remove(v->io.ctx, name);
        }
    free(gc.keep.id);
    free(gc.found.id);
}

/* ------------------------------------------------------------------------------------------------ open and close */
static vault *vault_new(const vault_io *io)
{
    vault *v = malloc(sizeof *v);
    if (!v) return 0;
    memset(v, 0, sizeof *v);
    v->io = *io;
    return v;
}

static int vault_keys(vault *v)
{
    int st = subkey(v->master, "shz-vault index", v->index_key);
    return st ? st : subkey(v->master, "shz-vault blob", v->blob_key);
}

void vault_close(vault *v)
{
    if (!v) return;
    wipe(v->files, (size_t)v->cap * sizeof *v->files);
    free(v->files);
    free(v->retired.id);
    free(v->dead.id);
    wipe(v, sizeof *v);
    free(v);
}

int vault_create(const vault_io *io, vault **out, const char *password, size_t password_len,
                 char recovery[VAULT_RECOVERY_CHARS], uint32_t iterations)
{
    vault *v;
    uint8_t raw[32];
    int st;
    *out = 0;
    if (!password || !password_len || iterations < ITER_MIN || iterations > ITER_MAX) return VAULT_EINVAL;
    if (vault_exists(io)) return VAULT_EEXIST;
    if (!(v = vault_new(io))) return VAULT_ENOMEM;
    memcpy(v->header, MAGIC_HDR, 8);
    put32(v->header + 8, 1);
    put32(v->header + 12, H_SIZE);
    put32(v->header + H_ITER, iterations);
    put32(v->header + H_PRESENT, recovery ? 3 : 1);
    st = io->random(io->ctx, v->header + H_ID, 16) || io->random(io->ctx, v->master, 32) ? VAULT_EIO : VAULT_OK;
    if (!st) st = slot_wrap(io, v->header, 0, password, password_len, v->master);
    if (!st && recovery) {
        st = recovery_make(io, recovery, raw);
        if (!st) st = slot_wrap(io, v->header, 1, raw, sizeof raw, v->master);
        wipe(raw, sizeof raw);
    }
    if (!st) st = vault_keys(v);
    v->settings.autolock_seconds = 60;
    /* the index first: the vault exists only once a header does */
    if (!st) st = index_write(v, 1);
    if (!st) st = index_write(v, 2);
    v->index_seq = 2;
    if (!st) st = header_write(io, v->header, v->master, 1);
    if (!st) st = header_write(io, v->header, v->master, 2);
    v->header_seq = 2;
    if (st) {
        if (recovery) wipe(recovery, VAULT_RECOVERY_CHARS);
        vault_close(v);
        return st;
    }
    *out = v;
    return VAULT_OK;
}

int vault_open(const vault_io *io, vault **out, const char *password, size_t password_len)
{
    vault *v;
    uint8_t mac[32], raw[32], *plain[2] = { 0, 0 };
    size_t len[2] = { 0, 0 };
    uint64_t seq[2] = { 0, 0 };
    int ok[2], st, best;
    *out = 0;
    if (!password || !password_len) return VAULT_EAUTH;
    if (!(v = vault_new(io))) return VAULT_ENOMEM;
    if (!header_best(io, v->header) || get32(v->header + H_ITER) < ITER_MIN || get32(v->header + H_ITER) > ITER_MAX) {
        vault_close(v);
        return vault_exists(io) ? VAULT_EAUTH : VAULT_ENOENT;
    }
    st = slot_unwrap(v->header, 0, password, password_len, v->master);
    if (st == VAULT_EAUTH && (get32(v->header + H_PRESENT) & 2) && recovery_parse(password, password_len, raw))
        st = slot_unwrap(v->header, 1, raw, sizeof raw, v->master);
    wipe(raw, sizeof raw);
    if (!st) st = header_mac(v->master, v->header, mac);
    if (!st && memcmp(mac, v->header + H_MAC, 32)) st = VAULT_ECORRUPT;
    if (!st) st = vault_keys(v);
    if (st) { vault_close(v); return st; }
    v->header_seq = get64(v->header + H_SEQ);
    ok[0] = index_read(v, 0, &plain[0], &len[0], &seq[0]);
    ok[1] = index_read(v, 1, &plain[1], &len[1], &seq[1]);
    best = ok[1] && (!ok[0] || seq[1] > seq[0]);
    st = ok[best] ? index_parse(v, plain[best], len[best]) : VAULT_ECORRUPT;
    if (!st) {
        v->index_seq = seq[best];
        collect(v, ok[!best] ? plain[!best] : 0, len[!best]);
    }
    for (best = 0; best < 2; ++best) {
        wipe(plain[best], len[best]);
        free(plain[best]);
    }
    if (st) { vault_close(v); return st; }
    *out = v;
    return VAULT_OK;
}

/* ------------------------------------------------------------------------------------------------ files */
uint32_t vault_count(const vault *v) { return v->count; }
const vault_entry *vault_at(const vault *v, uint32_t i) { return i < v->count ? &v->files[i] : 0; }

static vault_entry *find(const vault *v, const char *path)
{
    uint32_t i;
    for (i = 0; i < v->count; ++i)
        if (!strcmp(v->files[i].path, path)) return &v->files[i];
    return 0;
}

const vault_entry *vault_find(const vault *v, const char *path) { return find(v, path); }

static int chunk_crypt(mbedtls_gcm_context *g, int encrypt, const uint8_t id[16], uint64_t index, int last,
                       const uint8_t *in, uint32_t n, uint8_t *out, uint8_t tag[TAG])
{
    uint8_t iv[12], aad[25];
    memset(iv, 0, sizeof iv);
    put64(iv, index);
    memcpy(aad, id, 16);
    put64(aad + 16, index);
    aad[24] = (uint8_t)last;
    return encrypt ? seal(g, iv, aad, sizeof aad, in, n, out, tag) : unseal(g, iv, aad, sizeof aad, in, n, out, tag);
}

static int blob_key_for(const vault *v, mbedtls_gcm_context *g, const uint8_t salt[32])
{
    uint8_t key[32];
    int st = hmac(v->blob_key, 32, salt, 32, key);
    if (!st) st = gcm_key(g, key);
    wipe(key, sizeof key);
    return st;
}

static int blob_write(vault *v, const uint8_t id[16], vault_source src, void *arg, uint64_t *size)
{
    uint8_t head[B_HEAD], *plain = malloc(CHUNK), *sealed = malloc(CHUNK + TAG);
    mbedtls_gcm_context g;
    char name[38];
    void *f = 0;
    uint64_t index = 0, total = 0;
    int st = plain && sealed ? VAULT_OK : VAULT_ENOMEM, last = 0, keyed = 0;
    memcpy(head, MAGIC_BLB, 8);
    if (!st && v->io.random(v->io.ctx, head + 8, 32)) st = VAULT_EIO;   /* a fresh key per blob: chunk numbers as IVs */
    if (!st) { st = blob_key_for(v, &g, head + 8); keyed = !st; }
    blob_name(name, id);
    if (!st && !(f = v->io.open(v->io.ctx, name, 1))) st = VAULT_EIO;
    if (!st && v->io.write(v->io.ctx, f, head, B_HEAD)) st = VAULT_EIO;
    while (!st && !last) {
        uint32_t n = 0;
        while (n < CHUNK) {
            const int r = src(arg, plain + n, CHUNK - n);
            if (r < 0) { st = VAULT_EIO; break; }
            if (!r) break;
            n += (uint32_t)r;
        }
        if (st) break;
        last = n < CHUNK;                                   /* the file always ends with a short chunk, maybe empty */
        st = chunk_crypt(&g, 1, id, index++, last, plain, n, sealed, sealed + n);
        if (!st && v->io.write(v->io.ctx, f, sealed, n + TAG)) st = VAULT_EIO;
        total += n;
    }
    if (!st && v->io.flush(v->io.ctx, f)) st = VAULT_EIO;
    if (f) v->io.close(v->io.ctx, f);
    if (f && st) v->io.remove(v->io.ctx, name);
    if (keyed) mbedtls_gcm_free(&g);
    wipe(plain, plain ? CHUNK : 0);
    free(plain);
    free(sealed);
    *size = total;
    return st;
}

static void drop_blob(vault *v, const vault_entry *e)
{
    char name[38];
    if (e->committed) { id_push(&v->retired, e->id); return; }
    blob_name(name, e->id);
    v->io.remove(v->io.ctx, name);                          /* no index ever named it */
}

int vault_put(vault *v, const char *path, uint64_t mtime, uint16_t flags, vault_source src, void *arg)
{
    vault_entry *e, fresh;
    int st;
    if (!vault_path_ok(path)) return VAULT_EINVAL;
    memset(&fresh, 0, sizeof fresh);
    memcpy(fresh.path, path, strlen(path));
    fresh.mtime = mtime;
    fresh.flags = flags;
    e = find(v, path);
    if (!e && (st = reserve(v, v->count + 1))) return st;
    if (v->io.random(v->io.ctx, fresh.id, 16)) return VAULT_EIO;
    if (!(flags & VAULT_DIR) && (st = blob_write(v, fresh.id, src, arg, &fresh.size))) return st;
    if (e) {
        if (!(e->flags & VAULT_DIR)) drop_blob(v, e);
        *e = fresh;
    } else
        v->files[v->count++] = fresh;
    v->dirty = 1;
    return VAULT_OK;
}

int vault_remove(vault *v, const char *path)
{
    vault_entry *e = find(v, path);
    if (!e) return VAULT_ENOENT;
    if (!(e->flags & VAULT_DIR)) drop_blob(v, e);
    *e = v->files[--v->count];
    wipe(&v->files[v->count], sizeof *e);
    v->dirty = 1;
    return VAULT_OK;
}

int vault_get(vault *v, const char *path, vault_sink dst, void *arg)
{
    const vault_entry *e = find(v, path);
    uint8_t head[B_HEAD], *plain = 0, *sealed = 0;
    mbedtls_gcm_context g;
    char name[38];
    void *f = 0;
    uint64_t index = 0, total = 0;
    int st, last = 0, keyed = 0;
    if (!e || (e->flags & VAULT_DIR)) return VAULT_ENOENT;
    plain = malloc(CHUNK);
    sealed = malloc(CHUNK + TAG);
    st = plain && sealed ? VAULT_OK : VAULT_ENOMEM;
    blob_name(name, e->id);
    if (!st && !(f = v->io.open(v->io.ctx, name, 0))) st = VAULT_ECORRUPT;
    if (!st && (read_full(&v->io, f, head, B_HEAD) != B_HEAD || memcmp(head, MAGIC_BLB, 8))) st = VAULT_ECORRUPT;
    if (!st) { st = blob_key_for(v, &g, head + 8); keyed = !st; }
    while (!st && !last) {
        const int got = read_full(&v->io, f, sealed, CHUNK + TAG);
        uint32_t n;
        if (got < (int)TAG) { st = got < 0 ? VAULT_EIO : VAULT_ECORRUPT; break; }
        n = (uint32_t)got - TAG;
        last = n < CHUNK;
        st = chunk_crypt(&g, 0, e->id, index++, last, sealed, n, plain, sealed + n);
        if (!st && n && dst(arg, plain, n)) st = VAULT_EIO;
        total += n;
    }
    if (!st && total != e->size) st = VAULT_ECORRUPT;
    if (f) v->io.close(v->io.ctx, f);
    if (keyed) mbedtls_gcm_free(&g);
    wipe(plain, plain ? CHUNK : 0);
    free(plain);
    free(sealed);
    return st;
}

int vault_commit(vault *v)
{
    idlist t;
    uint32_t i;
    int st;
    if (!v->dirty) return VAULT_OK;
    st = index_write(v, v->index_seq + 1);
    if (st) return st;                                      /* the slot holding index_seq is untouched */
    ++v->index_seq;
    v->dirty = 0;
    for (i = 0; i < v->count; ++i) v->files[i].committed = 1;
    /* dead: not named by the previous index, so now by neither slot */
    for (i = 0; i < v->dead.n; ++i) {
        char name[38];
        blob_name(name, v->dead.id[i]);
        v->io.remove(v->io.ctx, name);
    }
    v->dead.n = 0;
    t = v->dead;
    v->dead = v->retired;
    v->retired = t;
    return VAULT_OK;
}

vault_settings vault_get_settings(const vault *v) { return v->settings; }

void vault_set_settings(vault *v, const vault_settings *s)
{
    if (s->autolock_seconds == v->settings.autolock_seconds && s->flags == v->settings.flags) return;
    v->settings = *s;
    v->dirty = 1;
}

int vault_change_password(vault *v, const char *password, size_t password_len, char new_recovery[VAULT_RECOVERY_CHARS])
{
    uint8_t h[H_SIZE], raw[32];
    int st;
    if (!password || !password_len) return VAULT_EINVAL;
    memcpy(h, v->header, H_SIZE);
    st = slot_wrap(&v->io, h, 0, password, password_len, v->master);
    if (!st && new_recovery) {
        st = recovery_make(&v->io, new_recovery, raw);
        if (!st) st = slot_wrap(&v->io, h, 1, raw, sizeof raw, v->master);
        put32(h + H_PRESENT, 3);
        wipe(raw, sizeof raw);
    }
    /* Both slots: after this returns, no header on disk opens with the old password. A power cut between the two
     * leaves the newer one, which wins. */
    if (!st) st = header_write(&v->io, h, v->master, v->header_seq + 1);
    if (!st) st = header_write(&v->io, h, v->master, v->header_seq + 2);
    if (st) return st;
    memcpy(v->header, h, H_SIZE);
    v->header_seq += 2;
    return VAULT_OK;
}

static void destroy_entry(void *arg, const char *name)
{
    idlist *l = arg;
    uint8_t id[16];
    unsigned i;
    if (name[0] != 'b' || strlen(name) != 37) return;
    for (i = 0; i < 16; ++i) {
        const int hi = hex_digit(name[1 + 2 * i]), lo = hex_digit(name[2 + 2 * i]);
        if (hi < 0 || lo < 0) return;
        id[i] = (uint8_t)(hi << 4 | lo);
    }
    id_push(l, id);
}

int vault_destroy(const vault_io *io)
{
    static const char *const slots[4] = { "hdr0.bin", "hdr1.bin", "idx0.bin", "idx1.bin" };
    static const uint8_t zero[H_SIZE];
    idlist l;
    unsigned i;
    int st = VAULT_OK;
    for (i = 0; i < 2; ++i) if (write_file(io, slots[i], zero, H_SIZE, 0, 0)) st = VAULT_EIO;
    if (st) return st;
    for (i = 0; i < 4; ++i) io->remove(io->ctx, slots[i]);
    memset(&l, 0, sizeof l);
    if (io->list(io->ctx, destroy_entry, &l)) st = VAULT_EIO;
    for (i = 0; i < l.n; ++i) {
        char name[38];
        blob_name(name, l.id[i]);
        io->remove(io->ctx, name);
    }
    free(l.id);
    return st;
}
