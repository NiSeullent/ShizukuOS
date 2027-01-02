/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of the Sandbox vault (win64/apps/sandbox/vault.c) over an in-memory disk that can lose power at any
 * operation: what was not flushed then survives whole, in part, or not at all. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vault.h"

#define FILES 256
#define IT 1000u
typedef struct { char name[48]; uint8_t *now, *safe; size_t now_n, safe_n; int used, has_safe, dirty; } mfile;
typedef struct { mfile f[FILES]; long ops, cut; int dead; unsigned seed; long writes; } disk;
typedef struct { mfile *f; size_t at; int writing; } handle;

static int checks, failures;
#define CHECK(c) do { ++checks; if (!(c)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static unsigned rnd(disk *d) { d->seed = d->seed * 1103515245u + 12345u; return d->seed >> 16; }
static int tick(disk *d) { if (d->dead) return 0; if (d->cut && ++d->ops >= d->cut) { d->dead = 1; return 0; } return 1; }
static mfile *lookup(disk *d, const char *n)
{
    int i;
    for (i = 0; i < FILES; ++i) if (d->f[i].used && !strcmp(d->f[i].name, n)) return &d->f[i];
    return 0;
}
static void *m_open(void *ctx, const char *name, int create)
{
    disk *d = ctx;
    mfile *f = lookup(d, name);
    handle *h;
    int i;
    if (d->dead) return 0;
    if (create) {
        if (!tick(d)) return 0;
        ++d->writes;
        if (!f) {
            for (i = 0; i < FILES && d->f[i].used; ++i) {}
            if (i == FILES) return 0;
            f = &d->f[i];
            memset(f, 0, sizeof *f);
            f->used = 1;
            snprintf(f->name, sizeof f->name, "%s", name);
        }
        f->now_n = 0;
        f->dirty = 1;
    } else if (!f) return 0;
    h = calloc(1, sizeof *h);
    h->f = f;
    h->writing = create;
    return h;
}
static int m_read(void *ctx, void *file, void *buf, uint32_t n)
{
    handle *h = file;
    size_t left = h->f->now_n - h->at;
    (void)ctx;
    if (n > left) n = (uint32_t)left;
    if (n > 5000) n = 5000;                     /* short reads are allowed */
    if (n) memcpy(buf, h->f->now + h->at, n);
    h->at += n;
    return (int)n;
}
static int m_write(void *ctx, void *file, const void *buf, uint32_t n)
{
    disk *d = ctx;
    handle *h = file;
    if (!tick(d)) return -1;
    ++d->writes;
    h->f->now = realloc(h->f->now, h->f->now_n + n + 1);
    memcpy(h->f->now + h->f->now_n, buf, n);
    h->f->now_n += n;
    return 0;
}
static void make_safe(mfile *f, size_t n)
{
    f->safe = realloc(f->safe, n + 1);
    if (n) memcpy(f->safe, f->now, n);
    f->safe_n = n;
    f->has_safe = 1;
}
static int m_flush(void *ctx, void *file)
{
    disk *d = ctx;
    handle *h = file;
    if (!tick(d)) return -1;
    make_safe(h->f, h->f->now_n);
    h->f->dirty = 0;
    return 0;
}
static void m_close(void *ctx, void *file) { (void)ctx; free(file); }
static void drop(mfile *f) { free(f->now); free(f->safe); memset(f, 0, sizeof *f); }
static int m_remove(void *ctx, const char *name)
{
    disk *d = ctx;
    mfile *f = lookup(d, name);
    if (!tick(d)) return -1;
    ++d->writes;
    if (!f) return -1;
    drop(f);
    return 0;
}
static int m_list(void *ctx, void (*entry)(void *, const char *), void *arg)
{
    disk *d = ctx;
    int i;
    if (d->dead) return -1;
    for (i = 0; i < FILES; ++i) if (d->f[i].used) entry(arg, d->f[i].name);
    return 0;
}
static int m_random(void *ctx, void *buf, size_t n)
{
    static FILE *u;
    (void)ctx;
    if (!u) u = fopen("/dev/urandom", "rb");
    return u && fread(buf, 1, n, u) == n ? 0 : -1;
}
static vault_io io_of(disk *d)
{
    vault_io io = { d, m_open, m_read, m_write, m_flush, m_close, m_remove, m_list, m_random };
    return io;
}
/* What the disk holds after power comes back. */
static void reboot(disk *d)
{
    int i;
    for (i = 0; i < FILES; ++i) {
        mfile *f = &d->f[i];
        if (!f->used || !f->dirty) continue;
        switch (rnd(d) % 4) {
        case 0:                                         /* nothing unflushed arrived */
            if (!f->has_safe) { drop(f); continue; }
            f->now = realloc(f->now, f->safe_n + 1);
            memcpy(f->now, f->safe, f->safe_n);
            f->now_n = f->safe_n;
            break;
        case 1: f->now_n = f->now_n ? rnd(d) % f->now_n : 0; break;     /* torn */
        case 2: if (f->now_n) f->now[rnd(d) % f->now_n] ^= 0x40; break; /* a bad sector */
        default: break;                                  /* all of it */
        }
        make_safe(f, f->now_n);
        f->dirty = 0;
    }
    d->dead = 0;
    d->cut = d->ops = 0;
}
static void disk_free(disk *d) { int i; for (i = 0; i < FILES; ++i) if (d->f[i].used) drop(&d->f[i]); }

typedef struct { const uint8_t *p; size_t n, at; } src_t;
static int src(void *arg, void *buf, uint32_t cap)
{
    src_t *s = arg;
    size_t left = s->n - s->at;
    if (cap > 7777) cap = 7777;
    if (cap > left) cap = (uint32_t)left;
    memcpy(buf, s->p + s->at, cap);
    s->at += cap;
    return (int)cap;
}
typedef struct { uint8_t *p; size_t n; } sink_t;
static int sink(void *arg, const void *buf, uint32_t n)
{
    sink_t *s = arg;
    s->p = realloc(s->p, s->n + n + 1);
    memcpy(s->p + s->n, buf, n);
    s->n += n;
    return 0;
}

static uint8_t A[200000], B[65536], C[10];
static int put(vault *v, const char *path, const uint8_t *p, size_t n)
{
    src_t s = { p, n, 0 };
    return vault_put(v, path, 7, 0, src, &s);
}
static int same(vault *v, const char *path, const uint8_t *p, size_t n)
{
    sink_t s = { 0, 0 };
    int ok = vault_get(v, path, sink, &s) == VAULT_OK && s.n == n && (!n || !memcmp(s.p, p, n));
    free(s.p);
    return ok;
}
/* The committed states the scenario passes through. */
static int state_of(vault *v)
{
    const uint32_t n = vault_count(v);
    if (n == 0) return 0;
    if (n == 2 && same(v, "a.txt", A, sizeof A) && same(v, "dir/b.bin", B, sizeof B)) return 1;
    if (n == 2 && same(v, "a.txt", C, sizeof C) && same(v, "c", C, 0)) return 2;
    return -1;
}

/* Returns how far the scenario got: 0 created nothing, 1 created, 2 first commit, 3 second, 4 new password. */
static int scenario(disk *d)
{
    vault_io io = io_of(d);
    vault *v = 0;
    int stage = 0;
    if (vault_create(&io, &v, "first password", 14, 0, IT)) return stage;
    stage = 1;
    if (put(v, "a.txt", A, sizeof A) || put(v, "dir/b.bin", B, sizeof B) || vault_commit(v)) goto out;
    stage = 2;
    if (put(v, "a.txt", C, sizeof C) || put(v, "c", C, 0) || vault_remove(v, "dir/b.bin") || vault_commit(v)) goto out;
    stage = 3;
    if (vault_change_password(v, "second password", 15, 0)) goto out;
    stage = 4;
out:
    vault_close(v);
    return stage;
}

static void power_cuts(void)
{
    static const int reachable[5] = { 0, 0, 1, 2, 2 };      /* state on disk when `stage` had completed */
    long cut, total;
    unsigned seed;
    disk *d = calloc(1, sizeof *d);
    CHECK(scenario(d) == 4);
    disk_free(d);
    memset(d, 0, sizeof *d);
    d->cut = 1000000;
    CHECK(scenario(d) == 4);
    total = d->ops;
    disk_free(d);
    for (seed = 1; seed <= 6; ++seed)
        for (cut = 1; cut <= total; ++cut) {
            int stage, rc, st;
            vault_io io;
            vault *v = 0;
            memset(d, 0, sizeof *d);
            d->seed = seed * 7919u + (unsigned)cut;
            d->cut = cut;
            stage = scenario(d);
            reboot(d);
            io = io_of(d);
            rc = vault_open(&io, &v, "first password", 14);
            if (rc == VAULT_EAUTH) rc = vault_open(&io, &v, "second password", 15);
            if (stage == 0) {                       /* the cut hit creation: no vault, or a complete empty one */
                CHECK(rc == VAULT_OK || rc == VAULT_ENOENT || rc == VAULT_EAUTH);
                if (rc == VAULT_OK) CHECK(vault_count(v) == 0);
            } else {
                CHECK(rc == VAULT_OK);
                if (rc == VAULT_OK) {
                    st = state_of(v);
                    CHECK(st == reachable[stage] || (stage < 4 && st == reachable[stage + 1]));
                } else
                    printf("  seed %u cut %ld stage %d rc %d\n", seed, cut, stage, rc);
            }
            vault_close(v);
            if (stage == 4) CHECK(vault_open(&io, &v, "first password", 14) == VAULT_EAUTH);
            disk_free(d);
        }
    printf("power cuts: %ld operations x 6 seeds\n", total);
    free(d);
}

static void basics(void)
{
    disk *d = calloc(1, sizeof *d);
    vault_io io = io_of(d);
    vault *v = 0;
    char key[VAULT_RECOVERY_CHARS], key2[VAULT_RECOVERY_CHARS], lower[VAULT_RECOVERY_CHARS];
    static const char marker[] = "THE-PLAINTEXT-MARKER-0123456789";
    long writes;
    size_t i;
    int k;
    vault_settings s;

    CHECK(!vault_exists(&io));
    CHECK(vault_open(&io, &v, "x", 1) == VAULT_ENOENT);
    CHECK(vault_create(&io, &v, "", 0, 0, IT) == VAULT_EINVAL);
    CHECK(vault_create(&io, &v, "password one", 12, key, IT) == VAULT_OK);
    CHECK(strlen(key) == 39);
    CHECK(put(v, "secret/name-of-file.txt", (const uint8_t *)marker, sizeof marker) == VAULT_OK);
    CHECK(put(v, "../escape", A, 1) == VAULT_EINVAL);
    CHECK(put(v, "/abs", A, 1) == VAULT_EINVAL);
    CHECK(put(v, "a//b", A, 1) == VAULT_EINVAL);
    CHECK(put(v, "c:\\x", A, 1) == VAULT_EINVAL);
    CHECK(put(v, "big", A, sizeof A) == VAULT_OK);
    CHECK(put(v, "exact", B, sizeof B) == VAULT_OK);
    s = vault_get_settings(v);
    s.autolock_seconds = 300;
    s.flags = VAULT_SET_NET;
    vault_set_settings(v, &s);
    CHECK(vault_commit(v) == VAULT_OK);
    vault_close(v);
    CHECK(vault_exists(&io));
    CHECK(vault_create(&io, &v, "other", 5, 0, IT) == VAULT_EEXIST);

    /* nothing readable on disk: neither contents nor names */
    for (k = 0; k < FILES; ++k) {
        const mfile *f = &d->f[k];
        if (!f->used) continue;
        for (i = 0; f->now_n >= 12 && i + 12 <= f->now_n; ++i)
            if (!memcmp(f->now + i, "THE-PLAINTEX", 12) || !memcmp(f->now + i, "name-of-file", 12)) break;
        CHECK(f->now_n < 12 || i + 12 > f->now_n);
    }

    /* a wrong password reveals nothing and writes nothing */
    writes = d->writes;
    CHECK(vault_open(&io, &v, "password two", 12) == VAULT_EAUTH && !v);
    CHECK(vault_open(&io, &v, "password on", 11) == VAULT_EAUTH && !v);
    CHECK(d->writes == writes);

    CHECK(vault_open(&io, &v, "password one", 12) == VAULT_OK);
    CHECK(vault_count(v) == 3);
    CHECK(same(v, "secret/name-of-file.txt", (const uint8_t *)marker, sizeof marker));
    CHECK(same(v, "big", A, sizeof A));
    CHECK(same(v, "exact", B, sizeof B));
    CHECK(vault_get_settings(v).autolock_seconds == 300 && vault_get_settings(v).flags == VAULT_SET_NET);
    vault_close(v);

    for (i = 0; key[i]; ++i) lower[i] = key[i] >= 'A' && key[i] <= 'Z' ? (char)(key[i] + 32) : key[i];
    lower[i] = 0;
    CHECK(vault_open(&io, &v, lower, strlen(lower)) == VAULT_OK);
    CHECK(vault_change_password(v, "new password", 12, 0) == VAULT_OK);       /* keeps the recovery key */
    vault_close(v);
    CHECK(vault_open(&io, &v, "password one", 12) == VAULT_EAUTH);
    CHECK(vault_open(&io, &v, key, strlen(key)) == VAULT_OK);
    CHECK(vault_change_password(v, "third", 5, key2) == VAULT_OK);
    vault_close(v);
    CHECK(strcmp(key, key2));
    CHECK(vault_open(&io, &v, key, strlen(key)) == VAULT_EAUTH);
    CHECK(vault_open(&io, &v, key2, strlen(key2)) == VAULT_OK);
    vault_close(v);

    /* any changed or missing byte of a stored file is noticed */
    for (k = 0; k < FILES; ++k) {
        mfile *f = &d->f[k];
        size_t at, step;
        if (!f->used || f->name[0] != 'b' || f->now_n < 60000) continue;
        step = f->now_n / 37 + 1;
        for (at = 0; at < f->now_n; at += step) {
            sink_t out = { 0, 0 };
            uint32_t n;
            int bad = 0;
            f->now[at] ^= 1;
            CHECK(vault_open(&io, &v, "third", 5) == VAULT_OK);
            for (n = 0; n < vault_count(v); ++n)
                if (vault_get(v, vault_at(v, n)->path, sink, &out) == VAULT_ECORRUPT) ++bad;
            CHECK(bad == 1);
            vault_close(v);
            f->now[at] ^= 1;
            free(out.p);
        }
        {
            const size_t whole = f->now_n;
            const size_t cuts[3] = { whole - 1, whole > 65552 + 40 ? 65552 + 40 : whole - 17, 40 };
            int c;
            for (c = 0; c < 3; ++c) {
                uint32_t n;
                int bad = 0;
                f->now_n = cuts[c];
                CHECK(vault_open(&io, &v, "third", 5) == VAULT_OK);
                for (n = 0; n < vault_count(v); ++n) {
                    sink_t out = { 0, 0 };
                    if (vault_get(v, vault_at(v, n)->path, sink, &out) == VAULT_ECORRUPT) ++bad;
                    free(out.p);
                }
                CHECK(bad == 1);
                vault_close(v);
                f->now_n = whole;
            }
        }
    }
    /* damaged headers: one falls back to the other, both fail like a wrong password */
    lookup(d, "hdr0.bin")->now[30] ^= 1;
    CHECK(vault_open(&io, &v, "third", 5) == VAULT_OK);
    vault_close(v);
    lookup(d, "hdr1.bin")->now[30] ^= 1;
    CHECK(vault_open(&io, &v, "third", 5) == VAULT_EAUTH);
    lookup(d, "hdr0.bin")->now[30] ^= 1;
    lookup(d, "hdr1.bin")->now[30] ^= 1;
    /* both indexes damaged: refused, and no blob is thrown away */
    lookup(d, "idx0.bin")->now[70] ^= 1;
    lookup(d, "idx1.bin")->now[70] ^= 1;
    writes = d->writes;
    CHECK(vault_open(&io, &v, "third", 5) == VAULT_ECORRUPT);
    CHECK(d->writes == writes);
    lookup(d, "idx0.bin")->now[70] ^= 1;
    lookup(d, "idx1.bin")->now[70] ^= 1;

    /* replaced and removed files leave the disk after two commits */
    CHECK(vault_open(&io, &v, "third", 5) == VAULT_OK);
    CHECK(vault_remove(v, "big") == VAULT_OK && vault_commit(v) == VAULT_OK);
    CHECK(put(v, "exact", C, sizeof C) == VAULT_OK && vault_commit(v) == VAULT_OK);
    CHECK(put(v, "exact", C, 3) == VAULT_OK && vault_commit(v) == VAULT_OK);
    vault_close(v);
    for (k = 0, i = 0; k < FILES; ++k) if (d->f[k].used && d->f[k].name[0] == 'b') ++i;
    CHECK(i <= 3);

    CHECK(vault_destroy(&io) == VAULT_OK);
    for (k = 0, i = 0; k < FILES; ++k) if (d->f[k].used) ++i;
    CHECK(i == 0 && !vault_exists(&io));
    disk_free(d);
    free(d);
}

int main(void)
{
    size_t i;
    for (i = 0; i < sizeof A; ++i) A[i] = (uint8_t)(i * 31 + i / 253);
    for (i = 0; i < sizeof B; ++i) B[i] = (uint8_t)(i ^ (i >> 7));
    memcpy(C, "short data", 10);
    basics();
    power_cuts();
    printf("sandbox vault: %d checks, %d failed\n", checks, failures);
    return failures != 0;
}
