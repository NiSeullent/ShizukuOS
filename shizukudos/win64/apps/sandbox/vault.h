/* SPDX-License-Identifier: GPL-2.0-only
 * The Sandbox vault: files at rest under a password. Portable C over Mbed TLS (primitives only) and a small I/O table,
 * so the host test (tests/test_vault.c) can cut the power at any write.
 *
 * On disk, all in one directory:
 *   hdr0.bin, hdr1.bin   the random 256-bit master key, wrapped by PBKDF2-HMAC-SHA256(password) with AES-256-GCM, and
 *                        optionally a second time under a recovery key. The newer intact slot counts.
 *   idx0.bin, idx1.bin   the encrypted file list and settings. A commit writes the other slot and flushes it.
 *   b<32 hex>.bin        one encrypted file, never modified after it is written; AES-256-GCM in 64 KiB chunks.
 * Without the password (or the recovery key) nothing can be decrypted, by this code or anyone else.
 */
#ifndef SHZ_SANDBOX_VAULT_H
#define SHZ_SANDBOX_VAULT_H
#include <stddef.h>
#include <stdint.h>

#define VAULT_PATH_MAX 260u             /* UTF-8 bytes including the NUL; '/' separates directories */
#define VAULT_FILES_MAX 2048u
#define VAULT_RECOVERY_CHARS 40u        /* "XXXX-XXXX-...": 32 characters, 7 dashes, NUL */
#define VAULT_ITERATIONS 600000u
#define VAULT_DIR 1u                    /* entry flag: a directory */

enum {
    VAULT_OK = 0,
    VAULT_EIO = -1,
    VAULT_EAUTH = -2,                   /* wrong password or recovery key, or a damaged header: deliberately one code */
    VAULT_ECORRUPT = -3,                /* stored data fails authentication */
    VAULT_ENOMEM = -4,
    VAULT_ELIMIT = -5,
    VAULT_ENOENT = -6,
    VAULT_EINVAL = -7,
    VAULT_EEXIST = -8
};

typedef struct vault_io {
    void *ctx;
    /* create != 0: create or truncate for writing; else open for reading. NULL on failure. */
    void *(*open)(void *ctx, const char *name, int create);
    int (*read)(void *ctx, void *file, void *buf, uint32_t n);          /* bytes read (short only at the end), -1 */
    int (*write)(void *ctx, void *file, const void *buf, uint32_t n);   /* 0 or -1 */
    int (*flush)(void *ctx, void *file);                                /* durable on return; 0 or -1 */
    void (*close)(void *ctx, void *file);
    int (*remove)(void *ctx, const char *name);
    int (*list)(void *ctx, void (*entry)(void *arg, const char *name), void *arg);
    int (*random)(void *ctx, void *buf, size_t n);                      /* cryptographic; 0 or -1 */
} vault_io;

typedef struct vault_entry {
    char path[VAULT_PATH_MAX];
    uint64_t size, mtime;
    uint8_t id[16];
    uint16_t flags;
    uint8_t committed;                  /* some index on disk refers to the blob */
} vault_entry;

typedef struct vault_settings {
    uint32_t autolock_seconds;          /* 0: never */
    uint32_t flags;                     /* VAULT_SET_* */
} vault_settings;
#define VAULT_SET_NET 1u
#define VAULT_SET_CLIPBOARD 2u
#define VAULT_SET_LOCK_ON_MINIMIZE 4u

typedef struct vault vault;

/* Fills buf; returns bytes produced, 0 at the end, -1 on error. */
typedef int (*vault_source)(void *arg, void *buf, uint32_t cap);
typedef int (*vault_sink)(void *arg, const void *buf, uint32_t n);      /* 0 or -1 */

int vault_exists(const vault_io *io);
/* recovery: NULL for none, else receives the recovery key to show once. */
int vault_create(const vault_io *io, vault **out, const char *password, size_t password_len,
                 char recovery[VAULT_RECOVERY_CHARS], uint32_t iterations);
/* password may also be the recovery key, with or without dashes, in either case. */
int vault_open(const vault_io *io, vault **out, const char *password, size_t password_len);
void vault_close(vault *v);             /* zeroes every key; uncommitted changes are lost */

uint32_t vault_count(const vault *v);
const vault_entry *vault_at(const vault *v, uint32_t i);
const vault_entry *vault_find(const vault *v, const char *path);
int vault_path_ok(const char *path);

/* Stages a file (replacing one of the same path); vault_commit makes it last. */
int vault_put(vault *v, const char *path, uint64_t mtime, uint16_t flags, vault_source src, void *arg);
int vault_remove(vault *v, const char *path);
int vault_get(vault *v, const char *path, vault_sink dst, void *arg);
int vault_commit(vault *v);             /* does nothing when nothing changed */

vault_settings vault_get_settings(const vault *v);
void vault_set_settings(vault *v, const vault_settings *s);

/* new_recovery: NULL keeps the existing recovery key, else replaces it and receives the new one. */
int vault_change_password(vault *v, const char *password, size_t password_len, char new_recovery[VAULT_RECOVERY_CHARS]);
/* Makes the vault unreadable (headers first) and removes its files. */
int vault_destroy(const vault_io *io);

#endif
