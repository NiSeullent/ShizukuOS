/* SPDX-License-Identifier: GPL-2.0-only
 * Sandbox: the vault on Win32 files, and the copy between the vault and the files of a running box. */
#ifndef SHZ_SANDBOX_STORE_H
#define SHZ_SANDBOX_STORE_H
#include <windows.h>
#include "vault.h"

#define STORE_PATH 600

/* The vault's directory: in the user's profile, else (no account) in memory only. Returns the vault_io over it. */
const vault_io *store_open(void);
const WCHAR *store_dir(void);
int store_volatile(void);              /* the directory is on the in-memory volume: lost at power off */
void store_iterations(uint32_t *iterations);

/* What the box's Home held at the last copy, to notice changes; also the file list the window shows. */
typedef struct store_item {
    char path[VAULT_PATH_MAX];         /* relative to Home, '/' between names */
    uint64_t size, mtime;
    int dir, seen;
} store_item;

uint32_t store_count(void);
const store_item *store_at(uint32_t i);
void store_forget(void);

/* vault -> <home>. All or nothing as far as the caller cares: any failure returns it. */
int store_materialize(vault *v, const WCHAR *home);
/* <home> -> vault, then commit. With v == NULL only refreshes the list. Entries are removed from the vault only when
 * the whole of Home could be listed. */
int store_sync(vault *v, const WCHAR *home);

void store_win_path(WCHAR *out, const WCHAR *home, const char *rel);
const WCHAR *store_base_name(const WCHAR *path);

#endif
