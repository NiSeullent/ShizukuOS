/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SHZ_LNK_H
#define SHZ_LNK_H

#define SHZ_LNK_TEXT 1024

typedef struct shz_lnk {
    WCHAR target[MAX_PATH];
    WCHAR workdir[MAX_PATH];
    WCHAR args[SHZ_LNK_TEXT];
    WCHAR name[SHZ_LNK_TEXT];                       /* the description */
    WCHAR icon[MAX_PATH];
    int icon_index;
    int show;
    WORD hotkey;
} shz_lnk;

HRESULT shz_lnk_read(const WCHAR *path, shz_lnk *out);
HRESULT shz_lnk_write(const WCHAR *path, const shz_lnk *in);

#endif
