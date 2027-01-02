/* SPDX-License-Identifier: GPL-2.0-only
 * Internals shared by shzsmb.c and np.c.
 */
#ifndef SHZSMB_INT_H
#define SHZSMB_INT_H
#include "nt.h"
#define SHZSMBAPI DLLAPI
#include "shzsmb.h"

#define SMB_NAME_MAX 256
typedef struct {
    WCHAR server[SMB_NAME_MAX];                    /* without "@port" */
    WCHAR share[SMB_NAME_MAX];                     /* "" for a server name */
    WCHAR remote[2 * SMB_NAME_MAX + 16];           /* normalised "\\server[@port]\share" */
    WCHAR inner[1024];                             /* what follows the share */
    WORD port;
} smb_unc;

DWORD smb_parse_unc(LPCWSTR unc, smb_unc *u, int need_share);
size_t smb_wcopy(WCHAR *dst, size_t cap, const WCHAR *src);
int smb_wieq(const WCHAR *a, const WCHAR *b);
#endif
