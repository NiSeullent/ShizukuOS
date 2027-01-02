/* SPDX-License-Identifier: GPL-2.0-only
 * Which names inside a backup archive may be restored. The archive is untrusted input: a name must stay inside the
 * destination folder and be a name the file system can hold. Portable (the host test builds it with sanitizers);
 * wchar is a UTF-16 unit. */
#ifndef SHZ_BACKUP_SAFE_NAME_H
#define SHZ_BACKUP_SAFE_NAME_H

typedef unsigned short bk_wchar;

/* `name` is relative and uses '/' only; a trailing '/' marks a folder. */
static int bk_safe_rel(const bk_wchar *name)
{
    int i, start = 0, k;
    if (!name || !name[0]) return 0;
    for (i = 0;; ++i) {
        const bk_wchar c = name[i];
        if ((c && c < 32) || c == ':' || c == '\\' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
            return 0;
        if (c == '/' || !c) {
            const int len = i - start;
            if (!len) return !c && i > 0;                  /* "a//b" and "/a" are refused; "a/" is a folder */
            for (k = start; k < i && (name[k] == '.' || name[k] == ' '); ++k) {}
            if (k == i || name[i - 1] == '.' || name[i - 1] == ' ') return 0;
            if (len > 255) return 0;
            if (!c) return 1;
            start = i + 1;
        }
    }
}
#endif
