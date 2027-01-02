/* SPDX-License-Identifier: GPL-2.0-only
 * advapi32.dll: identity of the single system user (GetUserNameW/A).
 *
 * Kernel64 has one interactive user and no logon sessions or tokens, so the name is a documented constant
 * (SHZ_USER_NAME_W in ntreg.h) and the SID behind it is SHZ_USER_SID_A: \Registry\User\<that SID> is the tree HKEY_CURRENT_USER
 * maps to. Token, SID-lookup and impersonation APIs are deliberately absent (they need real logon sessions).
 */
#define _ADVAPI32_
#include "nt.h"
#include "ntreg.h"

/* Buffer size is in characters including the terminating NUL, in and out (ERROR_INSUFFICIENT_BUFFER reports the size needed). */
DLLAPI BOOL WINAPI GetUserNameW(LPWSTR lpBuffer, LPDWORD pcbBuffer)
{
    static const WCHAR name[] = SHZ_USER_NAME_W;
    const DWORD need = sizeof name / sizeof(WCHAR);
    DWORD i;
    if (!pcbBuffer || (!lpBuffer && *pcbBuffer)) { shz_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (*pcbBuffer < need) {
        *pcbBuffer = need;
        shz_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    for (i = 0; i < need; ++i) lpBuffer[i] = name[i];
    *pcbBuffer = need;
    return TRUE;
}

DLLAPI BOOL WINAPI GetUserNameA(LPSTR lpBuffer, LPDWORD pcbBuffer)
{
    static const WCHAR name[] = SHZ_USER_NAME_W;              /* pure ASCII: the ANSI form is the same characters */
    const DWORD need = sizeof name / sizeof(WCHAR);
    DWORD i;
    if (!pcbBuffer || (!lpBuffer && *pcbBuffer)) { shz_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (*pcbBuffer < need) {
        *pcbBuffer = need;
        shz_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    for (i = 0; i < need; ++i) lpBuffer[i] = (char)name[i];
    *pcbBuffer = need;
    return TRUE;
}

/* IsTextUnicode: the byte-order mark and UTF-16 statistics tests. *flags selects the tests and receives those that hold. */
DLLAPI BOOL WINAPI IsTextUnicode(const void *buf, int len, LPINT flags)
{
    const unsigned char *p = buf;
    int ask = flags ? *flags : 0xffff, found = 0, i, n, zero_hi = 0, zero_lo = 0;
    if (!buf || len < 2) { if (flags) *flags = 0; return FALSE; }
    n = len / 2;
    if (p[0] == 0xff && p[1] == 0xfe) found |= 0x0008;               /* IS_TEXT_UNICODE_SIGNATURE */
    if (p[0] == 0xfe && p[1] == 0xff) found |= 0x0080;               /* IS_TEXT_UNICODE_REVERSE_SIGNATURE */
    for (i = 0; i < n && i < 256; ++i) {
        if (!p[2 * i + 1] && p[2 * i]) ++zero_hi;
        if (!p[2 * i] && p[2 * i + 1]) ++zero_lo;
        if (!p[2 * i] && !p[2 * i + 1]) found |= 0x1000;             /* IS_TEXT_UNICODE_NULL_BYTES */
    }
    if (zero_hi > i / 2) found |= 0x0002;                            /* IS_TEXT_UNICODE_STATISTICS */
    if (zero_lo > i / 2) found |= 0x0020;                            /* IS_TEXT_UNICODE_REVERSE_STATISTICS */
    if (len & 1) found |= 0x0200;                                    /* IS_TEXT_UNICODE_ODD_LENGTH */
    found &= ask;
    if (flags) *flags = found;
    if (found & (0x0080 | 0x0020 | 0x0200)) return FALSE;            /* reversed or not whole code units */
    return (found & (0x0008 | 0x0002)) != 0;
}
