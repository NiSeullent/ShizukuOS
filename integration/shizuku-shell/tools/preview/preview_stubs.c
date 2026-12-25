/* SPDX-License-Identifier: GPL-2.0-only
 * HOST PREVIEW ONLY (../host_preview.py): stand-ins for two things Wine does not provide. Never linked into the
 * product. */
#include <windows.h>

/* Wine's explorer already owns the shell window; the preview shell only needs registration to succeed. */
static BOOL WINAPI PreviewSetShellWindow(HWND hwnd) { (void)hwnd; return TRUE; }
BOOL (WINAPI *__imp_PreviewSetShellWindow)(HWND) = PreviewSetShellWindow;

/* No ShizukuOS kernel: every account query is refused (STATUS_NOT_IMPLEMENTED). */
LONG WINAPI NtShzToken(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c, ULONG_PTR d)
{
    (void)a; (void)b; (void)c; (void)d;
    return (LONG)0xC0000002;
}
LONG (WINAPI *__imp_NtShzToken)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR) = NtShzToken;
