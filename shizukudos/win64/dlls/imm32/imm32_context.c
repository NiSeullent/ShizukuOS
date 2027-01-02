/* SPDX-License-Identifier: GPL-2.0-only
 * imm32: the input-context calls, on a system whose only input method (Hangul) is composed inside user32 and offers no
 * IMM input context to applications. Every window has the NULL context; composition queries report that there is none
 * and requests to change one fail, so applications take their no-IME path. */
#include "nt.h"
#include <winnls.h>
#include <wingdi.h>
#include <imm.h>

#ifndef DLLAPI
#define DLLAPI __declspec(dllexport)
#endif

DLLAPI HIMC WINAPI ImmGetContext(HWND hwnd) { (void)hwnd; return 0; }
DLLAPI BOOL WINAPI ImmReleaseContext(HWND hwnd, HIMC himc) { (void)hwnd; return himc == 0; }
DLLAPI HIMC WINAPI ImmAssociateContext(HWND hwnd, HIMC himc) { (void)hwnd; (void)himc; return 0; }
DLLAPI BOOL WINAPI ImmAssociateContextEx(HWND hwnd, HIMC himc, DWORD flags) { (void)hwnd; (void)flags; return himc == 0; }
DLLAPI BOOL WINAPI ImmDisableIME(DWORD thread) { (void)thread; return TRUE; }
DLLAPI BOOL WINAPI ImmIsIME(HKL layout) { (void)layout; return FALSE; }
DLLAPI HWND WINAPI ImmGetDefaultIMEWnd(HWND hwnd) { (void)hwnd; return 0; }
DLLAPI BOOL WINAPI ImmGetOpenStatus(HIMC himc) { (void)himc; return FALSE; }
DLLAPI BOOL WINAPI ImmSetOpenStatus(HIMC himc, BOOL open) { (void)himc; (void)open; return FALSE; }
DLLAPI BOOL WINAPI ImmGetConversionStatus(HIMC himc, LPDWORD conversion, LPDWORD sentence) { (void)himc; (void)conversion; (void)sentence; return FALSE; }
DLLAPI BOOL WINAPI ImmSetConversionStatus(HIMC himc, DWORD conversion, DWORD sentence) { (void)himc; (void)conversion; (void)sentence; return FALSE; }
/* No input method is installed, so there is never a candidate list. */
DLLAPI DWORD WINAPI ImmGetCandidateListW(HIMC himc, DWORD index, LPCANDIDATELIST list, DWORD size) { (void)himc; (void)index; (void)list; (void)size; return 0; }
DLLAPI DWORD WINAPI ImmGetCandidateListA(HIMC himc, DWORD index, LPCANDIDATELIST list, DWORD size) { (void)himc; (void)index; (void)list; (void)size; return 0; }

DLLAPI LONG WINAPI ImmGetCompositionStringW(HIMC himc, DWORD index, LPVOID buf, DWORD len) { (void)himc; (void)index; (void)buf; (void)len; return IMM_ERROR_GENERAL; }
DLLAPI LONG WINAPI ImmGetCompositionStringA(HIMC himc, DWORD index, LPVOID buf, DWORD len) { (void)himc; (void)index; (void)buf; (void)len; return IMM_ERROR_GENERAL; }
DLLAPI BOOL WINAPI ImmSetCompositionStringW(HIMC himc, DWORD index, LPVOID comp, DWORD comp_len, LPVOID read, DWORD read_len)
{
    (void)himc; (void)index; (void)comp; (void)comp_len; (void)read; (void)read_len;
    return FALSE;
}
DLLAPI BOOL WINAPI ImmNotifyIME(HIMC himc, DWORD action, DWORD index, DWORD value) { (void)himc; (void)action; (void)index; (void)value; return FALSE; }
DLLAPI BOOL WINAPI ImmSetCandidateWindow(HIMC himc, LPCANDIDATEFORM form) { (void)himc; (void)form; return FALSE; }
DLLAPI BOOL WINAPI ImmSetCompositionWindow(HIMC himc, LPCOMPOSITIONFORM form) { (void)himc; (void)form; return FALSE; }
DLLAPI BOOL WINAPI ImmGetCompositionWindow(HIMC himc, LPCOMPOSITIONFORM form) { (void)himc; (void)form; return FALSE; }
DLLAPI BOOL WINAPI ImmSetCompositionFontW(HIMC himc, LPLOGFONTW font) { (void)himc; (void)font; return FALSE; }
DLLAPI BOOL WINAPI ImmSetCompositionFontA(HIMC himc, LPLOGFONTA font) { (void)himc; (void)font; return FALSE; }
DLLAPI LRESULT WINAPI ImmEscapeW(HKL layout, HIMC himc, UINT code, LPVOID data) { (void)layout; (void)himc; (void)code; (void)data; return 0; }
