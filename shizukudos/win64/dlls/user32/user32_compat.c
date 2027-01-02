/* SPDX-License-Identifier: GPL-2.0-only
 * user32: ANSI window procedures and messages, the caret, deferred window positioning, and other calls ordinary desktop
 * programs import.
 *
 * ANSI procedures: every window is a Unicode window, so the kernel and user32 exchange UTF-16 text. A procedure registered
 * through an "A" entry point (RegisterClass*A, SetWindowLong*A(GWLP_WNDPROC), SetClassLong*A(GCLP_WNDPROC)) is remembered,
 * and u32_call converts the messages that carry text (and WM_CHAR code units) to UTF-8, the ANSI code page of this system,
 * before calling it. The "A" send functions convert the other way. Caret positions that edit controls report in characters
 * (EM_GETSEL and friends) are not converted to byte offsets. */
#include "user32_int.h"
#include <dde.h>
#include <ddeml.h>

/* ---------------------------------------------------------------- the set of ANSI window procedures */
#define ANSI_PROCS 1024
static uint64_t g_ansi[ANSI_PROCS];
static volatile LONG g_nansi;
static SRWLOCK g_ansi_lock = SRWLOCK_INIT;

int u32_is_ansi_proc(uint64_t proc)
{
    const LONG n = g_nansi;
    LONG i;
    for (i = 0; i < n; ++i)
        if (g_ansi[i] == proc) return 1;
    return 0;
}

void u32_ansi_proc_add(uint64_t proc)
{
    if (!proc) return;
    AcquireSRWLockExclusive(&g_ansi_lock);
    if (!u32_is_ansi_proc(proc) && g_nansi < ANSI_PROCS) {
        g_ansi[g_nansi] = proc;
        InterlockedIncrement(&g_nansi);
    }
    ReleaseSRWLockExclusive(&g_ansi_lock);
}

/* ---------------------------------------------------------------- string conversion */
static void *mem(SIZE_T n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1); }
static void unmem(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

static WCHAR *dup_w(LPCSTR s)
{
    int n;
    WCHAR *w;
    if (!s) return 0;
    n = MultiByteToWideChar(CP_ACP, 0, s, -1, 0, 0);
    w = mem(((SIZE_T)(n > 0 ? n : 0) + 1) * sizeof(WCHAR));
    if (w && n > 0) MultiByteToWideChar(CP_ACP, 0, s, -1, w, n);
    return w;
}

static CHAR *dup_a(LPCWSTR s)
{
    int n;
    CHAR *a;
    if (!s) return 0;
    n = WideCharToMultiByte(CP_ACP, 0, s, -1, 0, 0, 0, 0);
    a = mem((SIZE_T)(n > 0 ? n : 0) + 1);
    if (a && n > 0) WideCharToMultiByte(CP_ACP, 0, s, -1, a, n, 0, 0);
    return a;
}

/* Copies w[0..n) into buf (cap bytes including the NUL), cutting only between characters. Returns the bytes written. */
static int w_into_a(LPCWSTR w, int n, CHAR *buf, int cap)
{
    int used = 0, i = 0;
    if (!buf || cap <= 0) return 0;
    while (i < n) {
        const int units = (w[i] >= 0xd800 && w[i] < 0xdc00 && i + 1 < n) ? 2 : 1;
        CHAR tmp[8];
        const int b = WideCharToMultiByte(CP_ACP, 0, w + i, units, tmp, sizeof tmp, 0, 0);
        if (b <= 0 || used + b > cap - 1) break;
        memcpy(buf + used, tmp, (size_t)b);
        used += b;
        i += units;
    }
    buf[used] = 0;
    return used;
}

/* ---------------------------------------------------------------- which messages carry text */
enum { TX_NONE, TX_IN, TX_IN_ITEM, TX_GETTEXT, TX_GETTEXTLEN, TX_LBTEXT, TX_LBTEXTLEN, TX_GETLINE, TX_CHAR, TX_CREATE };

static int text_kind(UINT msg)
{
    switch (msg) {
    case WM_SETTEXT: case WM_SETTINGCHANGE: case EM_REPLACESEL: return TX_IN;
    case CB_ADDSTRING: case CB_INSERTSTRING: case CB_FINDSTRING: case CB_FINDSTRINGEXACT: case CB_SELECTSTRING:
    case LB_ADDSTRING: case LB_INSERTSTRING: case LB_FINDSTRING: case LB_FINDSTRINGEXACT: case LB_SELECTSTRING:
        return TX_IN_ITEM;
    case CB_DIR: case LB_DIR: case LB_ADDFILE: return TX_IN;
    case WM_GETTEXT: return TX_GETTEXT;
    case WM_GETTEXTLENGTH: return TX_GETTEXTLEN;
    case CB_GETLBTEXT: case LB_GETTEXT: return TX_LBTEXT;
    case CB_GETLBTEXTLEN: case LB_GETTEXTLEN: return TX_LBTEXTLEN;
    case EM_GETLINE: return TX_GETLINE;
    case WM_CHAR: case WM_DEADCHAR: case WM_SYSCHAR: case WM_SYSDEADCHAR: return TX_CHAR;
    case WM_NCCREATE: case WM_CREATE: return TX_CREATE;
    default: return TX_NONE;
    }
}

/* An owner-drawn list or combo box without *_HASSTRINGS stores item data, not strings. */
static int is_item_data(HWND hwnd, UINT msg)
{
    WCHAR cls[32];
    const DWORD style = (DWORD)GetWindowLongW(hwnd, GWL_STYLE);
    const int combo = msg >= CB_GETEDITSEL && msg <= CB_GETCOMBOBOXINFO;
    if (!GetClassNameW(hwnd, cls, 32)) return 0;
    if (combo) return (style & (CBS_OWNERDRAWFIXED | CBS_OWNERDRAWVARIABLE)) && !(style & CBS_HASSTRINGS);
    return (style & (LBS_OWNERDRAWFIXED | LBS_OWNERDRAWVARIABLE)) && !(style & LBS_HASSTRINGS);
}

/* ---------------------------------------------------------------- Unicode message -> ANSI procedure */
typedef LRESULT (*u32_wcall_t)(void *ctx, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

static LRESULT call_raw(uint64_t proc, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return ((WNDPROC)(uintptr_t)proc)(hwnd, msg, wp, lp);
}

LRESULT u32_call_ansi(uint64_t proc, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    const int kind = text_kind(msg);
    LRESULT r;
    switch (kind) {
    case TX_IN_ITEM:
        if (is_item_data(hwnd, msg)) break;
        /* fall through */
    case TX_IN: {
        CHAR *a;
        if (!lp) break;
        a = dup_a((LPCWSTR)lp);
        if (!a) return 0;
        r = call_raw(proc, hwnd, msg, wp, (LPARAM)a);
        unmem(a);
        return r;
    }
    case TX_GETTEXT: {
        WCHAR *out = (WCHAR *)lp;
        CHAR *a;
        if (!wp || !out) return call_raw(proc, hwnd, msg, wp, lp);
        a = mem((SIZE_T)wp * 4 + 4);
        if (!a) return 0;
        call_raw(proc, hwnd, msg, wp * 4 + 1, (LPARAM)a);
        out[0] = 0;
        if (a[0] && !MultiByteToWideChar(CP_ACP, 0, a, -1, out, (int)wp)) out[wp - 1] = 0;
        unmem(a);
        return (LRESULT)wcslen(out);
    }
    case TX_GETTEXTLEN: {
        const LRESULT bytes = call_raw(proc, hwnd, msg, wp, lp);
        return bytes;                                   /* an upper bound of the UTF-16 length, as documented */
    }
    case TX_LBTEXT: {
        CHAR *a;
        LRESULT len;
        if (is_item_data(hwnd, msg)) break;
        len = call_raw(proc, hwnd, msg == CB_GETLBTEXT ? CB_GETLBTEXTLEN : LB_GETTEXTLEN, wp, 0);
        if (len < 0) return len;
        a = mem((SIZE_T)len + 1);
        if (!a) return -1;
        r = call_raw(proc, hwnd, msg, wp, (LPARAM)a);
        if (r >= 0) r = MultiByteToWideChar(CP_ACP, 0, a, -1, (WCHAR *)lp, (int)len + 1) - 1;
        unmem(a);
        return r;
    }
    case TX_GETLINE: {
        const WORD cap = *(const WORD *)lp;
        CHAR *a = mem((SIZE_T)cap * 4 + 4);
        int n;
        if (!a) return 0;
        *(WORD *)a = (WORD)(cap * 4 > 0xffff ? 0xffff : cap * 4);
        r = call_raw(proc, hwnd, msg, wp, (LPARAM)a);
        n = r > 0 ? MultiByteToWideChar(CP_ACP, 0, a, (int)r, (WCHAR *)lp, cap) : 0;
        unmem(a);
        return n;
    }
    case TX_CHAR: {
        u32_thread_t *ts = u32_ts();
        WCHAR w[2];
        CHAR a[8];
        int n, i, units = 1;
        if (wp < 0x80) break;
        w[0] = (WCHAR)wp;
        if (w[0] >= 0xd800 && w[0] < 0xdc00) { if (ts) ts->high_surrogate = w[0]; return 0; }
        if (w[0] >= 0xdc00 && w[0] < 0xe000 && ts && ts->high_surrogate) {
            w[1] = w[0]; w[0] = ts->high_surrogate; ts->high_surrogate = 0; units = 2;
        }
        n = WideCharToMultiByte(CP_ACP, 0, w, units, a, sizeof a, 0, 0);
        r = 0;
        for (i = 0; i < n; ++i) r = call_raw(proc, hwnd, msg, (unsigned char)a[i], lp);
        return r;
    }
    case TX_CREATE: {
        CREATESTRUCTW *cw = (CREATESTRUCTW *)lp;
        CREATESTRUCTA ca;
        CHAR *name = 0, *cls = 0;
        if (!cw) break;
        memcpy(&ca, cw, sizeof ca);
        if (cw->lpszName && !IS_INTRESOURCE(cw->lpszName)) ca.lpszName = name = dup_a(cw->lpszName);
        if (cw->lpszClass && !IS_INTRESOURCE(cw->lpszClass)) ca.lpszClass = cls = dup_a(cw->lpszClass);
        r = call_raw(proc, hwnd, msg, wp, (LPARAM)&ca);
        cw->x = ca.x; cw->y = ca.y; cw->cx = ca.cx; cw->cy = ca.cy; cw->style = ca.style; cw->dwExStyle = ca.dwExStyle;
        unmem(name);
        unmem(cls);
        return r;
    }
    default:
        break;
    }
    return call_raw(proc, hwnd, msg, wp, lp);
}

/* ---------------------------------------------------------------- ANSI message -> Unicode receiver */
static LRESULT a_to_w(u32_wcall_t fn, void *ctx, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    const int kind = text_kind(msg);
    LRESULT r;
    switch (kind) {
    case TX_IN_ITEM:
        if (is_item_data(hwnd, msg)) break;
        /* fall through */
    case TX_IN: {
        WCHAR *w;
        if (!lp) break;
        w = dup_w((LPCSTR)lp);
        if (!w) return 0;
        r = fn(ctx, hwnd, msg, wp, (LPARAM)w);
        unmem(w);
        return r;
    }
    case TX_GETTEXT: {
        WCHAR *w;
        CHAR *out = (CHAR *)lp;
        if (!wp || !out) return fn(ctx, hwnd, msg, wp, lp);
        w = mem(((SIZE_T)wp + 1) * sizeof(WCHAR));
        if (!w) return 0;
        r = fn(ctx, hwnd, msg, wp, (LPARAM)w);
        r = w_into_a(w, (int)wcslen(w), out, (int)wp);
        unmem(w);
        return r;
    }
    case TX_GETTEXTLEN: {
        const LRESULT units = fn(ctx, hwnd, msg, wp, lp);
        WCHAR *w;
        if (units <= 0) return units;
        w = mem(((SIZE_T)units + 1) * sizeof(WCHAR));
        if (!w) return units * 3;
        fn(ctx, hwnd, WM_GETTEXT, (WPARAM)units + 1, (LPARAM)w);
        r = WideCharToMultiByte(CP_ACP, 0, w, (int)wcslen(w), 0, 0, 0, 0);
        unmem(w);
        return r;
    }
    case TX_LBTEXT:
    case TX_LBTEXTLEN: {
        const int combo = msg == CB_GETLBTEXT || msg == CB_GETLBTEXTLEN;
        WCHAR *w;
        LRESULT len;
        if (is_item_data(hwnd, msg)) break;
        len = fn(ctx, hwnd, combo ? CB_GETLBTEXTLEN : LB_GETTEXTLEN, wp, 0);
        if (len < 0) return len;
        w = mem(((SIZE_T)len + 1) * sizeof(WCHAR));
        if (!w) return -1;
        r = fn(ctx, hwnd, combo ? CB_GETLBTEXT : LB_GETTEXT, wp, (LPARAM)w);
        if (r >= 0) {
            r = WideCharToMultiByte(CP_ACP, 0, w, (int)wcslen(w), 0, 0, 0, 0);
            if (kind == TX_LBTEXT && lp) w_into_a(w, (int)wcslen(w), (CHAR *)lp, (int)r + 1);
        }
        unmem(w);
        return r;
    }
    case TX_GETLINE: {
        const WORD cap = *(const WORD *)lp;
        WCHAR *w = mem(((SIZE_T)cap + 1) * sizeof(WCHAR));
        if (!w) return 0;
        w[0] = (WCHAR)cap;
        r = fn(ctx, hwnd, msg, wp, (LPARAM)w);
        if (r > 0) {
            CHAR *a = (CHAR *)lp;
            r = WideCharToMultiByte(CP_ACP, 0, w, (int)r, a, cap, 0, 0);
        }
        unmem(w);
        return r;
    }
    default:
        break;
    }
    return fn(ctx, hwnd, msg, wp, lp);
}

static LRESULT to_send(void *ctx, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { (void)ctx; return SendMessageW(hwnd, msg, wp, lp); }
static LRESULT to_def(void *ctx, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { (void)ctx; return DefWindowProcW(hwnd, msg, wp, lp); }
static LRESULT to_proc(void *ctx, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { return call_raw((uint64_t)(uintptr_t)ctx, hwnd, msg, wp, lp); }

DLLAPI LRESULT WINAPI SendMessageA(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (hwnd == HWND_BROADCAST && text_kind(msg) == TX_NONE) return SendMessageW(hwnd, msg, wp, lp);
    return a_to_w(to_send, 0, hwnd, msg, wp, lp);
}

typedef struct { UINT flags, timeout; PDWORD_PTR result; LRESULT ok; } smt_t;
static LRESULT to_send_timeout(void *ctx, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    smt_t *s = ctx;
    DWORD_PTR out = 0;
    s->ok = SendMessageTimeoutW(hwnd, msg, wp, lp, s->flags, s->timeout, &out);
    if (s->result) *s->result = out;
    return (LRESULT)out;
}

DLLAPI LRESULT WINAPI SendMessageTimeoutA(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT flags, UINT timeout, PDWORD_PTR result)
{
    smt_t s = { flags, timeout, result, 0 };
    a_to_w(to_send_timeout, &s, hwnd, msg, wp, lp);
    return s.ok;
}

DLLAPI LRESULT WINAPI DefWindowProcA(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCCREATE || msg == WM_CREATE) {
        CREATESTRUCTA *ca = (CREATESTRUCTA *)lp;
        CREATESTRUCTW cw;
        WCHAR *name = 0, *cls = 0;
        LRESULT r;
        if (!ca) return DefWindowProcW(hwnd, msg, wp, lp);
        memcpy(&cw, ca, sizeof cw);
        if (ca->lpszName && !IS_INTRESOURCE(ca->lpszName)) cw.lpszName = name = dup_w(ca->lpszName);
        if (ca->lpszClass && !IS_INTRESOURCE(ca->lpszClass)) cw.lpszClass = cls = dup_w(ca->lpszClass);
        r = DefWindowProcW(hwnd, msg, wp, (LPARAM)&cw);
        unmem(name);
        unmem(cls);
        return r;
    }
    return a_to_w(to_def, 0, hwnd, msg, wp, lp);
}

static LRESULT to_def_dlg(void *ctx, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { (void)ctx; return DefDlgProcW(hwnd, msg, wp, lp); }

/* A dialog's window procedure that ends in the "A" default procedure hands ANSI text back (WM_SETTEXT and the like). */
DLLAPI LRESULT WINAPI DefDlgProcA(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCCREATE || msg == WM_CREATE) return DefWindowProcA(hwnd, msg, wp, lp);
    return a_to_w(to_def_dlg, 0, hwnd, msg, wp, lp);
}

DLLAPI LRESULT WINAPI CallWindowProcA(WNDPROC proc, HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (!proc) return 0;
    if (u32_is_ansi_proc((uint64_t)(uintptr_t)proc)) return proc(hwnd, msg, wp, lp);
    return a_to_w(to_proc, (void *)proc, hwnd, msg, wp, lp);
}

DLLAPI BOOL WINAPI PostMessageA(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { return PostMessageW(hwnd, msg, wp, lp); }
DLLAPI BOOL WINAPI GetMessageA(LPMSG msg, HWND hwnd, UINT mn, UINT mx) { return GetMessageW(msg, hwnd, mn, mx); }
DLLAPI BOOL WINAPI PeekMessageA(LPMSG msg, HWND hwnd, UINT mn, UINT mx, UINT remove) { return PeekMessageW(msg, hwnd, mn, mx, remove); }
DLLAPI LRESULT WINAPI DispatchMessageA(const MSG *msg) { return DispatchMessageW(msg); }

/* ---------------------------------------------------------------- window and class longs */
DLLAPI LONG_PTR WINAPI GetWindowLongPtrA(HWND hwnd, int index) { return GetWindowLongPtrW(hwnd, index); }
DLLAPI LONG WINAPI GetWindowLongA(HWND hwnd, int index) { return GetWindowLongW(hwnd, index); }

DLLAPI LONG_PTR WINAPI SetWindowLongPtrA(HWND hwnd, int index, LONG_PTR v)
{
    if (index == GWLP_WNDPROC) u32_ansi_proc_add((uint64_t)v);
    return SetWindowLongPtrW(hwnd, index, v);
}
DLLAPI LONG WINAPI SetWindowLongA(HWND hwnd, int index, LONG v) { return SetWindowLongW(hwnd, index, v); }
DLLAPI ULONG_PTR WINAPI GetClassLongPtrA(HWND hwnd, int index) { return GetClassLongPtrW(hwnd, index); }
DLLAPI DWORD WINAPI GetClassLongA(HWND hwnd, int index) { return (DWORD)GetClassLongPtrW(hwnd, index); }
DLLAPI ULONG_PTR WINAPI SetClassLongPtrA(HWND hwnd, int index, LONG_PTR v)
{
    if (index == GCLP_WNDPROC) u32_ansi_proc_add((uint64_t)v);
    return SetClassLongPtrW(hwnd, index, v);
}
DLLAPI DWORD WINAPI SetClassLongA(HWND hwnd, int index, LONG v) { return (DWORD)SetClassLongPtrW(hwnd, index, v); }

DLLAPI BOOL WINAPI GetClassInfoExA(HINSTANCE inst, LPCSTR name, LPWNDCLASSEXA wc)
{
    WNDCLASSEXW w;
    WCHAR *n = IS_INTRESOURCE(name) ? 0 : dup_w(name);
    BOOL ok;
    if (!wc) { unmem(n); SetLastError(ERROR_NOACCESS); return FALSE; }
    memset(&w, 0, sizeof w);
    w.cbSize = sizeof w;
    ok = GetClassInfoExW(inst, n ? n : (LPCWSTR)name, &w);
    unmem(n);
    if (!ok) return FALSE;
    memcpy(wc, &w, sizeof w);
    wc->cbSize = sizeof *wc;
    wc->lpszClassName = name;                  /* the caller's own pointer, as the documentation allows */
    wc->lpszMenuName = IS_INTRESOURCE(w.lpszMenuName) ? (LPCSTR)w.lpszMenuName : 0;
    return ok;
}

DLLAPI BOOL WINAPI GetClassInfoA(HINSTANCE inst, LPCSTR name, LPWNDCLASSA wc)
{
    WNDCLASSEXA ex;
    if (!wc) { SetLastError(ERROR_NOACCESS); return FALSE; }
    ex.cbSize = sizeof ex;
    if (!GetClassInfoExA(inst, name, &ex)) return FALSE;
    wc->style = ex.style; wc->lpfnWndProc = ex.lpfnWndProc; wc->cbClsExtra = ex.cbClsExtra; wc->cbWndExtra = ex.cbWndExtra;
    wc->hInstance = ex.hInstance; wc->hIcon = ex.hIcon; wc->hCursor = ex.hCursor; wc->hbrBackground = ex.hbrBackground;
    wc->lpszMenuName = ex.lpszMenuName; wc->lpszClassName = ex.lpszClassName;
    return TRUE;
}

/* ---------------------------------------------------------------- window properties and lookup */
static LPCWSTR prop_name(LPCSTR s, WCHAR **conv)
{
    *conv = IS_INTRESOURCE(s) ? 0 : dup_w(s);
    return *conv ? *conv : (LPCWSTR)s;
}
DLLAPI BOOL WINAPI SetPropA(HWND hwnd, LPCSTR key, HANDLE data) { WCHAR *c; const BOOL r = SetPropW(hwnd, prop_name(key, &c), data); unmem(c); return r; }
DLLAPI HANDLE WINAPI GetPropA(HWND hwnd, LPCSTR key) { WCHAR *c; const HANDLE r = GetPropW(hwnd, prop_name(key, &c)); unmem(c); return r; }
DLLAPI HANDLE WINAPI RemovePropA(HWND hwnd, LPCSTR key) { WCHAR *c; const HANDLE r = RemovePropW(hwnd, prop_name(key, &c)); unmem(c); return r; }

DLLAPI HWND WINAPI FindWindowExA(HWND parent, HWND after, LPCSTR cls, LPCSTR title)
{
    WCHAR *c = cls && !IS_INTRESOURCE(cls) ? dup_w(cls) : 0, *t = dup_w(title);
    const HWND r = FindWindowExW(parent, after, c ? c : (LPCWSTR)cls, t);
    unmem(c);
    unmem(t);
    return r;
}

DLLAPI HWND WINAPI ChildWindowFromPoint(HWND parent, POINT pt) { return ChildWindowFromPointEx(parent, pt, CWP_ALL); }

/* ---------------------------------------------------------------- resources through ANSI names */
DLLAPI HMENU WINAPI LoadMenuA(HINSTANCE inst, LPCSTR name) { WCHAR *c; const HMENU r = LoadMenuW(inst, prop_name(name, &c)); unmem(c); return r; }
DLLAPI HBITMAP WINAPI LoadBitmapA(HINSTANCE inst, LPCSTR name) { WCHAR *c; const HBITMAP r = LoadBitmapW(inst, prop_name(name, &c)); unmem(c); return r; }
DLLAPI HACCEL WINAPI LoadAcceleratorsA(HINSTANCE inst, LPCSTR name) { WCHAR *c; const HACCEL r = LoadAcceleratorsW(inst, prop_name(name, &c)); unmem(c); return r; }

DLLAPI HWND WINAPI CreateDialogParamA(HINSTANCE inst, LPCSTR name, HWND owner, DLGPROC proc, LPARAM init)
{
    WCHAR *c;
    HWND r;
    u32_ansi_proc_add((uint64_t)(uintptr_t)proc);
    r = CreateDialogParamW(inst, prop_name(name, &c), owner, proc, init);
    unmem(c);
    return r;
}
DLLAPI HWND WINAPI CreateDialogIndirectParamA(HINSTANCE inst, LPCDLGTEMPLATEA tpl, HWND owner, DLGPROC proc, LPARAM init)
{
    u32_ansi_proc_add((uint64_t)(uintptr_t)proc);
    return CreateDialogIndirectParamW(inst, (LPCDLGTEMPLATEW)tpl, owner, proc, init);     /* templates hold UTF-16 text */
}
DLLAPI INT_PTR WINAPI DialogBoxIndirectParamA(HINSTANCE inst, LPCDLGTEMPLATEA tpl, HWND owner, DLGPROC proc, LPARAM init)
{
    u32_ansi_proc_add((uint64_t)(uintptr_t)proc);
    return DialogBoxIndirectParamW(inst, (LPCDLGTEMPLATEW)tpl, owner, proc, init);
}

DLLAPI int WINAPI MessageBoxIndirectA(const MSGBOXPARAMSA *p)
{
    MSGBOXPARAMSW w;
    WCHAR *text = 0, *caption = 0, *icon = 0;
    int r;
    if (!p) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    memcpy(&w, p, sizeof w);
    if (p->lpszText && !IS_INTRESOURCE(p->lpszText)) w.lpszText = text = dup_w(p->lpszText);
    if (p->lpszCaption && !IS_INTRESOURCE(p->lpszCaption)) w.lpszCaption = caption = dup_w(p->lpszCaption);
    if (p->lpszIcon && !IS_INTRESOURCE(p->lpszIcon)) w.lpszIcon = icon = dup_w(p->lpszIcon);
    r = MessageBoxIndirectW(&w);
    unmem(text);
    unmem(caption);
    unmem(icon);
    return r;
}

/* ---------------------------------------------------------------- characters */
DLLAPI LPSTR WINAPI CharPrevExA(WORD cp, LPCSTR start, LPCSTR current, DWORD flags)
{
    (void)flags;
    if (cp == CP_UTF8 || cp == CP_ACP || cp == CP_OEMCP || cp == CP_THREAD_ACP) return CharPrevA(start, current);
    if (current <= start) return (LPSTR)start;
    if (current - start >= 2 && IsDBCSLeadByteEx(cp, (BYTE)current[-2])) return (LPSTR)current - 2;
    return (LPSTR)current - 1;
}
DLLAPI LPSTR WINAPI CharNextExA(WORD cp, LPCSTR current, DWORD flags)
{
    (void)flags;
    if (cp == CP_UTF8 || cp == CP_ACP || cp == CP_OEMCP || cp == CP_THREAD_ACP) return CharNextA(current);
    if (!current[0]) return (LPSTR)current;
    return (LPSTR)current + (current[1] && IsDBCSLeadByteEx(cp, (BYTE)current[0]) ? 2 : 1);
}

/* ---------------------------------------------------------------- rectangles */
DLLAPI BOOL WINAPI SubtractRect(LPRECT dst, const RECT *a, const RECT *b)
{
    RECT r, i;
    if (!dst || !a || !b) return FALSE;
    r = *a;
    if (IntersectRect(&i, a, b)) {
        if (i.top == a->top && i.bottom == a->bottom) {
            if (i.left == a->left) r.left = i.right;
            else if (i.right == a->right) r.right = i.left;
        } else if (i.left == a->left && i.right == a->right) {
            if (i.top == a->top) r.top = i.bottom;
            else if (i.bottom == a->bottom) r.bottom = i.top;
        }
    }
    if (IsRectEmpty(&r)) { SetRectEmpty(dst); return FALSE; }
    *dst = r;
    return TRUE;
}

/* ---------------------------------------------------------------- text */
DLLAPI int WINAPI DrawTextExW(HDC dc, LPWSTR text, int len, LPRECT rc, UINT fmt, LPDRAWTEXTPARAMS p)
{
    RECT r;
    int h;
    if (!rc || (p && p->cbSize != sizeof *p)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    r = *rc;
    if (p) {
        TEXTMETRICW tm;
        if (GetTextMetricsW(dc, &tm)) {
            r.left += p->iLeftMargin * tm.tmAveCharWidth;
            r.right -= p->iRightMargin * tm.tmAveCharWidth;
        }
        if ((fmt & (DT_EXPANDTABS | DT_TABSTOP)) && p->iTabLength > 0) fmt = (fmt & ~0xff00u) | DT_TABSTOP | DT_EXPANDTABS | ((UINT)(p->iTabLength & 0xff) << 8);
        p->uiLengthDrawn = len < 0 ? (UINT)wcslen(text) : (UINT)len;
    }
    h = DrawTextW(dc, text, len, &r, fmt);
    if (fmt & DT_CALCRECT) { rc->right = r.right + (r.left - rc->left > 0 ? r.left - rc->left : 0); rc->bottom = r.bottom; }
    return h;
}

DLLAPI int WINAPI DrawTextExA(HDC dc, LPSTR text, int len, LPRECT rc, UINT fmt, LPDRAWTEXTPARAMS p)
{
    const int bytes = !text ? 0 : len < 0 ? (int)strlen(text) : len;
    const int n = bytes ? MultiByteToWideChar(CP_ACP, 0, text, bytes, 0, 0) : 0;
    WCHAR *w = mem(((SIZE_T)n + 8) * sizeof(WCHAR));             /* DT_MODIFYSTRING may append up to four characters */
    int r;
    if (!w) return 0;
    if (n) MultiByteToWideChar(CP_ACP, 0, text, bytes, w, n);
    r = DrawTextExW(dc, w, len < 0 ? -1 : n, rc, fmt, p);
    if (r && (fmt & DT_MODIFYSTRING) && text) w_into_a(w, (int)wcslen(w), text, bytes + 5);
    if (p) p->uiLengthDrawn = (UINT)bytes;
    unmem(w);
    return r;
}

DLLAPI int WINAPI DrawTextA(HDC dc, LPCSTR text, int len, LPRECT rc, UINT fmt) { return DrawTextExA(dc, (LPSTR)text, len, rc, fmt, 0); }

DLLAPI LONG WINAPI TabbedTextOutW(HDC dc, int x, int y, LPCWSTR s, int len, int ntabs, const INT *tabs, int origin)
{
    TEXTMETRICW tm;
    SIZE sz;
    int i = 0, cx = 0, height = 0, deftab, tabi = 0;
    if (!s || len < 0 || !GetTextMetricsW(dc, &tm)) return 0;
    deftab = 8 * tm.tmAveCharWidth;
    while (i <= len) {
        int j = i;
        while (j < len && s[j] != '\t') ++j;
        if (j > i) {
            GetTextExtentPoint32W(dc, s + i, j - i, &sz);
            TextOutW(dc, x + cx, y, s + i, j - i);
            cx += sz.cx;
            if (sz.cy > height) height = sz.cy;
        }
        if (j >= len) break;
        {
            const int cur = x + cx - origin;
            int next = 0;
            if (ntabs > 1 && tabs) {
                for (tabi = 0; tabi < ntabs; ++tabi)
                    if ((tabs[tabi] < 0 ? -tabs[tabi] : tabs[tabi]) > cur) { next = tabs[tabi] < 0 ? -tabs[tabi] : tabs[tabi]; break; }
                if (!next) next = (cur / deftab + 1) * deftab;
            } else {
                const int step = ntabs == 1 && tabs && tabs[0] > 0 ? tabs[0] : deftab;
                next = (cur / step + 1) * step;
            }
            cx = next + origin - x;
        }
        i = j + 1;
    }
    if (!height) height = tm.tmHeight;
    return MAKELONG(cx, height);
}

/* DrawState: the normal and disabled forms of text, icons, bitmaps and caller-drawn items. */
DLLAPI BOOL WINAPI DrawStateW(HDC dc, HBRUSH brush, DRAWSTATEPROC proc, LPARAM lp, WPARAM wp, int x, int y, int cx, int cy, UINT flags)
{
    const UINT type = flags & 0x0f, state = flags & 0xfff0;
    int w = cx, h = cy, old_mode;
    COLORREF old_color = 0;
    if (type == DST_TEXT || type == DST_PREFIXTEXT) {
        LPCWSTR s = (LPCWSTR)lp;
        const int n = wp ? (int)wp : (int)wcslen(s ? s : L"");
        SIZE sz;
        RECT r;
        if (!s) return FALSE;
        if (!w || !h) { GetTextExtentPoint32W(dc, s, n, &sz); if (!w) w = sz.cx; if (!h) h = sz.cy; }
        SetRect(&r, x, y, x + w, y + h);
        old_mode = SetBkMode(dc, TRANSPARENT);
        if (state & (DSS_DISABLED | DSS_MONO)) old_color = SetTextColor(dc, GetSysColor(COLOR_GRAYTEXT));
        DrawTextW(dc, s, n, &r, DT_LEFT | DT_TOP | DT_NOCLIP | DT_SINGLELINE | (type == DST_TEXT ? DT_NOPREFIX : 0)
                             | ((state & DSS_HIDEPREFIX) ? DT_HIDEPREFIX : 0));
        if (state & (DSS_DISABLED | DSS_MONO)) SetTextColor(dc, old_color);
        SetBkMode(dc, old_mode);
        return TRUE;
    }
    if (type == DST_ICON) {
        const HICON icon = (HICON)lp;
        if (!w) w = GetSystemMetrics(SM_CXICON);
        if (!h) h = GetSystemMetrics(SM_CYICON);
        return DrawIconEx(dc, x, y, icon, w, h, 0, brush, DI_NORMAL);
    }
    if (type == DST_BITMAP) {
        const HBITMAP bm = (HBITMAP)lp;
        BITMAP info;
        HDC mdc;
        HGDIOBJ old;
        BOOL ok;
        if (!GetObjectW(bm, sizeof info, &info)) return FALSE;
        if (!w) w = info.bmWidth;
        if (!h) h = info.bmHeight;
        mdc = CreateCompatibleDC(dc);
        if (!mdc) return FALSE;
        old = SelectObject(mdc, bm);
        ok = BitBlt(dc, x, y, w, h, mdc, 0, 0, SRCCOPY);
        SelectObject(mdc, old);
        DeleteDC(mdc);
        return ok;
    }
    if (type == DST_COMPLEX) return proc ? proc(dc, lp, wp, w, h) : FALSE;
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* ---------------------------------------------------------------- dragging */
DLLAPI BOOL WINAPI DragDetect(HWND hwnd, POINT pt)
{
    const int dx = GetSystemMetrics(SM_CXDRAG), dy = GetSystemMetrics(SM_CYDRAG);
    RECT r;
    MSG m;
    SetRect(&r, pt.x - dx, pt.y - dy, pt.x + dx + 1, pt.y + dy + 1);
    SetCapture(hwnd);
    for (;;) {
        while (PeekMessageW(&m, 0, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE)) {
            if (m.message == WM_LBUTTONUP || m.message == WM_RBUTTONUP) { ReleaseCapture(); return FALSE; }
            if (m.message == WM_MOUSEMOVE) {
                POINT p = { (short)LOWORD(m.lParam), (short)HIWORD(m.lParam) };
                if (!PtInRect(&r, p)) { ReleaseCapture(); return TRUE; }
            }
        }
        if (PeekMessageW(&m, 0, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE) && m.wParam == VK_ESCAPE) { ReleaseCapture(); return FALSE; }
        if (!(GetKeyState(VK_LBUTTON) & 0x8000) && !(GetKeyState(VK_RBUTTON) & 0x8000)) { ReleaseCapture(); return FALSE; }
        if (GetCapture() != hwnd) return FALSE;
        WaitMessage();
    }
}

/* ---------------------------------------------------------------- the caret: one per thread, drawn by inverting */
#define CARET_TIMER 0x7fffc001u
typedef struct {
    HWND hwnd;
    HBITMAP bmp;
    int x, y, w, h, hidden, drawn, painting;
} caret_t;

static caret_t *caret(void)
{
    u32_thread_t *ts = u32_ts();
    if (!ts) return 0;
    if (!ts->caret) ts->caret = mem(sizeof(caret_t));
    return ts->caret;
}

static void caret_invert(caret_t *c)
{
    HDC dc = GetDC(c->hwnd);
    if (!dc) return;
    if (c->bmp > (HBITMAP)1) {
        HDC mdc = CreateCompatibleDC(dc);
        if (mdc) {
            const HGDIOBJ old = SelectObject(mdc, c->bmp);
            BitBlt(dc, c->x, c->y, c->w, c->h, mdc, 0, 0, SRCINVERT);
            SelectObject(mdc, old);
            DeleteDC(mdc);
        }
    } else {
        PatBlt(dc, c->x, c->y, c->w, c->h, DSTINVERT);
    }
    ReleaseDC(c->hwnd, dc);
}

static void caret_set(caret_t *c, int on)
{
    if (!c->hwnd || c->drawn == on) return;
    caret_invert(c);
    c->drawn = on;
}

static void CALLBACK caret_blink(HWND hwnd, UINT msg, UINT_PTR id, DWORD time)
{
    caret_t *c = caret();
    (void)msg; (void)time;
    if (!c || c->hwnd != hwnd) { KillTimer(hwnd, id); return; }
    if (!c->hidden && !c->painting) caret_set(c, !c->drawn);
}

static void caret_timer(caret_t *c)
{
    const UINT blink = GetCaretBlinkTime();
    if (blink && blink != INFINITE) SetTimer(c->hwnd, CARET_TIMER, blink, caret_blink);
}

DLLAPI BOOL WINAPI DestroyCaret(void)
{
    caret_t *c = caret();
    if (!c || !c->hwnd) return FALSE;
    if (IsWindow(c->hwnd)) { caret_set(c, 0); KillTimer(c->hwnd, CARET_TIMER); }
    memset(c, 0, sizeof *c);
    return TRUE;
}

DLLAPI BOOL WINAPI CreateCaret(HWND hwnd, HBITMAP bmp, int w, int h)
{
    caret_t *c = caret();
    BITMAP info;
    if (!c || !IsWindow(hwnd)) { SetLastError(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (c->hwnd) DestroyCaret();
    if (bmp > (HBITMAP)1) {
        if (!GetObjectW(bmp, sizeof info, &info)) return FALSE;
        w = info.bmWidth;
        h = info.bmHeight;
    }
    c->hwnd = hwnd;
    c->bmp = bmp;
    c->w = w ? w : GetSystemMetrics(SM_CXBORDER);
    c->h = h ? h : GetSystemMetrics(SM_CYBORDER);
    c->hidden = 1;                                 /* a new caret is hidden until ShowCaret */
    c->drawn = 0;
    caret_timer(c);
    return TRUE;
}

DLLAPI BOOL WINAPI ShowCaret(HWND hwnd)
{
    caret_t *c = caret();
    if (!c || !c->hwnd || (hwnd && hwnd != c->hwnd)) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    if (c->hidden && !--c->hidden && !c->painting) caret_set(c, 1);
    return TRUE;
}

DLLAPI BOOL WINAPI HideCaret(HWND hwnd)
{
    caret_t *c = caret();
    if (!c || !c->hwnd || (hwnd && hwnd != c->hwnd)) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    ++c->hidden;
    caret_set(c, 0);
    return TRUE;
}

DLLAPI BOOL WINAPI SetCaretPos(int x, int y)
{
    caret_t *c = caret();
    if (!c || !c->hwnd) return FALSE;
    if (x == c->x && y == c->y) return TRUE;
    caret_set(c, 0);
    c->x = x;
    c->y = y;
    if (!c->hidden && !c->painting) caret_set(c, 1);
    return TRUE;
}

DLLAPI BOOL WINAPI GetCaretPos(LPPOINT pt)
{
    caret_t *c = caret();
    if (!c || !pt) return FALSE;
    pt->x = c->x;
    pt->y = c->y;
    return TRUE;
}

/* BeginPaint/EndPaint take the caret off the screen while the window repaints. */
void u32_caret_paint(HWND hwnd, int begin)
{
    u32_thread_t *ts = u32_ts();
    caret_t *c = ts ? ts->caret : 0;
    if (!c || c->hwnd != hwnd) return;
    if (begin) { caret_set(c, 0); c->painting = 1; }
    else { c->painting = 0; if (!c->hidden) caret_set(c, 1); }
}

DLLAPI BOOL WINAPI GetGUIThreadInfo(DWORD tid, LPGUITHREADINFO gi)
{
    caret_t *c;
    if (!gi || gi->cbSize != sizeof *gi) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(&gi->flags, 0, sizeof *gi - offsetof(GUITHREADINFO, flags));
    if (tid && tid != GetCurrentThreadId()) {              /* another thread: only the foreground window is known */
        const HWND fg = GetForegroundWindow();
        if (!fg || GetWindowThreadProcessId(fg, 0) != tid) return TRUE;
        gi->hwndActive = gi->hwndFocus = fg;
        return TRUE;
    }
    gi->hwndActive = GetActiveWindow();
    gi->hwndFocus = GetFocus();
    gi->hwndCapture = GetCapture();
    c = caret();
    if (c && c->hwnd) {
        gi->hwndCaret = c->hwnd;
        SetRect(&gi->rcCaret, c->x, c->y, c->x + c->w, c->y + c->h);
        if (!c->hidden) gi->flags |= GUI_CARETBLINKING;
    }
    return TRUE;
}

/* ---------------------------------------------------------------- system timers (scrolling inside controls) */
#define SYSTIMER_BIT 0x40000000u
#ifndef WM_SYSTIMER
#define WM_SYSTIMER 0x0118
#endif
static void CALLBACK systimer_fire(HWND hwnd, UINT msg, UINT_PTR id, DWORD time)
{
    (void)msg; (void)time;
    SendMessageW(hwnd, WM_SYSTIMER, id & ~(UINT_PTR)SYSTIMER_BIT, 0);
}
DLLAPI UINT_PTR WINAPI SetSystemTimer(HWND hwnd, UINT_PTR id, UINT elapse, TIMERPROC proc)
{
    if (proc) return SetTimer(hwnd, id | SYSTIMER_BIT, elapse, proc);
    return SetTimer(hwnd, id | SYSTIMER_BIT, elapse, systimer_fire);
}
DLLAPI BOOL WINAPI KillSystemTimer(HWND hwnd, UINT_PTR id) { return KillTimer(hwnd, id | SYSTIMER_BIT); }

/* ---------------------------------------------------------------- deferred window positioning */
typedef struct { HWND hwnd, after; int x, y, cx, cy; UINT flags; } dwp_item_t;
typedef struct { DWORD magic; int n, cap; dwp_item_t *items; } dwp_t;
#define DWP_MAGIC 0x50574444u

DLLAPI HDWP WINAPI BeginDeferWindowPos(int n)
{
    dwp_t *d;
    if (n < 0) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    d = mem(sizeof *d);
    if (!d) return 0;
    d->magic = DWP_MAGIC;
    d->cap = n ? n : 8;
    d->items = mem((SIZE_T)d->cap * sizeof *d->items);
    if (!d->items) { unmem(d); return 0; }
    return (HDWP)d;
}

DLLAPI HDWP WINAPI DeferWindowPos(HDWP h, HWND hwnd, HWND after, int x, int y, int cx, int cy, UINT flags)
{
    dwp_t *d = (dwp_t *)h;
    dwp_item_t *it;
    int i;
    if (!d || d->magic != DWP_MAGIC || !IsWindow(hwnd)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    for (i = 0; i < d->n; ++i) {
        it = &d->items[i];
        if (it->hwnd != hwnd) continue;                /* a second entry for a window merges into the first */
        if (!(flags & SWP_NOMOVE)) { it->x = x; it->y = y; it->flags &= ~SWP_NOMOVE; }
        if (!(flags & SWP_NOSIZE)) { it->cx = cx; it->cy = cy; it->flags &= ~SWP_NOSIZE; }
        if (!(flags & SWP_NOZORDER)) { it->after = after; it->flags &= ~SWP_NOZORDER; }
        return h;
    }
    if (d->n == d->cap) {
        dwp_item_t *more = mem((SIZE_T)d->cap * 2 * sizeof *more);
        if (!more) return 0;
        memcpy(more, d->items, (size_t)d->n * sizeof *more);
        unmem(d->items);
        d->items = more;
        d->cap *= 2;
    }
    it = &d->items[d->n++];
    it->hwnd = hwnd; it->after = after; it->x = x; it->y = y; it->cx = cx; it->cy = cy; it->flags = flags;
    return h;
}

DLLAPI BOOL WINAPI EndDeferWindowPos(HDWP h)
{
    dwp_t *d = (dwp_t *)h;
    BOOL ok = TRUE;
    int i;
    if (!d || d->magic != DWP_MAGIC) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i < d->n; ++i) {
        const dwp_item_t *it = &d->items[i];
        if (IsWindow(it->hwnd) && !SetWindowPos(it->hwnd, it->after, it->x, it->y, it->cx, it->cy, it->flags)) ok = FALSE;
    }
    d->magic = 0;
    unmem(d->items);
    unmem(d);
    return ok;
}

/* ---------------------------------------------------------------- clipboard viewer chain (built on format listeners) */
static HWND g_viewer;
HWND u32_clip_viewer(void) { return g_viewer; }

DLLAPI HWND WINAPI SetClipboardViewer(HWND hwnd)
{
    const HWND prev = g_viewer;
    if (!IsWindow(hwnd)) { SetLastError(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (!AddClipboardFormatListener(hwnd) && GetLastError() != ERROR_INVALID_PARAMETER) return 0;
    g_viewer = hwnd;
    SendMessageW(hwnd, WM_DRAWCLIPBOARD, 0, 0);      /* the new viewer is told the current content */
    SetLastError(0);
    return prev == hwnd ? 0 : prev;
}
DLLAPI HWND WINAPI GetClipboardViewer(void) { return IsWindow(g_viewer) ? g_viewer : 0; }
DLLAPI BOOL WINAPI ChangeClipboardChain(HWND remove, HWND next)
{
    if (remove == g_viewer) {
        RemoveClipboardFormatListener(remove);
        g_viewer = IsWindow(next) ? next : 0;
        return TRUE;
    }
    if (g_viewer && IsWindow(g_viewer)) SendMessageW(g_viewer, WM_CHANGECBCHAIN, (WPARAM)remove, (LPARAM)next);
    return TRUE;
}

/* ---------------------------------------------------------------- DDE message parameters */
static int dde_boxed(UINT msg) { return msg == WM_DDE_ACK || msg == WM_DDE_ADVISE || msg == WM_DDE_DATA || msg == WM_DDE_POKE; }

DLLAPI LPARAM WINAPI PackDDElParam(UINT msg, UINT_PTR lo, UINT_PTR hi)
{
    HGLOBAL g;
    UINT_PTR *p;
    if (!dde_boxed(msg)) return msg == WM_DDE_EXECUTE ? (LPARAM)hi : (LPARAM)MAKELPARAM(lo, hi);
    g = GlobalAlloc(GMEM_MOVEABLE, 2 * sizeof *p);
    if (!g) return 0;
    p = GlobalLock(g);
    p[0] = lo;
    p[1] = hi;
    GlobalUnlock(g);
    return (LPARAM)g;
}

DLLAPI BOOL WINAPI UnpackDDElParam(UINT msg, LPARAM lp, PUINT_PTR lo, PUINT_PTR hi)
{
    UINT_PTR a, b;
    if (dde_boxed(msg)) {
        const UINT_PTR *p = lp ? GlobalLock((HGLOBAL)lp) : 0;
        if (!p) return FALSE;
        a = p[0];
        b = p[1];
        GlobalUnlock((HGLOBAL)lp);
    } else if (msg == WM_DDE_EXECUTE) {
        a = 0;
        b = (UINT_PTR)lp;
    } else {
        a = LOWORD(lp);
        b = HIWORD(lp);
    }
    if (lo) *lo = a;
    if (hi) *hi = b;
    return TRUE;
}

DLLAPI BOOL WINAPI FreeDDElParam(UINT msg, LPARAM lp) { if (dde_boxed(msg) && lp) GlobalFree((HGLOBAL)lp); return TRUE; }

DLLAPI LPARAM WINAPI ReuseDDElParam(LPARAM lp, UINT in, UINT out, UINT_PTR lo, UINT_PTR hi)
{
    if (dde_boxed(in)) {
        UINT_PTR *p;
        if (!dde_boxed(out)) { GlobalFree((HGLOBAL)lp); return PackDDElParam(out, lo, hi); }
        p = GlobalLock((HGLOBAL)lp);
        if (!p) return 0;
        p[0] = lo;
        p[1] = hi;
        GlobalUnlock((HGLOBAL)lp);
        return lp;
    }
    return PackDDElParam(out, lo, hi);
}

DLLAPI BOOL WINAPI DdeFreeDataHandle(HDDEDATA data) { (void)data; return FALSE; }   /* no transaction ever returns data */

/* ---------------------------------------------------------------- process startup and popups */
typedef struct { DWORD pid; int found; } idle_t;
static BOOL CALLBACK idle_window(HWND hwnd, LPARAM lp)
{
    idle_t *i = (idle_t *)lp;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == i->pid && IsWindowVisible(hwnd)) { i->found = 1; return FALSE; }
    return TRUE;
}

/* The process counts as idle once it shows a top-level window (or ends). */
DLLAPI DWORD WINAPI WaitForInputIdle(HANDLE process, DWORD ms)
{
    idle_t i = { 0, 0 };
    const DWORD start = GetTickCount();
    i.pid = GetProcessId(process);
    if (!i.pid) { SetLastError(ERROR_INVALID_HANDLE); return WAIT_FAILED; }
    if (i.pid == GetCurrentProcessId()) return 0;
    for (;;) {
        EnumWindows(idle_window, (LPARAM)&i);
        if (i.found) return 0;
        if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0) return 0;
        if (ms != INFINITE && GetTickCount() - start >= ms) return WAIT_TIMEOUT;
        Sleep(10);
    }
}

DLLAPI HWND WINAPI GetLastActivePopup(HWND hwnd)
{
    HWND w = GetForegroundWindow(), o;
    for (o = w; o; o = GetWindow(o, GW_OWNER))
        if (o == hwnd) return IsWindowVisible(w) ? w : hwnd;
    return hwnd;
}

DLLAPI BOOL WINAPI GetComboBoxInfo(HWND hwnd, PCOMBOBOXINFO info)
{
    if (!info || info->cbSize != sizeof *info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return SendMessageW(hwnd, CB_GETCOMBOBOXINFO, 0, (LPARAM)info) != 0;
}

DLLAPI BOOL WINAPI GetMenuBarInfo(HWND hwnd, LONG object, LONG item, PMENUBARINFO info)
{
    (void)hwnd; (void)object; (void)item; (void)info;
    SetLastError(ERROR_INVALID_MENU_HANDLE);             /* no menu bar is drawn on this system yet */
    return FALSE;
}

/* Painting is not held back; the window is redrawn when it is unlocked, which shows the final state. */
static HWND g_locked;
DLLAPI BOOL WINAPI LockWindowUpdate(HWND hwnd)
{
    if (hwnd) {
        if (g_locked) { SetLastError(ERROR_BUSY); return FALSE; }
        if (!IsWindow(hwnd)) { SetLastError(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        g_locked = hwnd;
        return TRUE;
    }
    if (g_locked) RedrawWindow(g_locked, 0, 0, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
    g_locked = 0;
    return TRUE;
}

DLLAPI HDC WINAPI GetDCEx(HWND hwnd, HRGN clip, DWORD flags)
{
    HDC dc = (flags & DCX_WINDOW) ? GetWindowDC(hwnd) : GetDC(hwnd);
    if (dc && clip && (flags & (DCX_INTERSECTRGN | DCX_EXCLUDERGN))) {
        ExtSelectClipRgn(dc, clip, (flags & DCX_EXCLUDERGN) ? RGN_DIFF : RGN_AND);
    }
    return dc;
}

/* ---------------------------------------------------------------- the old directory listing helpers of dialogs */
static int dir_list(HWND dlg, LPWSTR spec, int list_id, int static_id, UINT type, int combo)
{
    const HWND list = list_id ? GetDlgItem(dlg, list_id) : 0;
    const UINT reset = combo ? CB_RESETCONTENT : LB_RESETCONTENT, add = combo ? CB_ADDSTRING : LB_ADDSTRING;
    WCHAR pattern[MAX_PATH], *slash, *p;
    WIN32_FIND_DATAW fd;
    HANDLE f;
    if (!spec) return 0;
    lstrcpynW(pattern, spec, MAX_PATH);
    slash = 0;
    for (p = pattern; *p; ++p) if (*p == '\\' || *p == '/' || *p == ':') slash = p;
    if (slash) {
        const WCHAR keep = slash[1];
        slash[1] = 0;
        if (!SetCurrentDirectoryW(pattern)) return 0;
        slash[1] = keep;
        memmove(pattern, slash + 1, ((size_t)wcslen(slash + 1) + 1) * sizeof(WCHAR));
    }
    if (!pattern[0]) lstrcpyW(pattern, L"*.*");
    lstrcpynW(spec, pattern, MAX_PATH);
    if (static_id) {
        WCHAR cwd[MAX_PATH];
        if (GetCurrentDirectoryW(MAX_PATH, cwd)) SetDlgItemTextW(dlg, static_id, cwd);
    }
    if (!list) return 1;
    SendMessageW(list, reset, 0, 0);
    f = FindFirstFileW(pattern, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            const DWORD a = fd.dwFileAttributes;
            if (a & FILE_ATTRIBUTE_DIRECTORY) continue;
            if ((type & DDL_EXCLUSIVE) && !(a & type & 0x3f)) continue;
            if ((a & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) && !(a & type & 0x3f)) continue;
            SendMessageW(list, add, 0, (LPARAM)fd.cFileName);
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    if (type & DDL_DIRECTORY) {
        f = FindFirstFileW(L"*.*", &fd);
        if (f != INVALID_HANDLE_VALUE) {
            do {
                WCHAR name[MAX_PATH + 3];
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !lstrcmpW(fd.cFileName, L".")) continue;
                wsprintfW(name, L"[%s]", fd.cFileName);
                SendMessageW(list, add, 0, (LPARAM)name);
            } while (FindNextFileW(f, &fd));
            FindClose(f);
        }
    }
    if (type & DDL_DRIVES) {
        const DWORD drives = GetLogicalDrives();
        int d;
        for (d = 0; d < 26; ++d) {
            WCHAR name[6] = { '[', '-', (WCHAR)('a' + d), '-', ']', 0 };
            if (drives & (1u << d)) SendMessageW(list, add, 0, (LPARAM)name);
        }
    }
    return 1;
}

DLLAPI int WINAPI DlgDirListW(HWND dlg, LPWSTR spec, int list, int text, UINT type) { return dir_list(dlg, spec, list, text, type, 0); }
DLLAPI int WINAPI DlgDirListComboBoxW(HWND dlg, LPWSTR spec, int list, int text, UINT type) { return dir_list(dlg, spec, list, text, type, 1); }

/* ---------------------------------------------------------------- ANSI system parameters */
static void lf_to_a(const LOGFONTW *w, LOGFONTA *a)
{
    memcpy(a, w, offsetof(LOGFONTW, lfFaceName));
    memset(a->lfFaceName, 0, sizeof a->lfFaceName);
    w_into_a(w->lfFaceName, (int)wcsnlen(w->lfFaceName, LF_FACESIZE), a->lfFaceName, LF_FACESIZE);
}

DLLAPI BOOL WINAPI SystemParametersInfoA(UINT action, UINT param, PVOID pv, UINT winini)
{
    switch (action) {
    case SPI_GETNONCLIENTMETRICS: {
        NONCLIENTMETRICSA *a = pv;
        NONCLIENTMETRICSW w;
        const UINT base = offsetof(NONCLIENTMETRICSA, lfMessageFont) + sizeof a->lfMessageFont;
        if (!a || (a->cbSize != sizeof *a && a->cbSize != base)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        w.cbSize = sizeof w;
        if (!SystemParametersInfoW(action, sizeof w, &w, winini)) return FALSE;
        a->iBorderWidth = w.iBorderWidth; a->iScrollWidth = w.iScrollWidth; a->iScrollHeight = w.iScrollHeight;
        a->iCaptionWidth = w.iCaptionWidth; a->iCaptionHeight = w.iCaptionHeight;
        lf_to_a(&w.lfCaptionFont, &a->lfCaptionFont);
        a->iSmCaptionWidth = w.iSmCaptionWidth; a->iSmCaptionHeight = w.iSmCaptionHeight;
        lf_to_a(&w.lfSmCaptionFont, &a->lfSmCaptionFont);
        a->iMenuWidth = w.iMenuWidth; a->iMenuHeight = w.iMenuHeight;
        lf_to_a(&w.lfMenuFont, &a->lfMenuFont);
        lf_to_a(&w.lfStatusFont, &a->lfStatusFont);
        lf_to_a(&w.lfMessageFont, &a->lfMessageFont);
        if (a->cbSize == sizeof *a) a->iPaddedBorderWidth = w.iPaddedBorderWidth;
        return TRUE;
    }
    case SPI_GETICONTITLELOGFONT: {
        LOGFONTW w;
        if (!pv) { SetLastError(ERROR_NOACCESS); return FALSE; }
        if (!SystemParametersInfoW(action, sizeof w, &w, winini)) return FALSE;
        lf_to_a(&w, pv);
        return TRUE;
    }
    default:
        return SystemParametersInfoW(action, param, pv, winini);
    }
}

/* The tolerance lets Windows batch timers; a timer that fires on time satisfies every tolerance. */
DLLAPI UINT_PTR WINAPI SetCoalescableTimer(HWND hwnd, UINT_PTR id, UINT elapse, TIMERPROC proc, ULONG tolerance)
{
    (void)tolerance;
    return SetTimer(hwnd, id, elapse, proc);
}
