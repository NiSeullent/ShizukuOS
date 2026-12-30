/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS Text Editor: UTF-8 / UTF-16 text with selection, clipboard, undo and redo, and Korean input.
 * Saving writes a temporary file next to the target, flushes it and renames it over the target, so a failed save
 * leaves the old file in place. A file that is not valid text is opened read-only so that it cannot be rewritten
 * lossily. Ctrl+N new, Ctrl+O open, Ctrl+S save (Shift: save as), Ctrl+Z undo, Ctrl+Y redo, Ctrl+A/C/X/V. */
#include <windows.h>
#include "appkit.h"

#define MAX_TEXT   (2u << 20)        /* UTF-16 units */
#define TOP        52
#define STATUS     28
#define GUTTER     54
#define LINE_H     23
#define FONT_PX    15
#define PAD        10
#define UNDO_MAX   400

enum { ID_NEW = 1, ID_OPEN, ID_SAVE, ID_UNDO, ID_REDO, ID_COPY, ID_DISCARD, ID_CANCEL, ID_KEEP };
enum { ASK_NONE, ASK_CLOSE, ASK_NEW, ASK_OPEN };

typedef struct op { int pos, nold, nnew, caret; WCHAR *old, *new_; unsigned group; } op;

static HWND wnd;
static ak_canvas cv;
static ak_buttons bs;
static WCHAR *text;
static int len, cap, *lines, nlines, lines_cap;
static int caret, anchor, top_line, left_px, want_x = -1;
static WCHAR path[MAX_PATH], status_msg[160];
static int dirty, saved_at, readonly, crlf = 1, bom, utf16, blink, dragging, ask;
static op undo_ops[UNDO_MAX];
static int n_undo, n_done;           /* ops held, ops applied (the rest can be redone) */

static void *mem(void *p, size_t n)
{
    return p ? HeapReAlloc(GetProcessHeap(), 0, p, n) : HeapAlloc(GetProcessHeap(), 0, n);
}
static void unmem(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

static int reserve(int need)
{
    WCHAR *t;
    int c = cap ? cap : 4096;
    if (need <= cap) return 1;
    while (c < need) c *= 2;
    t = mem(text, (size_t)c * sizeof(WCHAR));
    if (!t) return 0;
    text = t;
    cap = c;
    return 1;
}

static void reindex(void)
{
    int i, n = 1;
    for (i = 0; i < len; ++i) n += text[i] == L'\n';
    if (n > lines_cap) {
        int *l = mem(lines, (size_t)n * 2 * sizeof(int));
        if (!l) return;
        lines = l;
        lines_cap = n * 2;
    }
    lines[0] = 0;
    nlines = 1;
    for (i = 0; i < len; ++i)
        if (text[i] == L'\n') lines[nlines++] = i + 1;
}

static int line_of(int pos)
{
    int lo = 0, hi = nlines - 1;
    while (lo < hi) {
        int mid = (lo + hi + 1) / 2;
        if (lines[mid] <= pos) lo = mid; else hi = mid - 1;
    }
    return lo;
}

/* End of a line, before its break. */
static int line_end(int l)
{
    int e = l + 1 < nlines ? lines[l + 1] - 1 : len;
    if (e > lines[l] && text[e - 1] == L'\r') --e;
    return e;
}

static int width_px(int from, int to) { return akt_measure(text + from, to - from, AK_REGULAR, FONT_PX) >> 6; }

static int next_pos(int p)
{
    if (p >= len) return len;
    if (p + 1 < len && ((text[p] >= 0xD800 && text[p] < 0xDC00) || (text[p] == L'\r' && text[p + 1] == L'\n'))) return p + 2;
    return p + 1;
}

static int prev_pos(int p)
{
    if (p <= 0) return 0;
    if (p >= 2 && ((text[p - 1] >= 0xDC00 && text[p - 1] < 0xE000) || (text[p - 2] == L'\r' && text[p - 1] == L'\n')))
        return p - 2;
    return p - 1;
}

static int word_char(WCHAR c) { return c > 127 || c == L'_' || (c >= L'0' && c <= L'9') || ((c | 32) >= L'a' && (c | 32) <= L'z'); }

static int word_left(int p)
{
    while (p > 0 && !word_char(text[p - 1])) p = prev_pos(p);
    while (p > 0 && word_char(text[p - 1])) p = prev_pos(p);
    return p;
}

static int word_right(int p)
{
    while (p < len && !word_char(text[p])) p = next_pos(p);
    while (p < len && word_char(text[p])) p = next_pos(p);
    return p;
}

/* ---------------------------------------------------------------- editing and history */

static int splice(int pos, int ndel, const WCHAR *ins, int nins)
{
    if (len - ndel + nins > (int)MAX_TEXT || !reserve(len - ndel + nins + 1)) return 0;
    MoveMemory(text + pos + nins, text + pos + ndel, (size_t)(len - pos - ndel) * sizeof(WCHAR));
    if (nins) CopyMemory(text + pos, ins, (size_t)nins * sizeof(WCHAR));
    len += nins - ndel;
    reindex();
    return 1;
}

static WCHAR *dup_range(const WCHAR *s, int n)
{
    WCHAR *d = mem(NULL, (size_t)(n ? n : 1) * sizeof(WCHAR));
    if (d && n) CopyMemory(d, s, (size_t)n * sizeof(WCHAR));
    return d;
}

static void drop_op(op *o) { unmem(o->old); unmem(o->new_); ZeroMemory(o, sizeof *o); }

static void history_clear(void)
{
    while (n_undo) drop_op(&undo_ops[--n_undo]);
    n_done = 0;
    saved_at = 0;
}

static int sel_lo(void) { return caret < anchor ? caret : anchor; }
static int sel_hi(void) { return caret < anchor ? anchor : caret; }

/* Replaces the selection (or `back` units before the caret) with nins units and records it. Typing and the Hangul
 * composer's backspace-and-retype extend the previous entry, so one undo removes a typed run. */
static void edit(const WCHAR *ins, int nins, int back, int typed)
{
    static DWORD last_typed;
    int lo = sel_lo(), hi = sel_hi(), ndel;
    op *o;
    DWORD now = GetTickCount();
    if (readonly) { ak_copy(status_msg, 160, L"읽기 전용으로 연 파일입니다."); return; }
    if (lo == hi && back) lo = hi - back < 0 ? 0 : hi - back;
    ndel = hi - lo;
    if (!ndel && !nins) return;
    o = n_done ? &undo_ops[n_done - 1] : NULL;
    if (typed && o && n_done == n_undo && n_done != saved_at && now - last_typed < 1500) {
        if (!ndel && lo == o->pos + o->nnew && !(nins == 1 && (ins[0] == L' ' || ins[0] == L'\n'))) {
            WCHAR *n = mem(o->new_, (size_t)(o->nnew + nins) * sizeof(WCHAR));
            if (n && splice(lo, 0, ins, nins)) {
                o->new_ = n;
                CopyMemory(n + o->nnew, ins, (size_t)nins * sizeof(WCHAR));
                o->nnew += nins;
                goto placed;
            }
            if (n) o->new_ = n;
        } else if (!nins && back && ndel <= o->nnew && hi == o->pos + o->nnew) {
            if (splice(lo, ndel, NULL, 0)) { o->nnew -= ndel; goto placed; }
        }
    }
    while (n_undo > n_done) drop_op(&undo_ops[--n_undo]);
    if (saved_at > n_done) saved_at = -1;
    if (n_undo == UNDO_MAX) {
        drop_op(&undo_ops[0]);
        MoveMemory(undo_ops, undo_ops + 1, (UNDO_MAX - 1) * sizeof(op));
        ZeroMemory(&undo_ops[UNDO_MAX - 1], sizeof(op));
        --n_undo;
        --n_done;
        --saved_at;
    }
    o = &undo_ops[n_undo];
    o->pos = lo;
    o->caret = caret;
    o->nold = ndel;
    o->nnew = nins;
    o->old = dup_range(text + lo, ndel);
    o->new_ = dup_range(ins, nins);
    if (!o->old || !o->new_ || !splice(lo, ndel, ins, nins)) { drop_op(o); return; }
    ++n_undo;
    ++n_done;
placed:
    last_typed = now;
    caret = anchor = lo + nins;
    want_x = -1;
    dirty = 1;
    status_msg[0] = 0;
}

static void undo(void)
{
    op *o;
    if (!n_done) return;
    o = &undo_ops[n_done - 1];
    if (!splice(o->pos, o->nnew, o->old, o->nold)) return;
    --n_done;
    caret = anchor = o->caret <= len ? o->caret : len;
    dirty = n_done != saved_at;
}

static void redo(void)
{
    op *o;
    if (n_done >= n_undo) return;
    o = &undo_ops[n_done];
    if (!splice(o->pos, o->nold, o->new_, o->nnew)) return;
    ++n_done;
    caret = anchor = o->pos + o->nnew;
    dirty = n_done != saved_at;
}

/* ---------------------------------------------------------------- clipboard */

static void copy_selection(void)
{
    int lo = sel_lo(), n = sel_hi() - lo, i, extra = 0, j = 0;
    HGLOBAL g;
    WCHAR *p;
    if (!n || !OpenClipboard(wnd)) return;
    for (i = 0; i < n; ++i) extra += text[lo + i] == L'\n' && (!i || text[lo + i - 1] != L'\r');
    g = GlobalAlloc(GMEM_MOVEABLE, (size_t)(n + extra + 1) * sizeof(WCHAR));
    p = g ? GlobalLock(g) : NULL;
    if (p) {
        for (i = 0; i < n; ++i) {
            if (text[lo + i] == L'\n' && (!i || text[lo + i - 1] != L'\r')) p[j++] = L'\r';
            p[j++] = text[lo + i];
        }
        p[j] = 0;
        GlobalUnlock(g);
        EmptyClipboard();
        if (!SetClipboardData(CF_UNICODETEXT, g)) GlobalFree(g);
    }
    CloseClipboard();
}

static void paste(void)
{
    HANDLE h;
    const WCHAR *p;
    WCHAR *t;
    int n = 0, i, j = 0;
    if (!OpenClipboard(wnd)) return;
    h = GetClipboardData(CF_UNICODETEXT);
    p = h ? GlobalLock(h) : NULL;
    if (p) {
        while (p[n] && n < (int)MAX_TEXT) ++n;
        t = mem(NULL, (size_t)(n + 1) * sizeof(WCHAR));
        if (t) {
            for (i = 0; i < n; ++i)
                if (!(p[i] == L'\r' && i + 1 < n && p[i + 1] == L'\n')) t[j++] = p[i];
            edit(t, j, 0, 0);
            unmem(t);
        }
        GlobalUnlock(h);
    }
    CloseClipboard();
}

/* ---------------------------------------------------------------- files */

/* UTF-8 to UTF-16; returns the unit count, or -1 when the bytes are not valid UTF-8 text. */
static int from_utf8(const unsigned char *s, int n, WCHAR *out, int lossy)
{
    int i = 0, j = 0;
    while (i < n) {
        uint32_t c = s[i], min = 0;
        int more = 0, k;
        if (c >= 0x80) {
            if ((c & 0xE0) == 0xC0) { c &= 31; more = 1; min = 0x80; }
            else if ((c & 0xF0) == 0xE0) { c &= 15; more = 2; min = 0x800; }
            else if ((c & 0xF8) == 0xF0) { c &= 7; more = 3; min = 0x10000; }
            else more = -1;
        }
        for (k = 1; k <= more; ++k) {
            if (i + k >= n || (s[i + k] & 0xC0) != 0x80) { more = -1; break; }
            c = (c << 6) | (s[i + k] & 63);
        }
        if (more < 0 || c < min || c > 0x10FFFF || (c >= 0xD800 && c < 0xE000) || !c) {
            if (!lossy) return -1;
            c = 0xFFFD;
            more = 0;
        }
        i += more + 1;
        if (c >= 0x10000) {
            out[j++] = (WCHAR)(0xD800 + ((c - 0x10000) >> 10));
            out[j++] = (WCHAR)(0xDC00 + ((c - 0x10000) & 1023));
        } else
            out[j++] = (WCHAR)c;
    }
    return j;
}

static void set_title(void)
{
    WCHAR t[MAX_PATH + 32] = L"";
    const WCHAR *name = path, *p;
    for (p = path; *p; ++p) if (*p == L'\\') name = p + 1;
    ak_cat(t, MAX_PATH + 32, dirty ? L"• " : L"");
    ak_cat(t, MAX_PATH + 32, path[0] ? name : L"제목 없음");
    ak_cat(t, MAX_PATH + 32, L" — 편집기");
    SetWindowTextW(wnd, t);
}

static void new_document(void)
{
    len = 0;
    reindex();
    history_clear();
    caret = anchor = top_line = left_px = 0;
    want_x = -1;
    path[0] = status_msg[0] = 0;
    dirty = readonly = bom = utf16 = 0;
    crlf = 1;
}

static int load(const WCHAR *file)
{
    HANDLE f = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD size, got = 0, off = 0;
    unsigned char *b;
    WCHAR *t;
    int n, i, j, lf = 0, pairs = 0, lossy = 0;
    if (f == INVALID_HANDLE_VALUE) { ak_copy(status_msg, 160, L"파일을 열 수 없습니다."); return 0; }
    size = GetFileSize(f, NULL);
    if (size > MAX_TEXT) { CloseHandle(f); ak_copy(status_msg, 160, L"파일이 2 MB보다 커서 열지 않았습니다."); return 0; }
    b = mem(NULL, size + 2);
    t = mem(NULL, (size_t)(size + 2) * sizeof(WCHAR));
    while (b && off < size && ReadFile(f, b + off, size - off, &got, NULL) && got) off += got;
    CloseHandle(f);
    if (!b || !t || off != size) { unmem(b); unmem(t); ak_copy(status_msg, 160, L"파일을 읽지 못했습니다."); return 0; }
    new_document();
    if (size >= 2 && b[0] == 0xFF && b[1] == 0xFE && !(size & 1)) {
        n = (int)(size - 2) / 2;
        CopyMemory(t, b + 2, (size_t)n * 2);
        utf16 = 1;
    } else {
        int skip = size >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF ? 3 : 0;
        bom = skip != 0;
        n = from_utf8(b + skip, (int)size - skip, t, 0);
        if (n < 0) { n = from_utf8(b + skip, (int)size - skip, t, 1); lossy = 1; }
    }
    for (i = 0; i < n; ++i)
        if (t[i] == L'\n') { ++lf; pairs += i && t[i - 1] == L'\r'; }
    crlf = !lf || pairs == lf;                      /* only a uniformly CRLF file is converted */
    for (i = 0, j = 0; i < n; ++i)
        if (!(crlf && t[i] == L'\r' && i + 1 < n && t[i + 1] == L'\n')) t[j++] = t[i];
    if (reserve(j + 1)) {
        CopyMemory(text, t, (size_t)j * sizeof(WCHAR));
        len = j;
    } else
        lossy = 1;
    reindex();
    unmem(b);
    unmem(t);
    ak_copy(path, MAX_PATH, file);
    readonly = lossy;
    if (lossy) ak_copy(status_msg, 160, L"텍스트 인코딩이 아니어서 읽기 전용으로 열었습니다.");
    return 1;
}

static int write_file(const WCHAR *file)
{
    WCHAR tmp[MAX_PATH + 24] = L"";
    unsigned char *b, *o;
    int i;
    DWORD done = 0, got = 0, total;
    HANDLE f;
    BOOL ok;
    b = o = mem(NULL, (size_t)len * 4 + 8);
    if (!b) return 0;
    if (utf16) { *o++ = 0xFF; *o++ = 0xFE; }
    else if (bom) { *o++ = 0xEF; *o++ = 0xBB; *o++ = 0xBF; }
    for (i = 0; i < len; ++i) {
        uint32_t c = text[i];
        if (c == L'\n' && crlf) {
            if (utf16) { *o++ = '\r'; *o++ = 0; } else *o++ = '\r';
        }
        if (utf16) { *o++ = (unsigned char)c; *o++ = (unsigned char)(c >> 8); continue; }
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < len && text[i + 1] >= 0xDC00 && text[i + 1] < 0xE000)
            c = 0x10000 + ((c - 0xD800) << 10) + (text[++i] - 0xDC00);
        else if (c >= 0xD800 && c < 0xE000)
            c = 0xFFFD;
        if (c < 0x80) *o++ = (unsigned char)c;
        else if (c < 0x800) { *o++ = 0xC0 | (c >> 6); *o++ = 0x80 | (c & 63); }
        else if (c < 0x10000) { *o++ = 0xE0 | (c >> 12); *o++ = 0x80 | ((c >> 6) & 63); *o++ = 0x80 | (c & 63); }
        else { *o++ = 0xF0 | (c >> 18); *o++ = 0x80 | ((c >> 12) & 63); *o++ = 0x80 | ((c >> 6) & 63); *o++ = 0x80 | (c & 63); }
    }
    total = (DWORD)(o - b);
    ak_copy(tmp, MAX_PATH + 24, file);
    ak_cat(tmp, MAX_PATH + 24, L".");
    ak_cat_u(tmp, MAX_PATH + 24, GetCurrentProcessId(), 1);
    ak_cat(tmp, MAX_PATH + 24, L".tmp");
    f = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) { unmem(b); return 0; }
    ok = TRUE;
    while (ok && done < total) {
        ok = WriteFile(f, b + done, total - done, &got, NULL) && got;
        done += got;
    }
    ok = ok && FlushFileBuffers(f);
    ok = CloseHandle(f) && ok;
    ok = ok && MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING);
    if (!ok) DeleteFileW(tmp);
    unmem(b);
    return ok != 0;
}

/* Returns 1 when the document is on disk. */
static int save(int as)
{
    WCHAR file[MAX_PATH];
    if (readonly && !as) { ak_copy(status_msg, 160, L"읽기 전용으로 연 파일은 덮어쓰지 않습니다."); return 0; }
    ak_copy(file, MAX_PATH, path);
    if (as || !file[0]) {
        const WCHAR *name = path, *p;
        for (p = path; *p; ++p) if (*p == L'\\') name = p + 1;
        if (!ak_pick_file(wnd, L"저장", NULL, 1, path[0] ? name : L"새 문서.txt", file, MAX_PATH)) return 0;
    }
    if (!write_file(file)) { ak_copy(status_msg, 160, L"저장하지 못했습니다. 기존 파일은 그대로입니다."); return 0; }
    ak_copy(path, MAX_PATH, file);
    saved_at = n_done;
    dirty = readonly = 0;
    ak_copy(status_msg, 160, L"저장했습니다.");
    return 1;
}

static void open_dialog(void)
{
    WCHAR file[MAX_PATH];
    if (ak_pick_file(wnd, L"열기", NULL, 0, NULL, file, MAX_PATH)) load(file);
}

/* ---------------------------------------------------------------- view */

static int view_h(void) { return cv.h - TOP - STATUS; }
static int view_lines(void) { int n = (view_h() - PAD) / LINE_H; return n < 1 ? 1 : n; }

static void clamp_scroll(void)
{
    int max = nlines - view_lines() / 2;
    if (top_line > max) top_line = max;
    if (top_line < 0) top_line = 0;
    if (left_px < 0) left_px = 0;
}

static void reveal(void)
{
    int l = line_of(caret), x = width_px(lines[l], caret), room = cv.w - GUTTER - 28;
    if (l < top_line) top_line = l;
    if (l >= top_line + view_lines()) top_line = l - view_lines() + 1;
    if (x < left_px) left_px = x > 40 ? x - 40 : 0;
    if (x > left_px + room) left_px = x - room + 40;
    blink = 0;
}

static int pos_at_x(int l, int x)
{
    int p = lines[l], e = line_end(l), w = 0;
    while (p < e) {
        int n = next_pos(p), cw = width_px(p, n);
        if (x < w + cw / 2) break;
        w += cw;
        p = n;
    }
    return p;
}

static int pos_at(int mx, int my)
{
    int l = top_line + (my - TOP - PAD / 2) / LINE_H;
    if (my < TOP + PAD / 2) l = top_line - 1;
    if (l < 0) l = 0;
    if (l >= nlines) l = nlines - 1;
    return pos_at_x(l, mx - GUTTER - PAD + left_px);
}

static void paint(void)
{
    int l, y, rows = view_lines() + 1, lo = sel_lo(), hi = sel_hi(), cl = line_of(caret);
    int tx = GUTTER + PAD - left_px, clip_r = cv.w - 10;
    WCHAR t[96];
    const WCHAR *name = path, *p;
    ak_clear(&cv, ak_dark ? SHZ_DARK_WINDOW : 0xFFFFFF);
    for (l = top_line, y = TOP + PAD / 2; l < nlines && l < top_line + rows; ++l, y += LINE_H) {
        int s = lines[l], e = line_end(l);
        if (l == cl && lo == hi) ak_rect(&cv, GUTTER, y, cv.w - GUTTER, LINE_H, 0, ak_dark ? 0x2A2A30u : 0xF4F6FBu);
        if (hi > s && lo <= e && hi != lo) {
            int a = lo > s ? lo : s, b = hi < e ? hi : e;
            int x0 = tx + width_px(s, a), x1 = tx + width_px(s, b) + (hi > e ? 7 : 0);
            if (x0 < GUTTER) x0 = GUTTER;
            if (x1 > x0) ak_rect(&cv, x0, y, x1 - x0, LINE_H, 0, ak_dark ? 0x1F4A86u : 0xBFD9FFu);
        }
        akt_draw(cv.px, cv.w, cv.h, tx * 64, y + LINE_H / 2 + 5, text + s, e - s, AK_REGULAR, FONT_PX, AK_TEXT, GUTTER, TOP,
                 clip_r, cv.h - STATUS);
        if (l == cl && !(blink & 1) && !ask && GetFocus() == wnd) {
            int x = tx + width_px(s, caret > e ? e : caret);
            if (x >= GUTTER) ak_rect(&cv, x, y + 2, 2, LINE_H - 4, 1, AK_ACCENT);
        }
    }
    ak_rect(&cv, 0, TOP, GUTTER, view_h(), 0, ak_dark ? 0x232327u : 0xF6F7FAu);
    ak_rect(&cv, GUTTER - 1, TOP, 1, view_h(), 0, AK_LINE);
    for (l = top_line, y = TOP + PAD / 2; l < nlines && l < top_line + rows; ++l, y += LINE_H) {
        t[0] = 0;
        ak_cat_u(t, 96, (unsigned)l + 1, 1);
        ak_text(&cv, 4, y, GUTTER - 14, LINE_H, t, 12, l == cl ? AK_SEMIBOLD : AK_REGULAR, l == cl ? AK_TEXT : AK_FAINT, DT_RIGHT);
    }
    ak_scrollbar(&cv, cv.w - 9, TOP + 4, view_h() - 8, nlines, view_lines(), top_line > nlines - view_lines() ? nlines - view_lines() : top_line);

    ak_buttons_reset(&bs);
    ak_toolbar(&cv, TOP);
    ak_tool(&cv, &bs, 10, 10, 36, 32, ID_NEW, AK_SYM_PLUS, NULL, AK_FLAT);
    ak_tool(&cv, &bs, 50, 10, 36, 32, ID_OPEN, AK_SYM_OPEN, NULL, AK_FLAT);
    ak_tool(&cv, &bs, 90, 10, 36, 32, ID_SAVE, AK_SYM_SAVE, NULL, AK_FLAT);
    ak_rect(&cv, 134, 14, 1, 24, 0, AK_LINE);
    ak_tool(&cv, &bs, 143, 10, 36, 32, ID_UNDO, AK_SYM_UNDO, NULL, AK_FLAT);
    ak_tool(&cv, &bs, 183, 10, 36, 32, ID_REDO, AK_SYM_REDO, NULL, AK_FLAT);
    ak_tool(&cv, &bs, 223, 10, 36, 32, ID_COPY, AK_SYM_COPY, NULL, AK_FLAT);
    for (p = path; *p; ++p) if (*p == L'\\') name = p + 1;
    ak_text(&cv, 272, 7, cv.w - 288, 20, path[0] ? name : L"제목 없음", 14, AK_SEMIBOLD, AK_TEXT, DT_RIGHT | DT_END_ELLIPSIS);
    ak_text(&cv, 272, 27, cv.w - 288, 16, readonly ? L"읽기 전용" : dirty ? L"저장되지 않음" : path[0] ? path : L"새 문서", 11,
            AK_REGULAR, dirty ? AK_WARN : AK_MUTED, DT_RIGHT | DT_PATH_ELLIPSIS);

    ak_rect(&cv, 0, cv.h - STATUS, cv.w, STATUS, 0, ak_dark ? SHZ_DARK_SURFACE : 0xF4F5F9u);
    ak_rect(&cv, 0, cv.h - STATUS, cv.w, 1, 0, AK_LINE);
    t[0] = 0;
    ak_cat_u(t, 96, (unsigned)cl + 1, 1);
    ak_cat(t, 96, L"줄  ");
    ak_cat_u(t, 96, (unsigned)(caret - lines[cl]) + 1, 1);
    ak_cat(t, 96, L"열  ·  ");
    ak_cat_u(t, 96, (unsigned)len, 1);
    ak_cat(t, 96, L"자");
    ak_text(&cv, 12, cv.h - STATUS, 220, STATUS, t, 12, AK_REGULAR, AK_MUTED, DT_LEFT);
    ak_text(&cv, 236, cv.h - STATUS, cv.w - 390, STATUS, status_msg, 12, AK_MEDIUM, AK_TEXT, DT_CENTER | DT_END_ELLIPSIS);
    t[0] = 0;
    ak_cat(t, 96, utf16 ? L"UTF-16" : bom ? L"UTF-8 BOM" : L"UTF-8");
    ak_cat(t, 96, crlf ? L"  ·  CRLF" : L"  ·  LF");
    ak_text(&cv, cv.w - 160, cv.h - STATUS, 148, STATUS, t, 12, AK_REGULAR, AK_MUTED, DT_RIGHT);

    if (ask) {                                       /* a sheet over the document */
        int w = 380, h = 156, x = (cv.w - w) / 2, sy = TOP + 36, i, n = cv.w * cv.h;
        for (i = 0; i < n; ++i) cv.px[i] = 0xFF000000u | (((cv.px[i] >> 1) & 0x7F7F7Fu) + (ak_dark ? 0u : 0x303030u));
        ak_buttons_reset(&bs);
        ak_shadow(&cv, x, sy, w, h, SHZ_RADIUS_PANEL, 24, 10, 130);
        ak_rect(&cv, x, sy, w, h, SHZ_RADIUS_PANEL, AK_SURFACE);
        ak_text(&cv, x, sy + 24, w, 26, L"변경 사항을 저장할까요?", 17, AK_BOLD, AK_TEXT, DT_CENTER);
        ak_text(&cv, x + 20, sy + 56, w - 40, 22, L"저장하지 않으면 바꾼 내용이 사라집니다.", 13, AK_REGULAR, AK_MUTED, DT_CENTER);
        ak_button_add(&cv, &bs, x + 18, sy + 100, 108, 36, ID_DISCARD, L"저장 안 함", AK_DESTRUCTIVE, 13);
        ak_button_add(&cv, &bs, x + w - 210, sy + 100, 92, 36, ID_CANCEL, L"취소", AK_NORMAL, 13);
        ak_button_add(&cv, &bs, x + w - 110, sy + 100, 92, 36, ID_KEEP, L"저장", AK_PRIMARY, 13);
    }
}

/* ---------------------------------------------------------------- commands */

static void proceed(int what)
{
    if (what == ASK_CLOSE) DestroyWindow(wnd);
    else if (what == ASK_NEW) new_document();
    else if (what == ASK_OPEN) open_dialog();
}

static void guarded(int what)
{
    if (dirty && !readonly) ask = what;
    else proceed(what);
}

static void command(int id)
{
    int what = ask;
    if (ask) {
        if (id != ID_DISCARD && id != ID_CANCEL && id != ID_KEEP) return;
        ask = ASK_NONE;
        if (id == ID_KEEP && !save(0)) return;
        if (id != ID_CANCEL) { dirty = 0; proceed(what); }
        return;
    }
    switch (id) {
    case ID_NEW: guarded(ASK_NEW); break;
    case ID_OPEN: guarded(ASK_OPEN); break;
    case ID_SAVE: save(0); break;
    case ID_UNDO: undo(); break;
    case ID_REDO: redo(); break;
    case ID_COPY: copy_selection(); break;
    }
}

static void move_to(int p, int extend)
{
    caret = p;
    if (!extend) anchor = p;
}

static void key_down(WPARAM vk)
{
    int ctrl = GetKeyState(VK_CONTROL) < 0, shift = GetKeyState(VK_SHIFT) < 0, l, x, step;
    if (ask) {
        if (vk == VK_ESCAPE) command(ID_CANCEL);
        else { int id = ak_key(&bs, wnd, vk); if (id) command(id); }
        return;
    }
    l = line_of(caret);
    if (ctrl) {
        switch (vk) {
        case 'N': command(ID_NEW); return;
        case 'O': command(ID_OPEN); return;
        case 'S': save(shift); return;
        case 'Z': if (shift) redo(); else undo(); break;
        case 'Y': redo(); break;
        case 'A': anchor = 0; caret = len; break;
        case 'C': copy_selection(); return;
        case 'X': if (!readonly) { copy_selection(); edit(NULL, 0, 0, 0); } break;
        case 'V': paste(); break;
        }
    }
    switch (vk) {
    case VK_LEFT:
        move_to(!shift && caret != anchor ? sel_lo() : ctrl ? word_left(caret) : prev_pos(caret), shift);
        want_x = -1;
        break;
    case VK_RIGHT:
        move_to(!shift && caret != anchor ? sel_hi() : ctrl ? word_right(caret) : next_pos(caret), shift);
        want_x = -1;
        break;
    case VK_UP: case VK_DOWN: case VK_PRIOR: case VK_NEXT:
        step = vk == VK_UP ? -1 : vk == VK_DOWN ? 1 : vk == VK_PRIOR ? -view_lines() : view_lines();
        if (want_x < 0) want_x = width_px(lines[l], caret);
        x = want_x;
        l += step;
        if (l < 0) move_to(0, shift);
        else if (l >= nlines) move_to(len, shift);
        else move_to(pos_at_x(l, x), shift);
        break;
    case VK_HOME: move_to(ctrl ? 0 : lines[l], shift); want_x = -1; break;
    case VK_END: move_to(ctrl ? len : line_end(l), shift); want_x = -1; break;
    case VK_DELETE:
        if (readonly) break;
        if (caret == anchor) anchor = ctrl ? word_right(caret) : next_pos(caret);
        edit(NULL, 0, 0, 0);
        break;
    default:
        if (!ctrl) return;
    }
    reveal();
}

static void on_char(WPARAM ch)
{
    WCHAR c = (WCHAR)ch;
    if (ask) return;
    if (ch == 8) {
        if (caret == anchor) edit(NULL, 0, caret - prev_pos(caret), 1);
        else edit(NULL, 0, 0, 0);
    } else if (ch == 127) {                                 /* Ctrl+Backspace */
        if (caret == anchor) anchor = word_left(caret);
        edit(NULL, 0, 0, 0);
    } else if (ch == 13) {
        c = L'\n';
        edit(&c, 1, 0, 0);
    } else if (ch >= 32 || ch == 9)
        edit(&c, 1, 0, 1);
    else
        return;
    reveal();
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int x = (short)LOWORD(lp), y = (short)HIWORD(lp), id;
    switch (m) {
    case WM_CREATE: SetTimer(w, 1, 530, NULL); return 0;
    case WM_TIMER: ++blink; InvalidateRect(w, NULL, FALSE); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: InvalidateRect(w, NULL, FALSE); return 0;
    case WM_SETFOCUS: case WM_KILLFOCUS: InvalidateRect(w, NULL, FALSE); break;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_MOUSEWHEEL:
        top_line -= (short)HIWORD(wp) / 40;
        clamp_scroll();
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDBLCLK:
        if (!ask && y >= TOP && y < cv.h - STATUS) {
            int p = pos_at(x, y), a = p, b = p;
            while (a > 0 && word_char(text[a - 1])) a = prev_pos(a);
            while (b < len && word_char(text[b])) b = next_pos(b);
            anchor = a;
            caret = b;
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        m = WM_LBUTTONDOWN;
        /* fall through */
    case WM_LBUTTONDOWN:
        SetFocus(w);
        if (!ask && y >= TOP && y < cv.h - STATUS) {
            move_to(pos_at(x, y), GetKeyState(VK_SHIFT) < 0);
            dragging = 1;
            want_x = -1;
            blink = 0;
            SetCapture(w);
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_MOUSEMOVE:
        if (dragging) {
            caret = pos_at(x, y);
            reveal();
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        SetCursor(LoadCursorW(NULL, (LPCWSTR)(!ask && x > GUTTER && y >= TOP && y < cv.h - STATUS ? IDC_IBEAM : IDC_ARROW)));
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_MOUSELEAVE: ak_mouse(&bs, w, m, lp); return 0;
    case WM_LBUTTONUP:
        if (dragging) { dragging = 0; ReleaseCapture(); return 0; }
        id = ak_mouse(&bs, w, m, lp);
        if (id) { command(id); if (!IsWindow(w)) return 0; set_title(); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) return TRUE;
        break;
    case WM_KEYDOWN:
        key_down(wp);
        if (IsWindow(w)) { set_title(); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_CHAR:
        on_char(wp);
        set_title();
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_CLOSE:
        if (!ask) guarded(ASK_CLOSE);
        if (IsWindow(w)) InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_DESTROY:
        KillTimer(w, 1);
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    WCHAR arg[MAX_PATH];
    if (!reserve(4096)) return 1;
    lines = mem(NULL, 1024 * sizeof(int));
    if (!lines) return 1;
    lines_cap = 1024;
    reindex();
    wnd = ak_window(L"ShzEditor", L"편집기", proc, 780, 560, WS_OVERLAPPEDWINDOW);
    if (!wnd) return 1;
    if (ak_argument(arg, MAX_PATH)) load(arg);
    set_title();
    InvalidateRect(wnd, NULL, FALSE);
    return ak_run();
}
