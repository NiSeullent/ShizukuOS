/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 시스템 정보: processor (CPUID), memory, drives, display, and the versions of the bundled libraries, each read
 * from the running system. The list can be copied to the clipboard for a bug report. */
#include "appkit.h"
#include <cpuid.h>
#include <zlib.h>
#include <png.h>
#include <webp/decode.h>
#include <ft2build.h>
#include FT_FREETYPE_H
#include <utf8proc.h>
#include <expat.h>
#include <cJSON.h>

#define MAX_ROWS 64
#define ROW 30
#define TOP 52

static struct { int heading; WCHAR key[48], value[200]; } rows[MAX_ROWS];
static int count, scroll;
static ak_canvas cv;
static ak_buttons bs;
static WCHAR notice[64];

static void add(int heading, const WCHAR *key, const WCHAR *value)
{
    if (count == MAX_ROWS) return;
    rows[count].heading = heading;
    ak_copy(rows[count].key, 48, key);
    ak_copy(rows[count].value, 200, value);
    ++count;
}

static void add_ascii(const WCHAR *key, const char *value)
{
    WCHAR t[200];
    if (!value || !MultiByteToWideChar(CP_UTF8, 0, value, -1, t, 200)) ak_copy(t, 200, L"-");
    add(0, key, t);
}

static void cpu(void)
{
    unsigned a, b, c, d, i;
    char brand[49] = "", vendor[13] = "";
    SYSTEM_INFO si;
    WCHAR t[200] = L"";
    add(1, L"프로세서", L"");
    if (__get_cpuid(0, &a, &b, &c, &d)) {
        CopyMemory(vendor, &b, 4); CopyMemory(vendor + 4, &d, 4); CopyMemory(vendor + 8, &c, 4);
    }
    if (__get_cpuid(0x80000000u, &a, &b, &c, &d) && a >= 0x80000004u)
        for (i = 0; i < 3; ++i) {
            unsigned r[4];
            __get_cpuid(0x80000002u + i, &r[0], &r[1], &r[2], &r[3]);
            CopyMemory(brand + i * 16, r, 16);
        }
    add_ascii(L"이름", brand[0] ? brand : "-");
    add_ascii(L"제조사", vendor);
    GetSystemInfo(&si);
    ak_cat_u(t, 200, si.dwNumberOfProcessors, 1);
    add(0, L"논리 프로세서", t);
    t[0] = 0;
    if (__get_cpuid(1, &a, &b, &c, &d)) {
        if (d & (1u << 26)) ak_cat(t, 200, L"SSE2 ");
        if (c & (1u << 20)) ak_cat(t, 200, L"SSE4.2 ");
        if (c & (1u << 28)) ak_cat(t, 200, L"AVX ");
        if (c & (1u << 25)) ak_cat(t, 200, L"AES ");
        if (c & (1u << 31)) ak_cat(t, 200, L"· 가상 머신에서 실행 중");
    }
    add(0, L"기능", t[0] ? t : L"-");
}

static void memory_and_drives(void)
{
    MEMORYSTATUSEX ms;
    DWORD mask = GetLogicalDrives();
    WCHAR t[200];
    int i;
    add(1, L"메모리와 저장소", L"");
    ms.dwLength = sizeof ms;
    t[0] = 0;
    if (GlobalMemoryStatusEx(&ms)) {
        ak_cat_size(t, 200, ms.ullTotalPhys);
        ak_cat(t, 200, L" (사용 가능 ");
        ak_cat_size(t, 200, ms.ullAvailPhys);
        ak_cat(t, 200, L")");
    } else ak_copy(t, 200, L"-");
    add(0, L"실제 메모리", t);
    for (i = 0; i < 26; ++i) {
        WCHAR root[4] = {(WCHAR)(L'A' + i), L':', L'\\', 0}, name[16] = L"드라이브 ?";
        ULARGE_INTEGER avail, total, free_bytes;
        if (!(mask & (1u << i))) continue;
        name[5] = (WCHAR)(L'A' + i);
        name[6] = L':';
        name[7] = 0;
        t[0] = 0;
        if (GetDiskFreeSpaceExW(root, &avail, &total, &free_bytes)) {
            ak_cat_size(t, 200, total.QuadPart);
            ak_cat(t, 200, L" 중 ");
            ak_cat_size(t, 200, avail.QuadPart);
            ak_cat(t, 200, L" 남음");
        } else ak_copy(t, 200, L"-");
        add(0, name, t);
    }
}

static void display_and_system(void)
{
    WCHAR t[200] = L"";
    DWORD n = 200;
    HDC dc = GetDC(NULL);
    add(1, L"화면과 시스템", L"");
    ak_cat_u(t, 200, (unsigned)GetSystemMetrics(SM_CXSCREEN), 1);
    ak_cat(t, 200, L" × ");
    ak_cat_u(t, 200, (unsigned)GetSystemMetrics(SM_CYSCREEN), 1);
    if (dc) {
        ak_cat(t, 200, L", ");
        ak_cat_u(t, 200, (unsigned)GetDeviceCaps(dc, BITSPIXEL), 1);
        ak_cat(t, 200, L"비트");
        ReleaseDC(NULL, dc);
    }
    add(0, L"해상도", t);
    if (!GetComputerNameW(t, &n)) ak_copy(t, 200, L"-");
    add(0, L"컴퓨터 이름", t);
    n = GetEnvironmentVariableW(L"PROCESSOR_ARCHITECTURE", t, 200);
    add(0, L"아키텍처", n && n < 200 ? t : L"-");
}

static void libraries(void)
{
    FT_Library ft;
    char v[64] = "-";
    WCHAR t[64] = L"";
    int major = 0, minor = 0, patch = 0, webp = WebPGetDecoderVersion();
    add(1, L"내장 라이브러리", L"");
    add_ascii(L"zlib", zlibVersion());
    add_ascii(L"libpng", png_get_libpng_ver(NULL));
    ak_cat_u(t, 64, (unsigned)(webp >> 16), 1); ak_cat(t, 64, L".");
    ak_cat_u(t, 64, (unsigned)((webp >> 8) & 255), 1); ak_cat(t, 64, L".");
    ak_cat_u(t, 64, (unsigned)(webp & 255), 1);
    add(0, L"libwebp", t);
    if (!FT_Init_FreeType(&ft)) {
        FT_Library_Version(ft, &major, &minor, &patch);
        FT_Done_FreeType(ft);
        t[0] = 0;
        ak_cat_u(t, 64, (unsigned)major, 1); ak_cat(t, 64, L"."); ak_cat_u(t, 64, (unsigned)minor, 1);
        ak_cat(t, 64, L"."); ak_cat_u(t, 64, (unsigned)patch, 1);
        add(0, L"FreeType", t);
    } else add_ascii(L"FreeType", v);
    add_ascii(L"utf8proc", utf8proc_version());
    add_ascii(L"expat", XML_ExpatVersion());
    add_ascii(L"cJSON", cJSON_Version());
}

static void collect(void)
{
    count = 0;
    cpu();
    memory_and_drives();
    display_and_system();
    libraries();
}

static void copy_all(HWND w)
{
    size_t cap = MAX_ROWS * 260, n = 0;
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, cap * sizeof(WCHAR));
    WCHAR *t;
    int i;
    if (!h) return;
    t = GlobalLock(h);
    if (!t) { GlobalFree(h); return; }
    t[0] = 0;
    for (i = 0; i < count; ++i) {
        ak_cat(t, (int)cap, rows[i].key);
        if (!rows[i].heading) { ak_cat(t, (int)cap, L": "); ak_cat(t, (int)cap, rows[i].value); }
        ak_cat(t, (int)cap, L"\r\n");
    }
    n = (size_t)ak_len(t);
    GlobalUnlock(h);
    if (n && OpenClipboard(w)) {
        EmptyClipboard();
        if (SetClipboardData(CF_UNICODETEXT, h)) { h = NULL; ak_copy(notice, 64, L"클립보드에 복사했습니다"); }
        CloseClipboard();
    }
    if (h) GlobalFree(h);
}

/* The page scrolls by rows; its height is the header plus one card per section. */
#define HERO 112
static int content_height(void)
{
    int i, h = HERO;
    for (i = 0; i < count; ++i) h += rows[i].heading ? 46 : ROW;
    return h + 20;
}
static int visible(void) { int v = (cv.h - TOP) / ROW; return v < 1 ? 1 : v; }
static int max_scroll(void) { int m = (content_height() - (cv.h - TOP) + ROW - 1) / ROW; return m < 0 ? 0 : m; }

static void paint(void)
{
    int i, j, y, w = cv.w, x = 20, cw = w - 40;
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    y = TOP - scroll * ROW;
    ak_app_icon(&cv, "shizukuos", x + 4, y + 18, 76);
    ak_text(&cv, x + 96, y + 30, cw - 96, 34, L"ShizukuOS", 27, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_text(&cv, x + 96, y + 64, cw - 96, 22, notice[0] ? notice : L"이 컴퓨터의 하드웨어와 시스템", 13, 0,
            notice[0] ? AK_OK : AK_MUTED, DT_LEFT | DT_END_ELLIPSIS);
    y += HERO;
    for (i = 0; i < count; i = j) {
        int n;
        for (j = i + 1; j < count && !rows[j].heading; ++j) {}
        n = j - i - 1;
        ak_text(&cv, x + 4, y + 8, cw, 28, rows[i].key, 13, AK_BOLD, AK_MUTED, DT_LEFT);
        y += 40;
        if (y + n * ROW > 0 && y < cv.h) ak_card(&cv, x, y, cw, n * ROW + 6, SHZ_RADIUS_CARD);
        for (int k = i + 1; k < j; ++k) {
            int ry = y + 3 + (k - i - 1) * ROW;
            if (ry + ROW < TOP || ry > cv.h) continue;
            ak_text(&cv, x + 18, ry, 150, ROW, rows[k].key, 13, 0, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
            ak_text(&cv, x + 170, ry, cw - 188, ROW, rows[k].value, 13, 0, AK_MUTED, DT_RIGHT | DT_END_ELLIPSIS);
            if (k + 1 < j) ak_rect(&cv, x + 18, ry + ROW - 1, cw - 36, 1, 0, AK_LINE);
        }
        y += n * ROW + 6;
    }
    ak_toolbar(&cv, TOP);
    ak_text(&cv, 20, 0, 200, TOP, L"시스템 정보", 17, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_tool(&cv, &bs, w - 246, 10, 116, 32, 1, AK_SYM_REFRESH, L"새로 고침", AK_NORMAL);
    ak_tool(&cv, &bs, w - 122, 10, 110, 32, 2, AK_SYM_COPY, L"모두 복사", AK_NORMAL);
    ak_scrollbar(&cv, w - 10, TOP + 4, cv.h - TOP - 8, max_scroll() + visible(), visible(), scroll);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id;
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: InvalidateRect(w, NULL, FALSE); return 0;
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
        scroll -= (short)HIWORD(wp) / 40;
        if (scroll > max_scroll()) scroll = max_scroll();
        if (scroll < 0) scroll = 0;
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_LBUTTONDBLCLK:
        id = ak_mouse(&bs, w, m == WM_LBUTTONDBLCLK ? WM_LBUTTONDOWN : m, lp);
        if (id == 1) { collect(); ak_copy(notice, 64, L""); }
        if (id == 2) copy_all(w);
        if (id) InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_DESTROY:
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    collect();
    if (!ak_window(L"ShzSysInfo", L"시스템 정보", proc, 620, 660, WS_OVERLAPPEDWINDOW)) return 1;
    return ak_run();
}
