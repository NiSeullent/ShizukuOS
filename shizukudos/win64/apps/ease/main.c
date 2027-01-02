/* SPDX-License-Identifier: GPL-2.0-only
 * 손쉬운 사용: the magnifier, colour filters, night light, sticky keys, key repeat and mouse settings. The choices are
 * the user's (%APPDATA%\ShizukuOS\ease.cfg); the desktop applies them again at every sign-in.
 *   EASE.EXE            the settings window
 *   EASE.EXE /apply     apply the saved choices (sign-in)
 *   EASE.EXE /zoom-in /zoom-out /zoom-off /filter    the Win+= , Win+-, Win+Esc and Win+Ctrl+C keys */
#include "../../appkit/appkit.h"

typedef struct { float transform[5][5]; } MAGCOLOR;
__declspec(dllimport) BOOL __stdcall MagSetFullscreenTransform(float level, int x, int y);
__declspec(dllimport) BOOL __stdcall MagSetFullscreenColorEffect(MAGCOLOR *effect);
#define FOLLOW (-2147483647 - 1)

enum { ZOOM, FILTER, NIGHT, STICKY, DELAY, SPEED, MOUSE, SWAP, FILTER_LAST, SETTINGS };
static const char *const KEYS[SETTINGS] = { "zoom", "filter", "night", "sticky", "delay", "speed", "mouse", "swap", "filter_last" };
static const int DEFAULTS[SETTINGS] = { 100, 0, 0, 0, 1, 31, 10, 0, 1 };
static int cfg[SETTINGS];

/* The rows of the window: a setting, its caption and up to four choices. */
static const struct row {
    int key, n, value[4];
    const WCHAR *caption, *label[4];
} ROWS[] = {
    { ZOOM, 4, { 100, 150, 200, 300 }, L"돋보기", { L"끄기", L"150%", L"200%", L"300%" } },
    { FILTER, 4, { 0, 1, 2, 3 }, L"색 필터", { L"없음", L"색 반전", L"회색조", L"고대비" } },
    { NIGHT, 3, { 0, 1, 2 }, L"야간 조명", { L"끄기", L"약하게", L"강하게" } },
    { STICKY, 2, { 0, 1 }, L"고정 키", { L"끄기", L"켜기" } },
    { DELAY, 4, { 0, 1, 2, 3 }, L"키 반복 지연", { L"0.25초", L"0.5초", L"0.75초", L"1초" } },
    { SPEED, 3, { 10, 23, 31 }, L"키 반복 속도", { L"느리게", L"보통", L"빠르게" } },
    { MOUSE, 4, { 5, 10, 15, 20 }, L"포인터 속도", { L"느리게", L"보통", L"빠르게", L"아주 빠르게" } },
    { SWAP, 2, { 0, 1 }, L"주 마우스 단추", { L"왼쪽", L"오른쪽" } },
};
#define NROWS ((int)(sizeof ROWS / sizeof ROWS[0]))

static ak_canvas cv;
static ak_buttons bs;
static const WCHAR *message = L"";

/* ---------------------------------------------------------------- the saved choices */
static int cfg_path(WCHAR *path, int make)
{
    const DWORD n = GetEnvironmentVariableW(L"APPDATA", path, MAX_PATH - 32);
    if (!n || n >= MAX_PATH - 32) return 0;
    lstrcatW(path, L"\\ShizukuOS");
    if (make) CreateDirectoryW(path, NULL);
    lstrcatW(path, L"\\ease.cfg");
    return 1;
}

static void load(void)
{
    WCHAR path[MAX_PATH];
    char text[512], *s;
    DWORD got = 0;
    HANDLE f;
    int i;
    for (i = 0; i < SETTINGS; ++i) cfg[i] = DEFAULTS[i];
    if (!cfg_path(path, 0)) return;
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    if (!ReadFile(f, text, sizeof text - 1, &got, NULL)) got = 0;
    CloseHandle(f);
    text[got] = 0;
    for (s = text; *s;) {
        for (i = 0; i < SETTINGS; ++i) {
            const int len = lstrlenA(KEYS[i]);
            const char *v = s + len + 1;
            int k = 0, number = 0;
            while (k < len && s[k] == KEYS[i][k]) ++k;
            if (k != len || s[len] != '=') continue;
            while (*v >= '0' && *v <= '9' && number < 1000) number = number * 10 + (*v++ - '0');
            cfg[i] = number;
        }
        while (*s && *s != '\n') ++s;
        if (*s) ++s;
    }
}

static void save(void)
{
    WCHAR path[MAX_PATH];
    char text[512];
    int i, n = 0;
    DWORD put;
    HANDLE f;
    if (!cfg_path(path, 1)) return;
    for (i = 0; i < SETTINGS; ++i) n += wsprintfA(text + n, "%s=%d\n", KEYS[i], cfg[i]);
    f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, text, (DWORD)n, &put, NULL)) message = L"설정을 저장하지 못했습니다.";
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
}

/* ---------------------------------------------------------------- applying */
static int apply_screen(void)
{
    MAGCOLOR m;
    int out, in;
    const float green = cfg[NIGHT] == 2 ? 0.78f : cfg[NIGHT] == 1 ? 0.90f : 1.0f;
    const float blue = cfg[NIGHT] == 2 ? 0.52f : cfg[NIGHT] == 1 ? 0.75f : 1.0f;
    const float warm[3] = { 1.0f, green, blue };
    static const float luma[3] = { 0.299f, 0.587f, 0.114f };
    ZeroMemory(&m, sizeof m);
    /* The API's matrix multiplies a row vector: transform[in][out], offsets in the fifth row. */
    for (out = 0; out < 3; ++out) {
        for (in = 0; in < 3; ++in) {
            float c = cfg[FILTER] == 2 ? luma[in] : in != out ? 0.0f : cfg[FILTER] == 1 ? -1.0f : cfg[FILTER] == 3 ? 1.6f : 1.0f;
            m.transform[in][out] = c * warm[out];
        }
        m.transform[4][out] = cfg[FILTER] == 1 ? warm[out] : cfg[FILTER] == 3 ? -0.3f * warm[out] : 0.0f;
    }
    m.transform[3][3] = m.transform[4][4] = 1.0f;
    return MagSetFullscreenColorEffect(&m) &&
           MagSetFullscreenTransform(cfg[ZOOM] < 100 || cfg[ZOOM] > 1600 ? 1.0f : cfg[ZOOM] / 100.0f, FOLLOW, FOLLOW);
}

static int apply_all(void)
{
    STICKYKEYS k = { sizeof k, (DWORD)(cfg[STICKY] ? SKF_STICKYKEYSON : 0) };
    int ok = apply_screen();
    ok &= SystemParametersInfoW(SPI_SETSTICKYKEYS, sizeof k, &k, 0) != 0;
    ok &= SystemParametersInfoW(SPI_SETKEYBOARDDELAY, (UINT)cfg[DELAY], NULL, 0) != 0;
    ok &= SystemParametersInfoW(SPI_SETKEYBOARDSPEED, (UINT)cfg[SPEED], NULL, 0) != 0;
    ok &= SystemParametersInfoW(SPI_SETMOUSESPEED, 0, (void *)(INT_PTR)cfg[MOUSE], 0) != 0;
    ok &= SystemParametersInfoW(SPI_SETMOUSEBUTTONSWAP, cfg[SWAP] != 0, NULL, 0) != 0;
    return ok;
}

/* ---------------------------------------------------------------- the window */
static void paint(void)
{
    int i, j;
    ak_clear(&cv, AK_BG);
    ak_text(&cv, 28, 14, 500, 32, L"손쉬운 사용", 20, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
    for (i = 0; i < NROWS; ++i) {
        const struct row *r = &ROWS[i];
        const int y = 58 + i * 48;
        int ids[4];
        for (j = 0; j < r->n; ++j) ids[j] = 100 + i * 10 + j;
        ak_text(&cv, 28, y, 140, 34, r->caption, 14, AK_MEDIUM, AK_TEXT, DT_LEFT);
        for (j = 0; j < r->n && r->value[j] != cfg[r->key]; ++j) {}
        ak_segmented(&cv, &bs, 176, y, 396, 34, r->n, ids, r->label, j < r->n ? ids[j] : 0);
    }
    ak_text(&cv, 28, 58 + NROWS * 48, 544, 22, L"돋보기: Win + = 확대, Win + − 축소, Win + Esc 끄기", 12, AK_REGULAR,
            AK_MUTED, DT_LEFT);
    ak_text(&cv, 28, 80 + NROWS * 48, 544, 22, L"색 필터: Win + Ctrl + C 켜고 끄기", 12, AK_REGULAR, AK_MUTED, DT_LEFT);
    ak_text(&cv, 28, 102 + NROWS * 48, 544, 22, message, 12, AK_MEDIUM, AK_DANGER, DT_LEFT);
}

static void choose(HWND w, int id)
{
    const int i = (id - 100) / 10, j = (id - 100) % 10;
    if (i < 0 || i >= NROWS || j >= ROWS[i].n) return;
    load();                                              /* keep what the shortcut keys changed meanwhile */
    cfg[ROWS[i].key] = ROWS[i].value[j];
    if (ROWS[i].key == FILTER && cfg[FILTER]) cfg[FILTER_LAST] = cfg[FILTER];
    message = apply_all() ? L"" : L"설정을 적용하지 못했습니다.";
    save();
    InvalidateRect(w, NULL, FALSE);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id;
    switch (m) {
    case WM_CREATE: SetTimer(w, 1, 1000, NULL); return 0;
    case WM_TIMER: {                                     /* the shortcut keys change the choices behind the window */
        int before[SETTINGS], i;
        for (i = 0; i < SETTINGS; ++i) before[i] = cfg[i];
        load();
        for (i = 0; i < SETTINGS; ++i)
            if (cfg[i] != before[i]) InvalidateRect(w, NULL, FALSE);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) {
            ak_buttons_reset(&bs);
            paint();
            ak_present(&cv, dc);
        }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_ACTIVATE:
        load();
        InvalidateRect(w, NULL, FALSE);
        return DefWindowProcW(w, m, wp, lp);
    case WM_LBUTTONDOWN: case WM_MOUSEMOVE: case WM_MOUSELEAVE:
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_LBUTTONUP:
        if ((id = ak_mouse(&bs, w, m, lp)) != 0) choose(w, id);
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) DestroyWindow(w);
        else if ((id = ak_key(&bs, w, wp)) != 0) choose(w, id);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    static const int levels[] = { 100, 150, 200, 300, 400 };
    WCHAR arg[16];
    int i;
    load();
    if (!ak_argument(arg, 16)) {
        if (!ak_window(L"ShzEase", L"손쉬운 사용", proc, 600, 58 + NROWS * 48 + 128, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU))
            return 1;
        return ak_run();
    }
    if (!lstrcmpiW(arg, L"/apply")) return apply_all() ? 0 : 1;
    if (!lstrcmpiW(arg, L"/zoom-in") || !lstrcmpiW(arg, L"/zoom-out")) {
        const int in = !lstrcmpiW(arg, L"/zoom-in");
        int at = 0;
        for (i = 0; i < 5; ++i)
            if (levels[i] <= cfg[ZOOM]) at = i;
        at += in ? 1 : -1;
        cfg[ZOOM] = levels[at < 0 ? 0 : at > 4 ? 4 : at];
    } else if (!lstrcmpiW(arg, L"/zoom-off")) cfg[ZOOM] = 100;
    else if (!lstrcmpiW(arg, L"/filter")) cfg[FILTER] = cfg[FILTER] ? 0 : cfg[FILTER_LAST] == 2 || cfg[FILTER_LAST] == 3 ? cfg[FILTER_LAST] : 1;
    else return 2;
    if (!apply_screen()) return 1;
    save();
    return 0;
}
