/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 작업 관리자: running processes (Toolhelp snapshot) with threads and working set, memory and processor
 * figures, and ending a process after confirmation. Refused queries are shown as "-", never as zero. */
#include "appkit.h"
#include <tlhelp32.h>
#include <psapi.h>

#define MAX_PROCS 512
#define ROW 34
#define TOP 214
#define HIST 60

typedef struct proc_row {
    DWORD pid, ppid, threads;
    unsigned long long memory;
    int has_memory;
    WCHAR name[MAX_PATH];
} proc_row;

static proc_row rows[MAX_PROCS];
static int count, scroll, selected_pid = -1, sort_by = 1, list_failed;
static ak_canvas cv;
static ak_buttons bs;
static WCHAR notice[160];
static unsigned char mem_hist[HIST];
static int hist_n;

static int before(const proc_row *a, const proc_row *b)
{
    int i;
    if (sort_by == 1) return a->pid < b->pid;
    if (sort_by == 2) return a->memory > b->memory;
    if (sort_by == 3) return a->threads > b->threads;
    for (i = 0; a->name[i] && b->name[i]; ++i) {
        WCHAR x = a->name[i], y = b->name[i];
        if (x >= L'A' && x <= L'Z') x = (WCHAR)(x + 32);
        if (y >= L'A' && y <= L'Z') y = (WCHAR)(y + 32);
        if (x != y) return x < y;
    }
    return !a->name[i] && b->name[i];
}

static void refresh(void)
{
    PROCESSENTRY32W e;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    int n = 0, i, j;
    list_failed = snap == INVALID_HANDLE_VALUE;
    if (list_failed) { count = 0; return; }
    e.dwSize = sizeof e;
    if (Process32FirstW(snap, &e)) do {
        proc_row *r;
        HANDLE h;
        if (n == MAX_PROCS) break;
        r = &rows[n++];
        r->pid = e.th32ProcessID;
        r->ppid = e.th32ParentProcessID;
        r->threads = e.cntThreads;
        r->memory = 0;
        r->has_memory = 0;
        ak_copy(r->name, MAX_PATH, e.szExeFile);
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, r->pid);
        if (h) {
            PROCESS_MEMORY_COUNTERS m;
            if (GetProcessMemoryInfo(h, &m, sizeof m)) { r->memory = m.WorkingSetSize; r->has_memory = 1; }
            CloseHandle(h);
        }
    } while (Process32NextW(snap, &e));
    CloseHandle(snap);
    for (i = 1; i < n; ++i) {                              /* insertion sort: the list is short and mostly sorted */
        static proc_row t;
        t = rows[i];
        for (j = i; j > 0 && before(&t, &rows[j - 1]); --j) rows[j] = rows[j - 1];
        rows[j] = t;
    }
    count = n;
}

static int visible(void) { int v = (cv.h - TOP - 42) / ROW; return v < 1 ? 1 : v; }

static void clamp_scroll(void)
{
    if (scroll > count - visible()) scroll = count - visible();
    if (scroll < 0) scroll = 0;
}

static void end_selected(HWND w)
{
    int i;
    WCHAR q[MAX_PATH + 96];
    HANDLE h;
    for (i = 0; i < count && (int)rows[i].pid != selected_pid; ++i) {}
    if (i == count) { ak_copy(notice, 160, L"먼저 프로세스를 선택하세요."); return; }
    if (rows[i].pid == GetCurrentProcessId()) { PostMessageW(w, WM_CLOSE, 0, 0); return; }
    ak_copy(q, MAX_PATH + 96, rows[i].name);
    ak_cat(q, MAX_PATH + 96, L" 작업을 끝낼까요?\n저장하지 않은 내용은 사라집니다.");
    if (MessageBoxW(w, q, L"작업 관리자", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return;
    h = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)selected_pid);
    if (h && TerminateProcess(h, 1)) {
        ak_copy(notice, 160, L"작업을 끝냈습니다.");
        selected_pid = -1;
    } else {
        DWORD err = GetLastError();
        ak_copy(notice, 160, L"끝낼 수 없습니다 (오류 ");
        ak_cat_u(notice, 160, err, 1);
        ak_cat(notice, 160, L")");
    }
    if (h) CloseHandle(h);
}

static void sample(void)
{
    MEMORYSTATUSEX ms;
    int i;
    ms.dwLength = sizeof ms;
    if (!GlobalMemoryStatusEx(&ms)) return;
    if (hist_n == HIST) {
        for (i = 1; i < HIST; ++i) mem_hist[i - 1] = mem_hist[i];
        --hist_n;
    }
    mem_hist[hist_n++] = (unsigned char)(ms.dwMemoryLoad > 100 ? 100 : ms.dwMemoryLoad);
}

static void meter(int x, int w, int sym, uint32_t tint, const WCHAR *title, const WCHAR *value)
{
    ak_card(&cv, x, 66, w, 100, SHZ_RADIUS_CARD);
    ak_rect(&cv, x + 14, 78, 28, 28, 8, tint);
    ak_symbol(&cv, sym, x + 28.0f, 92.0f, 18, 0xFFFFFF);
    ak_text(&cv, x + 50, 80, w - 60, 24, title, 13, AK_MEDIUM, AK_MUTED, DT_LEFT | DT_END_ELLIPSIS);
    ak_text(&cv, x + 14, 116, w - 28, 34, value, 21, AK_SEMIBOLD, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
}

/* The last two minutes of memory load as a filled line. */
static void history(int x, int y, int w, int h)
{
    int i;
    if (hist_n < 2 || w < 20) return;
    ak_color(&cv, AK_ACCENT, 0.18f);
    plutovg_canvas_new_path(cv.vg);
    plutovg_canvas_move_to(cv.vg, (float)(x + w - (hist_n - 1) * w / (HIST - 1)), (float)(y + h));
    for (i = 0; i < hist_n; ++i)
        plutovg_canvas_line_to(cv.vg, (float)(x + w - (hist_n - 1 - i) * w / (HIST - 1)), y + h - mem_hist[i] * h / 100.0f);
    plutovg_canvas_line_to(cv.vg, (float)(x + w), (float)(y + h));
    plutovg_canvas_close_path(cv.vg);
    plutovg_canvas_fill(cv.vg);
    for (i = 1; i < hist_n; ++i)
        ak_line(&cv, (float)(x + w - (hist_n - i) * w / (HIST - 1)), y + h - mem_hist[i - 1] * h / 100.0f,
                (float)(x + w - (hist_n - 1 - i) * w / (HIST - 1)), y + h - mem_hist[i] * h / 100.0f, 2.0f, AK_ACCENT);
}

static void column(int x, int w, int id, int key, const WCHAR *label, UINT align)
{
    int on = sort_by == key, hot = bs.hot == id;
    ak_hotspot(&bs, x, TOP - 30, w, 26, id);
    if (hot) ak_rect(&cv, x, TOP - 30, w, 26, 6, AK_HOVERBG);
    ak_text(&cv, x + 8, TOP - 30, w - 16, 26, label, 12, on ? AK_BOLD : AK_SEMIBOLD, on ? AK_ACCENT_D : AK_MUTED, align);
}

static void paint(void)
{
    MEMORYSTATUSEX ms;
    SYSTEM_INFO si;
    WCHAR t[96];
    int w = cv.w, mem_w = (w - 56) / 2, other = (w - 56 - mem_w) / 2, i, y, name_w = w - 32 - 330;
    unsigned long long up = GetTickCount64() / 1000;
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_toolbar(&cv, 52);
    ak_text(&cv, 18, 0, 200, 52, L"작업 관리자", 17, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_tool(&cv, &bs, w - 250, 10, 116, 32, 1011, AK_SYM_REFRESH, L"새로 고침", AK_NORMAL);
    ak_tool(&cv, &bs, w - 126, 10, 114, 32, 1010, AK_SYM_CLOSE, L"작업 끝내기", selected_pid >= 0 ? AK_DESTRUCTIVE : AK_NORMAL);

    ms.dwLength = sizeof ms;
    t[0] = 0;
    if (GlobalMemoryStatusEx(&ms)) {
        ak_cat_size(t, 96, ms.ullTotalPhys - ms.ullAvailPhys);
        ak_cat(t, 96, L" / ");
        ak_cat_size(t, 96, ms.ullTotalPhys);
    } else ak_copy(t, 96, L"-");
    meter(16, mem_w, AK_SYM_MEMORY, 0x2F7FF5, L"메모리 사용", t);
    history(16 + mem_w - 140, 76, 128, 36);
    GetSystemInfo(&si);
    t[0] = 0;
    ak_cat_u(t, 96, si.dwNumberOfProcessors, 1);
    ak_cat(t, 96, L"개");
    meter(28 + mem_w, other, AK_SYM_CPU, 0x8B5CF6, L"논리 프로세서", t);
    t[0] = 0;
    ak_cat_u(t, 96, up / 3600, 1);
    ak_cat(t, 96, L":");
    ak_cat_u(t, 96, up / 60 % 60, 2);
    ak_cat(t, 96, L":");
    ak_cat_u(t, 96, up % 60, 2);
    meter(40 + mem_w + other, w - (40 + mem_w + other) - 16, AK_SYM_CLOCK, 0x14A87A, L"가동 시간", t);

    ak_card(&cv, 16, TOP - 36, w - 32, cv.h - TOP + 36 - 36, SHZ_RADIUS_CARD);
    column(22, name_w - 6, 1004, 4, L"이름", DT_LEFT);
    column(16 + name_w, 80, 1001, 1, L"PID", DT_RIGHT);
    column(16 + name_w + 90, 80, 1003, 3, L"스레드", DT_RIGHT);
    column(16 + name_w + 180, 130, 1002, 2, L"메모리", DT_RIGHT);
    ak_rect(&cv, 17, TOP - 2, w - 34, 1, 0, AK_LINE);
    if (list_failed) ak_text(&cv, 30, TOP, w - 60, ROW, L"프로세스 목록을 가져올 수 없습니다.", 14, 0, AK_DANGER, DT_LEFT);
    clamp_scroll();
    for (i = scroll, y = TOP; i < count && i < scroll + visible(); ++i, y += ROW) {
        const proc_row *r = &rows[i];
        int sel = (int)r->pid == selected_pid;
        if (sel) ak_rect(&cv, 22, y + 1, w - 44, ROW - 2, SHZ_RADIUS_CONTROL, AK_HOVER);
        else if (i & 1) ak_rect(&cv, 22, y + 1, w - 44, ROW - 2, SHZ_RADIUS_CONTROL, ak_dark ? 0x303036u : 0xF7F8FBu);
        ak_app_icon(&cv, "app", 30, y + 6, 22);
        ak_text(&cv, 60, y, name_w - 54, ROW, r->name, 13, AK_MEDIUM, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
        t[0] = 0; ak_cat_u(t, 96, r->pid, 1);
        ak_text(&cv, 16 + name_w, y, 72, ROW, t, 13, 0, AK_MUTED, DT_RIGHT);
        t[0] = 0; ak_cat_u(t, 96, r->threads, 1);
        ak_text(&cv, 16 + name_w + 90, y, 72, ROW, t, 13, 0, AK_MUTED, DT_RIGHT);
        t[0] = 0;
        if (r->has_memory) ak_cat_size(t, 96, r->memory); else ak_copy(t, 96, L"-");
        ak_text(&cv, 16 + name_w + 180, y, 122, ROW, t, 13, 0, AK_TEXT, DT_RIGHT);
    }
    ak_scrollbar(&cv, w - 24, TOP + 2, visible() * ROW - 4, count, visible(), scroll);
    t[0] = 0;
    ak_cat(t, 96, L"프로세스 ");
    ak_cat_u(t, 96, (unsigned)count, 1);
    ak_cat(t, 96, L"개");
    ak_text(&cv, 20, cv.h - 30, 140, 24, t, 12, 0, AK_MUTED, DT_LEFT);
    ak_text(&cv, 170, cv.h - 30, w - 190, 24, notice, 12, 0, AK_MUTED, DT_RIGHT | DT_END_ELLIPSIS);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id, i, y;
    switch (m) {
    case WM_CREATE: refresh(); sample(); SetTimer(w, 1, 2000, NULL); return 0;
    case WM_TIMER: refresh(); sample(); InvalidateRect(w, NULL, FALSE); return 0;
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
        clamp_scroll();
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK:
        y = (short)HIWORD(lp);
        if (y >= TOP && y < TOP + visible() * ROW) {
            i = scroll + (y - TOP) / ROW;
            if (i < count) { selected_pid = (int)rows[i].pid; notice[0] = 0; InvalidateRect(w, NULL, FALSE); }
            return 0;
        }
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        return 0;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONUP:
        id = ak_mouse(&bs, w, m, lp);
        if (id >= 1001 && id <= 1004) { sort_by = id - 1000; scroll = 0; refresh(); }
        if (id == 1010) { end_selected(w); refresh(); }
        if (id == 1011) refresh();
        if (id) InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_KEYDOWN:
        for (i = 0; i < count && (int)rows[i].pid != selected_pid; ++i) {}
        if (i == count) i = -1;
        if (wp == VK_DOWN && i + 1 < count) ++i;
        else if (wp == VK_UP && i > 0) --i;
        else if (wp == VK_DELETE) { end_selected(w); refresh(); InvalidateRect(w, NULL, FALSE); return 0; }
        else if (wp == VK_F5) { refresh(); InvalidateRect(w, NULL, FALSE); return 0; }
        else return 0;
        selected_pid = (int)rows[i].pid;
        if (i < scroll) scroll = i;
        if (i >= scroll + visible()) scroll = i - visible() + 1;
        InvalidateRect(w, NULL, FALSE);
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
    if (!ak_window(L"ShzTaskMgr", L"작업 관리자", proc, 760, 580, WS_OVERLAPPEDWINDOW)) return 1;
    return ak_run();
}
