/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 작업 관리자: running processes (Toolhelp snapshot) with threads and working set, memory and processor
 * figures, and ending a process after confirmation. Refused queries are shown as "-", never as zero. */
#include "appkit.h"
#include <tlhelp32.h>
#include <psapi.h>

#define MAX_PROCS 512
#define ROW 28
#define TOP 150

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

static int visible(void) { int v = (cv.h - TOP - 62) / ROW; return v < 1 ? 1 : v; }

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

static void meter(int x, int w, const WCHAR *title, const WCHAR *value, unsigned percent, int show_bar)
{
    ak_rect(&cv, x, 12, w, 88, 10, AK_SURFACE);
    ak_text(&cv, x + 14, 18, w - 28, 22, title, 13, 0, AK_MUTED, DT_LEFT);
    ak_text(&cv, x + 14, 40, w - 28, 30, value, 20, 1, AK_TEXT, DT_LEFT);
    if (show_bar) {
        ak_rect(&cv, x + 14, 78, w - 28, 8, 4, AK_LINE);
        ak_rect(&cv, x + 14, 78, (int)((w - 28) * percent / 100), 8, 4, percent >= 90 ? AK_DANGER : AK_ACCENT);
    }
}

static void paint(void)
{
    MEMORYSTATUSEX ms;
    SYSTEM_INFO si;
    WCHAR t[96];
    int w = cv.w, third = (w - 48) / 3, i, y, name_w = w - 24 - 380;
    unsigned long long up = GetTickCount64() / 1000;
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ms.dwLength = sizeof ms;
    if (GlobalMemoryStatusEx(&ms)) {
        t[0] = 0;
        ak_cat_size(t, 96, ms.ullTotalPhys - ms.ullAvailPhys);
        ak_cat(t, 96, L" / ");
        ak_cat_size(t, 96, ms.ullTotalPhys);
        meter(12, third + 40, L"메모리 사용", t, ms.dwMemoryLoad > 100 ? 100 : ms.dwMemoryLoad, 1);
    } else meter(12, third + 40, L"메모리 사용", L"-", 0, 0);
    GetSystemInfo(&si);
    t[0] = 0;
    ak_cat_u(t, 96, si.dwNumberOfProcessors, 1);
    ak_cat(t, 96, L"개 · 프로세스 ");
    ak_cat_u(t, 96, (unsigned)count, 1);
    meter(12 + third + 52, third - 20, L"논리 프로세서", t, 0, 0);
    t[0] = 0;
    ak_cat_u(t, 96, up / 3600, 1);
    ak_cat(t, 96, L":");
    ak_cat_u(t, 96, up / 60 % 60, 2);
    ak_cat(t, 96, L":");
    ak_cat_u(t, 96, up % 60, 2);
    meter(12 + 2 * third + 44, w - (12 + 2 * third + 44) - 12, L"가동 시간", t, 0, 0);

    ak_rect(&cv, 12, 110, w - 24, cv.h - 110 - 56, 10, AK_SURFACE);
    ak_button_add(&cv, &bs, 20, 116, name_w - 8, 28, 1004, L"이름", sort_by == 4 ? 3 : 0, 13);
    ak_button_add(&cv, &bs, 12 + name_w, 116, 90, 28, 1001, L"PID", sort_by == 1 ? 3 : 0, 13);
    ak_button_add(&cv, &bs, 106 + name_w, 116, 96, 28, 1003, L"스레드", sort_by == 3 ? 3 : 0, 13);
    ak_button_add(&cv, &bs, 206 + name_w, 116, 162, 28, 1002, L"메모리", sort_by == 2 ? 3 : 0, 13);
    if (list_failed) ak_text(&cv, 24, TOP, w - 48, ROW, L"프로세스 목록을 가져올 수 없습니다.", 14, 0, AK_DANGER, DT_LEFT);
    clamp_scroll();
    for (i = scroll, y = TOP; i < count && i < scroll + visible(); ++i, y += ROW) {
        const proc_row *r = &rows[i];
        if ((int)r->pid == selected_pid) ak_rect(&cv, 16, y, w - 32, ROW, 5, AK_HOVER);
        ak_text(&cv, 28, y, name_w - 24, ROW, r->name, 14, 0, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
        t[0] = 0; ak_cat_u(t, 96, r->pid, 1);
        ak_text(&cv, 12 + name_w, y, 90, ROW, t, 14, 0, AK_MUTED, DT_CENTER);
        t[0] = 0; ak_cat_u(t, 96, r->threads, 1);
        ak_text(&cv, 106 + name_w, y, 96, ROW, t, 14, 0, AK_MUTED, DT_CENTER);
        t[0] = 0;
        if (r->has_memory) ak_cat_size(t, 96, r->memory); else ak_copy(t, 96, L"-");
        ak_text(&cv, 206 + name_w, y, 150, ROW, t, 14, 0, AK_TEXT, DT_RIGHT);
    }
    ak_text(&cv, 16, cv.h - 46, w - 180, 34, notice, 13, 0, AK_MUTED, DT_LEFT);
    ak_button_add(&cv, &bs, w - 152, cv.h - 46, 140, 34, 1010, L"작업 끝내기", selected_pid >= 0 ? 4 : 0, 14);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id, i, y;
    switch (m) {
    case WM_CREATE: refresh(); SetTimer(w, 1, 2000, NULL); return 0;
    case WM_TIMER: refresh(); InvalidateRect(w, NULL, FALSE); return 0;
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
    case WM_MOUSEMOVE: case WM_LBUTTONUP:
        id = ak_mouse(&bs, w, m, lp);
        if (id >= 1001 && id <= 1004) { sort_by = id - 1000; scroll = 0; refresh(); }
        if (id == 1010) { end_selected(w); refresh(); }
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
    if (!ak_window(L"ShzTaskMgr", L"작업 관리자", proc, 720, 540, WS_OVERLAPPEDWINDOW)) return 1;
    return ak_run();
}
