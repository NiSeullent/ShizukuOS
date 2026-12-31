/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS Media Center: the window, input and actions. Keyboard, mouse and game controllers (XInput, any of the four
 * users, plugged in at any time). It covers the whole screen while it is the active window and steps aside for the
 * programs it starts; a controller only acts on it while it is in front. */
#include <windows.h>
#include <xinput.h>
#include "ui.h"
#include "padnav.h"
#include "shzcrt.h"

mc_ui U;
static HWND wnd;
static ak_canvas canvas;
static HANDLE child;
static UINT timer_ms;
static POINT last_mouse = {-1, -1};
static DWORD (WINAPI *pad_get)(DWORD, XINPUT_STATE *);
static mcp_nav pad_nav[XUSER_MAX_COUNT];
static UINT pad_timer_ms;

#define TIMER_FRAME 1
#define TIMER_PAD 2
#define TIMER_SHOT 3
#define PAD_POLL_MS 30u                    /* with a controller plugged in */
#define PAD_LOOK_MS 1000u                  /* looking for one */

static void redraw(void) { InvalidateRect(wnd, NULL, FALSE); }

static void toast(const WCHAR *message)
{
    ak_copy(U.toast, 160, message);
    U.toast_until = GetTickCount() + 3200;
    redraw();
}

static void notice(const WCHAR *message)
{
    SYSTEMTIME t;
    int i;
    for (i = NOTICES - 1; i > 0; --i) {
        ak_copy(U.notice[i], 160, U.notice[i - 1]);
        U.notice_time[i] = U.notice_time[i - 1];
    }
    ak_copy(U.notice[0], 160, message);
    GetLocalTime(&t);
    U.notice_time[0] = (WORD)(t.wHour << 8 | t.wMinute);
    if (U.notices < NOTICES) ++U.notices;
    ++U.unread;
    toast(message);
}

/* ---------------------------------------------------------------- the views */

int mc_slots(void) { return U.count + (U.tab == TAB_GAME); }

int mc_current(void)
{
    return U.sel[U.tab] < U.count ? U.view[U.sel[U.tab]] : -1;
}

static int newer(int a, int b) { return mc_lib.item[a].used > mc_lib.item[b].used; }

static void home_add(int index)
{
    int i;
    if (U.count >= 40) return;
    for (i = 0; i < U.count; ++i)
        if (U.view[i] == index) return;
    U.view[U.count++] = index;
}

static void home_sorted(int favourites)
{
    static int pick[MC_MAX_ITEMS];
    int i, j, n = 0;
    for (i = 0; i < mc_lib.count; ++i)
        if (favourites ? mc_lib.item[i].favourite : mc_lib.item[i].used != 0) pick[n++] = i;
    for (i = 1; i < n; ++i) {
        int v = pick[i];
        for (j = i; j > 0 && newer(v, pick[j - 1]); --j) pick[j] = pick[j - 1];
        pick[j] = v;
    }
    for (i = 0; i < n && i < (favourites ? 24 : 12); ++i) home_add(pick[i]);
}

static void home_some(int kind, int most)
{
    int i, n = 0;
    for (i = 0; i < mc_lib.count && n < most; ++i)
        if (mc_lib.item[i].kind == kind) { home_add(i); ++n; }
}

static void build_view(void)
{
    static const int kind_of[TAB_COUNT] = {-1, MC_MUSIC, MC_PHOTO, MC_VIDEO, MC_GAME, MC_APP};
    int i;
    U.count = 0;
    if (U.tab == TAB_HOME) {
        home_sorted(1);
        home_sorted(0);
        home_some(MC_PHOTO, 4);
        home_some(MC_MUSIC, 4);
        home_some(MC_GAME, 4);
        home_some(MC_APP, 6);
    } else if (U.tab == TAB_GAME) {
        int j;
        for (i = 0; i < mc_lib.count; ++i) {
            if (mc_lib.item[i].kind != MC_GAME || (U.filter == GF_FAVOURITE && !mc_lib.item[i].favourite) ||
                (U.filter == GF_RECENT && !mc_lib.item[i].used))
                continue;
            for (j = U.count++; U.filter == GF_RECENT && j > 0 && newer(i, U.view[j - 1]); --j) U.view[j] = U.view[j - 1];
            U.view[j] = i;
        }
    } else
        for (i = 0; i < mc_lib.count; ++i)
            if (mc_lib.item[i].kind == kind_of[U.tab]) U.view[U.count++] = i;
    if (U.sel[U.tab] >= mc_slots()) U.sel[U.tab] = mc_slots() ? mc_slots() - 1 : 0;
    U.anim_from = U.sel[U.tab];
}

/* rebuild the shelf and stay on the same item if it is still there */
static void refresh_view(void)
{
    int item = mc_current(), i;
    build_view();
    for (i = 0; i < U.count; ++i)
        if (U.view[i] == item) U.sel[U.tab] = U.anim_from = i;
}

static void select_index(int index)
{
    if (!mc_slots()) return;
    if (index < 0) index = 0;
    if (index >= mc_slots()) index = mc_slots() - 1;
    if (index == U.sel[U.tab]) return;
    U.remove_armed = -1;
    U.anim_from = U.sel[U.tab];
    U.sel[U.tab] = index;
    U.anim_start = GetTickCount();
    redraw();
}

static void set_tab(int tab)
{
    U.tab = (tab + TAB_COUNT) % TAB_COUNT;
    U.top_row = 0;
    build_view();
    redraw();
}

static void rescan(void)
{
    WCHAR playing[MAX_PATH] = L"";
    int i;
    if (U.player_item >= 0) ak_copy(playing, MAX_PATH, mc_lib.item[U.player_item].path);
    mc_ui_drop_caches();
    U.remove_armed = -1;
    mc_library_scan();
    U.player_item = -1;
    U.photo_item = -1;
    if (U.overlay == OV_PHOTO) U.overlay = OV_NONE;
    for (i = 0; playing[0] && i < mc_lib.count; ++i)
        if (!lstrcmpiW(mc_lib.item[i].path, playing)) U.player_item = i;
    if (U.player_item < 0) {
        mc_player_stop();
        if (U.overlay == OV_PLAYER) U.overlay = OV_NONE;
    }
    build_view();
    redraw();
}

/* ---------------------------------------------------------------- actions */

static void set_front(int front)
{
    SetWindowPos(wnd, front ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

static void play(int index)
{
    U.player_item = index;
    U.osd_until = GetTickCount() + 3000;
    U.player_generation = mc_player_start(wnd, mc_lib.item[index].path);
    if (!U.player_generation) notice(mc_player_error()[0] ? mc_player_error() : L"재생을 시작할 수 없습니다");
    else mc_library_touch(index);
}

/* the next item of the same kind, wrapping; -1 when there is none */
static int neighbour(int index, int step)
{
    int i, n = mc_lib.count, at = index;
    if (index < 0 || !n) return -1;
    for (i = 0; i < n; ++i) {
        at = (at + step + n) % n;
        if (mc_lib.item[at].kind == mc_lib.item[index].kind) return at;
    }
    return -1;
}

static void launch(int index)
{
    const mc_item *it = &mc_lib.item[index];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR command[MAX_PATH + 4] = L"\"", message[160] = L"";
    ak_cat(command, MAX_PATH + 4, it->path);
    ak_cat(command, MAX_PATH + 4, L"\"");
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    set_front(0);
    if (!CreateProcessW(it->path, command, NULL, NULL, FALSE, 0, NULL, L"C:\\SHZ\\SYS64", &si, &pi)) {
        set_front(1);
        ak_copy(message, 160, it->title);
        ak_cat(message, 160, L"을(를) 실행할 수 없습니다 (오류 ");
        ak_cat_u(message, 160, GetLastError(), 1);
        ak_cat(message, 160, L")");
        notice(message);
        return;
    }
    CloseHandle(pi.hThread);
    if (child) CloseHandle(child);
    child = pi.hProcess;
    ak_copy(message, 160, it->title);
    ak_cat(message, 160, L" 여는 중");
    toast(message);
    mc_library_touch(index);
}

/* ---------------------------------------------------------------- games */

#define HK_MENU_WIN 1
#define HK_MENU_TAB 2

static void menu_keys(int on)
{
    if (on) {
        if (!RegisterHotKey(wnd, HK_MENU_WIN, MOD_WIN | MOD_NOREPEAT, 'G')) printf("MEDIACENTER HOTKEY Win+G taken\n");
        if (!RegisterHotKey(wnd, HK_MENU_TAB, MOD_SHIFT | MOD_NOREPEAT, VK_TAB)) printf("MEDIACENTER HOTKEY Shift+Tab taken\n");
    } else {
        UnregisterHotKey(wnd, HK_MENU_WIN);
        UnregisterHotKey(wnd, HK_MENU_TAB);
    }
}

static void play_game(int index)
{
    const mc_item *it = &mc_lib.item[index];
    const shzg_game *g = mc_game_of(it), *now = mc_game_current();
    WCHAR message[160] = L"";
    if (!g) return;
    if (now) {
        if (shzg_same(now->r.path, g->r.path) && shzg_same(now->r.args, g->r.args)) mc_game_focus();
        else {
            ak_copy(message, 160, now->r.title);
            ak_cat(message, 160, L" 실행 중입니다. 먼저 끝내 주세요");
            toast(message);
        }
        return;
    }
    if (mc_player_state() == MC_PLAY_PLAYING) mc_player_toggle();   /* the game has its own sound */
    set_front(0);
    if (!mc_game_start(index)) {
        DWORD error = GetLastError();
        set_front(1);
        ak_copy(message, 160, it->title);
        ak_cat(message, 160, L"을(를) 실행할 수 없습니다 (오류 ");
        ak_cat_u(message, 160, error, 1);
        ak_cat(message, 160, L")");
        notice(message);
        return;
    }
    menu_keys(1);
    ak_copy(message, 160, it->title);
    ak_cat(message, 160, L" 여는 중");
    toast(message);
    printf("MEDIACENTER GAME start\n");
}

void mc_screenshot(void)
{
    SetTimer(wnd, TIMER_SHOT, 300, NULL);      /* a few frames for the in-game menu to leave the screen */
}

/* The whole screen through the snipping tool: clipboard and Pictures\Screenshots, with its own "saved" note. */
static void take_screenshot(void)
{
    WCHAR command[] = L"SNIP.EXE /full";
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    KillTimer(wnd, TIMER_SHOT);
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(L"C:\\SHZ\\SYS64\\SNIP.EXE", command, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        toast(L"스크린샷을 찍을 수 없습니다");
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    printf("MEDIACENTER GAME screenshot\n");
}

static void game_ended(void)
{
    mc_overlay_close(0);
    menu_keys(0);
    if (IsIconic(wnd)) ShowWindow(wnd, SW_RESTORE);
    SetForegroundWindow(wnd);
    set_front(GetForegroundWindow() == wnd);
    build_view();
    redraw();
    printf("MEDIACENTER GAME end\n");
}

/* bring the item back under the selection after the library was read again */
static void select_path(const WCHAR *path)
{
    int i;
    for (i = 0; i < U.count; ++i)
        if (!lstrcmpiW(mc_lib.item[U.view[i]].path, path)) U.sel[U.tab] = U.anim_from = i;
}

/* a file dialog, with us out of the way while it is open */
static int pick(const WCHAR *title, const WCHAR *exts, WCHAR *path)
{
    int ok;
    set_front(0);
    path[0] = 0;
    ok = ak_pick_file(wnd, title, exts, 0, NULL, path, MAX_PATH);
    SetForegroundWindow(wnd);
    set_front(1);
    return ok;
}

static void add_game(void)
{
    WCHAR path[MAX_PATH];
    if (!pick(L"게임 프로그램 고르기", L";.exe;", path)) return;
    if (!shzg_add(path)) { toast(L"게임으로 추가할 수 없습니다"); return; }
    U.filter = GF_ALL;
    rescan();
    select_path(path);
    toast(L"게임을 추가했습니다");
}

static shzg_game *selected_game(void)
{
    int index = mc_current();
    return U.tab == TAB_GAME && index >= 0 ? mc_game_of(&mc_lib.item[index]) : NULL;
}

static void change_cover(void)
{
    shzg_game *g = selected_game();
    WCHAR path[MAX_PATH], game[MAX_PATH];
    if (!g) return;
    ak_copy(game, MAX_PATH, g->r.path);
    if (!pick(L"표지로 쓸 그림 고르기", AK_IMAGE_EXTS, path)) return;
    ak_copy(g->r.cover, SHZG_PATH, path);
    if (!shzg_save(g)) { toast(L"저장하지 못했습니다"); return; }
    rescan();
    select_path(game);
}

static void toggle_window_mode(void)
{
    shzg_game *g = selected_game();
    if (!g) return;
    g->r.windowed = !g->r.windowed;
    if (!shzg_save(g)) toast(L"저장하지 못했습니다");
    else toast(g->r.windowed ? L"다음부터 창으로 실행합니다" : L"다음부터 전체 화면으로 실행합니다");
}

static void remove_game(void)
{
    shzg_game *g = selected_game();
    if (!g) return;
    if (g->builtin) { toast(L"기본 게임은 목록에서 뺄 수 없습니다"); return; }
    if (U.remove_armed != mc_current()) {
        U.remove_armed = mc_current();
        toast(L"한 번 더 누르면 목록에서 뺍니다. 게임 파일은 지우지 않습니다");
        return;
    }
    if (!shzg_remove(g)) { toast(L"저장하지 못했습니다"); return; }
    rescan();
    toast(L"목록에서 뺐습니다");
}

static void set_filter(int filter)
{
    U.filter = filter;
    U.sel[TAB_GAME] = U.top_row = 0;
    U.remove_armed = -1;
    build_view();
    redraw();
}

static void open_item(int index)
{
    if (index < 0) return;
    switch (mc_lib.item[index].kind) {
    case MC_MUSIC:
        if (U.player_item != index || mc_player_state() == MC_PLAY_STOPPED) play(index);
        U.overlay = OV_PLAYER;
        break;
    case MC_PHOTO:
        U.photo_item = index;
        U.slideshow = 0;
        U.overlay = OV_PHOTO;
        mc_library_touch(index);
        break;
    case MC_VIDEO:
        play(index);
        if (U.player_generation) U.overlay = OV_PLAYER;
        break;
    case MC_GAME:
        play_game(index);
        break;
    default:
        launch(index);
        break;
    }
    redraw();
}

static void open_selected(void)
{
    if (U.tab == TAB_GAME && U.sel[U.tab] >= U.count) add_game();
    else open_item(mc_current());
}

static void toggle_favourite(void)
{
    int index = U.overlay == OV_PHOTO ? U.photo_item : mc_current();
    mc_item *it;
    if (index < 0) return;
    it = &mc_lib.item[index];
    it->favourite = !it->favourite;
    if (it->kind == MC_GAME) {
        shzg_game *g = mc_game_of(it);
        if (!g) return;
        g->r.favourite = it->favourite;
        shzg_save(g);
    } else
        mc_library_save();
    toast(it->favourite ? L"즐겨찾기에 추가했습니다" : L"즐겨찾기에서 뺐습니다");
}

static void open_guide(int row)
{
    if (U.overlay == OV_PHOTO) return;
    U.overlay = OV_GUIDE;
    U.guide_row = row;
    U.guide_confirm = 0;
    if (row == GR_NOTICES) U.unread = 0;
    redraw();
}

static void back(void)
{
    switch (U.overlay) {
    case OV_GUIDE:
        if (U.guide_confirm) U.guide_confirm = 0;
        else U.overlay = OV_NONE;
        break;
    case OV_PHOTO:
        U.overlay = OV_NONE;
        U.slideshow = 0;
        if (U.tab == TAB_HOME) refresh_view();
        break;
    case OV_PLAYER:
        U.overlay = OV_NONE;
        if (U.tab == TAB_HOME) refresh_view();
        break;
    default:
        if (U.tab != TAB_HOME) set_tab(TAB_HOME);
        else open_guide(GR_DESKTOP);              /* one more Enter leaves */
        break;
    }
    redraw();
}

static void change_volume(int delta)
{
    int muted = 0, v = mc_volume_get(&muted);
    if (v < 0) { toast(L"오디오 장치가 없습니다"); return; }
    if (!mc_volume_set(v + delta, delta ? 0 : !muted)) toast(L"음량을 바꿀 수 없습니다");
    redraw();
}

static void power(int restart)
{
    mc_library_save();
    mc_player_stop();
    if (!ExitWindowsEx(restart ? EWX_REBOOT : EWX_POWEROFF, 0))
        notice(restart ? L"다시 시작할 수 없습니다" : L"컴퓨터를 끌 수 없습니다");
}

static void guide_activate(void)
{
    switch (U.guide_row) {
    case GR_NOTICES:
        U.unread = 0;
        if (U.notices > 1) {                       /* cycle through the earlier ones */
            WCHAR first[160];
            WORD when = U.notice_time[0];
            int i;
            ak_copy(first, 160, U.notice[0]);
            for (i = 0; i + 1 < U.notices; ++i) {
                ak_copy(U.notice[i], 160, U.notice[i + 1]);
                U.notice_time[i] = U.notice_time[i + 1];
            }
            ak_copy(U.notice[U.notices - 1], 160, first);
            U.notice_time[U.notices - 1] = when;
        }
        break;
    case GR_VOLUME: change_volume(0); break;
    case GR_OUTPUT: toast(mc_audio_device() ? L"이 PC의 출력 장치는 하나입니다" : L"오디오 장치가 없습니다"); break;
    case GR_PLAYING:
        if (mc_player_state() != MC_PLAY_STOPPED) mc_player_toggle();
        else set_tab(TAB_MUSIC), U.overlay = OV_NONE;
        break;
    case GR_DESKTOP: DestroyWindow(wnd); return;
    case GR_RESTART:
    case GR_SHUTDOWN:
        if (!U.guide_confirm) U.guide_confirm = 1;
        else { U.guide_confirm = 0; power(U.guide_row == GR_RESTART); }
        break;
    }
    redraw();
}

static void photo_step(int step)
{
    int next = neighbour(U.photo_item, step);
    if (next >= 0) U.photo_item = next;
    U.slide_due = GetTickCount() + 5000;
    redraw();
}

static void track_step(int step)
{
    int next = neighbour(U.player_item, step);
    if (next >= 0) play(next);
    redraw();
}

/* ---------------------------------------------------------------- input */

static void key(WPARAM k)
{
    int cols;
    if (k == VK_VOLUME_UP || k == VK_OEM_PLUS || k == VK_ADD) { change_volume(5); return; }
    if (k == VK_VOLUME_DOWN || k == VK_OEM_MINUS || k == VK_SUBTRACT) { change_volume(-5); return; }
    if (k == 'M' || k == VK_VOLUME_MUTE) { change_volume(0); return; }
    if (U.overlay == OV_GUIDE) {
        switch (k) {
        case VK_UP: U.guide_row = (U.guide_row + GR_COUNT - 1) % GR_COUNT; U.guide_confirm = 0; break;
        case VK_DOWN: case VK_TAB: U.guide_row = (U.guide_row + 1) % GR_COUNT; U.guide_confirm = 0; break;
        case VK_LEFT:
            if (U.guide_row == GR_VOLUME) change_volume(-5);
            else if (U.guide_row == GR_PLAYING) mc_player_seek(-10);
            break;
        case VK_RIGHT:
            if (U.guide_row == GR_VOLUME) change_volume(5);
            else if (U.guide_row == GR_PLAYING) mc_player_seek(10);
            break;
        case VK_RETURN: case VK_SPACE: guide_activate(); return;
        case VK_ESCAPE: case VK_BACK: case 'G': case VK_HOME: back(); return;
        default: return;
        }
        redraw();
        return;
    }
    if (U.overlay == OV_PHOTO) {
        switch (k) {
        case VK_LEFT: case VK_UP: case VK_PRIOR: photo_step(-1); break;
        case VK_RIGHT: case VK_DOWN: case VK_NEXT: photo_step(1); break;
        case VK_SPACE: case VK_RETURN: U.slideshow = !U.slideshow; U.slide_due = GetTickCount() + 5000; redraw(); break;
        case 'F': toggle_favourite(); break;
        case VK_ESCAPE: case VK_BACK: back(); break;
        }
        return;
    }
    if (U.overlay == OV_PLAYER) {
        U.osd_until = GetTickCount() + 3000;
        if (mc_player_is_video() && (k == 'S' || k == 'A')) {
            toast(k == 'S' ? mc_player_next_subtitle() : mc_player_next_audio());
            redraw();
            return;
        }
        switch (k) {
        case VK_SPACE: case VK_RETURN:
            if (mc_player_state() == MC_PLAY_STOPPED) { if (U.player_item >= 0) play(U.player_item); }
            else mc_player_toggle();
            redraw();
            break;
        case VK_LEFT: mc_player_seek(-10); break;
        case VK_RIGHT: mc_player_seek(10); break;
        case VK_PRIOR: case VK_UP: track_step(-1); break;
        case VK_NEXT: case VK_DOWN: track_step(1); break;
        case 'G': case VK_HOME: open_guide(GR_VOLUME); break;
        case VK_ESCAPE: case VK_BACK: back(); break;
        }
        return;
    }
    cols = U.tab == TAB_HOME || U.tab == TAB_GAME ? 1 : mc_columns();
    switch (k) {
    case VK_LEFT: select_index(U.sel[U.tab] - 1); break;
    case VK_RIGHT: select_index(U.sel[U.tab] + 1); break;
    case VK_UP: if (U.tab != TAB_HOME && U.tab != TAB_GAME) select_index(U.sel[U.tab] - cols); break;
    case VK_DOWN: if (U.tab != TAB_HOME && U.tab != TAB_GAME) select_index(U.sel[U.tab] + cols); break;
    case 'Q': case VK_PRIOR: set_tab(U.tab - 1); break;
    case 'E': case VK_NEXT: set_tab(U.tab + 1); break;
    case VK_TAB: set_tab(U.tab + (GetKeyState(VK_SHIFT) < 0 ? -1 : 1)); break;
    case VK_RETURN: case VK_SPACE: open_selected(); break;
    case 'F':
        toggle_favourite();
        if (U.tab == TAB_HOME || (U.tab == TAB_GAME && U.filter == GF_FAVOURITE)) { refresh_view(); redraw(); }
        break;
    case 'A': case VK_INSERT: if (U.tab == TAB_GAME) add_game(); break;
    case 'V': toggle_window_mode(); break;
    case 'C': change_cover(); break;
    case VK_DELETE: remove_game(); break;
    case '1': case '2': case '3': if (U.tab == TAB_GAME) set_filter((int)k - '1'); break;
    case 'G': case VK_HOME: case VK_APPS: open_guide(GR_VOLUME); break;
    case 'P': if (mc_player_state() != MC_PLAY_STOPPED) { mc_player_toggle(); redraw(); } break;
    case VK_F5: rescan(); toast(L"목록을 새로 읽었습니다"); break;
    case VK_ESCAPE: case VK_BACK: back(); break;
    }
}

static const mc_hit *hit_at(int x, int y)
{
    POINT p = {x, y};
    int i;
    for (i = U.hits - 1; i >= 0; --i)
        if (PtInRect(&U.hit[i].r, p)) return &U.hit[i];
    return NULL;
}

static void click(int x, int y)
{
    const mc_hit *h = hit_at(x, y);
    int width;
    if (!h) return;
    width = h->r.right - h->r.left;
    switch (h->action) {
    case ACT_TAB: U.overlay = OV_NONE; set_tab(h->arg); break;
    case ACT_CARD:
        if (h->arg == U.sel[U.tab]) open_selected();
        else select_index(h->arg);
        break;
    case ACT_FILTER: set_filter(h->arg); break;
    case ACT_WINDOWED: toggle_window_mode(); redraw(); break;
    case ACT_COVER: change_cover(); break;
    case ACT_REMOVE: remove_game(); redraw(); break;
    case ACT_GUIDE_ROW:
        if (U.guide_row != h->arg) U.guide_confirm = 0;
        U.guide_row = h->arg;
        guide_activate();
        break;
    case ACT_VOLUME_BAR: {
        int v = (x - (h->r.left + S(6))) * 100 / (width - S(12) > 0 ? width - S(12) : 1);
        U.guide_row = GR_VOLUME;
        if (!mc_volume_set(v, 0)) toast(L"음량을 바꿀 수 없습니다");
        redraw();
        break;
    }
    case ACT_SEEK_BAR: {
        unsigned pos, len;
        mc_player_times(&pos, &len);
        mc_player_seek((int)((int64_t)(x - h->r.left) * len / width / 1000) - (int)(pos / 1000));
        break;
    }
    case ACT_OPEN: open_selected(); break;
    case ACT_FAV: toggle_favourite(); if (U.tab == TAB_HOME && U.overlay == OV_NONE) refresh_view(); redraw(); break;
    case ACT_GUIDE: open_guide(h->arg); break;
    case ACT_BACK: back(); break;
    case ACT_PREV: track_step(-1); break;
    case ACT_NEXT: track_step(1); break;
    case ACT_PLAY: key(VK_SPACE); break;
    case ACT_NOWPLAYING: U.overlay = OV_PLAYER; redraw(); break;
    }
}

/* ---------------------------------------------------------------- game controller */

static void set_pad_hints(int on)
{
    if (U.pad == on) return;
    U.pad = on;
    redraw();
}

/* One press, in the terms of the keys the screens already answer to. */
static void pad_press(uint32_t press)
{
    const int media = U.overlay == OV_PLAYER || U.overlay == OV_PHOTO;
    switch (press) {
    case MCP_UP: key(VK_UP); break;
    case MCP_DOWN: key(VK_DOWN); break;
    case MCP_LEFT: key(VK_LEFT); break;
    case MCP_RIGHT: key(VK_RIGHT); break;
    case MCP_A: key(VK_RETURN); break;
    case MCP_B: key(VK_ESCAPE); break;
    case MCP_X:                                        /* play / pause, the slide show over a picture, game filter */
        if (media) key(VK_SPACE);
        else if (U.overlay == OV_NONE && U.tab == TAB_GAME) { set_filter((U.filter + 1) % 3); redraw(); }
        else if (U.overlay == OV_NONE) key('P');
        break;
    case MCP_Y: key('F'); break;
    case MCP_LB: if (U.overlay != OV_GUIDE) key(VK_PRIOR); break;      /* tab, track or picture */
    case MCP_RB: if (U.overlay != OV_GUIDE) key(VK_NEXT); break;
    case MCP_LT: change_volume(-5); break;
    case MCP_RT: change_volume(5); break;
    case MCP_START:
    case MCP_GUIDE:
        if (U.overlay == OV_GUIDE) { U.guide_confirm = 0; back(); }
        else if (U.overlay == OV_PHOTO) key(VK_SPACE);
        else open_guide(GR_VOLUME);
        break;
    case MCP_BACK:                                     /* to what is playing; from there, or without it, back */
        if (U.overlay == OV_NONE && U.player_item >= 0 && mc_player_state() != MC_PLAY_STOPPED) {
            U.overlay = OV_PLAYER;
            redraw();
        } else if (U.overlay != OV_NONE) {
            U.guide_confirm = 0;
            back();
        } else if (U.tab != TAB_HOME)
            set_tab(TAB_HOME);
        break;
    }
}

/* One press while the in-game menu is up. A, B and Guide may hand the screen back to the game, which reads the same
 * controller: they act when let go (pad_poll), so the game does not get the press too. */
static uint32_t menu_pending;
static DWORD menu_pending_user;

static void pad_menu(uint32_t press)
{
    switch (press) {
    case MCP_UP: mc_overlay_key(VK_UP, 1); break;
    case MCP_DOWN: mc_overlay_key(VK_DOWN, 1); break;
    case MCP_LEFT: mc_overlay_key(VK_LEFT, 1); break;
    case MCP_RIGHT: mc_overlay_key(VK_RIGHT, 1); break;
    case MCP_A:
    case MCP_B:
    case MCP_GUIDE: menu_pending = press; break;
    case MCP_X: mc_overlay_key('M', 1); break;
    case MCP_LT: mc_overlay_key(VK_OEM_MINUS, 1); break;
    case MCP_RT: mc_overlay_key(VK_OEM_PLUS, 1); break;
    }
}

/* A game is in front: the controller is the game's. Ours are only the guide button, or Back and Start together. */
static int pad_in_game(void)
{
    return mc_game_running() && GetForegroundWindow() != wnd;
}

static void pad_released(void)
{
    const uint32_t press = menu_pending;
    menu_pending = 0;
    if (mc_overlay_visible()) mc_overlay_key(press == MCP_A ? VK_RETURN : VK_ESCAPE, 1);
}

static void pad_route(uint32_t press, uint32_t held)
{
    const uint32_t chord = MCP_BACK | MCP_START;
    if (mc_overlay_visible()) pad_menu(press);
    else if (pad_in_game()) {
        if (press == MCP_GUIDE || ((press & chord) && (held & chord) == chord)) mc_overlay_open(1);
    } else
        pad_press(press);
}

static void set_pad_timer(UINT ms)
{
    if (pad_timer_ms == ms) return;
    pad_timer_ms = ms;
    SetTimer(wnd, TIMER_PAD, ms, NULL);
}

static void pad_poll(void)
{
    const int active = mc_overlay_visible() || pad_in_game() || (GetForegroundWindow() == wnd && !IsIconic(wnd));
    int any = 0, gone = 0, came = 0;
    DWORD user;
    for (user = 0; user < XUSER_MAX_COUNT; ++user) {
        XINPUT_STATE state;
        mcp_pad p;
        const int was = pad_nav[user].present;
        uint32_t press, bit;
        if (pad_get(user, &state) != ERROR_SUCCESS) {
            if (menu_pending_user == user) menu_pending = 0;
            mcp_step(&pad_nav[user], NULL, active, GetTickCount());
            gone |= was;
            continue;
        }
        any = 1;
        came |= !was;
        p.buttons = state.Gamepad.wButtons;
        p.left_trigger = state.Gamepad.bLeftTrigger;
        p.right_trigger = state.Gamepad.bRightTrigger;
        p.lx = state.Gamepad.sThumbLX;
        p.ly = state.Gamepad.sThumbLY;
        press = mcp_step(&pad_nav[user], &p, active, GetTickCount());
        if (menu_pending && menu_pending_user == user && !(pad_nav[user].held & menu_pending)) pad_released();
        if (press && !pad_in_game() && !mc_overlay_visible()) set_pad_hints(1);
        /* one at a time: the first may change the screen the next one lands on */
        for (bit = MCP_UP; bit <= MCP_GUIDE; bit <<= 1)
            if (press & bit) {
                menu_pending_user = user;
                pad_route(bit, pad_nav[user].held);
            }
        if (!IsWindow(wnd)) return;                   /* "back to the desktop" was one of them */
    }
    if (came) { toast(L"게임 컨트롤러가 연결되었습니다"); set_pad_hints(1); }
    else if (gone) toast(L"게임 컨트롤러의 연결이 끊어졌습니다");
    if (!any) set_pad_hints(0);
    set_pad_timer(any ? PAD_POLL_MS : PAD_LOOK_MS);
}

/* Ordinal 100 is XInputGetState with the guide button; without XInput there is simply no controller. */
static void pad_start(void)
{
    HMODULE xinput = LoadLibraryW(L"xinput1_4.dll");
    if (!xinput) return;
    pad_get = (DWORD (WINAPI *)(DWORD, XINPUT_STATE *))(void *)GetProcAddress(xinput, (LPCSTR)100);
    if (!pad_get) pad_get = (DWORD (WINAPI *)(DWORD, XINPUT_STATE *))(void *)GetProcAddress(xinput, "XInputGetState");
    if (pad_get) pad_poll();
}

/* ---------------------------------------------------------------- time */

static void set_timer(UINT ms)
{
    if (timer_ms == ms) return;
    timer_ms = ms;
    SetTimer(wnd, TIMER_FRAME, ms, NULL);
}

static void tick(void)
{
    static DWORD last_slow;
    DWORD now = GetTickCount();
    int i, busy = 0;
    if (child && WaitForSingleObject(child, 0) == WAIT_OBJECT_0) {
        CloseHandle(child);
        child = NULL;
        if (IsIconic(wnd)) ShowWindow(wnd, SW_RESTORE);
        SetForegroundWindow(wnd);
        set_front(GetForegroundWindow() == wnd);
        redraw();
    }
    if (mc_game_poll()) game_ended();
    /* the menu bar and dock re-raise themselves when the window list changes; stay over them while in front */
    /* but not over a game started here (in a window, or a program that is only maximized), a file picker, or the
     * snipping tool's "saved" note */
    if (GetForegroundWindow() == wnd && IsWindowEnabled(wnd) && !mc_game_running() && !FindWindowW(L"ShzSnipNote", NULL))
        set_front(1);
    if (U.overlay == OV_PHOTO && U.slideshow && (LONG)(now - U.slide_due) >= 0) photo_step(1);
    if (mc_painting_needs_frames()) { redraw(); set_timer(15); return; }
    /* idle: decode one cover, nearest to the selection first */
    for (i = 0; i < 24 && i < 2 * U.count + 2 && !busy; ++i) {   /* both sides of the selection, to the ends */
        /* the selection can sit on the "add a game" card, one past the items */
        int at = U.sel[U.tab] + ((i & 1) ? (i + 1) / 2 : -(i / 2));
        if (at >= 0 && at < U.count && mc_library_load_cover(U.view[at])) busy = 1;
    }
    if (busy) { redraw(); set_timer(15); return; }
    if (mc_player_state() == MC_PLAY_PLAYING) set_timer(250);
    else set_timer(400);
    if (now - last_slow >= (mc_player_state() == MC_PLAY_PLAYING ? 500u : 5000u) ||
        (U.toast[0] && (LONG)(now - U.toast_until) >= 0)) {
        if (U.toast[0] && (LONG)(now - U.toast_until) >= 0) U.toast[0] = 0;
        last_slow = now;
        if (!IsIconic(wnd)) redraw();
    }
}

static void track_done(int generation, int completed)
{
    int next;
    if (generation != U.player_generation) return;
    mc_player_stop();
    if (!completed) {
        WCHAR message[160] = L"재생 실패: ";
        ak_cat(message, 160, mc_player_error());
        notice(message);
        return;
    }
    if (mc_lib.item[U.player_item].kind == MC_VIDEO) {   /* a film ends: back to the list */
        if (U.overlay == OV_PLAYER) U.overlay = OV_NONE;
    } else {
        next = neighbour(U.player_item, 1);
        if (next > U.player_item) play(next);            /* stop after the last track instead of looping */
    }
    redraw();
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&canvas, rc.right, rc.bottom)) {
            int sx = rc.right * 100 / 1100, sy = rc.bottom * 100 / 720;
            U.w = rc.right;
            U.h = rc.bottom;
            U.scale = sx < sy ? sx : sy;
            if (U.scale < 50) U.scale = 50;
            mc_paint(&canvas);
            GdiFlush();
            ak_present(&canvas, dc);
        }
        EndPaint(w, &ps);
        if (mc_painting_needs_frames()) set_timer(15);
        return 0;
    }
    case WM_KEYDOWN: set_pad_hints(0); key(wp); return 0;
    case WM_MOUSEMOVE: {
        POINT p = {(short)LOWORD(lp), (short)HIWORD(lp)};
        if (U.overlay == OV_PLAYER && mc_player_is_video()) {
            static POINT last;
            if (p.x != last.x || p.y != last.y) {
                last = p;
                U.osd_until = GetTickCount() + 3000;
                redraw();
            }
        }
        const mc_hit *h;
        if (p.x == last_mouse.x && p.y == last_mouse.y) return 0;
        if (last_mouse.x >= 0) set_pad_hints(0);
        last_mouse = p;
        h = hit_at(p.x, p.y);
        if (!h) return 0;
        if (h->action == ACT_GUIDE_ROW && h->arg != U.guide_row) {
            U.guide_row = h->arg;
            U.guide_confirm = 0;
            redraw();
        } else if (h->action == ACT_CARD && U.tab != TAB_HOME && U.tab != TAB_GAME)
            select_index(h->arg);                    /* the shelf moves under the pointer, so only the grid follows it */
        return 0;
    }
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK: click((short)LOWORD(lp), (short)HIWORD(lp)); return 0;
    case WM_RBUTTONDOWN: {
        const mc_hit *h = hit_at((short)LOWORD(lp), (short)HIWORD(lp));
        if (U.overlay == OV_NONE && h && h->action == ACT_CARD) {
            select_index(h->arg);
            toggle_favourite();
            if (U.tab == TAB_HOME) refresh_view();
        } else
            back();
        redraw();
        return 0;
    }
    case WM_MOUSEWHEEL: {
        int step = (short)HIWORD(wp) > 0 ? -1 : 1;
        if (U.overlay == OV_GUIDE && U.guide_row == GR_VOLUME) change_volume(-step * 5);
        else if (U.overlay == OV_PHOTO) photo_step(step);
        else if (U.overlay == OV_NONE)
            select_index(U.sel[U.tab] + step * (U.tab == TAB_HOME || U.tab == TAB_GAME ? 1 : mc_columns()));
        return 0;
    }
    case WM_TIMER:
        if (wp == TIMER_PAD) pad_poll();
        else if (wp == TIMER_SHOT) take_screenshot();
        else tick();
        return 0;
    case WM_HOTKEY:
        if (mc_overlay_visible()) mc_overlay_close(1);
        else mc_overlay_open(0);
        return 0;
    case WM_ACTIVATE:
        set_front(LOWORD(wp) != WA_INACTIVE);
        redraw();
        break;
    case MC_WM_TRACK_DONE: track_done((int)wp, (int)lp); return 0;
    case MC_WM_MEDIA:
        if (mc_player_event(wp, lp) && !IsIconic(w)) redraw();
        return 0;
    case WM_DESTROY:
        mc_overlay_close(0);
        menu_keys(0);
        mc_game_abandon();
        mc_library_save();
        mc_player_stop();
        if (child) CloseHandle(child);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    WNDCLASSEXW wc;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HANDLE once = CreateMutexW(NULL, FALSE, L"Local\\ShizukuMediaCenter");
    if (once && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND other = FindWindowW(L"ShzMediaCenter", NULL);
        if (other) { ShowWindow(other, SW_RESTORE); SetForegroundWindow(other); }
        return 0;
    }
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"ShzMediaCenter";
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassExW(&wc)) return 1;
    U.player_item = U.photo_item = U.remove_armed = -1;
    U.w = sw;
    U.h = sh;
    U.scale = 100;
    mc_library_scan();
    build_view();
    wnd = CreateWindowExW(0, wc.lpszClassName, L"미디어 센터", WS_POPUP, 0, 0, sw, sh, NULL, NULL, wc.hInstance, NULL);
    if (!wnd) return 1;
    ShowWindow(wnd, SW_SHOW);
    set_front(1);
    SetForegroundWindow(wnd);
    SetFocus(wnd);
    UpdateWindow(wnd);
    set_timer(15);
    pad_start();
    printf("MEDIACENTER READY items=%d w=%d h=%d\n", mc_lib.count, sw, sh);
    return ak_run();
}
