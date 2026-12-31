/* SPDX-License-Identifier: GPL-2.0-only
 * Games in the Media Center: the shared library (shzgames.h) as items, and the one game that is running. */
#include <windows.h>
#include "mc.h"

shzg_library mc_games;

static HANDLE running;
static DWORD running_pid;
static shzg_game current;                 /* a copy: a rescan may reorder the library while the game runs */
static ULONGLONG started, close_asked;

shzg_game *mc_game_of(const mc_item *it)
{
    return it->kind == MC_GAME && it->game >= 0 && it->game < mc_games.count ? &mc_games.game[it->game] : NULL;
}

static void fill_item(mc_item *it, int index)
{
    const shzg_game *g = &mc_games.game[index];
    it->game = index;
    it->tone = g->tone;
    it->favourite = g->r.favourite;
    it->used = g->r.last_used;
    it->playable = 1;
    it->icon = NULL;
    it->glyph = MC_G_GRID;
    if (g->builtin && g->icon_id) {
        static WCHAR ids[SHZG_MAX][24];
        int i;
        for (i = 0; g->icon_id[i] && i < 23; ++i) ids[index][i] = (WCHAR)g->icon_id[i];
        ids[index][i] = 0;
        it->icon = ids[index];
        if (!lstrcmpA(g->icon_id, "mines")) it->glyph = MC_G_MINE;
        else if (!lstrcmpA(g->icon_id, "snake")) it->glyph = MC_G_SNAKE;
        else if (!lstrcmpA(g->icon_id, "reversi")) it->glyph = MC_G_DISCS;
    }
}

void mc_games_add(void)
{
    int i;
    shzg_load(&mc_games);
    for (i = 0; i < mc_games.count; ++i) {
        mc_item *it = mc_library_add(MC_GAME, mc_games.game[i].r.title, mc_games.game[i].r.path, 0);
        if (it) fill_item(it, i);
    }
}

/* re-read history after a game or a change, keeping the items in place */
void mc_games_refresh(void)
{
    static shzg_library fresh;
    int i;
    shzg_load(&fresh);
    for (i = 0; i < mc_lib.count; ++i) {
        mc_item *it = &mc_lib.item[i];
        shzg_game *old = mc_game_of(it), *now;
        if (!old) continue;
        now = shzg_find(&fresh, old->r.path, old->r.args);
        if (now) *old = *now;
        it->favourite = old->r.favourite;
        it->used = old->r.last_used;
    }
}

int mc_game_running(void) { return running != NULL; }
const shzg_game *mc_game_current(void) { return running ? &current : NULL; }
DWORD mc_game_process_id(void) { return running ? running_pid : 0; }
HANDLE mc_game_process(void) { return running; }
ULONGLONG mc_game_seconds(void) { return running ? (GetTickCount64() - started) / 1000 : 0; }

int mc_game_start(int index)
{
    shzg_game *g = mc_game_of(&mc_lib.item[index]);
    HANDLE p;
    if (!g || running) return 0;
    p = shzg_launch(g);
    if (!p) return 0;
    running = p;
    running_pid = GetProcessId(p);
    current = *g;
    started = GetTickCount64();
    close_asked = 0;
    return 1;
}

typedef struct find { DWORD pid; HWND found; int close; } find;

static BOOL CALLBACK each_window(HWND w, LPARAM lp)
{
    find *f = (find *)lp;
    DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    if (pid != f->pid || !IsWindowVisible(w)) return TRUE;
    f->found = w;
    if (f->close) { PostMessageW(w, WM_CLOSE, 0, 0); return TRUE; }
    return FALSE;
}

HWND mc_game_window(void)
{
    find f = {running_pid, NULL, 0};
    if (running) EnumWindows(each_window, (LPARAM)&f);
    return f.found;
}

void mc_game_focus(void)
{
    HWND w = mc_game_window();
    if (!w) return;
    if (IsIconic(w)) ShowWindow(w, SW_RESTORE);
    SetForegroundWindow(w);
}

/* ask politely first; a game that has not gone after four seconds is ended */
void mc_game_quit(void)
{
    find f = {running_pid, NULL, 1};
    if (!running) return;
    EnumWindows(each_window, (LPARAM)&f);
    if (!f.found) { TerminateProcess(running, 0); return; }
    close_asked = GetTickCount64();
}

int mc_game_poll(void)
{
    ULONGLONG seconds;
    if (!running) return 0;
    if (close_asked && GetTickCount64() - close_asked > 4000) {
        TerminateProcess(running, 0);
        close_asked = 0;
    }
    if (WaitForSingleObject(running, 0) != WAIT_OBJECT_0) return 0;
    seconds = mc_game_seconds();
    CloseHandle(running);
    running = NULL;
    shzg_played(&current, seconds > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)seconds);
    mc_games_refresh();
    return 1;
}

void mc_game_abandon(void)
{
    if (running) CloseHandle(running);    /* the game goes on; its time is recorded up to now */
    else return;
    shzg_played(&current, (uint32_t)((GetTickCount64() - started) / 1000));
    running = NULL;
}
