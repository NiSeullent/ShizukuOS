/* SPDX-License-Identifier: GPL-2.0-only
 * The game library shared by every game front end (Media Center, and any game hub app): one list of games, one place
 * for favourites and play time, one way to start a game. Header only; needs windows.h.
 *
 *   What is listed   the built-in games that are installed (the four system games, and Popion's when POPION.EXE is
 *                    there), programs found in a Games folder (%USERPROFILE%\Games,
 *                    C:\Games and <drive>:\Games, one level of subfolders), and programs the user added by hand.
 *   Where state is   %USERPROFILE%\Games.lst (format: shzgames_format.h). Every change re-reads the file under a named
 *                    mutex, so two front ends do not undo each other.
 *   Full screen      shzg_launch sets SHZ_GAME_FULLSCREEN=1 for the child. Programs built on appkit (ak_window) scale
 *                    themselves to the screen; other programs are only asked to start maximized.
 *
 * A game is identified by (path, args).
 *
 * API: shzg_load (list) · shzg_save (favourite, title, cover, window mode) · shzg_add / shzg_remove ·
 * shzg_launch · shzg_played (after the launched process ends) · shzg_record_play (a program that times its own play).
 *
 * Usage: static shzg_library lib; shzg_load(&lib); HANDLE p = shzg_launch(&lib.game[i]); ... when p is signalled,
 * shzg_played(&lib.game[i], seconds). */
#ifndef SHZGAMES_H
#define SHZGAMES_H
#include <windows.h>
#include "shzgames_format.h"

#define SHZG_MAX 200
#define SHZG_FULLSCREEN_ENV L"SHZ_GAME_FULLSCREEN"

typedef struct shzg_game {
    shzg_record r;
    const char *icon_id;               /* desktop icon (C:\SHZ\ICONS) of a built-in game, else NULL */
    uint32_t tone;                     /* base colour for generated art */
    int builtin;
    int self_timed;                    /* the program records its own play time: a launcher must not add it again */
} shzg_game;

typedef struct shzg_library { shzg_game game[SHZG_MAX]; int count; } shzg_library;

static inline int shzg_len(const WCHAR *s) { int n = 0; while (s[n]) ++n; return n; }

static inline void shzg_copy(WCHAR *d, int cap, const WCHAR *s)
{
    int i = 0;
    for (; s && s[i] && i + 1 < cap; ++i) d[i] = s[i];
    d[i] = 0;
}

static inline int shzg_join(WCHAR *out, int cap, const WCHAR *dir, const WCHAR *name)
{
    int n = shzg_len(dir);
    if (n + shzg_len(name) + 2 > cap) return 0;
    shzg_copy(out, cap, dir);
    if (n && out[n - 1] != L'\\') out[n++] = L'\\';
    shzg_copy(out + n, cap - n, name);
    return 1;
}

static inline int shzg_same(const WCHAR *a, const WCHAR *b)
{
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

/* file name without directory and extension */
static inline void shzg_stem(WCHAR *out, int cap, const WCHAR *path)
{
    int i, from = 0, dot = -1, n = 0;
    for (i = 0; path[i]; ++i) {
        if (path[i] == L'\\') { from = i + 1; dot = -1; }
        if (path[i] == L'.') dot = i;
    }
    if (dot <= from) dot = i;
    for (i = from; i < dot && n + 1 < cap; ++i) out[n++] = path[i];
    out[n] = 0;
}

static inline int shzg_is(const shzg_record *r, const WCHAR *path, const WCHAR *args)
{
    return shzg_same(r->path, path) && shzg_same(r->args, args ? args : L"");
}

static inline shzg_game *shzg_find(shzg_library *lib, const WCHAR *path, const WCHAR *args)
{
    int i;
    for (i = 0; i < lib->count; ++i)
        if (shzg_is(&lib->game[i].r, path, args)) return &lib->game[i];
    return NULL;
}

static inline shzg_game *shzg_append(shzg_library *lib, const WCHAR *path, const WCHAR *args, const WCHAR *title)
{
    static const uint32_t tones[] = {0x2563EB, 0x7C3AED, 0xDB2777, 0xEA580C, 0x0D9488, 0x4F46E5, 0x0891B2, 0xBE123C};
    shzg_game *g;
    uint32_t h = 2166136261u;
    int i;
    if (lib->count >= SHZG_MAX || shzg_len(path) >= SHZG_PATH || (args && shzg_len(args) >= SHZG_ARGS) ||
        shzg_find(lib, path, args))
        return NULL;
    g = &lib->game[lib->count++];
    ZeroMemory(g, sizeof *g);
    shzg_copy(g->r.path, SHZG_PATH, path);
    shzg_copy(g->r.args, SHZG_ARGS, args);
    shzg_copy(g->r.title, SHZG_TITLE, title);
    for (i = 0; title[i]; ++i) h = (h ^ title[i]) * 16777619u;
    g->tone = tones[h % (sizeof tones / sizeof tones[0])];
    return g;
}

static inline void shzg_add_builtin(shzg_library *lib, const WCHAR *exe, const WCHAR *args, const WCHAR *title,
                                    const char *icon, uint32_t tone, int self_timed)
{
    WCHAR path[SHZG_PATH];
    shzg_game *g;
    shzg_join(path, SHZG_PATH, L"C:\\SHZ\\SYS64", exe);
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) return;
    g = shzg_append(lib, path, args, title);
    if (!g) return;
    g->builtin = 1;
    g->icon_id = icon;
    g->tone = tone;
    g->self_timed = self_timed;
}

static inline void shzg_add_builtins(shzg_library *lib)
{
    shzg_add_builtin(lib, L"GAMES.EXE", NULL, L"지뢰 찾기", "mines", 0x2563EB, 0);
    shzg_add_builtin(lib, L"SNAKE.EXE", NULL, L"뱀 게임", "snake", 0x15803D, 0);
    shzg_add_builtin(lib, L"REVERSI.EXE", NULL, L"리버시", "reversi", 0x0F766E, 0);
    shzg_add_builtin(lib, L"SUDOKU.EXE", NULL, L"스도쿠", "sudoku", 0xB45309, 0);
    shzg_add_builtin(lib, L"POPION.EXE", L"--play prism", L"프리즘 브레이커", "popion", 0x7C3AED, 1);
    shzg_add_builtin(lib, L"POPION.EXE", L"--play star", L"별무리 수비대", "popion", 0x1D4ED8, 1);
    shzg_add_builtin(lib, L"POPION.EXE", L"--play orbit", L"궤도 도약", "popion", 0x0891B2, 1);
    shzg_add_builtin(lib, L"POPION.EXE", L"--play jelly", L"젤리 연쇄", "popion", 0xDB2777, 1);
    shzg_add_builtin(lib, L"POPION.EXE", L"--play neon", L"네온 러너", "popion", 0x0D9488, 1);
    shzg_add_builtin(lib, L"POPION.EXE", L"--play beat", L"비트 레인", "popion", 0xEA580C, 1);
}

static inline int shzg_is_exe(const WCHAR *name)
{
    int n = shzg_len(name);
    return n > 4 && CompareStringOrdinal(name + n - 4, -1, L".exe", -1, TRUE) == CSTR_EQUAL;
}

/* One game folder: its .exe named after the folder if there is one, else every program that is not a helper. */
static inline void shzg_scan_one(shzg_library *lib, const WCHAR *dir, const WCHAR *folder)
{
    WCHAR pattern[SHZG_PATH], path[SHZG_PATH], title[SHZG_TITLE], named[SHZG_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int seen = 0;
    if (folder) {
        shzg_copy(pattern, SHZG_PATH - 4, folder);
        shzg_copy(pattern + shzg_len(pattern), 5, L".exe");
        if (shzg_join(named, SHZG_PATH, dir, pattern) && GetFileAttributesW(named) != INVALID_FILE_ATTRIBUTES) {
            shzg_append(lib, named, NULL, folder);
            return;
        }
    }
    if (!shzg_join(pattern, SHZG_PATH, dir, L"*.exe")) return;
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !shzg_is_exe(fd.cFileName) ||
            shzg_helper_exe(fd.cFileName) || !shzg_join(path, SHZG_PATH, dir, fd.cFileName))
            continue;
        shzg_stem(title, SHZG_TITLE, fd.cFileName);
        shzg_append(lib, path, NULL, title);
    } while (++seen < 64 && FindNextFileW(h, &fd));
    FindClose(h);
}

static inline void shzg_scan_folder(shzg_library *lib, const WCHAR *games)
{
    WCHAR pattern[SHZG_PATH], sub[SHZG_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int seen = 0;
    if (GetFileAttributesW(games) == INVALID_FILE_ATTRIBUTES) return;
    shzg_scan_one(lib, games, NULL);
    if (!shzg_join(pattern, SHZG_PATH, games, L"*")) return;
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || fd.cFileName[0] == L'.' ||
            (fd.dwFileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !shzg_join(sub, SHZG_PATH, games, fd.cFileName))
            continue;
        shzg_scan_one(lib, sub, fd.cFileName);
    } while (++seen < 200 && FindNextFileW(h, &fd));
    FindClose(h);
}

static inline void shzg_profile_path(WCHAR *out, const WCHAR *name)
{
    WCHAR profile[SHZG_PATH];
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", profile, SHZG_PATH);
    if (!n || n >= SHZG_PATH - 32) shzg_copy(profile, SHZG_PATH, L"C:");
    shzg_join(out, SHZG_PATH, profile, name);
}

/* ---------------------------------------------------------------- the state file */

typedef struct shzg_file { shzg_record *rec; int count, cap; } shzg_file;

static inline HANDLE shzg_lock(void)
{
    HANDLE m = CreateMutexW(NULL, FALSE, L"Local\\ShizukuGameLibrary");
    if (m) WaitForSingleObject(m, 3000);
    return m;
}

static inline void shzg_unlock(HANDLE m)
{
    if (m) { ReleaseMutex(m); CloseHandle(m); }
}

static inline void shzg_read(shzg_file *f)
{
    WCHAR path[SHZG_PATH], line[SHZG_LINE];
    HANDLE h;
    DWORD size, got = 0;
    WCHAR *text;
    int i, n, len = 0, over = 0;
    f->count = 0;
    f->cap = SHZG_MAX + 64;
    f->rec = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)f->cap * sizeof *f->rec);
    if (!f->rec) { f->cap = 0; return; }
    shzg_profile_path(path, L"Games.lst");
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    size = GetFileSize(h, NULL);
    text = size && size < (4u << 20) ? HeapAlloc(GetProcessHeap(), 0, size) : NULL;
    if (text && ReadFile(h, text, size, &got, NULL)) {
        n = (int)(got / sizeof(WCHAR));
        for (i = 0; i < n; ++i) {
            if (text[i] != L'\n') {
                if (len + 1 < SHZG_LINE) line[len++] = text[i];
                else over = 1;
                continue;
            }
            line[len] = 0;
            if (!over && f->count < f->cap && shzg_parse_line(line, &f->rec[f->count])) ++f->count;
            len = over = 0;
        }
    }
    if (text) HeapFree(GetProcessHeap(), 0, text);
    CloseHandle(h);
}

/* temp file then rename: a crash leaves the old list, not half of the new one */
static inline int shzg_write(const shzg_file *f)
{
    WCHAR path[SHZG_PATH], temp[SHZG_PATH], line[SHZG_LINE];
    HANDLE h;
    DWORD put = 0;
    int i, ok = 1;
    shzg_profile_path(path, L"Games.lst");
    shzg_profile_path(temp, L"Games.lst.new");
    h = CreateFileW(temp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    for (i = 0; i < f->count && ok; ++i) {
        int n = shzg_format_line(&f->rec[i], line, SHZG_LINE);
        if (n > 0) ok = WriteFile(h, line, (DWORD)n * sizeof(WCHAR), &put, NULL) && put == (DWORD)n * sizeof(WCHAR);
    }
    if (ok) ok = FlushFileBuffers(h) != 0;
    CloseHandle(h);
    if (ok) ok = MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING) != 0;
    if (!ok) DeleteFileW(temp);
    return ok;
}

static inline void shzg_load(shzg_library *lib)
{
    static const WCHAR drives_games[] = L"D:\\Games";
    WCHAR dir[SHZG_PATH];
    shzg_file f;
    DWORD drives;
    HANDLE m;
    int i;
    lib->count = 0;
    shzg_add_builtins(lib);
    shzg_profile_path(dir, L"Games");
    shzg_scan_folder(lib, dir);
    shzg_scan_folder(lib, L"C:\\Games");
    drives = GetLogicalDrives();
    shzg_copy(dir, SHZG_PATH, drives_games);
    for (i = 3; i < 26; ++i)
        if (drives & (1u << i)) { dir[0] = (WCHAR)(L'A' + i); shzg_scan_folder(lib, dir); }

    m = shzg_lock();
    shzg_read(&f);
    shzg_unlock(m);
    for (i = 0; i < f.count; ++i) {
        const shzg_record *r = &f.rec[i];
        shzg_game *g = shzg_find(lib, r->path, r->args);
        if (!g && r->manual && GetFileAttributesW(r->path) != INVALID_FILE_ATTRIBUTES)
            g = shzg_append(lib, r->path, r->args, r->title);
        if (!g) continue;                                   /* uninstalled: its history stays in the file */
        if (r->title[0]) shzg_copy(g->r.title, SHZG_TITLE, r->title);
        shzg_copy(g->r.cover, SHZG_PATH, r->cover);
        g->r.favourite = r->favourite;
        g->r.manual = r->manual;
        g->r.windowed = r->windowed;
        g->r.hidden = r->hidden;
        g->r.last_used = r->last_used;
        g->r.seconds = r->seconds;
        g->r.launches = r->launches;
    }
    if (f.rec) HeapFree(GetProcessHeap(), 0, f.rec);
    for (i = 0; i < lib->count;)                            /* drop what the user removed */
        if (lib->game[i].r.hidden) {
            MoveMemory(&lib->game[i], &lib->game[i + 1], (size_t)(lib->count - i - 1) * sizeof lib->game[0]);
            --lib->count;
        } else
            ++i;
}

/* Read the list, let `change` edit this game's record (created when missing), write it back. */
typedef void (*shzg_change)(shzg_record *r, const void *arg);

static inline int shzg_update(const WCHAR *path, const WCHAR *args, shzg_change change, const void *arg)
{
    shzg_file f;
    HANDLE m;
    int i, ok = 0;
    if (shzg_len(path) >= SHZG_PATH || (args && shzg_len(args) >= SHZG_ARGS)) return 0;
    m = shzg_lock();
    shzg_read(&f);
    if (f.rec) {
        for (i = 0; i < f.count && !shzg_is(&f.rec[i], path, args); ++i) {}
        if (i == f.count && f.count < f.cap) {
            ZeroMemory(&f.rec[i], sizeof f.rec[i]);
            shzg_copy(f.rec[i].path, SHZG_PATH, path);
            shzg_copy(f.rec[i].args, SHZG_ARGS, args);
            ++f.count;
        }
        if (i < f.count) {
            change(&f.rec[i], arg);
            ok = shzg_write(&f);
        }
        HeapFree(GetProcessHeap(), 0, f.rec);
    }
    shzg_unlock(m);
    return ok;
}

static inline void shzg_change_flags(shzg_record *r, const void *arg)
{
    const shzg_record *from = arg;
    if (from->title[0]) shzg_copy(r->title, SHZG_TITLE, from->title);
    shzg_copy(r->cover, SHZG_PATH, from->cover);
    r->favourite = from->favourite;
    r->manual = from->manual;
    r->windowed = from->windowed;
    r->hidden = from->hidden;
}

/* save the user's choices for one game (play history is left as the file has it) */
static inline int shzg_save(const shzg_game *g) { return shzg_update(g->r.path, g->r.args, shzg_change_flags, &g->r); }

static inline void shzg_change_added(shzg_record *r, const void *arg)
{
    if (!r->title[0]) shzg_copy(r->title, SHZG_TITLE, arg);
    r->manual = 1;
    r->hidden = 0;
}

/* add a program by hand; 0 when it is not a program file or the list cannot be written */
static inline int shzg_add(const WCHAR *exe)
{
    WCHAR title[SHZG_TITLE];
    if (!shzg_is_exe(exe) || GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES) return 0;
    shzg_stem(title, SHZG_TITLE, exe);
    return shzg_update(exe, NULL, shzg_change_added, title);
}

static inline void shzg_change_removed(shzg_record *r, const void *arg)
{
    (void)arg;
    r->hidden = 1;
    r->favourite = 0;
}

/* take a game off the list; the program itself is not touched */
static inline int shzg_remove(const shzg_game *g)
{
    return shzg_update(g->r.path, g->r.args, shzg_change_removed, NULL);
}

static inline uint64_t shzg_now(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
}

static inline void shzg_change_started(shzg_record *r, const void *arg)
{
    r->last_used = shzg_now();
    ++r->launches;
    if (!r->title[0]) shzg_copy(r->title, SHZG_TITLE, arg);
}

static inline void shzg_change_played(shzg_record *r, const void *arg)
{
    r->seconds += *(const uint32_t *)arg;
    r->last_used = shzg_now();
}

/* For a program that times itself (Popion): add play seconds and mark the game as just used. */
static inline int shzg_record_play(const WCHAR *path, const WCHAR *args, uint32_t seconds)
{
    return shzg_update(path, args, shzg_change_played, &seconds);
}

/* For a launcher: call when the process from shzg_launch has ended. Self-timed games are not counted again. */
static inline int shzg_played(const shzg_game *g, uint32_t seconds)
{
    return g->self_timed ? 1 : shzg_record_play(g->r.path, g->r.args, seconds);
}

/* Starts the game in its own folder. Returns the process handle (close it), NULL on failure (GetLastError). */
static inline HANDLE shzg_launch(const shzg_game *g)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR command[SHZG_PATH + SHZG_ARGS + 4], dir[SHZG_PATH];
    int n, i, cut = 0;
    BOOL ok;
    DWORD error;
    command[0] = L'"';
    shzg_copy(command + 1, SHZG_PATH, g->r.path);
    n = shzg_len(command);
    command[n++] = L'"';
    command[n] = 0;
    if (g->r.args[0]) {
        command[n++] = L' ';
        shzg_copy(command + n, SHZG_ARGS, g->r.args);
    }
    shzg_copy(dir, SHZG_PATH, g->r.path);
    for (i = 0; dir[i]; ++i)
        if (dir[i] == L'\\') cut = i;
    dir[cut == 2 ? 3 : cut] = 0;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    if (!g->r.windowed) {
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWMAXIMIZED;
    }
    SetEnvironmentVariableW(SHZG_FULLSCREEN_ENV, g->r.windowed ? NULL : L"1");
    ok = CreateProcessW(g->r.path, command, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi);
    error = GetLastError();
    SetEnvironmentVariableW(SHZG_FULLSCREEN_ENV, NULL);
    if (!ok) { SetLastError(error); return NULL; }
    CloseHandle(pi.hThread);
    shzg_update(g->r.path, g->r.args, shzg_change_started, g->r.title);
    return pi.hProcess;
}

/* The picture to show for a game: the user's choice, else <program>.png/jpg/webp or cover.png/jpg beside it. */
static inline int shzg_cover_path(const shzg_game *g, WCHAR *out)
{
    static const WCHAR *const ext[] = {L".png", L".jpg", L".jpeg", L".webp"};
    WCHAR dir[SHZG_PATH], name[32];
    int i, dot = 0, cut = 0;
    unsigned k;
    if (g->r.cover[0] && GetFileAttributesW(g->r.cover) != INVALID_FILE_ATTRIBUTES) {
        shzg_copy(out, SHZG_PATH, g->r.cover);
        return 1;
    }
    if (g->builtin) return 0;
    for (i = 0; g->r.path[i]; ++i) {
        if (g->r.path[i] == L'.') dot = i;
        if (g->r.path[i] == L'\\') cut = i;
    }
    for (k = 0; k < 4; ++k) {
        shzg_copy(out, dot + 1 < SHZG_PATH - 6 ? dot + 1 : SHZG_PATH - 6, g->r.path);
        shzg_copy(out + shzg_len(out), 6, ext[k]);
        if (GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES) return 1;
    }
    shzg_copy(dir, cut + 1, g->r.path);
    for (k = 0; k < 4; ++k) {
        shzg_copy(name, 32, L"cover");
        shzg_copy(name + 5, 27, ext[k]);
        if (shzg_join(out, SHZG_PATH, dir, name) && GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES) return 1;
    }
    return 0;
}
#endif
