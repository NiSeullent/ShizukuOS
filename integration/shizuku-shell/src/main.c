/*
 * ShizukuOS native shell candidate -- entry point and message loop.
 *
 * Structure follows ReactOS Explorer's startup order (pinned commit ce41f2e98e0450ce624c5fc6155fb671af7cc3b5,
 * base/shell/explorer): create the desktop window, create the Shell_TrayWnd taskbar (which fills its task list
 * with EnumWindows, taskswnd.cpp RefreshWindowList lines 1503-1508), then run the Win32 message loop until the
 * tray is destroyed. Explorer's COM/OLE init, shell hooks (RegisterShellHookWindow), DDE and
 * session/autostart handling are NOT implemented here.
 * Upstream notices: ReactOS Explorer, LGPL-2.1-or-later, Copyright ReactOS contributors.
 * This file: ShizukuOS, LGPL-2.1-or-later; see ../upstream/reactos/COPYING.LIB.
 *
 * Entry: the project CRT's ShzStart (shizukudos/win64/crt/shzcrt.c) parses the command line and calls main().
 * No OS version query is made anywhere; this binary identifies itself only via ShzShellBuildId.
 */
#include "../../../shizukudos/abi/shz_slot.h"
#include "shzcrt.h"
#include "shell.h"
#include "wallpaper.h"
#include "sound.h"
#include "shz_text_diag.h"
#include "editor.h"
#include "search.h"
#include "fileops.h"
#include "catalog.h"
#include "firstboot.h"
#include "popup.h"
#include "calendar.h"
#include "winctl.h"
#include "center.h"
#include "layout.h"
#include <string.h>

#define SEARCH_HOTKEY 0x5348
#define EDITOR_HOTKEY 0x5349
static BOOL search_hotkey, editor_hotkey;

/* Desktop-wide window and launch shortcuts. A registration the system refuses is only missing, never fatal. */
enum { HK_SHOW_DESKTOP = 0x5360, HK_FILES, HK_RUN, HK_SEARCH, HK_SETTINGS, HK_LEFT, HK_RIGHT, HK_UP, HK_DOWN,
       HK_SWITCH, HK_SWITCH_BACK, HK_START, HK_LWIN, HK_RWIN, HK_CENTER };
static const struct { int id; UINT mods, vk; } shortcuts[] = {
    { HK_SHOW_DESKTOP, MOD_WIN, L'D' }, { HK_FILES, MOD_WIN, L'E' }, { HK_RUN, MOD_WIN, L'R' },
    { HK_SEARCH, MOD_WIN, L'S' }, { HK_SETTINGS, MOD_WIN, L'I' }, { HK_CENTER, MOD_WIN, L'A' },
    { HK_LEFT, MOD_WIN, VK_LEFT }, { HK_RIGHT, MOD_WIN, VK_RIGHT }, { HK_UP, MOD_WIN, VK_UP }, { HK_DOWN, MOD_WIN, VK_DOWN },
    { HK_SWITCH, MOD_ALT, VK_TAB }, { HK_SWITCH_BACK, MOD_ALT | MOD_SHIFT, VK_TAB }, { HK_START, MOD_CONTROL, VK_ESCAPE },
    /* the Windows key alone opens Start from any program; a following Win+key shortcut closes it again first */
    { HK_LWIN, MOD_WIN, VK_LWIN }, { HK_RWIN, MOD_WIN, VK_RWIN },
};
#define NSHORTCUTS (sizeof shortcuts / sizeof shortcuts[0])
static BOOL shortcut_on[NSHORTCUTS];

static void RegisterShortcuts(void)
{
    unsigned i, on = 0;
    for (i = 0; i < NSHORTCUTS; ++i) {
        shortcut_on[i] = RegisterHotKey(NULL, shortcuts[i].id, shortcuts[i].mods, shortcuts[i].vk);
        if (shortcut_on[i]) ++on;
    }
    printf("SHZ-SHELL shortcuts registered=%u of=%u\n", on, (unsigned)NSHORTCUTS);
}

static void UnregisterShortcuts(void)
{
    unsigned i;
    for (i = 0; i < NSHORTCUTS; ++i)
        if (shortcut_on[i]) { UnregisterHotKey(NULL, shortcuts[i].id); shortcut_on[i] = FALSE; }
}

static BOOL Shortcut(WPARAM id)
{
    if (id == HK_LWIN || id == HK_RWIN) { ShzStartMenuToggle(); return TRUE; }
    if (id >= HK_SHOW_DESKTOP && id <= HK_DOWN) ShzStartMenuClose();   /* hands activation back before acting */
    switch (id) {
    case HK_SHOW_DESKTOP: ShzShowDesktop(); return TRUE;
    case HK_FILES: ShzCommandInvoke(SHZ_CMD_FILES); return TRUE;
    case HK_RUN: ShzCommandInvoke(SHZ_CMD_RUN); return TRUE;
    case HK_SEARCH: ShzCommandInvoke(SHZ_CMD_SEARCH); return TRUE;
    case HK_SETTINGS: ShzCommandInvoke(SHZ_CMD_SETTINGS); return TRUE;
    case HK_LEFT: ShzSnapWindow(GetForegroundWindow(), VK_LEFT); return TRUE;
    case HK_RIGHT: ShzSnapWindow(GetForegroundWindow(), VK_RIGHT); return TRUE;
    case HK_UP: ShzSnapWindow(GetForegroundWindow(), VK_UP); return TRUE;
    case HK_DOWN: ShzSnapWindow(GetForegroundWindow(), VK_DOWN); return TRUE;
    case HK_SWITCH: ShzSwitcherStep(FALSE); return TRUE;
    case HK_SWITCH_BACK: ShzSwitcherStep(TRUE); return TRUE;
    case HK_START: ShzStartMenuToggle(); return TRUE;
    case HK_CENTER: ShzStartMenuClose(); ShzCenterToggle(GetSystemMetrics(SM_CXSCREEN) - ShzPx(8), ShzPx(34)); return TRUE;
    default: return FALSE;
    }
}

/* Explicit startup/shutdown cleanup (also reached before ExitProcess in ShzStart): destroys the shell windows;
 * the tray's WM_DESTROY restores the work area and kills its timers, destroying the desktop clears the
 * SetShellWindow registration in the backend. */
void ShzShellCleanup(void)
{
    if (search_hotkey) { UnregisterHotKey(NULL,SEARCH_HOTKEY); search_hotkey=FALSE; }
    if (editor_hotkey) { UnregisterHotKey(NULL,EDITOR_HOTKEY); editor_hotkey=FALSE; }
    UnregisterShortcuts();
    ShzSwitcherDestroy();
    ShzPopupDestroy();
    ShzCalendarDestroy();
    ShzCenterDestroy();
    ShzLookReset();
    ShzSearchClose();
    ShzEditorCloseAll();
    ShzSoundShutdown();
    ShzSettingsClose();   /* destroy the Settings window before font/image teardown */
    if (g_shell.runwnd)    { DestroyWindow(g_shell.runwnd);    g_shell.runwnd = NULL; }
    if (g_shell.startmenu) { DestroyWindow(g_shell.startmenu); g_shell.startmenu = NULL; }
    if (g_shell.tray)      { DestroyWindow(g_shell.tray);      g_shell.tray = NULL; }
    if (g_shell.desktop)   { DestroyWindow(g_shell.desktop);   g_shell.desktop = NULL; }
    ShzWallpaperRelease();     /* windows are gone before releasing image state */
    ShzThemeSetFontReady(0);
    ShzTextFontShutdown();       /* no window can paint after provider teardown */
}

/* The signed-in session belongs to the ShizukuOS shell (SHZSHELL.EXE, built from shell/) when the image has it. This
 * process is the one the kernel admitted as the logon child, so it stays, without windows, until that shell ends and
 * passes its exit code on. -1: there is no new shell to run and this process carries on as the desktop. */
static int StartedForRecovery(void)
{
    typedef LONG (WINAPI *query_fn)(ULONG, ULONG64, void *, ULONG64);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    query_fn query = ntdll ? (query_fn)(void *)GetProcAddress(ntdll, "NtShzUpdate") : NULL;
    shz_update_status_t s;
    memset(&s, 0, sizeof s);
    return query && !query(SHZ_UPDATE_QUERY, 0, &s, sizeof s) && (s.flags & SHZ_UPDATE_F_RECOVERY);
}

static int RunNewShell(void)
{
    static const WCHAR shell_image[] = L"C:\\SHZ\\SYS64\\SHZSHELL.EXE";
    static const WCHAR recovery_image[] = L"C:\\SHZ\\SYS64\\SHZRECOVERY.EXE";
    WCHAR shell_command[] = L"SHZSHELL.EXE", recovery_command[] = L"SHZRECOVERY.EXE recovery";
    const int recovery = StartedForRecovery() && GetFileAttributesW(recovery_image) != INVALID_FILE_ATTRIBUTES;
    const WCHAR *image = recovery ? recovery_image : shell_image;   /* recovery: the tools instead of the desktop */
    WCHAR *command = recovery ? recovery_command : shell_command;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    if (GetFileAttributesW(image) == INVALID_FILE_ATTRIBUTES) return -1;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (!CreateProcessW(image, command, NULL, NULL, FALSE, 0, NULL, L"C:\\SHZ", &si, &pi)) {
        printf("SHZ-SHELL handover failed error=%lu\n", (unsigned long)GetLastError());
        return -1;
    }
    printf("SHZ-SHELL handover pid=%lu\n", (unsigned long)pi.dwProcessId);
    CloseHandle(pi.hThread);
    ShzShellCleanup();
    if (WaitForSingleObject(pi.hProcess, INFINITE) != WAIT_OBJECT_0 || !GetExitCodeProcess(pi.hProcess, &code)) code = 1;
    CloseHandle(pi.hProcess);
    return (int)code;
}

int main(int argc, char **argv)
{
    MSG msg;
    int rc = 0;
    BOOL got;
    (void)argc; (void)argv;
    g_shell.inst = GetModuleHandleW(NULL);
    if (!g_shell.inst) return 2;

    /* Fonts before any window can paint: the Noto faces are real files; if they cannot be opened the shell does not run
     * (no bitmap/stock fallback and no "font ready" marker). */
    if (!ShzMarkFontReady()) {
        MessageBoxW(NULL, L"글꼴을 불러오지 못했습니다.", ShzStr(IDS_TASKBAR), MB_OK | MB_ICONERROR);
        return 6;
    }

    /* Theme first: the external definition (persisted selection, else Slade) must be published before any window
     * paints. No hardcoded palette exists, so a missing/malformed Slade refuses to start visibly (nothing is faked). */
    ShzLookStartup();   /* a saved dark choice applies to the very first theme publish */
    if (!ShzThemeShellStartup()) {
        MessageBoxW(NULL, g_shell.status[0] ? g_shell.status : ShzStr(IDS_ERR_THEME), ShzStr(IDS_TASKBAR), MB_OK | MB_ICONERROR);
        ShzShellCleanup();
        return 5;
    }
    /* UI arguments never grant authority: the kernel binds the helper image. */
    if(argc==2&&!strcmp(argv[1],"--firstboot")) {
        rc=ShzFirstBootRun();ShzShellCleanup();return rc;
    }
    if(argc==2&&!strcmp(argv[1],"--firstboot-complete")) {
        if(!ShzFirstBootComplete()){ShzShellCleanup();return 7;}
        rc=RunNewShell();
        if(rc>=0){return rc;}
        rc=0;
    }
    if (!ShzDesktopCreate() || !ShzTaskbarCreate() || !ShzStartMenuRegister() || !ShzFilesRegister() || !ShzRunDialogRegister() ||
        !ShzEditorRegister() || !ShzSearchRegister() || !ShzPopupRegister() || !ShzCalendarRegister() ||
        !ShzSwitcherRegister() || !ShzCenterRegister()) {
        /* Report visibly. MessageBoxW is a real user32 export; if it fails nothing more can be done. */
        MessageBoxW(NULL, g_shell.status[0] ? g_shell.status : ShzStr(IDS_ERR_WINDOW), ShzStr(IDS_TASKBAR), MB_OK | MB_ICONERROR);
        ShzShellCleanup();      /* tray, desktop (registration), work area released before ExitProcess */
        return 3;
    }
    ShzTasksRefresh();
    ShzTaskbarInvalidate();
    ShzLookApply();     /* shadows and dark frames: the window manager takes this from the shell's process */
    ShzSoundStartup();  /* accepted async only; real playback awaits guest PCM evidence */
    search_hotkey=RegisterHotKey(NULL,SEARCH_HOTKEY,MOD_CONTROL|MOD_SHIFT|MOD_NOREPEAT,L'P');
    editor_hotkey=RegisterHotKey(NULL,EDITOR_HOTKEY,MOD_CONTROL|MOD_ALT|MOD_NOREPEAT,L'N');
    printf("SHZ-SHELL hotkeys search=%u editor=%u\n",search_hotkey?1u:0u,editor_hotkey?1u:0u);
    RegisterShortcuts();

    while ((got = GetMessageW(&msg, NULL, 0, 0)) != 0) {
        if (got < 0) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); rc = 4; break; }   /* GetMessage error (-1) is not a message */
        if (msg.message==WM_HOTKEY) {
            if (msg.wParam==SEARCH_HOTKEY) { ShzCommandInvoke(SHZ_CMD_SEARCH); continue; }
            if (msg.wParam==EDITOR_HOTKEY) { ShzCommandInvoke(SHZ_CMD_TEXT); continue; }
            if (Shortcut(msg.wParam)) continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (got == 0) rc = (int)msg.wParam;
    ShzShellCleanup();
    return rc;
}
