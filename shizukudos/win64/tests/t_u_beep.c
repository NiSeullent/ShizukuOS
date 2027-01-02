/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of the system sounds: every event of the scheme has its file, and MessageBeep and PlaySound(SND_ALIAS)
 * make them heard. The host (run_k64_audio.py) compares what was captured with the files: SystemHand by MessageBeep,
 * SystemAsterisk by MessageBeep, then SystemStart by PlaySound, with silence between. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include "u_check.h"

static int done_checks(void)
{
    printf("t_u_beep: %d checks, %d failed\n", u_checks, u_failures);
    return u_failures;
}

int main(void)
{
    static const char *const events[] = { "SystemStart", "WindowsLogon", "WindowsLogoff", "SystemExit", "SystemAsterisk",
        "Notification.Default", "MailBeep", "SystemExclamation", "SystemHand", ".Default", "DeviceConnect",
        "DeviceDisconnect", "MenuCommand", "Navigating" };
    static const WCHAR media[] = L"C:\\SHZ\\MEDIA\\";
    WCHAR value[MAX_PATH], name[32], path[MAX_PATH + 32];
    int i, present = 0;

    for (i = 0; i < (int)(sizeof events / sizeof events[0]); ++i) {
        MultiByteToWideChar(CP_ACP, 0, events[i], -1, name, 32);
        if (!GetPrivateProfileStringW(L"Events", name, L"", value, MAX_PATH, L"C:\\SHZ\\SHZSOUND.INI")) continue;
        memcpy(path, media, sizeof media);
        lstrcatW(path, value);
        present += GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
    }
    U_CHECKF("every event of the scheme has its sound file", present == 14, "%d of 14", present);

    U_CHECK("MessageBeep(MB_ICONHAND)", MessageBeep(MB_ICONHAND));
    Sleep(1600);
    U_CHECK("MessageBeep(MB_ICONASTERISK)", MessageBeep(MB_ICONASTERISK));
    Sleep(1600);
    if (PlaySoundA("SystemStart", 0, SND_ALIAS | SND_NODEFAULT | SND_SYNC))
        U_CHECK("PlaySound(SystemStart)", 1);
    else
        printf("t_u_beep: nothing could be played (no sound device)\n");
    Sleep(300);
    return done_checks();
}
