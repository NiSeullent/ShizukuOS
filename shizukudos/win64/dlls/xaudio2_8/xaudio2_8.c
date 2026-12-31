/* SPDX-License-Identifier: GPL-2.0-only
 * xaudio2_8.dll: the Windows 8 name of XAudio2. Every export forwards to xaudio2_9.dll (module.json). */
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID res)
{
    (void)inst; (void)reason; (void)res;
    return TRUE;
}
