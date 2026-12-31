/* SPDX-License-Identifier: GPL-2.0-only
 * Loader regression fixture (tests/t_ldr_nested.c): imports ldrfirst.dll, so ldrfirst's DllMain must have returned
 * before this DllMain runs. */
#include "nt.h"
__declspec(dllimport) int WINAPI LdrFirstReady(void);
static volatile int saw = -1;
DLLAPI int WINAPI LdrUserSawFirstReady(void) { return saw; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID res)
{
    (void)h; (void)res;
    if (reason == DLL_PROCESS_ATTACH) saw = LdrFirstReady();
    return TRUE;
}
