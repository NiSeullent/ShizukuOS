/* SPDX-License-Identifier: GPL-2.0-only
 * Loader regression fixture (tests/t_ldr_nested.c): a DLL whose DllMain calls LoadLibrary before it has finished
 * initialising itself, as Wine's msvcrt and many real DLLs do. */
#include "nt.h"
static volatile int ready;
DLLAPI int WINAPI LdrFirstReady(void) { return ready; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID res)
{
    (void)h; (void)res;
    if (reason == DLL_PROCESS_ATTACH) {
        LoadLibraryW(L"version.dll");
        ready = 1;
    }
    return TRUE;
}
