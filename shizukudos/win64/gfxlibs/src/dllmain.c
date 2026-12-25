/* SPDX-License-Identifier: GPL-2.0-only
 * Entry point of the graphics-library DLLs: the pinned upstream sources keep no per-process or per-thread state that
 * needs setup, and ucrtbase initialises itself. */
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(inst);
    return TRUE;
}
