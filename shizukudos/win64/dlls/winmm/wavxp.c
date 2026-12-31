/* SPDX-License-Identifier: GPL-2.0-only
 * See wavxp.h. */
#include "wavxp.h"

MMRESULT xp_open_error(void)
{
    switch (GetLastError()) {
    case ERROR_BAD_UNIT: return MMSYSERR_NODRIVER;
    case ERROR_TOO_MANY_OPEN_FILES: return MMSYSERR_ALLOCATED;
    case ERROR_NOT_ENOUGH_MEMORY: return MMSYSERR_NOMEM;
    case ERROR_INVALID_PARAMETER: return WAVERR_BADFORMAT;
    default: return MMSYSERR_ERROR;
    }
}

HMODULE xp_modref(void)
{
    HMODULE m = 0;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)(void *)xp_modref, &m)) return 0;
    return m;
}

void xp_modunref(HMODULE m) { if (m) FreeLibrary(m); }

void xp_modexit(HMODULE m) { FreeLibraryAndExitThread(m, 0); for (;;) ExitThread(0); }
