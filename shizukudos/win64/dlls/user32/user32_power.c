/* SPDX-License-Identifier: GPL-2.0-only
 * ExitWindowsEx: power off and restart go to the kernel (NtShutdownSystem), which writes every volume out before
 * the machine turns off. Logging off is not supported.
 */
#include "user32_int.h"

int32_t __cdecl NtShutdownSystem(uint32_t action);        /* 0 no restart, 1 restart, 2 power off */

DLLAPI BOOL WINAPI ExitWindowsEx(UINT flags, DWORD reason)
{
    int32_t st;
    (void)reason;
    if (flags & EWX_REBOOT) st = NtShutdownSystem(1);
    else if (flags & (EWX_SHUTDOWN | EWX_POWEROFF)) st = NtShutdownSystem(2);
    else { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
    if (st < 0) { SetLastError(RtlNtStatusToDosError(st)); return FALSE; }
    return TRUE;
}
