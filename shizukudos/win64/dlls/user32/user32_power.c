/* SPDX-License-Identifier: GPL-2.0-only
 * ExitWindowsEx: power off and restart go to the kernel (NtShutdownSystem), which writes every volume out before
 * the machine turns off. Logging off ends the signed-in session and shows the sign-in screen again.
 * LockWorkStation asks the kernel to lock the caller's session
 * (kernel64/lockscreen.c); the lock screen it starts takes the password to unlock.
 */
#include "user32_int.h"
#include "../../../abi/shz_auth.h"

int32_t __cdecl NtShutdownSystem(uint32_t action);        /* 0 no restart, 1 restart, 2 power off */

DLLAPI BOOL WINAPI ExitWindowsEx(UINT flags, DWORD reason)
{
    int32_t st;
    (void)reason;
    if (flags & EWX_REBOOT) st = NtShutdownSystem(1);
    else if (flags & (EWX_SHUTDOWN | EWX_POWEROFF)) st = NtShutdownSystem(2);
    else {                                             /* EWX_LOGOFF is 0 */
        shz_auth_reply reply;
        st = NtShzToken(SHZ_AUTH_LOGOFF, 0, sizeof reply, (ULONG_PTR)&reply);
    }
    if (st < 0) { SetLastError(RtlNtStatusToDosError(st)); return FALSE; }
    return TRUE;
}

DLLAPI BOOL WINAPI LockWorkStation(void)
{
    shz_auth_reply reply;
    int32_t st = NtShzToken(SHZ_AUTH_LOCK, 0, sizeof reply, (ULONG_PTR)&reply);
    if (st < 0) { SetLastError(RtlNtStatusToDosError(st)); return FALSE; }
    return TRUE;
}
