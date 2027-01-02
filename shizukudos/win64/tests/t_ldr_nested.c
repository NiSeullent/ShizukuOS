/* SPDX-License-Identifier: GPL-2.0-only
 * Initialisation order when a DllMain calls LoadLibrary during process start: the other static imports must wait.
 * Fails if the nested load runs ldruser.dll's DllMain while ldrfirst.dll's is still running. */
#include "k32test.h"
__declspec(dllimport) int WINAPI LdrFirstReady(void);
__declspec(dllimport) int WINAPI LdrUserSawFirstReady(void);

int main(void)
{
    CHECK(LdrFirstReady() == 1, "the DLL that called LoadLibrary finished its DllMain");
    CHECK(LdrUserSawFirstReady() == 1, "its dependent was initialised only after it returned");
    CHECK(GetModuleHandleW(L"version.dll") != NULL, "the library loaded from inside DllMain is loaded");
    return k32t_finish("T_LDR_NESTED");
}
