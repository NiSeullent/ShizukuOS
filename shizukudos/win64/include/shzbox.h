/* SPDX-License-Identifier: GPL-2.0-only
 * NtShzBox (ntdll): sandbox compartments, for SANDBOX.EXE. The kernel refuses every other caller (kernel64/box.c). */
#ifndef SHZ_WIN64_BOX_H
#define SHZ_WIN64_BOX_H
#include <windows.h>
#include "../../abi/shz_box.h"
__declspec(dllimport) LONG NTAPI NtShzBox(shz_box_request *req, ULONG bytes);
#endif
