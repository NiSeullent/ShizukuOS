/* SPDX-License-Identifier: GPL-2.0-only
 * The calls that SDL-based games import beyond the usual window functions: monochrome cursors, the "A" keyboard layout
 * calls, IME candidate lists, and the "A" device queries of setupapi with its configuration manager calls. */
#include "k32test.h"
#include <setupapi.h>
#include <imm.h>

typedef DWORD (WINAPI *cm_id_fn)(DWORD, PSTR, ULONG, ULONG);
typedef DWORD (WINAPI *cm_locate_fn)(DWORD *, PSTR, ULONG);
typedef DWORD (WINAPI *cm_parent_fn)(DWORD *, DWORD, ULONG);

int main(void)
{
    static const BYTE and_mask[4 * 16] = { 0x7f, 0xff }, xor_mask[4 * 16] = { 0x80 };
    const HMODULE setup = LoadLibraryW(L"setupapi.dll");
    const cm_id_fn cm_id = (cm_id_fn)GetProcAddress(setup, "CM_Get_Device_IDA");
    const cm_locate_fn cm_locate = (cm_locate_fn)GetProcAddress(setup, "CM_Locate_DevNodeA");
    const cm_parent_fn cm_parent = (cm_parent_fn)GetProcAddress(setup, "CM_Get_Parent");
    SP_DEVINFO_DATA data;
    ICONINFO info;
    HCURSOR cursor;
    HDEVINFO set;
    DWORD i, node = 0, parent = 0;
    int devices = 0, matched = 1;

    memset(&data, 0, sizeof data);
    data.cbSize = sizeof data;

    cursor = CreateCursor(NULL, 3, 5, 32, 16, and_mask, xor_mask);
    CHECK(cursor != NULL, "CreateCursor");
    CHECK(cursor && GetIconInfo((HICON)cursor, &info) && !info.fIcon && info.xHotspot == 3 && info.yHotspot == 5,
          "the cursor keeps its hot spot");
    CHECK(CreateCursor(NULL, 40, 0, 32, 16, and_mask, xor_mask) == NULL, "a hot spot outside the cursor is refused");
    CHECK(cursor && DestroyCursor(cursor), "DestroyCursor");
    CHECK(LoadKeyboardLayoutA("00000409", 0) != NULL && LoadKeyboardLayoutA("00000412", 0) == NULL, "only the US layout loads");
    CHECK(MapVirtualKeyExA('A', MAPVK_VK_TO_CHAR, GetKeyboardLayout(0)) == 'A', "MapVirtualKeyExA");
    CHECK(!AttachThreadInput(GetCurrentThreadId(), GetCurrentThreadId(), TRUE), "a thread cannot attach to itself");
    CHECK(ImmGetCandidateListW(NULL, 0, NULL, 0) == 0, "no candidate list without an input method");

    CHECK(cm_id && cm_locate && cm_parent, "setupapi exports the configuration manager calls");
    set = SetupDiGetClassDevsA(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    CHECK(set != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsA");
    for (i = 0; set != INVALID_HANDLE_VALUE && cm_id && cm_locate && SetupDiEnumDeviceInfo(set, i, &data); ++i) {
        char id[256], text[512];
        DWORD type = 0, need = 0;
        ++devices;
        if (cm_id(data.DevInst, id, sizeof id, 0) != 0 || cm_locate(&node, id, 0) != 0 || node != data.DevInst) matched = 0;
        if (SetupDiGetDeviceRegistryPropertyA(set, &data, SPDRP_DEVICEDESC, &type, (BYTE *)text, sizeof text, &need) &&
            (type != REG_SZ || need != (DWORD)lstrlenA(text) + 1))
            matched = 0;
    }
    CHECK(matched, "every listed device is found again by number and by instance id");
    printf("T_SDL_IMPORTS: %d device(s)\n", devices);
    CHECK(cm_parent && cm_parent(&parent, data.DevInst, 0) == 0x0d, "no parent is recorded");
    if (set != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(set);
    return k32t_finish("T_SDL_IMPORTS");
}
