/* SPDX-License-Identifier: GPL-2.0-only
 * Sound settings per output device, kept as %APPDATA%\ShizukuSound\<device>.fx (the raw shza_fx_params, whose size field
 * versions it). Unity-included by the service (which loads them) and the client library (which saves them). */
#include <windows.h>
#include "shza_proto.h"

static int shza_profile_path(const uint16_t *device, WCHAR *path, int make_dir)
{
    static const WCHAR dir[] = L"\\ShizukuSound\\", ext[] = L".fx";
    DWORD n = GetEnvironmentVariableW(L"APPDATA", path, MAX_PATH), i, k;
    if (!n || n >= MAX_PATH - SHZA_NAME_CHARS - 20) return 0;
    for (i = 0; dir[i]; ++i) path[n++] = dir[i];
    if (make_dir) { path[n - 1] = 0; CreateDirectoryW(path, 0); path[n - 1] = L'\\'; }
    for (k = 0; k + 1 < SHZA_NAME_CHARS && device[k]; ++k) {
        const uint16_t c = device[k];
        path[n++] = (c < 32 || c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|' || c == '.')
                        ? L'_' : (WCHAR)c;
    }
    for (i = 0; ext[i]; ++i) path[n++] = ext[i];
    path[n] = 0;
    return 1;
}

static int shza_profile_load(const uint16_t *device, shza_fx_params *p)
{
    WCHAR path[MAX_PATH + 32];
    HANDLE f;
    DWORD got = 0;
    shza_fx_params q;
    int ok;
    if (!shza_profile_path(device, path, 0)) return 0;
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) return 0;
    ok = ReadFile(f, &q, sizeof q, &got, 0) && got == sizeof q && q.size == sizeof q;
    CloseHandle(f);
    if (ok) *p = q;
    return ok;
}

static int shza_profile_save(const uint16_t *device, const shza_fx_params *p)
{
    WCHAR path[MAX_PATH + 32];
    HANDLE f;
    DWORD put = 0;
    int ok;
    if (!shza_profile_path(device, path, 1)) return 0;
    f = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(f, p, sizeof *p, &put, 0) && put == sizeof *p;
    CloseHandle(f);
    return ok;
}
