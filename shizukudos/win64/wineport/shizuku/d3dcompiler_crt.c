/* SPDX-License-Identifier: GPL-2.0-only
 * The parts of msvcrt that vkd3d's shader compiler uses and the port's runtime (wineport/crt) does not have: the sign
 * classification behind signbit(), the floating-point environment (Shizuku programs run with the default rounding
 * mode and no trapped exceptions) and fstat for the preprocessor's include files. */
#include <windows.h>
#include <errno.h>
#include <fenv.h>
#include <io.h>
#include <sys/stat.h>
#include <string.h>

int __cdecl _dsign(double x) { return __builtin_signbit(x) ? 0x8000 : 0; }
int __cdecl _fdsign(float x) { return __builtin_signbitf(x) ? 0x8000 : 0; }
int __cdecl fegetround(void) { return FE_TONEAREST; }
int __cdecl fetestexcept(int flags) { (void)flags; return 0; }

int __cdecl _fstat64i32(int fd, struct _stat64i32 *st)
{
    HANDLE h = (HANDLE)_get_osfhandle(fd);
    LARGE_INTEGER size;
    if (h == INVALID_HANDLE_VALUE || !st) return -1;
    memset(st, 0, sizeof *st);
    if (GetFileType(h) != FILE_TYPE_DISK) {
        st->st_mode = _S_IFCHR;
        return 0;
    }
    if (!GetFileSizeEx(h, &size)) return -1;
    st->st_mode = _S_IFREG | _S_IREAD;
    st->st_nlink = 1;
    st->st_size = size.QuadPart > 0x7fffffff ? 0x7fffffff : (long)size.QuadPart;
    return 0;
}

/* vkd3d-utils also holds Direct3D 12 helpers that call libvkd3d. d3dcompiler never reaches them (Direct3D 12 is
 * vkd3d-proton's), but the linker wants their targets: these are unreachable. */
#define UNREACHABLE_HELPER(name) long name(void); long name(void) { return E_NOTIMPL; }
UNREACHABLE_HELPER(vkd3d_create_device)
UNREACHABLE_HELPER(vkd3d_create_root_signature_deserializer)
UNREACHABLE_HELPER(vkd3d_create_versioned_root_signature_deserializer)
UNREACHABLE_HELPER(vkd3d_serialize_root_signature)
UNREACHABLE_HELPER(vkd3d_serialize_versioned_root_signature)
UNREACHABLE_HELPER(vkd3d_set_log_callback)
