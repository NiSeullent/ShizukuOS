/* SPDX-License-Identifier: GPL-2.0-only
 * winspool.drv: the print spooler's client API on a system that has no printers. Enumeration succeeds with an empty
 * list; opening, querying or printing to a printer fails with the documented errors, so programs take their normal
 * "no printer installed" path. */
#include <windows.h>
#include <winspool.h>
#pragma GCC diagnostic ignored "-Wattributes"    /* mingw declares these dllimport */

#define DLLAPI __declspec(dllexport)

static BOOL no_printer(DWORD err)
{
    SetLastError(err);
    return FALSE;
}

DLLAPI BOOL WINAPI OpenPrinterW(LPWSTR name, LPHANDLE printer, LPPRINTER_DEFAULTSW defaults)
{
    (void)name; (void)defaults;
    if (printer) *printer = NULL;
    return no_printer(ERROR_INVALID_PRINTER_NAME);
}

DLLAPI BOOL WINAPI OpenPrinterA(LPSTR name, LPHANDLE printer, LPPRINTER_DEFAULTSA defaults)
{
    (void)name; (void)defaults;
    if (printer) *printer = NULL;
    return no_printer(ERROR_INVALID_PRINTER_NAME);
}

DLLAPI BOOL WINAPI ClosePrinter(HANDLE printer)
{
    (void)printer;
    return no_printer(ERROR_INVALID_HANDLE);
}

static BOOL empty_list(LPDWORD needed, LPDWORD returned)
{
    if (!needed || !returned) return no_printer(ERROR_INVALID_PARAMETER);
    *needed = 0;
    *returned = 0;
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

DLLAPI BOOL WINAPI EnumPrintersW(DWORD flags, LPWSTR name, DWORD level, LPBYTE buf, DWORD size, LPDWORD needed,
                                 LPDWORD returned)
{
    (void)flags; (void)name; (void)level; (void)buf; (void)size;
    return empty_list(needed, returned);
}

DLLAPI BOOL WINAPI EnumPrintersA(DWORD flags, LPSTR name, DWORD level, LPBYTE buf, DWORD size, LPDWORD needed,
                                 LPDWORD returned)
{
    (void)flags; (void)name; (void)level; (void)buf; (void)size;
    return empty_list(needed, returned);
}

DLLAPI BOOL WINAPI GetPrinterW(HANDLE printer, DWORD level, LPBYTE buf, DWORD size, LPDWORD needed)
{
    (void)printer; (void)level; (void)buf; (void)size;
    if (needed) *needed = 0;
    return no_printer(ERROR_INVALID_HANDLE);
}

DLLAPI BOOL WINAPI GetPrinterA(HANDLE printer, DWORD level, LPBYTE buf, DWORD size, LPDWORD needed)
{
    (void)printer; (void)level; (void)buf; (void)size;
    if (needed) *needed = 0;
    return no_printer(ERROR_INVALID_HANDLE);
}

DLLAPI BOOL WINAPI GetPrinterDriverW(HANDLE printer, LPWSTR env, DWORD level, LPBYTE buf, DWORD size, LPDWORD needed)
{
    (void)printer; (void)env; (void)level; (void)buf; (void)size;
    if (needed) *needed = 0;
    return no_printer(ERROR_INVALID_HANDLE);
}

DLLAPI BOOL WINAPI GetPrinterDriverA(HANDLE printer, LPSTR env, DWORD level, LPBYTE buf, DWORD size, LPDWORD needed)
{
    (void)printer; (void)env; (void)level; (void)buf; (void)size;
    if (needed) *needed = 0;
    return no_printer(ERROR_INVALID_HANDLE);
}

DLLAPI LONG WINAPI DocumentPropertiesW(HWND hwnd, HANDLE printer, LPWSTR device, PDEVMODEW out, PDEVMODEW in, DWORD mode)
{
    (void)hwnd; (void)printer; (void)device; (void)out; (void)in; (void)mode;
    SetLastError(ERROR_INVALID_HANDLE);
    return -1;
}

DLLAPI LONG WINAPI DocumentPropertiesA(HWND hwnd, HANDLE printer, LPSTR device, PDEVMODEA out, PDEVMODEA in, DWORD mode)
{
    (void)hwnd; (void)printer; (void)device; (void)out; (void)in; (void)mode;
    SetLastError(ERROR_INVALID_HANDLE);
    return -1;
}

DLLAPI int WINAPI DeviceCapabilitiesW(LPCWSTR device, LPCWSTR port, WORD cap, LPWSTR out, const DEVMODEW *mode)
{
    (void)device; (void)port; (void)cap; (void)out; (void)mode;
    SetLastError(ERROR_INVALID_PRINTER_NAME);
    return -1;
}

DLLAPI int WINAPI DeviceCapabilitiesA(LPCSTR device, LPCSTR port, WORD cap, LPSTR out, const DEVMODEA *mode)
{
    (void)device; (void)port; (void)cap; (void)out; (void)mode;
    SetLastError(ERROR_INVALID_PRINTER_NAME);
    return -1;
}

DLLAPI BOOL WINAPI GetDefaultPrinterW(LPWSTR buf, LPDWORD size)
{
    (void)buf; (void)size;
    return no_printer(ERROR_FILE_NOT_FOUND);
}

DLLAPI BOOL WINAPI GetDefaultPrinterA(LPSTR buf, LPDWORD size)
{
    (void)buf; (void)size;
    return no_printer(ERROR_FILE_NOT_FOUND);
}
