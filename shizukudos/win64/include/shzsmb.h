/* SPDX-License-Identifier: GPL-2.0-only
 * shzsmb.dll: the SMB 2.1 / 3.x client of ShizukuOS (docs/SMB.md). This is what the Files app and editors use to reach
 * Windows and NAS shares: UNC paths are NOT redirected by CreateFileW / FindFirstFileW.
 *
 * Every function returns a Win32 error code (0 = success). Names are "\\server\share"; a port other than 445 is written
 * "\\server@port\share". Paths inside a share are relative, '\' or '/' separated, "" being the share root. A share object
 * is one TCP connection; calls on it are serialised, so use one object per thread for concurrent transfers. A connection
 * that was lost stays lost (ERROR_NETNAME_DELETED): disconnect and connect again.
 */
#ifndef SHZSMB_H
#define SHZSMB_H
#include <windows.h>

#ifndef SHZSMBAPI
#define SHZSMBAPI __declspec(dllimport)
#endif

typedef struct SHZSMB_SHARE SHZSMB_SHARE;
typedef struct SHZSMB_FILE SHZSMB_FILE;

#define SHZSMB_ENCRYPT      1u       /* require SMB 3 encryption */
#define SHZSMB_ALLOW_GUEST  2u       /* accept guest access although a user name was given */
#define SHZSMB_NO_STORED    4u       /* do not use credentials remembered by ShzSmbUseAdd / "net use" */

typedef struct {
    LPCWSTR user;                    /* "user", "DOMAIN\user", "user@domain"; 0 = remembered connection, else anonymous */
    LPCWSTR password;                /* 0 with a user = remembered; L"" = empty password */
    DWORD flags;
    WORD min_dialect, max_dialect;   /* 0 = 0x0210 .. 0x0311 */
    DWORD timeout_ms;                /* per network operation; 0 = 30 s */
} SHZSMB_OPTIONS;

typedef struct {
    WORD dialect;                    /* 0x0210, 0x0300, 0x0302, 0x0311 */
    BOOL signing, encrypted, guest, anonymous;
} SHZSMB_INFO;

typedef BOOL (CALLBACK *SHZSMB_FIND_CB)(const WIN32_FIND_DATAW *entry, void *context);          /* FALSE stops */
typedef void (CALLBACK *SHZSMB_SHARE_CB)(LPCWSTR name, DWORD type, LPCWSTR remark, void *context);
typedef void (CALLBACK *SHZSMB_USE_CB)(LPCWSTR remote, LPCWSTR user, void *context);

SHZSMBAPI DWORD WINAPI ShzSmbConnect(LPCWSTR unc, const SHZSMB_OPTIONS *options, SHZSMB_SHARE **share);
SHZSMBAPI void WINAPI ShzSmbDisconnect(SHZSMB_SHARE *share);
SHZSMBAPI DWORD WINAPI ShzSmbGetInfo(SHZSMB_SHARE *share, SHZSMB_INFO *info);
/* pattern: a wildcard the server matches, 0 = "*"; "." and ".." are not reported. The callback must not call back into the
 * same share object (it runs with the share locked). */
SHZSMBAPI DWORD WINAPI ShzSmbList(SHZSMB_SHARE *share, LPCWSTR directory, LPCWSTR pattern, SHZSMB_FIND_CB cb, void *context);
SHZSMBAPI DWORD WINAPI ShzSmbStat(SHZSMB_SHARE *share, LPCWSTR path, WIN32_FIND_DATAW *out);
/* access: GENERIC_READ / GENERIC_WRITE; disposition: CREATE_NEW ... TRUNCATE_EXISTING */
SHZSMBAPI DWORD WINAPI ShzSmbOpen(SHZSMB_SHARE *share, LPCWSTR path, DWORD access, DWORD disposition, SHZSMB_FILE **file);
SHZSMBAPI DWORD WINAPI ShzSmbRead(SHZSMB_FILE *file, ULONGLONG offset, void *buffer, DWORD length, DWORD *done);
SHZSMBAPI DWORD WINAPI ShzSmbWrite(SHZSMB_FILE *file, ULONGLONG offset, const void *buffer, DWORD length, DWORD *done);
SHZSMBAPI DWORD WINAPI ShzSmbSetEndOfFile(SHZSMB_FILE *file, ULONGLONG size);
SHZSMBAPI ULONGLONG WINAPI ShzSmbFileSize(SHZSMB_FILE *file);              /* size when it was opened */
SHZSMBAPI DWORD WINAPI ShzSmbCloseFile(SHZSMB_FILE *file);
SHZSMBAPI DWORD WINAPI ShzSmbCreateDirectory(SHZSMB_SHARE *share, LPCWSTR path);
SHZSMBAPI DWORD WINAPI ShzSmbRemoveDirectory(SHZSMB_SHARE *share, LPCWSTR path);
SHZSMBAPI DWORD WINAPI ShzSmbDelete(SHZSMB_SHARE *share, LPCWSTR path);
SHZSMBAPI DWORD WINAPI ShzSmbRename(SHZSMB_SHARE *share, LPCWSTR from, LPCWSTR to, BOOL replace);
SHZSMBAPI DWORD WINAPI ShzSmbCopyToLocal(SHZSMB_SHARE *share, LPCWSTR remote, LPCWSTR local, BOOL fail_if_exists);
SHZSMBAPI DWORD WINAPI ShzSmbCopyFromLocal(SHZSMB_SHARE *share, LPCWSTR local, LPCWSTR remote, BOOL fail_if_exists);
/* server: "\\server" or "\\server@port" */
SHZSMBAPI DWORD WINAPI ShzSmbEnumShares(LPCWSTR server, const SHZSMB_OPTIONS *options, SHZSMB_SHARE_CB cb, void *context);

/* Remembered connections of the signed-in account ("net use"): \\server\share, the user name and the NTLMv2 key (not the
 * password) in the registry under HKCU, which lives in memory only and is gone at reboot. */
SHZSMBAPI DWORD WINAPI ShzSmbUseAdd(LPCWSTR unc, const SHZSMB_OPTIONS *options);
SHZSMBAPI DWORD WINAPI ShzSmbUseDelete(LPCWSTR unc);                        /* 0 = all */
SHZSMBAPI DWORD WINAPI ShzSmbUseEnum(SHZSMB_USE_CB cb, void *context);

/* Registers shzsmb.dll as an MPR network provider (HKLM, needs administrator, lasts until reboot); WNet* calls of
 * programs that load mpr.dll afterwards reach it. */
SHZSMBAPI DWORD WINAPI ShzSmbRegisterProvider(void);
SHZSMBAPI DWORD WINAPI ShzSmbUnregisterProvider(void);
/* Known-answer tests of the NTLMv2 and key derivation code (MS-NLMP 4.2); 0 = all passed. */
SHZSMBAPI DWORD WINAPI ShzSmbSelfTest(void);
#endif
