# SMB file sharing client

`shzsmb.dll` is a client for Windows and NAS file shares: SMB 2.1, 3.0, 3.0.2 and 3.1.1 (never SMB1), NTLMv2 (never LM or
NTLMv1), message signing, SMB 3 encryption. It is user space only. Source: `shizukudos/win64/dlls/shzsmb/`, the tool
`win64/apps/net/`, the public header `win64/include/shzsmb.h`.

## UNC paths are not redirected

`CreateFileW("\\server\share\file")`, `FindFirstFileW` and friends do **not** reach a server, so the Files app and editors
do not work on shares by path alone. kernel32 turns every path into an NT name for the kernel; redirecting only in
kernel32 would mean invented handles that `NtReadFile`, `CreateFileMapping`, handle inheritance, `DuplicateHandle` and
waits do not understand, and every kernel32 file function would need a second branch. That half-working state was not built.

- Smallest next step for applications: the Files app calls the `ShzSmb*` functions below (browse, open, read, write, copy,
  rename, delete); an editor opens a share file by copying it to a local temporary file and copying it back on save.
- Real UNC support: a redirector file system in Kernel64 that forwards IRPs of `\??\UNC\...` to a user-space service over
  a port (the service would host this library). That is kernel work.

## Commands (`net.exe`)

```
net view \\server [/user:U]                     disk, print and IPC shares of a server (names ending in $ are not shown)
net use                                         remembered connections
net use \\server\share [password|*] [/user:[domain\]U] [/encrypt] [/guestok]
net use \\server\share /delete  |  net use * /delete
net dir \\server\share[\dir][\*.txt]
net copy <source> <destination> [/y]            either side or both may be \\server\share\...; /y overwrites
net type | md | rd | del \\server\share\path
net ren \\server\share\path <new path relative to the share>
net register | unregister                       MPR provider (administrator)
options: /password:text  /encrypt  /guestok  /dialect:2.1|3.0|3.02|3.11
```

`net dir`, `copy`, `type`, `md`, `rd`, `del`, `ren` do not exist in Windows' `net`; Windows uses UNC paths for them.
Drive letters (`net use Z: ...`) are not supported. A port other than 445 is written `\\server@4450\share`. A password
given on a command line can be seen by other processes; leave it out (or write `*`) to be asked. Whether typing is hidden
depends on the console host honouring `ENABLE_ECHO_INPUT`.

Without `/user` and without a remembered connection the logon is anonymous (there is no "current Windows user" to send).

## API (what a Files app uses)

Include `shzsmb.h`, link `-lshzsmb`. Every function returns a Win32 error code.

```c
SHZSMB_OPTIONS o = {0};
o.user = L"DOMAIN\\name"; o.password = typed;              /* omit both to use a "net use" connection */
SHZSMB_SHARE *s;
DWORD e = ShzSmbConnect(L"\\\\nas\\media", &o, &s);         /* ERROR_LOGON_FAILURE, ERROR_BAD_NET_NAME, ... */
ShzSmbList(s, L"photos", L"*", on_entry, ctx);              /* WIN32_FIND_DATAW per entry */
ShzSmbCopyToLocal(s, L"photos\\a.jpg", L"C:\\Temp\\a.jpg", TRUE);
ShzSmbDisconnect(s);
```

- Server browser: `ShzSmbEnumShares(L"\\\\nas", &o, callback, ctx)`.
- Files: `ShzSmbOpen / Read / Write / SetEndOfFile / FileSize / CloseFile`; offsets are explicit.
- Names: `ShzSmbStat, CreateDirectory, RemoveDirectory, Delete, Rename, CopyToLocal, CopyFromLocal`.
- Remembered connections: `ShzSmbUseAdd, UseDelete, UseEnum`. `ShzSmbGetInfo` gives dialect, signing, encryption, guest.
- A share object is one TCP connection with one request in flight; calls on it are serialised. Use a second object for a
  background copy. The `ShzSmbList` callback must not call functions of the same share object. A lost connection is not re-established: the calls fail with `ERROR_NETNAME_DELETED`; connect again.
- Calls block (30 s per network operation by default): do not make them on a window's thread.

### WNet (mpr.dll)

`shzsmb.dll` is also an MPR network provider (`NPAddConnection`, `NPCancelConnection`, `NPOpenEnum` /
`NPEnumResource`), so `WNetAddConnection2W`, `WNetCancelConnection2W` and `WNetOpenEnumW` work after
`ShzSmbRegisterProvider()` (or `net register`) in processes that load `mpr.dll` afterwards. The registry is memory only and
registration is **not** done at boot: `T_MPR_PROVIDER` asserts that no provider is registered. Browsing the network for
servers is not implemented (enumeration needs `\\server`), and `WNetGetConnectionW` has no local device to look up.
The pinned Wine `mpr.dll` answers `WNetGetUserW` with the local account without asking providers, its connected enumeration
reports an empty `lpLocalName` and no comment.

## Security

- Sessions that used a password sign every request and accept only correctly signed replies (or sealed ones when
  encrypting); interim `STATUS_PENDING` replies are the one exception the protocol allows. 3.1.1 keys include the
  pre-authentication hash; 3.0 and 3.0.2 negotiations are re-checked with `FSCTL_VALIDATE_NEGOTIATE_INFO`. SMB 2.1 has no
  such check, so an attacker on the path can force it; require encryption, or set `min_dialect` / `/dialect:3.11`, where
  that matters.
- A password logon that the server answers with guest access is refused unless `/guestok` / `SHZSMB_ALLOW_GUEST`.
- Guest and anonymous sessions are neither signed nor encrypted (they have no usable key).
- Remembered connections are `HKCU\Software\ShizukuOS\SMB\Connections` (volatile, per account): share, user, domain,
  the `/encrypt` and `/guestok` choices and the NTLMv2 key. The key is not the password, but it is enough to log on as that user with that domain name.
- Server data is length-checked; names containing `\`, `/` or NUL in a listing end the connection.

## Not implemented

SMB1, Kerberos (domain controllers that refuse NTLM will not work), DFS referrals, leases/oplocks and change
notification, byte-range locks, ACLs and extended attributes, symbolic-link following, multichannel, compression, printing,
server side. No test against a real Windows server has been made.

## Tests

- `python3 shizukudos/win64/dlls/shzsmb/host_tests/run.py` — unit tests (MS-NLMP 4.2.4 values, RFC 1320 / 4493 vectors) under
  ASan/UBSan; with `--server 127.0.0.1:PORT --password ...` also interoperability for all four dialects, tampered replies,
  and mutation fuzzing of the client against a recorded server. The server needs shares `share` (the user), `public` (guest
  ok), `secret` (`server smb encrypt = required`) and `hidden$`, and `map to guest = Bad User`; `run_k64_smb.py` contains
  a complete configuration.
- `python3 shizukudos/tests/run_k64_smb.py --out build/verify/smb` — `T_SMB.EXE` in Kernel64 under QEMU (`restrict=on`,
  forwarded to a private `smbd`): library, `net.exe` in child processes, `WNet*` through `mpr.dll`.
