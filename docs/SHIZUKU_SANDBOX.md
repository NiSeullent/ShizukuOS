# Sandbox (샌드박스): design and status

A separate space behind its own password, with its own files, programs, settings and clipboard, enforced by
Kernel64. Own name and artwork; nothing is taken from another vendor.

## Status (work in progress, paused 2026-12-30)

Evidence level: **SOURCE only**. Nothing below has been built or run. Do not describe any of it as working.

| Part | State |
| --- | --- |
| `abi/shz_box.h`, `kernel64/box.c`, `box.h` (box table, NtShzBox 0x95) | written |
| Walls: files, directory watches, registry hive, processes by handle, loader inherit and guard, teardown and wipe, object names, system calls | written |
| `gfx_auth.h` split into "visible on screen" and "programmatic access" | written |
| `gin_user_chose`, `gin_idle_ms`, injected-input check, hot-key rule (`gfx_input.c`) | **missing** (the kernel does not link: `gin_user_chose`) |
| `gfx_box_raise`, `foreground_changed`, boxed limits on shell window, appearance, desktop print (`gfx_wm.c`) | missing |
| Private clipboard per box, `gclip_box_clear` (`gfx_clip.c`) | missing |
| Process and module lists filtered (`sysk32_proc.c`) | missing |
| Encrypted vault, `SANDBOX.EXE`, icon, launcher entry, hide option | missing |
| Tests (vault, wrong password, power cut, hostile guest program) | missing |

Host tests run before the first change already failed on `main`'s code: several need a clang ASan runtime that the
container lacks, `kernel64/tests/test_saw_host.py` does not link (`vad_lock`) and
`kernel64/tests/test_written_coverage_host.py` does not compile. `test_archive_source.py` and
`test_blk_authority.py` passed. Host tests that link `gfx_auth.h` will need a `shz_auth_process_visible` stub.

## Kernel rules

* Box files live in RAM under `C:\SHZ\BOXES\B<key>`. A boxed program reads `C:\SHZ` (not `BOXES`, `ACCOUNTS`),
  reads and writes its own box, and nothing else. The host reaches into no box except as its owner.
* HKCU of a boxed program is a private hive `\REGISTRY\USER\SHZBOX-<key>`; HKLM is read-only for it.
* Boxed programs have their own object names, see only their box's processes and windows, and cannot use drivers,
  raw disks, named pipes, GPU contexts or SendInput. The network is off unless the owner allows it.
* Only the boot-archive `SANDBOX.EXE` may create a box. The loader guards it: no other process can use a handle to
  it or see its windows through the window API, and its environment and directory are built by the kernel.
* The screen still shows every window the account policy allows, so the person can click box windows.
* When the owner dies or destroys the box, its programs end and its files and hive are wiped.

## Vault plan

PBKDF2-HMAC-SHA256 (600000 rounds, Mbed TLS) wraps a random 256-bit master key with AES-256-GCM; an optional
recovery key has its own slot. Two header slots and two index slots with sequence numbers, immutable file blobs with
chunked AES-GCM, write then flush then switch, so a power cut leaves the previous state. A wrong password gives the
same failure and decrypts nothing. Keys are zeroed on lock. The vault core is portable C so host tests can inject a
power cut at every write. **A forgotten password without a recovery key means the data is lost**, and the app must
say so.

## App plan

`win64/apps/sandbox` (appkit, Korean): set-up, lock screen, 앱 / 파일 / 설정 tabs, import and export, save changed
files every few seconds, auto-lock on idle and close, throwaway mode, network and clipboard switches, password
change, vault deletion, hiding the launcher entry (coordinate with the shell's catalog).

## Not protected against (to be confirmed by tests)

A compromised kernel; offline guessing of a weak password; rollback of the whole vault to an older copy; blob
count and sizes; RAM after power-off; old blocks on flash; host programs imitating the lock screen; a box program
imitating host windows; the global atom table as a channel between box and host.
