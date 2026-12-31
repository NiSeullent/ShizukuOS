# Sandbox (샌드박스)

A separate space behind its own password, with its own files, programs, settings and clipboard, enforced by
Kernel64. Own name and artwork; nothing is taken from another vendor.

**A forgotten password without the recovery key means the data is lost.** Nobody can recover it.

## Using it

Open 샌드박스 from the app list or search (`sandbox.exe`). The first time, set a password; a recovery key is
offered and shown once. After unlocking:

* **앱**: bundled programs run inside the box.
* **파일**: import (copy or move), export, open, delete. Files a box program writes appear here.
* **설정**: network on/off (off by default), shared clipboard (private by default), lock on minimise, auto-lock
  (30 s, 1 min default, 5 min, never; it also locks when the screen is locked), hide from the app list and search (from the next sign-in; typing
  `sandbox.exe` in search still opens it), change password, new recovery key, delete the Sandbox.
* **일회용**: a box with no vault. Everything in it is gone when it closes.

On an installed system the vault is in the account's profile (`AppData\Roaming\SHZ\Sandbox`). In a live session
there is no profile: the vault is in memory and is gone at power off, and the window says so.

## Status

Evidence: **GUEST_RUN** (QEMU TCG, one CPU). Not run on real hardware or under KVM.

| What | Evidence | How |
| --- | --- | --- |
| Vault: wrong password, tamper, truncation, recovery key, password change, delete, no plaintext, power cut at every write | HOST_TESTED (ASan, UBSan) | `shizukudos/tests/test_sandbox_vault.py` |
| A hostile program in a real box reaches no file, process, registry value, clipboard, window, screen, input, named object, socket or box control outside; its starter cannot read or end SANDBOX.EXE; outside screen capture shows Sandbox as black | GUEST_RUN | `shizukudos/tests/run_k64_sandbox.py` |
| Installed system, standard account: create vault, save a note from the editor inside the box, cut power, sign in again, wrong password refused, note opens; no password, file name or content readable on the disk image | GUEST_RUN, checked by hand | `tests/installed_vm.py mkdisk`, then drive the desktop |
| Auto-lock, minimise and reopen, hide from search | GUEST_RUN, checked by hand | same |

Not yet tried in a guest: recovery-key unlock, password change and deletion (the vault functions behind them are
host tested), network and clipboard switches turned on, and import or export of large files.

## How it is built

* `abi/shz_box.h`, `kernel64/box.c`: the box table and `NtShzBox` (0x95). Box files live in RAM under
  `C:\SHZ\BOXES\B<key>`, so nothing a box writes reaches a disk unless SANDBOX.EXE encrypts it.
* `win64/apps/sandbox/`: `vault.c` (portable encryption and storage), `store.c` (Win32 files, box to vault copy
  every few seconds), `main.c` (window), `platform.c` (Mbed TLS hooks).

### Kernel rules

* A boxed program reads `C:\SHZ` (not `BOXES` or `ACCOUNTS`), reads and writes its own box, and no other file or
  drive. The host reaches into no box except as its owner.
* System calls are an allow list.
* HKCU is a private hive; HKLM is read only.
* It has its own object names, sees only its box's processes and windows, cannot capture the screen, inject
  input, or use drivers, raw disks, named pipes or GPU contexts, and reaches the network only if the owner allows.
* While Sandbox or a box window is in front, outside programs cannot read key states, and what was typed is not
  reported to them afterwards.
* Only the boot-archive `SANDBOX.EXE` may create a box. The loader guards it: no other program can use a handle to
  it or to its windows, and its environment and directory are built by the kernel.
* When the owner destroys the box or dies, its programs end and its files and hive are wiped.

### Vault

PBKDF2-HMAC-SHA256 (600000 rounds, Mbed TLS) wraps a random 256-bit master key with AES-256-GCM; the recovery
key has its own slot. Two header slots and two index slots with sequence numbers, immutable file blobs with
chunked AES-GCM, write then flush then switch, so a power cut leaves the previous state. Keys are zeroed on lock.

## Limits

* Locking closes the box programs. One that does not close within 3 seconds (for example while asking about an
  unsaved document) is ended, and what it had not saved is lost.
* Box files persist; the box's registry hive does not. Settings a program keeps in the registry reset at each lock.
* Everything in an open box is in memory, so RAM limits how much it can hold; at most 2048 files and folders.
* Changes are saved every few seconds. A power cut can lose the last few seconds of work.
* Sandbox and box windows do not appear in the Dock. Reopen a minimised Sandbox from search.
* Exported files are not encrypted.

## Not protected against

A compromised kernel or boot chain; offline guessing of a weak password by someone who has the disk; rollback of
the whole vault to an older copy; the number and sizes of the stored files; RAM read after power off; old blocks
on flash storage; a program imitating the lock screen; a box program imitating outside windows; the timing of
keystrokes (an outside program can see when input last happened, not which keys); the global atom table as a
channel between box and outside.
