# ShizukuVM

ShizukuOS's own virtual machine program: create a machine, attach an ISO, see and control its screen in a window,
and stop, save, snapshot and restart it.

## Parts

| Part | Where | Rights |
| --- | --- | --- |
| CPU virtualization | `shizukudos/kernel64/shvm*.c`, ABI `shizukudos/abi/shz_vm.h` | kernel |
| Device models (one process per machine) | `shizukudos/win64/apps/shzvmm` | the user's own, no more |
| Window app | `shizukudos/win64/apps/shzvm` (launcher entry "가상 머신") | the user's own |

The kernel only creates machines, maps their memory and runs the virtual CPU (`NtShzVmQuery/Create/Map/Run`,
numbers 0x130-0x133). Everything that parses what the guest wrote (disk, network, video, sound, input) runs in
`shzvmm.exe`, so a bug there takes down one machine and not the system.

The window app and the machine process talk over a kernel port (`docs/SERVICES.md`): the app sends one unnamed
section for the screen and then commands and input. The machine process accepts messages only from the process
that started it, using the sender id the kernel reports.

## What a guest can reach

- Only the pages the kernel mapped into its nested page tables. Every port access and every address without memory
  goes back to `shzvmm.exe` as data.
- The network only through the NAT inside `shzvmm.exe`.
- Files only as its own virtual disk and ISO.

Before offering virtual machines the kernel runs a test guest with paging off and refuses if the nested tables are
not walked. QEMU's TCG before 9.2 has that fault: such a guest reads host memory.

`shzvmm.exe` still runs with the signed-in user's rights. A guest that breaks into it gets what that user has.
It is not sandboxed further yet.

## Devices the guest sees

i440FX/PIIX3, IDE disk and DVD drive, standard VGA, virtio-net (legacy), AC'97, PIC, PIT, CMOS, PS/2, one serial
port. Firmware is SeaBIOS and SeaVGABIOS (LGPL-3.0, pinned in `upstream/manifest.json`), shipped in `\SHZ\VM\`
with their source packages.

## Processors

AMD-V with nested paging (`kernel64/shvm_svm.c`) and Intel VT-x with EPT and unrestricted guest
(`kernel64/shvm_vmx.c`) sit behind the same ABI. On Intel the processor is in VMX operation only while a guest runs
(VMXON to VMXOFF around each entry, interrupts off), so the rest of the system is unaffected. A guest task switch
(32-bit task gates, which Linux uses only for a double fault) stops the machine with an error.

## Testing

AMD: QEMU 9.2 or later with `-cpu max` (TCG gives AMD SVM with nested paging):

    python3 shizukudos/tests/run_k64_shzvm.py --qemu <qemu-system-x86_64> --iso Core-current.iso --out DIR

Intel: QEMU's TCG has no VT-x, so Bochs with a Haswell CPU model is used (needs `bochs bochs-x isolinux
syslinux-common xorriso xvfb`):

    python3 shizukudos/tests/run_k64_shzvm_bochs.py --iso Core-current.iso --out DIR

The window app on an installed system: `shizukudos/tests/installed_vm.py` with `QEMU=...` and
`QEMU_ARGS="-cpu max"`.

## Evidence and limits

- GUEST_RUN, AMD (QEMU 9.2 TCG, nested): Tiny Core Linux boots from its ISO to a shell; keyboard input; save to disk
  and resume; reboot from inside the guest.
- GUEST_RUN, Intel (Bochs 2.7, Haswell model, headless only): 32-bit Tiny Core and 64-bit CorePure64 boot from their
  ISOs to a shell. The window app, save and resume have not been run on Intel.
- HARDWARE: nothing has run on a real PC.
- One virtual processor per machine, no USB, no 3D acceleration, no shared folders or clipboard.
- A state saved on AMD has not been resumed on Intel, or the other way round.
- Without an installation, `C:` is memory and cannot hold a saved state of a large guest.
- Seen once in eight tries on 2 Jan 2027: after resuming a machine saved at its shell prompt, typed keys did not
  show. Seven other resumes took input; cause not found.
