/* SPDX-License-Identifier: GPL-2.0-only
 * Syscall extension dispatch: numbers >= 0x50 are routed by range to the subsystem that owns them. Every subsystem
 * overrides its weak handler below from its own file (registry.c, gfx*.c, net*.c, ...), so adding a subsystem never
 * edits shared code. A number inside a range but unknown to the owner returns STATUS_INVALID_SYSTEM_SERVICE.
 */
#include "update_slots.h"
#include "proc_internal.h"

#define EXT_WEAK(name) int32_t __attribute__((weak)) name(process_t *cur, struct regs *r, uint32_t num, uint64_t a1, \
                                                           uint64_t a2, uint64_t a3, uint64_t a4) \
    { (void)cur; (void)r; (void)num; (void)a1; (void)a2; (void)a3; (void)a4; return STATUS_NOT_IMPLEMENTED; }

EXT_WEAK(sys_ext_registry)
EXT_WEAK(sys_ext_graphics)
EXT_WEAK(sys_ext_net)
EXT_WEAK(sys_ext_k32)
EXT_WEAK(sys_ext_wlan)                /* Wi-Fi control 0x95 (kernel64/wlan_core.c) */
EXT_WEAK(sys_ext_fw)                  /* host firewall 0x97 (kernel64/net_fw.c) */
EXT_WEAK(sys_ext_misc)
EXT_WEAK(sys_ext_gpu)
EXT_WEAK(sys_ext_setup)
EXT_WEAK(sys_ext_blk)
EXT_WEAK(sys_ext_ntdrv)
EXT_WEAK(sys_ext_audio)               /* audio 0xda-0xdf (kernel64/audio.c) */
EXT_WEAK(sys_ext_capture)             /* NtShzSound ops 0x10-0x1f (kernel64/audio_capture.c) */
EXT_WEAK(sys_ext_ipc)                 /* IPC / process model 0xc0-0xcf and 0x100-0x10f (kernel64/ipc_core.c) */
EXT_WEAK(sys_ext_saw)
__attribute__((weak)) int32_t sys_ext_box(process_t *cur, uint64_t arg, uint64_t bytes) { (void)cur; (void)arg; (void)bytes; return STATUS_NOT_SUPPORTED; }
EXT_WEAK(sys_ext_bt)                  /* Bluetooth service, 0x110 (kernel64/bthci.c) */
EXT_WEAK(sys_ext_vm)                  /* ShizukuVM 0x130-0x13f (kernel64/shvm.c) */
EXT_WEAK(sys_ext_camera)

int32_t sysext_dispatch(process_t *cur, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
    if (num == SYS_NtShzBluetooth) return sys_ext_bt(cur, r, num, a1, a2, a3, a4);
    if (num == SYS_NtShzUpdate) return k64_update_syscall(cur, (uint32_t)a1, a2, a3, a4);
    if (num == SYS_NtShzSaw) return sys_ext_saw(cur, r, num, a1, a2, a3, a4);
    if (num == SYS_NtShzBox) return sys_ext_box(cur, a1, a2);     /* sandbox compartments (box.c) */
    if (num == SYS_NtShzCamera) return sys_ext_camera(cur, r, num, a1, a2, a3, a4);
    if (num >= 0x50 && num < 0x60) return sys_ext_registry(cur, r, num, a1, a2, a3, a4);
    if (num >= 0x60 && num < 0x80) return sys_ext_graphics(cur, r, num, a1, a2, a3, a4);
    if (num >= 0x80 && num < 0x90) return sys_ext_net(cur, r, num, a1, a2, a3, a4);
    if (num == SYS_NtShzWlan) return sys_ext_wlan(cur, r, num, a1, a2, a3, a4);   /* inside the kernel32 range */
    if (num == SYS_NtShzFirewall) return sys_ext_fw(cur, r, num, a1, a2, a3, a4);
    if (num >= 0x90 && num < 0xa0) return sys_ext_k32(cur, r, num, a1, a2, a3, a4);
    if (num >= 0xa0 && num < 0xb0) return sys_ext_misc(cur, r, num, a1, a2, a3, a4);
    if (num == 0xda && a1 >= 0x10 && a1 < 0x20) return sys_ext_capture(cur, r, num, a1, a2, a3, a4);
    if (num >= 0xda && num < 0xe0) return sys_ext_audio(cur, r, num, a1, a2, a3, a4);   /* before the gpu range 0xd0-0xdf */
    if ((num >= 0xd0 && num < 0xe0) || (num >= 0x110 && num < 0x120)) return sys_ext_gpu(cur, r, num, a1, a2, a3, a4);
    if (num >= 0xb0 && num < 0xc0) return sys_ext_setup(cur, r, num, a1, a2, a3, a4);
    if (num >= 0xe0 && num < 0xf0) return sys_ext_ntdrv(cur, r, num, a1, a2, a3, a4);   /* NT driver host */
    if (num >= 0xf0 && num < 0x100) return sys_ext_blk(cur, r, num, a1, a2, a3, a4);
    if ((num >= 0xc0 && num < 0xd0) || (num >= 0x100 && num < 0x110)) return sys_ext_ipc(cur, r, num, a1, a2, a3, a4);
    if (num >= 0x130 && num < 0x140) return sys_ext_vm(cur, r, num, a1, a2, a3, a4);
    return STATUS_INVALID_SYSTEM_SERVICE;
}
