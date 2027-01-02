/* SPDX-License-Identifier: GPL-2.0-only
 * 32-bit (x86) programs on Kernel64, "WoW64": what the loader and process code need from wow64.c. The system call and
 * segment convention is abi/wow64.h.
 *
 * Why in the kernel: only ring 0 can provide the compatibility-mode segments, build the 32-bit process environment
 * before the first user instruction (the loader is already in the kernel) and complete asynchronous I/O into a 32-bit
 * I/O status block. Everything else (widening system call arguments) is done by the 32-bit ntdll in user mode.
 */
#ifndef SHZ_K64_WOW64_H
#define SHZ_K64_WOW64_H
#include "proc_internal.h"
#include "fs.h"

#define WOW_USER_TOP 0x7ffe0000ull      /* the 2 GiB user range of a 32-bit program (LARGE_ADDRESS_AWARE is not honoured) */
#define WOW_TEB_BYTES 0x2000ull

int wow_image_is_x86(fsnode_t *node);                                   /* PE with Machine == I386 */
uint64_t wow_alloc_teb(process_t *p, uint64_t stack_base, uint64_t stack_limit, uint64_t tid);
/* The stdcall frame a 32-bit entry routine of two arguments sees: [esp] return address 0, then a, b. Returns ESP or 0. */
uint64_t wow_start_frame(process_t *p, uint64_t stack_top, uint64_t a, uint64_t b);
static inline unsigned proc_ptr_size(const process_t *p) { return p->wow ? 4u : 8u; }

#endif
