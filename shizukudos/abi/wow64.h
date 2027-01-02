/* SPDX-License-Identifier: GPL-2.0-only
 * How 32-bit (x86) programs talk to Kernel64, shared by the kernel and the 32-bit runtime libraries.
 *
 * System call: `int 0x3e`, EAX = the call number of kernel64/ntsys.h, EDX = address of an array of uint64_t arguments
 * in the order of the 64-bit prototype; EAX returns the NTSTATUS. The 32-bit ntdll builds the array and rebuilds
 * pointer-sized structures in their 64-bit form; the kernel writes the I/O status block of such a process in its
 * 32-bit form, because asynchronous I/O completes after the call has returned.
 */
#ifndef SHZ_ABI_WOW64_H
#define SHZ_ABI_WOW64_H

#define SHZ_WOW_VECTOR 0x3e
#define SHZ_WOW_MAX_ARGS 16          /* NtCreateNamedPipeFile has 14 */

#define SHZ_WOW_USER_CS 0x3b         /* ring 3, 32-bit code */
#define SHZ_WOW_USER_FS 0x43         /* ring 3 data, base = the 32-bit TEB, limit one page */
#define SHZ_USER_DS 0x1b             /* ring 3 data, flat */

#define SHZ_BOOT_GDT_ENTRIES 9u         /* kernel64/arch.c: the boot CPU's GDT, including the two 32-bit entries */
#endif
