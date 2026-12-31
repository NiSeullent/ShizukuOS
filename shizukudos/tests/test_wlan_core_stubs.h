/* SPDX-License-Identifier: GPL-2.0-only
 * Stands in for kernel64/nic.h (and everything it pulls in) when test_wlan_core.py builds wlan_core.c for the host. */
#ifndef K64_NIC_H
#define K64_NIC_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { int unused; } pci_dev_t;
typedef struct process process_t;
typedef struct kobject { int refs; union { struct { process_t *p; } proc; } u; } kobject_t;
struct process { int used, teardown, terminated; kobject_t *object; void *token; int admin;
                 int pid; uint64_t saw_generation, parent_pid, parent_generation; const char *image; uint64_t image_base; };
struct regs { int unused; };

#define STATUS_SUCCESS ((int32_t)0)
#define STATUS_TIMEOUT ((int32_t)0x102)
#define STATUS_ACCESS_VIOLATION ((int32_t)0xC0000005)
#define STATUS_INVALID_PARAMETER ((int32_t)0xC000000D)
#define STATUS_NO_MEMORY ((int32_t)0xC0000017)
#define STATUS_ACCESS_DENIED ((int32_t)0xC0000022)
#define STATUS_BUFFER_TOO_SMALL ((int32_t)0xC0000023)
#define STATUS_UNSUCCESSFUL ((int32_t)0xC0000001)
#define STATUS_INVALID_SYSTEM_SERVICE ((int32_t)0xC000001C)

#define kmalloc(n) malloc(n)
#define kfree(p) free(p)
#define kprintf(...) ((void)0)

extern uint64_t t_now;
extern int t_locked, t_bounces;
static inline void net_lock(void) { if (t_locked++) abort(); }
static inline void net_unlock(void) { if (--t_locked) abort(); }
static inline void net_sleep(uint32_t ms) { t_now += ms ? ms : 1; }
static inline void net_wake_all(void) { }
static inline uint64_t net_now(void) { return t_now; }
static inline int net_current_terminating(void) { return 0; }
static inline int net_ensure_init(void) { return 0; }
static inline void ob_ref(kobject_t *o) { ++o->refs; }
static inline void ob_deref(kobject_t *o) { if (!o->refs--) abort(); }
static inline int copy_from_user(process_t *p, void *dst, uint64_t uva, uint64_t n)
{
    if (!uva) return -1;
    memcpy(dst, (const void *)(uintptr_t)uva, n);
    return 0;
}
static inline int copy_to_user(process_t *p, uint64_t uva, const void *src, uint64_t n)
{
    if (!uva) return -1;
    memcpy((void *)(uintptr_t)uva, src, n);
    return 0;
}

/* the file system, as far as wlan_core.c looks at it */
enum { FSB_RAM = 0, FSB_DISK = 1 };
typedef struct { int is_dir, readonly, backing; } fsnode_t;
fsnode_t *fs_lookup(const char *path);
#endif
