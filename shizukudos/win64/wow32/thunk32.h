/* SPDX-License-Identifier: GPL-2.0-only
 * Shared by the system call thunks of the 32-bit ntdll (generated and hand-written): the raw call and the 64-bit forms
 * of the NT structures whose layout depends on the pointer size. */
#ifndef SHZ_WOW32_THUNK_H
#define SHZ_WOW32_THUNK_H
#include <stdint.h>
#include <stddef.h>
#include "../../abi/wow64.h"

#define SX(x) ((uint64_t)(int64_t)(int32_t)(x))          /* handles: -1 / -2 stay the pseudo handles */
#define PTR(x) ((uint64_t)(uintptr_t)(x))

static inline __attribute__((always_inline)) int32_t shz_sys32(uint32_t number, const uint64_t *args)
{
    int32_t status;
    __asm__ volatile("int %2" : "=a"(status), "+d"(args) : "i"(SHZ_WOW_VECTOR), "a"(number) : "ecx", "memory");
    return status;
}

struct ustr32 { uint16_t length, maximum; uint32_t buffer; };
struct ustr64 { uint16_t length, maximum; uint32_t pad; uint64_t buffer; };
struct oa32 { uint32_t length, root, name, attributes, security, qos; };
struct oa64 { uint32_t length, pad0; uint64_t root, name; uint32_t attributes, pad1; uint64_t security, qos; struct ustr64 ustr; };
struct cid64 { uint64_t process, thread; };

static inline uint64_t widen_us(uintptr_t from, struct ustr64 *to)
{
    const struct ustr32 *u = (const struct ustr32 *)from;
    if (!u) return 0;
    to->length = u->length;
    to->maximum = u->maximum;
    to->pad = 0;
    to->buffer = u->buffer;
    return PTR(to);
}

static inline uint64_t widen_oa(uintptr_t from, struct oa64 *to)
{
    const struct oa32 *o = (const struct oa32 *)from;
    if (!o) return 0;
    to->length = o->length == sizeof *o ? offsetof(struct oa64, ustr) : 0;  /* a wrong length stays wrong */
    to->pad0 = to->pad1 = 0;
    to->root = SX(o->root);
    to->name = widen_us(o->name, &to->ustr);
    to->attributes = o->attributes;
    to->security = o->security;      /* a self-relative descriptor reads the same; an absolute one is not converted */
    to->qos = o->qos;
    return PTR(to);
}

static inline uint64_t widen_cid(uintptr_t from, struct cid64 *to)
{
    const uint32_t *c = (const uint32_t *)from;
    if (!c) return 0;
    to->process = c[0];
    to->thread = c[1];
    return PTR(to);
}
#endif
