/* SPDX-License-Identifier: GPL-2.0-only
 * System calls of the 32-bit ntdll whose structures hold pointers or SIZE_T, so a table line cannot describe them: each
 * calls the kernel with the x64 form (kernel64 reads only that one) and converts here, in user mode. A class that has no
 * pointer-sized field goes through unchanged; the kernel answers unknown classes itself.
 * The other thunks are generated from syscalls32.tbl by gen_thunks32.py. */
#include "thunk32.h"
#include "syscalls32_numbers.h"

#define ST_LENGTH_MISMATCH ((int32_t)0xC0000004)
#define ST_INVALID_CLASS ((int32_t)0xC0000003)
#define ST_INVALID_PARAMETER ((int32_t)0xC000000D)
#define ST_NAME_INVALID ((int32_t)0xC0000033)
#define SELF ((uint64_t)(int64_t)-1)

#define CALL(name, ...) shz_sys32(SHZ_SYS_##name, (const uint64_t[]){ __VA_ARGS__ })

static void set32(uintptr_t at, uint32_t v) { if (at) *(uint32_t *)at = v; }
static void copy(void *to, const void *from, uint32_t n) { __builtin_memcpy(to, from, n); }

/* Hands a converted result to the caller: ReturnLength is always reported, the data only if it fits. */
static int32_t put(uintptr_t buf, uintptr_t len, uintptr_t retlen, const void *v, uint32_t n)
{
    set32(retlen, n);
    if (len < n) return ST_LENGTH_MISMATCH;
    copy((void *)buf, v, n);
    return 0;
}

int32_t __stdcall NtWaitForMultipleObjects(uintptr_t count, uintptr_t handles, uintptr_t type, uintptr_t alertable, uintptr_t timeout)
{
    uint64_t wide[64];
    uint32_t i;
    if (!count || count > 64) return ST_INVALID_PARAMETER;
    for (i = 0; i < count; ++i) wide[i] = SX(((const uint32_t *)handles)[i]);
    return CALL(NtWaitForMultipleObjects, count, PTR(wide), type, alertable, timeout);
}

int32_t __stdcall NtQueryVirtualMemory(uintptr_t h, uintptr_t base, uintptr_t cls, uintptr_t buf, uintptr_t len, uintptr_t retlen)
{
    uint64_t n = 0;
    int32_t st;
    if (cls == 0) {                                  /* MEMORY_BASIC_INFORMATION: 48 bytes on x64, 28 here */
        struct { uint64_t base, alloc_base; uint32_t alloc_prot, pad0; uint64_t size; uint32_t state, prot, type, pad1; } m;
        uint32_t out[7];
        if (len < sizeof out) return ST_LENGTH_MISMATCH;
        if (base >= 0x7ffe0000u) return ST_INVALID_PARAMETER;          /* above what a 32-bit process can use */
        st = CALL(NtQueryVirtualMemory, SX(h), base, cls, PTR(&m), sizeof m, 0);
        if (st) return st;
        out[0] = (uint32_t)m.base;
        out[1] = (uint32_t)m.alloc_base;
        out[2] = m.alloc_prot;
        out[3] = m.size > 0x7ffe0000u - out[0] ? 0x7ffe0000u - out[0] : (uint32_t)m.size;
        out[4] = m.state;
        out[5] = m.prot;
        out[6] = m.type;
        copy((void *)buf, out, sizeof out);
        set32(retlen, sizeof out);
        return 0;
    }
    if (cls == 4) {                                  /* MemoryWorkingSetExInformation: {PVOID, ULONG_PTR}[] */
        uint32_t *e = (uint32_t *)buf, i, count = len / 8;
        if (!count) return ST_LENGTH_MISMATCH;
        for (i = 0; i < count; ++i) {
            uint64_t pair[2] = { e[2 * i], 0 };
            st = CALL(NtQueryVirtualMemory, SX(h), base, cls, PTR(pair), sizeof pair, 0);
            if (st) return st;
            e[2 * i + 1] = (uint32_t)pair[1];
        }
        set32(retlen, count * 8);
        return 0;
    }
    st = CALL(NtQueryVirtualMemory, SX(h), base, cls, buf, len, PTR(&n));
    if (!st) set32(retlen, (uint32_t)n);
    return st;
}

int32_t __stdcall NtQueryInformationProcess(uintptr_t h, uintptr_t cls, uintptr_t buf, uintptr_t len, uintptr_t retlen)
{
    int32_t st;
    if (cls == 26) {                                 /* ProcessWow64Information: 8 -> 4 bytes */
        uint64_t peb = 0;
        st = CALL(NtQueryInformationProcess, SX(h), 26, PTR(&peb), sizeof peb, 0);
        if (st) return st;
        {
            const uint32_t peb32 = (uint32_t)peb;
            return put(buf, len, retlen, &peb32, 4);
        }
    }
    if (cls == 0) {                                  /* PROCESS_BASIC_INFORMATION (48 -> 24) */
        uint64_t b[6];
        uint32_t out[6], i;
        st = CALL(NtQueryInformationProcess, SX(h), 0, PTR(b), sizeof b, 0);
        if (st) return st;
        for (i = 0; i < 6; ++i) out[i] = (uint32_t)b[i];
        return put(buf, len, retlen, out, sizeof out);
    }
    if (cls == 27 || cls == 43) {                    /* UNICODE_STRING followed by the image path */
        uint64_t t[80];
        const struct ustr64 *u = (const struct ustr64 *)t;
        struct ustr32 *o = (struct ustr32 *)buf;
        uint32_t need;
        st = CALL(NtQueryInformationProcess, SX(h), cls, PTR(t), sizeof t, 0);
        if (st) return st;
        need = sizeof *o + u->length + 2;
        set32(retlen, need);
        if (len < need) return ST_LENGTH_MISMATCH;
        o->length = u->length;
        o->maximum = (uint16_t)(u->length + 2);
        o->buffer = (uint32_t)(buf + sizeof *o);
        copy(o + 1, t + 2, u->length + 2u);
        return 0;
    }
    return CALL(NtQueryInformationProcess, SX(h), cls, buf, len, retlen);
}

int32_t __stdcall NtQueryInformationThread(uintptr_t h, uintptr_t cls, uintptr_t buf, uintptr_t len, uintptr_t retlen)
{
    if (cls == 0) {                                  /* THREAD_BASIC_INFORMATION (48 -> 28) */
        struct { uint64_t status, teb, pid, tid, affinity; uint32_t priority, base; } b;
        uint32_t out[7];
        const int32_t st = CALL(NtQueryInformationThread, SX(h), 0, PTR(&b), sizeof b, 0);
        if (st) return st;
        out[0] = (uint32_t)b.status;
        out[1] = (uint32_t)b.teb;
        out[2] = (uint32_t)b.pid;
        out[3] = (uint32_t)b.tid;
        out[4] = (uint32_t)b.affinity;
        out[5] = b.priority;
        out[6] = b.base;
        return put(buf, len, retlen, out, sizeof out);
    }
    return CALL(NtQueryInformationThread, SX(h), cls, buf, len, retlen);
}

int32_t __stdcall NtSetInformationThread(uintptr_t h, uintptr_t cls, uintptr_t buf, uintptr_t len)
{
    if (cls == 4) {                                  /* ThreadAffinityMask: KAFFINITY */
        uint64_t mask;
        if (len != 4) return ST_LENGTH_MISMATCH;
        mask = *(const uint32_t *)buf;
        return CALL(NtSetInformationThread, SX(h), cls, PTR(&mask), sizeof mask);
    }
    return CALL(NtSetInformationThread, SX(h), cls, buf, len);
}

int32_t __stdcall NtSetInformationFile(uintptr_t h, uintptr_t iosb, uintptr_t buf, uintptr_t len, uintptr_t cls)
{
    const uint32_t *in = (const uint32_t *)buf;
    if (cls == 10 || cls == 11 || cls == 65 || cls == 72) {           /* rename and link: {flags, root, length, name} */
        uint64_t wide[(20 + 2048) / 8 + 1];
        uint8_t *o = (uint8_t *)wide;
        uint32_t bytes;
        if (len < 12) return ST_LENGTH_MISMATCH;
        bytes = in[2];
        if (bytes > len - 12) return ST_INVALID_PARAMETER;
        if (bytes > 2048) return ST_NAME_INVALID;
        wide[0] = in[0];
        wide[1] = SX(in[1]);
        *(uint32_t *)(o + 16) = bytes;
        copy(o + 20, in + 3, bytes);
        return CALL(NtSetInformationFile, SX(h), iosb, PTR(wide), 20 + bytes, cls);
    }
    if (cls == 30 || cls == 61) {                    /* completion port: {HANDLE, PVOID} */
        uint64_t wide[2];
        if (len < 8) return ST_LENGTH_MISMATCH;
        wide[0] = SX(in[0]);
        wide[1] = in[1];
        return CALL(NtSetInformationFile, SX(h), iosb, PTR(wide), sizeof wide, cls);
    }
    return CALL(NtSetInformationFile, SX(h), iosb, buf, len, cls);
}

int32_t __stdcall NtQuerySystemInformation(uintptr_t cls, uintptr_t buf, uintptr_t len, uintptr_t retlen)
{
    if (cls == 0) {                                  /* SYSTEM_BASIC_INFORMATION (64 -> 44) */
        struct { uint32_t fixed[7], pad; uint64_t min, max, affinity; uint8_t nproc; } b;
        uint32_t out[11];
        uint32_t i;
        const int32_t st = CALL(NtQuerySystemInformation, cls, PTR(&b), sizeof b, 0);
        if (st) return st;
        for (i = 0; i < 7; ++i) out[i] = b.fixed[i];
        out[7] = (uint32_t)b.min;
        out[8] = 0x7ffdffffu;                        /* highest user address of a 32-bit process */
        out[9] = (uint32_t)b.affinity;
        out[10] = b.nproc;
        return put(buf, len, retlen, out, sizeof out);
    }
    if (cls == 5) return ST_INVALID_CLASS;           /* SystemProcessInformation: its records are not converted */
    if (cls == 0x1005) return CALL(NtQuerySystemInformation, 5, buf, len, retlen);  /* kernel32: the x64 records, raw */
    return CALL(NtQuerySystemInformation, cls, buf, len, retlen);
}

int32_t __stdcall NtQueryObject(uintptr_t h, uintptr_t cls, uintptr_t buf, uintptr_t len, uintptr_t retlen)
{
    if (cls == 1 || cls == 2) {                      /* name and type: a UNICODE_STRING, then (type) 0x58 bytes, then text */
        uint64_t t[(16 + 2048) / 8];
        const struct ustr64 *u = (const struct ustr64 *)t;
        const uint32_t header = cls == 1 ? 16 : 0x68, narrow = header - 8;
        struct ustr32 *o = (struct ustr32 *)buf;
        uint32_t need;
        const int32_t st = CALL(NtQueryObject, SX(h), cls, PTR(t), sizeof t, 0);
        if (st) return st;
        need = narrow + (u->length ? u->length + 2u : 0);
        set32(retlen, need);
        if (len < need) return ST_LENGTH_MISMATCH;
        __builtin_memset(o, 0, narrow);
        o->length = u->length;
        o->maximum = u->maximum;
        o->buffer = u->length ? (uint32_t)(buf + narrow) : 0;
        if (u->length) copy((uint8_t *)buf + narrow, (const uint8_t *)t + header, u->length + 2u);
        return 0;
    }
    return CALL(NtQueryObject, SX(h), cls, buf, len, retlen);
}

int32_t __stdcall NtQuerySection(uintptr_t h, uintptr_t cls, uintptr_t buf, uintptr_t len, uintptr_t retlen)
{
    struct { uint64_t base; uint32_t attributes, pad; int64_t size; } b;
    uint32_t out[4];
    int32_t st;
    if (cls != 0) return CALL(NtQuerySection, SX(h), cls, buf, len, 0);
    if (len < sizeof out) return ST_LENGTH_MISMATCH;
    st = CALL(NtQuerySection, SX(h), cls, PTR(&b), sizeof b, 0);
    if (st) return st;
    out[0] = (uint32_t)b.base;
    out[1] = b.attributes;
    copy(&out[2], &b.size, 8);
    copy((void *)buf, out, sizeof out);
    set32(retlen, sizeof out);
    return 0;
}

int32_t __stdcall NtRemoveIoCompletionEx(uintptr_t port, uintptr_t info, uintptr_t count, uintptr_t removed, uintptr_t timeout,
                                         uintptr_t alertable)
{
    uint64_t wide[16][4];
    uint32_t n = 0, i, *out = (uint32_t *)info;
    int32_t st;
    if (!count) return ST_INVALID_PARAMETER;
    if (count > 16) count = 16;                      /* returning fewer packets than asked for is allowed */
    st = CALL(NtRemoveIoCompletionEx, SX(port), PTR(wide), count, PTR(&n), timeout, alertable);
    for (i = 0; i < n && i < count; ++i) {
        out[4 * i] = (uint32_t)wide[i][0];
        out[4 * i + 1] = (uint32_t)wide[i][1];
        out[4 * i + 2] = (uint32_t)wide[i][2];
        out[4 * i + 3] = (uint32_t)wide[i][3];
    }
    set32(removed, n);
    return st;
}

int32_t __stdcall NtShzCreateUserProcess(uintptr_t block)
{
    struct cup32 {
        uint32_t version, flags, image, image_chars, cmdline, cmdline_chars, cwd, cwd_chars, env, env_chars;
        uint32_t handle_count, job_count, std[3], handle_list, job_list, parent, process_access, thread_access;
        uint32_t out_process, out_thread, out_pid, out_tid;
    } *c = (struct cup32 *)block;
    struct {                                         /* cup_t, kernel64/ipc_proc.c */
        uint32_t version, flags;
        uint64_t image; uint32_t image_chars, pad0;
        uint64_t cmdline; uint32_t cmdline_chars, pad1;
        uint64_t cwd; uint32_t cwd_chars, pad2;
        uint64_t env; uint32_t env_chars;
        uint32_t handle_count, job_count, pad3;
        uint64_t std[3];
        uint64_t handle_list, job_list, parent;
        uint32_t process_access, thread_access;
        uint64_t out_process, out_thread;
        uint32_t out_pid, out_tid;
    } w;
    uint64_t handles[64], jobs[8];
    uint32_t i;
    int32_t st;
    if (c->handle_count > 64 || c->job_count > 8) return ST_INVALID_PARAMETER;
    __builtin_memset(&w, 0, sizeof w);
    w.version = c->version;
    w.flags = c->flags;
    w.image = c->image; w.image_chars = c->image_chars;
    w.cmdline = c->cmdline; w.cmdline_chars = c->cmdline_chars;
    w.cwd = c->cwd; w.cwd_chars = c->cwd_chars;
    w.env = c->env; w.env_chars = c->env_chars;
    w.handle_count = c->handle_count;
    w.job_count = c->job_count;
    for (i = 0; i < 3; ++i) w.std[i] = SX(c->std[i]);
    for (i = 0; c->handle_list && i < c->handle_count; ++i) handles[i] = SX(((const uint32_t *)(uintptr_t)c->handle_list)[i]);
    for (i = 0; c->job_list && i < c->job_count; ++i) jobs[i] = SX(((const uint32_t *)(uintptr_t)c->job_list)[i]);
    w.handle_list = c->handle_list ? PTR(handles) : 0;
    w.job_list = c->job_list ? PTR(jobs) : 0;
    w.parent = SX(c->parent);
    w.process_access = c->process_access;
    w.thread_access = c->thread_access;
    st = CALL(NtShzCreateUserProcess, PTR(&w));
    c->out_process = (uint32_t)w.out_process;
    c->out_thread = (uint32_t)w.out_thread;
    c->out_pid = w.out_pid;
    c->out_tid = w.out_tid;
    return st;
}

/* JOBOBJECT_BASIC_LIMIT_INFORMATION: 48 bytes here, 64 on x64; the extended form adds IO_COUNTERS and four SIZE_T. */
struct limit64 { uint64_t per_process, per_job; uint32_t flags, pad0; uint64_t min_ws, max_ws; uint32_t active, pad1;
                 uint64_t affinity; uint32_t priority, scheduling; uint64_t io[6], memory[4]; };
struct limit32 { uint32_t per_process[2], per_job[2], flags, min_ws, max_ws, active, affinity, priority, scheduling, pad;
                 uint32_t io[12], memory[4]; };
#define LIMIT64_BASIC 64u
#define LIMIT32_BASIC 48u

int32_t __stdcall NtSetInformationJobObject(uintptr_t h, uintptr_t cls, uintptr_t buf, uintptr_t len)
{
    if (cls == 2 || cls == 9) {
        const struct limit32 *in = (const struct limit32 *)buf;
        struct limit64 w;
        uint32_t i;
        if (len != (cls == 2 ? LIMIT32_BASIC : sizeof *in)) return ST_LENGTH_MISMATCH;
        __builtin_memset(&w, 0, sizeof w);
        copy(&w.per_process, in->per_process, 8);
        copy(&w.per_job, in->per_job, 8);
        w.flags = in->flags;
        w.min_ws = in->min_ws;
        w.max_ws = in->max_ws;
        w.active = in->active;
        w.affinity = in->affinity;
        w.priority = in->priority;
        w.scheduling = in->scheduling;
        if (cls == 9) for (i = 0; i < 4; ++i) w.memory[i] = in->memory[i];
        return CALL(NtSetInformationJobObject, SX(h), cls, PTR(&w), cls == 2 ? LIMIT64_BASIC : sizeof w);
    }
    if (cls == 7) {                                  /* completion port: {PVOID key, HANDLE port} */
        const uint32_t *in = (const uint32_t *)buf;
        uint64_t w[2];
        if (len != 8) return ST_LENGTH_MISMATCH;
        w[0] = in[0];
        w[1] = SX(in[1]);
        return CALL(NtSetInformationJobObject, SX(h), cls, PTR(w), sizeof w);
    }
    return CALL(NtSetInformationJobObject, SX(h), cls, buf, len);
}

int32_t __stdcall NtQueryInformationJobObject(uintptr_t h, uintptr_t cls, uintptr_t buf, uintptr_t len, uintptr_t retlen)
{
    if (cls == 2 || cls == 9) {
        struct limit64 w;
        struct limit32 out;
        uint32_t i;
        const uint32_t n = cls == 2 ? LIMIT32_BASIC : sizeof out;
        int32_t st;
        set32(retlen, n);
        if (len < n) return ST_LENGTH_MISMATCH;
        st = CALL(NtQueryInformationJobObject, SX(h), cls, PTR(&w), cls == 2 ? LIMIT64_BASIC : sizeof w, 0);
        if (st) return st;
        __builtin_memset(&out, 0, sizeof out);
        copy(out.per_process, &w.per_process, 8);
        copy(out.per_job, &w.per_job, 8);
        out.flags = w.flags;
        out.min_ws = (uint32_t)w.min_ws;
        out.max_ws = (uint32_t)w.max_ws;
        out.active = w.active;
        out.affinity = (uint32_t)w.affinity;
        out.priority = w.priority;
        out.scheduling = w.scheduling;
        if (cls == 9) for (i = 0; i < 4; ++i) out.memory[i] = (uint32_t)w.memory[i];
        copy((void *)buf, &out, n);
        return 0;
    }
    if (cls == 3) return ST_INVALID_CLASS;           /* JobObjectBasicProcessIdList: ULONG_PTR ids, not converted */
    return CALL(NtQueryInformationJobObject, SX(h), cls, buf, len, retlen);
}
