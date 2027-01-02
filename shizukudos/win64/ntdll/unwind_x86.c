/* SPDX-License-Identifier: GPL-2.0-only
 * 32-bit ntdll: structured exception handling by the chain of registration records at fs:[0] (the x86 model: Matt
 * Pietrek, "A Crash Course on the Depths of Win32 Structured Exception Handling", MSJ 1997; learn.microsoft.com
 * "Structured exception handling"), vectored handlers and the stack trace. The x64 counterpart is unwind.c.
 *
 * Only software exceptions (RaiseException, C++ throw) reach this code: Kernel64 does not build x86 exception frames,
 * so a hardware fault in a 32-bit process ends it. A handler that continues execution resumes after the raise; changes
 * it made to the CONTEXT are not applied. */
#ifdef __i386__
#include "nt.h"

#define EH_NONCONTINUABLE 0x01u
#define EH_UNWINDING 0x02u
#define EH_EXIT_UNWIND 0x04u
#define CHAIN_END 0xffffffffu

typedef struct registration {
    struct registration *next;
    EXCEPTION_DISPOSITION (__cdecl *handler)(PEXCEPTION_RECORD, void *, PCONTEXT, void *);
} registration_t;

static inline uint32_t teb_read(uint32_t at)
{
    uint32_t v;
    __asm__ volatile("movl %%fs:(%1), %0" : "=r"(v) : "r"(at));
    return v;
}
static inline void set_chain(registration_t *r) { __asm__ volatile("movl %0, %%fs:0" : : "r"(r) : "memory"); }

/* A record must lie, aligned, inside this thread's stack. */
static int record_ok(const registration_t *r)
{
    const uint32_t at = (uint32_t)(uintptr_t)r, base = teb_read(4), limit = teb_read(8);
    return !(at & 3) && at >= limit && at <= base - sizeof *r;
}

SHZ_EXPORT PVOID NTAPI RtlPcToFileHeader(PVOID pc, PVOID *base)
{
    SHZ_PEB_LDR_DATA *ldr = PEB_LDR(shz_peb());
    LIST_ENTRY *head = &ldr->InLoadOrderModuleList, *l;
    for (l = head->Flink; l != head; l = l->Flink) {
        SHZ_LDR_ENTRY *e = CONTAINING_RECORD(l, SHZ_LDR_ENTRY, InLoadOrderLinks);
        if ((uint8_t *)pc >= (uint8_t *)e->DllBase && (uint8_t *)pc < (uint8_t *)e->DllBase + e->SizeOfImage) {
            *base = e->DllBase;
            return e->DllBase;
        }
    }
    *base = 0;
    return 0;
}

/* ---------------------------------------------------------------- vectored handlers */
typedef struct veh { struct veh *next; PVECTORED_EXCEPTION_HANDLER fn; } veh_t;
static veh_t *veh_first, *vch_first;
static volatile LONG veh_lock;
static PTOP_LEVEL_EXCEPTION_FILTER g_unhandled_filter;

static void vlock(void) { while (__sync_lock_test_and_set(&veh_lock, 1)) NtYieldExecution(); }
static void vunlock(void) { __sync_lock_release(&veh_lock); }

static PVOID add_handler(veh_t **head, ULONG first, PVECTORED_EXCEPTION_HANDLER fn)
{
    veh_t *v = RtlAllocateHeap(ShzProcessHeap(), 0, sizeof *v);
    if (!v) return 0;
    v->fn = fn;
    vlock();
    if (first || !*head) { v->next = *head; *head = v; }
    else { veh_t *t = *head; while (t->next) t = t->next; v->next = 0; t->next = v; }
    vunlock();
    return v;
}
static ULONG remove_handler(veh_t **head, PVOID h)
{
    veh_t **pp;
    ULONG found = 0;
    vlock();
    for (pp = head; *pp; pp = &(*pp)->next)
        if (*pp == h) { *pp = (*pp)->next; found = 1; break; }
    vunlock();
    if (found) RtlFreeHeap(ShzProcessHeap(), 0, h);
    return found;
}
SHZ_EXPORT PVOID NTAPI RtlAddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER fn) { return add_handler(&veh_first, first, fn); }
SHZ_EXPORT ULONG NTAPI RtlRemoveVectoredExceptionHandler(PVOID h) { return remove_handler(&veh_first, h); }
SHZ_EXPORT PVOID NTAPI RtlAddVectoredContinueHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER fn) { return add_handler(&vch_first, first, fn); }
SHZ_EXPORT ULONG NTAPI RtlRemoveVectoredContinueHandler(PVOID h) { return remove_handler(&vch_first, h); }
SHZ_EXPORT PTOP_LEVEL_EXCEPTION_FILTER NTAPI RtlSetUnhandledExceptionFilter(PTOP_LEVEL_EXCEPTION_FILTER f)
{
    PTOP_LEVEL_EXCEPTION_FILTER old = g_unhandled_filter;
    g_unhandled_filter = f;
    return old;
}

static int run_vectored(veh_t *head, PEXCEPTION_RECORD rec, PCONTEXT ctx)
{
    EXCEPTION_POINTERS ep = { rec, ctx };
    veh_t *v;
    vlock();
    for (v = head; v; v = v->next) {
        PVECTORED_EXCEPTION_HANDLER fn = v->fn;
        LONG r;
        vunlock();
        r = fn(&ep);
        vlock();
        if (r == EXCEPTION_CONTINUE_EXECUTION) { vunlock(); return 1; }
    }
    vunlock();
    return 0;
}

/* ---------------------------------------------------------------- dispatch and unwind */
static int dispatch(PEXCEPTION_RECORD rec, PCONTEXT ctx)
{
    registration_t *r;
    unsigned depth = 0;
    if (run_vectored(veh_first, rec, ctx)) return 1;
    for (r = (registration_t *)(uintptr_t)teb_read(0); (uintptr_t)r != CHAIN_END && depth < 4096; r = r->next, ++depth) {
        void *nested = 0;
        if (!record_ok(r)) break;
        if (r->handler(rec, r, ctx, &nested) == ExceptionContinueExecution) return 1;
    }
    if (g_unhandled_filter) {
        EXCEPTION_POINTERS ep = { rec, ctx };
        const LONG v = g_unhandled_filter(&ep);
        if (v == EXCEPTION_CONTINUE_EXECUTION) return 1;
    }
    return 0;
}

static void raise_in(PEXCEPTION_RECORD rec, PCONTEXT ctx)
{
    if (dispatch(rec, ctx) && !(rec->ExceptionFlags & EH_NONCONTINUABLE)) {
        run_vectored(vch_first, rec, ctx);
        return;
    }
    for (;;) NtTerminateProcess(CURRENT_PROCESS, rec->ExceptionCode);
}

/* Entry point the kernel requires every ntdll to export; it never enters a 32-bit process here. */
SHZ_EXPORT VOID NTAPI KiUserExceptionDispatcher(PEXCEPTION_RECORD rec, PCONTEXT ctx)
{
    (void)ctx;
    for (;;) NtTerminateProcess(CURRENT_PROCESS, rec->ExceptionCode);
}

SHZ_EXPORT VOID NTAPI RtlRaiseException(PEXCEPTION_RECORD rec)
{
    CONTEXT ctx;
    RtlCaptureContext(&ctx);
    ctx.Eip = (DWORD)(uintptr_t)__builtin_return_address(0);
    rec->ExceptionAddress = (PVOID)(uintptr_t)ctx.Eip;
    raise_in(rec, &ctx);
}

SHZ_EXPORT VOID NTAPI RtlRaiseStatus(NTSTATUS status)
{
    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = (DWORD)status;
    rec.ExceptionFlags = EH_NONCONTINUABLE;
    RtlRaiseException(&rec);
}

/* Calls the handlers below `target` with the unwinding flag and removes their records, then returns to the caller
 * (x86 ignores target_ip: the caller continues itself). A null target unwinds the whole chain. */
SHZ_EXPORT VOID NTAPI RtlUnwind(PVOID target, PVOID target_ip, PEXCEPTION_RECORD rec, PVOID return_value)
{
    EXCEPTION_RECORD local;
    CONTEXT ctx;
    registration_t *r;
    unsigned depth = 0;
    (void)target_ip;
    (void)return_value;
    RtlCaptureContext(&ctx);
    if (!rec) {
        memset(&local, 0, sizeof local);
        local.ExceptionCode = 0xC0000027u;                  /* STATUS_UNWIND */
        local.ExceptionAddress = __builtin_return_address(0);
        rec = &local;
    }
    rec->ExceptionFlags |= EH_UNWINDING | (target ? 0 : EH_EXIT_UNWIND);
    r = (registration_t *)(uintptr_t)teb_read(0);
    while ((uintptr_t)r != CHAIN_END && r != target && depth++ < 4096) {
        registration_t *next;
        void *nested = 0;
        if (!record_ok(r)) RtlRaiseStatus((NTSTATUS)0xC0000028);          /* STATUS_BAD_STACK */
        next = r->next;
        r->handler(rec, r, &ctx, &nested);
        set_chain(next);
        r = next;
    }
}

/* Follows the EBP chain: frames of code built without frame pointers are skipped or end the walk. */
SHZ_EXPORT USHORT NTAPI RtlCaptureStackBackTrace(ULONG skip, ULONG count, PVOID *frames, PULONG hash)
{
    const uint32_t *bp = __builtin_frame_address(0);
    const uint32_t base = teb_read(4), limit = teb_read(8);
    ULONG n = 0, sum = 0, depth = 0;
    while (n < count && depth++ < 4096) {
        const uint32_t at = (uint32_t)(uintptr_t)bp;
        if ((at & 3) || at < limit || at > base - 8 || !bp[1]) break;
        if (skip) --skip;
        else { frames[n++] = (PVOID)(uintptr_t)bp[1]; sum += bp[1]; }
        if (bp[0] <= at) break;
        bp = (const uint32_t *)(uintptr_t)bp[0];
    }
    if (hash) *hash = sum;
    return (USHORT)n;
}
#endif /* __i386__ */
