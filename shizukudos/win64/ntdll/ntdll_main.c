/* SPDX-License-Identifier: GPL-2.0-only
 * Shizuku ntdll.dll (NTDLLWrapper9x, user mode, AMD64). Process/thread start-up, loader
 * initialisation hand-over, heap, NTSTATUS mapping and the Ldr* entry points that sit on
 * top of the kernel's stage-0 PE loader.
 *
 * Owner of: Nt* and Zw* stubs (generated), Rtl heap/string/status helpers, Ldr*, Rtl exception
 * dispatch (unwind.c), critical sections/SRW/condition variables/WaitOnAddress (sync.c).
 * Not owner of: Win32 semantics (kernel32.dll), C runtime.
 */
#include "nt.h"
#include "ntdll_int.h"

/* ---------------------------------------------------------------- diagnostics */
void ShzDebugLine(const char *s)
{
    ULONG n = 0;
    while (s[n]) ++n;
    NtShzDebugPrint(s, n);
}

void ShzEvidence(unsigned slot, unsigned long long v) { NtShzEvidence(slot, v); }

/* ---------------------------------------------------------------- heap */
/* Segment-based first-fit allocator with coalescing. Blocks are 16-byte aligned; the heap
 * handle is the address of the heap descriptor. Large requests get their own reservation, kept on a
 * list of the heap. Every function that takes a block pointer first checks that it is the payload of a
 * live block of that heap (inside one of its segments, or one of its large reservations) and only then
 * reads the block header, so a foreign or stale pointer is refused instead of dereferenced. */
#define HEAP_MAGIC 0x50414548u             /* "HEAP" */
#define BLOCK_MAGIC 0x4b4c4231u
#define BLOCK_FREE 0
#define BLOCK_USED 1
#define BLOCK_LARGE 2
#define SEGMENT_BYTES (1u << 20)
#define LARGE_THRESHOLD (256u * 1024u)

typedef struct blk {
    uint32_t magic;
    uint32_t state;
    uint64_t size;                         /* payload bytes */
    struct blk *prev_phys;                 /* previous block in the same segment (address order) */
    uint64_t user_size;                    /* requested size (RtlSizeHeap) or reservation for large */
} blk_t;                                    /* 32 bytes: payload stays 16-byte aligned */

typedef struct seg { struct seg *next; uint64_t size; } seg_t;
typedef struct large { struct large *next, *prev; uint64_t total, pad; } __attribute__((aligned(16))) large_t;   /* 32 bytes, then the blk_t */
_Static_assert(sizeof(blk_t) % 16 == 0 && sizeof(large_t) % 16 == 0, "payloads stay 16-byte aligned on x64 and x86");

typedef struct heap {
    uint32_t magic;
    volatile LONG lock;
    uint32_t flags;
    seg_t *segments;
    uint64_t allocated, count;
    large_t *large;                        /* dedicated reservations of large blocks */
    volatile DWORD owner;                  /* thread id holding `lock` (the lock is recursive, like the NT heap lock) */
    uint32_t recursion;
} heap_t;

static heap_t *g_process_heap;

/* Every heap of the process (RtlGetProcessHeaps); slot 0 is the process heap. */
#define MAX_HEAPS 64
static heap_t *g_heaps[MAX_HEAPS];
static volatile LONG g_heaps_lock;
/* HeapEnableTerminationOnCorruption: once set (it cannot be cleared), a corrupt heap or a pointer that is not a live block of
 * the heap it is handed to ends the process with STATUS_HEAP_CORRUPTION instead of failing the call. */
static volatile LONG g_terminate_on_corruption;
#define STATUS_HEAP_CORRUPTION_ ((NTSTATUS)0xC0000374)
#ifndef STATUS_NO_MORE_ENTRIES
#define STATUS_NO_MORE_ENTRIES ((NTSTATUS)0x8000001A)
#endif

static void heap_lock(heap_t *h)
{
    const DWORD me = shz_tid();
    if (h->owner == me) { ++h->recursion; return; }
    while (__sync_lock_test_and_set(&h->lock, 1)) NtYieldExecution();
    h->owner = me;
    h->recursion = 1;
}
static void heap_unlock(heap_t *h)
{
    if (--h->recursion) return;
    h->owner = 0;
    __sync_lock_release(&h->lock);
}

static void heap_corrupt(void)
{
    if (g_terminate_on_corruption) NtTerminateProcess(CURRENT_PROCESS, STATUS_HEAP_CORRUPTION_);
}

static blk_t *next_phys(seg_t *s, blk_t *b)
{
    uint8_t *n = (uint8_t *)(b + 1) + b->size;
    return n + sizeof(blk_t) <= (uint8_t *)s + s->size ? (blk_t *)n : 0;
}

static seg_t *new_segment(heap_t *h, uint64_t min_payload)
{
    PVOID base = 0;
    SIZE_T size = SEGMENT_BYTES;
    seg_t *s;
    blk_t *b;
    while (size < min_payload + sizeof(seg_t) + 2 * sizeof(blk_t)) size *= 2;
    if (NtAllocateVirtualMemory(CURRENT_PROCESS, &base, 0, &size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE))
        return 0;
    s = base;
    s->size = size;
    s->next = h->segments;
    h->segments = s;
    b = (blk_t *)((uint8_t *)(s + 1) + 16);
    b = (blk_t *)(((uintptr_t)b + 15) & ~(uintptr_t)15);
    b->magic = BLOCK_MAGIC;
    b->state = BLOCK_FREE;
    b->prev_phys = 0;
    b->size = (uint8_t *)s + size - (uint8_t *)(b + 1);
    return s;
}

PVOID NTAPI RtlCreateHeap(ULONG flags, PVOID base, SIZE_T reserve, SIZE_T commit, PVOID lock, PVOID params)
{
    PVOID mem = 0;
    SIZE_T size = 4096;
    heap_t *h;
    unsigned i;
    (void)base; (void)reserve; (void)commit; (void)lock; (void)params;
    if (NtAllocateVirtualMemory(CURRENT_PROCESS, &mem, 0, &size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)) return 0;
    h = mem;
    h->magic = HEAP_MAGIC;
    h->flags = flags;
    while (__sync_lock_test_and_set(&g_heaps_lock, 1)) NtYieldExecution();
    for (i = 0; i < MAX_HEAPS && g_heaps[i]; ++i) { }
    if (i < MAX_HEAPS) g_heaps[i] = h;
    __sync_lock_release(&g_heaps_lock);
    if (i == MAX_HEAPS) {                                 /* the table is full: refuse rather than hand out an unlisted heap */
        SIZE_T zero = 0;
        NtFreeVirtualMemory(CURRENT_PROCESS, &mem, &zero, MEM_RELEASE);
        return 0;
    }
    return h;
}

static blk_t *first_block(seg_t *s)
{
    blk_t *b = (blk_t *)((uint8_t *)(s + 1) + 16);
    return (blk_t *)(((uintptr_t)b + 15) & ~(uintptr_t)15);
}

PVOID NTAPI RtlAllocateHeap(PVOID hp, ULONG flags, SIZE_T size)
{
    heap_t *h = hp;
    seg_t *s;
    uint64_t need;
    if (!h || h->magic != HEAP_MAGIC) return 0;
    need = (size + 15) & ~15ull;
    if (!need) need = 16;
    if (need > LARGE_THRESHOLD) {                         /* dedicated reservation: large_t, blk_t, payload */
        PVOID base = 0;
        SIZE_T total = need + sizeof(large_t) + sizeof(blk_t);
        large_t *l;
        blk_t *b;
        total = (total + 4095) & ~4095ull;
        if (NtAllocateVirtualMemory(CURRENT_PROCESS, &base, 0, &total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)) return 0;
        l = base;
        l->total = total;
        b = (blk_t *)(l + 1);
        b->magic = BLOCK_MAGIC; b->state = BLOCK_LARGE; b->size = need; b->user_size = size; b->prev_phys = 0;
        heap_lock(h);
        l->prev = 0;
        l->next = h->large;
        if (h->large) h->large->prev = l;
        h->large = l;
        heap_unlock(h);
        return b + 1;                                     /* the memory is fresh from the kernel: already zero */
    }
    heap_lock(h);
    for (;;) {
        for (s = h->segments; s; s = s->next) {
            blk_t *b;
            for (b = first_block(s); b; b = next_phys(s, b)) {
                if (b->magic != BLOCK_MAGIC) { heap_unlock(h); heap_corrupt(); return 0; }      /* corruption: refuse to continue */
                if (b->state == BLOCK_FREE && b->size >= need) {
                    if (b->size >= need + sizeof(blk_t) + 32) {
                        blk_t *rest = (blk_t *)((uint8_t *)(b + 1) + need);
                        blk_t *after;
                        rest->magic = BLOCK_MAGIC;
                        rest->state = BLOCK_FREE;
                        rest->size = b->size - need - sizeof(blk_t);
                        rest->prev_phys = b;
                        b->size = need;
                        after = next_phys(s, rest);
                        if (after) after->prev_phys = rest;
                    }
                    b->state = BLOCK_USED;
                    b->user_size = size;
                    ++h->count;
                    h->allocated += b->size;
                    heap_unlock(h);
                    if (flags & HEAP_ZERO_MEMORY) {
                        uint8_t *p = (uint8_t *)(b + 1);
                        uint64_t i;
                        for (i = 0; i < size; ++i) p[i] = 0;
                    }
                    return b + 1;
                }
            }
        }
        if (!new_segment(h, need)) { heap_unlock(h); return 0; }
    }
}

/* Heap lock held. The header of `p` if `p` is the payload of a live block of heap `h` (segment or large reservation), else 0.
 * Only addresses inside the heap's own committed memory are read. *seg_out receives the segment (0 for a large block). */
static blk_t *live_block(heap_t *h, const void *p, seg_t **seg_out, large_t **large_out)
{
    const uintptr_t a = (uintptr_t)p;
    seg_t *s;
    large_t *l;
    if (!p || (a & 15)) return 0;
    for (s = h->segments; s; s = s->next) {
        if (a >= (uintptr_t)(first_block(s) + 1) && a < (uintptr_t)s + s->size) {
            blk_t *b = (blk_t *)p - 1;
            if (b->magic != BLOCK_MAGIC || b->state != BLOCK_USED) return 0;      /* free, merged away or not a block start */
            if (seg_out) *seg_out = s;
            return b;
        }
    }
    for (l = h->large; l; l = l->next) {
        blk_t *b = (blk_t *)(l + 1);
        if ((uintptr_t)(b + 1) == a) {
            if (b->magic != BLOCK_MAGIC || b->state != BLOCK_LARGE) return 0;
            if (seg_out) *seg_out = 0;
            if (large_out) *large_out = l;
            return b;
        }
    }
    return 0;
}

static heap_t *valid_heap(PVOID hp)
{
    heap_t *h = hp;
    return h && h->magic == HEAP_MAGIC ? h : 0;
}

BOOLEAN NTAPI RtlFreeHeap(PVOID hp, ULONG flags, PVOID p)
{
    heap_t *h = valid_heap(hp);
    blk_t *b, *n;
    seg_t *s = 0;
    large_t *l = 0;
    (void)flags;
    if (!p) return TRUE;
    if (!h) return FALSE;
    heap_lock(h);
    b = live_block(h, p, &s, &l);
    if (!b) { heap_unlock(h); heap_corrupt(); return FALSE; }                        /* foreign pointer or double free */
    if (l) {
        PVOID base = l;
        SIZE_T zero = 0;
        if (l->prev) l->prev->next = l->next; else h->large = l->next;
        if (l->next) l->next->prev = l->prev;
        b->magic = 0;
        heap_unlock(h);
        return NtFreeVirtualMemory(CURRENT_PROCESS, &base, &zero, MEM_RELEASE) == 0;
    }
    b->state = BLOCK_FREE;
    --h->count;
    h->allocated -= b->size;
    n = next_phys(s, b);
    if (n && n->state == BLOCK_FREE) {                                            /* merge with next */
        blk_t *nn;
        b->size += sizeof(blk_t) + n->size;
        n->magic = 0;
        nn = next_phys(s, b);
        if (nn) nn->prev_phys = b;
    }
    if (b->prev_phys && b->prev_phys->state == BLOCK_FREE) {                     /* merge with previous */
        blk_t *pv = b->prev_phys, *nn;
        pv->size += sizeof(blk_t) + b->size;
        b->magic = 0;
        nn = next_phys(s, pv);
        if (nn) nn->prev_phys = pv;
    }
    heap_unlock(h);
    return TRUE;
}

SIZE_T NTAPI RtlSizeHeap(PVOID hp, ULONG flags, PVOID p)
{
    heap_t *h = valid_heap(hp);
    blk_t *b;
    SIZE_T n;
    (void)flags;
    if (!h || !p) return (SIZE_T)-1;
    heap_lock(h);
    b = live_block(h, p, 0, 0);
    n = b ? b->user_size : (SIZE_T)-1;
    heap_unlock(h);
    return n;
}

/* A block grows or shrinks in place when the new size fits the payload it already has; otherwise it moves, unless
 * HEAP_REALLOC_IN_PLACE_ONLY forbids that (then the call fails and the block is unchanged). */
PVOID NTAPI RtlReAllocateHeap(PVOID hp, ULONG flags, PVOID p, SIZE_T size)
{
    heap_t *h = valid_heap(hp);
    PVOID n;
    SIZE_T old;
    blk_t *b;
    if (!p) return (flags & HEAP_REALLOC_IN_PLACE_ONLY) ? 0 : RtlAllocateHeap(hp, flags, size);
    if (!h) return 0;
    heap_lock(h);
    b = live_block(h, p, 0, 0);
    if (!b) { heap_unlock(h); heap_corrupt(); return 0; }
    old = b->user_size;
    if (size <= b->size) {
        b->user_size = size;
        heap_unlock(h);
        if ((flags & HEAP_ZERO_MEMORY) && size > old) memset((uint8_t *)p + old, 0, size - old);
        return p;
    }
    heap_unlock(h);
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) return 0;
    n = RtlAllocateHeap(hp, flags, size);
    if (!n) return 0;
    {
        SIZE_T i, c = old < size ? old : size;
        for (i = 0; i < c; ++i) ((uint8_t *)n)[i] = ((uint8_t *)p)[i];
    }
    RtlFreeHeap(hp, flags, p);
    return n;
}

/* Returns TRUE when the heap is gone (its segments, large blocks and descriptor are released). The process heap cannot be
 * destroyed. */
BOOLEAN NTAPI RtlDestroyHeap(PVOID hp)
{
    heap_t *h = valid_heap(hp);
    seg_t *s, *sn;
    large_t *l, *ln;
    PVOID base;
    SIZE_T zero;
    unsigned i;
    if (!h || h == g_process_heap) return FALSE;
    while (__sync_lock_test_and_set(&g_heaps_lock, 1)) NtYieldExecution();
    for (i = 0; i < MAX_HEAPS; ++i) if (g_heaps[i] == h) g_heaps[i] = 0;
    __sync_lock_release(&g_heaps_lock);
    h->magic = 0;
    for (s = h->segments; s; s = sn) { sn = s->next; base = s; zero = 0; NtFreeVirtualMemory(CURRENT_PROCESS, &base, &zero, MEM_RELEASE); }
    for (l = h->large; l; l = ln) { ln = l->next; base = l; zero = 0; NtFreeVirtualMemory(CURRENT_PROCESS, &base, &zero, MEM_RELEASE); }
    base = h; zero = 0;
    NtFreeVirtualMemory(CURRENT_PROCESS, &base, &zero, MEM_RELEASE);
    return TRUE;
}

/* Number of heaps of the process; the first min(n, count) handles are stored (the process heap first). */
ULONG NTAPI RtlGetProcessHeaps(ULONG n, PVOID *out)
{
    ULONG count = 0;
    unsigned i;
    while (__sync_lock_test_and_set(&g_heaps_lock, 1)) NtYieldExecution();
    for (i = 0; i < MAX_HEAPS; ++i)
        if (g_heaps[i]) { if (out && count < n) out[count] = g_heaps[i]; ++count; }
    __sync_lock_release(&g_heaps_lock);
    return count;
}

BOOLEAN NTAPI RtlLockHeap(PVOID hp) { heap_t *h = valid_heap(hp); if (!h) return FALSE; heap_lock(h); return TRUE; }
BOOLEAN NTAPI RtlUnlockHeap(PVOID hp)
{
    heap_t *h = valid_heap(hp);
    if (!h || h->owner != shz_tid()) return FALSE;         /* not locked by this thread */
    heap_unlock(h);
    return TRUE;
}

/* Heap lock held: releases segments that hold nothing (one free block spanning the segment) except the last one, and returns
 * the largest free block that remains. */
static SIZE_T compact_locked(heap_t *h)
{
    seg_t **pp = &h->segments, *s;
    SIZE_T largest = 0;
    while ((s = *pp) != 0) {
        blk_t *b = first_block(s);
        if (b->state == BLOCK_FREE && !next_phys(s, b) && (s != h->segments || s->next)) {
            PVOID base = s;
            SIZE_T zero = 0;
            *pp = s->next;
            NtFreeVirtualMemory(CURRENT_PROCESS, &base, &zero, MEM_RELEASE);
            continue;
        }
        for (; b; b = next_phys(s, b))
            if (b->state == BLOCK_FREE && b->size > largest) largest = b->size;
        pp = &s->next;
    }
    return largest;
}

SIZE_T NTAPI RtlCompactHeap(PVOID hp, ULONG flags)
{
    heap_t *h = valid_heap(hp);
    SIZE_T n;
    (void)flags;
    if (!h) return 0;
    heap_lock(h);
    n = compact_locked(h);
    heap_unlock(h);
    return n;
}

/* RTL_HEAP_WALK_ENTRY (x64 layout). Flags: RTL_HEAP_BUSY 1, RTL_HEAP_SEGMENT 2. */
typedef struct {
    PVOID DataAddress;
    SIZE_T DataSize;
    UCHAR OverheadBytes, SegmentIndex;
    USHORT Flags;
    union {
        struct { SIZE_T Settable; USHORT TagIndex, AllocatorBackTraceIndex; ULONG Reserved[2]; } Block;
        struct { ULONG CommittedSize, UnCommittedSize; PVOID FirstEntry, LastEntry; } Segment;
    } u;
} SHZ_HEAP_WALK_ENTRY;

static void walk_segment(SHZ_HEAP_WALK_ENTRY *e, seg_t *s, unsigned index)
{
    blk_t *b = first_block(s), *last = b, *n;
    while ((n = next_phys(s, last)) != 0) last = n;
    memset(e, 0, sizeof *e);
    e->DataAddress = s;
    e->DataSize = s->size;
    e->SegmentIndex = (UCHAR)index;
    e->Flags = 2;
    e->u.Segment.CommittedSize = (ULONG)s->size;          /* segments are committed whole */
    e->u.Segment.FirstEntry = b + 1;
    e->u.Segment.LastEntry = (uint8_t *)(last + 1) + last->size;
}

static void walk_block(SHZ_HEAP_WALK_ENTRY *e, blk_t *b, unsigned index)
{
    memset(e, 0, sizeof *e);
    e->DataAddress = b + 1;
    e->DataSize = b->state == BLOCK_FREE ? b->size : b->user_size;
    e->OverheadBytes = (UCHAR)(sizeof(blk_t) + (b->state == BLOCK_FREE ? 0 : b->size - b->user_size));
    e->SegmentIndex = (UCHAR)index;
    e->Flags = b->state == BLOCK_FREE ? 0 : 1;
}

/* Enumerates the heap: every segment (Flags RTL_HEAP_SEGMENT) followed by its blocks in address order, then the large blocks
 * (each in its own reservation). Start with DataAddress == NULL; STATUS_NO_MORE_ENTRIES after the last entry. */
NTSTATUS NTAPI RtlWalkHeap(PVOID hp, PVOID entry)
{
    heap_t *h = valid_heap(hp);
    SHZ_HEAP_WALK_ENTRY *e = entry;
    seg_t *s;
    large_t *l;
    unsigned index = 0;
    NTSTATUS st = STATUS_NO_MORE_ENTRIES;
    if (!h || !e) return STATUS_INVALID_PARAMETER;
    heap_lock(h);
    if (!e->DataAddress) {
        if (h->segments) { walk_segment(e, h->segments, 0); st = 0; }
        else if (h->large) { walk_block(e, (blk_t *)(h->large + 1), 0); st = 0; }
        heap_unlock(h);
        return st;
    }
    for (s = h->segments; s; s = s->next, ++index) {
        blk_t *b;
        if (e->DataAddress == (PVOID)s) { walk_block(e, first_block(s), index); heap_unlock(h); return 0; }
        for (b = first_block(s); b; b = next_phys(s, b)) {
            if ((PVOID)(b + 1) != e->DataAddress) continue;
            if ((b = next_phys(s, b)) != 0) walk_block(e, b, index);
            else if (s->next) walk_segment(e, s->next, index + 1);
            else if (h->large) walk_block(e, (blk_t *)(h->large + 1), index + 1);
            else { heap_unlock(h); return STATUS_NO_MORE_ENTRIES; }
            heap_unlock(h);
            return 0;
        }
    }
    for (l = h->large; l; l = l->next)
        if ((PVOID)((blk_t *)(l + 1) + 1) == e->DataAddress) {
            if (l->next) { walk_block(e, (blk_t *)(l->next + 1), index); st = 0; }
            heap_unlock(h);
            return st;
        }
    heap_unlock(h);
    return STATUS_INVALID_PARAMETER;                       /* DataAddress is no entry of this heap (it changed under the walk) */
}

/* Classes: 0 HeapCompatibilityInformation (ULONG: 0 standard; this allocator is not a low-fragmentation heap, so 2 is refused),
 * 1 HeapEnableTerminationOnCorruption (process wide, cannot be undone), 3 HeapOptimizeResources ({Version 1, Flags 0}: compacts
 * every heap of the process). */
DWORD NTAPI RtlSetHeapInformation(PVOID hp, HEAP_INFORMATION_CLASS cls, PVOID info, SIZE_T len)   /* returns an NTSTATUS (winnt.h type) */
{
    unsigned i;
    switch ((int)cls) {
    case 0:
        if (!valid_heap(hp)) return STATUS_INVALID_HANDLE;
        if (!info || len < sizeof(ULONG)) return STATUS_BUFFER_TOO_SMALL;
        if (*(ULONG *)info == 0) return 0;
        return *(ULONG *)info == 2 ? STATUS_NOT_SUPPORTED : STATUS_INVALID_PARAMETER;
    case 1:
        g_terminate_on_corruption = 1;
        return 0;
    case 3:
        if (!info || len != 8) return STATUS_BUFFER_TOO_SMALL;
        if (((ULONG *)info)[0] != 1 || ((ULONG *)info)[1] != 0) return STATUS_INVALID_PARAMETER;
        for (i = 0; i < MAX_HEAPS; ++i) {
            heap_t *h = g_heaps[i];
            if (!h) continue;
            heap_lock(h);
            compact_locked(h);
            heap_unlock(h);
        }
        return 0;
    default:
        return STATUS_INVALID_PARAMETER;
    }
}
/* Only class 0 (HeapCompatibilityInformation) can be queried; it answers 0, this allocator is never a low-fragmentation heap.
 * *ret receives the size the class needs even when the buffer is too small. */
DWORD NTAPI RtlQueryHeapInformation(PVOID hp, HEAP_INFORMATION_CLASS cls, PVOID info, SIZE_T len, PSIZE_T ret)   /* returns an NTSTATUS */
{
    if ((int)cls != 0) return STATUS_INVALID_PARAMETER;
    if (!valid_heap(hp)) return STATUS_INVALID_HANDLE;
    if (ret) *ret = sizeof(ULONG);
    if (!info || len < sizeof(ULONG)) return STATUS_BUFFER_TOO_SMALL;
    *(ULONG *)info = 0;
    return 0;
}
BOOLEAN NTAPI RtlValidateHeap(PVOID hp, ULONG flags, PVOID p)
{
    heap_t *h = valid_heap(hp);
    BOOLEAN ok;
    (void)flags;
    if (!h) return FALSE;
    if (!p) return TRUE;
    heap_lock(h);
    ok = live_block(h, p, 0, 0) != 0;
    heap_unlock(h);
    return ok;
}

void ShzInitHeap(void)
{
    g_process_heap = RtlCreateHeap(0, 0, 0, 0, 0, 0);
    if (g_process_heap) PEB_PROCESS_HEAP(shz_peb()) = g_process_heap;
    else NtTerminateProcess(CURRENT_PROCESS, STATUS_NO_MEMORY);
}

/* ---------------------------------------------------------------- version conditions */
/* Each VER_* type bit (1 << i) owns the 3-bit condition field at bit 3 * i; when several type bits are passed, the highest one
 * receives the condition (Windows behaves the same way). kernel32.VerSetConditionMask forwards here. */
ULONGLONG NTAPI VerSetConditionMask(ULONGLONG mask, DWORD type, BYTE cond)
{
    int i;
    if (!type || !cond) return mask;
    for (i = 7; i >= 0; --i)
        if (type & (1u << i)) return mask | ((ULONGLONG)(cond & 7) << (3 * i));
    return mask;
}

/* ---------------------------------------------------------------- strings and status */
VOID NTAPI RtlInitUnicodeString(SHZ_UNICODE_STRING *d, PCWSTR s)
{
    USHORT n = 0;
    if (!s) { d->Length = d->MaximumLength = 0; d->Buffer = 0; return; }
    while (s[n]) ++n;
    d->Buffer = (PWSTR)s;
    d->Length = (USHORT)(n * 2);
    d->MaximumLength = (USHORT)(n * 2 + 2);
}

typedef struct { USHORT Length, MaximumLength; PCHAR Buffer; } SHZ_ANSI_STRING;
VOID NTAPI RtlInitAnsiString(SHZ_ANSI_STRING *d, const char *s)
{
    USHORT n = 0;
    if (!s) { d->Length = d->MaximumLength = 0; d->Buffer = 0; return; }
    while (s[n]) ++n;
    d->Buffer = (PCHAR)s;
    d->Length = n;
    d->MaximumLength = (USHORT)(n + 1);
}

static const struct { NTSTATUS status; ULONG error; } status_map[] = {
    {STATUS_SUCCESS, 0}, {STATUS_INVALID_HANDLE, ERROR_INVALID_HANDLE}, {STATUS_INVALID_PARAMETER, ERROR_INVALID_PARAMETER},
    {STATUS_ACCESS_VIOLATION, ERROR_NOACCESS}, {STATUS_NO_MEMORY, ERROR_NOT_ENOUGH_MEMORY},
    {STATUS_ACCESS_DENIED, ERROR_ACCESS_DENIED}, {STATUS_OBJECT_NAME_NOT_FOUND, ERROR_FILE_NOT_FOUND},
    {STATUS_OBJECT_PATH_NOT_FOUND, ERROR_PATH_NOT_FOUND}, {STATUS_NO_SUCH_FILE, ERROR_FILE_NOT_FOUND},
    {STATUS_OBJECT_NAME_COLLISION, ERROR_ALREADY_EXISTS}, {STATUS_END_OF_FILE, ERROR_HANDLE_EOF},
    {STATUS_BUFFER_TOO_SMALL, ERROR_INSUFFICIENT_BUFFER}, {STATUS_BUFFER_OVERFLOW, ERROR_MORE_DATA},
    {STATUS_NOT_IMPLEMENTED, ERROR_CALL_NOT_IMPLEMENTED}, {STATUS_TIMEOUT, WAIT_TIMEOUT},
    {STATUS_DLL_NOT_FOUND, ERROR_MOD_NOT_FOUND}, {STATUS_ENTRYPOINT_NOT_FOUND, ERROR_PROC_NOT_FOUND},
    {STATUS_INVALID_IMAGE_FORMAT, ERROR_BAD_EXE_FORMAT}, {STATUS_CONFLICTING_ADDRESSES, ERROR_INVALID_ADDRESS},
    {STATUS_UNABLE_TO_FREE_VM, ERROR_INVALID_PARAMETER}, {STATUS_FREE_VM_NOT_AT_BASE, ERROR_INVALID_PARAMETER},
    {STATUS_MUTANT_NOT_OWNED, ERROR_NOT_OWNER}, {STATUS_SEMAPHORE_LIMIT_EXCEEDED, ERROR_TOO_MANY_POSTS},
    {STATUS_NOT_A_DIRECTORY, ERROR_DIRECTORY}, {STATUS_FILE_IS_A_DIRECTORY, ERROR_ACCESS_DENIED},
    {STATUS_DIRECTORY_NOT_EMPTY, ERROR_DIR_NOT_EMPTY}, {STATUS_DISK_FULL, ERROR_DISK_FULL},
    {STATUS_NO_MORE_FILES, ERROR_NO_MORE_FILES}, {STATUS_OBJECT_NAME_INVALID, ERROR_INVALID_NAME},
    {STATUS_INVALID_INFO_CLASS, ERROR_INVALID_PARAMETER}, {STATUS_NOT_SUPPORTED, ERROR_NOT_SUPPORTED},
    {STATUS_SHARING_VIOLATION, ERROR_SHARING_VIOLATION}, {STATUS_CANCELLED, ERROR_OPERATION_ABORTED},
    {STATUS_PENDING, ERROR_IO_PENDING}, {STATUS_OBJECT_TYPE_MISMATCH, ERROR_INVALID_HANDLE},
    {STATUS_STACK_OVERFLOW, ERROR_STACK_OVERFLOW}, {STATUS_UNSUCCESSFUL, ERROR_GEN_FAILURE},
    {STATUS_PROCESS_IS_TERMINATING, ERROR_ACCESS_DENIED}, {STATUS_THREAD_IS_TERMINATING, ERROR_ACCESS_DENIED},
    /* registry (kernel64/sysreg.c) */
    {STATUS_NO_MORE_ENTRIES, ERROR_NO_MORE_ITEMS}, {STATUS_KEY_DELETED, ERROR_KEY_DELETED},
    {STATUS_CANNOT_DELETE, ERROR_ACCESS_DENIED}, {STATUS_KEY_HAS_CHILDREN, ERROR_KEY_HAS_CHILDREN},
    {STATUS_CHILD_MUST_BE_VOLATILE, ERROR_CHILD_MUST_BE_VOLATILE}, {STATUS_OBJECT_PATH_SYNTAX_BAD, ERROR_BAD_PATHNAME},
    {STATUS_INFO_LENGTH_MISMATCH, ERROR_BAD_LENGTH}, {STATUS_INSUFFICIENT_RESOURCES, ERROR_NO_SYSTEM_RESOURCES},
};

/* File-system, locking and device statuses (values from ntstatus.h, errors from winerror.h). */
static const struct { NTSTATUS status; ULONG error; } status_map_io[] = {
    {(NTSTATUS)0xC0000004, ERROR_BAD_LENGTH},            /* STATUS_INFO_LENGTH_MISMATCH */
    {(NTSTATUS)0xC0000010, ERROR_INVALID_FUNCTION},      /* STATUS_INVALID_DEVICE_REQUEST */
    {(NTSTATUS)0xC0000013, ERROR_NOT_READY},             /* STATUS_NO_MEDIA_IN_DEVICE */
    {(NTSTATUS)0xC000002A, ERROR_NOT_LOCKED},            /* STATUS_NOT_LOCKED */
    {(NTSTATUS)0xC000000B, ERROR_INVALID_PARAMETER},     /* STATUS_INVALID_CID */
    {(NTSTATUS)0xC00000A1, ERROR_WORKING_SET_QUOTA},     /* STATUS_WORKING_SET_QUOTA */
    {(NTSTATUS)0xC000004B, ERROR_ACCESS_DENIED},         /* STATUS_THREAD_IS_TERMINATING */
    {(NTSTATUS)0xC000003B, ERROR_BAD_PATHNAME},          /* STATUS_OBJECT_PATH_SYNTAX_BAD */
    {(NTSTATUS)0xC0000054, ERROR_LOCK_VIOLATION},        /* STATUS_FILE_LOCK_CONFLICT */
    {(NTSTATUS)0xC0000055, ERROR_LOCK_VIOLATION},        /* STATUS_LOCK_NOT_GRANTED */
    {(NTSTATUS)0xC0000056, ERROR_ACCESS_DENIED},         /* STATUS_DELETE_PENDING */
    {(NTSTATUS)0xC000007E, ERROR_NOT_LOCKED},            /* STATUS_RANGE_NOT_LOCKED */
    {(NTSTATUS)0xC0000098, ERROR_FILE_INVALID},          /* STATUS_FILE_INVALID */
    {(NTSTATUS)0xC000009A, ERROR_NO_SYSTEM_RESOURCES},   /* STATUS_INSUFFICIENT_RESOURCES */
    {(NTSTATUS)0xC00000A2, ERROR_WRITE_PROTECT},         /* STATUS_MEDIA_WRITE_PROTECTED */
    {(NTSTATUS)0xC00000D4, ERROR_NOT_SAME_DEVICE},       /* STATUS_NOT_SAME_DEVICE */
    {(NTSTATUS)0xC0000106, ERROR_FILENAME_EXCED_RANGE},  /* STATUS_NAME_TOO_LONG */
    {(NTSTATUS)0xC0000121, ERROR_ACCESS_DENIED},         /* STATUS_CANNOT_DELETE */
    /* named pipes */
    {(NTSTATUS)0xC000014B, ERROR_BROKEN_PIPE},           /* STATUS_PIPE_BROKEN */
    {(NTSTATUS)0xC00000B0, ERROR_PIPE_NOT_CONNECTED},    /* STATUS_PIPE_DISCONNECTED */
    {(NTSTATUS)0xC00000B1, ERROR_NO_DATA},               /* STATUS_PIPE_CLOSING */
    {(NTSTATUS)0xC00000B2, ERROR_PIPE_CONNECTED},        /* STATUS_PIPE_CONNECTED */
    {(NTSTATUS)0xC00000B3, ERROR_PIPE_LISTENING},        /* STATUS_PIPE_LISTENING */
    {(NTSTATUS)0xC00000AE, ERROR_PIPE_BUSY},             /* STATUS_PIPE_BUSY */
    {(NTSTATUS)0xC00000AC, ERROR_PIPE_BUSY},             /* STATUS_PIPE_NOT_AVAILABLE */
    {(NTSTATUS)0xC00000AB, ERROR_PIPE_BUSY},             /* STATUS_INSTANCE_NOT_AVAILABLE */
    {(NTSTATUS)0xC00000AD, ERROR_BAD_PIPE},              /* STATUS_INVALID_PIPE_STATE */
    {(NTSTATUS)0xC00000B4, ERROR_BAD_PIPE},              /* STATUS_INVALID_READ_MODE */
    {(NTSTATUS)0xC00000D9, ERROR_NO_DATA},               /* STATUS_PIPE_EMPTY */
    {(NTSTATUS)0xC00000B5, ERROR_SEM_TIMEOUT},           /* STATUS_IO_TIMEOUT */
    {(NTSTATUS)0xC00000AF, ERROR_INVALID_FUNCTION},      /* STATUS_ILLEGAL_FUNCTION */
    /* sections, process memory, jobs, tokens, handles */
    {(NTSTATUS)0xC0000225, ERROR_NOT_FOUND},             /* STATUS_NOT_FOUND */
    {(NTSTATUS)0x8000000D, ERROR_PARTIAL_COPY},          /* STATUS_PARTIAL_COPY */
    {(NTSTATUS)0xC000007C, ERROR_NO_TOKEN},              /* STATUS_NO_TOKEN */
    {(NTSTATUS)0xC000005C, ERROR_BAD_TOKEN_TYPE},        /* STATUS_BAD_TOKEN_TYPE */
    {(NTSTATUS)0xC0000040, ERROR_NOT_ENOUGH_MEMORY},     /* STATUS_SECTION_TOO_BIG */
    {(NTSTATUS)0xC000004E, ERROR_ACCESS_DENIED},         /* STATUS_SECTION_PROTECTION */
    {(NTSTATUS)0xC000011E, ERROR_FILE_INVALID},          /* STATUS_MAPPED_FILE_SIZE_ZERO */
    {(NTSTATUS)0xC0000220, ERROR_MAPPED_ALIGNMENT},      /* STATUS_MAPPED_ALIGNMENT */
    {(NTSTATUS)0xC000001F, ERROR_ACCESS_DENIED},         /* STATUS_INVALID_VIEW_SIZE */
    {(NTSTATUS)0xC0000019, ERROR_INVALID_ADDRESS},       /* STATUS_NOT_MAPPED_VIEW */
    {(NTSTATUS)0xC000001B, ERROR_INVALID_PARAMETER},     /* STATUS_UNABLE_TO_DELETE_SECTION */
    {(NTSTATUS)0xC0000045, ERROR_INVALID_PARAMETER},     /* STATUS_INVALID_PAGE_PROTECTION */
    {(NTSTATUS)0xC0000020, ERROR_BAD_EXE_FORMAT},        /* STATUS_INVALID_FILE_FOR_SECTION */
    {(NTSTATUS)0xC0000006, ERROR_NOACCESS},              /* STATUS_IN_PAGE_ERROR */
    {(NTSTATUS)0xC0000044, ERROR_NOT_ENOUGH_QUOTA},      /* STATUS_QUOTA_EXCEEDED */
    {(NTSTATUS)0xC000004A, ERROR_SIGNAL_REFUSED},        /* STATUS_SUSPEND_COUNT_EXCEEDED */
    {(NTSTATUS)0xC000010A, ERROR_ACCESS_DENIED},         /* STATUS_PROCESS_IS_TERMINATING */
    {(NTSTATUS)0xC0000235, ERROR_INVALID_HANDLE},        /* STATUS_HANDLE_NOT_CLOSABLE */
    {(NTSTATUS)0xC00001A1, ERROR_INVALID_LOCK_RANGE},    /* STATUS_INVALID_LOCK_RANGE */
    {(NTSTATUS)0xC0000138, ERROR_INVALID_ORDINAL},       /* STATUS_ORDINAL_NOT_FOUND */
};

ULONG NTAPI RtlNtStatusToDosError(NTSTATUS status)
{
    unsigned i;
    shz_set_last_status(status);                   /* like Windows: TEB.LastStatusValue follows the last translation */
    for (i = 0; i < sizeof status_map / sizeof status_map[0]; ++i)
        if (status_map[i].status == status) return status_map[i].error;
    for (i = 0; i < sizeof status_map_io / sizeof status_map_io[0]; ++i)
        if (status_map_io[i].status == status) return status_map_io[i].error;
    {
        extern ULONG NTAPI ShzIpcStatusToDosError(NTSTATUS);          /* ipc_ntdll.c: section/pipe/job/process statuses */
        const ULONG e = ShzIpcStatusToDosError(status);
        if (e != (ULONG)-1) return e;
    }
    if (NT_SUCCESS(status)) return 0;
    return ERROR_MR_MID_NOT_FOUND;                 /* 317: unmapped status, never silently "success" */
}

ULONG NTAPI RtlGetLastWin32Error(void) { return shz_last_error(); }
VOID NTAPI RtlSetLastWin32Error(ULONG e) { shz_set_last_error(e); }

/* ---------------------------------------------------------------- module init */
static int call_dll_main(SHZ_LDR_ENTRY *e, int reason, void *reserved)
{
    BOOL (WINAPI *entry)(HINSTANCE, DWORD, LPVOID) = e->EntryPoint;
    ULONG active = e->Flags & SHZ_LDR_CALLBACK_ACTIVE;
    int result;
    e->Flags |= SHZ_LDR_CALLBACK_ACTIVE;
    result = entry ? entry((HINSTANCE)e->DllBase, (DWORD)reason, reserved) : 1;
    e->Flags = (e->Flags & ~SHZ_LDR_CALLBACK_ACTIVE) | active;
    return result;
}

static void run_tls_callbacks(void *base, int reason, void *reserved)
{
    const IMAGE_DOS_HEADER *dos = base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)((const uint8_t *)base + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY *d = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    const IMAGE_TLS_DIRECTORY *tls;
    PIMAGE_TLS_CALLBACK *cb;
    if (!d->VirtualAddress) return;
    tls = (const IMAGE_TLS_DIRECTORY *)((const uint8_t *)base + d->VirtualAddress);
    cb = (PIMAGE_TLS_CALLBACK *)(uintptr_t)tls->AddressOfCallBacks;
    while (cb && *cb) {
        (*cb)(base, (DWORD)reason, reserved);
        ++cb;
    }
}

static unsigned g_attach_depth;               /* initialisation loops on the stack; under the loader lock */

static void attach_one(SHZ_LDR_ENTRY *e, void *reserved)
{
    e->Flags &= ~(SHZ_LDR_NEEDS_INIT | SHZ_LDR_AWAITING_TURN);
    e->Flags |= SHZ_LDR_CALLBACK_ACTIVE;
    run_tls_callbacks(e->DllBase, DLL_PROCESS_ATTACH, reserved);
    e->Flags &= ~SHZ_LDR_CALLBACK_ACTIVE;
    if (!call_dll_main(e, DLL_PROCESS_ATTACH, reserved)) {
        ShzDebugLine("ntdll: DllMain(DLL_PROCESS_ATTACH) failed\n");
        NtTerminateProcess(CURRENT_PROCESS, (NTSTATUS)0xC0000142);       /* STATUS_DLL_INIT_FAILED */
    }
}

/* The loaded module whose base name is the NUL-terminated ASCII `name`, or 0. */
static SHZ_LDR_ENTRY *entry_named(const char *name)
{
    LIST_ENTRY *head = &PEB_LDR(shz_peb())->InLoadOrderModuleList, *l;
    for (l = head->Flink; l != head; l = l->Flink) {
        SHZ_LDR_ENTRY *e = CONTAINING_RECORD(l, SHZ_LDR_ENTRY, InLoadOrderLinks);
        unsigned i, n = e->BaseDllName.Length / 2u;
        for (i = 0; i < n && name[i] && (e->BaseDllName.Buffer[i] | 0x20) == ((unsigned char)name[i] | 0x20); ++i) {}
        if (i == n && !name[i]) return e;
    }
    return 0;
}

/* Initialises a module after the not yet initialised modules it imports. The flag is cleared before the imports are
 * walked, so circular imports end. */
static void attach_with_imports(SHZ_LDR_ENTRY *e, void *reserved, unsigned depth)
{
    const uint8_t *base = e->DllBase;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
    const IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    const IMAGE_IMPORT_DESCRIPTOR *d;
    if (!(e->Flags & SHZ_LDR_NEEDS_INIT)) return;
    e->Flags &= ~SHZ_LDR_NEEDS_INIT;
    for (d = dir->VirtualAddress ? (const IMAGE_IMPORT_DESCRIPTOR *)(base + dir->VirtualAddress) : 0;
         d && d->Name && depth < 32; ++d) {
        const char *name = (const char *)(base + d->Name);
        static const char crt[] = "api-ms-win-crt-";
        SHZ_LDR_ENTRY *dep;
        unsigned k;
        for (k = 0; crt[k] && (name[k] | 0x20) == (crt[k] | 0x20); ++k) {}
        dep = entry_named(crt[k] ? name : "ucrtbase.dll");                  /* the CRT API sets' host */
        if (dep) attach_with_imports(dep, reserved, depth + 1);
    }
    attach_one(e, reserved);
}

/* Runs DLL_PROCESS_ATTACH (TLS callbacks first, then DllMain) for every module the loader marked, or DETACH.
 * A DllMain may call LoadLibrary, which comes back here: the nested run initialises what that load added (after its
 * pending imports) and leaves the other static imports to the loop already running, as Windows does. Running them
 * then would start them before the DLL whose DllMain is still executing has finished. */
static void run_init_routines(int reason, void *reserved, int executable_tls)
{
    SHZ_PEB_LDR_DATA *ldr = PEB_LDR(shz_peb());
    LIST_ENTRY *head = &ldr->InInitializationOrderModuleList, *l;
    if (reason == DLL_PROCESS_ATTACH) {
        const int nested = g_attach_depth != 0;
        if (!nested)
            for (l = head->Flink; l != head; l = l->Flink) {
                SHZ_LDR_ENTRY *e = CONTAINING_RECORD(l, SHZ_LDR_ENTRY, InInitializationOrderLinks);
                if (e->Flags & SHZ_LDR_NEEDS_INIT) e->Flags |= SHZ_LDR_AWAITING_TURN;
            }
        ++g_attach_depth;
        for (l = head->Flink; l != head; l = l->Flink) {
            SHZ_LDR_ENTRY *e = CONTAINING_RECORD(l, SHZ_LDR_ENTRY, InInitializationOrderLinks);
            if (!(e->Flags & SHZ_LDR_NEEDS_INIT)) continue;
            if (!nested) attach_one(e, reserved);
            else if (!(e->Flags & SHZ_LDR_AWAITING_TURN)) attach_with_imports(e, reserved, 0);
        }
        --g_attach_depth;
    }
    if (reason == DLL_PROCESS_ATTACH && executable_tls) {    /* executable TLS callbacks run once at startup */
        run_tls_callbacks(PEB_IMAGE_BASE(shz_peb()), reason, reserved);
    } else if (reason == DLL_PROCESS_DETACH) {                /* reverse order */
        for (l = head->Blink; l != head; l = l->Blink) {
            SHZ_LDR_ENTRY *e = CONTAINING_RECORD(l, SHZ_LDR_ENTRY, InInitializationOrderLinks);
            if (e->Flags & SHZ_LDR_DETACH_CALLED) continue;
            e->Flags |= SHZ_LDR_DETACH_CALLED;
            run_tls_callbacks(e->DllBase, reason, reserved);
            call_dll_main(e, reason, reserved);
        }
    }
}

void ShzRunInitRoutines(int reason, void *reserved) { run_init_routines(reason, reserved, 1); }

void ShzRunThreadAttach(int reason)
{
    extern void ShzLoaderLock(void), ShzLoaderUnlock(void);
    SHZ_PEB_LDR_DATA *ldr = PEB_LDR(shz_peb());
    LIST_ENTRY *head = &ldr->InInitializationOrderModuleList, *l;
    ShzLoaderLock();                                        /* thread notifications run under the loader lock, as on Windows */
    for (l = reason == DLL_THREAD_ATTACH ? head->Flink : head->Blink; l != head;
         l = reason == DLL_THREAD_ATTACH ? l->Flink : l->Blink) {
        SHZ_LDR_ENTRY *e = CONTAINING_RECORD(l, SHZ_LDR_ENTRY, InInitializationOrderLinks);
        if (e->Flags & SHZ_LDR_RETIRING) continue;
        run_tls_callbacks(e->DllBase, reason, 0);
        call_dll_main(e, reason, 0);
    }
    if (reason == DLL_THREAD_ATTACH) run_tls_callbacks(PEB_IMAGE_BASE(shz_peb()), reason, 0);
    ShzLoaderUnlock();
}

/* ---------------------------------------------------------------- process and thread start */
extern void ShzInitSync(void);

static volatile LONG g_shutdown_in_progress;

/* DLL_PROCESS_DETACH for every initialised module (reverse initialisation order), Reserved != NULL: process exit. */
SHZ_EXPORT NTSTATUS NTAPI LdrShutdownProcess(void)
{
    g_shutdown_in_progress = 1;
    ShzRunInitRoutines(DLL_PROCESS_DETACH, (void *)1);
    return STATUS_SUCCESS;
}

SHZ_EXPORT BOOLEAN NTAPI RtlDllShutdownInProgress(void) { return g_shutdown_in_progress != 0; }

/* Windows order: NtTerminateProcess(NULL) first ends every other thread of the process (and returns once they are gone),
 * then the loader runs DLL_PROCESS_DETACH with the caller as the only thread, then the process ends. Detach code therefore
 * never races with worker threads still running in (or on the stacks of) the modules being shut down. */
SHZ_EXPORT void NTAPI RtlExitUserProcess(NTSTATUS code)
{
    NtTerminateProcess(0, code);
    LdrShutdownProcess();
    NtTerminateProcess(CURRENT_PROCESS, code);
    for (;;) __asm__ volatile("hlt");
}

SHZ_EXPORT void NTAPI RtlExitUserThread(NTSTATUS code)
{
    ShzRunThreadAttach(DLL_THREAD_DETACH);
    NtTerminateThread(CURRENT_THREAD, code);
    for (;;) __asm__ volatile("hlt");
}

/* First user-mode code of every process: RCX = executable entry point (from the loader). */
SHZ_EXPORT void NTAPI ShzProcessStart(void *entry, void *unused)
{
    DWORD (WINAPI *main_entry)(PVOID) = entry;
    DWORD code;
    (void)unused;
    extern void ShzLoaderLockInit(void), ShzLoaderLock(void), ShzLoaderUnlock(void);
    ShzInitHeap();
    ShzInitSync();
    ShzLoaderLockInit();
    ShzLoaderLock();                                        /* static imports' DllMain run under the loader lock, as on Windows */
    ShzRunInitRoutines(DLL_PROCESS_ATTACH, (void *)1);
    ShzLoaderUnlock();
    code = main_entry((PVOID)shz_peb());
    RtlExitUserProcess((NTSTATUS)code);
}

/* First user-mode code of every additional thread: RCX = start routine, RDX = parameter. */
SHZ_EXPORT void NTAPI ShzThreadStart(void *start, void *param)
{
    DWORD (WINAPI *fn)(PVOID) = start;
    DWORD code;
    ShzRunThreadAttach(DLL_THREAD_ATTACH);
    code = fn(param);
    RtlExitUserThread((NTSTATUS)code);
}

/* ---------------------------------------------------------------- Ldr* */
static int wcs_eq_ci(const WCHAR *a, USHORT alen, const WCHAR *b, USHORT blen)
{
    USHORT i;
    if (alen != blen) return 0;
    for (i = 0; i < alen / 2; ++i) {
        WCHAR x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return 0;
    }
    return 1;
}

static SHZ_LDR_ENTRY *find_entry_by_name(const SHZ_UNICODE_STRING *name)
{
    SHZ_PEB_LDR_DATA *ldr = PEB_LDR(shz_peb());
    LIST_ENTRY *head = &ldr->InLoadOrderModuleList, *l;
    WCHAR tmp[64];
    USHORT n = name->Length / 2, i;
    SHZ_UNICODE_STRING want;
    int has_dot = 0, last_sep = 0;
    /* compare the base name; add ".dll" when the caller omitted an extension */
    for (i = 0; i < n; ++i) if (name->Buffer[i] == '\\' || name->Buffer[i] == '/') last_sep = i + 1;
    for (i = last_sep; i < n && (i - last_sep) < 55; ++i) { tmp[i - last_sep] = name->Buffer[i]; if (name->Buffer[i] == '.') has_dot = 1; }
    n = (USHORT)(n - last_sep);
    if (n > 55) n = 55;
    if (!has_dot) { tmp[n++] = '.'; tmp[n++] = 'd'; tmp[n++] = 'l'; tmp[n++] = 'l'; }
    want.Buffer = tmp; want.Length = (USHORT)(n * 2); want.MaximumLength = want.Length;
    for (l = head->Flink; l != head; l = l->Flink) {
        SHZ_LDR_ENTRY *e = CONTAINING_RECORD(l, SHZ_LDR_ENTRY, InLoadOrderLinks);
        if (wcs_eq_ci(e->BaseDllName.Buffer, e->BaseDllName.Length, want.Buffer, want.Length)) return e;
    }
    return 0;
}

SHZ_EXPORT NTSTATUS NTAPI LdrGetDllHandle(PWSTR path, PULONG flags, SHZ_UNICODE_STRING *name, PVOID *handle)
{
    SHZ_LDR_ENTRY *e = find_entry_by_name(name);
    (void)path; (void)flags;
    if (!e) return STATUS_DLL_NOT_FOUND;
    *handle = e->DllBase;
    return STATUS_SUCCESS;
}

SHZ_EXPORT NTSTATUS NTAPI LdrLoadDll(PWSTR path, PULONG flags, SHZ_UNICODE_STRING *name, PVOID *handle)
{
    /* search order, loader lock: ldr_search.c. `path` carries LoadLibraryExW flags or a search path (see there). */
    extern NTSTATUS ShzLdrLoadImage(PWSTR, SHZ_UNICODE_STRING *, ULONG64 *);
    extern void ShzLoaderLock(void), ShzLoaderUnlock(void);
    extern void ShzNotifyLoaded(LIST_ENTRY *, LIST_ENTRY *);
    ULONG64 base = 0;
    NTSTATUS st;
    LIST_ENTRY *tail_before;
    (void)flags;
    ShzLoaderLock();
    tail_before = PEB_LDR(shz_peb())->InLoadOrderModuleList.Blink;
    st = ShzLdrLoadImage(path, name, &base);
    if (!st) {
        /* Capture the actual newly published range before DllMain can retire
         * the unrelated old tail or recursively append its own notified batch. */
        LIST_ENTRY *first_loaded = tail_before->Flink;
        LIST_ENTRY *last_loaded = PEB_LDR(shz_peb())->InLoadOrderModuleList.Blink;
        *handle = (PVOID)(uintptr_t)base;
        run_init_routines(DLL_PROCESS_ATTACH, 0, 0);                              /* pending DLLs; no repeated executable TLS */
        ShzNotifyLoaded(first_loaded, last_loaded);                              /* exactly this mapped batch */
    }
    ShzLoaderUnlock();
    if (st) return st;
    return STATUS_SUCCESS;
}

#define LDR_PINNED 0xFFFFu                                  /* LoadCount of a pinned module: never released */


/* The unload event trace: the ring of RTL_UNLOAD_EVENT_TRACE records {BaseAddress, SizeOfImage, Sequence, TimeDateStamp,
 * CheckSum, ImageName[32], Version[2]} (104 bytes on x64, 64 entries) that debuggers and crash reporters (crashpad's
 * ProcessSnapshotWin) read, in this and in other processes at the same addresses (ntdll has one base in every process).
 * Records are captured while mapped and published only after the kernel commits a real image retirement. */
#define UNLOAD_TRACE_ENTRIES 64
typedef struct {
    PVOID BaseAddress;
    SIZE_T SizeOfImage;
    ULONG Sequence, TimeDateStamp, CheckSum;
    WCHAR ImageName[32];
    ULONG Version[2];
} SHZ_UNLOAD_EVENT_TRACE;
static SHZ_UNLOAD_EVENT_TRACE g_unload_trace[UNLOAD_TRACE_ENTRIES];
static ULONG g_unload_trace_size = sizeof(SHZ_UNLOAD_EVENT_TRACE), g_unload_trace_count = UNLOAD_TRACE_ENTRIES;
static PVOID g_unload_trace_ptr = g_unload_trace;

SHZ_EXPORT VOID NTAPI RtlGetUnloadEventTraceEx(PULONG *element_size, PULONG *element_count, PVOID *event_trace)
{
    *element_size = &g_unload_trace_size;
    *element_count = &g_unload_trace_count;
    *event_trace = &g_unload_trace_ptr;                    /* the address of the pointer to the ring, as on Windows */
}

SHZ_EXPORT PVOID NTAPI RtlGetUnloadEventTrace(VOID) { return g_unload_trace; }

static ULONG g_unload_trace_sequence;

static void capture_unload_trace(SHZ_LDR_ENTRY *e, SHZ_UNLOAD_EVENT_TRACE *record)
{
    const IMAGE_DOS_HEADER *dos = e->DllBase;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)((const BYTE *)e->DllBase + dos->e_lfanew);
    unsigned i;
    memset(record, 0, sizeof *record);
    record->BaseAddress = e->DllBase; record->SizeOfImage = e->SizeOfImage;
    record->TimeDateStamp = nt->FileHeader.TimeDateStamp; record->CheckSum = nt->OptionalHeader.CheckSum;
    for (i = 0; i < 31 && i < e->BaseDllName.Length / 2; ++i) record->ImageName[i] = e->BaseDllName.Buffer[i];
}

SHZ_EXPORT NTSTATUS NTAPI LdrUnloadDll(PVOID handle)
{
    extern void ShzLoaderLock(void), ShzLoaderUnlock(void), ShzNotifyUnloaded(SHZ_LDR_ENTRY *);
    shz_ldr_retire_buffer *buffer;
    SHZ_UNLOAD_EVENT_TRACE *records;
    NTSTATUS st;
    ULONG i;
    /* The fixed protocol bound is explicit; no callbacks run after a failed
     * prepare. Callback records and shared PEB entry storage outlive unmapping. */
    buffer = RtlAllocateHeap(ShzProcessHeap(), 0, sizeof *buffer + SHZ_LDR_RETIRE_MAX * sizeof *buffer->Entries);
    records = RtlAllocateHeap(ShzProcessHeap(), 0, SHZ_LDR_RETIRE_MAX * sizeof *records);
    if (!buffer || !records) {
        if (buffer) RtlFreeHeap(ShzProcessHeap(), 0, buffer);
        if (records) RtlFreeHeap(ShzProcessHeap(), 0, records);
        return STATUS_NO_MEMORY;
    }
    ShzLoaderLock();
    st = NtShzLoaderControl(SHZ_LDR_PREPARE, handle, buffer, SHZ_LDR_RETIRE_MAX);
    if (!st) {
        for (i = 0; i < buffer->Count; ++i)
            ((SHZ_LDR_ENTRY *)(ULONG_PTR)buffer->Entries[i])->Flags |= SHZ_LDR_RETIRING;
        for (i = 0; i < buffer->Count; ++i) {
            SHZ_LDR_ENTRY *e = (SHZ_LDR_ENTRY *)(ULONG_PTR)buffer->Entries[i];
            capture_unload_trace(e, &records[i]);
            /* Static TLS retirement was rejected by the actual kernel. All
             * selected images stay mapped through every detach callback. */
            if (!(e->Flags & (SHZ_LDR_NEEDS_INIT | SHZ_LDR_DETACH_CALLED))) {
                e->Flags |= SHZ_LDR_DETACH_CALLED;
                call_dll_main(e, DLL_PROCESS_DETACH, 0);
            }
            ShzNotifyUnloaded(e);
        }
        if (buffer->Count) st = NtShzLoaderCommit(buffer->Token);
        if (!st) for (i = 0; i < buffer->Count; ++i) {
            ULONG sequence = ++g_unload_trace_sequence;
            records[i].Sequence = sequence;
            g_unload_trace[(sequence - 1) % UNLOAD_TRACE_ENTRIES] = records[i];
        }
    }
    ShzLoaderUnlock();
    RtlFreeHeap(ShzProcessHeap(), 0, records);
    RtlFreeHeap(ShzProcessHeap(), 0, buffer);
    return st;
}

/* Flags: LDR_ADDREF_DLL_PIN (1) pins for the process lifetime. Kernel graph
 * references are authoritative; the published LoadCount mirrors their value. */
SHZ_EXPORT NTSTATUS NTAPI LdrAddRefDll(ULONG flags, PVOID handle)
{
    extern void ShzLoaderLock(void), ShzLoaderUnlock(void);
    NTSTATUS st;
    if (flags & ~1u) return STATUS_INVALID_PARAMETER;
    ShzLoaderLock();
    st = NtShzLoaderControl(flags & 1u ? SHZ_LDR_PIN : SHZ_LDR_ADDREF, handle, 0, 0);
    ShzLoaderUnlock();
    return st;
}

SHZ_EXPORT NTSTATUS NTAPI LdrGetProcedureAddress(PVOID module, const void *name_or_null, ULONG ordinal, PVOID *address)
{
    const uint8_t *base = module;
    const IMAGE_DOS_HEADER *dos = module;
    const IMAGE_NT_HEADERS *nt;
    const IMAGE_DATA_DIRECTORY *dd;
    const IMAGE_EXPORT_DIRECTORY *ex;
    const DWORD *funcs, *names;
    const WORD *ords;
    DWORD idx, rva;
    if (!module || dos->e_magic != IMAGE_DOS_SIGNATURE) return STATUS_INVALID_PARAMETER;
    nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress) return STATUS_ENTRYPOINT_NOT_FOUND;
    ex = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    funcs = (const DWORD *)(base + ex->AddressOfFunctions);
    names = (const DWORD *)(base + ex->AddressOfNames);
    ords = (const WORD *)(base + ex->AddressOfNameOrdinals);
    if (name_or_null) {
        const SHZ_UNICODE_STRING *dummy = 0; (void)dummy;
        const struct { USHORT Length, MaximumLength; PCHAR Buffer; } *as = name_or_null;         /* ANSI_STRING */
        USHORT i;
        DWORD k;
        if (as->Length && !as->Buffer) return STATUS_INVALID_PARAMETER;
        /* ANSI_STRING is counted and need not have a terminator. Compare its
         * whole length; a matching prefix is not the requested export. */
        for (k = 0; k < ex->NumberOfNames; ++k) {
            const char *candidate = (const char *)(base + names[k]);
            for (i = 0; i < as->Length; ++i)
                if (!candidate[i] || candidate[i] != as->Buffer[i]) break;
            if (i == as->Length && !candidate[i]) { idx = ords[k]; goto found; }
        }
        return STATUS_ENTRYPOINT_NOT_FOUND;
    } else {
        if (ordinal < ex->Base || ordinal - ex->Base >= ex->NumberOfFunctions) return STATUS_ORDINAL_NOT_FOUND;
        idx = ordinal - ex->Base;
    }
found:
    rva = funcs[idx];
    if (!rva) return STATUS_ENTRYPOINT_NOT_FOUND;
    if (rva >= dd->VirtualAddress && rva < dd->VirtualAddress + dd->Size) {
        /* forwarder string "DLL.Function": resolve through the loader, no self-recursion into ourselves */
        const char *fwd = (const char *)(base + rva);
        WCHAR wdll[64];
        SHZ_UNICODE_STRING us;
        struct { USHORT Length, MaximumLength; PCHAR Buffer; } as2;
        char fn[96];
        PVOID hmod = 0;
        unsigned d = 0, f = 0;
        NTSTATUS st;
        while (fwd[d] && fwd[d] != '.' && d < 56) { wdll[d] = (WCHAR)(unsigned char)fwd[d]; ++d; }
        if (fwd[d] != '.') return STATUS_ENTRYPOINT_NOT_FOUND;
        wdll[d++] = '.'; wdll[d] = 'd'; wdll[d + 1] = 'l'; wdll[d + 2] = 'l'; wdll[d + 3] = 0;
        us.Buffer = wdll; us.Length = (USHORT)((d + 3) * 2); us.MaximumLength = us.Length + 2;
        {
            unsigned k2 = 0;
            while (fwd[k2] && fwd[k2] != '.') ++k2;
            ++k2;
            while (fwd[k2] && f < sizeof fn - 1) fn[f++] = fwd[k2++];
            fn[f] = 0;
        }
        st = LdrLoadDll(0, 0, &us, &hmod);
        if (st) return st;
        as2.Buffer = fn; as2.Length = (USHORT)f; as2.MaximumLength = (USHORT)(f + 1);
        if (fn[0] == '#') {                                                        /* "DLL.#ordinal" */
            ULONG ord = 0;
            unsigned q;
            for (q = 1; fn[q] >= '0' && fn[q] <= '9' && ord < 65536; ++q) ord = ord * 10 + (ULONG)(fn[q] - '0');
            if (q == 1 || fn[q]) return STATUS_INVALID_IMAGE_FORMAT;
            return LdrGetProcedureAddress(hmod, 0, ord, address);
        }
        return LdrGetProcedureAddress(hmod, &as2, 0, address);
    }
    *address = (PVOID)(base + rva);
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- misc Rtl */
SHZ_EXPORT NTSTATUS NTAPI RtlGetVersion(OSVERSIONINFOW *v)
{
    /* Profile declaration (win11-amd64 target), not a verified Windows build. */
    if (v->dwOSVersionInfoSize < sizeof(OSVERSIONINFOW)) return STATUS_INVALID_PARAMETER;
    v->dwMajorVersion = PEB_OS_MAJOR(shz_peb());
    v->dwMinorVersion = PEB_OS_MINOR(shz_peb());
    v->dwBuildNumber = PEB_OS_BUILD(shz_peb());
    v->dwPlatformId = PEB_OS_PLATFORM(shz_peb());
    v->szCSDVersion[0] = 0;
    return STATUS_SUCCESS;
}

/* RtlGetDeviceFamilyInfoEnum (Windows 10 1607+; Chromium's base::win::GetWindowsDeviceFamily resolves it from ntdll with GetProcAddress
 * and CHECKs that it exists). *version = the UAP version quad (major<<48 | minor<<32 | build<<16 | revision) of the profile the PEB
 * declares, the same build RtlGetVersion reports; *family = DEVICEFAMILYINFOENUM_DESKTOP (3), what a PC-class system reports;
 * *form = DEVICEFAMILYDEVICEFORM_UNKNOWN (0): Kernel64 does not know the chassis (Windows reads it from the SMBIOS chassis type). Any
 * output pointer may be NULL. */
SHZ_EXPORT VOID NTAPI RtlGetDeviceFamilyInfoEnum(ULONGLONG *version, ULONG *family, ULONG *form)
{
    const uint64_t peb = shz_peb();
    if (version) *version = ((ULONGLONG)PEB_OS_MAJOR(peb) << 48) | ((ULONGLONG)PEB_OS_MINOR(peb) << 32) | ((ULONGLONG)PEB_OS_BUILD(peb) << 16) | 1;
    if (family) *family = 3;
    if (form) *form = 0;
}

/* DLL entry (ntdll has no DllMain on Windows; the loader still expects a valid entry point here). */
BOOL WINAPI ShzNtdllEntry(HINSTANCE h, DWORD reason, LPVOID reserved) { (void)h; (void)reason; (void)reserved; return TRUE; }
