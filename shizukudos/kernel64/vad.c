/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 user virtual memory: a sorted set of address descriptors with Windows-style
 * reserve / commit / decommit / release / protect / query semantics, demand-zero page
 * population and user-memory copy helpers that validate against the descriptors.
 *
 * Concurrency: the kernel is preemptible and the threads of one process (and, for cross-process memory access, other
 * processes) use one descriptor set, so every public entry point below runs its descriptor and page-table work under the
 * process's address space lock (vad_lock: interrupts off plus a ticket lock, safe across CPUs). Nothing under the lock
 * sleeps; the two faults that read files (images, section views) drop the ticket around the read and still run with
 * interrupts off on the boot CPU only, as before. Unserialised, two threads calling
 * NtAllocateVirtualMemory / NtFreeVirtualMemory at once corrupted the set - a live thread stack's descriptor vanished and
 * the thread faulted on its own stack. A torn-down address space (process_teardown) is never touched again.
 */
#include "proc_internal.h"
#include "tlb_stubs.h"
#include "vm_swap.h"

#define PAGE_MASK (~(PAGE_SIZE - 1))
/* The end of the range a process may allocate in: below 4 GiB for a 32-bit program. */
static inline uint64_t user_top(const process_t *p) { return p->user_top ? p->user_top : USER_TOP; }

static inline uint64_t up(uint64_t v) { return (v + PAGE_SIZE - 1) & PAGE_MASK; }

/* pma_ticket_lock() that answers TLB requests while it waits: the holder may be waiting for this CPU. */
static uint32_t vad_ticket(pma_ticketlock_t *lock)
{
    while (!pma_ticket_reserve_try(lock)) { tlb_poll(); pma_spin_pause(); }
    const uint32_t ticket = __atomic_fetch_add(&lock->next, 1, __ATOMIC_RELAXED);
    pma_ticket_reserve_release(lock);
    while (__atomic_load_n(&lock->owner, __ATOMIC_ACQUIRE) != ticket) { tlb_poll(); pma_spin_pause(); }
    return ticket;
}

vad_guard_t vad_lock(process_t *p)
{
    vad_guard_t g;
    g.flags = irq_save();
    g.ticket = vad_ticket(&p->vm_lock);
    return g;
}

static void vad_drop_ticket(process_t *p, const vad_guard_t *g) { KASSERT(pma_ticket_unlock(&p->vm_lock, g->ticket)); }
static void vad_retake_ticket(process_t *p, vad_guard_t *g) { g->ticket = vad_ticket(&p->vm_lock); }

void vad_unlock(process_t *p, vad_guard_t g)
{
    vad_drop_ticket(p, &g);
    irq_restore(g.flags);
}

void vad_init(process_t *p)
{
    p->vads.cap = 64;
    p->vads.count = 0;
    p->vads.v = kzalloc(sizeof(vad_t) * p->vads.cap);
    KASSERT(p->vads.v);
}

void vad_destroy(process_t *p)
{
    kfree(p->vads.v);
    p->vads.v = 0;
    p->vads.count = p->vads.cap = 0;
}

static int vad_insert_at(process_t *p, unsigned idx, const vad_t *n)
{
    vad_set_t *s = &p->vads;
    if (s->count == s->cap) {
        vad_t *bigger = kzalloc(sizeof(vad_t) * s->cap * 2);
        if (!bigger)
            return -1;
        memcpy(bigger, s->v, sizeof(vad_t) * s->count);
        kfree(s->v);
        s->v = bigger;
        s->cap *= 2;
    }
    memmove(&s->v[idx + 1], &s->v[idx], sizeof(vad_t) * (s->count - idx));
    s->v[idx] = *n;
    ++s->count;
    return 0;
}

static void vad_remove_at(process_t *p, unsigned idx)
{
    vad_set_t *s = &p->vads;
    memmove(&s->v[idx], &s->v[idx + 1], sizeof(vad_t) * (s->count - idx - 1));
    --s->count;
}

/* Index of the first descriptor with end > addr. */
static unsigned vad_lower(process_t *p, uint64_t addr)
{
    unsigned lo = 0, hi = p->vads.count;
    while (lo < hi) {
        const unsigned mid = (lo + hi) / 2;
        if (p->vads.v[mid].end <= addr) lo = mid + 1; else hi = mid;
    }
    return lo;
}

vad_t *vad_find(process_t *p, uint64_t addr)
{
    const unsigned i = vad_lower(p, addr);
    return i < p->vads.count && p->vads.v[i].start <= addr ? &p->vads.v[i] : 0;
}

/* Split so that `at` (page aligned) is a descriptor boundary. */
static int vad_split(process_t *p, uint64_t at)
{
    const unsigned i = vad_lower(p, at);
    vad_t right;
    if (i >= p->vads.count || p->vads.v[i].start >= at || p->vads.v[i].end <= at)
        return 0;
    right = p->vads.v[i];
    right.start = at;
    p->vads.v[i].end = at;
    return vad_insert_at(p, i + 1, &right);
}

static void vad_coalesce(process_t *p)
{
    unsigned i = 0;
    while (i + 1 < p->vads.count) {
        vad_t *a = &p->vads.v[i], *b = &p->vads.v[i + 1];
        if (a->end == b->start && a->state == b->state && a->prot == b->prot && a->kind == b->kind &&
            a->alloc_base == b->alloc_base && a->alloc_prot == b->alloc_prot && a->img == b->img)
            { a->end = b->end; vad_remove_at(p, i + 1); }
        else
            ++i;
    }
}

static int range_free(process_t *p, uint64_t start, uint64_t end)
{
    const unsigned i = vad_lower(p, start);
    return !(i < p->vads.count && p->vads.v[i].start < end);
}

static void vad_apply_prot(process_t *p, vad_t *w, uint32_t new_prot);

uint64_t prot_to_ptflags(uint32_t prot)
{
    uint64_t f = PT_U;
    switch (prot & 0xff) {
    case PAGE_READONLY: f |= PT_NX; break;
    case PAGE_READWRITE: case PAGE_WRITECOPY: f |= PT_W | PT_NX; break;
    case PAGE_EXECUTE: case PAGE_EXECUTE_READ: break;
    case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY: f |= PT_W; break;
    default: f = 0; break;              /* NOACCESS: never mapped user-accessible */
    }
    if (prot & 0x200) f |= PT_PCD;
    return f;
}

static int prot_valid(uint32_t prot)
{
    const uint32_t base = prot & 0xff;
    return base == PAGE_NOACCESS || base == PAGE_READONLY || base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
           base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE ||
           base == PAGE_EXECUTE_WRITECOPY;
}

/* sysk32.c: records the working-set / commit peak (the moment before memory goes away); `released` also drops the
 * VirtualLock locks of the range (its pages are freed). */
extern void k32_before_unmap(process_t *p, uint64_t start, uint64_t end, int released);

/* Unmap [start, end) and free the physical pages: each batch only after every CPU has dropped its translations. */
#define UNMAP_BATCH 32u
static void unmap_free(uint64_t pml4, uint64_t start, uint64_t end)
{
    uint64_t a, pa, batch[UNMAP_BATCH], first = 0;
    unsigned n = 0;
    for (a = start; a < end; a += PAGE_SIZE) {
        if (vm_unmap(pml4, a, &pa) == 0) {
            if (!n) first = a;
            batch[n++] = pa;
        }
        if (n == UNMAP_BATCH || (n && a + PAGE_SIZE >= end)) {
            tlb_shootdown(first, (a - first) / PAGE_SIZE + 1);
            while (n) pmm_free(batch[--n]);
        }
    }
}

static void unmap_pages(process_t *p, uint64_t start, uint64_t end)
{
    k32_before_unmap(p, start, end, 1);
    unmap_free(p->pml4, start, end);
}

/* The contents of a committed range become undefined: the pages go, the commitment stays (DiscardVirtualMemory). */
void vad_discard(process_t *p, uint64_t start, uint64_t end)
{
    const vad_guard_t g = vad_lock(p);
    const unsigned i = vad_lower(p, start);
    unsigned j;
    for (j = i; j < p->vads.count && p->vads.v[j].start < end; ++j)
        if (p->vads.v[j].kind == VK_VMGUEST) break;             /* never free a page a machine still maps */
    if (j == p->vads.count || p->vads.v[j].start >= end)
        unmap_free(p->pml4, start, end);
    vad_unlock(p, g);
}

static int32_t vad_alloc_locked(process_t *p, uint64_t *base, uint64_t *size, uint32_t type, uint32_t prot, uint32_t kind)
{
    uint64_t start, end, len;
    const int commit = (type & MEM_COMMIT) != 0;
    int reserve = (type & MEM_RESERVE) != 0;
    if (!(commit || reserve) || !size || !*size || !base || !prot_valid(prot))
        return STATUS_INVALID_PARAMETER;
    if (!*base)
        reserve = 1;                                    /* commit with no base implies a fresh reservation */
    if ((type & ~(uint32_t)(MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN)))
        return STATUS_INVALID_PARAMETER;
    len = up(*size + (*base & (PAGE_SIZE - 1)));
    if (len == 0 || len > user_top(p))
        return STATUS_INVALID_PARAMETER;
    if (*base) {
        start = reserve ? (*base & PAGE_MASK) : (*base & PAGE_MASK);
        if (reserve && (start & 0xffff))
            start &= ~0xffffull;                        /* reservations are 64 KiB granular */
        end = start + len;
        if (start < USER_MIN || end > user_top(p) || end < start)
            return STATUS_INVALID_PARAMETER;
        if (reserve) {
            vad_t n;
            if (!range_free(p, start, end))
                return STATUS_CONFLICTING_ADDRESSES;
            n.start = start; n.end = end;
            n.state = commit ? VAD_COMMITTED : VAD_RESERVED;
            n.prot = prot; n.kind = kind; n.alloc_prot = prot; n.alloc_base = start; n.img = 0;
            if (vad_insert_at(p, vad_lower(p, start), &n))
                return STATUS_NO_MEMORY;
        } else {
            /* commit inside an existing reservation */
            uint64_t a;
            for (a = start; a < end; a = vad_find(p, a)->end)
                if (!vad_find(p, a))
                    return STATUS_INVALID_PARAMETER;
            if (vad_split(p, start) || vad_split(p, end))
                return STATUS_NO_MEMORY;
            if (((prot & 0xff) == PAGE_NOACCESS || (prot & 0x100)))
                k32_before_unmap(p, start, end, 0);     /* parked pages leave the working set (as in VirtualProtect) */
            for (a = start; a < end; a = vad_find(p, a)->end) {
                vad_t *v = vad_find(p, a);
                const int was_committed = v->state == VAD_COMMITTED;
                v->state = VAD_COMMITTED;
                if (was_committed && v->prot != prot) vad_apply_prot(p, v, prot);   /* resident pages follow the new protection */
                else v->prot = prot;
            }
        }
    } else {
        /* choose an address: top-down or first-fit from the mmap hint, 64 KiB aligned */
        uint64_t cand = (type & MEM_TOP_DOWN) ? (user_top(p) - len) & ~0xffffull : (p->mmap_hint + 0xffff) & ~0xffffull;
        unsigned tries = 0;
        if (!reserve)
            return STATUS_INVALID_PARAMETER;
        for (;;) {
            unsigned i;
            if (cand < USER_MIN || cand + len > user_top(p))
                return STATUS_NO_MEMORY;
            i = vad_lower(p, cand);
            if (!(i < p->vads.count && p->vads.v[i].start < cand + len))
                break;
            cand = (type & MEM_TOP_DOWN) ? (p->vads.v[i].start - len) & ~0xffffull : (p->vads.v[i].end + 0xffff) & ~0xffffull;
            if (++tries > 4096)
                return STATUS_NO_MEMORY;
        }
        {
            vad_t n;
            n.start = cand; n.end = cand + len;
            n.state = commit ? VAD_COMMITTED : VAD_RESERVED;
            n.prot = prot; n.kind = kind; n.alloc_prot = prot; n.alloc_base = cand; n.img = 0;
            if (vad_insert_at(p, vad_lower(p, cand), &n))
                return STATUS_NO_MEMORY;
        }
        start = cand;
        end = cand + len;
        if (!(type & MEM_TOP_DOWN))
            p->mmap_hint = end;
    }
    vad_coalesce(p);
    *base = start;
    *size = end - start;
    return STATUS_SUCCESS;
}

/* Inserts a descriptor at a fixed address with an explicit allocation base (image sections
 * belong to one allocation whose base is the image base). */
static int32_t vad_insert_fixed_locked(process_t *p, uint64_t start, uint64_t size, uint32_t state, uint32_t prot, uint32_t kind,
                         uint64_t alloc_base)
{
    vad_t n;
    const uint64_t end = start + up(size);
    if ((start & (PAGE_SIZE - 1)) || start < USER_MIN || end > user_top(p) || end <= start)
        return STATUS_INVALID_PARAMETER;
    if (!range_free(p, start, end))
        return STATUS_CONFLICTING_ADDRESSES;
    n.start = start; n.end = end; n.state = state; n.prot = prot; n.kind = kind;
    n.alloc_prot = prot; n.alloc_base = alloc_base; n.img = 0;
    return vad_insert_at(p, vad_lower(p, start), &n) ? STATUS_NO_MEMORY : STATUS_SUCCESS;
}

int32_t vad_insert_image(process_t *p, uint64_t start, uint64_t size, uint32_t prot, uint64_t alloc_base, void *img)
{
    const vad_guard_t g = vad_lock(p);
    const int32_t st = vad_insert_fixed_locked(p, start, size, VAD_COMMITTED, prot, VK_IMAGE, alloc_base);
    if (!st) vad_find(p, start)->img = img;     /* published with its image, never as plain demand-zero memory */
    vad_unlock(p, g);
    return st;
}

int vad_range_is_free(process_t *p, uint64_t start, uint64_t size)
{
    const vad_guard_t g = vad_lock(p);
    const int r = range_free(p, start, start + up(size));
    vad_unlock(p, g);
    return r;
}

static int32_t vad_free_locked(process_t *p, uint64_t *base, uint64_t *size, uint32_t type)
{
    uint64_t start, end;
    vad_t *v;
    if (!base || !size || !*base)
        return STATUS_INVALID_PARAMETER;
    v = vad_find(p, *base);
    if (v && v->kind == VK_VIEW)
        return (int32_t)0xC000001B;                     /* STATUS_UNABLE_TO_DELETE_SECTION: a view is unmapped, not freed */
    if (v && v->kind == VK_VMGUEST)
        return STATUS_ACCESS_DENIED;                    /* guest memory leaves only with its machine (shvm.c) */
    if (type == MEM_RELEASE) {
        if (!v)
            return STATUS_UNABLE_TO_FREE_VM;
        if (v->alloc_base != *base)
            return STATUS_FREE_VM_NOT_AT_BASE;
        if (*size != 0)
            return STATUS_INVALID_PARAMETER;
        start = v->start;
        end = start;
        {
            unsigned i;
            for (i = vad_lower(p, start); i < p->vads.count && p->vads.v[i].alloc_base == *base;)
                { end = p->vads.v[i].end; unmap_pages(p, p->vads.v[i].start, p->vads.v[i].end); vad_remove_at(p, i); }
        }
        *size = end - start;
        return STATUS_SUCCESS;
    }
    if (type == MEM_DECOMMIT) {
        uint64_t a;
        start = *base & PAGE_MASK;
        end = up(*base + *size);
        if (!*size || end <= start)
            return STATUS_INVALID_PARAMETER;
        for (a = start; a < end; a = vad_find(p, a)->end) {
            if (!vad_find(p, a))
                return STATUS_INVALID_PARAMETER;
            if (vad_find(p, a)->kind == VK_VMGUEST)
                return STATUS_ACCESS_DENIED;
        }
        if (vad_split(p, start) || vad_split(p, end))
            return STATUS_NO_MEMORY;
        for (a = start; a < end; a = vad_find(p, a)->end) {
            vad_t *w = vad_find(p, a);
            if (w->state == VAD_COMMITTED)
                unmap_pages(p, w->start, w->end);
            w->state = VAD_RESERVED;
        }
        vad_coalesce(p);
        *base = start;
        *size = end - start;
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

/* Gives the committed descriptor `w` the protection `new_prot` and rewrites the page-table entries of its resident pages to
 * match (a parked NOACCESS/GUARD page keeps its data but loses user access; a section view drops its mappings and view_fault maps
 * them again with the new protection). Used by VirtualProtect and by VirtualAlloc(MEM_COMMIT) over already committed pages, which
 * changes the protection the same way: without the page-table rewrite a stale entry (for example read/write after a change to
 * read/execute, or no-execute after a change to execute) would disagree with the descriptor, and the fault path, which judges the
 * access by the descriptor, would find the page present and restart the instruction forever. */
static void vad_apply_prot(process_t *p, vad_t *w, uint32_t new_prot)
{
    uint64_t va;
    if (w->kind == VK_VMGUEST)
        return;                                 /* stays read/write: the nested tables map the same pages */
    w->prot = new_prot;
    if (w->kind == VK_VIEW) {
        for (va = w->start; va < w->end; va += PAGE_SIZE)
            vm_unmap(p->pml4, va, 0);
        tlb_shootdown(w->start, (w->end - w->start) / PAGE_SIZE);
        return;
    }
    for (va = w->start; va < w->end; va += PAGE_SIZE)
        if (vm_lookup(p->pml4, va, 0)) {
            if ((new_prot & 0xff) == PAGE_NOACCESS || (new_prot & 0x100)) {
                uint64_t pa;
                if (vm_unmap(p->pml4, va, &pa) == 0)        /* NOACCESS/GUARD: re-fault on touch; keep the data: park it by */
                    vm_map(p->pml4, va, pa, 0);             /* remapping without user access */
            } else {
                const uint64_t pa = vm_lookup(p->pml4, va, 0) & ~0xfffull;
                vm_map(p->pml4, va, pa, prot_to_ptflags(new_prot));
            }
        }
    tlb_shootdown(w->start, (w->end - w->start) / PAGE_SIZE);
}

static int32_t vad_protect_locked(process_t *p, uint64_t *base, uint64_t *size, uint32_t new_prot, uint32_t *old_prot)
{
    uint64_t start = *base & PAGE_MASK, end = up(*base + *size), a;
    vad_t *v;
    if (!*size || end <= start || !prot_valid(new_prot))
        return STATUS_INVALID_PARAMETER;
    for (a = start; a < end; ) {
        v = vad_find(p, a);
        if (!v)
            return STATUS_INVALID_PARAMETER;
        if (v->state != VAD_COMMITTED)
            return STATUS_INVALID_PARAMETER;    /* NT: protecting uncommitted memory is an error */
        a = v->end;
    }
    v = vad_find(p, start);
    if (old_prot)
        *old_prot = v->prot;
    if (vad_split(p, start) || vad_split(p, end))
        return STATUS_NO_MEMORY;
    if ((new_prot & 0xff) == PAGE_NOACCESS || (new_prot & 0x100))
        k32_before_unmap(p, start, end, 0);             /* parked pages leave the working set */
    for (a = start; a < end; a = vad_find(p, a)->end)
        vad_apply_prot(p, vad_find(p, a), new_prot);
    vad_coalesce(p);
    return STATUS_SUCCESS;
}

static int32_t vad_query_locked(process_t *p, uint64_t addr, uint64_t *base, uint64_t *alloc_base, uint32_t *alloc_prot,
                  uint64_t *size, uint32_t *state, uint32_t *prot, uint32_t *type)
{
    vad_t *v;
    if (addr >= USER_TOP)
        return STATUS_INVALID_PARAMETER;
    v = vad_find(p, addr & PAGE_MASK);
    if (!v) {
        const unsigned i = vad_lower(p, addr);
        const uint64_t start = addr & PAGE_MASK;
        const uint64_t end = i < p->vads.count ? p->vads.v[i].start : USER_TOP;
        *base = start; *alloc_base = 0; *alloc_prot = 0; *size = end - start;
        *state = MEM_FREE; *prot = PAGE_NOACCESS; *type = 0;
        return STATUS_SUCCESS;
    }
    *base = v->start; *alloc_base = v->alloc_base; *alloc_prot = v->alloc_prot; *size = v->end - v->start;
    *state = v->state == VAD_COMMITTED ? MEM_COMMIT : MEM_RESERVE;
    *prot = v->state == VAD_COMMITTED ? v->prot : 0;
    *type = v->kind == VK_IMAGE ? MEM_IMAGE : v->kind == VK_VIEW ? MEM_MAPPED : MEM_PRIVATE;
    return STATUS_SUCCESS;
}

/* Demand-zero population of one committed page. Returns 0 when the access is legitimate
 * and the page is now mapped, nonzero (an NTSTATUS) otherwise. */
/* vad_lock held: give the page at `va`, currently mapped to the shared frame `pa`, a frame only this process writes. */
static int unshare_page(process_t *p, uint64_t va, uint64_t pa, uint64_t flags)
{
    if (pmm_claim_frame(pa)) {
        if (vm_map(p->pml4, va, pa, flags))
            return STATUS_NO_MEMORY;
        tlb_shootdown(va, 1);
        return 0;
    }
    const uint64_t own = pmm_alloc();
    if (!own)
        return STATUS_NO_MEMORY;
    memcpy((void *)p2v(own), (const void *)p2v(pa), PAGE_SIZE);
    if (vm_map(p->pml4, va, own, flags)) {
        pmm_free(own);
        return STATUS_NO_MEMORY;
    }
    tlb_shootdown(va, 1);                       /* other threads may still read through the old translation */
    pmm_free(pa);
    return 0;
}

/* vad_lock held. Maps the page at `va` to a frame shared with every identical image page, read-only. */
void vad_share_page(process_t *p, uint64_t va)
{
    uint64_t flags = 0, pa = vm_lookup(p->pml4, va, &flags) & ~0xfffull, other;
    if (!pa || !(flags & PT_U) || pmm_frame_cow(pa))
        return;
    if (flags & PT_W) {                         /* stop writes before the contents are compared */
        if (vm_map(p->pml4, va, pa, flags & ~PT_W))
            return;
        tlb_shootdown(va, 1);
    }
    other = pmm_share_frame(pa);
    if (other == pa)
        return;
    if (vm_map(p->pml4, va, other, flags & ~PT_W)) {   /* cannot happen: the page table exists */
        pmm_free(other);
        return;
    }
    tlb_shootdown(va, 1);
    pmm_free(pa);
}

/* Shares the resident pages of every image in the process, once the loader has finished relocating and binding them. A page
 * written later (data, a patched import) is copied on that first write. Locks for a few pages at a time. */
void vad_share_images(process_t *p)
{
    uint64_t at = USER_MIN;
    while (at < USER_TOP) {
        const vad_guard_t g = vad_lock(p);
        unsigned budget = 32;
        while (budget) {
            const unsigned i = vad_lower(p, at);
            if (p->teardown || i >= p->vads.count) {
                at = USER_TOP;
                break;
            }
            const vad_t *v = &p->vads.v[i];
            if (at < v->start)
                at = v->start;
            if (v->kind != VK_IMAGE || v->state != VAD_COMMITTED) {
                at = v->end;
                --budget;
                continue;
            }
            for (; at < v->end && budget; at += PAGE_SIZE, --budget)
                vad_share_page(p, at);
        }
        vad_unlock(p, g);
    }
}

static int user_fault_in_locked(process_t *p, uint64_t addr, int write, int exec, vad_guard_t *g)
{
    vad_t *v = vad_find(p, addr & PAGE_MASK);
    uint64_t pa, flags = 0;
    const uint32_t base = v ? v->prot & 0xff : 0;
    if (p->teardown)
        return STATUS_ACCESS_VIOLATION;         /* the address space is being (or has been) released */
    if (addr < USER_MIN || addr >= USER_TOP || !v || v->state != VAD_COMMITTED)
        return STATUS_ACCESS_VIOLATION;
    if (v->kind == VK_VMGUEST && !vm_lookup(p->pml4, addr, 0))
        return STATUS_ACCESS_VIOLATION;         /* every guest page is present; never demand-allocate here */
    if (v->kind == VK_VIEW) {                   /* may read the file: the descriptor pointer is stale afterwards */
        vad_drop_ticket(p, g);
        const int st = view_fault(p, v, addr, write, exec);
        vad_retake_ticket(p, g);
        return st;
    }
    if (base == PAGE_NOACCESS)
        return STATUS_ACCESS_VIOLATION;
    if (v->prot & 0x100) {                      /* PAGE_GUARD: one-shot, then normal protection */
        v->prot &= ~0x100u;
        return STATUS_GUARD_PAGE_VIOLATION;
    }
    if (write && !(base == PAGE_READWRITE || base == PAGE_WRITECOPY || base == PAGE_EXECUTE_READWRITE ||
                   base == PAGE_EXECUTE_WRITECOPY))
        return STATUS_ACCESS_VIOLATION;
    if (exec && !(base >= PAGE_EXECUTE))
        return STATUS_ACCESS_VIOLATION;
    if (vm_swapped(p->pml4, addr))
        return vm_swap_in(p->pml4, addr & PAGE_MASK, prot_to_ptflags(v->prot)) ? STATUS_NO_MEMORY : 0;
    if ((pa = vm_lookup(p->pml4, addr, &flags))) {
        /* Already present: a racing fault, or an entry that disagrees with the descriptor. The access was judged legal by the
         * descriptor above, so when the entry lacks what the descriptor grants (write, execute, user access) bring it in line
         * instead of restarting the instruction into the same fault forever. */
        const uint64_t want = prot_to_ptflags(v->prot);
        if (write && !(flags & PT_W) && (want & PT_W) && pmm_frame_cow(pa & ~0xfffull))
            return unshare_page(p, addr & PAGE_MASK, pa & ~0xfffull, want);
        if (!v->img && ((write && !(flags & PT_W) && (want & PT_W)) || (exec && (flags & PT_NX) && !(want & PT_NX)) ||
                        (!(flags & PT_U) && (want & PT_U))))
            vm_map(p->pml4, addr & PAGE_MASK, pa & ~0xfffull, want);
        return 0;
    }
    if (v->img) {                               /* file-backed image page: read (and relocate) it now */
        vad_drop_ticket(p, g);
        const int st = ldr_image_fault(p, v, addr);
        vad_retake_ticket(p, g);
        return st;
    }
    pa = pmm_alloc();
    if (!pa)
        return STATUS_NO_MEMORY;
    if (vm_map(p->pml4, addr & PAGE_MASK, pa, prot_to_ptflags(v->prot))) {
        pmm_free(pa);
        return STATUS_NO_MEMORY;
    }
    return 0;
}

static int user_page(process_t *p, uint64_t uva, int write, uint64_t *kva, vad_guard_t *g)
{
    uint64_t flags = 0, pa;
    if (uva < USER_MIN || uva >= USER_TOP || p->teardown)
        return -1;
    pa = vm_lookup(p->pml4, uva, &flags);
    /* Two passes: the first touch of an image page maps it shared and read-only, and a write needs a second fault to get
     * its own copy. The CPU does that by faulting again; the kernel has to ask twice. */
    for (int pass = 0; pass < 2 && (!pa || !(flags & PT_U) || (write && !(flags & PT_W))); ++pass) {
        int st = user_fault_in_locked(p, uva, write, 0, g);
        if (st == STATUS_NO_MEMORY && !p->teardown) {          /* make room, then try once more */
            vad_drop_ticket(p, g);
            const uint64_t got = vm_reclaim(256);
            vad_retake_ticket(p, g);
            if (got && !p->teardown) st = user_fault_in_locked(p, uva, write, 0, g);
        }
        if (st || p->teardown)
            return -1;
        flags = 0;
        pa = vm_lookup(p->pml4, uva, &flags);
    }
    if (!pa || !(flags & PT_U) || (write && !(flags & PT_W)))
        return -1;
    *kva = p2v(pa);
    return 0;
}

/* The loader's single access path to a process's memory (IAT binding, base-relocation fixups of RAM images, TLS index
 * and arrays, security cookie, CFG pointers, the mapped header). The page is produced exactly like a fault would
 * produce it - a file-backed image page is read and relocated by ldr_image_fault(), any other committed page is
 * demand-zero - and then accessed through the direct map WHATEVER ITS PROTECTION, as the Windows loader does with a
 * temporary unprotect (an IAT inside read-only .rdata is normal for MSVC-linked images). A NOACCESS page is populated
 * without user access, so a later VirtualProtect finds its content. Returns the kernel address of the page, or NULL
 * when `va` is not committed memory of the process. */
/* vad_lock held (it is dropped while an image page is read). */
static uint8_t *loader_page(process_t *p, uint64_t va, int write, vad_guard_t *g)
{
    const uint64_t page = va & PAGE_MASK;
    uint64_t pa;
    if (va < USER_MIN || va >= USER_TOP) return 0;
    pa = vm_lookup(p->pml4, page, 0);
    if (!pa) {
        vad_t *v = vad_find(p, page);
        if (!v || v->state != VAD_COMMITTED) return 0;
        if (vm_swapped(p->pml4, page)) {
            if (vm_swap_in(p->pml4, page, (v->prot & 0xff) == PAGE_NOACCESS ? 0 : prot_to_ptflags(v->prot))) return 0;
        } else if (v->img) {
            vad_drop_ticket(p, g);
            const int st = ldr_image_fault(p, v, page);
            vad_retake_ticket(p, g);
            if (st) return 0;
        } else {
            pa = pmm_alloc();                                   /* zeroed */
            if (!pa) return 0;
            if (vm_map(p->pml4, page, pa, (v->prot & 0xff) == PAGE_NOACCESS ? 0 : prot_to_ptflags(v->prot))) {
                pmm_free(pa);
                return 0;
            }
        }
        pa = vm_lookup(p->pml4, page, 0);
        if (!pa) return 0;
    }
    if (write && pmm_frame_cow(pa & PAGE_MASK)) {
        uint64_t flags = 0;
        vm_lookup(p->pml4, page, &flags);
        if (unshare_page(p, page, pa & PAGE_MASK, flags)) return 0;
        pa = vm_lookup(p->pml4, page, 0);
        if (!pa) return 0;
    }
    return (uint8_t *)p2v(pa & PAGE_MASK);
}

/* For relocating image pages: they are never compressed, so the pointer stays valid after the lock is dropped. */
uint8_t *image_kpage(process_t *p, uint64_t va)
{
    vad_guard_t g = vad_lock(p);
    uint8_t *page = loader_page(p, va, 1, &g);
    vad_unlock(p, g);
    return page;
}

static int image_access(process_t *p, uint64_t va, void *buf, uint64_t n, int write)
{
    uint8_t *b = buf;
    if (va + n < va) return -1;
    while (n) {
        uint64_t chunk = PAGE_SIZE - (va & 0xfff);
        if (chunk > n) chunk = n;
        vad_guard_t g = vad_lock(p);                    /* held across the copy: the page cannot be compressed away */
        uint8_t *pg = loader_page(p, va, write, &g);
        if (!pg) { vad_unlock(p, g); return -1; }
        if (write) memcpy(pg + (va & 0xfff), b, chunk);
        else memcpy(b, pg + (va & 0xfff), chunk);
        vad_unlock(p, g);
        b += chunk; va += chunk; n -= chunk;
    }
    return 0;
}

int image_poke(process_t *p, uint64_t va, const void *src, uint64_t n) { return image_access(p, va, (void *)src, n, 1); }
int image_peek(process_t *p, uint64_t va, void *dst, uint64_t n) { return image_access(p, va, dst, n, 0); }

int copy_from_user(process_t *p, void *dst, uint64_t uva, uint64_t n)
{
    uint8_t *d = dst;
    if (uva + n < uva)
        return -1;
    while (n) {
        uint64_t kva, chunk = PAGE_SIZE - (uva & 0xfff);
        if (chunk > n) chunk = n;
        vad_guard_t g = vad_lock(p);
        if (user_page(p, uva, 0, &kva, &g)) { vad_unlock(p, g); return -1; }
        memcpy(d, (void *)kva, chunk);
        vad_unlock(p, g);
        d += chunk; uva += chunk; n -= chunk;
    }
    return 0;
}

int copy_to_user(process_t *p, uint64_t uva, const void *src, uint64_t n)
{
    const uint8_t *s = src;
    if (uva + n < uva)
        return -1;
    while (n) {
        uint64_t kva, chunk = PAGE_SIZE - (uva & 0xfff);
        if (chunk > n) chunk = n;
        vad_guard_t g = vad_lock(p);
        if (user_page(p, uva, 1, &kva, &g)) { vad_unlock(p, g); return -1; }
        memcpy((void *)kva, s, chunk);
        vad_unlock(p, g);
        s += chunk; uva += chunk; n -= chunk;
    }
    return 0;
}

int user_string_len(process_t *p, uint64_t uva, uint64_t max, uint64_t *len)
{
    uint64_t n = 0;
    while (n < max) {
        uint64_t kva;
        vad_guard_t g = vad_lock(p);
        char c;
        if (user_page(p, uva + n, 0, &kva, &g)) { vad_unlock(p, g); return -1; }
        c = *(char *)kva;
        vad_unlock(p, g);
        if (c == 0) {
            *len = n;
            return 0;
        }
        ++n;
    }
    return -1;
}

/* ---------------------------------------------------------------- serialised entry points (see the header comment) */
int32_t vad_alloc(process_t *p, uint64_t *base, uint64_t *size, uint32_t type, uint32_t prot, uint32_t kind)
{
    const vad_guard_t g = vad_lock(p);
    const int32_t st = vad_alloc_locked(p, base, size, type, prot, kind);
    vad_unlock(p, g);
    return st;
}

int32_t vad_insert_fixed(process_t *p, uint64_t start, uint64_t size, uint32_t state, uint32_t prot, uint32_t kind,
                         uint64_t alloc_base)
{
    const vad_guard_t g = vad_lock(p);
    const int32_t st = vad_insert_fixed_locked(p, start, size, state, prot, kind, alloc_base);
    vad_unlock(p, g);
    return st;
}

int32_t vad_free(process_t *p, uint64_t *base, uint64_t *size, uint32_t type)
{
    const vad_guard_t g = vad_lock(p);
    const int32_t st = vad_free_locked(p, base, size, type);
    vad_unlock(p, g);
    return st;
}

int32_t vad_protect(process_t *p, uint64_t *base, uint64_t *size, uint32_t new_prot, uint32_t *old_prot)
{
    const vad_guard_t g = vad_lock(p);
    const int32_t st = vad_protect_locked(p, base, size, new_prot, old_prot);
    vad_unlock(p, g);
    return st;
}

int32_t vad_query(process_t *p, uint64_t addr, uint64_t *base, uint64_t *alloc_base, uint32_t *alloc_prot,
                  uint64_t *size, uint32_t *state, uint32_t *prot, uint32_t *type)
{
    const vad_guard_t g = vad_lock(p);
    const int32_t st = vad_query_locked(p, addr, base, alloc_base, alloc_prot, size, state, prot, type);
    vad_unlock(p, g);
    return st;
}

int user_fault_in(process_t *p, uint64_t addr, int write, int exec)
{
    unsigned tries = 0;
    for (;;) {
        vad_guard_t g = vad_lock(p);
        const int st = user_fault_in_locked(p, addr, write, exec, &g);
        vad_unlock(p, g);
        /* Out of memory: compress idle pages (without holding any address space lock) and take the fault again. */
        if (st != STATUS_NO_MEMORY || ++tries > 4 || !vm_reclaim(256))
            return st;
    }
}

/* Removes the descriptors of the view mapped at `base` (its pages must already be unmapped: they belong to the section). */
int32_t vad_remove_kind(process_t *p, uint64_t base, uint32_t kind)
{
    const vad_guard_t g = vad_lock(p);
    unsigned i = vad_lower(p, base);
    int found = 0;
    while (i < p->vads.count && p->vads.v[i].alloc_base == base && p->vads.v[i].kind == kind) {
        vad_remove_at(p, i);
        found = 1;
    }
    vad_unlock(p, g);
    return found ? STATUS_SUCCESS : (int32_t)0xC0000019;   /* STATUS_NOT_MAPPED_VIEW */
}

int32_t vad_remove_view(process_t *p, uint64_t base) { return vad_remove_kind(p, base, VK_VIEW); }

/* No section support linked in: a view descriptor cannot exist, but fail safely. */
int __attribute__((weak)) view_fault(process_t *p, vad_t *v, uint64_t addr, int write, int exec)
{
    (void)p; (void)v; (void)addr; (void)write; (void)exec;
    return STATUS_ACCESS_VIOLATION;
}
