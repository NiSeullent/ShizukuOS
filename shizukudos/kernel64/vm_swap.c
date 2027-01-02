/* SPDX-License-Identifier: GPL-2.0-only
 * Memory compressor (docs/KERNEL64_LOCKING.md, "swap"). When free memory runs low, private and stack pages that have not
 * been touched since the last scan are compressed (vm_lz.c) into pool pages and unmapped. The fault that touches one
 * again decompresses it. Nothing is written to disk.
 *
 * Victims are chosen under the owner's vad_lock, so the kernel paths that reach user memory through the direct map
 * (copy_to_user, image_poke, the fault handler) cannot hold a pointer into a page while it goes. TEB, PEB, image,
 * shared-view and VirtualLock'ed pages are never taken. */
#include "proc_internal.h"
#include "tlb_stubs.h"
#include "mem_lock.h"
#include "vm_lz.h"
#include "vm_swap.h"

#define PT_ACCESSED (1ull << 5)
#define ADDR_MASK 0x000ffffffffff000ull
#define CLASSES 4u
#define SCAN_BATCH 8u                           /* pages looked at per lock hold: compressing them keeps
                                                 * interrupts off, and more than a timer tick loses time */

/* A pool page is cut into equal chunks of one class; a chunk holds a 2-byte length and the stream. */
static const uint16_t chunk_size[CLASSES] = { 256, 512, 1024, 2048 };
struct zpage { uint32_t next, prev; uint16_t used; uint8_t cls, pooled; };   /* links: page frame number + 1 */
static struct zpage *zpages;                    /* indexed by page frame number; 0 until k64_pageout_start() */
static uint64_t zframes;
static uint32_t partial[CLASSES];               /* pool pages with a free chunk */
static pma_ticketlock_t zlock;
static uint8_t zbuf[2048];
static uint16_t zhash[VM_LZ_HASH];
static uint64_t stored_pages, pool_pages, total_out, total_in;

int __attribute__((weak)) k32_page_locked(const process_t *p, uint64_t page) { (void)p; (void)page; return 0; }

static uint64_t zenter(void)
{
    const uint64_t f = irq_save();
    while (!pma_ticket_reserve_try(&zlock)) { tlb_poll(); pma_spin_pause(); }
    const uint32_t ticket = __atomic_fetch_add(&zlock.next, 1, __ATOMIC_RELAXED);
    pma_ticket_reserve_release(&zlock);
    while (__atomic_load_n(&zlock.owner, __ATOMIC_ACQUIRE) != ticket) { tlb_poll(); pma_spin_pause(); }
    return f;
}

static void zleave(uint64_t f)
{
    KASSERT(pma_ticket_unlock(&zlock, __atomic_load_n(&zlock.owner, __ATOMIC_RELAXED)));
    irq_restore(f);
}

static void partial_push(uint64_t pfn)
{
    struct zpage *z = &zpages[pfn];
    z->prev = 0;
    z->next = partial[z->cls];
    if (z->next) zpages[z->next - 1].prev = (uint32_t)pfn + 1;
    partial[z->cls] = (uint32_t)pfn + 1;
}

static void partial_remove(uint64_t pfn)
{
    struct zpage *z = &zpages[pfn];
    if (z->prev) zpages[z->prev - 1].next = z->next;
    else partial[z->cls] = z->next;
    if (z->next) zpages[z->next - 1].prev = z->prev;
    z->next = z->prev = 0;
}

static int page_is_zero(const uint64_t *p)
{
    unsigned i;
    for (i = 0; i < PAGE_SIZE / 8; ++i)
        if (p[i]) return 0;
    return 1;
}

/* Stores the page in frame `pa`. 0: stored, *handle set (0 = an all-zero page, which needs no storage); *donated is set
 * when no page was free and `pa` itself became a pool page, so the caller must not free it. -1: does not compress. */
static int zswap_store(uint64_t pa, uint64_t *handle, int *donated)
{
    const uint8_t *page = (const uint8_t *)p2v(pa);
    unsigned n, cls, slot, slots;
    uint64_t pfn;
    uint8_t *chunk;
    *donated = 0;
    if (page_is_zero((const uint64_t *)page)) { *handle = 0; return 0; }
    const uint64_t f = zenter();
    n = vm_lz_compress(page, zbuf, sizeof zbuf - 2, zhash);
    if (!n) { zleave(f); return -1; }
    for (cls = 0; chunk_size[cls] < n + 2; ++cls) { }
    if (!partial[cls]) {
        uint64_t fresh = pmm_alloc();
        if (!fresh) { fresh = pa; *donated = 1; }            /* its content is in zbuf now */
        pfn = fresh >> 12;
        KASSERT(pfn < zframes);
        zpages[pfn].used = 0;
        zpages[pfn].cls = (uint8_t)cls;
        zpages[pfn].pooled = 1;
        partial_push(pfn);
        ++pool_pages;
    }
    pfn = partial[cls] - 1;
    slots = PAGE_SIZE / chunk_size[cls];
    for (slot = 0; zpages[pfn].used & (1u << slot); ++slot) { }
    KASSERT(slot < slots);
    zpages[pfn].used |= (uint16_t)(1u << slot);
    if (zpages[pfn].used == (uint16_t)((1u << slots) - 1u)) partial_remove(pfn);
    chunk = (uint8_t *)p2v(pfn << 12) + slot * chunk_size[cls];
    chunk[0] = (uint8_t)n;
    chunk[1] = (uint8_t)(n >> 8);
    memcpy(chunk + 2, zbuf, n);
    *handle = (pfn << 4 | slot) + 1;
    ++stored_pages;
    total_in += PAGE_SIZE;
    total_out += n;
    zleave(f);
    return 0;
}

static void zswap_load(uint64_t handle, uint8_t *page)
{
    if (!handle) { memset(page, 0, PAGE_SIZE); return; }
    const uint64_t pfn = (handle - 1) >> 4;
    const unsigned slot = (unsigned)((handle - 1) & 15);
    const uint64_t f = zenter();
    KASSERT(pfn < zframes && zpages[pfn].pooled && (zpages[pfn].used & (1u << slot)));
    const uint8_t *chunk = (const uint8_t *)p2v(pfn << 12) + slot * chunk_size[zpages[pfn].cls];
    KASSERT(!vm_lz_decompress(chunk + 2, chunk[0] | (unsigned)chunk[1] << 8, page));   /* kernel memory corrupted otherwise */
    zleave(f);
}

void zswap_free(uint64_t handle)
{
    if (!handle) return;
    const uint64_t pfn = (handle - 1) >> 4;
    const unsigned slot = (unsigned)((handle - 1) & 15);
    const uint64_t f = zenter();
    KASSERT(pfn < zframes && zpages[pfn].pooled && (zpages[pfn].used & (1u << slot)));
    const unsigned slots = PAGE_SIZE / chunk_size[zpages[pfn].cls];
    const int was_full = zpages[pfn].used == (uint16_t)((1u << slots) - 1u);
    zpages[pfn].used &= (uint16_t)~(1u << slot);
    --stored_pages;
    if (!zpages[pfn].used) {
        if (!was_full) partial_remove(pfn);
        zpages[pfn].pooled = 0;
        --pool_pages;
        pmm_free(pfn << 12);
    } else if (was_full) {
        partial_push(pfn);
    }
    zleave(f);
}

/* ---------------------------------------------------------------- page table entries (vad_lock held) */
int vm_swapped(uint64_t pml4, uint64_t va)
{
    const uint64_t *pte = vm_pte(pml4, va);
    return pte && !(*pte & PT_P) && (*pte & PT_SWAPPED);
}

int vm_swap_in(uint64_t pml4, uint64_t va, uint64_t flags)
{
    uint64_t *pte = vm_pte(pml4, va), pa, handle;
    if (!pte || (*pte & PT_P) || !(*pte & PT_SWAPPED)) return -1;
    pa = pmm_alloc();
    if (!pa) return -1;
    handle = *pte >> 12;
    zswap_load(handle, (uint8_t *)p2v(pa));
    zswap_free(handle);
    /* Accessed is set so the next scan does not take it straight back. */
    *pte = pa | (flags & (PT_W | PT_U | PT_NX | PT_PCD | PT_PWT)) | PT_ACCESSED | PT_P;
    invlpg(va);
    return 0;
}

/* One frame freed (1) or the page kept (0). */
static int swap_out(process_t *p, uint64_t va, uint64_t *pte)
{
    const uint64_t saved = *pte, pa = saved & ADDR_MASK;
    uint64_t handle = 0;
    int donated = 0;
    *pte = saved & ~(uint64_t)PT_P;             /* no thread of the process, on any CPU, writes it while it is compressed */
    invlpg(va);
    tlb_shootdown(va, 1);
    if (zswap_store(pa, &handle, &donated)) {
        *pte = saved;
        return 0;
    }
    *pte = handle << 12 | PT_SWAPPED;
    (void)p;
    if (donated) return 0;
    pmm_free(pa);
    return 1;
}

/* Looks at pages from *at in the locked process, at most SCAN_BATCH of them. Returns frames freed; *at = USER_TOP when
 * the address space is done. */
static unsigned scan(process_t *p, uint64_t *at, uint64_t want)
{
    unsigned i, budget = SCAN_BATCH, freed = 0;
    uint64_t va = *at;
    for (i = 0; i < p->vads.count && budget && freed < want; ++i) {
        const vad_t *v = &p->vads.v[i];
        if (v->end <= va) continue;
        if (va < v->start) va = v->start;
        if (v->state != VAD_COMMITTED || (v->kind != VK_PRIVATE && v->kind != VK_STACK)) {
            va = v->end;
            --budget;
            continue;
        }
        for (; va < v->end && budget && freed < want; va += PAGE_SIZE, --budget) {
            uint64_t *pte = vm_pte(p->pml4, va);
            if (!pte) {                                     /* no page table: skip to the next 2 MiB */
                va = (va | 0x1fffffull) + 1 - PAGE_SIZE;
                continue;
            }
            if (!(*pte & PT_P) || (*pte & (PT_PCD | PT_PWT))) continue;
            if (va >= p->peb && va < p->peb + PEB_BYTES) continue;
            if (*pte & PT_ACCESSED) {                       /* used since the last pass: a second chance */
                __atomic_and_fetch(pte, ~PT_ACCESSED, __ATOMIC_ACQ_REL);
                invlpg(va);
                continue;
            }
            if (pmm_frame_cow(*pte & ADDR_MASK) || k32_page_locked(p, va)) continue;
            freed += (unsigned)swap_out(p, va, pte);
        }
    }
    *at = i >= p->vads.count && budget && freed < want ? USER_TOP : va;
    return freed;
}

uint64_t vm_reclaim(uint64_t pages)
{
    static unsigned hand_slot = 1;              /* the clock hand: where the last call stopped */
    static uint64_t hand_va = USER_MIN;
    uint64_t freed = 0;
    unsigned moved = 0;
    if (!zpages) return 0;
    while (freed < pages && moved <= 2 * MAX_PROCS) {      /* two turns: the first one may only clear accessed bits */
        const uint64_t f = irq_save();
        process_t *p = process_slot(hand_slot);
        if (p && p->used && !p->teardown && p->pml4 != kernel_pml4() && p->vads.v) {
            const vad_guard_t g = vad_lock(p);
            if (!p->teardown) freed += scan(p, &hand_va, pages - freed);
            else hand_va = USER_TOP;
            vad_unlock(p, g);
        } else {
            hand_va = USER_TOP;
        }
        if (hand_va >= USER_TOP) {
            hand_va = USER_MIN;
            hand_slot = hand_slot >= MAX_PROCS ? 1 : hand_slot + 1;
            ++moved;
        }
        irq_restore(f);
    }
    return freed;
}

/* The pageout thread starts below this many free pages and works up to twice as many. */
static uint64_t low_water(void) { return pmm_total_count() / 32 > 1024 ? pmm_total_count() / 32 : 1024; }

/* The kernel's own allocations (loading a program, a thread's stack, page tables) cannot make room themselves: they are
 * made with address space locks held. So a thread about to take more memory, with half the low water left, compresses
 * some first instead of leaving it all to the pageout thread, which a busy machine does not run often enough. */
void vm_keep_reserve(void)
{
    static uint64_t not_before;                 /* nothing could be compressed: do not scan again on every fault */
    if (!zpages || pmm_free_count() >= low_water() / 2 || ticks_now() < not_before) return;
    if (!vm_reclaim(64)) not_before = ticks_now() + 50;
}

static void pageout_thread(void *arg)
{
    const uint64_t low = low_water();
    int announced = 0;
    (void)arg;
    for (;;) {
        thread_sleep_ms(50);
        const uint64_t free = pmm_free_count();
        if (free >= low) continue;
        const uint64_t got = vm_reclaim(2 * low - free);
        if (got && !announced) {
            announced = 1;
            kprintf("K64 swap: low memory (%llu pages free), compressing idle pages\n", (unsigned long long)free);
        }
    }
}

void k64_pageout_start(void)
{
    const uint64_t frames = mem_ram_top() >> 12;
    const unsigned n = (unsigned)((frames * sizeof *zpages + PAGE_SIZE - 1) / PAGE_SIZE);
    uint64_t table;
    if (k64_cmdline_has("shz.noswap")) return;
    table = pmm_alloc_contig(n);
    if (!table) return;
    zframes = frames;
    zpages = (struct zpage *)p2v(table);
    if (!thread_create("pageout", pageout_thread, 0))
        kprintf("K64 swap: pageout thread not started; pages are compressed only when a fault finds no memory\n");
}
