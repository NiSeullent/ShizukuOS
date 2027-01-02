/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 memory management.
 *
 * Address space (kernel half is shared by every process):
 *   k64_image_base      kernel image alias (physical 0 .. 4 MiB, 4 KiB pages, W^X), random in the top 1 GiB (kaslr.c)
 *   DIRECT_MAP          direct map, a random PML4 slot from 0xFFFF800000000000 up, of of all guest-physical memory this kernel owns or may touch
 *   0x0000000000010000..0x00007FFFFFFEEFFF  user space (per process)
 * Guest-physical layout (standalone/memholes.h SHZ_K64_*, the one contract every loader checks): 0..1 MiB boot
 * structures, 1..4 MiB kernel image + bss (every loader zeroes exactly this window; link.ld refuses an image that
 * outgrows it), 4..15 MiB heap, 15 MiB.. page allocator (initrd range excluded). RAM up to MAX_PAGES (4 GiB of guest-physical) is managed;
 * the standalone stub caps what it reports below 4 GiB (boot32.c MAX_RAM), 256 MiB configurations still work.
 * The direct map is built for all of RAM with 2 MiB pages (a 3.5 GiB guest costs 4 page directories).
 * Standalone builds (SHZ_STANDALONE) also take firmware memory holes from standalone/memholes.h: their pages stay
 * out of the page allocator, and holes inside the heap window are fenced off in the heap block list.
 */
#include "k64.h"
#include "vm_swap.h"
#include "cpu_memory_owner.h"
#include "mem_lock.h"
#include "standalone/memholes.h"              /* layout constants in every build; holes only when SHZ_STANDALONE */

#define HEAP_PA ((uint64_t)SHZ_K64_HEAP_GPA)    /* = end of the kernel window [1 MiB, 4 MiB) */
#define HEAP_BYTES ((uint64_t)SHZ_K64_HEAP_BYTES)   /* 11 MiB, [4 MiB, 15 MiB) */
#define PMM_BASE ((uint64_t)SHZ_K64_PMM_GPA)
#define MAX_PAGES (4096ull * 1024 * 1024 / PAGE_SIZE)
_Static_assert(HEAP_PA == SHZ_K64_KERNEL_END && HEAP_PA + HEAP_BYTES == PMM_BASE && HEAP_BYTES >= SHZ_K64_HEAP_KEEP,
               "heap starts at the kernel window end and ends at the page allocator");

#ifdef SHZ_STANDALONE
static uint64_t hole_gpa[SHZ_MEMHOLES_MAX], hole_end[SHZ_MEMHOLES_MAX];
static unsigned hole_count;
#endif

/* One bit per allocatable frame. The two maps live in reserved frames of the page allocator's own range, sized for the RAM
 * that is there: as static arrays for 4 GiB they took 256 KiB of the 4 MiB the image and its bss must fit in (link.ld).
 * page_map: unavailable, which includes firmware/initrd reservations and the maps themselves. page_allocated: set only by
 * the allocation APIs, so a reserved frame can never be freed. */
static uint8_t *page_map, *page_allocated;
static uint64_t map_bytes;                      /* of each map, a whole number of pages */
/* Identical frames mapped by several processes (copy-on-write image pages). An indexed frame is only ever mapped read-only
 * into user space: whoever wants to write it takes a private copy, or claims it when it is the last mapping.
 * frames == 0 (table not allocated) switches sharing off. */
struct share_frame { uint32_t next, hash; uint16_t extra; uint8_t indexed, unused; };   /* next: frame index + 1 */
#define SHARE_BUCKETS 16384u
static struct share_frame *frames;
static uint32_t *share_bucket;
static uint64_t shared_extra;                   /* mappings that would each have needed a frame of their own */
static shz_mem_lock_t pmm_lock,heap_lock;
static uint64_t pmm_pages, pmm_free_pages, pmm_hint;
static uint64_t kpml4;
static uint64_t ram_top;
extern int mem_probe_ok;

uint64_t kernel_pml4(void) { return kpml4; }

static int bit_get(uint64_t i) { return page_map[i >> 3] & (1u << (i & 7)); }
static void bit_set(uint64_t i) { page_map[i >> 3] |= (uint8_t)(1u << (i & 7)); }
static void bit_clr(uint64_t i) { page_map[i >> 3] &= (uint8_t)~(1u << (i & 7)); }
static int allocation_get(uint64_t i) { return page_allocated[i>>3]&(1u<<(i&7)); }
static void allocation_set(uint64_t i) { page_allocated[i>>3]|=(uint8_t)(1u<<(i&7)); }
static void allocation_clear(uint64_t i) { page_allocated[i>>3]&=(uint8_t)~(1u<<(i&7)); }

int shz_cpu_pmm_page_owned(uint64_t pa,const shz_bootinfo_t *bi)
{
    uint64_t i;int owned=0;shz_mem_guard_t guard;
    if(!bi || pa<PMM_BASE || (pa&(PAGE_SIZE-1)) || ram_top<PAGE_SIZE || pa>ram_top-PAGE_SIZE)
        return 0;
    i=(pa-PMM_BASE)/PAGE_SIZE;
    guard=shz_mem_lock_enter(&pmm_lock);if(!guard.valid) return 0;
    if(i>=pmm_pages || !bit_get(i) || !allocation_get(i)) goto done;
    /* page_map marks both allocations and initial reservations as unavailable.
     * Only allocations can authorize a table: exclude every reserved overlap. */
    if(bi->initrd_size && (bi->initrd_size>UINT64_MAX-bi->initrd_gpa ||
       (pa<bi->initrd_gpa+bi->initrd_size && bi->initrd_gpa<pa+PAGE_SIZE))) goto done;
#ifdef SHZ_STANDALONE
    for(unsigned h=0;h<hole_count;h++)
        if(pa<hole_end[h] && hole_gpa[h]<pa+PAGE_SIZE) goto done;
#endif
    owned=1;
done:
    shz_mem_lock_leave(&pmm_lock,guard);return owned;
}

/* pmm_lock held. */
static void share_unindex(uint64_t i)
{
    uint32_t *link = &share_bucket[frames[i].hash % SHARE_BUCKETS];
    while (*link && *link != (uint32_t)i + 1)
        link = &frames[*link - 1].next;
    KASSERT(*link);
    *link = frames[i].next;
    __atomic_store_n(&frames[i].indexed, 0, __ATOMIC_RELEASE);
}

uint64_t pmm_alloc(void)
{
    uint64_t n, i;const shz_mem_guard_t guard=shz_mem_lock_enter(&pmm_lock);
    if(!guard.valid) return 0;
    for (n = 0; n < pmm_pages; ++n) {
        i = (pmm_hint + n) % pmm_pages;
        if (!bit_get(i)) {
            bit_set(i);
            allocation_set(i);
            pmm_hint = i + 1;
            --pmm_free_pages;
            shz_mem_lock_leave(&pmm_lock,guard);
            memset((void *)p2v(PMM_BASE + i * PAGE_SIZE), 0, PAGE_SIZE);
            return PMM_BASE + i * PAGE_SIZE;
        }
    }
    shz_mem_lock_leave(&pmm_lock,guard);
    return 0;
}

void pmm_free(uint64_t pa)
{
    const shz_mem_guard_t guard=shz_mem_lock_enter(&pmm_lock);uint64_t i;
    KASSERT(guard.valid);
    KASSERT(pa >= PMM_BASE && !(pa & 0xfff));
    i = (pa - PMM_BASE) / PAGE_SIZE;
    KASSERT(i < pmm_pages && bit_get(i) && allocation_get(i)); /* live allocation only */
    if (frames && frames[i].extra) {                           /* other mappings remain */
        --frames[i].extra;
        --shared_extra;
        shz_mem_lock_leave(&pmm_lock,guard);
        return;
    }
    if (frames && frames[i].indexed)
        share_unindex(i);
    bit_clr(i);
    allocation_clear(i);
    ++pmm_free_pages;
    shz_mem_lock_leave(&pmm_lock,guard);
}

/* ---------------------------------------------------------------- shared frames */
static int share_index_of(uint64_t pa, uint64_t *i)
{
    if (!frames || pa < PMM_BASE || (pa & 0xfff) || (pa - PMM_BASE) / PAGE_SIZE >= pmm_pages)
        return 0;
    *i = (pa - PMM_BASE) / PAGE_SIZE;
    return 1;
}

int pmm_frame_cow(uint64_t pa)
{
    uint64_t i;
    return share_index_of(pa, &i) && __atomic_load_n(&frames[i].indexed, __ATOMIC_ACQUIRE);
}

unsigned pmm_frame_sharers(uint64_t pa)
{
    uint64_t i;
    return share_index_of(pa, &i) ? 1u + __atomic_load_n(&frames[i].extra, __ATOMIC_RELAXED) : 1u;
}

uint64_t pmm_shared_saved(void) { return __atomic_load_n(&shared_extra, __ATOMIC_RELAXED); }

/* `pa` holds content its one mapping no longer writes. Returns an indexed frame with the same bytes, with one more mapping
 * counted (the caller maps it instead and frees `pa`), or `pa` itself, now indexed. */
uint64_t pmm_share_frame(uint64_t pa)
{
    uint64_t i, k, h = 0xcbf29ce484222325ull;
    const uint64_t *w;
    uint32_t j, hash, b;
    if (!share_index_of(pa, &i))
        return pa;
    w = (const uint64_t *)p2v(pa);
    for (j = 0; j < PAGE_SIZE / 8; ++j)
        h = (h ^ w[j]) * 0x100000001b3ull;
    hash = (uint32_t)(h ^ (h >> 32));
    b = hash % SHARE_BUCKETS;
    const shz_mem_guard_t guard = shz_mem_lock_enter(&pmm_lock);
    KASSERT(guard.valid);
    KASSERT(bit_get(i) && allocation_get(i));
    if (!frames[i].indexed) {
        for (j = share_bucket[b]; j; j = frames[j - 1].next) {
            k = j - 1;
            if (frames[k].hash == hash && frames[k].extra < 0xffff &&
                !memcmp((const void *)p2v(PMM_BASE + k * PAGE_SIZE), w, PAGE_SIZE)) {
                ++frames[k].extra;
                ++shared_extra;
                shz_mem_lock_leave(&pmm_lock, guard);
                return PMM_BASE + k * PAGE_SIZE;
            }
        }
        frames[i].hash = hash;
        frames[i].next = share_bucket[b];
        share_bucket[b] = (uint32_t)i + 1;
        __atomic_store_n(&frames[i].indexed, 1, __ATOMIC_RELEASE);
    }
    shz_mem_lock_leave(&pmm_lock, guard);
    return pa;
}

/* The caller, holding a mapping of `pa`, wants to write. 1: the frame is (now) its own, map it writable. 0: others map it
 * too; copy it and pmm_free() this mapping's reference. */
int pmm_claim_frame(uint64_t pa)
{
    uint64_t i;
    int mine = 1;
    if (!share_index_of(pa, &i))
        return 1;
    const shz_mem_guard_t guard = shz_mem_lock_enter(&pmm_lock);
    KASSERT(guard.valid);
    if (frames[i].extra)
        mine = 0;
    else if (frames[i].indexed)
        share_unindex(i);
    shz_mem_lock_leave(&pmm_lock, guard);
    return mine;
}

/* A run of n physically contiguous zeroed pages (kernel stacks, the scheduler's thread table), searched top-down so the runs stay
 * clear of the single pages pmm_alloc() hands out from the bottom of the map. contig_hint is the exclusive upper bound of the next
 * search: it follows the last run handed out and is lifted again by pmm_free_contig(), so thread churn recycles the same slots. */
static uint64_t contig_hint;

uint64_t pmm_alloc_contig(unsigned n)
{
    uint64_t i, run, start, base = 0;shz_mem_guard_t guard;
    unsigned pass;
    if (!n) return 0;
    guard=shz_mem_lock_enter(&pmm_lock);if(!guard.valid) return 0;
    if(n>pmm_pages) { shz_mem_lock_leave(&pmm_lock,guard);return 0; }
    for (pass = 0; pass < 2 && !base; ++pass) {
        start = (!pass && contig_hint && contig_hint <= pmm_pages) ? contig_hint : pmm_pages;
        run = 0;
        for (i = start; i > 0;) {
            --i;
            if ((i & 7) == 7 && page_map[i >> 3] == 0xff) { i -= 7; run = 0; continue; }     /* a fully used byte of the map */
            if (bit_get(i)) { run = 0; continue; }
            if (++run == n) { base = i + 1; break; }                                        /* base is stored +1: 0 means none */
        }
    }
    if (!base) { shz_mem_lock_leave(&pmm_lock,guard); return 0; }
    --base;
    for (i = 0; i < n; ++i) { bit_set(base + i);allocation_set(base+i); }
    pmm_free_pages -= n;
    contig_hint = base;
    shz_mem_lock_leave(&pmm_lock,guard);
    memset((void *)p2v(PMM_BASE + base * PAGE_SIZE), 0, (size_t)n * PAGE_SIZE);
    return PMM_BASE + base * PAGE_SIZE;
}

void pmm_free_contig(uint64_t pa, unsigned n)
{
    uint64_t i,j;const shz_mem_guard_t guard=shz_mem_lock_enter(&pmm_lock);
    KASSERT(guard.valid);
    KASSERT(pa >= PMM_BASE && !(pa & 0xfff));
    i = (pa - PMM_BASE) / PAGE_SIZE;
    KASSERT(i<=pmm_pages && n<=pmm_pages-i);
    /* Validate the entire subrun before changing any state. Valid partial
     * allocation frees and the previous valid zero-count operation remain. */
    for(j=0;j<n;j++) KASSERT(bit_get(i+j) && allocation_get(i+j));
    for (; n; --n, ++i) {
        bit_clr(i);
        allocation_clear(i);
        ++pmm_free_pages;
    }
    if (i > contig_hint) contig_hint = i;
    shz_mem_lock_leave(&pmm_lock,guard);
}

uint64_t pmm_free_count(void)
{ const shz_mem_guard_t g=shz_mem_lock_enter(&pmm_lock);if(!g.valid) return 0;
  const uint64_t n=pmm_free_pages;shz_mem_lock_leave(&pmm_lock,g);return n; }
uint64_t pmm_total_count(void) { return pmm_pages; }

/* ---------------------------------------------------------------- paging */
static uint64_t *table_at(uint64_t pa) { return (uint64_t *)p2v(pa); }

static uint64_t *walk(uint64_t pml4, uint64_t va, int create, uint64_t user)
{
    uint64_t *t = table_at(pml4);
    int level;
    for (level = 3; level > 0; --level) {
        const unsigned idx = (va >> (12 + 9 * level)) & 511;
        uint64_t e = __atomic_load_n(&t[idx], __ATOMIC_ACQUIRE);
        if (!(e & PT_P)) {
            uint64_t pa;
            if (!create)
                return 0;
            pa = pmm_alloc();
            if (!pa)
                return 0;
            const uint64_t table = pa | PT_P | PT_W | (user ? PT_U : 0);
            if (__atomic_compare_exchange_n(&t[idx], &e, table, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                e = table;
            else
                pmm_free(pa);                   /* another CPU installed this table first; use theirs */
        }
        if (user && !(e & PT_U))
            e = __atomic_or_fetch(&t[idx], PT_U, __ATOMIC_ACQ_REL);
        t = table_at(e & 0x000ffffffffff000ull);
    }
    return &t[(va >> 12) & 511];
}

/* vm_swap.c provides the real one; harnesses that compile mem.c alone never create compressed entries. */
void __attribute__((weak)) zswap_free(uint64_t handle) { (void)handle; }

int vm_map(uint64_t pml4, uint64_t va, uint64_t pa, uint64_t flags)
{
    uint64_t *pte = walk(pml4, va, 1, flags & PT_U);
    if (!pte)
        return -1;
    if (!(*pte & PT_P) && (*pte & PT_SWAPPED))
        return -1;                              /* never silently drop a compressed page: swap it in first */
    if ((flags & PT_U) && pmm_frame_cow(pa & 0x000ffffffffff000ull))
        flags &= ~PT_W;                         /* a shared frame is written only after it has been copied or claimed */
    *pte = (pa & 0x000ffffffffff000ull) | (flags & (PT_W | PT_U | PT_NX | PT_PWT | PT_PCD)) | PT_P;
    invlpg(va);
    return 0;
}

int vm_unmap(uint64_t pml4, uint64_t va, uint64_t *pa_out)
{
    uint64_t *pte = walk(pml4, va, 0, 0);
    if (pte && !(*pte & PT_P) && (*pte & PT_SWAPPED)) {     /* a compressed page: drop it, there is no frame to return */
        zswap_free(*pte >> 12);
        *pte = 0;
        return -1;
    }
    if (!pte || !(*pte & PT_P))
        return -1;
    if (pa_out)
        *pa_out = *pte & 0x000ffffffffff000ull;
    *pte = 0;
    invlpg(va);
    return 0;
}

int vm_protect(uint64_t pml4, uint64_t va, uint64_t flags)
{
    uint64_t *pte = walk(pml4, va, 0, 0);
    if (!pte || !(*pte & PT_P))
        return -1;
    if ((flags & PT_U) && pmm_frame_cow(*pte & 0x000ffffffffff000ull))
        flags &= ~PT_W;
    *pte = (*pte & 0x000ffffffffff000ull) | (flags & (PT_W | PT_U | PT_NX)) | PT_P;
    invlpg(va);
    return 0;
}

uint64_t vm_lookup(uint64_t pml4, uint64_t va, uint64_t *flags_out)
{
    uint64_t *pte = walk(pml4, va, 0, 0);
    if (!pte || !(*pte & PT_P))
        return 0;
    if (flags_out)
        *flags_out = *pte & (PT_W | PT_U | PT_NX);
    return (*pte & 0x000ffffffffff000ull) | (va & 0xfff);
}

uint64_t *vm_pte(uint64_t pml4, uint64_t va) { return walk(pml4, va, 0, 0); }

uint64_t vm_new_space(void)
{
    const uint64_t pa = pmm_alloc();
    unsigned i;
    if (!pa)
        return 0;
    for (i = 256; i < 512; ++i)                 /* share the kernel half */
        table_at(pa)[i] = table_at(kpml4)[i];
    return pa;
}

static void free_level(uint64_t table_pa, int level)
{
    uint64_t *t = table_at(table_pa);
    unsigned i;
    for (i = 0; i < (level == 4 ? 256u : 512u); ++i) {
        if (level == 1 && !(t[i] & PT_P) && (t[i] & PT_SWAPPED))
            zswap_free(t[i] >> 12);
        if (!(t[i] & PT_P))
            continue;
        if (level == 1)
            pmm_free(t[i] & 0x000ffffffffff000ull);
        else
            free_level(t[i] & 0x000ffffffffff000ull, level - 1);
    }
    pmm_free(table_pa);
}

void vm_free_space(uint64_t pml4) { free_level(pml4, 4); }

static uint64_t count_level(uint64_t table_pa, int level)
{
    const uint64_t *t = table_at(table_pa);
    uint64_t n = 0;
    unsigned i;
    for (i = 0; i < (level == 4 ? 256u : 512u); ++i) {
        if (!(t[i] & PT_P) || !(t[i] & PT_U))
            continue;
        n += level == 1 ? 1 : count_level(t[i] & 0x000ffffffffff000ull, level - 1);
    }
    return n;
}

uint64_t vm_count_user_pages(uint64_t pml4) { return count_level(pml4, 4); }

/* ---------------------------------------------------------------- heap */
struct hblock { uint64_t size; uint64_t used; struct hblock *next; uint64_t magic; };
#define HMAGIC 0x4b48454150363421ull
#define HFENCE 2ull /* permanent reservation, distinct from a live zero-size allocation */
static struct hblock *heap_head;
static size_t heap_used_bytes, heap_total_bytes;

/* One free block per usable segment of the heap window [HEAP_PA, HEAP_PA + HEAP_BYTES). Firmware holes (standalone
 * builds only) split the window: each segment before a hole ends in a used, never-freed sentinel block (header
 * only, size 0), so kfree's merging of neighbouring free blocks never reaches across the hole, and nothing is ever
 * written inside it. Without holes this is the single block it always was. */
static void heap_init(void)
{
    const uint64_t window_end = HEAP_PA + HEAP_BYTES, hdr = sizeof(struct hblock);
    uint64_t seg = HEAP_PA;
    struct hblock *prev = 0;

    heap_head = 0;
    while (seg < window_end) {
        uint64_t stop = window_end, resume = window_end;
        struct hblock *b, *sentinel = 0;
#ifdef SHZ_STANDALONE
        unsigned h;
        for (h = 0; h < hole_count; ++h)        /* the nearest hole at or after seg */
            if (hole_end[h] > seg && hole_gpa[h] < stop) {
                stop = hole_gpa[h] > seg ? hole_gpa[h] : seg;
                resume = hole_end[h];
            }
#endif
        if (stop - seg >= 2 * hdr + 64) {
            b = (struct hblock *)p2v(seg);
            b->used = 0;
            b->magic = HMAGIC;
            b->next = 0;
            b->size = stop - seg - hdr;
            if (stop < window_end) {
                sentinel = (struct hblock *)p2v(stop - hdr);
                sentinel->size = 0;
                sentinel->used = HFENCE;
                sentinel->next = 0;
                sentinel->magic = HMAGIC;
                b->size -= hdr;
                b->next = sentinel;
            }
            if (prev)
                prev->next = b;
            else
                heap_head = b;
            prev = sentinel ? sentinel : b;
            heap_total_bytes += b->size;
        }
        seg = stop < window_end ? resume : window_end;
    }
    KASSERT(heap_head);
}

void *kmalloc(size_t n)
{
    if(n>SIZE_MAX-15) return 0;
    const shz_mem_guard_t guard=shz_mem_lock_enter(&heap_lock);if(!guard.valid) return 0;
    struct hblock *b;
    n = (n + 15) & ~(size_t)15;
    for (b = heap_head; b; b = b->next) {
        KASSERT(b->magic == HMAGIC);
        if (!b->used && b->size >= n) {
            if (b->size - n >= sizeof *b + 32) {
                struct hblock *rest = (struct hblock *)((uint8_t *)(b + 1) + n);
                rest->size = b->size - n - sizeof *b;
                rest->used = 0;
                rest->next = b->next;
                rest->magic = HMAGIC;
                b->size = n;
                b->next = rest;
            }
            b->used = 1;
            heap_used_bytes += b->size;
            shz_mem_lock_leave(&heap_lock,guard);
            return b + 1;
        }
    }
    shz_mem_lock_leave(&heap_lock,guard);
    return 0;
}

void *kzalloc(size_t n)
{
    void *p = kmalloc(n);
    if (p) memset(p, 0, n);
    return p;
}

void kfree(void *p)
{
    if(!p) return;
    const shz_mem_guard_t guard=shz_mem_lock_enter(&heap_lock);KASSERT(guard.valid);
    struct hblock *b, *n;
    const uint64_t address=(uint64_t)p;
    KASSERT(!(address&15) && address>=p2v(HEAP_PA)+sizeof *b && address<p2v(PMM_BASE));
    /* Establish real free-list membership before reading a caller-derived
     * header; a forged interior header or misaligned pointer is not a block. */
    for(b=heap_head;b && b+1!=p;b=b->next) KASSERT(b->magic==HMAGIC);
    KASSERT(b);
    KASSERT(b->magic == HMAGIC && b->used == 1); /* live allocation, never a reserved fence */
    b->used = 0;
    heap_used_bytes -= b->size;
    for (n = heap_head; n; n = n->next)
        while (!n->used && n->next && !n->next->used &&
               (uint64_t)(n+1)+n->size == (uint64_t)n->next) {
            n->size += sizeof *n + n->next->size;
            n->next = n->next->next;
        }
    shz_mem_lock_leave(&heap_lock,guard);
}

size_t kheap_used(void)
{ const shz_mem_guard_t g=shz_mem_lock_enter(&heap_lock);if(!g.valid) return 0;
  const size_t n=heap_used_bytes;shz_mem_lock_leave(&heap_lock,g);return n; }
size_t kheap_total(void) { return heap_total_bytes; }   /* HEAP_BYTES minus block headers and fenced firmware holes */

/* Allocations larger than the heap can hold (RAM file data): whole contiguous pages with one header page in front.
 * Only for callers that bound the size themselves; kmalloc never falls back to this. */
#define HLARGE 0x4c524745424b3436ull
struct hlarge { uint64_t magic; uint64_t pages; struct hlarge *next; };
static struct hlarge *large_head;

void *kmalloc_large(uint64_t bytes)
{
    const uint64_t pages = bytes / PAGE_SIZE + (bytes % PAGE_SIZE != 0) + 1;
    if (!bytes || pages > 0xffffffffull) return 0;
    const uint64_t pa = pmm_alloc_contig((unsigned)pages);
    if (!pa) return 0;
    struct hlarge *h = (struct hlarge *)p2v(pa);
    h->magic = HLARGE;
    h->pages = pages;
    const shz_mem_guard_t guard=shz_mem_lock_enter(&heap_lock);KASSERT(guard.valid);
    h->next = large_head;
    large_head = h;
    shz_mem_lock_leave(&heap_lock,guard);
    return (uint8_t *)h + PAGE_SIZE;
}

void kfree_large(void *p)
{
    if (!p) return;
    const shz_mem_guard_t guard=shz_mem_lock_enter(&heap_lock);KASSERT(guard.valid);
    struct hlarge **link, *h;
    for (link = &large_head; *link && (uint8_t *)*link + PAGE_SIZE != p; link = &(*link)->next) KASSERT((*link)->magic == HLARGE);
    h = *link;
    KASSERT(h && h->magic == HLARGE);
    *link = h->next;
    h->magic = 0;
    shz_mem_lock_leave(&heap_lock,guard);
    pmm_free_contig((uint64_t)h - p2v(0), (unsigned)h->pages);
}

/* ---------------------------------------------------------------- init */
static void map_2m(uint64_t pml4, uint64_t va, uint64_t pa, uint64_t flags)
{
    /* Kernel-only large-page mapping (used for the image alias and the direct map). */
    uint64_t *t = table_at(pml4);
    int level;
    for (level = 3; level > 1; --level) {
        const unsigned idx = (va >> (12 + 9 * level)) & 511;
        if (!(t[idx] & PT_P)) {
            const uint64_t n = pmm_alloc();
            KASSERT(n);
            t[idx] = n | PT_P | PT_W;
        }
        t = table_at(t[idx] & 0x000ffffffffff000ull);
    }
    t[(va >> 21) & 511] = pa | flags | PT_P | (1ull << 7);
}

/* W^X for the low 4 MiB (boot pages, kernel image, bss): text is read-only and executable through the image alias,
 * rodata read-only, everything else writable and never executable. The direct map is a second view of the same
 * pages, so text and rodata are read-only there too. CR0.WP makes ring 0 honour it. */
static void map_kernel_image(uint64_t pml4)
{
    extern const uint8_t __text_start[], __text_end[], __rodata_end[];
    const uint64_t text = kimage_v2p((uint64_t)__text_start), text_end = kimage_v2p((uint64_t)__text_end),
                   ro_end = kimage_v2p((uint64_t)__rodata_end);
    uint64_t pa;
    for (pa = 0; pa < HEAP_PA; pa += PAGE_SIZE) {
        const int code = pa >= text && pa < text_end, constant = pa >= text_end && pa < ro_end;
        const uint64_t alias = code ? 0 : constant ? PT_NX : PT_W | PT_NX;
        const uint64_t direct = code || constant ? PT_NX : PT_W | PT_NX;
        KASSERT(vm_map(pml4, k64_image_base + pa, pa, alias) == 0);
        KASSERT(vm_map(pml4, DIRECT_MAP + pa, pa, direct) == 0);
    }
}

/* The first run of `n` frames of the allocator's range, from its bottom, that the boot mapping reaches and that holds
 * neither the initial RAM image nor a firmware hole. */
static uint64_t map_place(const shz_bootinfo_t *bi, uint64_t n)
{
    uint64_t first = 0, i;
    for (i = 0; i < pmm_pages && PMM_BASE + (i + 1) * PAGE_SIZE <= (1ull << 30); ++i) {
        const uint64_t pa = PMM_BASE + i * PAGE_SIZE;
        int taken = bi->initrd_size && pa < bi->initrd_gpa + bi->initrd_size && bi->initrd_gpa < pa + PAGE_SIZE;
#ifdef SHZ_STANDALONE
        for (unsigned h = 0; h < hole_count; ++h)
            taken |= pa < hole_end[h] && hole_gpa[h] < pa + PAGE_SIZE;
#endif
        if (taken) first = i + 1;
        else if (i + 1 - first == n) return first;
    }
    kpanic("no room for the page allocator's maps");
}

void mem_init(const shz_bootinfo_t *bi)
{
    uint64_t off, first_initrd_page, last_initrd_page, i;
    unsigned c;

    ram_top = bi->ram_size;
    KASSERT(ram_top > (16ull << 20) && ram_top <= MAX_PAGES * PAGE_SIZE && !(ram_top & 0x1fffff));
    pmm_pages = (ram_top - PMM_BASE) / PAGE_SIZE;
    pmm_free_pages = pmm_pages;
#ifdef SHZ_STANDALONE
    {   /* Firmware ranges that are not RAM (standalone/memholes.h: e.g. OVMF's S3 ACPI NVS at 8 MiB), written by the
         * Multiboot stub or by the UEFI boot manager's direct boot; both refuse holes below the heap window or over
         * the initrd. Read through the boot mapping (physical memory below 1 GiB at K64_VIRT_BASE). */
        const shz_memholes_t *h = (const shz_memholes_t *)(K64_VIRT_BASE + SHZ_MEMHOLES_GPA);
        if (h->magic == SHZ_MEMHOLES_MAGIC && h->count <= SHZ_MEMHOLES_MAX && h->check == shz_memholes_sum(h)) {
            uint64_t heap_fenced = 0;
            for (c = 0; c < h->count; ++c) {
                const uint64_t a = h->hole[c].gpa, z = h->hole[c].gpa + h->hole[c].size;
                KASSERT(a >= HEAP_PA && z > a && !(a & 0xfff) && !(z & 0xfff));
                hole_gpa[hole_count] = a;
                hole_end[hole_count++] = z;
                if (a < PMM_BASE)
                    heap_fenced += (z < PMM_BASE ? z : PMM_BASE) - a;
            }
            if (h->count)
                kprintf("K64: %u firmware memory hole(s), kept out of the page allocator; %u KiB of the heap fenced off\n",
                        h->count, (uint32_t)(heap_fenced >> 10));
        }
    }
#endif
    map_bytes = ((pmm_pages + 7) / 8 + PAGE_SIZE - 1) & ~(uint64_t)(PAGE_SIZE - 1);
    const uint64_t map_pages = 2 * map_bytes / PAGE_SIZE;
    const uint64_t map_first = map_place(bi, map_pages), map_pa = PMM_BASE + map_first * PAGE_SIZE;
    page_map = (uint8_t *)p2v(map_pa);                              /* through the boot mapping, for now */
    page_allocated = page_map + map_bytes;
    memset(page_map, 0, 2 * map_bytes);
    for (i = map_first; i < map_first + map_pages; ++i) {
        bit_set(i);
        --pmm_free_pages;
    }
    if (bi->initrd_size) {                      /* keep the initial RAM image out of the allocator */
        first_initrd_page = (bi->initrd_gpa - PMM_BASE) / PAGE_SIZE;
        last_initrd_page = (bi->initrd_gpa + bi->initrd_size - 1 - PMM_BASE) / PAGE_SIZE;
        for (i = first_initrd_page; i <= last_initrd_page && i < pmm_pages; ++i) {
            bit_set(i);
            --pmm_free_pages;
        }
    }
#ifdef SHZ_STANDALONE
    for (c = 0; c < hole_count; ++c)
        for (off = hole_gpa[c] > PMM_BASE ? hole_gpa[c] : PMM_BASE; off < hole_end[c] && off < ram_top; off += PAGE_SIZE) {
            i = (off - PMM_BASE) / PAGE_SIZE;
            if (!bit_get(i)) {
                bit_set(i);
                --pmm_free_pages;
            }
        }
#endif
    /* Build the final tables while still running on the Supervisor's boot mapping, through
     * which physical memory below 1 GiB is reachable at K64_VIRT_BASE (phys_base_va). */
    kpml4 = pmm_alloc();
    KASSERT(kpml4);
    map_kernel_image(kpml4);                                        /* [0, 4 MiB), 4 KiB pages */
    for (off = HEAP_PA; off < ram_top; off += 0x200000)
        map_2m(kpml4, DIRECT_MAP + off, off, PT_W | PT_NX);         /* direct map of RAM */
    for (c = 0; c < bi->channel_count; ++c)                          /* IPC windows above RAM */
        for (off = 0; off < bi->channel[c].size; off += PAGE_SIZE)
            KASSERT(vm_map(kpml4, DIRECT_MAP + bi->channel[c].gpa + off, bi->channel[c].gpa + off, PT_W | PT_NX) == 0);
    /* Kernel windows (kwin.c: lazily populated file views and large kernel buffers) live in their own PML4 slot.
     * Its PDPT must exist now: every process PML4 copies the kernel half at creation (vm_new_space) and would
     * otherwise miss a slot created later, faulting on window pages while running on that process's tables. */
    KASSERT(walk(kpml4, KWIN_BASE, 1, 0));
    /* NT driver host image window (NTDRV_VA_BASE, its own PML4 slot 448): reserved here for the same reason, so a
     * .sys loaded after a process exists (NtLoadDriver from user mode) is mapped in that process's tables too. */
    KASSERT(walk(kpml4, NTDRV_VA_BASE, 1, 0));
    write_cr3(kpml4);
    phys_base_va = DIRECT_MAP;
    page_map = (uint8_t *)p2v(map_pa);          /* the boot mapping of low memory is gone */
    page_allocated = page_map + map_bytes;
    k64_kaslr_retire_loader_alias();
    heap_init();
    {   /* Sharing bookkeeping, one entry per allocatable frame; without it (tiny machines) nothing is shared. */
        const unsigned n = (unsigned)((pmm_pages * sizeof *frames + PAGE_SIZE - 1) / PAGE_SIZE);
        const uint64_t table = pmm_alloc_contig(n), heads = pmm_alloc_contig(SHARE_BUCKETS * 4 / PAGE_SIZE);
        if (table && heads) {
            share_bucket = (uint32_t *)p2v(heads);
            frames = (struct share_frame *)p2v(table);
        } else {
            if (table) pmm_free_contig(table, n);
            if (heads) pmm_free_contig(heads, SHARE_BUCKETS * 4 / PAGE_SIZE);
        }
    }
    /* Probe the top of RAM through the direct map (exercises page directories beyond 1 GiB on big guests). */
    {
        volatile uint64_t *top = (volatile uint64_t *)p2v(ram_top - PAGE_SIZE);
        const uint64_t pattern = 0x5348495a554b3634ull ^ ram_top;
        uint64_t saved = top[0];
        top[0] = pattern;
        mem_probe_ok = top[0] == pattern;
        top[0] = saved;
        shz_evidence(10, (ram_top >> 20) | ((uint64_t)mem_probe_ok << 32) | (pmm_free_pages << 33));
    }
}

int mem_probe_ok;
uint64_t mem_ram_top(void) { return ram_top; }

uint64_t phys_base_va = K64_VIRT_BASE;
