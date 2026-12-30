/* SPDX-License-Identifier: GPL-2.0-only
 * Admission test of the address space lock (shz.smp=dispatch): the BSP and every AP cohort worker use one address space
 * at once. No CPU loads its CR3; the accesses go through copy_to_user/copy_from_user, as cross-process access does.
 * Each caller owns one page of a shared region and keeps splitting and merging the descriptors around the others:
 * write and read back, make its page read only (a write must now fail), allocate and release a private range.
 *
 * TLB shootdown: the BSP keeps moving one kernel page between frames, writing the round number first; every AP worker
 * reads through that one address, so its translation is warm. A value older than the last published round means an AP
 * still used the old frame after tlb_shootdown() returned.
 *
 * Objects: every caller opens or creates one of two named events, takes and closes a handle in one shared table and
 * drops its reference, so objects are published, looked up and freed by different CPUs all the time.
 */
#include "proc_internal.h"
#include "gfx.h"
#include "tlb.h"

#define SLOTS (2u * 64u)
static process_t *space;
static uint64_t region;
static uint64_t steps[SLOTS], errors;

#define MOVE_FRAMES 4u
static uint8_t *moving;                         /* the kernel page whose frame changes */
static uint64_t moving_home, frame[MOVE_FRAMES], round_published, reads, stale, requests_before;

static const char *const names[2] = { "smp-ob-a", "smp-ob-b" };
static uint64_t created, joined, object_errors;

static void object_step(unsigned slot, uint64_t n)
{
    const char *name = names[(slot + n) & 1];
    kobject_t *o = ob_open_named(name), *got = 0;
    uint32_t h = 0;
    unsigned bad = 0;
    if (!o) {
        kobject_t *fresh = ob_create(OB_EVENT, 0);
        if (!fresh) { __atomic_add_fetch(&object_errors, 1, __ATOMIC_RELAXED); return; }
        o = ob_publish(fresh, name);
        if (o != fresh) ob_deref(fresh);
        else __atomic_add_fetch(&created, 1, __ATOMIC_RELAXED);
    } else __atomic_add_fetch(&joined, 1, __ATOMIC_RELAXED);
    bad += o->type != OB_EVENT || o->name[7] != name[7];              /* a freed object would not look like this */
    if (handle_insert(space, o, 0, &h)) ++bad;
    else {
        if (handle_ref(space, h, OB_EVENT, &got, 0)) ++bad;
        else { bad += got != o; ob_deref(got); }
        bad += handle_close(space, h) != 0;
    }
    ob_deref(o);
    if (bad) __atomic_add_fetch(&object_errors, bad, __ATOMIC_RELAXED);
}

static void move_step(unsigned slot)
{
    if (!slot) {
        const uint64_t round = __atomic_load_n(&round_published, __ATOMIC_RELAXED) + 1, pa = frame[round % MOVE_FRAMES];
        *(volatile uint64_t *)p2v(pa) = round;
        KASSERT(!vm_map(kernel_pml4(), (uint64_t)moving, pa, PT_W | PT_NX));
        tlb_shootdown((uint64_t)moving, 1);
        __atomic_store_n(&round_published, round, __ATOMIC_RELEASE);
        return;
    }
    const uint64_t round = __atomic_load_n(&round_published, __ATOMIC_ACQUIRE);
    if (__atomic_load_n((uint64_t *)moving, __ATOMIC_ACQUIRE) < round) __atomic_add_fetch(&stale, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&reads, 1, __ATOMIC_RELAXED);
}

void smp_vm_test_prepare(void)
{
    uint64_t base = 0, size = (uint64_t)SLOTS * PAGE_SIZE;
    memset(steps, 0, sizeof steps);
    errors = 0;
    space = kzalloc(sizeof *space);
    KASSERT(space);
    space->pml4 = vm_new_space();
    KASSERT(space->pml4);
    vad_init(space);
    space->mmap_hint = 0x10000000ull;
    KASSERT(!vad_alloc(space, &base, &size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, VK_PRIVATE));
    region = base;

    moving = gfx_pages_alloc(PAGE_SIZE);
    KASSERT(moving);
    moving_home = vm_lookup(kernel_pml4(), (uint64_t)moving, 0);
    for (unsigned i = 0; i < MOVE_FRAMES; ++i) { frame[i] = pmm_alloc(); KASSERT(frame[i]); }
    round_published = reads = stale = 0;
    space->handle_cap = SLOTS;
    space->handles = kzalloc(SLOTS * sizeof *space->handles);
    KASSERT(space->handles);
    created = joined = object_errors = 0;
    requests_before = tlb_request_count();
}

void smp_vm_test_step(unsigned slot)
{
    if (!space || slot >= SLOTS) return;
    const uint64_t own = region + (uint64_t)slot * PAGE_SIZE, n = __atomic_load_n(&steps[slot], __ATOMIC_RELAXED) + 1;
    uint64_t wrote[2] = { 0x534d50564d000000ull | slot, n }, read[2] = { 0, 0 }, base = own, size = PAGE_SIZE;
    uint32_t old = 0;
    unsigned bad = 0;
    move_step(slot);
    for (unsigned i = 0; i < 64; ++i) object_step(slot, n + i);
    bad += copy_to_user(space, own, wrote, sizeof wrote) != 0;
    bad += vad_protect(space, &base, &size, PAGE_READONLY, &old) != 0 || old != PAGE_READWRITE;
    bad += copy_to_user(space, own, read, sizeof read) == 0;            /* read only: must be refused */
    bad += copy_from_user(space, read, own, sizeof read) != 0 || read[0] != wrote[0] || read[1] != wrote[1];
    base = own; size = PAGE_SIZE;
    bad += vad_protect(space, &base, &size, PAGE_READWRITE, &old) != 0 || old != PAGE_READONLY;

    base = 0; size = 2 * PAGE_SIZE;
    if (vad_alloc(space, &base, &size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, VK_PRIVATE)) ++bad;
    else {
        uint64_t zero = 1, release = 0;
        bad += copy_from_user(space, &zero, base + PAGE_SIZE, sizeof zero) != 0 || zero != 0;  /* fresh memory is zero */
        bad += copy_to_user(space, base + PAGE_SIZE, wrote, sizeof wrote) != 0;
        bad += copy_from_user(space, read, base + PAGE_SIZE, sizeof read) != 0 || read[0] != wrote[0] || read[1] != n;
        bad += vad_free(space, &base, &release, MEM_RELEASE) != 0;
    }
    if (bad) __atomic_add_fetch(&errors, bad, __ATOMIC_RELAXED);
    __atomic_store_n(&steps[slot], n, __ATOMIC_RELEASE);
}

/* After every caller has stopped. Returns nonzero when the admission must fail. */
int smp_vm_test_finish(void)
{
    uint64_t total = 0, base = region, size = 0;
    for (unsigned i = 0; i < SLOTS; ++i) total += __atomic_load_n(&steps[i], __ATOMIC_ACQUIRE);
    const unsigned left = space->vads.count;            /* the shared region, merged back into one descriptor */
    int bad = errors != 0 || total == 0 || left != 1;
    bad |= vad_free(space, &base, &size, MEM_RELEASE) != 0;
    unsigned named = 0;                                 /* every reference was dropped, so both names must be gone */
    for (unsigned i = 0; i < 2; ++i) {
        kobject_t *o = ob_open_named(names[i]);
        if (o) { ++named; ob_deref(o); }
    }
    bad |= object_errors != 0 || named || space->handle_count || !created;
    kprintf("SMP-DISPATCH ob: created=%llu joined=%llu errors=%llu named=%u handles=%u\n", created, joined, object_errors,
            named, space->handle_count);
    kfree(space->handles);
    vm_free_space(space->pml4);
    vad_destroy(space);
    kfree(space);
    space = 0;
    const uint64_t shootdowns = tlb_request_count() - requests_before;
    bad |= stale != 0 || !reads || !round_published || !shootdowns;
    KASSERT(!vm_map(kernel_pml4(), (uint64_t)moving, moving_home, PT_W | PT_NX));
    tlb_shootdown((uint64_t)moving, 1);
    for (unsigned i = 0; i < MOVE_FRAMES; ++i) pmm_free(frame[i]);
    gfx_pages_free(moving, PAGE_SIZE);
    kprintf("SMP-DISPATCH vm: steps=%llu errors=%llu descriptors=%u\n", total, errors, left);
    kprintf("SMP-DISPATCH tlb: shootdowns=%llu moves=%llu reads=%llu stale=%llu\n", shootdowns, round_published, reads, stale);
    return bad;
}
