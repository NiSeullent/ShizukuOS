/* SPDX-License-Identifier: GPL-2.0-only
 * Admission test of the address space lock (shz.smp=dispatch): the BSP and every AP cohort worker use one address space
 * at once. No CPU loads its CR3; the accesses go through copy_to_user/copy_from_user, as cross-process access does.
 * Each caller owns one page of a shared region and keeps splitting and merging the descriptors around the others:
 * write and read back, make its page read only (a write must now fail), allocate and release a private range.
 */
#include "proc_internal.h"

#define SLOTS (2u * 64u)
static process_t *space;
static uint64_t region;
static uint64_t steps[SLOTS], errors;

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
}

void smp_vm_test_step(unsigned slot)
{
    if (!space || slot >= SLOTS) return;
    const uint64_t own = region + (uint64_t)slot * PAGE_SIZE, n = __atomic_load_n(&steps[slot], __ATOMIC_RELAXED) + 1;
    uint64_t wrote[2] = { 0x534d50564d000000ull | slot, n }, read[2] = { 0, 0 }, base = own, size = PAGE_SIZE;
    uint32_t old = 0;
    unsigned bad = 0;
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
    vm_free_space(space->pml4);
    vad_destroy(space);
    kfree(space);
    space = 0;
    kprintf("SMP-DISPATCH vm: steps=%llu errors=%llu descriptors=%u\n", total, errors, left);
    return bad;
}
