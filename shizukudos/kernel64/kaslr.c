/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel address space layout randomization. The loaders still put the image at physical 1 MiB and enter it at its link
 * address; before anything else runs, the image is moved to a random virtual address in the top 1 GiB (4 KiB steps) and
 * the direct map gets a random PML4 slot. mem.c then builds the final tables with only those addresses: neither the link
 * address nor the slot 0xffff8000... is mapped by default afterwards. `shz.nokaslr` keeps the link-time layout.
 *
 * kbuild.py links the kernel once, collects every absolute relocation and links again with that table in .kreloc
 * (link.ld). A kernel linked without the table (empty .kreloc) does not move. */
#include "k64.h"
#include "standalone/memholes.h"

uint64_t k64_image_base = K64_VIRT_BASE;
uint64_t k64_direct_base = K64_DIRECT_NOMINAL;

/* Two counts, then that many offsets (from K64_VIRT_BASE) of 64-bit and of sign-extended 32-bit addresses. */
extern const uint32_t __kreloc_start[], __kreloc_end[];

#define IMAGE_SPAN ((uint64_t)SHZ_K64_KERNEL_END) /* [physical 0, 6 MiB): link.ld keeps the image below this */
#define SLOT_VA 0x40000000ull                     /* PDPT entry 511 starts 1 GiB above the link window */
#define SLOT_BYTES (0x40000000ull - 0x200000ull - IMAGE_SPAN)     /* the last 2 MiB of the address space stay unused */
#define DIRECT_SLOTS 64u                          /* PML4 entries 256..319 */

static uint64_t early_pd[512] __attribute__((aligned(4096)));
static uint64_t early_pt[SHZ_K64_KERNEL_END / 0x200000u + 1][512] __attribute__((aligned(4096)));  /* any 4 KiB offset */

__attribute__((no_stack_protector)) static uint64_t entropy(void)
{
    uint32_t a, b, c, d, lo, hi;
    uint64_t v;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    v = (((uint64_t)hi << 32) | lo) * 0x9e3779b97f4a7c15ull;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    if (c & (1u << 30)) {                         /* RDRAND */
        for (unsigned i = 0; i < 10; ++i) {
            uint64_t r;
            unsigned char ok;
            __asm__ volatile("rdrand %0; setc %1" : "=r"(r), "=qm"(ok));
            if (ok) { v ^= r; break; }
        }
    }
    v ^= v >> 30;
    v *= 0xbf58476d1ce4e5b9ull;
    v ^= v >> 27;
    v *= 0x94d049bb133111ebull;
    return v ^ (v >> 31);
}

__attribute__((no_stack_protector)) static int cmdline_has(const char *line, const char *word)
{
    for (unsigned i = 0; i < SHZ_CMDLINE_MAX && line[i]; ++i) {
        unsigned n = 0;
        if (i && line[i - 1] != ' ') continue;
        while (word[n] && i + n < SHZ_CMDLINE_MAX && line[i + n] == word[n]) ++n;
        if (!word[n] && (i + n >= SHZ_CMDLINE_MAX || !line[i + n] || line[i + n] == ' ' || line[i + n] == '=')) return 1;
    }
    return 0;
}

/* start.asm, on the loader's page tables, before kmain. Returns how far the image moved; the caller continues there. */
static uint64_t loader_pdpt;        /* the loader's table that got the extra entry */

/* Called once the kernel runs on its own tables: the loader's tables go back to the shape it built, which the
 * multiprocessor admission check (smp_boot_guard.h) requires. */
void k64_kaslr_retire_loader_alias(void)
{
    if (loader_pdpt)
        ((uint64_t *)p2v(loader_pdpt))[511] = 0;
}

__attribute__((no_stack_protector)) uint64_t k64_kaslr_early(uint64_t bootinfo_pa)
{
    const shz_bootinfo_t *bi = (const shz_bootinfo_t *)(K64_VIRT_BASE + bootinfo_pa);
    const uint32_t *t = __kreloc_start;
    uint64_t cr3, *pml4, *pdpt, delta, offset, first;

    if (__kreloc_end - __kreloc_start < 2 || bi->magic != SHZ_BOOTINFO_MAGIC || cmdline_has(bi->cmdline, "shz.nokaslr"))
        return 0;
    /* Every loader maps physical memory at K64_VIRT_BASE with PML4 entry 511, and leaves the next GiB unmapped. */
    cr3 = read_cr3() & ~0xfffull;
    if (cr3 >= SLOT_VA) return 0;
    pml4 = (uint64_t *)(K64_VIRT_BASE + cr3);
    if (!(pml4[511] & 1) || (pml4[511] & 0x000ffffffffff000ull) >= SLOT_VA) return 0;
    pdpt = (uint64_t *)(K64_VIRT_BASE + (pml4[511] & 0x000ffffffffff000ull));
    if (!(pdpt[510] & 1) || pdpt[511]) return 0;

    offset = (entropy() % (SLOT_BYTES / PAGE_SIZE + 1)) * PAGE_SIZE;
    delta = SLOT_VA + offset;
    first = offset >> 21;
    for (uint64_t pa = 0; pa < IMAGE_SPAN; pa += PAGE_SIZE) {
        const uint64_t at = offset + pa, pd = at >> 21;
        early_pt[pd - first][(at >> 12) & 511] = pa | 3;
        early_pd[pd] = ((uint64_t)early_pt[pd - first] - K64_VIRT_BASE) | 3;
    }
    loader_pdpt = pml4[511] & 0x000ffffffffff000ull;
    pdpt[511] = ((uint64_t)early_pd - K64_VIRT_BASE) | 3;
    write_cr3(read_cr3());

    /* Both addresses now reach the image, so this code keeps running while its own references are rewritten. */
    {
        const uint32_t n64 = t[0], n32 = t[1];
        t += 2;
        for (uint32_t i = 0; i < n64; ++i) *(uint64_t *)(K64_VIRT_BASE + t[i]) += delta;
        t += n64;
        for (uint32_t i = 0; i < n32; ++i) *(uint32_t *)(K64_VIRT_BASE + t[i]) += (uint32_t)delta;
    }
    k64_image_base = K64_VIRT_BASE + delta;
    k64_direct_base = K64_DIRECT_NOMINAL + ((uint64_t)(entropy() % DIRECT_SLOTS) << 39);
    return delta;
}
