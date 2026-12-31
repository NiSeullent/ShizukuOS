/* SPDX-License-Identifier: GPL-2.0-only
 * A machine's state in one file: CPU, device models, video memory and every RAM page that is not all zeros. The file is
 * written beside its final name and renamed over it, so a half-written state never replaces a good one. A state belongs
 * to the disk contents of the moment it was taken. */
#include "machine.h"

#define MAGIC 0x54535a53u               /* "SZST" */

typedef struct {
    uint32_t magic, version, ram_bytes, cpu_size, dev_size, vram_bytes;
    uint64_t saved_ns, saved_tsc;
} state_header;

static uint8_t block[1u << 16];
static uint32_t fill;
static uint64_t at;
static plat_file *f;

static int put(const void *data, uint32_t n)
{
    const uint8_t *p = data;
    while (n) {
        uint32_t take = sizeof block - fill;
        if (take > n) take = n;
        memcpy(block + fill, p, take);
        fill += take; p += take; n -= take;
        if (fill == sizeof block) {
            if (plat_pwrite(f, at, block, fill)) return -1;
            at += fill;
            fill = 0;
        }
    }
    return 0;
}

static int zero_page(const uint8_t *p)
{
    const uint64_t *q = (const uint64_t *)p;
    for (unsigned i = 0; i < 512; ++i)
        if (q[i]) return 0;
    return 1;
}

/* bytes put_pages() will write */
static uint64_t pages_size(const uint8_t *mem, uint32_t bytes)
{
    uint64_t n = 4;
    for (uint32_t page = 0; page < bytes >> 12; ++page)
        if (!zero_page(mem + ((uint64_t)page << 12))) n += 4 + 4096;
    return n;
}

static int put_pages(const uint8_t *mem, uint32_t bytes)
{
    for (uint32_t page = 0; page < bytes >> 12; ++page) {
        const uint8_t *p = mem + ((uint64_t)page << 12);
        if (zero_page(p)) continue;
        if (put(&page, 4) || put(p, 4096)) return -1;
    }
    const uint32_t end = 0xffffffffu;
    return put(&end, 4);
}

int state_save(const char *path, const shz_vm_state *cpu, uint32_t ram_bytes)
{
    char tmp[600];
    shz_snprintf(tmp, sizeof tmp, "%s.tmp", path);
    f = plat_open(tmp, 1, 1);
    if (!f) return -1;
    fill = 0; at = 0;
    const state_header h = { MAGIC, 1, ram_bytes, sizeof *cpu, sizeof dev, VRAM_BYTES, plat_ns(),
                             plat_tsc() + cpu->tsc_offset };
    /* Give the volume the final size at once: a file in memory (C: without an installation) then takes one block
     * instead of growing by doubling, and a disk can lay it out in one piece. A failure shows up in the writes. */
    plat_reserve(f, sizeof h + sizeof *cpu + sizeof dev + pages_size(vram, VRAM_BYTES) +
                        pages_size(machine_ram(), ram_bytes));
    int bad = put(&h, sizeof h) || put(cpu, sizeof *cpu) || put(&dev, sizeof dev) || put_pages(vram, VRAM_BYTES) ||
              put_pages(machine_ram(), ram_bytes);
    if (!bad && fill) bad = plat_pwrite(f, at, block, fill);
    if (!bad) bad = plat_flush(f);
    plat_close(f);
    if (!bad) bad = plat_rename(tmp, path);
    if (bad) plat_remove(tmp);
    return bad ? -1 : 0;
}

static int get(void *data, uint32_t n)
{
    if (plat_pread(f, at, data, n)) return -1;
    at += n;
    return 0;
}

static int get_pages(uint8_t *mem, uint32_t bytes)
{
    memset(mem, 0, bytes);
    for (;;) {
        uint32_t page;
        if (get(&page, 4)) return -1;
        if (page == 0xffffffffu) return 0;
        if (page >= bytes >> 12 || get(mem + ((uint64_t)page << 12), 4096)) return -1;
    }
}

int state_load(const char *path, shz_vm_state *cpu, uint32_t ram_bytes)
{
    state_header h;
    f = plat_open(path, 0, 0);
    if (!f) return -1;
    at = 0;
    int bad = get(&h, sizeof h) || h.magic != MAGIC || h.version != 1 || h.ram_bytes != ram_bytes ||
              h.cpu_size != sizeof *cpu || h.dev_size != sizeof dev || h.vram_bytes != VRAM_BYTES;
    if (!bad) bad = get(cpu, sizeof *cpu) || get(&dev, sizeof dev) || get_pages(vram, VRAM_BYTES) ||
                    get_pages(machine_ram(), ram_bytes);
    plat_close(f);
    if (bad) return -1;
    /* time moved on: shift the timers, and keep the guest's time-stamp counter where it was */
    const uint64_t shift = plat_ns() - h.saved_ns;
    for (unsigned i = 0; i < 3; ++i) dev.chipset.pit[i].loaded_ns += shift;
    dev.ac97.pace_ns += shift;
    cpu->tsc_offset = h.saved_tsc - plat_tsc();
    pci_bars_changed();
    return 0;
}
