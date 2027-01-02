/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 display: mode, back buffer and backend selection. Backends: the paravirtual virtio-gpu (gfx_virtio.c, QEMU
 * `-device virtio-vga`) when present, else Bochs VBE ("BGA", PCI 1234:1111) as provided by QEMU `-machine pc -vga std`,
 * else the UEFI GOP framebuffer a UEFI direct boot handed over (gfx_gop.c). After a UEFI direct boot the firmware's
 * framebuffer is the active display, so the BGA backend declines and the GOP backend keeps the firmware's mode.
 *
 * Scope and honesty notes
 *  - The SHZ_STANDALONE profile probes display devices itself. Under the Supervisor the I/O bitmap traps ports
 *    0xCF8/0xCFC/0x1CE/0x1CF and no PCI device is passed through; the only display is a GOP framebuffer the Supervisor
 *    explicitly granted (BOOT.INI k64_display=yes, bootinfo SHZ_BIF_FB_SUPERVISOR_GRANT, identity EPT mapping), driven
 *    by gfx_gop.c without any port access. Without that grant the only other backend is the w64-hosted private buffer
 *    (no scanout), available only while the Win98 channel is Supervisor-attested for derived W64 owners; otherwise
 *    gfx_fb_init() returns STATUS_NO_SUCH_DEVICE and the whole GUI stack stays inert.
 *  - Initialisation is lazy: the first GUI system call probes the PCI bus, programs the mode and allocates the back
 *    buffer. (kmain is not touched; a machine without the device simply never pays for any of this.)
 *  - Mode: 1024x768, 32 bits per pixel. A pixel is a little-endian dword 0x00RRGGBB (blue in the lowest byte), which is
 *    what the BGA scans out at 32 bpp and what virtio-gpu calls B8G8R8X8_UNORM.
 *  - Every drawing operation goes to a normal RAM back buffer and only changed rectangles are made visible by
 *    gfx_fb_present(): the BGA backend copies them into its uncached linear framebuffer (mmio_map has no write-combining);
 *    the virtio-gpu backend uses the back buffer itself as the guest backing of the host-side scanout resource and sends
 *    TRANSFER_TO_HOST_2D + RESOURCE_FLUSH for the rectangle.
 *  - Nonclient captions can borrow a verified, read-only 13px Noto glyph cache from the initial RAM archive. Without
 *    that cache they share GDI32's freestanding glyph lookup and grayscale coverage (public-domain IBM VGA ASCII in
 *    8x16 cells, licensed GNU Unifont Hangul in 16x16 cells; notices stay with gdi_font.c/h/data.c). Painting never
 *    loads font files.
 */
#include "gfx.h"
#include "gfx_fb.h"
#include "gfx_address.h"
#include "../dead_screen/native.h"
#include "pci.h"
#include "fs.h"
#define SHZ_INSTID_WANT_VERIFIER                    /* reuse the existing allocation-free SHA-256 implementation */
#include "install_identity.h"
#include "../../integration/shizuku-font/caption_cache.h"
#include "../win64/dlls/gdi32/gdi_font.h"
#include "tlb.h"

gfx_fb_t g_fb;
static shz_caption_cache caption_cache;

/* Called once after an accepted archive, before scheduler/process publication.
 * Archive data pages remain owned by boot RAM; do not borrow writable heap or
 * disk-node memory. No lookup, digest, allocation or I/O occurs in gfx_text. */
int gfx_caption_cache_init(void)
{
    fsnode_t *node=fs_lookup("\\SHZ\\FONTS\\NOTOCAP.BIN");
    uint8_t digest[32]; unsigned i;
    if(!node || node->is_dir || node->backing!=FSB_RAM || !node->readonly || !node->data ||
       node->size<SHZ_CAP_HEADER || node->size>SHZ_CAP_MAX_BYTES || node->cap<node->size) goto fallback;
    shz_instid_sha256(node->data,node->size,digest);
    for(i=0;i<32;i++) if(digest[i]!=shz_caption_cache_pin[i]) goto fallback;
    if(shz_cap_validate(&caption_cache,node->data,node->size)) goto fallback;
    kprintf("K64 caption: renderer=NotoSans/NotoSansKR gray4 em=13 glyphs=%u readonly-ram=1 pinned=1\n",caption_cache.count);
    return 1;
fallback:
    caption_cache.data=0; caption_cache.bytes=caption_cache.count=0;
    kprintf("K64 caption: renderer=legacy-8x16-ASCII fallback cache=absent-or-refused\n");
    return 0;
}

#define BGA_PORT_INDEX 0x1ce
#define BGA_PORT_DATA 0x1cf
#define BGA_INDEX_ID 0
#define BGA_INDEX_XRES 1
#define BGA_INDEX_YRES 2
#define BGA_INDEX_BPP 3
#define BGA_INDEX_ENABLE 4
#define BGA_INDEX_VIRT_WIDTH 6
#define BGA_INDEX_VIRT_HEIGHT 7
#define BGA_INDEX_X_OFFSET 8
#define BGA_INDEX_Y_OFFSET 9
#define BGA_ENABLED 0x01
#define BGA_LFB_ENABLED 0x40
#define GFX_WIDTH 1024u
#define GFX_HEIGHT 768u

/* ---------------------------------------------------------------- page arena for large pixel buffers */
/* Kernel address range for pixel buffers: DIRECT_MAP + 64 GiB. Guest RAM is at most 256 MiB and PCI BARs sit below
 * 4 GiB (64-bit BARs at 32 GiB and up), so the range is unused; it lies inside PML4 slot 256, whose PDPT is shared by
 * every process, so mappings made here are visible under every address space without touching other page tables. */
#define ARENA_BASE (DIRECT_MAP + K64_GFX_ARENA_OFFSET)
#define ARENA_PAGES (256u * 1024u)                    /* 1 GiB of address space */
static uint32_t arena_bits[ARENA_PAGES / 32];
static uint32_t arena_hint;
static kmutex_t arena_lock;

static int arena_test(uint32_t i) { return (arena_bits[i >> 5] >> (i & 31)) & 1; }
static void arena_set(uint32_t i) { arena_bits[i >> 5] |= 1u << (i & 31); }
static void arena_clr(uint32_t i) { arena_bits[i >> 5] &= ~(1u << (i & 31)); }

void *gfx_pages_alloc(uint64_t bytes)
{
    const uint32_t n = (uint32_t)((bytes + PAGE_SIZE - 1) / PAGE_SIZE);
    uint32_t start = 0, run = 0, i, k;
    int found = 0;
    if (!n || n > ARENA_PAGES) return 0;
    mutex_lock(&arena_lock);
    for (k = 0; k < ARENA_PAGES && !found; ++k) {
        i = (arena_hint + k) % ARENA_PAGES;
        if (i == 0) run = 0;                            /* a run never wraps around the end of the arena */
        if (arena_test(i)) { run = 0; continue; }
        if (!run) start = i;
        if (++run == n) found = 1;
    }
    if (found) {
        for (k = 0; k < n; ++k) {
            const uint64_t pa = pmm_alloc();
            if (!pa || vm_map(kernel_pml4(), ARENA_BASE + (uint64_t)(start + k) * PAGE_SIZE, pa, PT_W | PT_NX)) {
                if (pa) pmm_free(pa);
                while (k--) {                           /* roll back */
                    uint64_t old;
                    if (!vm_unmap(kernel_pml4(), ARENA_BASE + (uint64_t)(start + k) * PAGE_SIZE, &old)) pmm_free(old);
                }
                mutex_unlock(&arena_lock);
                return 0;
            }
        }
        for (k = 0; k < n; ++k) arena_set(start + k);
        arena_hint = (start + n) % ARENA_PAGES;
    }
    mutex_unlock(&arena_lock);
    return found ? (void *)(ARENA_BASE + (uint64_t)start * PAGE_SIZE) : 0;
}

void gfx_pages_free(void *p, uint64_t bytes)
{
    const uint32_t n = (uint32_t)((bytes + PAGE_SIZE - 1) / PAGE_SIZE);
    uint32_t start, k;
    uint64_t batch[32];
    unsigned held = 0;
    if (!p) return;
    KASSERT((uint64_t)p >= ARENA_BASE && (uint64_t)p < ARENA_BASE + (uint64_t)ARENA_PAGES * PAGE_SIZE);
    start = (uint32_t)(((uint64_t)p - ARENA_BASE) / PAGE_SIZE);
    mutex_lock(&arena_lock);
    for (k = 0; k < n; ++k) {
        uint64_t pa;
        KASSERT(arena_test(start + k));
        if (!vm_unmap(kernel_pml4(), ARENA_BASE + (uint64_t)(start + k) * PAGE_SIZE, &pa)) batch[held++] = pa;
        if (held == 32 || k + 1 == n) {                 /* other CPUs forget the pages before they are reused */
            tlb_shootdown(ARENA_BASE + (uint64_t)(start + k + 1) * PAGE_SIZE - (uint64_t)held * PAGE_SIZE, held);
            while (held) pmm_free(batch[--held]);
        }
        arena_clr(start + k);
    }
    mutex_unlock(&arena_lock);
}

uint64_t gfx_pages_in_use(void)
{
    uint64_t n = 0;
    uint32_t i;
    for (i = 0; i < ARENA_PAGES / 32; ++i) {
        uint32_t v = arena_bits[i];
        while (v) { v &= v - 1; ++n; }
    }
    return n;
}

/* ---------------------------------------------------------------- Bochs VBE backend */
#ifdef SHZ_STANDALONE
#define BGA_MAP_MAX (32ull << 20)
static uint64_t bga_mapped;
static int bga_program(uint32_t w, uint32_t h);
static void bga_write(uint16_t idx, uint16_t v) { k_outw(BGA_PORT_INDEX, idx); k_outw(BGA_PORT_DATA, v); }
static uint16_t bga_read(uint16_t idx) { k_outw(BGA_PORT_INDEX, idx); return k_inw(BGA_PORT_DATA); }

static int bga_probe(gfx_fb_t *fb)
{
    pci_dev_t dev;
    uint64_t bar_size = 0, bar;
    int is_io = 0, i;
    uint32_t w, h;
    k64_boot_fb_t boot;
    if (pci_find(0x1234, 0x1111, &dev) || dev.class_code != 0x03) return -1;
    if (!k64_boot_framebuffer(&boot)) {                 /* the firmware's framebuffer is on screen: leave the adapter alone */
        kprintf("K64 gfx: Bochs VBE present, but the UEFI boot framebuffer is the active display: GOP backend\n");
        return -1;
    }
    bar = pci_bar(&dev, 0, &bar_size, &is_io);
    if (!bar || is_io || bar_size < (uint64_t)fb->pitch * fb->height) {
        kprintf("K64 gfx: BGA BAR0 unusable (base %llx size %llx io %d)\n", bar, bar_size, is_io);
        return -1;
    }
    pci_enable(&dev, 1, 1, 0);
    bga_write(BGA_INDEX_ID, 0xb0c5);
    fb->bga_version = bga_read(BGA_INDEX_ID);
    if (fb->bga_version < 0xb0c2) {                     /* 0xB0C2 is the first revision with a 32 bpp linear framebuffer */
        kprintf("K64 gfx: BGA revision %x too old\n", fb->bga_version);
        return -1;
    }
    i = bga_program(fb->width, fb->height);
    w = bga_read(BGA_INDEX_XRES);
    h = bga_read(BGA_INDEX_YRES);
    if (i) {
        kprintf("K64 gfx: BGA refused %ux%ux32 (got %ux%u bpp %u)\n", fb->width, fb->height, w, h, bga_read(BGA_INDEX_BPP));
        return -1;
    }
    fb->lfb_pa = bar;
    bga_mapped = bar_size < BGA_MAP_MAX ? bar_size : BGA_MAP_MAX;   /* room for later, larger modes */
    fb->lfb = mmio_map(bar, bga_mapped);
    if (!fb->lfb) {
        kprintf("K64 gfx: cannot map the BGA framebuffer\n");
        return -1;
    }
    kprintf("K64 gfx: BGA %x %ux%ux32 LFB %llx (%llu KiB)\n", fb->bga_version, w, h, bar, bar_size >> 10);
    pci_claim(&dev, "gfx_fb (Bochs VBE)");
    ds_native_bind(fb->lfb, fb->width, fb->height, fb->pitch, (size_t)fb->pitch * h, 0);
    return 0;
}

static void bga_present(int x, int y, int w, int h)
{
    int row;
    for (row = y; row < y + h; ++row) {
        const uint32_t *src = g_fb.scan + (uint64_t)row * g_fb.phys_w + x;
        volatile uint32_t *dst = g_fb.lfb + (uint64_t)row * g_fb.phys_w + x;
        uint64_t n = (uint64_t)w;
        __asm__ volatile("rep movsl" : "+D"(dst), "+S"(src), "+c"(n) :: "memory");
    }
}

/* The dispi interface takes any size whose width is a multiple of 8 and whose pixels fit the mapped video memory. */
static int bga_mode_ok(uint32_t w, uint32_t h)
{
    return !(w & 7) && w <= 2560 && h <= 2560 && (uint64_t)w * h * 4 <= bga_mapped;
}

static int bga_program(uint32_t w, uint32_t h)
{
    bga_write(BGA_INDEX_ENABLE, 0);
    bga_write(BGA_INDEX_XRES, (uint16_t)w);
    bga_write(BGA_INDEX_YRES, (uint16_t)h);
    bga_write(BGA_INDEX_BPP, 32);
    bga_write(BGA_INDEX_ENABLE, BGA_ENABLED | BGA_LFB_ENABLED);
    return bga_read(BGA_INDEX_XRES) == w && bga_read(BGA_INDEX_YRES) == h && bga_read(BGA_INDEX_BPP) == 32 &&
           (bga_read(BGA_INDEX_ENABLE) & BGA_LFB_ENABLED) ? 0 : -1;
}

static int bga_set_mode(uint32_t w, uint32_t h, uint32_t *scan)
{
    (void)scan;                                         /* presented from g_fb.scan */
    if (bga_program(w, h)) {
        kprintf("K64 gfx: BGA refused %ux%u\n", w, h);
        bga_program(g_fb.phys_w, g_fb.phys_h);
        return -1;
    }
    ds_native_bind(g_fb.lfb, w, h, w * 4, (size_t)w * 4 * h, 0);
    return 0;
}

static const gfx_backend_t gfx_backend_bga = { "Bochs VBE", SHZ_GPU_BACKEND_BGA, bga_probe, bga_present, bga_set_mode,
                                               bga_mode_ok };
#endif

/* THE backend hook: display drivers in the order they are tried. The paravirtual virtio-gpu (gfx_virtio.c) comes first;
 * it only exists when QEMU runs with -device virtio-vga / virtio-gpu-pci, and then there is no BGA (the VGA-compatible
 * part of virtio-vga has a different PCI id). Then the Bochs VBE linear framebuffer, except after a UEFI direct boot (it
 * declines), and last the UEFI GOP framebuffer (gfx_gop.c), which exists only after a UEFI direct boot: any firmware
 * display with a linear 32 bpp framebuffer (a PCI adapter in firmware mode, QEMU ramfb, ...). */
#ifdef SHZ_STANDALONE
/* Software hosted backend (w64_gui_service.c) is strictly LAST: it only wins when virtio/BGA/GOP all decline, never
 * scans out, reports SHZ_GPU_BACKEND_NONE (no GOP, no acceleration claim) and its probe refuses unless
 * w64_gui_enabled(). Frames are pulled by the Win98 presenter through the W64 GUI service. */
extern const gfx_backend_t gfx_backend_w64_hosted;
static const gfx_backend_t *const gfx_backends[] = { &gfx_backend_virtio, &gfx_backend_bga, &gfx_backend_gop,
                                                     &gfx_backend_w64_hosted };
#else
/* Supervisor profile: the Supervisor's explicit GOP grant (gfx_gop.c refuses an ungranted boot info), else the
 * w64-hosted private buffer, which probes only while the Win98 channel is attested (w64_gui_enabled()); it never
 * scans out, claims no GOP/acceleration and exists only so remote-presented W64 windows have frames to pull. */
extern const gfx_backend_t gfx_backend_w64_hosted;
static const gfx_backend_t *const gfx_backends[] = { &gfx_backend_gop, &gfx_backend_w64_hosted };
#endif

static kmutex_t init_lock;
static int init_state;                                  /* 0 not tried, 1 ready, -1 failed */
static int32_t init_status = STATUS_NO_SUCH_DEVICE;

int gfx_fb_init(void)
{
    unsigned i;
    uint64_t bytes;
    mutex_lock(&init_lock);
    if (init_state) {
        mutex_unlock(&init_lock);
        return init_state > 0 ? 0 : init_status;
    }
    init_state = -1;
    init_status = STATUS_NO_SUCH_DEVICE;
    g_fb.width = GFX_WIDTH;
    g_fb.height = GFX_HEIGHT;
    g_fb.bpp = 32;
    g_fb.pitch = GFX_WIDTH * 4;
    bytes = (uint64_t)g_fb.pitch * g_fb.height;
    g_fb.back = gfx_pages_alloc(bytes);
    if (!g_fb.back) {
        kprintf("K64 gfx: cannot allocate the back buffer\n");
        init_status = STATUS_NO_MEMORY;
        goto out;
    }
    for (i = 0; i < g_fb.width * g_fb.height; ++i) g_fb.back[i] = SHZ_DESKTOP_RGB;
    for (i = 0; i < sizeof gfx_backends / sizeof gfx_backends[0] && !g_fb.backend; ++i)
        if (gfx_backends[i]->probe(&g_fb) == 0) g_fb.backend = gfx_backends[i];
    if (!g_fb.backend) {
#ifdef SHZ_STANDALONE
        kprintf("K64 gfx: no display device (virtio-gpu 1af4:1050, Bochs VBE 1234:1111 or a UEFI GOP framebuffer); "
                "GUI subsystem inactive\n");
#else
        kprintf("K64 gfx: no display granted by the Supervisor (BOOT.INI k64_display=yes absent or grant refused); "
                "GUI subsystem inactive\n");
#endif
        gfx_pages_free(g_fb.back, bytes);
        g_fb.back = 0;
#ifndef SHZ_STANDALONE
        /* Supervised profile: no GOP grant and the w64-hosted buffer declined, which it does only while the Win98
         * channel is not (yet/any longer) attested. Keep NO_SUCH_DEVICE retryable instead of latching it, so a later
         * attested W64 GUI QUERY performs the real init (no re-check here: that would race the probe's answer). */
        init_state = 0;
#endif
        goto out;
    }
    g_fb.scan = g_fb.back;
    g_fb.phys_w = (uint32_t)g_fb.width;
    g_fb.phys_h = (uint32_t)g_fb.height;
    g_fb.rotate = 0;
    g_fb.view_x = g_fb.view_y = 0;
    g_fb.view_w = (int32_t)g_fb.width;
    g_fb.view_h = (int32_t)g_fb.height;
    g_fb.ready = 1;
    init_state = 1;
    kprintf("K64 gfx: display backend %s, %ux%ux32, back buffer %llu KiB\n", g_fb.backend->name, g_fb.width, g_fb.height,
            ((uint64_t)g_fb.pitch * g_fb.height) >> 10);                /* a backend may have adopted another mode (GOP) */
    gfx_fb_present(0, 0, (int)g_fb.width, (int)g_fb.height);
out:
    mutex_unlock(&init_lock);
    return init_state > 0 ? 0 : init_status;
}

/* ---------------------------------------------------------------- rotation and scaling */
static int transformed(void) { return g_fb.scan && g_fb.scan != g_fb.back; }

/* Redo, in the scan buffer, what the desktop rectangle (already clipped) covers; returns it as a panel rectangle. */
static void scan_rect(int *px, int *py, int *pw, int *ph)
{
    const int32_t W = (int32_t)g_fb.width, H = (int32_t)g_fb.height;
    const int32_t rw = g_fb.rotate & 1 ? H : W, rh = g_fb.rotate & 1 ? W : H;      /* the turned desktop */
    const int32_t x0 = *px, y0 = *py, x1 = x0 + *pw, y1 = y0 + *ph;
    int32_t a0, a1, b0, b1, left, right, top, bottom, x, y;
    switch (g_fb.rotate) {
    case 1: a0 = H - y1; a1 = H - y0; b0 = x0; b1 = x1; break;
    case 2: a0 = W - x1; a1 = W - x0; b0 = H - y1; b1 = H - y0; break;
    case 3: a0 = y0; a1 = y1; b0 = W - x1; b1 = W - x0; break;
    default: a0 = x0; a1 = x1; b0 = y0; b1 = y1; break;
    }
    left = g_fb.view_x + (int32_t)((int64_t)a0 * g_fb.view_w / rw);
    right = g_fb.view_x + (int32_t)(((int64_t)a1 * g_fb.view_w + rw - 1) / rw);
    top = g_fb.view_y + (int32_t)((int64_t)b0 * g_fb.view_h / rh);
    bottom = g_fb.view_y + (int32_t)(((int64_t)b1 * g_fb.view_h + rh - 1) / rh);
    for (y = top; y < bottom; ++y) {
        const int32_t b = (int32_t)((int64_t)(y - g_fb.view_y) * rh / g_fb.view_h);
        uint32_t *dst = g_fb.scan + (uint64_t)y * g_fb.phys_w + left;
        int64_t start, step;                        /* desktop index of turned pixel (a, b) = start + a * step */
        switch (g_fb.rotate) {
        case 1: start = (int64_t)(H - 1) * W + b; step = -W; break;
        case 2: start = (int64_t)(H - 1 - b) * W + (W - 1); step = -1; break;
        case 3: start = W - 1 - b; step = W; break;
        default: start = (int64_t)b * W; step = 1; break;
        }
        if (g_fb.view_w == rw)
            for (x = left; x < right; ++x) *dst++ = g_fb.back[start + (x - g_fb.view_x) * step];
        else
            for (x = left; x < right; ++x)
                *dst++ = g_fb.back[start + (int64_t)(x - g_fb.view_x) * rw / g_fb.view_w * step];
    }
    *px = left; *py = top; *pw = right - left; *ph = bottom - top;
}

void gfx_fb_from_physical(int32_t *x, int32_t *y)
{
    const int32_t W = (int32_t)g_fb.width, H = (int32_t)g_fb.height;
    const int32_t rw = g_fb.rotate & 1 ? H : W, rh = g_fb.rotate & 1 ? W : H;
    int64_t a, b;
    if (!g_fb.ready || !transformed()) return;
    a = (int64_t)(*x - g_fb.view_x) * rw / g_fb.view_w;
    b = (int64_t)(*y - g_fb.view_y) * rh / g_fb.view_h;
    a = a < 0 ? 0 : a >= rw ? rw - 1 : a;
    b = b < 0 ? 0 : b >= rh ? rh - 1 : b;
    switch (g_fb.rotate) {
    case 1: *x = (int32_t)b; *y = (int32_t)(H - 1 - a); break;
    case 2: *x = (int32_t)(W - 1 - a); *y = (int32_t)(H - 1 - b); break;
    case 3: *x = (int32_t)(W - 1 - b); *y = (int32_t)a; break;
    default: *x = (int32_t)a; *y = (int32_t)b; break;
    }
}

int gfx_fb_mode_ok(uint32_t w, uint32_t h, uint32_t rotate)
{
    const uint32_t rw = rotate & 1 ? h : w, rh = rotate & 1 ? w : h;
    if (!g_fb.ready || g_fb.backend->id == SHZ_GPU_BACKEND_NONE || rotate > 3) return 0;
    if (w < 480 || h < 480 || w > 2560 || h > 2560) return 0;
    if (g_fb.backend->set_mode) return g_fb.backend->mode_ok(rw, rh);
    return rw <= g_fb.phys_w && rh <= g_fb.phys_h;              /* a fixed panel: shown scaled up, never down */
}

int32_t gfx_fb_set_mode(uint32_t w, uint32_t h, uint32_t rotate)
{
    const uint32_t rw = rotate & 1 ? h : w, rh = rotate & 1 ? w : h;
    uint32_t pw, ph, *back, *scan, *old_back, *old_scan;
    uint64_t back_bytes, scan_bytes, old_back_bytes, old_scan_bytes, i;
    int x = 0, y = 0, cw = (int)w, ch = (int)h;
    if (!g_fb.ready) return STATUS_NO_SUCH_DEVICE;
    if (!gfx_fb_mode_ok(w, h, rotate)) return STATUS_NOT_SUPPORTED;
    if (w == g_fb.width && h == g_fb.height && rotate == g_fb.rotate) return STATUS_SUCCESS;
    pw = g_fb.backend->set_mode ? rw : g_fb.phys_w;
    ph = g_fb.backend->set_mode ? rh : g_fb.phys_h;
    back_bytes = (uint64_t)w * h * 4;
    scan_bytes = (uint64_t)pw * ph * 4;
    back = gfx_pages_alloc(back_bytes);
    if (!back) return STATUS_NO_MEMORY;
    scan = !rotate && pw == w && ph == h ? back : gfx_pages_alloc(scan_bytes);     /* zeroed: black borders */
    if (!scan) {
        gfx_pages_free(back, back_bytes);
        return STATUS_NO_MEMORY;
    }
    for (i = 0; i < (uint64_t)w * h; ++i) back[i] = SHZ_DESKTOP_RGB;
    if (g_fb.backend->set_mode && g_fb.backend->set_mode(pw, ph, scan)) {
        if (scan != back) gfx_pages_free(scan, scan_bytes);
        gfx_pages_free(back, back_bytes);
        return STATUS_UNSUCCESSFUL;
    }
    old_back = g_fb.back;
    old_scan = g_fb.scan;
    old_back_bytes = (uint64_t)g_fb.width * g_fb.height * 4;
    old_scan_bytes = (uint64_t)g_fb.phys_w * g_fb.phys_h * 4;
    g_fb.back = back;
    g_fb.scan = scan;
    g_fb.width = w;
    g_fb.height = h;
    g_fb.pitch = w * 4;
    g_fb.phys_w = pw;
    g_fb.phys_h = ph;
    g_fb.rotate = rotate;
    if (g_fb.backend->set_mode || ((uint64_t)rw == pw && (uint64_t)rh == ph)) {
        g_fb.view_w = (int32_t)pw;
        g_fb.view_h = (int32_t)ph;
    } else if ((uint64_t)pw * rh <= (uint64_t)ph * rw) {               /* keep the shape: borders above and below */
        g_fb.view_w = (int32_t)pw;
        g_fb.view_h = (int32_t)((uint64_t)rh * pw / rw);
    } else {
        g_fb.view_h = (int32_t)ph;
        g_fb.view_w = (int32_t)((uint64_t)rw * ph / rh);
    }
    g_fb.view_x = ((int32_t)pw - g_fb.view_w) / 2;
    g_fb.view_y = ((int32_t)ph - g_fb.view_h) / 2;
    if (old_scan != old_back) gfx_pages_free(old_scan, old_scan_bytes);
    gfx_pages_free(old_back, old_back_bytes);
    if (scan != back) scan_rect(&x, &y, &cw, &ch);
    g_fb.backend->present(0, 0, (int)pw, (int)ph);
    kprintf("K64 gfx: mode %ux%u rotation %u on a %ux%u panel\n", w, h, rotate * 90, pw, ph);
    return STATUS_SUCCESS;
}

void gfx_fb_show(int x, int y, int w, int h)
{
    if (transformed()) scan_rect(&x, &y, &w, &h);
    g_fb.backend->present(x, y, w, h);
}

void gfx_fb_present(int x, int y, int w, int h)
{
    int64_t left = x, top = y, right = left + w, bottom = top + h;
    if (!g_fb.ready || w <= 0 || h <= 0 || g_fb.width > INT32_MAX || g_fb.height > INT32_MAX) return;
    /* Form and intersect endpoints in 64 bits before narrowing. Signed int
     * wrapping here could send an offscreen rectangle to a framebuffer backend. */
    if (left < 0) left = 0;
    if (top < 0) top = 0;
    if (right > g_fb.width) right = g_fb.width;
    if (bottom > g_fb.height) bottom = g_fb.height;
    if (left >= right || top >= bottom) return;
    x = (int)left;
    y = (int)top;
    w = (int)(right - left);
    h = (int)(bottom - top);
    ++g_fb.stat_presents;
    g_fb.stat_present_pixels += (uint64_t)w * (uint64_t)h;
    if (g_fb.present_filtered) g_fb.present_filtered(x, y, w, h);
    else gfx_fb_show(x, y, w, h);
}

/* Kernel-drawn test pattern: what the host-side check expects, computed independently there.
 *   top half (y < H/2): eight vertical bars, bar index = x*8/W, colours white, yellow, cyan, green, magenta, red, blue,
 *                       grey 808080;
 *   bottom half:        horizontal grey ramp, level = x*255/(W-1) on all three channels;
 *   4x4 corner markers over both: top-left red, top-right green, bottom-left blue, bottom-right yellow. */
void gfx_fb_test_pattern(void)
{
    static const uint32_t bars[8] = { 0xffffff, 0xffff00, 0x00ffff, 0x00ff00, 0xff00ff, 0xff0000, 0x0000ff, 0x808080 };
    const uint32_t W = g_fb.width, H = g_fb.height;
    uint32_t x, y, k;
    if (!g_fb.ready) return;
    for (y = 0; y < H; ++y)
        for (x = 0; x < W; ++x) {
            uint32_t c;
            if (y < H / 2) c = bars[x * 8 / W];
            else { const uint32_t g = x * 255 / (W - 1); c = (g << 16) | (g << 8) | g; }
            g_fb.back[y * W + x] = c;
        }
    for (y = 0; y < 4; ++y)
        for (k = 0; k < 4; ++k) {
            g_fb.back[y * W + k] = 0xff0000;
            g_fb.back[y * W + (W - 4 + k)] = 0x00ff00;
            g_fb.back[(H - 4 + y) * W + k] = 0x0000ff;
            g_fb.back[(H - 4 + y) * W + (W - 4 + k)] = 0xffff00;
        }
    gfx_fb_present(0, 0, (int)W, (int)H);
}

int gfx_text_width(const uint16_t *s, unsigned n)
{
    unsigned i;
    int width = 0;
    if (!s) return 0;
    for (i = 0; i < n; ++i) {
        const int advance = gdi_font_advance(s[i]);
        if (width > INT32_MAX - advance) return INT32_MAX;
        width += advance;
    }
    return width;
}

void gfx_text(uint32_t *buf, int stride, int bufw, int bufh, int x, int y, const uint16_t *s, unsigned n, uint32_t rgb,
              int cx0, int cy0, int cx1, int cy1)
{
    unsigned i;
    if(caption_cache.data) {
        shz_cap_draw(&caption_cache,buf,stride,bufw,bufh,x,y,s,n,rgb,cx0,cy0,cx1,cy1);
        return;
    }
    int64_t pen = x;
    const int64_t bottom = (int64_t)y + GDI_FONT_CELL_H;
    int top, end;
    if (!buf || !s || !n || bufw <= 0 || bufh <= 0 || stride < bufw) return;
    if (cx0 < 0) cx0 = 0;
    if (cy0 < 0) cy0 = 0;
    if (cx1 > bufw) cx1 = bufw;
    if (cy1 > bufh) cy1 = bufh;
    if (cx0 >= cx1 || cy0 >= cy1 || bottom <= cy0 || y >= cy1) return;
    top = y < cy0 ? cy0 : y;
    end = bottom > cy1 ? cy1 : (int)bottom;
    for (i = 0; i < n; ++i) {
        gdi_glyph_t glyph;
        int left, right, py, px;
        int64_t next;
        if (pen >= cx1) break;
        gdi_font_glyph(s[i], &glyph);
        next = pen + glyph.width;
        if (glyph.width && next > cx0) {
            left = pen < cx0 ? cx0 : (int)pen;
            right = next > cx1 ? cx1 : (int)next;
            for (py = top; py < end; ++py) {
                for (px = left; px < right; ++px) {
                    const unsigned coverage = gdi_font_coverage(&glyph, 1, 1, 0,
                                                               (int)((int64_t)px - pen), (int)((int64_t)py - y));
                    if (coverage) {
                        uint32_t *dst = buf + (uint64_t)py * (uint64_t)stride + (uint64_t)px;
                        *dst = gdi_font_blend(*dst, rgb, coverage);
                    }
                }
            }
        }
        pen = next;
    }
}

int32_t gfx_syscall_display(process_t *cur, uint64_t out, uint64_t op)
{
    shz_display_info_t info;
    int32_t st = gfx_fb_init();
    if (st) return st;
    if (op == SHZ_DISP_ENUMMODE || op == SHZ_DISP_SETMODE) return gfx_mode_syscall(cur, out, op);
    if (op == SHZ_DISP_TESTPATTERN) gfx_fb_test_pattern();
    else if (op != SHZ_DISP_QUERY) return STATUS_INVALID_PARAMETER;
    memset(&info, 0, sizeof info);
    info.size = sizeof info;
    info.flags = 1u | (g_fb.backend && g_fb.backend->id == SHZ_GPU_BACKEND_VIRTIO ? SHZ_DISP_FLAG_PARAVIRT : 0u);
    info.width = g_fb.width;
    info.height = g_fb.height;
    info.bpp = g_fb.bpp;
    info.pitch = g_fb.pitch;
    info.bga_version = g_fb.bga_version;
    info.desktop_rgb = SHZ_DESKTOP_RGB;
    info.lfb_pa = g_fb.lfb_pa;
    return copy_to_user(cur, out, &info, sizeof info) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}
