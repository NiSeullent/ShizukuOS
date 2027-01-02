/* SPDX-License-Identifier: GPL-2.0-only
 * shzvmm: one ShizukuVM machine. The process emulates a small PC (i440FX chipset, two IDE channels, a VGA adapter with
 * the Bochs VBE extension, PS/2 keyboard and mouse, a virtio network card behind NAT and an AC'97 sound device); the
 * kernel only runs the CPU. Everything a guest sends is untrusted input to this process.
 *
 * Device state lives in plain structures without pointers, so saving a machine is writing them out. */
#ifndef SHZ_VMM_H
#define SHZ_VMM_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifdef _WIN32
#include "shzcrt.h"
#else                                                   /* host tests */
#include <stdio.h>
#include <stdlib.h>
#endif
#include "../../../abi/shz_vm.h"
#include "vmipc.h"

#define PIT_HZ 1193182ull
#define SECTOR 512u
#define ISO_SECTOR 2048u

/* ---------------------------------------------------------------- platform (plat_shz.c) */
void plat_log(const char *fmt, ...);
uint64_t plat_ns(void);                                 /* monotonic */
void plat_sleep_ms(unsigned ms);
void plat_wall_clock(int out[7]);                       /* year month day hour minute second weekday(0=Sun), UTC */
typedef struct plat_file plat_file;
plat_file *plat_open(const char *path, int write, int create);
void plat_close(plat_file *f);
int plat_pread(plat_file *f, uint64_t off, void *buf, uint32_t n);        /* 0 = all n read */
int plat_pwrite(plat_file *f, uint64_t off, const void *buf, uint32_t n);
uint64_t plat_size(plat_file *f);
int plat_flush(plat_file *f);
void plat_reserve(plat_file *f, uint64_t size);        /* sets the file's size ahead of the writes */
int plat_remove(const char *path);
int plat_rename(const char *from, const char *to);      /* replaces `to` */
int plat_mkdir(const char *path);

/* guest memory: returns a pointer to `len` contiguous guest-physical bytes, or NULL */
void *gpa_ptr(uint64_t gpa, uint64_t len);

/* ---------------------------------------------------------------- disk images (disk.c) */
#define DISK_BLOCK 65536u
typedef struct {
    plat_file *f;
    uint64_t bytes;                                     /* virtual size */
    uint32_t *table;                                    /* block n -> data block index + 1, 0 = all zeros */
    uint32_t blocks, used;                              /* table entries; data blocks allocated */
    uint64_t data_off;
    int raw, readonly;
} disk_t;
int disk_create(const char *path, uint64_t bytes);
int disk_open(disk_t *d, const char *path, int readonly);  /* SHZVDSK1, or a raw image / ISO */
void disk_close(disk_t *d);
int disk_read(disk_t *d, uint64_t off, void *buf, uint32_t n);
int disk_write(disk_t *d, uint64_t off, const void *buf, uint32_t n);
int disk_flush(disk_t *d);

/* ---------------------------------------------------------------- interrupt controller, timers, CMOS (chipset.c) */
typedef struct {
    uint8_t irr, imr, isr, base, init_step, need_icw4, auto_eoi, read_isr, poll, rotate_auto, lowest, special_mask;
} pic_chip;

typedef struct {
    uint32_t reload;                                    /* 1..65536 */
    uint8_t mode, access, bcd, write_hi, read_hi, latched, status_latched, status, gate, null_count, irq_done;
    uint16_t latch, write_lo;
    uint64_t loaded_ns, periods;                        /* when the count was loaded; periodic expiries already delivered */
} pit_channel;

typedef struct {
    pic_chip pic[2];
    uint8_t elcr[2];
    uint32_t level[16];                                 /* level-triggered sources asserting each line (bit per source) */
    pit_channel pit[3];
    uint8_t port61, cmos_index, cmos[128], a20_port92;
    uint64_t rtc_last_periodic;
} chipset_t;

void chipset_init(void);
void irq_level(unsigned line, unsigned source, int on); /* level-triggered (PCI) line */
void irq_edge(unsigned line);                           /* ISA edge */
int pic_pending(void);                                  /* a request the CPU should see */
int pic_peek(void);                                     /* the vector the request would deliver */
int pic_vector(void);                                   /* acknowledge: returns the vector to deliver */
extern uint32_t machine_memory_mb;
void pit_run(void);                                     /* raise IRQ0 for expired periods */
uint64_t pit_next_ns(void);                             /* when channel 0 fires next, 0 = never */
uint32_t chipset_in(uint16_t port, unsigned size);
void chipset_out(uint16_t port, uint32_t v, unsigned size);

/* ---------------------------------------------------------------- PS/2 (ps2.c) */
typedef struct { uint8_t data[256]; uint16_t head, count; } ps2_queue;
typedef struct {
    ps2_queue kbd, aux, ctl;                            /* device and controller output waiting */
    uint8_t out, out_full, out_aux, command, config, output_port;
    uint8_t kbd_pending_cmd, aux_pending_cmd;
    uint8_t aux_stream, aux_id, aux_rate, aux_res, aux_magic, aux_buttons, aux_scaling, aux_wrap, kbd_disabled;
    int32_t dx, dy, dz;
    uint8_t mouse_dirty;
} ps2_t;
void ps2_reset(void);
void ps2_key(unsigned scancode, int extended, int down);
void ps2_mouse(int dx, int dy, int wheel, unsigned buttons);
void ps2_run(void);
uint32_t ps2_in(uint16_t port);
void ps2_out(uint16_t port, uint32_t v);

/* ---------------------------------------------------------------- serial (chipset.c) */
typedef struct { uint8_t ier, lcr, mcr, scr, dll, dlm, fcr, thre_pending; } uart_t;
uint32_t uart_in(uint16_t port);
void uart_out(uint16_t port, uint32_t v);

/* ---------------------------------------------------------------- PCI (pci.c) */
typedef struct {
    uint8_t cfg[256];
    uint32_t bar_size[7];                               /* 0 = none; bar 6 = expansion ROM; bit 0 of bar_io = I/O */
    uint8_t bar_io;
} pci_dev;
enum { PCI_HOST, PCI_ISA, PCI_IDE, PCI_VGA, PCI_NET, PCI_AUDIO, PCI_COUNT };
typedef struct { uint32_t address; pci_dev dev[PCI_COUNT]; } pci_t;
void pci_init(int net, int sound);
uint32_t pci_in(uint16_t port, unsigned size);
void pci_out(uint16_t port, uint32_t v, unsigned size);
uint32_t pci_bar(unsigned dev, unsigned bar);           /* decoded address, 0 = not enabled */
void pci_irq(unsigned dev, int on);                     /* INTA of the device, routed by the PIIX registers */

/* ---------------------------------------------------------------- IDE (ide.c) */
#define IDE_BUF 65536u
typedef struct {
    uint8_t present, atapi;
    uint8_t features, count[2], lba0[2], lba1[2], lba2[2], device, status, error;
    uint8_t multiple, sense_key, asc, media_changed;
    uint32_t pos, len;                                  /* PIO window in buf */
    uint64_t lba;                                       /* transfer state */
    uint32_t remaining;                                 /* sectors (ATA) or bytes (ATAPI) still to move */
    uint32_t per_irq;                                   /* sectors per DRQ block */
    uint8_t writing, packet_phase, atapi_reading;
    uint16_t byte_limit;
    uint8_t buf[IDE_BUF];
} ide_drive;
typedef struct { ide_drive drive[2]; uint8_t sel, nien, srst; } ide_channel;
typedef struct { ide_channel ch[2]; } ide_t;
void ide_init(int have_disk, int have_cd);
uint32_t ide_in(uint16_t port, unsigned size);
void ide_out(uint16_t port, uint32_t v, unsigned size);
int ide_port(uint16_t port);
void ide_data_block(uint16_t port, void *buf, unsigned size, unsigned count, int in); /* rep ins/outs on the data port */

/* ---------------------------------------------------------------- VGA (vga.c) */
#define VRAM_BYTES (16u << 20)
typedef struct {
    uint8_t misc, feature, seq_index, seq[8], gc_index, gc[16], crtc_index, crtc[256], attr_index, attr[32];
    uint8_t attr_data_next, dac_mask, dac_write, dac_read, dac_comp, dac[768];
    uint16_t vbe_index, vbe[16];
    uint8_t retrace_toggle;
} vga_t;
uint32_t vga_in(uint16_t port, unsigned size);
void vga_out(uint16_t port, uint32_t v, unsigned size);
void vga_reset(void);
/* Draws the screen into out (XRGB, VMIPC_MAX_W per line stride not used: width pixels per line). Returns 1 for text mode. */
int vga_render(uint32_t *out, uint32_t *width, uint32_t *height, int cursor_on);
void vga_text(char *out, size_t cap);                   /* the text screen as lines, for headless runs */

/* ---------------------------------------------------------------- network (vnet.c, nat.c) */
typedef struct {
    uint32_t guest_features;
    uint16_t queue_sel;
    uint32_t pfn[2];
    uint16_t last_avail[2];
    uint8_t status, isr, mac[6];
} vnet_t;
#define ETH_MAX 1600
uint32_t vnet_in(uint16_t off, unsigned size);
void vnet_out(uint16_t off, uint32_t v, unsigned size);
void vnet_reset(void);
void vnet_poll(void);                                   /* deliver frames waiting from the NAT */
int vnet_rx(const uint8_t *frame, uint32_t len);        /* NAT -> guest; -1 = no buffer, try again */
void nat_init(void);
void nat_from_guest(const uint8_t *frame, uint32_t len);
void nat_poll(void);

/* ---------------------------------------------------------------- sound (ac97.c) */
typedef struct {
    uint16_t nam[64];
    uint32_t bdbar;
    uint8_t civ, lvi, cr, piv;
    uint16_t sr, picb;
    uint32_t glob_cnt;
    uint8_t running, started;
    uint64_t pace_ns;                                   /* guest audio played up to here */
    uint32_t done_in_buffer;                            /* sample frames of the current descriptor consumed */
} ac97_t;
uint32_t ac97_in(int bar, uint16_t off, unsigned size);
void ac97_out(int bar, uint16_t off, uint32_t v, unsigned size);
void ac97_reset(void);
void ac97_poll(void);
void audio_open(void);
void audio_push(const int16_t *stereo, unsigned frames, unsigned rate);
void audio_close(void);

/* ---------------------------------------------------------------- the machine */
typedef struct {
    char name[128], dir[512], iso[512], disk[512];
    uint32_t memory_mb;
    int network, sound;
} vmconfig_t;

typedef struct {
    chipset_t chipset;
    uart_t uart;
    ps2_t ps2;
    pci_t pci;
    ide_t ide;
    vga_t vga;
    vnet_t vnet;
    ac97_t ac97;
} devices_t;

extern devices_t dev;
extern disk_t disk_hdd, disk_cd;
extern uint8_t *vram, *vgabios_rom;
extern uint32_t vgabios_len;
extern vmipc_t *ipc;                                    /* NULL when headless */

/* port dispatch (run.c) */
uint32_t port_in(uint16_t port, unsigned size);
void port_out(uint16_t port, uint32_t v, unsigned size);
void machine_request_reset(void);
void pci_bars_changed(void);                            /* run.c: keep VRAM and the VGA ROM where the BARs point */

/* snapshot.c: the machine's whole state */
int state_save(const char *path, const shz_vm_state *cpu, uint32_t ram_bytes);
int state_load(const char *path, shz_vm_state *cpu, uint32_t ram_bytes);

#endif
