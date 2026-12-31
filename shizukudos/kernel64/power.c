/* SPDX-License-Identifier: GPL-2.0-only
 * Keeping files through power off: a periodic writeback of the mounted volumes, and NtShutdownSystem's last sync
 * followed by ACPI S5 (power off) or a platform reset (restart). The ACPI tables are read once at boot, before the
 * kernel has had a chance to reuse their memory.
 */
#include "k64.h"
#include "power.h"
#include "vfs_mounts.h"
#ifdef SHZ_STANDALONE
#include "acpi_power.h"
#include "pci.h"
#endif

#define WRITEBACK_MS 5000u

static int requested;

static void writeback_thread(void *arg)
{
    (void)arg;
    for (;;) {
        thread_sleep_ms(WRITEBACK_MS);
        vfs_writeback();
    }
}

void k64_writeback_start(void)
{
    if (!vfs_mount_count()) return;
    if (!thread_create("writeback", writeback_thread, 0))
        kprintf("K64 power: writeback thread not started; files reach the disk only on flush and shutdown\n");
}

#ifdef SHZ_STANDALONE
/* HID-over-I2C devices the firmware declares (i2c_touchpad_native.c). */
void __attribute__((weak)) k64_i2c_acpi_collect(k64_acpi_read_fn read, void *ctx, uint64_t rsdp)
{
    (void)read; (void)ctx; (void)rsdp;
}
static k64_acpi_power_t acpi;
static uint64_t acpi_rsdp_pa;

static int acpi_read(void *ctx, uint64_t pa, void *dst, uint32_t len)
{
    const uint64_t end = pa + len;
    uint64_t page;
    (void)ctx;
    if (!len || end < pa || end > (64ull << 30)) return -1;
    for (page = pa & ~(uint64_t)(PAGE_SIZE - 1); page < end; page += PAGE_SIZE)
        if (page >= mem_ram_top() && vm_map(kernel_pml4(), p2v(page), page, PT_NX)) return -1;
    memcpy(dst, (const void *)p2v(pa), len);
    return 0;
}

/* BIOS only: the RSDP is in the EBDA's first KiB or in E0000..FFFFF, on a 16-byte boundary. */
static int try_rsdp_range(uint64_t from, uint64_t to)
{
    uint64_t pa;
    char sig[8];
    for (pa = from; pa + 16 <= to; pa += 16)
        if (!acpi_read(0, pa, sig, 8) && !memcmp(sig, "RSD PTR ", 8) && !k64_acpi_power_parse(acpi_read, 0, pa, &acpi)) {
            acpi_rsdp_pa = pa;
            return 1;
        }
    return 0;
}

void k64_power_init(const shz_bootinfo_t *bi)
{
    int found = 0;
    if (bi->channel_count) return;                          /* under the Supervisor the platform is not ours */
    if (SHZ_BOOTINFO_HAS(bi, acpi_rsdp) && bi->acpi_rsdp) {
        found = !k64_acpi_power_parse(acpi_read, 0, bi->acpi_rsdp, &acpi);
        acpi_rsdp_pa = bi->acpi_rsdp;
    }
    else if (!(bi->flags & SHZ_BIF_UEFI_DIRECT)) {
        uint16_t segment = 0;
        if (!acpi_read(0, 0x40e, &segment, 2) && segment >= 0x8000 && segment <= 0x9fc0)
            found = try_rsdp_range((uint64_t)segment << 4, ((uint64_t)segment << 4) + 1024);
        if (!found) found = try_rsdp_range(0xe0000, 0x100000);
    }
    kprintf("K64 power: ACPI %s, S5 %s (PM1a %x), FADT reset %s\n", found ? "read" : "not found",
            found && acpi.has_s5 ? "available" : "unavailable", acpi.pm1a_cnt,
            found && acpi.reset_port ? "available" : "unavailable");
    if (found) k64_i2c_acpi_collect(acpi_read, 0, acpi_rsdp_pa);    /* while the tables are still there */
}

static void power_off(void)
{
    unsigned i;
    if (!acpi.has_s5) return;
    if (!(k_inw((uint16_t)acpi.pm1a_cnt) & 1u) && acpi.smi_cmd && acpi.acpi_enable) {       /* SCI_EN: ACPI mode */
        k_outb((uint16_t)acpi.smi_cmd, acpi.acpi_enable);
        for (i = 0; i < 300 && !(k_inw((uint16_t)acpi.pm1a_cnt) & 1u); ++i) thread_sleep_ms(10);
    }
    k_outw((uint16_t)acpi.pm1a_cnt, (uint16_t)(acpi.slp_typa << 10 | 1u << 13));            /* SLP_TYP | SLP_EN */
    if (acpi.pm1b_cnt) k_outw((uint16_t)acpi.pm1b_cnt, (uint16_t)(acpi.slp_typb << 10 | 1u << 13));
    thread_sleep_ms(2000);
}

static void restart(void)
{
    const struct __attribute__((packed)) { uint16_t limit; uint64_t base; } no_idt = {0, 0};
    unsigned i;
    if (acpi.reset_port) { k_outb((uint16_t)acpi.reset_port, acpi.reset_value); thread_sleep_ms(200); }
    k_outb(0xcf9, 0x02);                                    /* PCI reset control: hard reset */
    k_outb(0xcf9, 0x06);
    thread_sleep_ms(200);
    for (i = 0; i < 100000 && (k_inb(0x64) & 2u); ++i) { }
    k_outb(0x64, 0xfe);                                     /* keyboard controller reset line */
    thread_sleep_ms(200);
    __asm__ volatile("cli; lidt %0; int3" : : "m"(no_idt)); /* triple fault */
}
#else
void k64_power_init(const shz_bootinfo_t *bi) { (void)bi; }
#endif

static void power_thread(void *arg)
{
    const uint32_t action = (uint32_t)(uintptr_t)arg;
    thread_sleep_ms(300);                                   /* let the caller's system call return */
    kprintf("K64 power: %s requested\n", action == K64_POWER_RESTART ? "restart" : "power off");
    vfs_freeze();
#ifdef SHZ_STANDALONE
    {
        extern int shz_driver_bringup_quiesce(void);
        const int failed = shz_driver_bringup_quiesce();
        if (failed) kprintf("K64 power: %d device flush failure(s)\n", failed);
    }
    if (action == K64_POWER_RESTART) restart();
    else power_off();
#endif
    kprintf("K64 power: it is now safe to turn the computer off\n");
    shz_exit(0);
}

int k64_power_request(uint32_t action)
{
    if (__atomic_exchange_n(&requested, 1, __ATOMIC_SEQ_CST)) return 1;
    if (thread_create("power", power_thread, (void *)(uintptr_t)action)) return 0;
    __atomic_store_n(&requested, 0, __ATOMIC_SEQ_CST);
    return -1;
}
