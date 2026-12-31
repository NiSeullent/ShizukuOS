/* SPDX-License-Identifier: GPL-2.0-only
 * The machine: guest memory, the CPU loop, what each exit means and which device a port belongs to. */
#include <windows.h>
#include "machine.h"

typedef LONG NTSTATUS_;
NTSTATUS_ NTAPI NtShzVmQuery(shz_vm_info *info);
NTSTATUS_ NTAPI NtShzVmCreate(HANDLE *out);
NTSTATUS_ NTAPI NtShzVmMap(HANDLE vm, ULONG_PTR gpa, ULONG_PTR bytes, ULONG64 *uva);
NTSTATUS_ NTAPI NtShzVmRun(HANDLE vm, shz_vm_run *run);

devices_t dev;
disk_t disk_hdd, disk_cd;
uint8_t *vram, *vgabios_rom;
uint32_t vgabios_len, machine_memory_mb;

static HANDLE vm;
static shz_vm_run run;
static uint8_t *ram, *bios_rom, *bios_image;
static uint32_t ram_bytes, bios_len;
static uint64_t vram_gpa = 0xe0000000u, rom_gpa = 0xfeb80000u;
static int reset_wanted;
static struct { uint64_t gpa; uint8_t *ptr; } scratch[32];
static unsigned scratch_count;
static char debug_line[200];
static unsigned debug_fill;

void machine_request_reset(void) { reset_wanted = 1; }

void *gpa_ptr(uint64_t gpa, uint64_t len)
{
    if (gpa < ram_bytes && len <= ram_bytes - gpa) return ram + gpa;
    if (gpa >= vram_gpa && gpa - vram_gpa < VRAM_BYTES && len <= VRAM_BYTES - (gpa - vram_gpa))
        return vram + (gpa - vram_gpa);
    return 0;
}

static uint8_t *map(uint64_t gpa, uint64_t bytes)
{
    ULONG64 uva = 0;
    const NTSTATUS_ st = NtShzVmMap(vm, gpa, bytes, &uva);
    if (st) { plat_log("vmm: cannot map %u KiB at %llx: status %x", (unsigned)(bytes >> 10), gpa, (unsigned)st); return 0; }
    return (uint8_t *)(uintptr_t)uva;
}

static void move(uint8_t *ptr, uint64_t *where, uint64_t gpa)
{
    ULONG64 uva = (ULONG64)(uintptr_t)ptr;
    if (gpa && gpa != *where && !NtShzVmMap(vm, gpa, 0, &uva)) *where = gpa;
}

void pci_bars_changed(void)
{
    move(vram, &vram_gpa, pci_bar(PCI_VGA, 0));
    move(vgabios_rom, &rom_gpa, pci_bar(PCI_VGA, 6));
}

/* ---------------------------------------------------------------- ports */
static void debug_out(uint8_t c)
{
    if (c == '\n' || debug_fill == sizeof debug_line - 1) {
        debug_line[debug_fill] = 0;
        if (machine_verbose) plat_log("firmware: %s", debug_line);
        debug_fill = 0;
    }
    if (c != '\n') debug_line[debug_fill++] = (char)c;
}

uint32_t port_in(uint16_t port, unsigned size)
{
    uint32_t base;
    if (ide_port(port)) return ide_in(port, size);
    if (port == 0x60 || port == 0x64) return ps2_in(port);
    if ((port >= 0x3b0 && port <= 0x3df) || (port >= 0x1ce && port <= 0x1d0)) return vga_in(port, size);
    if (port >= 0x3f8 && port <= 0x3ff) return uart_in(port);
    if (port >= 0xcf8 && port <= 0xcff) return pci_in(port, size);
    if (port == 0x402) return 0xe9;                             /* the firmware's debug console is present */
    if (port == 0x20 || port == 0x21 || port == 0xa0 || port == 0xa1 || port == 0x4d0 || port == 0x4d1 ||
        (port >= 0x40 && port <= 0x43) || port == 0x61 || port == 0x70 || port == 0x71 || port == 0x92)
        return chipset_in(port, size);
    if ((base = pci_bar(PCI_NET, 0)) && port >= base && port < base + 0x40) return vnet_in((uint16_t)(port - base), size);
    if ((base = pci_bar(PCI_AUDIO, 0)) && port >= base && port < base + 0x100) return ac97_in(0, (uint16_t)(port - base), size);
    if ((base = pci_bar(PCI_AUDIO, 1)) && port >= base && port < base + 0x80) return ac97_in(1, (uint16_t)(port - base), size);
    return 0xffffffffu;
}

void port_out(uint16_t port, uint32_t v, unsigned size)
{
    uint32_t base;
    if (ide_port(port)) { ide_out(port, v, size); return; }
    if (port == 0x60 || port == 0x64) { ps2_out(port, v); return; }
    if ((port >= 0x3b0 && port <= 0x3df) || (port >= 0x1ce && port <= 0x1d0)) { vga_out(port, v, size); return; }
    if (port >= 0x3f8 && port <= 0x3ff) { uart_out(port, v); return; }
    if (port >= 0xcf8 && port <= 0xcff) { pci_out(port, v, size); return; }
    if (port == 0x402) { debug_out((uint8_t)v); return; }
    if (port == 0x20 || port == 0x21 || port == 0xa0 || port == 0xa1 || port == 0x4d0 || port == 0x4d1 ||
        (port >= 0x40 && port <= 0x43) || port == 0x61 || port == 0x70 || port == 0x71 || port == 0x92) {
        chipset_out(port, v, size);
        return;
    }
    if ((base = pci_bar(PCI_NET, 0)) && port >= base && port < base + 0x40) vnet_out((uint16_t)(port - base), v, size);
    else if ((base = pci_bar(PCI_AUDIO, 0)) && port >= base && port < base + 0x100) ac97_out(0, (uint16_t)(port - base), v, size);
    else if ((base = pci_bar(PCI_AUDIO, 1)) && port >= base && port < base + 0x80) ac97_out(1, (uint16_t)(port - base), v, size);
}

/* ---------------------------------------------------------------- string I/O: the guest's own address translation */
static int guest_phys(uint64_t linear, uint64_t *out)
{
    const shz_vm_state *s = &run.st;
    if (!(s->cr0 & 0x80000000u)) { *out = linear & 0xffffffffu; return 0; }
    const int lma = (s->efer & 0x400) != 0, pae = (s->cr4 & 0x20) != 0;
    if (lma || pae) {
        uint64_t table = s->cr3 & (lma ? 0x000ffffffffff000ull : 0xffffffe0ull);
        int level = lma ? 3 : 2;
        if (!lma) linear &= 0xffffffffu;
        for (;; --level) {
            const unsigned index = (unsigned)(linear >> (12 + 9 * level)) & (level == 2 && !lma ? 3 : 511);
            const uint64_t *e = gpa_ptr(table + 8 * index, 8);
            if (!e || !(*e & 1)) return -1;
            table = *e & 0x000ffffffffff000ull;
            if (!level) break;
            if (level < 3 && (*e & 0x80) && (lma || level == 1)) {
                const uint64_t mask = (1ull << (12 + 9 * level)) - 1;
                *out = (table & ~mask) | (linear & mask);
                return 0;
            }
        }
        *out = table | (linear & 0xfff);
        return 0;
    }
    const uint32_t *pde = gpa_ptr((s->cr3 & 0xfffff000u) + 4 * ((linear >> 22) & 1023), 4);
    if (!pde || !(*pde & 1)) return -1;
    if ((*pde & 0x80) && (s->cr4 & 0x10)) { *out = (*pde & 0xffc00000u) | (linear & 0x3fffff); return 0; }
    const uint32_t *pte = gpa_ptr((*pde & 0xfffff000u) + 4 * ((linear >> 12) & 1023), 4);
    if (!pte || !(*pte & 1)) return -1;
    *out = (*pte & 0xfffff000u) | (linear & 0xfff);
    return 0;
}

static void set_address(unsigned reg, uint64_t value, unsigned addr_size)
{
    uint64_t *r = &run.st.gpr[reg];
    if (addr_size == 2) *r = (*r & ~0xffffull) | (value & 0xffff);
    else if (addr_size == 4) *r = value & 0xffffffffu;
    else *r = value;
}

/* The segment of an OUTS source when the processor did not report it: the last segment prefix of the instruction
 * at rip, DS without one. Firmware uses this (SeaBIOS sends CD commands with "rep outsw %es:(%esi)"). */
static unsigned outs_segment(void)
{
    const int long64 = (run.st.efer & 0x400) && (run.st.seg[SHZ_SEG_CS].attrib & 0x200);
    const uint64_t at = (long64 ? 0 : run.st.seg[SHZ_SEG_CS].base) + run.st.rip;
    unsigned seg = SHZ_SEG_DS;
    for (unsigned i = 0; i < 15; ++i) {
        uint64_t phys;
        const uint8_t *b = !guest_phys(at + i, &phys) ? gpa_ptr(phys, 1) : 0;
        if (!b) break;
        switch (*b) {
        case 0x26: seg = SHZ_SEG_ES; break;
        case 0x2e: seg = SHZ_SEG_CS; break;
        case 0x36: seg = SHZ_SEG_SS; break;
        case 0x3e: seg = SHZ_SEG_DS; break;
        case 0x64: seg = SHZ_SEG_FS; break;
        case 0x65: seg = SHZ_SEG_GS; break;
        case 0x66: case 0x67: case 0xf0: case 0xf2: case 0xf3: break;
        default:
            if (long64 && (*b & 0xf0) == 0x40) break;           /* REX */
            return seg;
        }
    }
    return seg;
}

static void string_io(void)
{
    const int in = run.io_flags & SHZ_VM_IO_IN, rep = run.io_flags & SHZ_VM_IO_REP;
    const unsigned size = run.io_size, asize = run.io_addr_size, reg = in ? SHZ_RDI : SHZ_RSI;
    const uint16_t port = (uint16_t)run.io_port;
    const uint64_t mask = asize == 2 ? 0xffff : asize == 4 ? 0xffffffffu : ~0ull;
    const int64_t step = (run.st.rflags & 0x400) ? -(int64_t)size : (int64_t)size;
    const unsigned seg = in ? SHZ_SEG_ES : run.io_seg < 6 ? run.io_seg : outs_segment();
    uint64_t count = rep ? run.st.gpr[SHZ_RCX] & mask : 1;
    const int long64 = (run.st.efer & 0x400) && (run.st.seg[SHZ_SEG_CS].attrib & 0x200);
    const uint64_t base = long64 && seg != SHZ_SEG_FS && seg != SHZ_SEG_GS ? 0 : run.st.seg[seg].base;
    for (unsigned budget = 0; count && budget < 65536; ++budget) {
        const uint64_t offset = run.st.gpr[reg] & mask, linear = base + offset;
        uint64_t n = 1, phys;
        if (guest_phys(linear, &phys)) break;
        if (step > 0) {                                         /* as much as stays inside this page */
            n = (0x1000 - (linear & 0xfff)) / size;
            if (n > count) n = count;
            if (!n) n = 1;
        }
        uint8_t *p = gpa_ptr(phys, n * size);
        uint8_t bounce[8] = { 0 };
        if (!p) { n = 1; p = bounce; }
        if (n > 1 && (port == 0x1f0 || port == 0x170) && step > 0 && !(!in && p == bounce)) {
            ide_data_block(port, p, size, (unsigned)n, in);
        } else {
            for (uint64_t i = 0; i < n; ++i) {
                uint8_t *q = p + (int64_t)i * step;
                uint32_t v = 0;
                if (in) { v = port_in(port, size); memcpy(q, &v, size); }
                else {
                    if (n == 1 && (linear & 0xfff) + size > 0x1000) {      /* an element across two pages */
                        for (unsigned b = 0; b < size; ++b) {
                            uint64_t at;
                            const uint8_t *s = !guest_phys(linear + b, &at) ? gpa_ptr(at, 1) : 0;
                            v |= (uint32_t)(s ? *s : 0xff) << (8 * b);
                        }
                    } else
                        memcpy(&v, q, size);
                    port_out(port, v, size);
                }
            }
        }
        set_address(reg, offset + (uint64_t)(step * (int64_t)n), asize);
        count -= n;
        if (rep) set_address(SHZ_RCX, count, asize);
    }
}

static void do_io(void)
{
    const unsigned size = run.io_size;
    const uint16_t port = (uint16_t)run.io_port;
    if (run.io_flags & SHZ_VM_IO_STRING) {
        string_io();
    } else if (run.io_flags & SHZ_VM_IO_IN) {
        uint32_t v = port_in(port, size);
        uint64_t *rax = &run.st.gpr[SHZ_RAX];
        if (size == 1) *rax = (*rax & ~0xffull) | (v & 0xff);
        else if (size == 2) *rax = (*rax & ~0xffffull) | (v & 0xffff);
        else *rax = v;
    } else {
        port_out(port, size == 4 ? (uint32_t)run.st.gpr[SHZ_RAX] : (uint32_t)run.st.gpr[SHZ_RAX] & ((1u << (8 * size)) - 1),
                 size);
    }
    run.st.rip = run.next_rip;
}

/* ---------------------------------------------------------------- reset and creation */
static void cpu_reset(void)
{
    shz_vm_state *s = &run.st;
    memset(s, 0, sizeof *s);
    for (unsigned i = 0; i < SHZ_SEG_COUNT; ++i) {
        s->seg[i].limit = 0xffff;
        s->seg[i].attrib = 0x93;
    }
    s->seg[SHZ_SEG_CS].selector = 0xf000;
    s->seg[SHZ_SEG_CS].base = 0xffff0000u;
    s->seg[SHZ_SEG_CS].attrib = 0x9b;
    s->seg[SHZ_SEG_LDTR].attrib = 0x82;
    s->seg[SHZ_SEG_TR].attrib = 0x8b;
    s->cr0 = 0x60000010u;
    s->rflags = 2;
    s->rip = 0xfff0;
    s->dr6 = 0xffff0ff0u;
    s->dr7 = 0x400;
    s->pat = 0x0007040600070406ull;
    s->gpr[SHZ_RDX] = 0x600;
    s->fpu[0] = 0x7f; s->fpu[1] = 0x03;                         /* FCW 037Fh */
    s->fpu[24] = 0x80; s->fpu[25] = 0x1f;                       /* MXCSR 1F80h */
}

static const vmconfig_t *config;

void machine_reset(void)
{
    reset_wanted = 0;
    memset(&dev, 0, sizeof dev);
    chipset_init();
    ps2_reset();
    vga_reset();
    pci_init(config->network, config->sound);
    ide_init(disk_hdd.f != 0, disk_cd.f != 0);
    vnet_reset();
    ac97_reset();
    /* boot order for the firmware: CD then disk, or disk alone (CMOS 3Dh: first and second device) */
    dev.chipset.cmos[0x3d] = disk_cd.f ? 0x23 : 0x02;
    memcpy(bios_rom, bios_image, bios_len);
    const uint32_t low = bios_len < 0x20000 ? bios_len : 0x20000;
    memcpy(ram + 0x100000 - low, bios_image + bios_len - low, low);
    cpu_reset();
}

static uint8_t *read_file(const char *path, uint32_t *len, uint32_t max)
{
    plat_file *f = plat_open(path, 0, 0);
    if (!f) return 0;
    const uint64_t size = plat_size(f);
    uint8_t *p = size && size <= max ? malloc((size_t)size) : 0;
    if (p && plat_pread(f, 0, p, (uint32_t)size)) { free(p); p = 0; }
    plat_close(f);
    if (p) *len = (uint32_t)size;
    return p;
}

int machine_create(const vmconfig_t *c, const char *bios, const char *vgabios, char *why, unsigned cap)
{
    config = c;
    shz_vm_info info;
    memset(&info, 0, sizeof info);
    info.size = sizeof info;
    const NTSTATUS_ q = NtShzVmQuery(&info);
    if (q) { shz_snprintf(why, cap, "이 커널에는 ShizukuVM이 없습니다 (%x)", (unsigned)q); return -1; }
    if (info.backend == SHZ_VM_BACKEND_NONE) {
        shz_snprintf(why, cap, "%s", machine_no_backend_text(info.reason, info.flags));
        return -1;
    }
    machine_memory_mb = c->memory_mb;
    if (machine_memory_mb < 32) machine_memory_mb = 32;
    if (((uint64_t)machine_memory_mb << 20) + VRAM_BYTES > info.max_memory) {
        shz_snprintf(why, cap, "메모리가 부족합니다: %u MB를 요청했고 %u MB까지 쓸 수 있습니다", machine_memory_mb,
                     (unsigned)(info.max_memory > VRAM_BYTES ? (info.max_memory - VRAM_BYTES) >> 20 : 0));
        return -1;
    }
    ram_bytes = machine_memory_mb << 20;

    bios_image = read_file(bios, &bios_len, 0x40000);
    uint32_t vga_len = 0;
    uint8_t *vga_image = read_file(vgabios, &vga_len, 0x10000);
    if (!bios_image || !vga_image || (bios_len & 0xffff)) {
        shz_snprintf(why, cap, "펌웨어 파일을 읽을 수 없습니다: %s, %s", bios, vgabios);
        return -1;
    }
    if (NtShzVmCreate(&vm)) { shz_snprintf(why, cap, "가상 머신을 만들 수 없습니다"); return -1; }
    ram = map(0, ram_bytes);
    bios_rom = map(0x100000000ull - bios_len, bios_len);
    vram = map(vram_gpa, VRAM_BYTES);
    vgabios_rom = map(rom_gpa, 0x10000);
    if (!ram || !bios_rom || !vram || !vgabios_rom) { shz_snprintf(why, cap, "게스트 메모리를 확보할 수 없습니다"); return -1; }
    memcpy(vgabios_rom, vga_image, vga_len);
    vgabios_len = vga_len;
    free(vga_image);
    machine_reset();
    return 0;
}

const char *machine_no_backend_text(uint32_t reason, uint32_t flags)
{
    const int nested = flags & SHZ_VM_INFO_UNDER_HYPERVISOR;
    switch (reason) {
    case SHZ_VM_FIRMWARE_DISABLED:
        return "CPU 가상화가 꺼져 있습니다. PC의 펌웨어(BIOS) 설정에서 Intel VT-x 또는 AMD SVM을 켜 주세요.";
    case SHZ_VM_NO_NESTED_PAGING:
        return "이 CPU는 2단계 주소 변환(EPT 또는 NPT)을 지원하지 않아 가상 머신을 실행할 수 없습니다.";
    case SHZ_VM_INIT_FAILED:
        return "CPU가 가상화 모드 진입을 거부했습니다.";
    case SHZ_VM_NESTED_BROKEN:
        return "이 환경의 중첩 페이징에 결함이 있어 가상 머신을 안전하게 실행할 수 없습니다. "
               "(QEMU에서 시험 중이라면 9.2 이상을 써 주세요.)";
    default:
        return nested ? "이 환경(가상 머신 안)에는 CPU 가상화 기능이 전달되지 않았습니다. 중첩 가상화를 켜 주세요."
                      : "이 CPU에는 Intel VT-x나 AMD-V가 없어 가상 머신을 실행할 수 없습니다.";
    }
}

/* ---------------------------------------------------------------- the CPU */
static int unmapped(uint64_t gpa)
{
    /* an address with no device behind it reads as ones and swallows writes: give it a page of its own */
    gpa &= ~0xfffull;
    for (unsigned i = 0; i < scratch_count; ++i)
        if (scratch[i].gpa == gpa) return -1;
    if (scratch_count == sizeof scratch / sizeof scratch[0]) return -1;
    uint8_t *p = map(gpa, 0x1000);
    if (!p) return -1;
    memset(p, 0xff, 0x1000);
    scratch[scratch_count].gpa = gpa;
    scratch[scratch_count].ptr = p;
    ++scratch_count;
    return 0;
}

/* devices that act on their own */
void machine_poll(void)
{
    static uint64_t net_at;
    const uint64_t now = plat_ns();
    pit_run();
    ps2_run();
    if (config->sound) ac97_poll();
    if (config->network && now - net_at >= 1000000) { net_at = now; vnet_poll(); }
}

int machine_run_slice(char *why, unsigned cap)
{
    if (reset_wanted) machine_reset();
    machine_poll();
    run.size = sizeof run;
    run.request = 0;
    if (pic_pending()) {
        run.request = SHZ_VM_REQ_INJECT;
        run.irq_vector = (uint32_t)pic_peek();
    }
    const NTSTATUS_ st = NtShzVmRun(vm, &run);
    if (st) { shz_snprintf(why, cap, "실행 실패: 상태 %x", (unsigned)st); return MACHINE_ERROR; }
    if (run.injected) pic_vector();
    switch (run.exit_reason) {
    case SHZ_VM_EXIT_IO: do_io(); break;
    case SHZ_VM_EXIT_HLT:
        if (!(run.st.rflags & 0x200)) return MACHINE_HALTED;    /* halted with interrupts off: powered down */
        return MACHINE_IDLE;
    case SHZ_VM_EXIT_HOST: case SHZ_VM_EXIT_WINDOW: break;
    case SHZ_VM_EXIT_MEMORY:
        if (unmapped(run.fault_gpa)) {
            shz_snprintf(why, cap, "게스트가 없는 메모리에 접근했습니다: %llx (rip %llx)", run.fault_gpa, run.st.rip);
            return MACHINE_ERROR;
        }
        break;
    case SHZ_VM_EXIT_SHUTDOWN:
        plat_log("vmm: triple fault at rip %llx, resetting", run.st.rip);
        machine_reset();
        break;
    default:
        shz_snprintf(why, cap, "CPU 가상화 오류: 코드 %x, rip %llx", run.hw_reason, run.st.rip);
        return MACHINE_ERROR;
    }
    return MACHINE_RUNNING;
}

int machine_interrupt_waiting(void) { return pic_pending(); }

shz_vm_state *machine_cpu(void) { return &run.st; }
uint32_t machine_ram_bytes(void) { return ram_bytes; }
uint8_t *machine_ram(void) { return ram; }

void machine_destroy(void)
{
    if (vm) CloseHandle(vm);
    vm = 0;
}
