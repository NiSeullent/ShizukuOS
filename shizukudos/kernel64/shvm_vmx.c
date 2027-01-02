/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuVM on Intel VT-x (EPT with unrestricted guest). Field encodings, capability MSRs and entry checks follow
 * the Intel 64 and IA-32 Architectures Software Developer's Manual, volume 3C.
 *
 * The processor is in VMX operation only inside vmx_enter, with interrupts off: VMXON, load the VMCS, enter, read it
 * back, VMCLEAR, VMXOFF. Nothing stays bound to a CPU between calls, and the rest of the kernel never runs in VMX root
 * operation (which blocks INIT and so the keyboard-controller reset). */
#include "shvm.h"

#define MSR_FEATURE_CONTROL 0x3au
#define MSR_VMX_BASIC       0x480u
#define MSR_VMX_PINBASED    0x481u
#define MSR_VMX_PROCBASED   0x482u
#define MSR_VMX_EXIT        0x483u
#define MSR_VMX_ENTRY       0x484u
#define MSR_VMX_CR0_FIXED0  0x486u
#define MSR_VMX_PROCBASED2  0x48bu
#define MSR_VMX_EPT_VPID    0x48cu
#define MSR_VMX_TRUE_PIN    0x48du      /* then PROC, EXIT, ENTRY */

#define MSR_STAR            0xc0000081u
#define MSR_LSTAR           0xc0000082u
#define MSR_CSTAR           0xc0000083u
#define MSR_SFMASK          0xc0000084u
#define MSR_FS_BASE         0xc0000100u
#define MSR_GS_BASE         0xc0000101u
#define MSR_KERNEL_GS_BASE  0xc0000102u

#define CR0_PE   (1ull << 0)
#define CR0_ET   (1ull << 4)
#define CR0_NE   (1ull << 5)
#define CR0_PG   (1ull << 31)
#define CR4_PAE  (1ull << 5)
#define CR4_VMXE (1ull << 13)
#define EFER_LME (1ull << 8)
#define EFER_LMA (1ull << 10)
/* CR4 bits the guest may not set: LA57 VMXE SMXE PCIDE OSXSAVE (all hidden in CPUID). */
#define CR4_HIDDEN ((1ull << 12) | CR4_VMXE | (1ull << 14) | (1ull << 17) | (1ull << 18))

/* controls */
#define PIN_EXTINT      (1u << 0)
#define PIN_NMI         (1u << 3)
#define P_INTR_WINDOW   (1u << 2)
#define P_TSC_OFFSET    (1u << 3)
#define P_HLT           (1u << 7)
#define P_MWAIT         (1u << 10)
#define P_RDPMC         (1u << 11)
#define P_CR3_LOAD      (1u << 15)
#define P_CR3_STORE     (1u << 16)
#define P_CR8_LOAD      (1u << 19)
#define P_CR8_STORE     (1u << 20)
#define P_UNCOND_IO     (1u << 24)
#define P_IO_BITMAPS    (1u << 25)
#define P_MSR_BITMAPS   (1u << 28)
#define P_MONITOR       (1u << 29)
#define P_SECONDARY     (1u << 31)
#define S_EPT           (1u << 1)
#define S_WBINVD        (1u << 6)
#define S_UNRESTRICTED  (1u << 7)
#define X_HOST64        (1u << 9)
#define X_SAVE_PAT      (1u << 18)
#define X_LOAD_PAT      (1u << 19)
#define X_SAVE_EFER     (1u << 20)
#define X_LOAD_EFER     (1u << 21)
#define E_LOAD_DEBUG    (1u << 2)
#define E_IA32E         (1u << 9)
#define E_LOAD_PAT      (1u << 14)
#define E_LOAD_EFER     (1u << 15)
#define X_SAVE_DEBUG    (1u << 2)

#define P_WANTED (P_TSC_OFFSET | P_HLT | P_MWAIT | P_RDPMC | P_CR8_LOAD | P_CR8_STORE | P_UNCOND_IO | \
                  P_MSR_BITMAPS | P_MONITOR | P_SECONDARY)
#define S_WANTED (S_EPT | S_UNRESTRICTED)
#define X_WANTED (X_SAVE_DEBUG | X_HOST64 | X_SAVE_PAT | X_LOAD_PAT | X_SAVE_EFER | X_LOAD_EFER)
#define E_WANTED (E_LOAD_DEBUG | E_LOAD_PAT | E_LOAD_EFER)

/* VMCS fields */
#define F_GUEST_SEL      0x0800u        /* ES CS SS DS FS GS LDTR TR, 2 apart */
#define F_HOST_SEL       0x0c00u        /* ES CS SS DS FS GS TR */
#define F_MSR_BITMAP     0x2004u
#define F_TSC_OFFSET     0x2010u
#define F_EPTP           0x201au
#define F_GUEST_PHYS     0x2400u
#define F_LINK           0x2800u
#define F_DEBUGCTL       0x2802u
#define F_GUEST_PAT      0x2804u
#define F_GUEST_EFER     0x2806u
#define F_PDPTE0         0x280au
#define F_HOST_PAT       0x2c00u
#define F_HOST_EFER      0x2c02u
#define F_PIN            0x4000u
#define F_PROC           0x4002u
#define F_EXC_BITMAP     0x4004u
#define F_PF_MASK        0x4006u
#define F_PF_MATCH       0x4008u
#define F_CR3_TARGETS    0x400au
#define F_EXIT           0x400cu
#define F_EXIT_MSR_STORE 0x400eu
#define F_EXIT_MSR_LOAD  0x4010u
#define F_ENTRY          0x4012u
#define F_ENTRY_MSR_LOAD 0x4014u
#define F_ENTRY_INFO     0x4016u
#define F_ENTRY_ERROR    0x4018u
#define F_ENTRY_LENGTH   0x401au
#define F_PROC2          0x401eu
#define F_INSTR_ERROR    0x4400u
#define F_REASON         0x4402u
#define F_INTR_INFO      0x4404u
#define F_INTR_ERROR     0x4406u
#define F_IDT_INFO       0x4408u
#define F_IDT_ERROR      0x440au
#define F_INSTR_LENGTH   0x440cu
#define F_INSTR_INFO     0x440eu
#define F_GUEST_LIMIT    0x4800u        /* ES CS SS DS FS GS LDTR TR */
#define F_GDTR_LIMIT     0x4810u
#define F_IDTR_LIMIT     0x4812u
#define F_GUEST_AR       0x4814u        /* ES CS SS DS FS GS LDTR TR */
#define F_INTERRUPTIBLE  0x4824u
#define F_ACTIVITY       0x4826u
#define F_SYSENTER_CS    0x482au
#define F_HOST_SYSENTER_CS 0x4c00u
#define F_CR0_MASK       0x6000u
#define F_CR4_MASK       0x6002u
#define F_CR0_SHADOW     0x6004u
#define F_CR4_SHADOW     0x6006u
#define F_QUALIFICATION  0x6400u
#define F_CR0            0x6800u
#define F_CR3            0x6802u
#define F_CR4            0x6804u
#define F_GUEST_BASE     0x6806u        /* ES CS SS DS FS GS LDTR TR */
#define F_GDTR_BASE      0x6816u
#define F_IDTR_BASE      0x6818u
#define F_DR7            0x681au
#define F_RSP            0x681cu
#define F_RIP            0x681eu
#define F_RFLAGS         0x6820u
#define F_PENDING_DEBUG  0x6822u
#define F_SYSENTER_ESP   0x6824u
#define F_SYSENTER_EIP   0x6826u
#define F_HOST_CR0       0x6c00u
#define F_HOST_CR3       0x6c02u
#define F_HOST_CR4       0x6c04u
#define F_HOST_FS_BASE   0x6c06u
#define F_HOST_GS_BASE   0x6c08u
#define F_HOST_TR_BASE   0x6c0au
#define F_HOST_GDTR_BASE 0x6c0cu
#define F_HOST_IDTR_BASE 0x6c0eu
#define F_HOST_SYSENTER_ESP 0x6c10u
#define F_HOST_SYSENTER_EIP 0x6c12u

/* exit reasons */
enum { R_EXCEPTION = 0, R_EXTINT = 1, R_TRIPLE = 2, R_INIT = 3, R_WINDOW = 7, R_CPUID = 10, R_GETSEC = 11, R_HLT = 12,
       R_INVD = 13, R_RDPMC = 15, R_VMCALL = 18, R_VMXON = 27, R_CR = 28, R_IO = 30, R_RDMSR = 31, R_WRMSR = 32,
       R_MWAIT = 36, R_MONITOR = 39, R_EPT_VIOLATION = 48, R_INVEPT = 50, R_INVVPID = 53, R_WBINVD = 54,
       R_XSETBV = 55 };

static const uint8_t vmx_seg[SHZ_SEG_COUNT] = {          /* SHZ_SEG_* to the VMCS order ES CS SS DS FS GS LDTR TR */
    [SHZ_SEG_ES] = 0, [SHZ_SEG_CS] = 1, [SHZ_SEG_SS] = 2, [SHZ_SEG_DS] = 3, [SHZ_SEG_FS] = 4, [SHZ_SEG_GS] = 5,
    [SHZ_SEG_LDTR] = 6, [SHZ_SEG_TR] = 7,
};

/* From the capability MSRs, filled by the probe. */
static struct {
    uint32_t revision, pin, proc, proc2, exit, entry;
    int invept_single;
} caps;

static struct {
    uint64_t vmxon_pa;
    const shvm_t *last;                         /* the machine whose EPT translations were last used here */
    uint32_t last_generation;
} cpus[SHVM_CPUS];

typedef struct {
    uint64_t vmcs_pa, msrbitmap_pa;
} vmx_vm_t;

extern int shvm_vmx_launch(uint64_t *gpr);      /* shvm_asm.asm: 0 after a VM exit, 1 when VMLAUNCH failed */

static inline int vmx_insn_ok(uint8_t failed) { return !failed; }

static int vmxon(uint64_t pa)
{
    uint8_t failed;
    __asm__ volatile("vmxon %1; setbe %0" : "=qm"(failed) : "m"(pa) : "cc", "memory");
    return vmx_insn_ok(failed);
}
static int vmclear(uint64_t pa)
{
    uint8_t failed;
    __asm__ volatile("vmclear %1; setbe %0" : "=qm"(failed) : "m"(pa) : "cc", "memory");
    return vmx_insn_ok(failed);
}
static int vmptrld(uint64_t pa)
{
    uint8_t failed;
    __asm__ volatile("vmptrld %1; setbe %0" : "=qm"(failed) : "m"(pa) : "cc", "memory");
    return vmx_insn_ok(failed);
}
static void vmxoff(void) { __asm__ volatile("vmxoff" ::: "cc", "memory"); }
static void vmw(uint64_t field, uint64_t value)
{
    __asm__ volatile("vmwrite %1, %0" :: "r"(field), "r"(value) : "cc", "memory");
}
static uint64_t vmr(uint64_t field)
{
    uint64_t value = 0;
    __asm__ volatile("vmread %1, %0" : "=r"(value) : "r"(field) : "cc");
    return value;
}
static void invept(uint64_t eptp)
{
    const struct { uint64_t eptp, zero; } d = { eptp, 0 };
    const uint64_t type = caps.invept_single ? 1 : 2;
    __asm__ volatile("invept %0, %1" :: "m"(d), "r"(type) : "cc", "memory");
}

static uint64_t read_cr0_(void) { uint64_t v; __asm__ volatile("mov %%cr0, %0" : "=r"(v)); return v; }
static uint64_t read_cr4_(void) { uint64_t v; __asm__ volatile("mov %%cr4, %0" : "=r"(v)); return v; }
static uint64_t read_cr3_(void) { uint64_t v; __asm__ volatile("mov %%cr3, %0" : "=r"(v)); return v; }
static void write_cr0_(uint64_t v) { __asm__ volatile("mov %0, %%cr0" :: "r"(v) : "memory"); }
static void write_cr4_(uint64_t v) { __asm__ volatile("mov %0, %%cr4" :: "r"(v) : "memory"); }

/* Puts this CPU into VMX operation; returns the previous CR4 in *cr4. Interrupts off. */
static int vmx_on(unsigned cpu, uint64_t *cr4)
{
    if (!cpus[cpu].vmxon_pa) {
        cpus[cpu].vmxon_pa = pmm_alloc();
        if (!cpus[cpu].vmxon_pa) return -1;
        *(uint32_t *)p2v(cpus[cpu].vmxon_pa) = caps.revision;
    }
    write_cr0_(read_cr0_() | CR0_NE);                       /* required in VMX operation; #MF as it should be */
    *cr4 = read_cr4_();
    write_cr4_(*cr4 | CR4_VMXE);
    if (!vmxon(cpus[cpu].vmxon_pa)) { write_cr4_(*cr4); return -1; }
    return 0;
}
static void vmx_off(uint64_t cr4)
{
    vmxoff();
    write_cr4_(cr4);
}

static unsigned this_cpu(void)
{
    const uint32_t cpu = sched_cpu_identity();
    return cpu < SHVM_CPUS ? cpu : 0;
}

static int vmx_init(shvm_t *vm)
{
    vmx_vm_t *s = kzalloc(sizeof *s);
    if (!s) return -1;
    s->vmcs_pa = pmm_alloc();
    s->msrbitmap_pa = pmm_alloc();
    if (!s->vmcs_pa || !s->msrbitmap_pa) goto fail;
    *(uint32_t *)p2v(s->vmcs_pa) = caps.revision;
    uint8_t *map = (uint8_t *)p2v(s->msrbitmap_pa);
    memset(map, 0xff, PAGE_SIZE);                           /* read low, read high, write low, write high: 1 KiB each */
    /* the registers the VMCS and vmx_enter switch */
    const uint32_t direct[] = { 0x174, 0x175, 0x176, MSR_STAR, MSR_LSTAR, MSR_CSTAR, MSR_SFMASK,
                                MSR_FS_BASE, MSR_GS_BASE, MSR_KERNEL_GS_BASE };
    for (unsigned i = 0; i < sizeof direct / sizeof direct[0]; ++i) {
        const unsigned high = direct[i] >= 0xc0000000u ? 1024 : 0, bit = direct[i] & 0x1fff;
        map[high + bit / 8] &= (uint8_t)~(1u << (bit % 8));
        map[2048 + high + bit / 8] &= (uint8_t)~(1u << (bit % 8));
    }
    uint64_t cr4;
    const uint64_t flags = irq_save();
    int ok = !vmx_on(this_cpu(), &cr4);
    if (ok) {
        ok = vmclear(s->vmcs_pa);
        vmx_off(cr4);
    }
    irq_restore(flags);
    if (!ok) goto fail;
    vm->cpu = s;
    return 0;
fail:
    if (s->vmcs_pa) pmm_free(s->vmcs_pa);
    if (s->msrbitmap_pa) pmm_free(s->msrbitmap_pa);
    kfree(s);
    return -1;
}

static void vmx_destroy(shvm_t *vm)
{
    vmx_vm_t *s = vm->cpu;
    for (unsigned i = 0; i < SHVM_CPUS; ++i)
        if (cpus[i].last == vm) cpus[i].last = 0;
    pmm_free(s->vmcs_pa);
    pmm_free(s->msrbitmap_pa);
    kfree(s);
    vm->cpu = 0;
}

static uint64_t eptp_of(const shvm_t *vm)
{
    return vm->nested_root | (3u << 3) | 6u;                /* four levels, write-back tables */
}

/* The VMCB attribute word to VMX access rights, adjusted to what VM entry accepts from unrestricted guests. */
static uint32_t access_rights(unsigned seg, uint32_t attrib)
{
    uint32_t ar = (attrib & 0xff) | ((attrib & 0xf00) << 4);
    if (seg == SHZ_SEG_TR) {
        ar |= 0x80;
        if ((ar & 0xf) == 1 || (ar & 0xf) == 9) ar |= 2;    /* busy, as after LTR */
        return ar;
    }
    if (!(attrib & 0x80)) return ar | 0x10000u;             /* unusable */
    if (seg != SHZ_SEG_LDTR) ar |= 1;                       /* accessed */
    return ar;
}

static void load_guest(shz_vm_state *st)
{
    for (unsigned i = 0; i < SHZ_SEG_COUNT; ++i) {
        uint32_t limit = st->seg[i].limit;
        if (i == SHZ_SEG_GDTR) { vmw(F_GDTR_BASE, st->seg[i].base); vmw(F_GDTR_LIMIT, limit & 0xffff); continue; }
        if (i == SHZ_SEG_IDTR) { vmw(F_IDTR_BASE, st->seg[i].base); vmw(F_IDTR_LIMIT, limit & 0xffff); continue; }
        const unsigned n = vmx_seg[i];
        uint32_t ar = access_rights(i, st->seg[i].attrib);
        if ((limit & 0xfff) != 0xfff) ar &= ~0x8000u;       /* granularity must agree with the limit */
        else if (limit >> 20) ar |= 0x8000u;
        vmw(F_GUEST_SEL + 2 * n, st->seg[i].selector);
        vmw(F_GUEST_BASE + 2 * n, st->seg[i].base);
        vmw(F_GUEST_LIMIT + 2 * n, limit);
        vmw(F_GUEST_AR + 2 * n, ar);
    }
    vmw(F_CR0, st->cr0 | CR0_NE | CR0_ET);
    vmw(F_CR0_SHADOW, st->cr0);
    vmw(F_CR3, st->cr3);
    vmw(F_CR4, st->cr4 | CR4_VMXE);
    vmw(F_CR4_SHADOW, st->cr4);
    vmw(F_DR7, (st->dr7 & 0xffffffffu) | 0x400);
    vmw(F_DEBUGCTL, 0);
    vmw(F_RSP, st->gpr[SHZ_RSP]);
    vmw(F_RIP, st->rip);
    vmw(F_RFLAGS, (st->rflags & 0x3f7fd7ull) | 2);
    vmw(F_GUEST_EFER, st->efer);
    vmw(F_GUEST_PAT, st->pat);
    vmw(F_SYSENTER_CS, st->sysenter_cs & 0xffffffffu);
    vmw(F_SYSENTER_ESP, st->sysenter_esp);
    vmw(F_SYSENTER_EIP, st->sysenter_eip);
    vmw(F_ACTIVITY, 0);
    uint32_t block = 0;                                     /* STI blocking needs IF; otherwise MOV SS blocking */
    if (st->interrupt_shadow & 1) block = (st->rflags & 0x200) ? 1 : 2;
    vmw(F_INTERRUPTIBLE, block);
    vmw(F_PENDING_DEBUG, block && (st->rflags & 0x100) ? 0x4000 : 0);
    vmw(F_LINK, ~0ull);
    vmw(F_TSC_OFFSET, st->tsc_offset);
}

static void save_guest(shz_vm_state *st)
{
    for (unsigned i = 0; i < SHZ_SEG_COUNT; ++i) {
        if (i == SHZ_SEG_GDTR || i == SHZ_SEG_IDTR) {
            st->seg[i].base = vmr(i == SHZ_SEG_GDTR ? F_GDTR_BASE : F_IDTR_BASE);
            st->seg[i].limit = (uint32_t)vmr(i == SHZ_SEG_GDTR ? F_GDTR_LIMIT : F_IDTR_LIMIT);
            continue;
        }
        const unsigned n = vmx_seg[i];
        const uint32_t ar = (uint32_t)vmr(F_GUEST_AR + 2 * n);
        uint32_t attrib = (ar & 0xff) | ((ar & 0xf000) >> 4);
        if (ar & 0x10000u) attrib &= ~0x80u;
        st->seg[i].selector = (uint16_t)vmr(F_GUEST_SEL + 2 * n);
        st->seg[i].base = vmr(F_GUEST_BASE + 2 * n);
        st->seg[i].limit = (uint32_t)vmr(F_GUEST_LIMIT + 2 * n);
        st->seg[i].attrib = (uint16_t)attrib;
    }
    st->cpl = (st->seg[SHZ_SEG_SS].attrib >> 5) & 3;
    st->cr0 = (vmr(F_CR0) & ~CR0_NE) | (vmr(F_CR0_SHADOW) & CR0_NE);
    st->cr3 = vmr(F_CR3);
    st->cr4 = (vmr(F_CR4) & ~CR4_HIDDEN) | (vmr(F_CR4_SHADOW) & CR4_HIDDEN);
    st->dr7 = vmr(F_DR7);
    st->gpr[SHZ_RSP] = vmr(F_RSP);
    st->rip = vmr(F_RIP);
    st->rflags = vmr(F_RFLAGS);
    st->efer = vmr(F_GUEST_EFER);
    st->pat = vmr(F_GUEST_PAT);
    st->sysenter_cs = vmr(F_SYSENTER_CS);
    st->sysenter_esp = vmr(F_SYSENTER_ESP);
    st->sysenter_eip = vmr(F_SYSENTER_EIP);
    st->interrupt_shadow = (vmr(F_INTERRUPTIBLE) & 3) != 0;
}

/* With 32-bit PAE paging the processor takes the four page-directory pointers from the VMCS at entry. */
static void load_pdptes(shvm_t *vm, const shz_vm_state *st)
{
    if (!(st->cr0 & CR0_PG) || !(st->cr4 & CR4_PAE) || (st->efer & EFER_LMA)) return;
    for (unsigned i = 0; i < 4; ++i) {
        const uint64_t *e = shvm_guest_ptr(vm, (st->cr3 & 0xffffffe0ull) + 8 * i);
        vmw(F_PDPTE0 + 2 * i, e ? *e : 0);
    }
}

static void load_controls(const vmx_vm_t *s, const shvm_t *vm, uint32_t proc, uint32_t entry)
{
    vmw(F_PIN, caps.pin);
    vmw(F_PROC, proc);
    vmw(F_PROC2, caps.proc2);
    vmw(F_EXIT, caps.exit);
    vmw(F_ENTRY, entry);
    vmw(F_EXC_BITMAP, (1u << 1) | (1u << 17));              /* #DB and #AC: an exception loop cannot wedge the CPU */
    vmw(F_PF_MASK, 0);
    vmw(F_PF_MATCH, 0);
    vmw(F_CR3_TARGETS, 0);
    vmw(F_EXIT_MSR_STORE, 0);
    vmw(F_EXIT_MSR_LOAD, 0);
    vmw(F_ENTRY_MSR_LOAD, 0);
    vmw(F_MSR_BITMAP, s->msrbitmap_pa);
    vmw(F_EPTP, eptp_of(vm));
    vmw(F_CR0_MASK, CR0_NE);
    vmw(F_CR4_MASK, CR4_HIDDEN);
}

struct __attribute__((packed)) dtr { uint16_t limit; uint64_t base; };

typedef struct {
    uint64_t fs_base, gs_base, kernel_gs, star, lstar, cstar, sfmask, dr6;
    uint16_t ds, es, fs, gs;
    struct dtr gdtr, idtr;
} host_state_t;

/* Writes the host-state fields: where and how a VM exit comes back. */
static void save_host(host_state_t *h)
{
    uint16_t cs, ss, tr;
    __asm__ volatile("mov %%cs, %0" : "=r"(cs));
    __asm__ volatile("mov %%ss, %0" : "=r"(ss));
    __asm__ volatile("mov %%ds, %0" : "=r"(h->ds));
    __asm__ volatile("mov %%es, %0" : "=r"(h->es));
    __asm__ volatile("mov %%fs, %0" : "=r"(h->fs));
    __asm__ volatile("mov %%gs, %0" : "=r"(h->gs));
    __asm__ volatile("str %0" : "=r"(tr));
    __asm__ volatile("sgdt %0" : "=m"(h->gdtr));
    __asm__ volatile("sidt %0" : "=m"(h->idtr));
    const uint64_t *desc = (const uint64_t *)(h->gdtr.base + (tr & ~7));
    const uint64_t tr_base = ((desc[0] >> 16) & 0xffffff) | ((desc[0] >> 32) & 0xff000000u) | (desc[1] << 32);
    h->fs_base = rdmsr(MSR_FS_BASE);
    h->gs_base = rdmsr(MSR_GS_BASE);
    h->kernel_gs = rdmsr(MSR_KERNEL_GS_BASE);
    h->star = rdmsr(MSR_STAR);
    h->lstar = rdmsr(MSR_LSTAR);
    h->cstar = rdmsr(MSR_CSTAR);
    h->sfmask = rdmsr(MSR_SFMASK);
    __asm__ volatile("mov %%dr6, %0" : "=r"(h->dr6));

    vmw(F_HOST_SEL + 0, h->es & 7 ? 0 : h->es);              /* RPL and TI must be clear; restored below */
    vmw(F_HOST_SEL + 2, cs);
    vmw(F_HOST_SEL + 4, ss);
    vmw(F_HOST_SEL + 6, h->ds & 7 ? 0 : h->ds);
    vmw(F_HOST_SEL + 8, h->fs & 7 ? 0 : h->fs);
    vmw(F_HOST_SEL + 10, h->gs & 7 ? 0 : h->gs);
    vmw(F_HOST_SEL + 12, tr);
    vmw(F_HOST_CR0, read_cr0_());
    vmw(F_HOST_CR3, read_cr3_());
    vmw(F_HOST_CR4, read_cr4_());
    vmw(F_HOST_FS_BASE, h->fs_base);
    vmw(F_HOST_GS_BASE, h->gs_base);
    vmw(F_HOST_TR_BASE, tr_base);
    vmw(F_HOST_GDTR_BASE, h->gdtr.base);
    vmw(F_HOST_IDTR_BASE, h->idtr.base);
    vmw(F_HOST_SYSENTER_CS, rdmsr(0x174) & 0xffffffffu);
    vmw(F_HOST_SYSENTER_ESP, rdmsr(0x175));
    vmw(F_HOST_SYSENTER_EIP, rdmsr(0x176));
    vmw(F_HOST_EFER, rdmsr(0xc0000080u));
    vmw(F_HOST_PAT, rdmsr(0x277));
}

static void restore_host(const host_state_t *h)
{
    __asm__ volatile("lgdt %0" :: "m"(h->gdtr));            /* a VM exit leaves both limits at 0xffff */
    __asm__ volatile("lidt %0" :: "m"(h->idtr));
    __asm__ volatile("mov %0, %%ds" :: "r"(h->ds));
    __asm__ volatile("mov %0, %%es" :: "r"(h->es));
    __asm__ volatile("mov %0, %%fs" :: "r"(h->fs));
    __asm__ volatile("mov %0, %%gs" :: "r"(h->gs));         /* clobbers the bases, written next */
    wrmsr(MSR_FS_BASE, h->fs_base);
    wrmsr(MSR_GS_BASE, h->gs_base);
    wrmsr(MSR_KERNEL_GS_BASE, h->kernel_gs);
    wrmsr(MSR_STAR, h->star);
    wrmsr(MSR_LSTAR, h->lstar);
    wrmsr(MSR_CSTAR, h->cstar);
    wrmsr(MSR_SFMASK, h->sfmask);
    __asm__ volatile("mov %0, %%dr6" :: "r"(h->dr6));
}

typedef struct {
    uint32_t reason, intr_info, intr_error, idt_info, idt_error, length, instr_info, instr_error;
    uint64_t qualification, guest_phys;
} exit_t;

/* One entry and exit. Interrupts are taken by the host right after it returns; a host NMI is consumed by the exit and
 * handed to the host's handler here. Returns -1 when the processor would not enter. */
static int vmx_enter(shvm_t *vm, vmx_vm_t *s, shz_vm_run *run, uint32_t proc, uint64_t event, uint8_t *host_fpu,
                     exit_t *x)
{
    shz_vm_state *st = &run->st;
    const uint64_t flags = irq_save();
    const unsigned cpu = this_cpu();
    uint64_t cr4;
    if (vmx_on(cpu, &cr4)) { irq_restore(flags); return -1; }
    memset(x, 0, sizeof *x);
    if (!vmptrld(s->vmcs_pa)) { vmx_off(cr4); irq_restore(flags); return -1; }
    if (cpus[cpu].last != vm || cpus[cpu].last_generation != vm->generation) {
        invept(eptp_of(vm));
        cpus[cpu].last = vm; cpus[cpu].last_generation = vm->generation;
    }
    uint32_t entry = caps.entry;
    if (st->efer & EFER_LMA) entry |= E_IA32E;
    load_controls(s, vm, proc, entry);
    load_guest(st);
    load_pdptes(vm, st);
    if (event) {
        const uint32_t type = (uint32_t)(event >> 8) & 7;
        uint32_t info = (uint32_t)event & 0x80000fffu;
        if (!(st->cr0 & CR0_PE)) info &= ~(1u << 11);       /* real mode delivers no error code */
        vmw(F_ENTRY_INFO, type == 0 || type == 2 || type == 3 ? info : 0);
        vmw(F_ENTRY_ERROR, (uint32_t)(event >> 32) & 0x7fff);
    } else {
        vmw(F_ENTRY_INFO, 0);
    }

    host_state_t host;
    save_host(&host);
    wrmsr(MSR_STAR, st->star);
    wrmsr(MSR_LSTAR, st->lstar);
    wrmsr(MSR_CSTAR, st->cstar);
    wrmsr(MSR_SFMASK, st->sfmask & 0xffffffffu);
    wrmsr(MSR_KERNEL_GS_BASE, st->kernel_gs_base);
    __asm__ volatile("mov %0, %%cr2" :: "r"(st->cr2));
    __asm__ volatile("mov %0, %%dr6" :: "r"((st->dr6 & 0xffffffffu) | 0xffff0ff0u));

    shvm_fpu_swap_in(vm->fpu, host_fpu);
    const int failed = shvm_vmx_launch(st->gpr);
    shvm_fpu_swap_out(vm->fpu, host_fpu);

    if (!failed) {
        __asm__ volatile("mov %%cr2, %0" : "=r"(st->cr2));
        __asm__ volatile("mov %%dr6, %0" : "=r"(st->dr6));
        st->star = rdmsr(MSR_STAR);
        st->lstar = rdmsr(MSR_LSTAR);
        st->cstar = rdmsr(MSR_CSTAR);
        st->sfmask = rdmsr(MSR_SFMASK);
        st->kernel_gs_base = rdmsr(MSR_KERNEL_GS_BASE);
    }
    restore_host(&host);

    if (failed) {
        x->instr_error = (uint32_t)vmr(F_INSTR_ERROR);
    } else {
        x->reason = (uint32_t)vmr(F_REASON);
        x->intr_info = (uint32_t)vmr(F_INTR_INFO);
        x->intr_error = (uint32_t)vmr(F_INTR_ERROR);
        x->idt_info = (uint32_t)vmr(F_IDT_INFO);
        x->idt_error = (uint32_t)vmr(F_IDT_ERROR);
        x->length = (uint32_t)vmr(F_INSTR_LENGTH);
        x->instr_info = (uint32_t)vmr(F_INSTR_INFO);
        x->qualification = vmr(F_QUALIFICATION);
        x->guest_phys = vmr(F_GUEST_PHYS);
        if (!(x->reason & 0x80000000u)) save_guest(st);
    }
    vmclear(s->vmcs_pa);
    vmx_off(cr4);
    if (!failed && (x->reason & 0xffff) == R_EXCEPTION && (x->intr_info & 0x700) == 0x200)
        __asm__ volatile("int $2");
    irq_restore(flags);
    return failed ? -1 : 0;
}

static void fault(shz_vm_state *st, unsigned vector, int error_code)
{
    st->pending_event = vector | (3ull << 8) | (1ull << 31) | (error_code ? 1ull << 11 : 0);
}

/* MOV to/from CR that traps: CR0.NE, the hidden CR4 bits and CR8. */
static int cr_access(shz_vm_state *st, const exit_t *x)
{
    const unsigned cr = x->qualification & 15, type = (x->qualification >> 4) & 3, reg = (x->qualification >> 8) & 15;
    uint64_t value = st->gpr[reg];
    if (!(st->efer & EFER_LMA) || !(st->seg[SHZ_SEG_CS].attrib & 0x200)) value &= 0xffffffffu;
    if (type == 0 && cr == 0) {
        if ((value & CR0_PG) && !(value & CR0_PE)) { fault(st, 13, 1); return 0; }
        st->cr0 = value | CR0_ET;
        if ((value & CR0_PG) && (st->efer & EFER_LME)) st->efer |= EFER_LMA;
        if (!(value & CR0_PG)) st->efer &= ~EFER_LMA;
    } else if (type == 0 && cr == 4) {
        if (value & CR4_HIDDEN) { fault(st, 13, 1); return 0; }
        st->cr4 = value;
    } else if (type == 0 && cr == 8) {
        st->cr8 = value & 15;
    } else if (type == 1 && cr == 8) {
        st->gpr[reg] = st->cr8;
    } else {
        return -1;
    }
    st->rip += x->length;
    st->interrupt_shadow = 0;
    return 0;
}

static void vmx_run(shvm_t *vm, shz_vm_run *run)
{
    vmx_vm_t *s = vm->cpu;
    shz_vm_state *st = &run->st;
    uint8_t host_fpu[512 + 16];
    uint8_t *const host = (uint8_t *)(((uintptr_t)host_fpu + 15) & ~(uintptr_t)15);

    /* the guest's FXSAVE image: reserved MXCSR bits would fault in the kernel */
    __asm__ volatile("fxsave64 (%0)" :: "r"(host) : "memory");
    uint32_t mask = *(uint32_t *)(host + 28);
    if (!mask) mask = 0xffbf;
    memcpy(vm->fpu, st->fpu, 512);
    *(uint32_t *)(vm->fpu + 24) &= mask;

    for (unsigned spins = 0; ; ++spins) {
        uint64_t event = 0;
        uint32_t proc = caps.proc;
        if (st->pending_event & (1ull << 31)) {
            event = st->pending_event;
            st->interrupt_shadow = 0;
        } else if ((run->request & SHZ_VM_REQ_INJECT) && !run->injected && (st->rflags & 0x200) &&
                   !st->interrupt_shadow) {
            event = (run->irq_vector & 0xff) | (1ull << 31);
            run->injected = 1;
        }
        if ((run->request & SHZ_VM_REQ_INJECT) && !run->injected)
            proc |= P_INTR_WINDOW;                              /* tell us when it can be taken */
        st->pending_event = 0;

        exit_t x;
        if (vmx_enter(vm, s, run, proc, event, host, &x)) {
            run->exit_reason = SHZ_VM_EXIT_ERROR;
            run->hw_reason = x.instr_error;
            st->pending_event = event;
            break;
        }
        const uint32_t reason = x.reason & 0xffff;
        if (x.reason & 0x80000000u) {                           /* the processor rejected the guest state */
            run->exit_reason = SHZ_VM_EXIT_ERROR;
            run->hw_reason = x.reason;
            run->hw_info = x.qualification;
            st->pending_event = event;
            break;
        }
        /* an event whose delivery this exit interrupted; a software interrupt simply runs its instruction again */
        const uint32_t idt_type = (x.idt_info >> 8) & 7;
        if ((x.idt_info & 0x80000000u) && (idt_type == 0 || idt_type == 2 || idt_type == 3))
            st->pending_event = (x.idt_info & 0x80000fffu) |
                                ((x.idt_info & (1u << 11)) ? (uint64_t)x.idt_error << 32 : 0);
        int again = 0;
        switch (reason) {
        case R_EXCEPTION: {
            const uint32_t vector = x.intr_info & 0xff, type = (x.intr_info >> 8) & 7;
            if (type == 2) { run->exit_reason = SHZ_VM_EXIT_HOST; break; }     /* host NMI */
            if (vector == 1) {                                  /* #DB: DR6 is not updated by the exit */
                st->dr6 |= x.qualification & 0x600f;
                if (type == 5) st->rip += x.length;             /* INT1 */
                fault(st, 1, 0);
            } else if (vector == 17) {
                fault(st, 17, (st->cr0 & CR0_PE) != 0);
                st->pending_event |= (uint64_t)x.intr_error << 32;
            } else {
                run->exit_reason = SHZ_VM_EXIT_ERROR;
                run->hw_reason = reason;
                run->hw_info = x.intr_info;
                break;
            }
            again = 1;
            break;
        }
        case R_EXTINT: case R_INIT:
            run->exit_reason = SHZ_VM_EXIT_HOST;
            break;
        case R_WINDOW:
            if (run->request & SHZ_VM_REQ_INJECT) { again = 1; break; }
            run->exit_reason = SHZ_VM_EXIT_WINDOW;
            break;
        case R_CPUID: shvm_emulate_cpuid(st, x.length); st->interrupt_shadow = 0; again = 1; break;
        case R_RDMSR: case R_WRMSR:
            shvm_emulate_msr(st, reason == R_WRMSR, x.length);
            st->interrupt_shadow = 0;
            again = 1;
            break;
        case R_CR:
            if (cr_access(st, &x)) { run->exit_reason = SHZ_VM_EXIT_ERROR; run->hw_reason = reason;
                                     run->hw_info = x.qualification; break; }
            again = 1;
            break;
        case R_HLT:
            st->rip += x.length;
            st->interrupt_shadow = 0;
            run->exit_reason = SHZ_VM_EXIT_HLT;
            break;
        case R_IO: {
            const uint64_t q = x.qualification;
            run->exit_reason = SHZ_VM_EXIT_IO;
            run->io_port = (uint32_t)(q >> 16) & 0xffff;
            run->io_size = (uint32_t)(q & 7) + 1;
            run->io_flags = ((q & 8) ? SHZ_VM_IO_IN : 0) | ((q & 16) ? SHZ_VM_IO_STRING : 0) |
                            ((q & 32) ? SHZ_VM_IO_REP : 0);
            /* address size and segment of string instructions (VMX_BASIC bit 54, checked by the probe) */
            const unsigned asize = (x.instr_info >> 7) & 7;
            run->io_addr_size = asize == 0 ? 2 : asize == 1 ? 4 : 8;
            run->io_seg = (q & 16) && !(q & 8) ? (x.instr_info >> 15) & 7 : SHZ_SEG_COUNT;
            run->next_rip = st->rip + x.length;
            st->interrupt_shadow = 0;
            break;
        }
        case R_EPT_VIOLATION:
            run->exit_reason = SHZ_VM_EXIT_MEMORY;
            run->fault_gpa = x.guest_phys;
            run->hw_info = x.qualification;
            break;
        case R_TRIPLE: run->exit_reason = SHZ_VM_EXIT_SHUTDOWN; break;
        case R_INVD: case R_WBINVD: st->rip += x.length; again = 1; break;   /* not the guest's to do */
        case R_GETSEC: case R_RDPMC: case R_MWAIT: case R_MONITOR: case R_XSETBV: case R_INVEPT: case R_INVVPID:
            fault(st, 6, 0);                                    /* hidden instructions raise #UD */
            again = 1;
            break;
        default:
            if (reason >= R_VMCALL && reason <= R_VMXON) {      /* VMX instructions are hidden too */
                fault(st, 6, 0);
                again = 1;
                break;
            }
            run->exit_reason = SHZ_VM_EXIT_ERROR;               /* includes task switches (reason 9) */
            run->hw_reason = reason;
            run->hw_info = x.qualification;
            break;
        }
        if (!again) break;
        if (spins > 4096) { run->exit_reason = SHZ_VM_EXIT_HOST; break; }
    }
    memcpy(st->fpu, vm->fpu, 512);
}

static const shvm_backend_t vmx_backend = {
    .backend = SHZ_VM_BACKEND_VMX,
    .init = vmx_init, .destroy = vmx_destroy, .run = vmx_run,
    .leaf_bits = 0x77, .table_bits = 7,         /* read, write, execute; leaves write-back, guest PAT ignored */
};

/* The control bits wanted on top of the ones the processor requires; 0 when a wanted bit cannot be set. */
static int controls(uint32_t msr, uint32_t wanted, uint32_t must_be_clear, uint32_t *out)
{
    const uint64_t cap = rdmsr(msr);
    const uint32_t allowed0 = (uint32_t)cap, allowed1 = (uint32_t)(cap >> 32);
    *out = (wanted | allowed0) & allowed1;
    return (*out & wanted) == wanted && !(allowed0 & must_be_clear);
}

const shvm_backend_t *shvm_vmx_probe(uint32_t *reason)
{
    uint32_t r[4];
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(1u), "c"(0));
    if (!(r[2] & (1u << 5))) return 0;
    uint64_t feature = rdmsr(MSR_FEATURE_CONTROL);
    if (!(feature & 1)) {                                   /* firmware left it open: enable VMXON outside SMX */
        wrmsr(MSR_FEATURE_CONTROL, feature | 5);
        feature = rdmsr(MSR_FEATURE_CONTROL);
    }
    if (!(feature & 4)) { *reason = SHZ_VM_FIRMWARE_DISABLED; return 0; }

    const uint64_t basic = rdmsr(MSR_VMX_BASIC);
    caps.revision = (uint32_t)basic & 0x7fffffffu;
    *reason = SHZ_VM_NO_NESTED_PAGING;
    if (!(basic & (1ull << 55)) || !(basic & (1ull << 54))) return 0;   /* true controls, INS/OUTS information */
    uint32_t allowed;
    if (!controls(MSR_VMX_TRUE_PIN, PIN_EXTINT | PIN_NMI, 0, &caps.pin) ||
        !controls(MSR_VMX_TRUE_PIN + 1, P_WANTED, P_CR3_LOAD | P_CR3_STORE | P_IO_BITMAPS, &caps.proc) ||
        !controls(MSR_VMX_TRUE_PIN + 1, P_INTR_WINDOW, 0, &allowed) ||
        !controls(MSR_VMX_PROCBASED2, S_WANTED, 0, &caps.proc2) ||
        !controls(MSR_VMX_TRUE_PIN + 2, X_WANTED, 0, &caps.exit) ||
        !controls(MSR_VMX_TRUE_PIN + 3, E_WANTED, 0, &caps.entry) ||
        !controls(MSR_VMX_TRUE_PIN + 3, E_IA32E, 0, &allowed)) return 0;
    if ((rdmsr(MSR_VMX_PROCBASED2) >> 32) & S_WBINVD) caps.proc2 |= S_WBINVD;
    const uint64_t ept = rdmsr(MSR_VMX_EPT_VPID);
    /* four-level walk, write-back tables, INVEPT with a single-context or all-context type */
    if (!(ept & (1ull << 6)) || !(ept & (1ull << 14)) || !(ept & (1ull << 20)) || !(ept & (3ull << 25))) return 0;
    caps.invept_single = (ept >> 25) & 1;

    const uint64_t flags = irq_save();
    uint64_t cr4;
    const int on = !vmx_on(this_cpu(), &cr4);
    if (on) vmx_off(cr4);
    irq_restore(flags);
    if (!on) { *reason = SHZ_VM_INIT_FAILED; return 0; }
    return &vmx_backend;
}
