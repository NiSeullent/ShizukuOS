/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuVM on AMD-V (SVM with nested paging). Register and VMCB layouts follow the AMD64 Architecture Programmer's
 * Manual volume 2, chapter 15 and appendix B. */
#include "shvm.h"

#define MSR_EFER        0xc0000080u
#define EFER_SVME       (1ull << 12)
#define MSR_VM_CR       0xc0010114u
#define MSR_VM_HSAVE_PA 0xc0010117u

/* VMCB control area */
#define C_INTERCEPT_EXC   0x008
#define C_INTERCEPT_MISC1 0x00c
#define C_INTERCEPT_MISC2 0x010
#define C_IOPM            0x040
#define C_TSC_OFFSET      0x050
#define C_MSRPM           0x048
#define C_ASID            0x058
#define C_TLB             0x05c
#define C_VINTR           0x060
#define C_INT_SHADOW      0x068
#define C_EXITCODE        0x070
#define C_EXITINFO1       0x078
#define C_EXITINFO2       0x080
#define C_EXITINTINFO     0x088
#define C_NP_ENABLE       0x090
#define C_EVENTINJ        0x0a8
#define C_NCR3            0x0b0
#define C_NRIP            0x0c8
/* VMCB state save area */
#define S_ES     0x400                  /* then CS SS DS FS GS, GDTR, LDTR, IDTR, TR: 16 bytes each */
#define S_CPL    0x4cb
#define S_EFER   0x4d0
#define S_CR4    0x548
#define S_CR3    0x550
#define S_CR0    0x558
#define S_DR7    0x560
#define S_DR6    0x568
#define S_RFLAGS 0x570
#define S_RIP    0x578
#define S_RSP    0x5d8
#define S_RAX    0x5f8
#define S_STAR   0x600
#define S_LSTAR  0x608
#define S_CSTAR  0x610
#define S_SFMASK 0x618
#define S_KGSBASE 0x620
#define S_SYSENTER_CS 0x628
#define S_SYSENTER_ESP 0x630
#define S_SYSENTER_EIP 0x638
#define S_CR2    0x640
#define S_GPAT   0x668

#define I_INTR (1u << 0)
#define I_NMI (1u << 1)
#define I_VINTR (1u << 4)
#define I_RDPMC (1u << 15)
#define I_CPUID (1u << 18)
#define I_INVD (1u << 22)
#define I_HLT (1u << 24)
#define I_INVLPGA (1u << 26)
#define I_IOIO (1u << 27)
#define I_MSR (1u << 28)
#define I_SHUTDOWN (1u << 31)
/* MISC2: VMRUN VMMCALL VMLOAD VMSAVE STGI CLGI SKINIT RDTSCP ICEBP WBINVD MONITOR MWAIT MWAIT-armed XSETBV */
#define I2_ALL 0x3fffu

static const uint32_t seg_off[SHZ_SEG_COUNT] = {
    [SHZ_SEG_ES] = 0x400, [SHZ_SEG_CS] = 0x410, [SHZ_SEG_SS] = 0x420, [SHZ_SEG_DS] = 0x430,
    [SHZ_SEG_FS] = 0x440, [SHZ_SEG_GS] = 0x450, [SHZ_SEG_GDTR] = 0x460, [SHZ_SEG_LDTR] = 0x470,
    [SHZ_SEG_IDTR] = 0x480, [SHZ_SEG_TR] = 0x490,
};

typedef struct {
    uint64_t vmcb_pa, iopm_pa, msrpm_pa;
    uint8_t *vmcb;
    uint32_t seen_generation, cpu;
    int window;                                 /* waiting for the guest to accept an interrupt */
} svm_vm_t;

static struct {
    uint64_t hsave_pa, host_vmcb_pa;
    const shvm_t *last;                         /* whose translations the TLB holds for ASID 1 */
    uint32_t last_generation;
} cpus[SHVM_CPUS];

static inline uint32_t r32(const uint8_t *v, unsigned o) { return *(const uint32_t *)(v + o); }
static inline uint64_t r64(const uint8_t *v, unsigned o) { return *(const uint64_t *)(v + o); }
static inline void w32(uint8_t *v, unsigned o, uint32_t x) { *(uint32_t *)(v + o) = x; }
static inline void w64(uint8_t *v, unsigned o, uint64_t x) { *(uint64_t *)(v + o) = x; }

static void msr_pass(uint8_t *map, uint32_t msr)
{
    unsigned base = msr < 0x2000 ? 0 : 0x800;               /* 0xc0000000 range starts 2 KiB in */
    const unsigned bit = (msr & 0x1fff) * 2;
    map[base + bit / 8] &= (uint8_t)~(3u << (bit % 8));
}

static int svm_init(shvm_t *vm)
{
    svm_vm_t *s = kzalloc(sizeof *s);
    if (!s) return -1;
    s->vmcb_pa = pmm_alloc();
    s->iopm_pa = pmm_alloc_contig(3);
    s->msrpm_pa = pmm_alloc_contig(2);
    if (!s->vmcb_pa || !s->iopm_pa || !s->msrpm_pa) {
        if (s->vmcb_pa) pmm_free(s->vmcb_pa);
        if (s->iopm_pa) pmm_free_contig(s->iopm_pa, 3);
        if (s->msrpm_pa) pmm_free_contig(s->msrpm_pa, 2);
        kfree(s);
        return -1;
    }
    s->vmcb = (uint8_t *)p2v(s->vmcb_pa);
    memset((void *)p2v(s->iopm_pa), 0xff, 3 * PAGE_SIZE);      /* every port is emulated */
    uint8_t *msrpm = (uint8_t *)p2v(s->msrpm_pa);
    memset(msrpm, 0xff, 2 * PAGE_SIZE);
    /* the registers VMLOAD/VMSAVE and the VMCB switch for us */
    const uint32_t direct[] = { 0x174, 0x175, 0x176, 0xc0000081, 0xc0000082, 0xc0000083, 0xc0000084,
                                0xc0000100, 0xc0000101, 0xc0000102 };
    for (unsigned i = 0; i < sizeof direct / sizeof direct[0]; ++i) msr_pass(msrpm, direct[i]);
    uint8_t *v = s->vmcb;
    w32(v, C_INTERCEPT_EXC, (1u << 1) | (1u << 17));           /* #DB and #AC: an exception loop cannot wedge the CPU */
    w32(v, C_INTERCEPT_MISC2, I2_ALL);
    w64(v, C_IOPM, s->iopm_pa);
    w64(v, C_MSRPM, s->msrpm_pa);
    w32(v, C_ASID, 1);
    w64(v, C_NP_ENABLE, 1);
    w64(v, C_NCR3, vm->nested_root);
    s->cpu = UINT32_MAX;
    vm->cpu = s;
    return 0;
}

static void svm_destroy(shvm_t *vm)
{
    svm_vm_t *s = vm->cpu;
    for (unsigned i = 0; i < SHVM_CPUS; ++i)
        if (cpus[i].last == vm) cpus[i].last = 0;
    pmm_free(s->vmcb_pa);
    pmm_free_contig(s->iopm_pa, 3);
    pmm_free_contig(s->msrpm_pa, 2);
    kfree(s);
    vm->cpu = 0;
}

static void load_state(uint8_t *v, const shz_vm_state *st)
{
    for (unsigned i = 0; i < SHZ_SEG_COUNT; ++i) {
        const unsigned o = seg_off[i];
        *(uint16_t *)(v + o) = st->seg[i].selector;
        *(uint16_t *)(v + o + 2) = st->seg[i].attrib & 0xfff;
        w32(v, o + 4, st->seg[i].limit);
        w64(v, o + 8, st->seg[i].base);
    }
    v[S_CPL] = (uint8_t)(st->cpl & 3);
    w64(v, S_EFER, st->efer | EFER_SVME);
    w64(v, S_CR0, st->cr0); w64(v, S_CR2, st->cr2); w64(v, S_CR3, st->cr3); w64(v, S_CR4, st->cr4);
    w64(v, S_DR6, st->dr6); w64(v, S_DR7, st->dr7);
    w64(v, S_RFLAGS, st->rflags); w64(v, S_RIP, st->rip);
    w64(v, S_RSP, st->gpr[SHZ_RSP]); w64(v, S_RAX, st->gpr[SHZ_RAX]);
    w64(v, S_STAR, st->star); w64(v, S_LSTAR, st->lstar); w64(v, S_CSTAR, st->cstar); w64(v, S_SFMASK, st->sfmask);
    w64(v, S_KGSBASE, st->kernel_gs_base);
    w64(v, S_SYSENTER_CS, st->sysenter_cs); w64(v, S_SYSENTER_ESP, st->sysenter_esp);
    w64(v, S_SYSENTER_EIP, st->sysenter_eip);
    w64(v, S_GPAT, st->pat);
    w32(v, C_INT_SHADOW, st->interrupt_shadow & 1);
    w64(v, C_TSC_OFFSET, st->tsc_offset);
}

static void save_state(const uint8_t *v, shz_vm_state *st)
{
    for (unsigned i = 0; i < SHZ_SEG_COUNT; ++i) {
        const unsigned o = seg_off[i];
        st->seg[i].selector = *(const uint16_t *)(v + o);
        st->seg[i].attrib = *(const uint16_t *)(v + o + 2);
        st->seg[i].limit = r32(v, o + 4);
        st->seg[i].base = r64(v, o + 8);
    }
    st->cpl = v[S_CPL];
    st->efer = r64(v, S_EFER) & ~EFER_SVME;
    st->cr0 = r64(v, S_CR0); st->cr2 = r64(v, S_CR2); st->cr3 = r64(v, S_CR3); st->cr4 = r64(v, S_CR4);
    st->dr6 = r64(v, S_DR6); st->dr7 = r64(v, S_DR7);
    st->rflags = r64(v, S_RFLAGS); st->rip = r64(v, S_RIP);
    st->gpr[SHZ_RSP] = r64(v, S_RSP); st->gpr[SHZ_RAX] = r64(v, S_RAX);
    st->star = r64(v, S_STAR); st->lstar = r64(v, S_LSTAR); st->cstar = r64(v, S_CSTAR); st->sfmask = r64(v, S_SFMASK);
    st->kernel_gs_base = r64(v, S_KGSBASE);
    st->sysenter_cs = r64(v, S_SYSENTER_CS); st->sysenter_esp = r64(v, S_SYSENTER_ESP);
    st->sysenter_eip = r64(v, S_SYSENTER_EIP);
    st->pat = r64(v, S_GPAT);
    st->interrupt_shadow = r32(v, C_INT_SHADOW) & 1;
}

/* One entry and exit. Interrupts are taken by the host right after it returns. */
static int svm_enter(shvm_t *vm, svm_vm_t *s, uint64_t *gpr, uint8_t *host_fpu)
{
    const uint64_t flags = irq_save();
    uint32_t cpu = sched_cpu_identity();
    if (cpu >= SHVM_CPUS) cpu = 0;
    if (!cpus[cpu].hsave_pa) {
        cpus[cpu].hsave_pa = pmm_alloc();
        cpus[cpu].host_vmcb_pa = pmm_alloc();
        if (!cpus[cpu].hsave_pa || !cpus[cpu].host_vmcb_pa) {
            if (cpus[cpu].hsave_pa) pmm_free(cpus[cpu].hsave_pa);
            cpus[cpu].hsave_pa = 0;
            irq_restore(flags);
            return -1;
        }
    }
    wrmsr(MSR_EFER, rdmsr(MSR_EFER) | EFER_SVME);
    wrmsr(MSR_VM_HSAVE_PA, cpus[cpu].hsave_pa);
    const int flush = cpus[cpu].last != vm || cpus[cpu].last_generation != vm->generation || s->cpu != cpu;
    s->vmcb[C_TLB] = flush ? 1 : 0;
    cpus[cpu].last = vm; cpus[cpu].last_generation = vm->generation; s->cpu = cpu;

    __asm__ volatile("clgi" ::: "memory");
    __asm__ volatile("sti" ::: "memory");       /* held back by GIF; lets a host interrupt end the guest */
    shvm_fpu_swap_in(vm->fpu, host_fpu);
    shvm_svm_launch(s->vmcb_pa, gpr, cpus[cpu].host_vmcb_pa);
    shvm_fpu_swap_out(vm->fpu, host_fpu);
    __asm__ volatile("cli" ::: "memory");
    __asm__ volatile("stgi" ::: "memory");
    irq_restore(flags);
    return 0;
}

static void svm_run(shvm_t *vm, shz_vm_run *run)
{
    svm_vm_t *s = vm->cpu;
    shz_vm_state *st = &run->st;
    uint8_t *v = s->vmcb;
    uint8_t host_fpu[512 + 16];
    uint8_t *const host = (uint8_t *)(((uintptr_t)host_fpu + 15) & ~(uintptr_t)15);

    /* the guest's FXSAVE image: reserved MXCSR bits would fault in the kernel */
    __asm__ volatile("fxsave64 (%0)" :: "r"(host) : "memory");
    uint32_t mask = *(uint32_t *)(host + 28);
    if (!mask) mask = 0xffbf;
    memcpy(vm->fpu, st->fpu, 512);
    *(uint32_t *)(vm->fpu + 24) &= mask;

    load_state(v, st);
    s->window = 0;
    for (unsigned spins = 0; ; ++spins) {
        uint64_t event = 0;
        uint32_t misc1 = I_INTR | I_NMI | I_RDPMC | I_CPUID | I_INVD | I_HLT | I_INVLPGA | I_IOIO | I_MSR | I_SHUTDOWN;
        uint32_t vintr = 1u << 24;                             /* V_INTR_MASKING: host interrupts ignore guest IF */
        if (st->pending_event & (1ull << 31)) {
            event = st->pending_event;
        } else if ((run->request & SHZ_VM_REQ_INJECT) && !run->injected && (st->rflags & 0x200) &&
                   !st->interrupt_shadow) {
            event = (run->irq_vector & 0xff) | (1ull << 31);
            run->injected = 1;
        }
        if ((run->request & SHZ_VM_REQ_INJECT) && !run->injected) {
            misc1 |= I_VINTR;                                   /* tell us when it can be taken */
            vintr |= (1u << 8) | (1u << 20);                    /* V_IRQ, ignore TPR */
        }
        st->pending_event = 0;
        w64(v, C_EVENTINJ, event);
        w32(v, C_INTERCEPT_MISC1, misc1);
        w32(v, C_VINTR, vintr | (uint32_t)(st->cr8 & 0xf));
        w32(v, C_VINTR + 4, 0);

        uint64_t gpr[16];
        memcpy(gpr, st->gpr, sizeof gpr);
        w64(v, S_RAX, st->gpr[SHZ_RAX]);
        if (svm_enter(vm, s, gpr, host)) { run->exit_reason = SHZ_VM_EXIT_ERROR; break; }
        memcpy(st->gpr, gpr, sizeof gpr);

        const uint64_t code = r64(v, C_EXITCODE), info1 = r64(v, C_EXITINFO1), info2 = r64(v, C_EXITINFO2);
        const uint64_t exitint = r64(v, C_EXITINTINFO);
        if ((int64_t)code < 0) {                                /* the processor rejected the guest state */
            run->exit_reason = SHZ_VM_EXIT_ERROR;
            run->hw_reason = (uint32_t)code;
            break;
        }
        save_state(v, st);
        st->cr8 = r32(v, C_VINTR) & 0xf;
        st->pending_event = (exitint & (1ull << 31)) ? exitint : 0;
        const uint64_t nrip = r64(v, C_NRIP);
#define NEXT(len) (nrip > st->rip && nrip - st->rip < 16 ? (unsigned)(nrip - st->rip) : (len))
        int again = 0;
        switch (code) {
        case 0x041: case 0x051:                                 /* #DB, #AC: give it back to the guest */
            st->pending_event = (code - 0x40) | (3ull << 8) | (1ull << 31) |
                                (code == 0x051 ? (1ull << 11) | (info1 << 32) : 0);
            again = 1;
            break;
        case 0x060: case 0x061:                                 /* host interrupt or NMI */
            run->exit_reason = SHZ_VM_EXIT_HOST;
            break;
        case 0x064:                                             /* interrupt window */
            st->interrupt_shadow = 0;
            if (run->request & SHZ_VM_REQ_INJECT) { again = 1; break; }
            run->exit_reason = SHZ_VM_EXIT_WINDOW;
            break;
        case 0x072: shvm_emulate_cpuid(st, NEXT(2)); st->interrupt_shadow = 0; again = 1; break;
        case 0x07c: shvm_emulate_msr(st, (info1 & 1) != 0, NEXT(2)); st->interrupt_shadow = 0; again = 1; break;
        case 0x078:                                             /* HLT */
            st->rip += NEXT(1);
            st->interrupt_shadow = 0;
            run->exit_reason = SHZ_VM_EXIT_HLT;
            break;
        case 0x07b: {                                           /* IOIO */
            run->exit_reason = SHZ_VM_EXIT_IO;
            run->io_port = (uint32_t)(info1 >> 16) & 0xffff;
            run->io_size = (info1 & 0x10) ? 1 : (info1 & 0x20) ? 2 : 4;
            run->io_flags = ((info1 & 1) ? SHZ_VM_IO_IN : 0) | ((info1 & 4) ? SHZ_VM_IO_STRING : 0) |
                            ((info1 & 8) ? SHZ_VM_IO_REP : 0);
            run->io_addr_size = (info1 & 0x80) ? 2 : (info1 & 0x100) ? 4 : 8;
            /* bits 12:10 name the segment only with decode assists; without them the owner decodes the instruction */
            uint32_t r[4];
            __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(0x8000000au), "c"(0));
            run->io_seg = (r[3] & (1u << 7)) ? (uint32_t)(info1 >> 10) & 7 : SHZ_SEG_COUNT;
            run->next_rip = info2;
            st->interrupt_shadow = 0;
            break;
        }
        case 0x400:                                             /* nested page fault */
            run->exit_reason = SHZ_VM_EXIT_MEMORY;
            run->fault_gpa = info2;
            run->hw_info = info1;
            break;
        case 0x07f: run->exit_reason = SHZ_VM_EXIT_SHUTDOWN; break;
        case 0x089: st->rip += NEXT(2); again = 1; break;        /* WBINVD: not the guest's to do */
        case 0x076: st->rip += NEXT(2); again = 1; break;        /* INVD likewise */
        case 0x06f: case 0x07a: case 0x080: case 0x081: case 0x082: case 0x083: case 0x084: case 0x085:
        case 0x086: case 0x087: case 0x088: case 0x08a: case 0x08b: case 0x08c: case 0x08d:
            st->pending_event = 6 | (3ull << 8) | (1ull << 31);  /* hidden instructions raise #UD */
            again = 1;
            break;
        default:
            run->exit_reason = SHZ_VM_EXIT_ERROR;
            run->hw_reason = (uint32_t)code;
            run->hw_info = info1;
            break;
        }
#undef NEXT
        if (!again) break;
        if (spins > 4096) { run->exit_reason = SHZ_VM_EXIT_HOST; break; }
        load_state(v, st);
    }
    memcpy(st->fpu, vm->fpu, 512);
}

static const shvm_backend_t svm_backend = {
    .backend = SHZ_VM_BACKEND_SVM,
    .init = svm_init, .destroy = svm_destroy, .run = svm_run,
    .leaf_bits = 7, .table_bits = 7,            /* present, writable, user: nested walks are user accesses */
};

const shvm_backend_t *shvm_svm_probe(uint32_t *reason)
{
    uint32_t r[4];
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(0x80000000u), "c"(0));
    if (r[0] < 0x8000000au) return 0;
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(0x80000001u), "c"(0));
    if (!(r[2] & (1u << 2))) return 0;
    if (rdmsr(MSR_VM_CR) & (1u << 4)) { *reason = SHZ_VM_FIRMWARE_DISABLED; return 0; }   /* SVMDIS */
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(0x8000000au), "c"(0));
    if (!(r[3] & 1)) { *reason = SHZ_VM_NO_NESTED_PAGING; return 0; }
    return &svm_backend;
}
