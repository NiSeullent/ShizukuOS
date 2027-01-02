/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuVM, kernel part: machine objects, guest memory behind nested page tables, the four system calls
 * (abi/shz_vm.h) and the few guest instructions that must be answered in ring 0.
 *
 * Containment: a machine belongs to the process that created it. Its memory is mapped into that process as a VK_VMGUEST
 * range that VirtualFree and VirtualProtect cannot touch, so a page is returned to the allocator only after it has left
 * both the nested tables and the process. The guest sees nothing but the pages mapped here; every port access and every
 * address without memory goes back to the owner as data. */
#include "shvm.h"
#include "tlb.h"

static const shvm_backend_t *backend;
static uint32_t backend_reason = SHZ_VM_NO_CPU_SUPPORT;
static int probed;
static kmutex_t list_lock;
static shvm_t *machines;
static int nested_paging_works(const shvm_backend_t *b);

static void cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(sub));
}

static void probe(void)
{
    uint32_t reason = SHZ_VM_NO_CPU_SUPPORT, r[4];
    mutex_lock(&list_lock);
    if (!probed) {
        backend = shvm_svm_probe(&reason);
        if (!backend && reason == SHZ_VM_NO_CPU_SUPPORT)
            backend = shvm_vmx_probe(&reason);
        if (backend && !nested_paging_works(backend)) {
            backend = 0;
            reason = SHZ_VM_NESTED_BROKEN;
        }
        backend_reason = backend ? SHZ_VM_OK : reason;
        probed = 1;
        cpuid(1, 0, r);
        kprintf("K64 shvm: backend %u reason %u nested %u\n", backend ? backend->backend : 0, backend_reason, r[2] >> 31);
    }
    mutex_unlock(&list_lock);
}

/* ---------------------------------------------------------------- nested page tables */
static uint64_t *nested_entry(shvm_t *vm, uint64_t gpa, int make)
{
    uint64_t table = vm->nested_root;
    for (int level = 3; level > 0; --level) {
        uint64_t *e = (uint64_t *)p2v(table) + ((gpa >> (12 + 9 * level)) & 511);
        if (!*e) {
            if (!make) return 0;
            const uint64_t page = pmm_alloc();
            if (!page) return 0;
            *e = page | backend->table_bits;
        }
        table = *e & 0x000ffffffffff000ull;
    }
    return (uint64_t *)p2v(table) + ((gpa >> 12) & 511);
}

const void *shvm_guest_ptr(shvm_t *vm, uint64_t gpa)
{
    const uint64_t *e = gpa < SHVM_MAX_GPA ? nested_entry(vm, gpa, 0) : 0;
    return e && *e ? (const uint8_t *)p2v(*e & 0x000ffffffffff000ull) + (gpa & (PAGE_SIZE - 1)) : 0;
}

static void nested_free(uint64_t table, int level)
{
    uint64_t *t = (uint64_t *)p2v(table);
    for (unsigned i = 0; i < 512; ++i) {
        if (!t[i]) continue;
        if (level > 0) nested_free(t[i] & 0x000ffffffffff000ull, level - 1);
        else pmm_free(t[i] & 0x000ffffffffff000ull);
    }
    pmm_free(table);
}

/* ---------------------------------------------------------------- does this machine's nested paging hold? */
#define PROBE_HOST  0x5au
#define PROBE_GUEST 0xa5u

/* The isolation of every guest rests on the nested tables being walked, including for a guest that has paging off (the
 * state every PC starts in). Some emulators skip them there (QEMU's TCG before 9.2), so the guest would read and write
 * host memory. Ask the processor before offering virtual machines: guest-physical page H is backed by another page G,
 * and both hold "mov al, <marker>; hlt". Only G's marker proves the walk; neither outcome writes anything. */
static int nested_paging_works(const shvm_backend_t *b)
{
    int works = 0;
    const uint64_t h = pmm_alloc(), g = pmm_alloc();
    shvm_t *vm = kmalloc_large(sizeof *vm);
    shz_vm_run *run = kmalloc(sizeof *run);
    if (!h || h >= SHVM_MAX_GPA || !g || !vm || !run) goto done;
    const uint8_t host_code[3] = { 0xb0, PROBE_HOST, 0xf4 }, guest_code[3] = { 0xb0, PROBE_GUEST, 0xf4 };
    memcpy((void *)p2v(h), host_code, sizeof host_code);
    memcpy((void *)p2v(g), guest_code, sizeof guest_code);
    mutex_init(&vm->lock);
    vm->nested_root = pmm_alloc();
    if (!vm->nested_root) goto done;
    uint64_t *e = nested_entry(vm, h, 1);
    if (e) *e = g | b->leaf_bits;
    if (e && !b->init(vm)) {
        memset(run, 0, sizeof *run);
        shz_vm_state *st = &run->st;
        st->cr0 = 0x11;                                     /* protected mode, paging off */
        st->rflags = 2;
        st->rip = h;
        st->pat = 0x0007040600070406ull;
        for (unsigned i = 0; i < SHZ_SEG_COUNT; ++i) {
            st->seg[i].selector = 0x10;
            st->seg[i].attrib = 0xc93;                      /* flat 32-bit data */
            st->seg[i].limit = 0xffffffffu;
        }
        st->seg[SHZ_SEG_CS].selector = 8;
        st->seg[SHZ_SEG_CS].attrib = 0xc9b;                 /* flat 32-bit code */
        st->seg[SHZ_SEG_TR].attrib = 0x8b; st->seg[SHZ_SEG_TR].limit = 0x67;
        st->seg[SHZ_SEG_LDTR].attrib = 0; st->seg[SHZ_SEG_LDTR].limit = 0;
        st->seg[SHZ_SEG_GDTR].limit = st->seg[SHZ_SEG_IDTR].limit = 0;
        *(uint16_t *)(st->fpu + 0) = 0x37f;
        *(uint32_t *)(st->fpu + 24) = 0x1f80;
        for (unsigned tries = 0; tries < 1000; ++tries) {
            b->run(vm, run);
            if (run->exit_reason != SHZ_VM_EXIT_HOST) break;
        }
        works = run->exit_reason == SHZ_VM_EXIT_HLT && (st->gpr[SHZ_RAX] & 0xff) == PROBE_GUEST;
        if (!works)
            kprintf("K64 shvm: nested paging check failed (exit %u hw %x al %x)\n", run->exit_reason, run->hw_reason,
                    (unsigned)(st->gpr[SHZ_RAX] & 0xff));
        b->destroy(vm);
    }
    if (e) *e = 0;                                          /* G is freed below, not with the tables */
    nested_free(vm->nested_root, 3);
done:
    if (run) kfree(run);
    if (vm) kfree_large(vm);
    if (g) pmm_free(g);
    if (h) pmm_free(h);
    return works;
}

/* ---------------------------------------------------------------- the owner's view of guest memory */
static void unmap_owner(shvm_t *vm, int remove_ranges)
{
    process_t *p = vm->owner;
    if (!p) return;
    for (unsigned i = 0; i < SHVM_REGIONS; ++i) {
        const uint64_t base = vm->region[i].uva, bytes = vm->region[i].bytes;
        if (!base) continue;
        for (uint64_t off = 0; off < bytes; off += PAGE_SIZE)
            vm_unmap(p->pml4, base + off, 0);
        tlb_shootdown(base, bytes / PAGE_SIZE);
        if (remove_ranges) vad_remove_kind(p, base, VK_VMGUEST);
        vm->region[i].uva = 0;
    }
    vm->owner = 0;
}

/* proc.c: the process is dying; its view goes before the address space is freed (which would free the pages). */
void shvm_process_teardown(process_t *p)
{
    mutex_lock(&list_lock);
    for (shvm_t *vm = machines; vm; vm = vm->next)
        if (vm->owner == p) unmap_owner(vm, 0);
    mutex_unlock(&list_lock);
}

/* ipc_core.c: the last handle and the last running call are gone. */
void shvm_object_free(kobject_t *o)
{
    shvm_t *vm = o->u.vm.v;
    if (!vm) return;
    mutex_lock(&list_lock);
    for (shvm_t **pp = &machines; *pp; pp = &(*pp)->next)
        if (*pp == vm) { *pp = vm->next; break; }
    unmap_owner(vm, 1);
    mutex_unlock(&list_lock);
    backend->destroy(vm);
    nested_free(vm->nested_root, 3);
    kfree_large(vm);
    o->u.vm.v = 0;
}

/* A device moved its memory (a PCI BAR was reprogrammed): the same pages appear at a new guest address. */
static int32_t move_memory(shvm_t *vm, uint64_t gpa, uint64_t uva)
{
    unsigned slot;
    for (slot = 0; slot < SHVM_REGIONS && vm->region[slot].uva != uva; ++slot) { }
    if (slot == SHVM_REGIONS) return STATUS_INVALID_PARAMETER;
    const uint64_t old = vm->region[slot].gpa, bytes = vm->region[slot].bytes;
    if (gpa == old) return STATUS_SUCCESS;
    if ((gpa & (PAGE_SIZE - 1)) || gpa >= SHVM_MAX_GPA || bytes > SHVM_MAX_GPA - gpa) return STATUS_INVALID_PARAMETER;
    for (unsigned i = 0; i < SHVM_REGIONS; ++i)
        if (vm->region[i].bytes && gpa < vm->region[i].gpa + vm->region[i].bytes && vm->region[i].gpa < gpa + bytes)
            return STATUS_CONFLICTING_ADDRESSES;       /* including its old place */
    for (uint64_t off = 0; off < bytes; off += PAGE_SIZE)          /* all new tables first, so the move cannot stop halfway */
        if (!nested_entry(vm, gpa + off, 1)) return STATUS_NO_MEMORY;
    for (uint64_t off = 0; off < bytes; off += PAGE_SIZE) {
        uint64_t *from = nested_entry(vm, old + off, 0), *to = nested_entry(vm, gpa + off, 0);
        *to = *from;
        *from = 0;
    }
    vm->region[slot].gpa = gpa;
    ++vm->generation;
    return STATUS_SUCCESS;
}

static int32_t map_memory(shvm_t *vm, process_t *p, uint64_t gpa, uint64_t bytes, uint64_t *uva_out)
{
    unsigned slot;
    if (!bytes || (gpa | bytes) & (PAGE_SIZE - 1) || gpa >= SHVM_MAX_GPA || bytes > SHVM_MAX_GPA - gpa)
        return STATUS_INVALID_PARAMETER;
    for (slot = 0; slot < SHVM_REGIONS && vm->region[slot].bytes; ++slot) { }
    if (slot == SHVM_REGIONS) return STATUS_NO_MEMORY;
    for (unsigned i = 0; i < slot; ++i)
        if (gpa < vm->region[i].gpa + vm->region[i].bytes && vm->region[i].gpa < gpa + bytes)
            return STATUS_CONFLICTING_ADDRESSES;
    /* keep enough free for the rest of the system */
    if (bytes / PAGE_SIZE + (64u << 20) / PAGE_SIZE > pmm_free_count()) return STATUS_NO_MEMORY;
    uint64_t base = 0, size = bytes;
    int32_t st = vad_alloc(p, &base, &size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, VK_VMGUEST);
    if (st) return st;
    uint64_t off;
    for (off = 0; off < bytes; off += PAGE_SIZE) {
        uint64_t *e = nested_entry(vm, gpa + off, 1);
        if (!e) break;
        const uint64_t pa = pmm_alloc();
        if (!pa) break;
        if (vm_map(p->pml4, base + off, pa, PT_U | PT_W | PT_NX)) { pmm_free(pa); break; }
        *e = pa | backend->leaf_bits;
        ++vm->pages;
    }
    ++vm->generation;
    if (off < bytes) {
        for (uint64_t back = 0; back < off; back += PAGE_SIZE) {
            uint64_t *e = nested_entry(vm, gpa + back, 0);
            vm_unmap(p->pml4, base + back, 0);
            if (e && *e) { pmm_free(*e & 0x000ffffffffff000ull); *e = 0; --vm->pages; }
        }
        tlb_shootdown(base, bytes / PAGE_SIZE);
        vad_remove_kind(p, base, VK_VMGUEST);
        return STATUS_NO_MEMORY;
    }
    vm->region[slot].gpa = gpa;
    vm->region[slot].uva = base;
    vm->region[slot].bytes = bytes;
    *uva_out = base;
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- instructions answered here */
#define BIT(n) (1u << (n))

void shvm_emulate_cpuid(shz_vm_state *st, unsigned length)
{
    const uint32_t leaf = (uint32_t)st->gpr[SHZ_RAX], sub = (uint32_t)st->gpr[SHZ_RCX];
    uint32_t r[4] = { 0, 0, 0, 0 }, h[4];
    cpuid(leaf & 0x80000000u, 0, h);
    const uint32_t top = h[0];
    if (leaf == 0x40000000u) {                  /* hypervisor identification: "ShizukuVM   " */
        r[0] = 0x40000000u; r[1] = 0x7a696853u; r[2] = 0x56756b75u; r[3] = 0x2020204du;
    } else if (leaf >= 0x40000000u && leaf < 0x80000000u) {
        /* nothing */
    } else if (leaf == 0) {
        cpuid(0, 0, r);
        if (r[0] > 7) r[0] = 7;
    } else if (leaf == 0x80000000u) {
        cpuid(leaf, 0, r);
        if (r[0] > 0x80000008u) r[0] = 0x80000008u;
    } else if (leaf <= top && leaf != 0x8000000au) {
        cpuid(leaf, sub, r);
        switch (leaf) {
        case 1:
            r[1] = (r[1] & 0x0000ffffu) | (1u << 16);                  /* one logical processor, APIC id 0 */
            /* hidden: MONITOR VMX SMX FMA PCID x2APIC TSC-deadline XSAVE OSXSAVE AVX F16C */
            r[2] &= ~(BIT(3) | BIT(5) | BIT(6) | BIT(12) | BIT(17) | BIT(21) | BIT(24) | BIT(26) | BIT(27) |
                      BIT(28) | BIT(29));
            r[2] |= BIT(31);                                           /* running under a hypervisor */
            /* hidden: MCE APIC MTRR MCA ACPI HTT TM PBE */
            r[3] &= ~(BIT(7) | BIT(9) | BIT(12) | BIT(14) | BIT(22) | BIT(28) | BIT(29) | BIT(31));
            break;
        case 4:                                 /* cache parameters: one core */
            r[0] &= 0x3fffu;
            break;
        case 6:
            r[0] = r[1] = r[2] = r[3] = 0;
            break;
        case 7:
            if (sub) { r[0] = r[1] = r[2] = r[3] = 0; break; }
            r[0] = 0;
            r[1] &= BIT(0) | BIT(7) | BIT(9) | BIT(20) | BIT(23);      /* FSGSBASE SMEP ERMS SMAP CLFLUSHOPT */
            r[2] &= BIT(2);                                            /* UMIP */
            r[3] = 0;
            break;
        case 2: case 3: case 5: break;
        case 0x80000001u:
            r[2] &= BIT(0) | BIT(5) | BIT(6) | BIT(8);                 /* LAHF ABM SSE4a PREFETCHW */
            r[3] &= ~(BIT(7) | BIT(9) | BIT(12) | BIT(14) | BIT(27));  /* MCE APIC MTRR MCA RDTSCP */
            break;
        case 0x80000007u: r[1] = r[2] = 0; break;
        case 0x80000008u: r[1] = 0; r[2] = 0; break;
        default: break;
        }
    }
    st->gpr[SHZ_RAX] = r[0]; st->gpr[SHZ_RBX] = r[1]; st->gpr[SHZ_RCX] = r[2]; st->gpr[SHZ_RDX] = r[3];
    st->rip += length;
}

void shvm_emulate_msr(shz_vm_state *st, int write, unsigned length)
{
    const uint32_t msr = (uint32_t)st->gpr[SHZ_RCX];
    const uint64_t in = (st->gpr[SHZ_RDX] << 32) | (uint32_t)st->gpr[SHZ_RAX];
    uint64_t out = 0;
    switch (msr) {
    case 0xc0000080u:                                                  /* EFER: LMA is the processor's */
        if (write) st->efer = (in & 0xd01ull) | (st->efer & 0x400ull);  /* SCE LME NXE, keep LMA */
        else out = st->efer & 0xd01ull;
        break;
    case 0x277u: if (write) st->pat = in; else out = st->pat; break;
    case 0x1bu: out = 0xfee00100ull; break;                             /* bootstrap processor, APIC disabled */
    case 0x10u: out = rdmsr(0x10) + st->tsc_offset; break;
    case 0x1a0u: out = 1; break;                                        /* MISC_ENABLE: fast strings */
    default: break;                                                     /* reads as zero, writes are dropped */
    }
    if (!write) { st->gpr[SHZ_RAX] = (uint32_t)out; st->gpr[SHZ_RDX] = out >> 32; }
    st->rip += length;
}

/* ---------------------------------------------------------------- system calls */
static int32_t vm_query(process_t *p, uint64_t uout)
{
    shz_vm_info info;
    uint32_t r[4];
    memset(&info, 0, sizeof info);
    if (copy_from_user(p, &info.size, uout, 4)) return STATUS_ACCESS_VIOLATION;
    if (info.size != sizeof info) return STATUS_INVALID_PARAMETER;
    info.version = SHZ_VM_ABI_VERSION;
    info.backend = backend ? backend->backend : SHZ_VM_BACKEND_NONE;
    info.reason = backend_reason;
    cpuid(0, 0, r);
    memcpy(info.cpu_vendor, &r[1], 4); memcpy(info.cpu_vendor + 4, &r[3], 4); memcpy(info.cpu_vendor + 8, &r[2], 4);
    cpuid(1, 0, r);
    if (r[2] >> 31) info.flags |= SHZ_VM_INFO_UNDER_HYPERVISOR;
    const uint64_t free_bytes = pmm_free_count() * (uint64_t)PAGE_SIZE, keep = 192ull << 20;
    info.max_memory = free_bytes > keep ? free_bytes - keep : 0;
    if (info.max_memory > (2048ull << 20)) info.max_memory = 2048ull << 20;
    return copy_to_user(p, uout, &info, sizeof info) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static int32_t vm_create(process_t *p, uint64_t uhandle)
{
    if (!backend) return STATUS_NOT_SUPPORTED;
    shvm_t *vm = kmalloc_large(sizeof *vm);                             /* page aligned for the FXSAVE area */
    if (!vm) return STATUS_NO_MEMORY;
    vm->owner = p;
    mutex_init(&vm->lock);
    vm->nested_root = pmm_alloc();
    kobject_t *o = vm->nested_root ? ob_create(OB_VM, 0) : 0;
    if (!o || backend->init(vm)) {
        if (o) ob_deref(o);
        if (vm->nested_root) pmm_free(vm->nested_root);
        kfree_large(vm);
        return STATUS_NO_MEMORY;
    }
    o->u.vm.v = vm;
    mutex_lock(&list_lock);
    vm->next = machines;
    machines = vm;
    mutex_unlock(&list_lock);
    uint32_t h;
    int32_t st = handle_insert(p, o, 0x1f0003, &h);
    ob_deref(o);                                /* the handle holds the reference */
    if (st) return st;
    const uint64_t value = h;
    if (copy_to_user(p, uhandle, &value, 8)) { handle_close(p, h); return STATUS_ACCESS_VIOLATION; }
    return STATUS_SUCCESS;
}

/* Registers a backend may load with WRMSR or MOV in ring 0: a value the processor refuses would fault the kernel. */
static void sanitize(shz_vm_state *st)
{
    uint64_t *const address[] = { &st->lstar, &st->cstar, &st->kernel_gs_base, &st->sysenter_esp, &st->sysenter_eip };
    for (unsigned i = 0; i < sizeof address / sizeof address[0]; ++i)
        if ((uint64_t)((int64_t)(*address[i] << 16) >> 16) != *address[i]) *address[i] = 0;
    st->sfmask &= 0xffffffffu;
    st->dr6 &= 0xffffffffu;
    st->dr7 &= 0xffffffffu;
}

static int32_t vm_run(shvm_t *vm, process_t *p, uint64_t urun)
{
    shz_vm_run *run = kmalloc(sizeof *run);
    if (!run) return STATUS_NO_MEMORY;
    int32_t st = STATUS_SUCCESS;
    if (copy_from_user(p, run, urun, sizeof *run)) st = STATUS_ACCESS_VIOLATION;
    else if (run->size != sizeof *run) st = STATUS_INVALID_PARAMETER;
    else {
        run->injected = 0; run->exit_reason = 0; run->hw_reason = 0; run->hw_info = 0;
        sanitize(&run->st);
        backend->run(vm, run);
        if (copy_to_user(p, urun, run, sizeof *run)) st = STATUS_ACCESS_VIOLATION;
    }
    kfree(run);
    return st;
}

int32_t sys_ext_vm(process_t *cur, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
    (void)r;
    if (cur->box) return STATUS_ACCESS_DENIED;         /* no virtual machines from inside a sandbox (box.c) */
    probe();
    if (num == SYS_NtShzVmQuery) return vm_query(cur, a1);
    if (num == SYS_NtShzVmCreate) return vm_create(cur, a1);
    if (num != SYS_NtShzVmMap && num != SYS_NtShzVmRun) return STATUS_INVALID_SYSTEM_SERVICE;
    kobject_t *o = 0;
    int32_t st = handle_ref(cur, a1, OB_VM, &o, 0);
    if (st) return st;
    shvm_t *vm = o->u.vm.v;
    mutex_lock(&vm->lock);
    if (vm->owner != cur) st = STATUS_ACCESS_DENIED;                    /* a duplicated handle gives no access */
    else if (num == SYS_NtShzVmRun) st = vm_run(vm, cur, a2);
    else {
        uint64_t uva = 0;
        if (copy_from_user(cur, &uva, a4, 8)) st = STATUS_ACCESS_VIOLATION;
        else if (uva) st = move_memory(vm, a2, uva);
        else {
            st = map_memory(vm, cur, a2, a3, &uva);
            if (!st && copy_to_user(cur, a4, &uva, 8)) st = STATUS_ACCESS_VIOLATION;
        }
    }
    mutex_unlock(&vm->lock);
    ob_deref(o);
    return st;
}
