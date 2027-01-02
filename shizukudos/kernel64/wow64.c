/* SPDX-License-Identifier: GPL-2.0-only
 * 32-bit (x86) programs on Kernel64: the int 0x3e system call gate, the 32-bit TEB and the first stack frame of a thread.
 * Their images, PEB, loader lists and TLS are built by ldr.c; see wow64.h and abi/wow64.h.
 */
#include "wow64.h"
#include "kwin.h"
#include "ipc.h"

int syscall_dispatch(struct regs *r);

/* int 0x3e: EAX = number, EDX = array of uint64_t arguments. The first four are moved into the registers the 64-bit
 * entry passes them in, and stack_arg() reads the others from the array, so every system call, its account checks and the
 * Sandbox filter are the same code for both kinds of program. Interrupts are off on entry and on return.
 * Returns 0 when the instruction was not a system call (a 64-bit program): isr_dispatch handles it as #GP. */
int wow_syscall(struct regs *r)
{
    process_t *p = current_process();
    thread_t *t = thread_current();
    const uint64_t args = (uint32_t)r->rdx;
    uint64_t a[4];
    unsigned i;
    if (!(r->cs & 3) || !p || !t->wow) {            /* without the gate, INT 3Eh from ring 3 was a #GP at the instruction */
        r->vector = 13;
        r->error = (SHZ_WOW_VECTOR << 3) | 2;
        r->rip -= 2;
        return 0;
    }
    sti();
    for (i = 0; i < 4; ++i)                          /* a call with fewer arguments may end its array before the fourth */
        if (copy_from_user(p, &a[i], args + i * 8u, 8)) a[i] = 0;
    r->r10 = a[0];
    r->rdx = a[1];
    r->r8 = a[2];
    r->r9 = a[3];
    t->wow_args = args;
    syscall_dispatch(r);                            /* returns with interrupts off; NtContinue rewrote the frame */
    t->wow_args = 0;
    return 1;
}

static uint16_t rd16(const uint8_t *b) { return (uint16_t)(b[0] | b[1] << 8); }

int wow_image_is_x86(fsnode_t *node)
{
    uint8_t dos[64], nt[6];
    uint32_t lfanew;
    if (!node || node->is_dir || node->size < sizeof dos) return 0;
    if (node->backing == FSB_DISK) {
        kview_t *v = kview_get(node);
        if (!v || kview_read(v, 0, dos, sizeof dos)) return 0;
        memcpy(&lfanew, dos + 0x3c, 4);
        if (lfanew > node->size - sizeof nt || kview_read(v, lfanew, nt, sizeof nt)) return 0;
    } else {
        memcpy(dos, node->data, sizeof dos);
        memcpy(&lfanew, dos + 0x3c, 4);
        if (lfanew > node->size - sizeof nt) return 0;
        memcpy(nt, node->data + lfanew, sizeof nt);
    }
    return dos[0] == 'M' && dos[1] == 'Z' && nt[0] == 'P' && nt[1] == 'E' && !nt[2] && !nt[3] && rd16(nt + 4) == 0x14c;
}

uint64_t wow_alloc_teb(process_t *p, uint64_t stack_base, uint64_t stack_limit, uint64_t tid)
{
    uint64_t base = 0, size = WOW_TEB_BYTES, off;
    uint32_t v;
    if (vad_alloc(p, &base, &size, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE, VK_TEB))
        return 0;
    for (off = 0; off < WOW_TEB_BYTES; off += PAGE_SIZE) {
        const uint64_t pa = pmm_alloc();
        if (!pa || vm_map(p->pml4, base + off, pa, prot_to_ptflags(PAGE_READWRITE))) return 0;
    }
    /* TEB32 (documented x86 offsets) */
    {
        const struct { uint32_t off, val; } w[] = {
            { 0x00, 0xffffffffu },                  /* NtTib.ExceptionList: the end of the SEH chain */
            { 0x04, (uint32_t)stack_base }, { 0x08, (uint32_t)stack_limit },
            { 0x18, (uint32_t)base },               /* NtTib.Self */
            { 0x20, (uint32_t)p->pid }, { 0x24, (uint32_t)tid },
            { 0x30, (uint32_t)p->peb },
            { 0xe0c, (uint32_t)stack_limit },       /* DeallocationStack */
        };
        unsigned k;
        for (k = 0; k < sizeof w / sizeof w[0]; ++k) {
            v = w[k].val;
            if (copy_to_user(p, base + w[k].off, &v, 4)) return 0;
        }
    }
    return base;
}

uint64_t wow_start_frame(process_t *p, uint64_t stack_top, uint64_t a, uint64_t b)
{
    const uint32_t frame[3] = { 0, (uint32_t)a, (uint32_t)b };
    /* GCC assumes a 16-byte aligned stack at a call: ESP + 4 is aligned at entry. */
    const uint64_t esp = ((stack_top - 0x20) & ~0xfull) - 4;
    return copy_to_user(p, esp, frame, sizeof frame) ? 0 : esp;
}
