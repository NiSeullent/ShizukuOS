/* SPDX-License-Identifier: GPL-2.0-only
 * TLB shootdown for the page tables that several CPUs use: the kernel half, and a user address space once another CPU
 * runs with it. vm_unmap / vm_protect invalidate the calling CPU only, so whoever removes or narrows a mapping calls
 * tlb_shootdown() before the old frame is freed or the change is relied on.
 *
 * One request at a time, sent to every CPU that runs threads (no PCID and no global pages, so a CPU that holds another
 * address space just drops nothing). The sender waits for the answers, possibly with interrupts off and the address
 * space lock held, so every place that spins with interrupts off on something a sender may hold calls tlb_poll():
 * the address space lock (vad.c) and the wait to become the sender. A CPU that does not answer is a panic, never a
 * silently reused frame.
 */
#include "k64.h"
#include "smp_boot.h"
#include "tlb.h"

#define TLB_INVLPG_MAX 32u
#define TLB_SPIN_LIMIT 2000000000ull

static uint64_t online = 1;                 /* CPUs that run threads and take the TLB vector; the boot CPU always */
static uint32_t sending;                    /* one request at a time */
static uint64_t pending;                    /* targets of the current request that have not answered */
static uint64_t req_va, req_pages;          /* stable while any bit of `pending` belongs to an online CPU */
static uint64_t requests;

static void flush_local(uint64_t va, uint64_t pages)
{
    if (pages <= TLB_INVLPG_MAX)
        for (uint64_t i = 0; i < pages; ++i) invlpg(va + i * PAGE_SIZE);
    else
        write_cr3(read_cr3());
}

static void answer(unsigned cpu)            /* interrupts off */
{
    const uint64_t bit = 1ull << cpu;
    if (!(__atomic_load_n(&pending, __ATOMIC_ACQUIRE) & bit)) return;
    flush_local(req_va, req_pages);
    __atomic_and_fetch(&pending, ~bit, __ATOMIC_RELEASE);
}

void tlb_poll(void)
{
    if (!__atomic_load_n(&pending, __ATOMIC_ACQUIRE)) return;
    const uint64_t flags = irq_save();      /* the TLB interrupt must not answer between our test and our clear */
    const unsigned cpu = shz_smp_this_cpu();
    if (cpu < 64) answer(cpu);
    irq_restore(flags);
}

int tlb_has_remote(void) { return __atomic_load_n(&online, __ATOMIC_ACQUIRE) != 1; }
uint64_t tlb_request_count(void) { return __atomic_load_n(&requests, __ATOMIC_RELAXED); }

void tlb_shootdown(uint64_t va, uint64_t pages)
{
    /* The page table stores must be visible before `online` is read: a CPU that joins after the read reloads CR3. */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!pages || __atomic_load_n(&online, __ATOMIC_RELAXED) == 1) return;
    const uint64_t flags = irq_save();
    const unsigned cpu = shz_smp_this_cpu();
    KASSERT(cpu < 64);
    uint32_t idle = 0;
    while (!__atomic_compare_exchange_n(&sending, &idle, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        idle = 0;
        answer(cpu);
        __asm__ volatile("pause");
    }
    const uint64_t targets = __atomic_load_n(&online, __ATOMIC_ACQUIRE) & ~(1ull << cpu);
    req_va = va;
    req_pages = pages;
    __atomic_store_n(&pending, targets, __ATOMIC_SEQ_CST);
    for (unsigned i = 0; i < 64; ++i)
        if (targets & (1ull << i))
            (void)shz_smp_send_ipi(i, SHZ_SMP_VEC_TLB);         /* a lost IPI ends in the panic below */
    uint64_t spins = 0, left;
    while ((left = __atomic_load_n(&pending, __ATOMIC_ACQUIRE) & __atomic_load_n(&online, __ATOMIC_ACQUIRE)) != 0) {
        if (++spins >= TLB_SPIN_LIMIT)
            kpanic("TLB shootdown: CPU mask %llx did not answer", left);
        __asm__ volatile("pause");
    }
    __atomic_add_fetch(&requests, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&sending, 0, __ATOMIC_RELEASE);
    irq_restore(flags);
}

/* cpu_arch_bringup.c: the calling CPU has its TLB vector installed and starts, or stops, running threads. */
void tlb_cpu_join(unsigned cpu)
{
    __atomic_fetch_or(&online, 1ull << cpu, __ATOMIC_SEQ_CST);
    write_cr3(read_cr3());                  /* anything cached before it was a target */
}

void tlb_cpu_leave(unsigned cpu) { __atomic_and_fetch(&online, ~(1ull << cpu), __ATOMIC_SEQ_CST); }
