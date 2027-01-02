/* SPDX-License-Identifier: GPL-2.0-only
 * A virtio network card with the legacy (0.9.5) port interface: queue 0 receives, queue 1 transmits. Every index and
 * address in the rings is guest data and is checked before use. */
#include "vmm.h"

#define S (dev.vnet)
#define QSIZE 256u
#define F_MAC (1u << 5)
#define F_STATUS (1u << 16)
#define HDR 10u

typedef struct { uint64_t addr; uint32_t len; uint16_t flags, next; } vdesc;

typedef struct {
    const vdesc *desc;
    const volatile uint16_t *avail;
    volatile uint16_t *used;
} vring;

static int ring_of(unsigned q, vring *r)
{
    if (!S.pfn[q]) return 0;
    const uint64_t base = (uint64_t)S.pfn[q] << 12;
    const uint64_t avail = base + 16 * QSIZE;
    const uint64_t used = (avail + 4 + 2 * QSIZE + 2 + 4095) & ~4095ull;
    r->desc = gpa_ptr(base, 16 * QSIZE);
    r->avail = gpa_ptr(avail, 4 + 2 * QSIZE);
    r->used = gpa_ptr(used, 4 + 8 * QSIZE);
    return r->desc && r->avail && r->used;
}

static void complete(vring *r, uint16_t head, uint32_t len)
{
    const uint16_t idx = r->used[1];
    volatile uint32_t *e = (volatile uint32_t *)(r->used + 2) + 2 * (idx % QSIZE);
    e[0] = head;
    e[1] = len;
    __asm__ volatile("" ::: "memory");
    r->used[1] = (uint16_t)(idx + 1);
    if (!(r->avail[0] & 1)) {
        S.isr |= 1;
        pci_irq(PCI_NET, 1);
    }
}

int vnet_rx(const uint8_t *frame, uint32_t len)
{
    vring r;
    if (!(S.status & 4) || !ring_of(0, &r)) return 0;          /* no driver yet: the frame is simply lost */
    if (r.avail[1] == S.last_avail[0]) return -1;
    const uint16_t head = r.avail[2 + S.last_avail[0] % QSIZE];
    ++S.last_avail[0];
    uint32_t done = 0;
    const uint32_t total = HDR + len;
    uint16_t at = head;
    for (unsigned hops = 0; hops < QSIZE && at < QSIZE && done < total; ++hops) {
        const vdesc d = r.desc[at];
        if (!(d.flags & 2)) break;                              /* a receive buffer must be writable */
        uint8_t *p = gpa_ptr(d.addr, d.len);
        if (!p) break;
        for (uint32_t i = 0; i < d.len && done < total; ++i, ++done)
            p[i] = done < HDR ? 0 : frame[done - HDR];
        if (!(d.flags & 1)) break;
        at = d.next;
    }
    complete(&r, head, done);
    return 0;
}

static void transmit(void)
{
    static uint8_t frame[HDR + ETH_MAX];
    vring r;
    if (!ring_of(1, &r)) return;
    for (unsigned budget = 0; budget < QSIZE && r.avail[1] != S.last_avail[1]; ++budget) {
        const uint16_t head = r.avail[2 + S.last_avail[1] % QSIZE];
        ++S.last_avail[1];
        uint32_t len = 0;
        uint16_t at = head;
        for (unsigned hops = 0; hops < QSIZE && at < QSIZE; ++hops) {
            const vdesc d = r.desc[at];
            const uint8_t *p = gpa_ptr(d.addr, d.len);
            if (!p || d.len > sizeof frame - len) break;
            memcpy(frame + len, p, d.len);
            len += d.len;
            if (!(d.flags & 1)) break;
            at = d.next;
        }
        if (len > HDR) nat_from_guest(frame + HDR, len - HDR);
        complete(&r, head, 0);
    }
}

void vnet_reset(void)
{
    static const uint8_t mac[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
    memset(&S, 0, sizeof S);
    memcpy(S.mac, mac, 6);
    pci_irq(PCI_NET, 0);
}

uint32_t vnet_in(uint16_t off, unsigned size)
{
    switch (off) {
    case 0: return F_MAC | F_STATUS;
    case 4: return S.guest_features;
    case 8: return S.queue_sel < 2 ? S.pfn[S.queue_sel] : 0;
    case 12: return S.queue_sel < 2 ? QSIZE : 0;
    case 14: return S.queue_sel;
    case 18: return S.status;
    case 19: { const uint8_t v = S.isr; S.isr = 0; pci_irq(PCI_NET, 0); return v; }
    default:
        if (off >= 20 && off < 28) {
            const uint8_t config[8] = { S.mac[0], S.mac[1], S.mac[2], S.mac[3], S.mac[4], S.mac[5], 1, 0 };
            uint32_t v = 0;
            for (unsigned i = 0; i < size && off - 20 + i < 8; ++i) v |= (uint32_t)config[off - 20 + i] << (8 * i);
            return v;
        }
        return 0;
    }
}

void vnet_out(uint16_t off, uint32_t v, unsigned size)
{
    (void)size;
    switch (off) {
    case 4: S.guest_features = v; break;
    case 8:
        if (S.queue_sel < 2) { S.pfn[S.queue_sel] = v; S.last_avail[S.queue_sel] = 0; }
        break;
    case 14: S.queue_sel = (uint16_t)v; break;
    case 16: if ((v & 0xffff) == 1) transmit(); break;
    case 18:
        S.status = (uint8_t)v;
        if (!S.status) vnet_reset();
        break;
    default: break;
    }
}

void vnet_poll(void) { nat_poll(); }
