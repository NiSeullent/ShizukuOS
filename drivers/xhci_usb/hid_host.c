/* SPDX-License-Identifier: GPL-2.0-only -- original multi-device xHCI USB HID host. */
#include "hid_host.h"
#include "../xhci_native/xhci_internal.h"

enum { PORT_CCS=1, PORT_PED=2, PORT_PR=16, PORT_PP=512, PORT_CSC=1u<<17, PORT_PRC=1u<<21,
       PORT_CHANGES=0x00fe0000u, PORT_KEEP=0x0e00c200u };
enum { TRB_NORMAL=1, TRB_SETUP=2, TRB_DATA=3, TRB_STATUS=4, TRB_LINK=6,
       CMD_ENABLE=9, CMD_DISABLE=10, CMD_ADDRESS=11, CMD_CONFIGURE=12, CMD_EVALUATE=13,
       CMD_RESET_EP=14, CMD_STOP_EP=15, CMD_SET_DEQUEUE=16, TRB_ISOCH=5, EV_TRANSFER=32, EV_COMMAND=33, EV_PORT=34 };
enum { CC_SUCCESS=1, CC_BABBLE=3, CC_TRANSACTION=4, CC_STALL=6, CC_SHORT=13 };
enum { RING_TRBS=16, QUEUE_DEPTH=8, DEPTH_MAX=5, RECOVERY_MAX=8, ATTEMPTS=3,
       COMMAND_US=1000000, TRANSFER_US=1000000, EVENTS_PER_PUMP=64 };
/* Per-device DMA pages. */
enum { PAGE_OUTPUT=0, PAGE_INPUT=1, PAGE_EP0=2, PAGE_DATA=3, PAGE_RING=4, PAGE_BUFFER=8 };
#define PAGE 4096u
#define BUFFER_STRIDE 256u

static uint32_t port_reg(const struct xhci_device *x,uint32_t port)
{ return x->op_base+0x400u+(port-1u)*16u; }
static uint32_t rd16(const uint8_t *p) { return (uint32_t)p[0]|((uint32_t)p[1]<<8); }
static uint8_t *page(struct xhcih_device *d,uint32_t n) { return (uint8_t *)d->dma.cpu+(size_t)n*PAGE; }
static uint64_t bus(struct xhcih_device *d,uint32_t n) { return d->dma.bus+(uint64_t)n*PAGE; }
static uint64_t now_us(struct xhcih *h) { return h->x->ops.now_us(h->x->ops.context); }
static int dsync(struct xhcih *h,struct xhcih_device *d,size_t off,size_t n,int to_device)
{ return xhci_i_sync(h->x,&d->dma,off,n,to_device); }
static void trb(uint8_t *p,uint64_t parameter,uint32_t status,uint32_t control)
{ xhci_i_put64(p,parameter);xhci_i_put32(p+8,status);xhci_i_put32(p+12,control); }

static int pump(struct xhcih *h);
static void pipe_event(struct xhcih *h,uint32_t device,uint32_t dci,uint32_t code,uint32_t residue,uint64_t pointer);

static void delay(struct xhcih *h,uint32_t us)
{
    uint64_t start=now_us(h);
    while(now_us(h)-start<us) {
        if(pump(h)) return;
        h->sink.sleep_us(h->sink.context,us<1000u?us:1000u);
    }
}

/* ---------------------------------------------------------------- transfer rings */
/* Reserves the next TRB of a 16-entry ring, publishing the Link TRB at the wrap. */
static uint32_t ring_next_in(struct xhcih *h,struct xhci_dma *dma,uint32_t ring_page,
                             uint32_t *index,uint32_t *cycle,uint32_t *slot_cycle)
{
    uint32_t offset;
    if(*index>=RING_TRBS-1u) {
        uint32_t link=ring_page*PAGE+(RING_TRBS-1u)*16u;
        trb((uint8_t *)dma->cpu+link,dma->bus+(uint64_t)ring_page*PAGE,0,((uint32_t)TRB_LINK<<10)|2u|*cycle);
        (void)xhci_i_sync(h->x,dma,link,16u,1);
        *index=0;*cycle^=1u;
    }
    offset=ring_page*PAGE+*index*16u;*slot_cycle=*cycle;++*index;return offset;
}
static uint32_t ring_next(struct xhcih *h,struct xhcih_device *d,uint32_t ring_page,
                          uint32_t *index,uint32_t *cycle,uint32_t *slot_cycle)
{ return ring_next_in(h,&d->dma,ring_page,index,cycle,slot_cycle); }
static int queue_report(struct xhcih *h,struct xhcih_device *d,uint32_t i)
{
    struct xhcih_interface *f=&d->iface[i];uint32_t cycle,offset,n;uint8_t *p;
    offset=ring_next(h,d,PAGE_RING+i,&f->index,&f->cycle,&cycle);
    n=(offset-(PAGE_RING+i)*PAGE)/16u;p=(uint8_t *)d->dma.cpu+offset;
    trb(p,bus(d,PAGE_BUFFER+i)+n*BUFFER_STRIDE,f->transfer,
        ((uint32_t)TRB_NORMAL<<10)|(1u<<5)|(1u<<2)|(cycle^1u));
    if(dsync(h,d,offset,16u,1)) return XHCI_IO;
    xhci_i_put32(p+12,xhci_i_get32(p+12)^1u);
    return dsync(h,d,offset+12u,4u,1);
}
static int doorbell(struct xhcih *h,uint32_t slot,uint32_t target)
{ return xhci_i_write(h->x,h->x->doorbell_base+slot*4u,target); }

/* ---------------------------------------------------------------- events */
static void deliver(struct xhcih *h,struct xhcih_device *d,uint32_t i,const uint8_t *r,uint32_t n);

/* A completion on a listening function pipe: remembered here, handed to the class by service_functions, never
 * from inside another transfer's wait. */
static void pipe_event(struct xhcih *h,uint32_t device,uint32_t dci,uint32_t code,uint32_t residue,uint64_t pointer)
{
    uint32_t k,i,at;
    for(k=0;k<XHCIH_FUNCTIONS;++k) {
        struct xhcih_function *fn=&h->function[k];
        if(!fn->used || fn->device!=device) continue;
        for(i=0;i<fn->pipes;++i) {
            struct xhcih_fn_pipe *p=&fn->pipe[i];uint64_t ring=fn->dma.bus+(uint64_t)i*PAGE;
            if(p->dci!=dci || !p->listening) continue;
            if(code==CC_STALL || code==CC_TRANSACTION || code==CC_BABBLE) { p->recover=(uint8_t)code;return; }
            if(code!=CC_SUCCESS && code!=CC_SHORT) return;
            if(pointer<ring || pointer-ring>=(RING_TRBS-1u)*16u || (pointer&15u) || residue>p->mps) return;
            if(p->done_count>=16u) return;
            at=(p->done_head+p->done_count)&15u;
            p->done_index[at]=(uint8_t)((pointer-ring)/16u);
            p->done_length[at]=(uint16_t)(p->mps-residue);
            ++p->done_count;
            return;
        }
    }
}

#define ISO_TRBS 256u
#define ISO_BUFFERS 64u
#define ISO_BYTES (PAGE+ISO_BUFFERS*XHCIH_ISO_PACKET_MAX)

/* A completion on an isochronous ring. Every TRB interrupts; one that was skipped (missed service) is retired by the
 * next completion behind it. Underrun and overrun events point nowhere in the queued range and change nothing. */
static int iso_event(struct xhcih *h,uint32_t device,uint32_t dci,uint64_t pointer)
{
    uint32_t k;
    for(k=0;k<XHCIH_FUNCTIONS;++k) {
        struct xhcih_function *fn=&h->function[k];struct xhcih_iso *iso=&fn->iso;uint32_t at,head,distance;
        if(!fn->used || fn->device!=device || !iso->open || iso->dci!=dci) continue;
        if(pointer<iso->area.bus || pointer-iso->area.bus>=(ISO_TRBS-1u)*16u || (pointer&15u)) return 1;
        at=(uint32_t)((pointer-iso->area.bus)/16u);
        head=(iso->index+(ISO_TRBS-1u)-iso->queued)%(ISO_TRBS-1u);
        distance=(at+(ISO_TRBS-1u)-head)%(ISO_TRBS-1u);
        if(distance<iso->queued) iso->queued-=distance+1u;
        return 1;
    }
    return 0;
}
#define STREAM_STRIDE 4096u
#define STREAM_BYTES (PAGE+XHCIH_STREAM_BUFFERS*STREAM_STRIDE)
static void stream_done(struct xhcih_stream *s,uint32_t buffer,uint32_t length)
{
    const uint32_t at=(s->done_head+s->done_count)%XHCIH_STREAM_BUFFERS;
    if(s->done_count>=XHCIH_STREAM_BUFFERS) return;
    s->done[at].buffer=(uint8_t)buffer;s->done[at].length=(uint16_t)length;++s->done_count;
}
/* A completion on an isochronous IN ring; a transfer the controller skipped completes empty with the next one. */
static int stream_event(struct xhcih *h,uint32_t device,uint32_t dci,uint64_t pointer,uint32_t code,uint32_t residue)
{
    uint32_t k;
    for(k=0;k<XHCIH_FUNCTIONS;++k) {
        struct xhcih_function *fn=&h->function[k];struct xhcih_stream *s=&fn->stream;uint32_t at,head,distance,length=0;
        if(!fn->used || fn->device!=device || !s->open || s->dci!=dci) continue;
        if(pointer<s->area.bus || pointer-s->area.bus>=(ISO_TRBS-1u)*16u || (pointer&15u)) return 1;
        at=(uint32_t)((pointer-s->area.bus)/16u);
        head=(s->index+(ISO_TRBS-1u)-s->outstanding)%(ISO_TRBS-1u);
        distance=(at+(ISO_TRBS-1u)-head)%(ISO_TRBS-1u);
        if(distance>=s->outstanding) return 1;
        while(distance--) { stream_done(s,s->buffer_of[head],0);head=(head+1u)%(ISO_TRBS-1u);--s->outstanding; }
        if((code==CC_SUCCESS || code==CC_SHORT) && residue<=s->max) length=s->max-residue;
        stream_done(s,s->buffer_of[at],length);--s->outstanding;
        return 1;
    }
    return 0;
}
static void transfer_event(struct xhcih *h,const uint32_t *w)
{
    uint32_t slot=w[3]>>24,dci=(w[3]>>16)&31u,code=w[2]>>24,residue=w[2]&0xffffffu,i,index;
    uint64_t pointer=(uint64_t)w[0]|((uint64_t)w[1]<<32),ring;struct xhcih_device *d;
    if(!h->slot_device[slot]) return;                      /* a disabled slot's stragglers */
    d=&h->device[h->slot_device[slot]-1u];
    if(dci==1u) {
        if(!h->transfer_pending || h->transfer_slot!=slot) return;
        if(pointer==h->transfer_data && code==CC_SHORT) {
            h->transfer_short=1;h->transfer_residue=residue;
        } else if(pointer==h->transfer_status || (code!=CC_SUCCESS && code!=CC_SHORT)) {
            h->transfer_code=code;h->transfer_pending=0;
        }
        return;
    }
    if(h->sync_pending && slot==h->sync_slot && dci==h->sync_dci) {
        if(pointer==h->sync_pointer) { h->sync_code=code;h->sync_residue=residue;h->sync_pending=0; }
        return;
    }
    for(i=0;i<d->interfaces;++i) {
        struct xhcih_interface *f=&d->iface[i];uint8_t copy[BUFFER_STRIDE];
        if(f->dci!=dci || !f->queued_on) continue;
        if(code==CC_STALL || code==CC_TRANSACTION || code==CC_BABBLE) { f->recover=(uint8_t)code;return; }
        if(code!=CC_SUCCESS && code!=CC_SHORT) return;     /* stopped/ignored */
        ring=bus(d,PAGE_RING+i);
        if(pointer<ring || pointer-ring>=(RING_TRBS-1u)*16u || (pointer&15u) || residue>f->transfer) return;
        index=(uint32_t)((pointer-ring)/16u);residue=f->transfer-residue;
        if(dsync(h,d,(PAGE_BUFFER+i)*PAGE+index*BUFFER_STRIDE,f->transfer,0)) return;
        xhci_i_copy(copy,page(d,PAGE_BUFFER+i)+index*BUFFER_STRIDE,residue);
        if(!queue_report(h,d,i)) (void)doorbell(h,slot,dci);
        if(residue) deliver(h,d,i,copy,residue);
        return;
    }
    if(iso_event(h,(uint32_t)h->slot_device[slot]-1u,dci,pointer)) return;
    if(stream_event(h,(uint32_t)h->slot_device[slot]-1u,dci,pointer,code,residue)) return;
    pipe_event(h,(uint32_t)h->slot_device[slot]-1u,dci,code,residue,pointer);
}

/* Consumes posted events. Never blocks. Unknown event types are ignored. */
static int pump(struct xhcih *h)
{
    struct xhci_device *x=h->x;uint32_t n,w[4],i,type,offset,control;uint8_t *event;int r;
    if(h->dead) return XHCI_CONTROLLER_ERROR;
    if((r=xhci_i_health(x))!=0) goto fatal;
    for(n=0;n<EVENTS_PER_PUMP;++n) {
        offset=XHCI_EVENT_OFFSET+x->event_index*16u;event=(uint8_t *)x->dma.cpu+offset;
        if((r=xhci_i_sync(x,&x->dma,offset,16u,0))!=0) goto fatal;
        control=xhci_i_get32(event+12);
        if((control&1u)!=x->event_cycle) return XHCI_OK;
        for(i=0;i<3u;++i) w[i]=xhci_i_get32(event+i*4u);
        w[3]=control;type=(control>>10)&63u;
        if((r=xhci_i_ack(x))!=0) goto fatal;
        if(type==EV_TRANSFER) transfer_event(h,w);
        else if(type==EV_COMMAND) {
            uint64_t pointer=(uint64_t)w[0]|((uint64_t)w[1]<<32);
            if(h->command_pending && pointer==h->command_pointer) {
                h->command_code=w[2]>>24;h->command_slot=w[3]>>24;h->command_pending=0;
            }
        } else if(type==EV_PORT) h->port_dirty=1;
    }
    return XHCI_OK;
fatal:
    h->dead=1;h->last_error=r;return r;
}

/* One command ring TRB; returns XHCI_COMPLETION_ERROR for a refused command. A
 * command that never completes means the controller is unusable. */
static int command(struct xhcih *h,uint32_t type,uint64_t parameter,uint32_t control,uint32_t *slot)
{
    struct xhci_device *x=h->x;uint8_t *ring=x->dma.cpu,*p;uint32_t offset;uint64_t start;int r;
    if(h->dead) return XHCI_CONTROLLER_ERROR;
    if(x->command_index>=XHCI_COMMAND_TRBS-1u) {
        uint32_t link=XHCI_COMMAND_OFFSET+(XHCI_COMMAND_TRBS-1u)*16u;
        trb(ring+link,x->dma.bus+XHCI_COMMAND_OFFSET,0,((uint32_t)TRB_LINK<<10)|2u|x->command_cycle);
        if((r=xhci_i_sync(x,&x->dma,link,16u,1))!=0) return r;
        x->command_index=0;x->command_cycle^=1u;
    }
    offset=XHCI_COMMAND_OFFSET+x->command_index*16u;p=ring+offset;
    trb(p,parameter,0,(type<<10)|control|(x->command_cycle^1u));
    if((r=xhci_i_sync(x,&x->dma,offset,16u,1))!=0) return r;
    xhci_i_put32(p+12,(type<<10)|control|x->command_cycle);
    if((r=xhci_i_sync(x,&x->dma,offset+12u,4u,1))!=0) return r;
    h->command_pointer=x->dma.bus+offset;h->command_pending=1;++x->command_index;
    if((r=xhci_i_write(x,x->doorbell_base,0))!=0) return r;
    start=now_us(h);
    while(h->command_pending) {
        if((r=pump(h))!=0) return r;
        if(!h->command_pending) break;
        if(now_us(h)-start>=COMMAND_US) { h->dead=1;return h->last_error=XHCI_TIMEOUT; }
        h->sink.sleep_us(h->sink.context,100u);
    }
    if(slot) *slot=h->command_slot;
    return h->command_code==CC_SUCCESS?XHCI_OK:XHCI_COMPLETION_ERROR;
}
static uint32_t slot_ep(const struct xhcih_device *d,uint32_t dci)
{ return ((uint32_t)d->slot<<24)|(dci<<16); }

/* Returns EP0 to a usable state after a STALL, error or timeout. */
static int ep0_recover(struct xhcih *h,struct xhcih_device *d)
{
    uint32_t state;uint64_t dequeue;int r;
    if(dsync(h,d,h->stride,4u,0)) return XHCI_IO;
    state=xhci_i_get32(page(d,PAGE_OUTPUT)+h->stride)&7u;
    if(state==2u) r=command(h,CMD_RESET_EP,0,slot_ep(d,1u),0);
    else if(state==1u) r=command(h,15u,0,slot_ep(d,1u),0);       /* Stop Endpoint */
    else r=XHCI_OK;
    if(r) return r;
    if(d->ep0_index>=RING_TRBS-1u) {
        d->ep0_index=0;d->ep0_cycle^=1u;
        dequeue=bus(d,PAGE_EP0);
    } else dequeue=bus(d,PAGE_EP0)+d->ep0_index*16u;
    /* Invalidate anything the failed TD left ahead of the new position. */
    xhci_i_zero(page(d,PAGE_EP0),RING_TRBS*16u);
    d->ep0_index=(uint32_t)((dequeue-bus(d,PAGE_EP0))/16u);
    {
        uint32_t i;
        for(i=0;i<RING_TRBS;++i)
            xhci_i_put32(page(d,PAGE_EP0)+i*16u+12u,d->ep0_cycle^1u);
    }
    if(dsync(h,d,PAGE_EP0*PAGE,RING_TRBS*16u,1)) return XHCI_IO;
    return command(h,CMD_SET_DEQUEUE,dequeue|d->ep0_cycle,slot_ep(d,1u),0);
}

/* Control transfer on EP0. IN data is left in the device's data page; OUT data
 * must be placed there by the caller. *actual receives the IN byte count. */
static int control(struct xhcih *h,struct xhcih_device *d,uint32_t request_type,uint32_t request,
                   uint32_t value,uint32_t index,uint32_t length,uint32_t *actual)
{
    uint32_t offset,cycle,first,first_cycle,in=request_type&0x80u;uint64_t start;int r;
    if(length>PAGE || h->dead || !d->used) return XHCI_INVALID;
    if(in && length) {
        xhci_i_zero(page(d,PAGE_DATA),length);
        if(dsync(h,d,PAGE_DATA*PAGE,length,1)) return XHCI_IO;
    } else if(length && dsync(h,d,PAGE_DATA*PAGE,length,1)) return XHCI_IO;
    first=ring_next(h,d,PAGE_EP0,&d->ep0_index,&d->ep0_cycle,&first_cycle);
    trb((uint8_t *)d->dma.cpu+first,
        (uint64_t)request_type|((uint64_t)request<<8)|((uint64_t)value<<16)|((uint64_t)index<<32)|
        ((uint64_t)length<<48),8u,
        ((uint32_t)TRB_SETUP<<10)|(1u<<6)|((length?(in?3u:2u):0u)<<16)|(first_cycle^1u));
    h->transfer_data=0;
    if(length) {
        offset=ring_next(h,d,PAGE_EP0,&d->ep0_index,&d->ep0_cycle,&cycle);
        trb((uint8_t *)d->dma.cpu+offset,bus(d,PAGE_DATA),length,
            ((uint32_t)TRB_DATA<<10)|(in?(1u<<16)|(1u<<2):0u)|cycle);
        if(dsync(h,d,offset,16u,1)) return XHCI_IO;
        h->transfer_data=d->dma.bus+offset;
    }
    offset=ring_next(h,d,PAGE_EP0,&d->ep0_index,&d->ep0_cycle,&cycle);
    trb((uint8_t *)d->dma.cpu+offset,0,0,
        ((uint32_t)TRB_STATUS<<10)|(1u<<5)|((length&&in)?0u:(1u<<16))|cycle);
    h->transfer_status=d->dma.bus+offset;
    if(dsync(h,d,offset,16u,1) || dsync(h,d,first,16u,1)) return XHCI_IO;
    h->transfer_slot=d->slot;h->transfer_pending=1;h->transfer_short=0;h->transfer_residue=0;h->transfer_code=0;
    xhci_i_put32((uint8_t *)d->dma.cpu+first+12u,xhci_i_get32((uint8_t *)d->dma.cpu+first+12u)^1u);
    if(dsync(h,d,first+12u,4u,1) || doorbell(h,d->slot,1u)) { h->transfer_pending=0;return XHCI_IO; }
    start=now_us(h);
    while(h->transfer_pending) {
        if((r=pump(h))!=0) { h->transfer_pending=0;return r; }
        if(!h->transfer_pending) break;
        if(now_us(h)-start>=TRANSFER_US) {
            h->transfer_pending=0;
            if(ep0_recover(h,d)) d->ep0_broken=1;
            return XHCI_TIMEOUT;
        }
        h->sink.sleep_us(h->sink.context,100u);
    }
    if(h->transfer_code!=CC_SUCCESS && h->transfer_code!=CC_SHORT) {
        if(ep0_recover(h,d)) d->ep0_broken=1;
        return XHCI_COMPLETION_ERROR;
    }
    if(in && length && dsync(h,d,PAGE_DATA*PAGE,length,0)) return XHCI_IO;
    if(actual) *actual=length-(h->transfer_short?h->transfer_residue:0u);
    return XHCI_OK;
}
static int get(struct xhcih *h,struct xhcih_device *d,uint32_t type,uint32_t request,
               uint32_t value,uint32_t index,uint32_t length,uint32_t need)
{
    uint32_t actual=0;int r=control(h,d,type,request,value,index,length,&actual);
    return r?r:actual<need?XHCI_BAD_EVENT:XHCI_OK;
}

/* ---------------------------------------------------------------- contexts */
static uint8_t *input(struct xhcih *h,struct xhcih_device *d,uint32_t n)
{ return page(d,PAGE_INPUT)+(size_t)n*h->stride; }
/* Input slot context = a copy of the output slot context. */
static int input_from_output(struct xhcih *h,struct xhcih_device *d,uint32_t add)
{
    uint32_t i;
    xhci_i_zero(page(d,PAGE_INPUT),PAGE);
    if(dsync(h,d,PAGE_OUTPUT*PAGE,h->stride,0)) return XHCI_IO;
    xhci_i_put32(input(h,d,0)+4,add);
    for(i=0;i<16u;i+=4u) xhci_i_put32(input(h,d,1)+i,xhci_i_get32(page(d,PAGE_OUTPUT)+i));
    xhci_i_put32(input(h,d,1)+12,0);
    return XHCI_OK;
}
static int input_command(struct xhcih *h,struct xhcih_device *d,uint32_t type)
{
    if(dsync(h,d,PAGE_INPUT*PAGE,PAGE,1)) return XHCI_IO;
    return command(h,type,bus(d,PAGE_INPUT),(uint32_t)d->slot<<24,0);
}
static int address_device(struct xhcih *h,struct xhcih_device *d)
{
    uint8_t *slot,*ep0;
    xhci_i_zero(page(d,PAGE_INPUT),PAGE);
    xhci_i_put32(input(h,d,0)+4,3u);
    slot=input(h,d,1);ep0=input(h,d,2);
    xhci_i_put32(slot,d->route|((uint32_t)d->speed<<20)|(1u<<27));
    xhci_i_put32(slot+4,(uint32_t)d->root_port<<16);
    xhci_i_put32(slot+8,(uint32_t)d->tt_slot|((uint32_t)d->tt_port<<8));
    xhci_i_put32(ep0+4,(d->ep0_packet<<16)|(4u<<3)|(3u<<1));
    xhci_i_put64(ep0+8,bus(d,PAGE_EP0)|1u);
    xhci_i_put32(ep0+16,8u);
    return input_command(h,d,CMD_ADDRESS);
}
static uint32_t interval(uint32_t speed,uint32_t b)
{
    uint32_t v,e=0;
    if(!b) b=1;
    if(speed>=3u) { if(b>16u) b=16u;return b-1u; }          /* 125 us exponent */
    v=b*8u;while(v>1u) { v>>=1;++e; }                        /* floor(log2(8*ms)) */
    return e<3u?3u:e>10u?10u:e;
}
static void endpoint_context(struct xhcih *h,struct xhcih_device *d,uint32_t i)
{
    struct xhcih_interface *f=&d->iface[i];uint8_t *ep=input(h,d,f->dci+1u);
    xhci_i_put32(ep,(uint32_t)f->interval<<16);
    xhci_i_put32(ep+4,((uint32_t)f->mps<<16)|(7u<<3)|(3u<<1));
    xhci_i_put64(ep+8,bus(d,PAGE_RING+i)|1u);
    xhci_i_put32(ep+16,(uint32_t)f->mps|((uint32_t)f->mps<<16));
}

/* ---------------------------------------------------------------- HID reports */
static int32_t range_of(const struct shz_hid_layout *l,uint32_t usage,int32_t *minimum)
{
    uint32_t i;
    for(i=0;i<l->count;++i) if(l->fields[i].page==1u && l->fields[i].usage==usage) {
        *minimum=l->fields[i].minimum;return l->fields[i].maximum;
    }
    *minimum=0;return 0;
}
static void deliver(struct xhcih *h,struct xhcih_device *d,uint32_t i,const uint8_t *r,uint32_t n)
{
    struct xhcih_interface *f=&d->iface[i];struct xhcih_pointer p;
    ++h->reports;
    if(f->kind==XHCIH_HID) {
        if(h->sink.hid_input) h->sink.hid_input(h->sink.context,f->handle,r,n);
        return;
    }
    if(f->kind==XHCIH_KEYBOARD) {
        if(n>=8u && h->sink.keyboard) h->sink.keyboard(h->sink.context,f->id,r);
        return;
    }
    xhci_i_zero(&p,sizeof(p));
    if(f->kind==XHCIH_BOOT_MOUSE) {
        if(n<3u) return;
        p.buttons=r[0]&31u;p.x=(int8_t)r[1];p.y=(int8_t)r[2];
        if(n>=4u) p.wheel=(int8_t)r[3];
    } else {
        struct shz_hid_value v[SHZ_HID_FIELDS];size_t count=0,k;uint32_t axes=0;
        const struct shz_hid_layout *l=&h->layout[f->layout];
        if(shz_hid_decode(l,r,n,v,SHZ_HID_FIELDS,&count)!=SHZ_DRIVER_OK) return;
        for(k=0;k<count;++k) {
            if(v[k].page==1u && v[k].usage==0x30u) { p.x=v[k].value;p.absolute=!(v[k].flags&4u);axes|=1u; }
            else if(v[k].page==1u && v[k].usage==0x31u) { p.y=v[k].value;axes|=2u; }
            else if(v[k].page==1u && v[k].usage==0x38u) p.wheel=v[k].value;
            else if(v[k].page==9u && v[k].usage>=1u && v[k].usage<=5u && v[k].value)
                p.buttons|=(uint8_t)(1u<<(v[k].usage-1u));
        }
        /* A report without axes (another report ID of this interface) is not pointer input. */
        if(axes!=3u) return;
        if(p.absolute) { p.x_max=range_of(l,0x30u,&p.x_min);p.y_max=range_of(l,0x31u,&p.y_min); }
    }
    if(h->sink.pointer) h->sink.pointer(h->sink.context,f->id,&p);
}

/* ---------------------------------------------------------------- attach / detach */
static void gone_interface(struct xhcih *h,struct xhcih_interface *f)
{
    if(f->kind==XHCIH_HID) {
        if(f->handle>0 && h->sink.hid_detach) h->sink.hid_detach(h->sink.context,f->handle);
        f->handle=0;
    } else if(f->queued_on && h->sink.detached) h->sink.detached(h->sink.context,f->id);
    f->queued_on=0;
}
static void gone_function(struct xhcih *h,struct xhcih_function *fn)
{
    if(fn->cls && fn->cls->detach) fn->cls->detach(fn->cls->context,fn);
    fn->cls=0;
    (void)h;
}
static void release_function(struct xhcih *h,struct xhcih_function *fn)
{
    uint32_t i;
    for(i=0;i<XHCIH_FN_ENDPOINTS;++i)
        if(fn->pipe[i].buffer.cpu) h->x->ops.release(h->x->ops.context,&fn->pipe[i].buffer);
    if(fn->dma.cpu) h->x->ops.release(h->x->ops.context,&fn->dma);
    if(fn->bulk.cpu) h->x->ops.release(h->x->ops.context,&fn->bulk);
    if(fn->iso.area.cpu) h->x->ops.release(h->x->ops.context,&fn->iso.area);
    if(fn->stream.area.cpu) h->x->ops.release(h->x->ops.context,&fn->stream.area);
    xhci_i_zero(fn,sizeof(*fn));
}
static void detach(struct xhcih *h,uint32_t index)
{
    struct xhcih_device *d=&h->device[index];uint32_t i;int r=XHCI_OK;
    if(!d->used || d->gone) return;
    d->gone=1;
    for(i=1;i<=XHCIH_HUB_PORTS;++i) if(d->child[i]) detach(h,d->child[i]-1u);
    for(i=0;i<d->interfaces;++i) {
        struct xhcih_interface *f=&d->iface[i];
        gone_interface(h,f);
        if(f->kind==XHCIH_MOUSE) h->layout_used[f->layout]=0;
    }
    for(i=0;i<XHCIH_FUNCTIONS;++i)
        if(h->function[i].used && h->function[i].device==index) gone_function(h,&h->function[i]);
    if(d->slot) {
        h->slot_device[d->slot]=0;
        r=command(h,CMD_DISABLE,0,(uint32_t)d->slot<<24,0);
        if(r!=XHCI_TIMEOUT && !h->dead) {
            xhci_i_put64((uint8_t *)h->x->dma.cpu+d->slot*8u,0);
            (void)xhci_i_sync(h->x,&h->x->dma,d->slot*8u,8u,1);
        }
    }
    if(d->parent) h->device[d->parent-1u].child[d->parent_port]=0;
    else if(h->port_child[d->root_port]==index+1u) h->port_child[d->root_port]=0;
    /* A controller that no longer answers may still own the context pages. */
    if(!h->dead && r!=XHCI_TIMEOUT) {
        for(i=0;i<XHCIH_FUNCTIONS;++i)
            if(h->function[i].used && h->function[i].device==index) release_function(h,&h->function[i]);
        h->x->ops.release(h->x->ops.context,&d->dma);
        xhci_i_zero(d,sizeof(*d));
    }
}

struct candidate { uint32_t number,subclass,protocol,report_bytes,address,mps,interval; };
/* HID alternate-0 interfaces with an interrupt-IN endpoint. */
static uint32_t candidates(const uint8_t *raw,uint32_t total,struct candidate *out,uint32_t max)
{
    uint32_t pos=0,len,n=0,in_hid=0;struct candidate c;
    xhci_i_zero(&c,sizeof(c));
    while(pos+2u<=total) {
        len=raw[pos];
        if(len<2u || len>total-pos) break;
        if(raw[pos+1]==4u && len>=9u) {
            if(in_hid && c.address && n<max) out[n++]=c;
            in_hid=raw[pos+5]==3u && !raw[pos+3];
            xhci_i_zero(&c,sizeof(c));
            c.number=raw[pos+2];c.subclass=raw[pos+6];c.protocol=raw[pos+7];
        } else if(in_hid && raw[pos+1]==0x21u && len>=9u) {
            if(raw[pos+6]==0x22u) c.report_bytes=rd16(raw+pos+7);
        } else if(in_hid && raw[pos+1]==5u && len>=7u) {
            if(!c.address && (raw[pos+3]&3u)==3u && (raw[pos+2]&0x80u)) {
                c.address=raw[pos+2];c.mps=rd16(raw+pos+4)&0x7ffu;c.interval=raw[pos+6];
            }
        }
        pos+=len;
    }
    if(in_hid && c.address && n<max) out[n++]=c;
    return n;
}

static uint32_t report_bytes_of(const struct shz_hid_layout *l)
{
    uint32_t k,bytes=0;
    for(k=0;k<l->report_count;++k) {
        uint32_t n=(l->reports[k].bits+7u)/8u+l->numbered;
        if(n>bytes) bytes=n;
    }
    return bytes;
}
static int setup_hid(struct xhcih *h,struct xhcih_device *d,const struct candidate *c,uint32_t count)
{
    uint32_t i,k,maximum=1u,add=1u;int r;
    for(i=0;i<count && d->interfaces<XHCIH_INTERFACES;++i) {
        struct xhcih_interface *f=&d->iface[d->interfaces];uint32_t dci=(c[i].address&15u)*2u+1u,bytes;
        xhci_i_zero(f,sizeof(*f));
        if(!(c[i].address&15u) || !c[i].mps || c[i].mps>BUFFER_STRIDE || (add&(1u<<dci))) continue;
        f->number=(uint8_t)c[i].number;f->dci=(uint8_t)dci;f->mps=(uint16_t)c[i].mps;
        f->transfer=f->mps;f->interval=(uint16_t)interval(d->speed,c[i].interval);
        if(c[i].subclass==1u && c[i].protocol==1u) {
            /* SET_PROTOCOL(boot); SET_IDLE(0) is optional and often stalled. */
            if(control(h,d,0x21,0x0b,0,c[i].number,0,0)) continue;
            (void)control(h,d,0x21,0x0a,0,c[i].number,0,0);
            f->kind=XHCIH_KEYBOARD;f->leds=0xffu;
            if(f->transfer<8u) f->transfer=8u;
        } else {
            const uint32_t length=c[i].report_bytes;
            int have=length && length<=SHZ_HID_DESCRIPTOR_MAX && !get(h,d,0x81,6,0x2200,c[i].number,length,length);
            int parsed=have && shz_hid_parse_report(page(d,PAGE_DATA),length,&h->scratch)==SHZ_DRIVER_OK;
            for(k=0;k<XHCIH_LAYOUTS && h->layout_used[k];++k) {}
            /* a touch screen often describes a mouse too: the sink reads both, this path only the mouse */
            const int touch=parsed && h->scratch.touchscreen && h->sink.hid_attach;
            if(parsed && h->scratch.pointer && !touch && k<XHCIH_LAYOUTS) {
                xhci_i_copy(&h->layout[k],&h->scratch,sizeof(h->scratch));
                f->kind=XHCIH_MOUSE;f->layout=(uint8_t)k;h->layout_used[k]=1;
                bytes=report_bytes_of(&h->scratch);
                if(bytes>f->transfer && bytes<=BUFFER_STRIDE) f->transfer=(uint16_t)bytes;
                (void)control(h,d,0x21,0x0a,0,c[i].number,0,0);
            } else if(!touch && c[i].subclass==1u && c[i].protocol==2u &&
                      !control(h,d,0x21,0x0b,0,c[i].number,0,0)) {
                f->kind=XHCIH_BOOT_MOUSE;
                if(f->transfer<4u) f->transfer=4u;
            } else if(have && h->sink.hid_attach) {
                bytes=parsed?report_bytes_of(&h->scratch):0;
                f->id=++h->next_id;
                f->handle=h->sink.hid_attach(h->sink.context,page(d,PAGE_DATA),length,d->vendor,d->product,f->id);
                if(f->handle<=0) continue;
                f->kind=XHCIH_HID;f->number=(uint8_t)c[i].number;
                if(bytes>f->transfer && bytes<=BUFFER_STRIDE) f->transfer=(uint16_t)bytes;
                (void)control(h,d,0x21,0x0a,0,c[i].number,0,0);
            } else continue;
        }
        f->cycle=1u;add|=1u<<dci;if(dci>maximum) maximum=dci;
        ++d->interfaces;                /* detach() now returns its layout */
        if(d->ep0_broken) return XHCI_IO;
    }
    if(!d->interfaces) return XHCI_UNSUPPORTED;
    if((r=input_from_output(h,d,add))!=0) return r;
    xhci_i_put32(input(h,d,1),(xhci_i_get32(input(h,d,1))&~(31u<<27))|(maximum<<27));
    for(i=0;i<d->interfaces;++i) endpoint_context(h,d,i);
    if((r=input_command(h,d,CMD_CONFIGURE))!=0) return r;
    for(i=0;i<d->interfaces;++i) {
        struct xhcih_interface *f=&d->iface[i];
        if(!f->id) f->id=++h->next_id;
        f->queued_on=1;
        for(k=0;k<QUEUE_DEPTH;++k) if((r=queue_report(h,d,i))!=0) return r;
        if((r=doorbell(h,d->slot,f->dci))!=0) return r;
        ++h->attached;
        if(h->sink.attached && f->kind!=XHCIH_HID)
            h->sink.attached(h->sink.context,f->id,f->kind==XHCIH_KEYBOARD,d->root_port,d->vendor,d->product);
    }
    return XHCI_OK;
}

static int setup_hub(struct xhcih *h,struct xhcih_device *d,uint32_t protocol)
{
    uint8_t *data=page(d,PAGE_DATA);uint32_t i;int r;const int super=d->speed>=4u;
    if(d->depth>=DEPTH_MAX) return XHCI_UNSUPPORTED;
    /* A SuperSpeed hub has its own descriptor and must be told how deep it sits before it routes (USB 3.2, 10.16). */
    if(super) {
        if((r=get(h,d,0xa0,6,0x2a00,0,12,7))!=0) return r;
    } else if((r=get(h,d,0xa0,6,0x2900,0,8,7))!=0) return r;
    d->hub_ports=data[2]>XHCIH_HUB_PORTS?XHCIH_HUB_PORTS:data[2];
    d->power_good=data[5];
    d->ttt=d->speed==3u?(uint8_t)((rd16(data+3)>>5)&3u):0u;
    (void)protocol;                     /* alternate 0 keeps a single TT */
    if((r=input_from_output(h,d,1u))!=0) return r;
    xhci_i_put32(input(h,d,1),xhci_i_get32(input(h,d,1))|(1u<<26));
    xhci_i_put32(input(h,d,1)+4,(xhci_i_get32(input(h,d,1)+4)&0x00ffffffu)|((uint32_t)d->hub_ports<<24));
    xhci_i_put32(input(h,d,1)+8,(xhci_i_get32(input(h,d,1)+8)&~(3u<<16))|((uint32_t)d->ttt<<16));
    if((r=input_command(h,d,CMD_CONFIGURE))!=0) return r;
    d->hub=1;
    if(super && (r=control(h,d,0x20,12,d->depth,0,0,0))!=0) return r;              /* SET_HUB_DEPTH */
    for(i=1;i<=d->hub_ports;++i) if((r=control(h,d,0x23,3,8,i,0,0))!=0) return r;
    delay(h,(uint32_t)d->power_good*2000u+100000u);
    h->next_hub_us=0;
    return XHCI_OK;
}

/* ---------------------------------------------------------------- function classes (usb_function.h) */
#define FN_INTERFACES 8u
#define FN_BOUNCE XHCIH_FN_ENDPOINTS            /* page of fn->dma after the rings */

/* Alternate-0 interfaces of a configuration with their endpoints. */
static uint32_t interfaces_of(const uint8_t *raw,uint32_t total,struct xhcih_usb_interface *out,uint32_t max)
{
    uint32_t pos=0,len,n=0;struct xhcih_usb_interface *cur=0;
    while(pos+2u<=total) {
        len=raw[pos];
        if(len<2u || len>total-pos) break;
        if(raw[pos+1]==4u && len>=9u) {
            cur=0;
            if(!raw[pos+3] && n<max) {
                cur=&out[n++];xhci_i_zero(cur,sizeof(*cur));
                cur->number=raw[pos+2];cur->klass=raw[pos+5];cur->subclass=raw[pos+6];cur->protocol=raw[pos+7];
            }
        } else if(cur && raw[pos+1]==5u && len>=7u && cur->endpoint_count<XHCIH_FN_ENDPOINTS) {
            struct xhcih_usb_endpoint *e=&cur->endpoint[cur->endpoint_count++];
            e->address=raw[pos+2];e->attributes=raw[pos+3];
            e->max_packet=(uint16_t)(rd16(raw+pos+4)&0x7ffu);e->interval=raw[pos+6];
        }
        pos+=len;
    }
    return n;
}
static const struct xhcih_class *claimant(struct xhcih *h,const struct xhcih_usb_id *id,
                                          const struct xhcih_usb_interface *intf)
{
    uint32_t i;
    for(i=0;i<h->sink.class_count;++i) {
        const struct xhcih_class *c=h->sink.classes[i];
        if(c && c->claim && c->claim(c->context,id,intf)) return c;
    }
    return 0;
}
static int hid_claimed(const struct xhcih_device *d,uint32_t number)
{
    uint32_t i;
    for(i=0;i<d->interfaces;++i) if(d->iface[i].number==number) return 1;
    return 0;
}
/* Claims and configures the interfaces of a new device that HID did not take. Only a dead controller is an error:
 * a class that cannot be set up must not take the device's keyboard down with it. */
static int setup_functions(struct xhcih *h,struct xhcih_device *d,uint32_t device,
                           const struct xhcih_usb_id *id,uint32_t total)
{
    struct xhcih_usb_interface list[FN_INTERFACES];
    struct xhcih_function *fresh[XHCIH_FUNCTIONS];
    uint32_t which[XHCIH_FUNCTIONS];
    uint32_t n,i,k,e,made=0,add=1u,maximum=1u,endpoints=0;
    n=interfaces_of(h->config,total,list,FN_INTERFACES);
    for(i=0;i<d->interfaces;++i) { add|=1u<<d->iface[i].dci;if(d->iface[i].dci>maximum) maximum=d->iface[i].dci; }
    {
        const uint32_t configured=add;
        for(i=0;i<n && made<XHCIH_FUNCTIONS;++i) {
            const struct xhcih_usb_interface *intf=&list[i];
            const struct xhcih_class *cls;struct xhcih_function *fn=0;
            if(hid_claimed(d,intf->number) || !(cls=claimant(h,id,intf))) continue;
            for(k=0;k<XHCIH_FUNCTIONS && !fn;++k) if(!h->function[k].used) fn=&h->function[k];
            if(!fn) break;
            xhci_i_zero(fn,sizeof(*fn));
            if(!h->x->ops.allocate(h->x->ops.context,XHCIH_FN_PAGES*PAGE,PAGE,
                                   (h->x->hccparams1&1u)?UINT64_MAX:UINT32_MAX,&fn->dma)) break;
            xhci_i_zero(fn->dma.cpu,XHCIH_FN_PAGES*PAGE);
            (void)xhci_i_sync(h->x,&fn->dma,0,XHCIH_FN_PAGES*PAGE,1);
            fn->h=h;fn->cls=cls;fn->device=(uint8_t)device;fn->number=intf->number;
            for(e=0;e<intf->endpoint_count && fn->pipes<XHCIH_FN_ENDPOINTS;++e) {
                const struct xhcih_usb_endpoint *ep=&intf->endpoint[e];
                uint32_t type=ep->attributes&3u,dci=(ep->address&15u)*2u+(ep->address>>7);
                struct xhcih_fn_pipe *p;
                if((type!=2u && type!=3u) || !(ep->address&15u) || !ep->max_packet || ep->max_packet>1024u ||
                   (add&(1u<<dci))) continue;                /* isochronous and duplicates are not configured */
                p=&fn->pipe[fn->pipes++];
                p->address=ep->address;p->dci=(uint8_t)dci;p->type=(uint8_t)type;p->mps=ep->max_packet;
                p->interval=type==3u?(uint16_t)interval(d->speed,ep->interval):0u;
                p->cycle=1u;
                add|=1u<<dci;if(dci>maximum) maximum=dci;
            }
            if(!fn->pipes && !cls->alternates) { release_function(h,fn);continue; }
            fn->used=1;which[made]=i;fresh[made++]=fn;
        }
        if(!made) return h->dead?h->last_error:XHCI_OK;
        /* Only the new endpoints are added; the HID ones are already running. */
        if(input_from_output(h,d,(add&~configured)|1u)) goto refused;
        endpoints=add&~configured;
    }
    {
        uint32_t entries=xhci_i_get32(input(h,d,1))>>27;
        if(entries>maximum) maximum=entries;
    }
    xhci_i_put32(input(h,d,1),(xhci_i_get32(input(h,d,1))&~(31u<<27))|(maximum<<27));
    for(k=0;k<made;++k) for(i=0;i<fresh[k]->pipes;++i) {
        const struct xhcih_fn_pipe *p=&fresh[k]->pipe[i];uint8_t *ep=input(h,d,p->dci+1u);
        const uint32_t type=(uint32_t)p->type|((p->address&0x80u)?4u:0u);
        xhci_i_put32(ep,(uint32_t)p->interval<<16);
        xhci_i_put32(ep+4,((uint32_t)p->mps<<16)|(type<<3)|(3u<<1));
        xhci_i_put64(ep+8,(fresh[k]->dma.bus+(uint64_t)i*PAGE)|1u);
        xhci_i_put32(ep+16,(uint32_t)p->mps|(p->type==3u?(uint32_t)p->mps<<16:0u));
    }
    if(endpoints && input_command(h,d,CMD_CONFIGURE)) goto refused;
    for(k=0;k<made;++k) {
        struct xhcih_function *fn=fresh[k];const struct xhcih_class *cls=fn->cls;
        if(cls->attach && cls->attach(cls->context,fn,id,&list[which[k]],h->config,total)) {
            fn->cls=0;                       /* its endpoints stay configured and idle until unplug */
            for(i=0;i<fn->pipes;++i) fn->pipe[i].listening=0;
        }
    }
    return h->dead?h->last_error:XHCI_OK;
refused:
    for(k=0;k<made;++k) release_function(h,fresh[k]);
    return h->dead?h->last_error:XHCI_OK;
}

/* Publishes one Normal TRB (IOC, interrupt on short packet) and returns its bus address. */
static uint64_t pipe_trb(struct xhcih *h,struct xhcih_function *fn,uint32_t i,uint64_t data,uint32_t length,
                         uint32_t *slot_index)
{
    struct xhcih_fn_pipe *p=&fn->pipe[i];uint32_t cycle,offset;uint8_t *t;
    offset=ring_next_in(h,&fn->dma,i,&p->index,&p->cycle,&cycle);
    if(slot_index) *slot_index=(offset-i*PAGE)/16u;
    t=(uint8_t *)fn->dma.cpu+offset;
    trb(t,data,length,((uint32_t)TRB_NORMAL<<10)|(1u<<5)|(1u<<2)|(cycle^1u));
    if(xhci_i_sync(h->x,&fn->dma,offset,16u,1)) return 0;
    xhci_i_put32(t+12,xhci_i_get32(t+12)^1u);
    if(xhci_i_sync(h->x,&fn->dma,offset+12u,4u,1)) return 0;
    return fn->dma.bus+offset;
}
static int queue_listen(struct xhcih *h,struct xhcih_function *fn,uint32_t i)
{
    struct xhcih_fn_pipe *p=&fn->pipe[i];uint32_t next=p->index>=RING_TRBS-1u?0u:p->index;
    return pipe_trb(h,fn,i,p->buffer.bus+(uint64_t)next*p->stride,p->mps,0)?XHCI_OK:XHCI_IO;
}
/* Back to a clean running ring after a timeout (code 0), stall or transfer error. */
static int pipe_reset(struct xhcih *h,struct xhcih_function *fn,uint32_t i,uint32_t code)
{
    struct xhcih_device *d=&h->device[fn->device];struct xhcih_fn_pipe *p=&fn->pipe[i];int r;
    r=command(h,code?CMD_RESET_EP:15u,0,slot_ep(d,p->dci),0);
    if(r && code) return r;
    xhci_i_zero((uint8_t *)fn->dma.cpu+(size_t)i*PAGE,RING_TRBS*16u);
    if(xhci_i_sync(h->x,&fn->dma,(size_t)i*PAGE,RING_TRBS*16u,1)) return XHCI_IO;
    p->index=0;p->cycle=1u;p->done_count=0;p->done_head=0;
    if((r=command(h,CMD_SET_DEQUEUE,(fn->dma.bus+(uint64_t)i*PAGE)|1u,slot_ep(d,p->dci),0))!=0) return r;
    if(code==CC_STALL) (void)control(h,d,0x02,1,0,p->address,0,0);      /* clear ENDPOINT_HALT */
    return XHCI_OK;
}
static struct xhcih_fn_pipe *pipe_of(struct xhcih_function *fn,uint8_t endpoint,uint32_t *index)
{
    uint32_t i;
    for(i=0;i<fn->pipes;++i) if(fn->pipe[i].address==endpoint) { *index=i;return &fn->pipe[i]; }
    return 0;
}
static int usable(const struct xhcih_function *fn)
{ return fn && fn->used && !fn->h->dead && !fn->h->device[fn->device].gone; }

int xhcih_fn_control(struct xhcih_function *fn,uint8_t request_type,uint8_t request,uint16_t value,uint16_t index,
                     void *data,uint16_t length,uint32_t *actual)
{
    struct xhcih *h;struct xhcih_device *d;uint32_t got=0;int r;
    if(!usable(fn) || length>PAGE || (length && !data)) return XHCI_INVALID;
    h=fn->h;d=&h->device[fn->device];
    if(!(request_type&0x80u) && length) xhci_i_copy(page(d,PAGE_DATA),data,length);
    if((r=control(h,d,request_type,request,value,index,length,&got))!=0) return r;
    if((request_type&0x80u) && got) xhci_i_copy(data,page(d,PAGE_DATA),got);
    if(actual) *actual=got;
    return XHCI_OK;
}
int xhcih_fn_listen(struct xhcih_function *fn,uint8_t endpoint)
{
    struct xhcih *h;struct xhcih_fn_pipe *p;uint32_t i,k,stride=64u,bytes;
    if(!usable(fn) || !(endpoint&0x80u) || !(p=pipe_of(fn,endpoint,&i))) return XHCI_INVALID;
    if(p->listening) return XHCI_OK;
    h=fn->h;
    while(stride<p->mps) stride<<=1;           /* power of two: no buffer crosses a 64 KiB boundary */
    bytes=((RING_TRBS-1u)*stride+PAGE-1u)&~(PAGE-1u);
    if(!p->buffer.cpu && !h->x->ops.allocate(h->x->ops.context,bytes,PAGE,
                                             (h->x->hccparams1&1u)?UINT64_MAX:UINT32_MAX,&p->buffer))
        return XHCI_NO_MEMORY;
    xhci_i_zero(p->buffer.cpu,bytes);
    if(xhci_i_sync(h->x,&p->buffer,0,bytes,1)) return XHCI_IO;
    p->stride=(uint16_t)stride;p->listening=1;p->done_count=0;p->done_head=0;
    for(k=0;k<QUEUE_DEPTH;++k) if(queue_listen(h,fn,i)) return XHCI_IO;
    return doorbell(h,h->device[fn->device].slot,p->dci);
}
int xhcih_fn_bulk(struct xhcih_function *fn,uint8_t endpoint,void *data,uint32_t length,uint32_t *actual,
                  uint32_t timeout_us)
{
    struct xhcih *h;struct xhcih_fn_pipe *p;uint32_t i,total=0,most,in=endpoint&0x80u;uint8_t *bounce;int r;
    struct xhci_dma *area;size_t offset;uint32_t room=PAGE;
    if(!usable(fn) || length>XHCIH_FN_TRANSFER_MAX || (length && !data) || !(p=pipe_of(fn,endpoint,&i)) ||
       p->listening) return XHCI_INVALID;
    h=fn->h;
    if(h->sync_pending) return XHCI_INVALID;       /* one synchronous transfer at a time */
    area=&fn->dma;offset=(size_t)FN_BOUNCE*PAGE;
    if(length>PAGE && !fn->bulk.cpu && !fn->no_bulk &&
       !h->x->ops.allocate(h->x->ops.context,XHCIH_FN_TRANSFER_MAX,PAGE,
                           (h->x->hccparams1&1u)?UINT64_MAX:UINT32_MAX,&fn->bulk)) {
        xhci_i_zero(&fn->bulk,sizeof(fn->bulk));fn->no_bulk=1;  /* page-sized pieces still work */
    }
    if(fn->bulk.cpu) { area=&fn->bulk;offset=0;room=XHCIH_FN_TRANSFER_MAX; }
    most=room-room%p->mps;                          /* whole packets, so only the device ends a transfer early */
    do {
        uint32_t chunk=length-total>most?most:length-total,got,edge;uint64_t start,at;
        /* the large buffer is filled front to back; a TRB must not cross a 64 KiB boundary */
        if(room!=PAGE) offset=total;
        edge=0x10000u-(uint32_t)((area->bus+offset)&0xffffu);
        if(chunk>edge) chunk=edge;
        bounce=(uint8_t *)area->cpu+offset;
        if(!in && chunk) xhci_i_copy(bounce,(const uint8_t *)data+total,chunk);
        if(chunk && xhci_i_sync(h->x,area,offset,chunk,1)) return XHCI_IO;
        h->sync_slot=h->device[fn->device].slot;h->sync_dci=p->dci;h->sync_code=0;h->sync_residue=0;
        at=pipe_trb(h,fn,i,area->bus+offset,chunk,0);
        if(!at) return XHCI_IO;
        h->sync_pointer=at;h->sync_pending=1;
        if(doorbell(h,h->sync_slot,p->dci)) { h->sync_pending=0;return XHCI_IO; }
        start=now_us(h);
        while(h->sync_pending) {
            if((r=pump(h))!=0) { h->sync_pending=0;return r; }
            if(!h->sync_pending) break;
            if(now_us(h)-start>=timeout_us) {
                h->sync_pending=0;
                (void)pipe_reset(h,fn,i,0);
                return XHCI_TIMEOUT;
            }
            h->sink.sleep_us(h->sink.context,100u);
        }
        if(h->sync_code!=CC_SUCCESS && h->sync_code!=CC_SHORT) {
            (void)pipe_reset(h,fn,i,h->sync_code);
            return XHCI_COMPLETION_ERROR;
        }
        if(h->sync_residue>chunk) return XHCI_BAD_EVENT;
        got=chunk-h->sync_residue;
        if(in && got) {
            if(xhci_i_sync(h->x,area,offset,got,0)) return XHCI_IO;
            xhci_i_copy((uint8_t *)data+total,bounce,got);
        }
        total+=got;
        if(got<chunk || !chunk) break;
    } while(total<length);
    if(actual) *actual=total;
    return XHCI_OK;
}
int xhcih_fn_iso_open(struct xhcih_function *fn,uint8_t alternate,uint8_t endpoint,uint16_t max_packet,
                      uint8_t b_interval)
{
    struct xhcih *h;struct xhcih_device *d;uint32_t dci,k,i,entries,exponent,b=b_interval;uint8_t *ep;int r;
    if(!usable(fn) || fn->iso.open || (endpoint&0x80u) || !(endpoint&15u) || !max_packet ||
       max_packet>XHCIH_ISO_PACKET_MAX) return XHCI_INVALID;
    h=fn->h;d=&h->device[fn->device];dci=(uint32_t)(endpoint&15u)*2u;
    for(i=0;i<d->interfaces;++i) if(d->iface[i].dci==dci) return XHCI_INVALID;
    for(k=0;k<XHCIH_FUNCTIONS;++k) {
        const struct xhcih_function *o=&h->function[k];
        if(!o->used || o->device!=fn->device) continue;
        if(o->iso.open && o->iso.dci==dci) return XHCI_INVALID;
        for(i=0;i<o->pipes;++i) if(o->pipe[i].dci==dci) return XHCI_INVALID;
    }
    if(!fn->iso.area.cpu && !h->x->ops.allocate(h->x->ops.context,ISO_BYTES,PAGE,
                                                (h->x->hccparams1&1u)?UINT64_MAX:UINT32_MAX,&fn->iso.area))
        return XHCI_NO_MEMORY;
    xhci_i_zero(fn->iso.area.cpu,ISO_BYTES);
    if(xhci_i_sync(h->x,&fn->iso.area,0,ISO_BYTES,1)) return XHCI_IO;
    if((r=control(h,d,0x01,11,alternate,fn->number,0,0))!=0) return r;          /* SET_INTERFACE */
    if((r=input_from_output(h,d,(1u<<dci)|1u))!=0) return r;
    entries=xhci_i_get32(input(h,d,1))>>27;
    if(dci>entries) entries=dci;
    xhci_i_put32(input(h,d,1),(xhci_i_get32(input(h,d,1))&~(31u<<27))|(entries<<27));
    if(!b) b=1;
    if(b>16u) b=16u;
    exponent=d->speed>=3u?b-1u:b+2u;                                  /* periods of 125 us, as a power of two */
    if(exponent>15u) exponent=15u;
    ep=input(h,d,dci+1u);
    xhci_i_put32(ep,exponent<<16);
    xhci_i_put32(ep+4,((uint32_t)max_packet<<16)|(1u<<3));             /* isochronous OUT, no retries */
    xhci_i_put64(ep+8,fn->iso.area.bus|1u);
    xhci_i_put32(ep+16,(uint32_t)max_packet|((uint32_t)max_packet<<16));
    if((r=input_command(h,d,CMD_CONFIGURE))!=0) return r;
    fn->iso.dci=(uint8_t)dci;fn->iso.mps=max_packet;fn->iso.index=0;fn->iso.cycle=1u;fn->iso.queued=0;
    fn->iso.open=1;
    return XHCI_OK;
}
int xhcih_fn_iso_write(struct xhcih_function *fn,const void *data,uint32_t length)
{
    struct xhcih *h;struct xhcih_iso *iso;size_t buffer,offset;uint8_t *area,*t;
    if(!usable(fn) || !fn->iso.open || !data || !length || length>fn->iso.mps) return XHCI_INVALID;
    h=fn->h;iso=&fn->iso;area=iso->area.cpu;
    if(iso->queued>=XHCIH_ISO_DEPTH) return XHCI_NO_MEMORY;
    buffer=PAGE+(size_t)(iso->sequence%ISO_BUFFERS)*XHCIH_ISO_PACKET_MAX;
    xhci_i_copy(area+buffer,data,length);
    if(xhci_i_sync(h->x,&iso->area,buffer,length,1)) return XHCI_IO;
    if(iso->index>=ISO_TRBS-1u) {
        offset=(ISO_TRBS-1u)*16u;
        trb(area+offset,iso->area.bus,0,((uint32_t)TRB_LINK<<10)|2u|iso->cycle);
        if(xhci_i_sync(h->x,&iso->area,offset,16u,1)) return XHCI_IO;
        iso->index=0;iso->cycle^=1u;
    }
    offset=(size_t)iso->index*16u;t=area+offset;
    /* Start Isoch ASAP, interrupt on completion */
    trb(t,iso->area.bus+buffer,length,0x80000000u|((uint32_t)TRB_ISOCH<<10)|(1u<<5)|(iso->cycle^1u));
    if(xhci_i_sync(h->x,&iso->area,offset,16u,1)) return XHCI_IO;
    xhci_i_put32(t+12,xhci_i_get32(t+12)^1u);
    if(xhci_i_sync(h->x,&iso->area,offset+12u,4u,1)) return XHCI_IO;
    ++iso->index;++iso->queued;++iso->sequence;
    return XHCI_OK;
}
int xhcih_fn_iso_start(struct xhcih_function *fn)
{
    if(!usable(fn) || !fn->iso.open) return XHCI_INVALID;
    return doorbell(fn->h,fn->h->device[fn->device].slot,fn->iso.dci);
}
uint32_t xhcih_fn_iso_queued(const struct xhcih_function *fn) { return fn && fn->used?fn->iso.queued:0u; }
void xhcih_fn_iso_close(struct xhcih_function *fn)
{
    struct xhcih *h;struct xhcih_device *d;struct xhcih_iso *iso;
    if(!fn || !fn->used || !fn->iso.open) return;
    h=fn->h;d=&h->device[fn->device];iso=&fn->iso;
    iso->open=0;
    if(!usable(fn)) return;                  /* unplugged: the buffers go with the function */
    (void)command(h,CMD_STOP_EP,0,slot_ep(d,iso->dci),0);
    (void)control(h,d,0x01,11,0,fn->number,0,0);
    if(input_from_output(h,d,1u)) return;
    xhci_i_put32(input(h,d,0),1u<<iso->dci);   /* drop the endpoint */
    if(input_command(h,d,CMD_CONFIGURE)) return;    /* the controller may still use the buffers: keep them */
    h->x->ops.release(h->x->ops.context,&iso->area);
    xhci_i_zero(&iso->area,sizeof(iso->area));
    iso->queued=0;
}
int xhcih_fn_same_device(const struct xhcih_function *a,const struct xhcih_function *b)
{ return a && b && a->used && b->used && a->h==b->h && a->device==b->device; }
int xhcih_fn_iso_reset(struct xhcih_function *fn)
{
    struct xhcih *h;struct xhcih_device *d;int r;
    if(!usable(fn) || !fn->iso.open) return XHCI_INVALID;
    h=fn->h;d=&h->device[fn->device];
    (void)command(h,CMD_STOP_EP,0,slot_ep(d,fn->iso.dci),0);          /* refused when already stopped */
    xhci_i_zero(fn->iso.area.cpu,ISO_TRBS*16u);
    if(xhci_i_sync(h->x,&fn->iso.area,0,ISO_TRBS*16u,1)) return XHCI_IO;
    fn->iso.index=0;fn->iso.cycle=1u;fn->iso.queued=0;
    if((r=command(h,CMD_SET_DEQUEUE,fn->iso.area.bus|1u,slot_ep(d,fn->iso.dci),0))!=0) return r;
    return XHCI_OK;
}
/* Queues the transfer that fills `buffer`. */
static int stream_queue(struct xhcih *h,struct xhcih_function *fn,uint32_t buffer)
{
    struct xhcih_stream *s=&fn->stream;uint8_t *area=s->area.cpu,*t;size_t offset;
    uint32_t packets=(s->max+s->packet-1u)/s->packet,tbc=0,tlbpc,control;
    if(s->index>=ISO_TRBS-1u) {
        offset=(ISO_TRBS-1u)*16u;
        trb(area+offset,s->area.bus,0,((uint32_t)TRB_LINK<<10)|2u|s->cycle);
        if(xhci_i_sync(h->x,&s->area,offset,16u,1)) return XHCI_IO;
        s->index=0;s->cycle^=1u;
    }
    /* transfer burst count and last burst packet count (xHCI 4.11.2.3): bursts exist only at SuperSpeed */
    if(!packets) packets=1;
    if(s->superspeed) {
        tbc=(packets+s->burst)/(s->burst+1u)-1u;
        tlbpc=packets%(s->burst+1u);tlbpc=tlbpc?tlbpc-1u:s->burst;
    } else tlbpc=packets-1u;
    offset=(size_t)s->index*16u;t=area+offset;
    /* Start Isoch ASAP, interrupt on completion and on short packet; the cycle bit is set last */
    control=0x80000000u|((uint32_t)TRB_ISOCH<<10)|(1u<<5)|(1u<<2)|(tbc<<7)|(tlbpc<<16);
    trb(t,s->area.bus+PAGE+(uint64_t)buffer*STREAM_STRIDE,s->max,control|(s->cycle^1u));
    if(xhci_i_sync(h->x,&s->area,offset,16u,1)) return XHCI_IO;
    xhci_i_put32(t+12,control|s->cycle);
    if(xhci_i_sync(h->x,&s->area,offset+12u,4u,1)) return XHCI_IO;
    s->buffer_of[s->index]=(uint8_t)buffer;++s->index;++s->outstanding;
    return XHCI_OK;
}
int xhcih_fn_stream_open(struct xhcih_function *fn,uint8_t alternate,uint8_t endpoint,uint16_t max_packet,
                         uint8_t burst,uint32_t payload,uint8_t b_interval)
{
    struct xhcih *h;struct xhcih_device *d;struct xhcih_stream *s;
    uint32_t dci,k,i,entries,exponent,b=b_interval;uint8_t *ep;int r;
    if(!usable(fn) || fn->stream.open || !(endpoint&0x80u) || !(endpoint&15u) || !max_packet || max_packet>1024u ||
       !payload || payload>XHCIH_STREAM_PAYLOAD_MAX || burst>15u || payload>(uint32_t)max_packet*(burst+1u))
        return XHCI_INVALID;
    h=fn->h;d=&h->device[fn->device];s=&fn->stream;dci=(uint32_t)(endpoint&15u)*2u+1u;
    for(i=0;i<d->interfaces;++i) if(d->iface[i].dci==dci) return XHCI_INVALID;
    for(k=0;k<XHCIH_FUNCTIONS;++k) {
        const struct xhcih_function *o=&h->function[k];
        if(!o->used || o->device!=fn->device) continue;
        if(o->stream.open && o->stream.dci==dci) return XHCI_INVALID;
        for(i=0;i<o->pipes;++i) if(o->pipe[i].dci==dci) return XHCI_INVALID;
    }
    if(!s->area.cpu && !h->x->ops.allocate(h->x->ops.context,STREAM_BYTES,PAGE,
                                           (h->x->hccparams1&1u)?UINT64_MAX:UINT32_MAX,&s->area))
        return XHCI_NO_MEMORY;
    xhci_i_zero(s->area.cpu,STREAM_BYTES);
    if(xhci_i_sync(h->x,&s->area,0,STREAM_BYTES,1)) return XHCI_IO;
    if((r=control(h,d,0x01,11,alternate,fn->number,0,0))!=0) return r;          /* SET_INTERFACE */
    if((r=input_from_output(h,d,(1u<<dci)|1u))!=0) return r;
    entries=xhci_i_get32(input(h,d,1))>>27;
    if(dci>entries) entries=dci;
    xhci_i_put32(input(h,d,1),(xhci_i_get32(input(h,d,1))&~(31u<<27))|(entries<<27));
    if(!b) b=1;
    if(b>16u) b=16u;
    exponent=d->speed>=3u?b-1u:b+2u;
    if(exponent>15u) exponent=15u;
    ep=input(h,d,dci+1u);
    xhci_i_put32(ep,exponent<<16);
    xhci_i_put32(ep+4,((uint32_t)max_packet<<16)|((uint32_t)burst<<8)|(5u<<3));  /* isochronous IN, no retries */
    xhci_i_put64(ep+8,s->area.bus|1u);
    xhci_i_put32(ep+16,payload|(payload<<16));
    if((r=input_command(h,d,CMD_CONFIGURE))!=0) return r;
    s->dci=(uint8_t)dci;s->address=endpoint;s->packet=max_packet;s->burst=burst;s->max=payload;
    s->superspeed=d->speed>=4u;s->index=0;s->cycle=1u;s->outstanding=0;s->done_head=s->done_count=0;s->open=1;
    for(i=0;i<XHCIH_STREAM_BUFFERS;++i) if((r=stream_queue(h,fn,i))!=0) return r;
    return doorbell(h,d->slot,dci);
}
void xhcih_fn_stream_close(struct xhcih_function *fn)
{
    struct xhcih *h;struct xhcih_device *d;struct xhcih_stream *s;
    if(!fn || !fn->used || !fn->stream.open) return;
    h=fn->h;d=&h->device[fn->device];s=&fn->stream;
    s->open=0;
    if(!usable(fn)) return;                  /* unplugged: the buffers go with the function */
    (void)command(h,CMD_STOP_EP,0,slot_ep(d,s->dci),0);
    (void)control(h,d,0x01,11,0,fn->number,0,0);
    if(input_from_output(h,d,1u)) return;
    xhci_i_put32(input(h,d,0),1u<<s->dci);   /* drop the endpoint */
    if(input_command(h,d,CMD_CONFIGURE)) return;    /* the controller may still use the buffers: keep them */
    h->x->ops.release(h->x->ops.context,&s->area);
    xhci_i_zero(&s->area,sizeof(s->area));
}
/* Hands finished transfers to the class and queues their buffers again. */
static void service_stream(struct xhcih *h,struct xhcih_function *fn)
{
    struct xhcih_stream *s=&fn->stream;uint32_t n,queued=0;
    for(n=s->done_count;n && s->open && s->done_count && fn->cls;--n) {
        const uint32_t buffer=s->done[s->done_head].buffer,length=s->done[s->done_head].length;
        s->done_head=(uint8_t)((s->done_head+1u)%XHCIH_STREAM_BUFFERS);--s->done_count;
        if(length) {
            if(xhci_i_sync(h->x,&s->area,PAGE+(size_t)buffer*STREAM_STRIDE,length,0)) return;
            if(fn->cls->data)
                fn->cls->data(fn->cls->context,fn,s->address,
                              (const uint8_t *)s->area.cpu+PAGE+(size_t)buffer*STREAM_STRIDE,length);
        }
        if(!s->open || stream_queue(h,fn,buffer)) break;
        ++queued;
    }
    if(queued && usable(fn)) (void)doorbell(h,h->device[fn->device].slot,s->dci);
}
void xhcih_fn_set_user(struct xhcih_function *fn,void *user) { if(fn) fn->user=user; }
void *xhcih_fn_user(const struct xhcih_function *fn) { return fn?fn->user:0; }

static void service_functions(struct xhcih *h)
{
    uint32_t k,i,n;
    for(k=0;k<XHCIH_FUNCTIONS && !h->dead;++k) {
        struct xhcih_function *fn=&h->function[k];
        if(!usable(fn) || !fn->cls) continue;
        for(i=0;i<fn->pipes && !h->dead;++i) {
            struct xhcih_fn_pipe *p=&fn->pipe[i];
            if(!p->listening) continue;
            if(p->recover) {
                const uint32_t code=p->recover;uint32_t q;
                p->recover=0;
                if(++p->recoveries>RECOVERY_MAX || pipe_reset(h,fn,i,code)) { p->listening=0;continue; }
                for(q=0;q<QUEUE_DEPTH;++q) if(queue_listen(h,fn,i)) break;
                (void)doorbell(h,h->device[fn->device].slot,p->dci);
                continue;
            }
            for(n=p->done_count;n && p->done_count && fn->cls;--n) {
                const uint32_t index=p->done_index[p->done_head],length=p->done_length[p->done_head];
                p->done_head=(uint8_t)((p->done_head+1u)&15u);--p->done_count;
                if(xhci_i_sync(h->x,&p->buffer,(size_t)index*p->stride,p->mps,0)) break;
                xhci_i_copy(h->packet,(uint8_t *)p->buffer.cpu+(size_t)index*p->stride,length);
                if(!queue_listen(h,fn,i)) (void)doorbell(h,h->device[fn->device].slot,p->dci);
                if(length && fn->cls->data) fn->cls->data(fn->cls->context,fn,p->address,h->packet,length);
            }
        }
        if(fn->stream.open && usable(fn)) service_stream(h,fn);
        if(fn->cls && fn->cls->poll && usable(fn)) fn->cls->poll(fn->cls->context,fn);
    }
}

int xhcih_hid_output(struct xhcih *h,uint32_t id,int numbered,const uint8_t *report,uint32_t length)
{
    uint32_t n,i;
    if(!h || !report || !length || length>64u) return XHCI_INVALID;
    for(n=0;n<XHCIH_DEVICES;++n) {
        struct xhcih_device *d=&h->device[n];
        for(i=0;d->used && !d->gone && i<d->interfaces;++i) {
            struct xhcih_interface *f=&d->iface[i];
            if(f->id!=id || !f->queued_on || d->ep0_broken) continue;
            xhci_i_copy(page(d,PAGE_DATA),report,length);
            return control(h,d,0x21,0x09,0x0200u|(numbered?report[0]:0u),f->number,length,0);
        }
    }
    return XHCI_INVALID;
}

/* Addresses and configures the device that was just reset on a port. */
static int enumerate(struct xhcih *h,uint32_t root_port,uint32_t parent,uint32_t parent_port,
                     uint32_t speed,uint32_t *stage)
{
    struct xhcih_device *d,*p=parent?&h->device[parent-1u]:0;uint8_t *data;
    struct candidate c[XHCIH_INTERFACES];uint32_t index,i,slot=0,total,value,count,klass,protocol,wanted;int r;
    struct xhcih_usb_id id;
    *stage=1;
    for(index=0;index<XHCIH_DEVICES && h->device[index].used;++index) {}
    if(index==XHCIH_DEVICES) return XHCI_NO_MEMORY;
    d=&h->device[index];xhci_i_zero(d,sizeof(*d));
    if(!h->x->ops.allocate(h->x->ops.context,XHCIH_DEVICE_PAGES*PAGE,PAGE,
                           (h->x->hccparams1&1u)?UINT64_MAX:UINT32_MAX,&d->dma)) return XHCI_NO_MEMORY;
    xhci_i_zero(d->dma.cpu,XHCIH_DEVICE_PAGES*PAGE);
    d->used=1;d->speed=(uint8_t)speed;d->root_port=(uint8_t)root_port;d->ep0_cycle=1;
    if(p) {
        uint32_t shift=(uint32_t)p->depth*4u;
        d->parent=(uint8_t)parent;d->parent_port=(uint8_t)parent_port;d->depth=(uint8_t)(p->depth+1u);
        d->route=p->route|(parent_port<<shift);
        if(speed<3u) {              /* low/full speed below a high-speed hub uses its TT */
            if(p->speed==3u) { d->tt_slot=p->slot;d->tt_port=(uint8_t)parent_port; }
            else { d->tt_slot=p->tt_slot;d->tt_port=p->tt_port; }
        }
        p->child[parent_port]=(uint8_t)(index+1u);
    } else h->port_child[root_port]=(uint8_t)(index+1u);
    d->ep0_packet=speed>=4u?512u:speed==3u?64u:8u;
    if(dsync(h,d,0,XHCIH_DEVICE_PAGES*PAGE,1)) { r=XHCI_IO;goto fail; }
    *stage=2;
    if((r=command(h,CMD_ENABLE,0,(uint32_t)h->port_type[root_port]<<16,&slot))!=0) goto fail;
    if(!slot || slot>h->x->enabled_slots) { r=XHCI_BAD_EVENT;goto fail; }
    d->slot=(uint8_t)slot;h->slot_device[slot]=(uint8_t)(index+1u);
    xhci_i_put64((uint8_t *)h->x->dma.cpu+slot*8u,bus(d,PAGE_OUTPUT));
    if((r=xhci_i_sync(h->x,&h->x->dma,slot*8u,8u,1))!=0) goto fail;
    *stage=3;
    if((r=address_device(h,d))!=0) goto fail;
    delay(h,10000u);
    data=page(d,PAGE_DATA);
    *stage=4;
    if((r=get(h,d,0x80,6,0x0100,0,8,8))!=0) goto fail;
    value=data[7];
    if(speed==1u && value!=d->ep0_packet && (value==8u || value==16u || value==32u || value==64u)) {
        d->ep0_packet=value;
        xhci_i_zero(page(d,PAGE_INPUT),PAGE);
        xhci_i_put32(input(h,d,0)+4,2u);
        xhci_i_put32(input(h,d,2)+4,value<<16);
        if((r=input_command(h,d,CMD_EVALUATE))!=0) goto fail;
    }
    if((r=get(h,d,0x80,6,0x0100,0,18,18))!=0) goto fail;
    klass=data[4];protocol=data[6];
    d->vendor=(uint16_t)rd16(data+8);d->product=(uint16_t)rd16(data+10);
    id.vendor=d->vendor;id.product=d->product;id.bcd_device=(uint16_t)rd16(data+12);
    id.device_class=data[4];id.device_subclass=data[5];id.device_protocol=data[6];id.speed=(uint8_t)speed;
    *stage=5;
    if((r=get(h,d,0x80,6,0x0200,0,9,9))!=0) goto fail;
    total=rd16(data+2);value=data[5];
    if(data[1]!=2u || total<9u) { r=XHCI_BAD_EVENT;goto fail; }
    if(total>PAGE) total=PAGE;
    if((r=get(h,d,0x80,6,0x0200,0,total,total))!=0) goto fail;
    count=candidates(data,total,c,XHCIH_INTERFACES);
    xhci_i_copy(h->config,data,total);       /* DATA is reused by the class requests below */
    wanted=count;
    if(klass!=9u && !wanted) {
        struct xhcih_usb_interface list[FN_INTERFACES];
        const uint32_t n=interfaces_of(h->config,total,list,FN_INTERFACES);
        for(i=0;i<n;++i) if(claimant(h,&id,&list[i])) wanted=1;
    }
    if(klass!=9u && !wanted) return XHCI_OK;  /* no driver: stays addressed, unused */
    *stage=6;
    if((r=control(h,d,0x00,9,value,0,0,0))!=0) goto fail;
    *stage=7;
    if(klass==9u) r=setup_hub(h,d,protocol);
    else {
        r=count?setup_hid(h,d,c,count):XHCI_UNSUPPORTED;
        if(!r || r==XHCI_UNSUPPORTED) r=setup_functions(h,d,index,&id,total);
    }
    if(!r || r==XHCI_UNSUPPORTED) return XHCI_OK;
fail:
    for(i=0;i<d->interfaces;++i) d->iface[i].queued_on=0;
    detach(h,index);
    return r;
}

/* ---------------------------------------------------------------- root ports */
static int port_write(struct xhcih *h,uint32_t port,uint32_t state,uint32_t set)
{ return xhci_i_write(h->x,port_reg(h->x,port),(state&PORT_KEEP)|set); }
static void failed(struct xhcih *h,uint32_t port,int error,uint32_t stage)
{
    ++h->failures;h->last_error=error;
    if(h->sink.failed) h->sink.failed(h->sink.context,port,error,stage);
}
static void root_port(struct xhcih *h,uint32_t port)
{
    uint32_t s,stage=0,speed;uint64_t start;int r;
    if(xhci_i_read(h->x,port_reg(h->x,port),&s) || s==UINT32_MAX) return;
    if(s&PORT_CHANGES) (void)port_write(h,port,s,s&PORT_CHANGES);
    if(!(s&PORT_CCS) || (s&PORT_CSC)) {
        if(h->port_child[port]) detach(h,h->port_child[port]-1u);
        h->port_attempts[port]=0;
        if(!(s&PORT_CCS)) return;
    }
    if(h->port_child[port] || h->port_attempts[port]>=ATTEMPTS) return;
    delay(h,100000u);                                              /* connect debounce */
    if(xhci_i_read(h->x,port_reg(h->x,port),&s) || !(s&PORT_CCS)) return;
    ++h->port_attempts[port];
    /* A USB 3 port trains its link and enables itself; only when it has not, is it reset like a USB 2 port. */
    if(h->port_major[port]!=3u || !(s&PORT_PED)) {
        (void)port_write(h,port,s,(s&PORT_CHANGES)|PORT_PR);
        start=now_us(h);
        for(;;) {
            if(xhci_i_read(h->x,port_reg(h->x,port),&s)) return;
            if(!(s&PORT_CCS)) return;
            if((s&PORT_PRC) && !(s&PORT_PR)) break;
            if(now_us(h)-start>=500000u) { failed(h,port,XHCI_TIMEOUT,0);return; }
            h->sink.sleep_us(h->sink.context,1000u);
        }
    }
    (void)port_write(h,port,s,s&PORT_CHANGES);
    speed=(s>>10)&15u;
    if(!(s&PORT_PED) || speed<1u || (speed>3u && h->port_major[port]!=3u)) { failed(h,port,XHCI_UNSUPPORTED,0);return; }
    delay(h,20000u);                                               /* reset recovery */
    r=enumerate(h,port,0,0,speed,&stage);
    if(r) failed(h,port,r,stage);
    else if(h->port_child[port]) h->port_attempts[port]=0;
}
static void scan_root(struct xhcih *h)
{
    uint32_t port;
    for(port=1;port<=h->x->max_ports && port<XHCIH_PORTS && !h->dead;++port)
        if(h->port_major[port]) root_port(h,port);
}

/* ---------------------------------------------------------------- hubs */
static void hub_port(struct xhcih *h,uint32_t index,uint32_t port)
{
    struct xhcih_device *d=&h->device[index];uint32_t status,change,speed,stage=0;uint64_t start;int r;
    const int super=d->speed>=4u;
    if(get(h,d,0xa3,0,0,port,4,4)) return;
    status=rd16(page(d,PAGE_DATA));change=rd16(page(d,PAGE_DATA)+2);
    if(change&1u) {
        if(control(h,d,0x23,1,16,port,0,0)) return;
        if(d->child[port]) detach(h,d->child[port]-1u);
        d->attempts[port]=0;
    }
    if(super) {                     /* C_OVER_CURRENT, C_PORT_RESET, C_BH_RESET, C_LINK_STATE, C_CONFIG_ERROR */
        if(change&8u) (void)control(h,d,0x23,1,19,port,0,0);
        if(change&16u) (void)control(h,d,0x23,1,20,port,0,0);
        if(change&32u) (void)control(h,d,0x23,1,29,port,0,0);
        if(change&64u) (void)control(h,d,0x23,1,25,port,0,0);
        if(change&128u) (void)control(h,d,0x23,1,26,port,0,0);
        /* A link stuck in SS.Inactive or compliance only leaves it by a warm reset (BH_PORT_RESET). */
        if((((status>>5)&15u)==6u || ((status>>5)&15u)==10u) && d->attempts[port]<ATTEMPTS) {
            ++d->attempts[port];
            (void)control(h,d,0x23,3,28,port,0,0);
            return;
        }
    } else if(change&2u) (void)control(h,d,0x23,1,17,port,0,0);
    if(!(status&1u)) {
        if(d->child[port]) detach(h,d->child[port]-1u);
        d->attempts[port]=0;return;
    }
    if(d->child[port] || d->attempts[port]>=ATTEMPTS) return;
    delay(h,100000u);
    ++d->attempts[port];
    if(control(h,d,0x23,3,4,port,0,0)) return;                    /* PORT_RESET */
    start=now_us(h);
    for(;;) {
        h->sink.sleep_us(h->sink.context,10000u);
        if(get(h,d,0xa3,0,0,port,4,4)) return;
        status=rd16(page(d,PAGE_DATA));change=rd16(page(d,PAGE_DATA)+2);
        if(change&16u) break;
        if(now_us(h)-start>=800000u) { failed(h,d->root_port,XHCI_TIMEOUT,0);return; }
    }
    (void)control(h,d,0x23,1,20,port,0,0);                        /* C_PORT_RESET */
    if(!(status&1u) || !(status&2u)) return;
    speed=super?4u:(status&0x200u)?2u:(status&0x400u)?3u:1u;
    delay(h,20000u);
    r=enumerate(h,d->root_port,index+1u,port,speed,&stage);
    if(r) failed(h,d->root_port,r,stage);
    else if(d->child[port]) d->attempts[port]=0;
}
static void scan_hubs(struct xhcih *h)
{
    uint32_t i,port;
    for(i=0;i<XHCIH_DEVICES && !h->dead;++i)
        for(port=1;h->device[i].used && h->device[i].hub && !h->device[i].gone &&
                   port<=h->device[i].hub_ports && !h->dead;++port) hub_port(h,i,port);
}

/* ---------------------------------------------------------------- deferred endpoint work */
static void recover(struct xhcih *h,struct xhcih_device *d,uint32_t i)
{
    struct xhcih_interface *f=&d->iface[i];uint32_t code=f->recover,k;int r;
    f->recover=0;
    if(++f->recoveries>RECOVERY_MAX) { gone_interface(h,f);return; }
    r=command(h,CMD_RESET_EP,0,slot_ep(d,f->dci),0);
    if(r) return;
    xhci_i_zero(page(d,PAGE_RING+i),RING_TRBS*16u);
    if(dsync(h,d,(PAGE_RING+i)*PAGE,RING_TRBS*16u,1)) return;
    f->index=0;f->cycle=1;
    if(command(h,CMD_SET_DEQUEUE,bus(d,PAGE_RING+i)|1u,slot_ep(d,f->dci),0)) return;
    if(code==CC_STALL) (void)control(h,d,0x02,1,0,0x80u|(f->dci>>1),0,0); /* clear ENDPOINT_HALT */
    for(k=0;k<QUEUE_DEPTH;++k) if(queue_report(h,d,i)) return;
    (void)doorbell(h,d->slot,f->dci);
}
static void service_interfaces(struct xhcih *h)
{
    uint32_t n,i;
    for(n=0;n<XHCIH_DEVICES && !h->dead;++n) {
        struct xhcih_device *d=&h->device[n];
        for(i=0;d->used && i<d->interfaces && !h->dead;++i) {
            struct xhcih_interface *f=&d->iface[i];
            if(!f->queued_on) continue;
            if(f->recover) recover(h,d,i);
            if(f->kind==XHCIH_HID && f->queued_on && h->sink.hid_poll) h->sink.hid_poll(h->sink.context,f->handle);
            if(f->kind==XHCIH_KEYBOARD && f->leds!=h->leds && !d->ep0_broken) {
                f->leds=(uint8_t)h->leds;
                page(d,PAGE_DATA)[0]=(uint8_t)h->leds;
                (void)control(h,d,0x21,0x09,0x0200,f->number,1,0);      /* SET_REPORT(output) */
            }
        }
    }
}

/* ---------------------------------------------------------------- host */
/* Supported Protocol capabilities: the USB 2 and USB 3 root ports and their slot types. */
static int protocols(struct xhcih *h)
{
    struct xhci_device *x=h->x;uint32_t offset=(x->hccparams1>>16)*4u,header,ports,slot,next,i,count=0;
    int found=0;
    while(offset && ++count<=256u) {
        if(xhci_i_read(x,offset,&header)) return XHCI_IO;
        next=((header>>8)&255u)*4u;
        if((header&255u)==2u && ((header>>24)==2u || (header>>24)==3u)) {
            if(xhci_i_read(x,offset+8u,&ports) || xhci_i_read(x,offset+12u,&slot)) return XHCI_IO;
            for(i=ports&255u;i && i<(ports&255u)+((ports>>8)&255u) && i<XHCIH_PORTS;++i) {
                h->port_major[i]=(uint8_t)(header>>24);h->port_type[i]=(uint8_t)(slot&31u);found=1;
            }
        }
        if(!next) break;
        offset+=next;
    }
    return found?XHCI_OK:XHCI_UNSUPPORTED;
}
int xhcih_open(struct xhcih *h,struct xhci_device *x,const struct xhcih_sink *sink)
{
    uint32_t port,s;int r,powered=0;
    if(!h || !x || !sink || !sink->sleep_us || x->state!=XHCI_READY || !x->host_mode) return XHCI_INVALID;
    xhci_i_zero(h,sizeof(*h));h->x=x;h->sink=*sink;
    h->stride=(x->hccparams1&4u)?64u:32u;
    if((r=protocols(h))!=0) return r;
    for(port=1;port<=x->max_ports && port<XHCIH_PORTS;++port) {
        if(xhci_i_read(x,port_reg(x,port),&s) || (s&PORT_PP)) continue;
        (void)port_write(h,port,s,PORT_PP);powered=1;
    }
    delay(h,powered?120000u:20000u);
    scan_root(h);scan_hubs(h);
    h->port_dirty=0;
    return h->dead?h->last_error:XHCI_OK;
}
int xhcih_poll(struct xhcih *h)
{
    uint64_t now;
    if(!h || !h->x || h->dead) return XHCI_CONTROLLER_ERROR;
    if(pump(h)) return h->last_error;
    service_interfaces(h);
    service_functions(h);
    now=now_us(h);
    if(h->port_dirty || now>=h->next_scan_us) {
        h->port_dirty=0;h->next_scan_us=now+1000000u;
        scan_root(h);
    }
    now=now_us(h);
    if(now>=h->next_hub_us) { scan_hubs(h);h->next_hub_us=now_us(h)+400000u; }
    return h->dead?h->last_error:XHCI_OK;
}
void xhcih_set_leds(struct xhcih *h,uint32_t leds)
{ if(h) h->leds=leds&7u; }
int xhcih_close(struct xhcih *h)
{
    uint32_t i,k;int r;
    if(!h || !h->x) return XHCI_INVALID;
    for(i=0;i<XHCIH_DEVICES;++i) for(k=0;h->device[i].used && k<h->device[i].interfaces;++k)
        gone_interface(h,&h->device[i].iface[k]);
    for(i=0;i<XHCIH_FUNCTIONS;++i) if(h->function[i].used) gone_function(h,&h->function[i]);
    h->dead=1;
    r=xhci_close(h->x);
    if(r==XHCI_QUARANTINED) return r;                   /* DMA lifetime continues */
    for(i=0;i<XHCIH_FUNCTIONS;++i) if(h->function[i].used) release_function(h,&h->function[i]);
    for(i=0;i<XHCIH_DEVICES;++i) if(h->device[i].used) h->x->ops.release(h->x->ops.context,&h->device[i].dma);
    xhci_i_zero(h->device,sizeof(h->device));
    return r;
}
