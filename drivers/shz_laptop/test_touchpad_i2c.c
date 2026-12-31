/* SPDX-License-Identifier: GPL-2.0-only
 * The production LPSS I2C driver, HID-over-I2C transport and touchpad session against a modelled DesignWare register
 * block and modelled I2C targets. No hardware: the model states what this file assumes the hardware does. */
#include "touchpad_i2c.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned checks;
#define C(x) do { ++checks; assert(x); } while(0)

#define DEPTH 16u
/* Mouse collection (ID 1: buttons, X, Y, wheel), a Precision Touchpad collection (ID 4) and the 256-byte vendor feature
 * report such pads carry. */
static const uint8_t ptp[]={
 0x05,1,0x09,2,0xa1,1,0x85,1,0x09,1,0xa1,0,0x05,9,0x19,1,0x29,2,0x15,0,0x25,1,0x75,1,0x95,2,0x81,2,
 0x95,6,0x81,3,0x05,1,0x09,0x30,0x09,0x31,0x09,0x38,0x15,0x81,0x25,0x7f,0x75,8,0x95,3,0x81,6,0xc0,0xc0,
 0x05,0x0d,0x09,5,0xa1,1,0x85,4,0x09,0x22,0xa1,2,0x15,0,0x25,1,0x09,0x47,0x09,0x42,0x95,2,0x75,1,0x81,2,
 0x95,1,0x75,3,0x25,5,0x09,0x51,0x81,2,0x75,1,0x95,3,0x81,3,0x05,1,0x15,0,0x26,0xff,0x0f,0x75,16,0x95,1,
 0x55,0x0e,0x65,0x11,0x09,0x30,0x35,0,0x46,0x90,1,0x81,2,0x46,0x13,1,0x09,0x31,0x81,2,0xc0,
 0x05,0x0d,0x55,0x0c,0x66,1,0x10,0x47,0xff,0xff,0,0,0x27,0xff,0xff,0,0,0x75,16,0x95,1,0x09,0x56,0x81,2,
 0x09,0x54,0x25,0x7f,0x95,1,0x75,8,0x81,2,0x05,9,0x09,1,0x25,1,0x75,1,0x95,1,0x81,2,0x95,7,0x81,3,
 0x06,0,0xff,0x09,0xc5,0x85,5,0x15,0,0x26,0xff,0,0x75,8,0x96,0,1,0xb1,2,0xc0};
static const uint8_t no_mouse[]={ /* digitizer touch screen only */
 0x05,0x0d,0x09,4,0xa1,1,0x85,1,0x09,0x42,0x15,0,0x25,1,0x75,1,0x95,1,0x81,2,0x75,7,0x81,1,
 0x05,1,0x09,0x30,0x09,0x31,0x26,0xff,0x0f,0x75,16,0x95,2,0x81,2,0xc0};

static void put16(uint8_t *p,unsigned v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}

enum kind { HID_DEVICE, OTHER_CHIP };
struct target {
    enum kind kind;
    uint16_t address,desc_reg;
    uint8_t desc[30];
    const uint8_t *report_desc;size_t report_len;
    uint8_t queue[8][8];unsigned queued,head;
    uint8_t replay[8];int replaying;
    int powered,resets,sleeps,commands;
    uint64_t busy_until;          /* NAKs reads while a reset is in progress */
    unsigned nak_next;            /* address NAKs for the next N transactions */
    int nak_reads;                /* every pure read NAKs */
    int nak_data;                 /* NAKs written data bytes */
    unsigned writes,bad_writes;
};
struct model {
    uint32_t regs_con,tar,enable,hcnt,lcnt,hold,mask,raw,abort_source,resets;
    uint32_t caps,comp_type;
    uint32_t tx[DEPTH];unsigned tx_n;
    uint8_t rx[DEPTH];unsigned rx_n;
    int active,reading,stuck;
    uint8_t out[8];unsigned out_n;
    uint8_t response[2048];unsigned response_i;
    struct target *current,*targets[3];unsigned ntargets;
    uint64_t time;
    unsigned reg_writes,data_bytes_written,transactions,reset_cycles;
};

static void hid_init(struct target *t,uint16_t address,uint16_t reg,const uint8_t *rd,size_t n) {
    memset(t,0,sizeof(*t));t->kind=HID_DEVICE;t->address=address;t->desc_reg=reg;t->report_desc=rd;t->report_len=n;
    put16(t->desc,30);put16(t->desc+2,0x100);put16(t->desc+4,(unsigned)n);put16(t->desc+6,0x0021);
    put16(t->desc+8,0x0024);put16(t->desc+10,12);put16(t->desc+12,0x0025);put16(t->desc+16,0x0022);
    put16(t->desc+18,0x0023);put16(t->desc+20,0x06cb);put16(t->desc+22,0xce2d);
}
static void queue_mouse(struct target *t,unsigned buttons,int x,int y,int wheel) {
    uint8_t *p=t->queue[t->queued++];
    assert(t->queued<=8);
    memset(p,0,8);put16(p,7);p[2]=1;p[3]=(uint8_t)buttons;p[4]=(uint8_t)x;p[5]=(uint8_t)y;p[6]=(uint8_t)wheel;
}
/* A STOP after writes only, or the write phase before a repeated START. */
static void target_write(struct model *m,struct target *t) {
    const unsigned reg=m->out_n>=2 ? (unsigned)(m->out[0]|(m->out[1]<<8)):0;
    if(!m->out_n)return;
    ++t->writes;
    if(t->kind==OTHER_CHIP) {
        /* Only the two-byte register selections of the candidate table may ever arrive. */
        if(m->out_n!=2 || (reg!=0x0001 && reg!=0x0020) || !m->reading)++t->bad_writes;
        return;
    }
    if(m->out_n==4 && reg==(unsigned)(t->desc[16]|(t->desc[17]<<8))) {
        ++t->commands;
        if(m->out[3]==8) {t->powered=m->out[2]==0;t->sleeps+=m->out[2]==1;}
        else if(m->out[3]==1) {assert(t->powered);++t->resets;t->queued=t->head=0;t->busy_until=m->time+40000;}
        else ++t->bad_writes;
    } else if(m->out_n!=2 || !m->reading)++t->bad_writes;
}
static void target_read(struct model *m,struct target *t) {
    memset(m->response,0,sizeof(m->response));m->response_i=0;
    if(t->kind==OTHER_CHIP) {memset(m->response,0xff,sizeof(m->response));return;}
    if(m->out_n==2) {
        const unsigned reg=(unsigned)(m->out[0]|(m->out[1]<<8));
        if(reg==t->desc_reg)memcpy(m->response,t->desc,30);
        else if(reg==(unsigned)(t->desc[6]|(t->desc[7]<<8)))memcpy(m->response,t->report_desc,t->report_len);
        else memset(m->response,0xee,sizeof(m->response));
    }
}
/* The input register: consumed only by a read long enough to carry a length. */
static void target_input(struct model *m,struct target *t,uint32_t command) {
    if(t->kind!=HID_DEVICE || (command&SHZ_DW_CMD_STOP))return;
    if(t->replaying)memcpy(m->response,t->replay,8);
    else if(t->head<t->queued)memcpy(m->response,t->queue[t->head++],8);
}
static void abort_bus(struct model *m,uint32_t why) {
    m->raw|=SHZ_DW_INTR_TX_ABRT|SHZ_DW_INTR_STOP_DET;m->abort_source=why;m->tx_n=0;m->active=0;m->current=0;
}
static void step(struct model *m) {
    uint32_t command;unsigned i;struct target *t;
    if(m->stuck || !m->enable || !m->tx_n || (m->raw&SHZ_DW_INTR_TX_ABRT))return;
    command=m->tx[0];
    if((command&SHZ_DW_CMD_READ) && m->rx_n==DEPTH)return;
    memmove(m->tx,m->tx+1,(--m->tx_n)*sizeof(m->tx[0]));
    if(!m->active) {
        m->active=1;m->reading=0;m->out_n=0;m->current=0;++m->transactions;
        for(i=0;i<m->ntargets;i++)if(m->targets[i]->address==m->tar)m->current=m->targets[i];
        t=m->current;
        if(!t || t->nak_next || ((command&SHZ_DW_CMD_READ) && (t->nak_reads || m->time<t->busy_until))) {
            if(t && t->nak_next)--t->nak_next;
            abort_bus(m,SHZ_DW_ABRT_ADDR_NOACK);return;
        }
    }
    t=m->current;
    if(!(command&SHZ_DW_CMD_READ)) {
        assert(!m->reading && m->out_n<sizeof(m->out));
        if(t->nak_data){abort_bus(m,0x08);return;}
        m->out[m->out_n++]=(uint8_t)command;++m->data_bytes_written;
    } else {
        if(!m->reading) {
            /* Write then read must be joined by a repeated START. */
            assert(!m->out_n==!(command&SHZ_DW_CMD_RESTART));
            m->reading=1;target_write(m,t);target_read(m,t);
            if(!m->out_n)target_input(m,t,command);
        } else assert(!(command&SHZ_DW_CMD_RESTART));
        assert(m->rx_n<DEPTH);
        m->rx[m->rx_n++]=m->response[m->response_i++];
    }
    if(command&SHZ_DW_CMD_STOP) {
        assert(!m->tx_n);
        if(!m->reading)target_write(m,t);
        m->raw|=SHZ_DW_INTR_STOP_DET;m->active=0;
    }
}
static uint32_t read32(void *context,uint32_t offset) {
    struct model *m=context;uint32_t v;
    switch(offset) {
    case SHZ_LPSS_CAPS: return m->caps;
    case SHZ_LPSS_RESETS: return m->resets;
    default: break;
    }
    assert(m->resets==SHZ_LPSS_RESETS_RELEASE); /* the block is unreachable while held in reset */
    switch(offset) {
    case SHZ_DW_COMP_TYPE: return m->comp_type;
    case SHZ_DW_COMP_PARAM_1: return ((DEPTH-1)<<8)|((DEPTH-1)<<16);
    case SHZ_DW_ENABLE: return m->enable;
    case SHZ_DW_ENABLE_STATUS: return m->enable&1u;
    case SHZ_DW_STATUS:
        step(m);
        return (m->tx_n<DEPTH ? SHZ_DW_STATUS_TFNF:0u)|(m->rx_n ? SHZ_DW_STATUS_RFNE:0u)|
               (m->active || m->tx_n ? SHZ_DW_STATUS_MST_ACTIVITY:0u);
    case SHZ_DW_RAW_INTR_STAT: step(m);return m->raw;
    case SHZ_DW_TX_ABRT_SOURCE: return m->abort_source;
    case SHZ_DW_CLR_TX_ABRT: m->raw&=~SHZ_DW_INTR_TX_ABRT;m->abort_source=0;return 0;
    case SHZ_DW_CLR_INTR: m->raw=0;m->abort_source=0;return 0;
    case SHZ_DW_DATA_CMD:
        assert(m->rx_n);v=m->rx[0];memmove(m->rx,m->rx+1,--m->rx_n);return v;
    default: assert(offset==0 && offset!=0);return 0; /* unexpected read */
    }
}
static void write32(void *context,uint32_t offset,uint32_t v) {
    struct model *m=context;
    ++m->reg_writes;
    if(offset==SHZ_LPSS_RESETS) {
        if(!v){m->resets=0;m->regs_con=m->hcnt=m->lcnt=m->hold=m->enable=m->raw=0;m->tx_n=m->rx_n=0;m->active=0;++m->reset_cycles;}
        else {assert(v==SHZ_LPSS_RESETS_RELEASE);m->resets=v;}
        return;
    }
    assert(m->resets==SHZ_LPSS_RESETS_RELEASE);
    switch(offset) {
    case SHZ_DW_CON: assert(!m->enable);m->regs_con=v;break;
    case SHZ_DW_TAR: assert(!m->enable);m->tar=v;break;
    case SHZ_DW_FS_SCL_HCNT: assert(!m->enable);m->hcnt=v;break;
    case SHZ_DW_FS_SCL_LCNT: assert(!m->enable);m->lcnt=v;break;
    case SHZ_DW_SDA_HOLD: m->hold=v;break;
    case SHZ_DW_INTR_MASK: assert(!v);m->mask=v;break;
    case SHZ_DW_RX_TL: case SHZ_DW_TX_TL: break;
    case SHZ_DW_ENABLE:
        if(v&2u){m->tx_n=0;m->active=0;m->enable=1;break;}
        if(v&1u)assert(m->regs_con==SHZ_DW_CON_VALUE && m->hcnt && m->lcnt);
        else {m->tx_n=m->rx_n=0;m->active=0;}
        m->enable=v;break;
    case SHZ_DW_DATA_CMD:
        assert(m->enable);
        if(m->raw&SHZ_DW_INTR_TX_ABRT)break; /* FIFO held flushed until cleared */
        assert(m->tx_n<DEPTH);m->tx[m->tx_n++]=v;break;
    default: assert(offset==0 && offset!=0); /* unexpected write */
    }
}
static uint64_t now_us(void *context){struct model *m=context;return m->time+=1;}
static void relax(void *context){((struct model *)context)->time+=20;}
static void sleep_us(void *context,uint32_t us){((struct model *)context)->time+=us;}
static struct shz_lpss_ops ops_for(struct model *m) {
    const struct shz_lpss_ops o={m,read32,write32,now_us,relax,sleep_us};return o;
}
static void model_init(struct model *m,struct target *a,struct target *b) {
    memset(m,0,sizeof(*m));m->comp_type=SHZ_DW_COMP_TYPE_VALUE;
    if(a)m->targets[m->ntargets++]=a;
    if(b)m->targets[m->ntargets++]=b;
}
struct seen {unsigned events;int32_t dx,dy,wheel;uint8_t buttons;};
static void on_event(void *context,int32_t dx,int32_t dy,uint8_t buttons,int32_t wheel) {
    struct seen *s=context;++s->events;s->dx=dx;s->dy=dy;s->buttons=buttons;s->wheel=wheel;
}

static struct model m;
static struct shz_lpss_i2c bus;
static struct shz_i2ctp pad;
static struct target dev,other;
static struct seen out;
static const struct shz_i2ctp_sink sink={&out,on_event,0};

static int start(struct target *a,struct target *b) {
    struct shz_lpss_ops o;
    model_init(&m,a,b);o=ops_for(&m);
    memset(&pad,0,sizeof(pad));memset(&out,0,sizeof(out));memset(&bus,0,sizeof(bus));
    C(shz_lpss_i2c_open(&bus,&o)==SHZ_DRIVER_OK);
    C(bus.tx_depth==DEPTH && bus.rx_depth==DEPTH && m.hold==SHZ_LPSS_SDA_HOLD);
    return shz_i2ctp_probe(&pad,&bus,&sink);
}
static void controller_identity(void) {
    struct shz_lpss_ops o;
    C(shz_lpss_i2c_supported(0x8086,0x9d60) && shz_lpss_i2c_supported(0x8086,0xa368));
    C(shz_lpss_i2c_supported(0x8086,0x7e78) && shz_lpss_i2c_supported(0x8086,0xe478));
    C(!shz_lpss_i2c_supported(0x8086,0x9d29) && !shz_lpss_i2c_supported(0x8086,0x9d27)); /* LPSS SPI and UART */
    C(!shz_lpss_i2c_supported(0x8086,0xffff) && !shz_lpss_i2c_supported(0x1022,0x9d60));
    model_init(&m,0,0);o=ops_for(&m);m.caps=0x20; /* SPI */
    C(shz_lpss_i2c_open(&bus,&o)==SHZ_UNSUPPORTED && !m.reg_writes && !bus.ready);
    m.caps=0xffffffffu;C(shz_lpss_i2c_open(&bus,&o)==SHZ_UNSUPPORTED && !m.reg_writes);
    m.caps=0;m.comp_type=0x12345678;C(shz_lpss_i2c_open(&bus,&o)==SHZ_UNSUPPORTED && !bus.ready);
    {uint8_t b;C(shz_lpss_i2c_transfer(&bus,0x15,0,0,&b,1,1000)==SHZ_INVALID);}
}
static void success(void) {
    hid_init(&dev,0x2c,0x0020,ptp,sizeof(ptp));
    C(start(&dev,0)==SHZ_DRIVER_OK);
    C(pad.address==0x2c && pad.descriptor_register==0x20 && pad.hid.descriptor.vendor==0x06cb);
    C(dev.powered && dev.resets==1 && dev.commands==2 && !dev.bad_writes);
    C(pad.hid.layout.pointer && pad.hid.layout.touchpad);
    C(shz_i2ctp_poll(&pad)==SHZ_NO_EVENT && !out.events);
    queue_mouse(&dev,0,5,-3,0);
    C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && out.events==1 && out.dx==5 && out.dy==-3 && !out.buttons);
    queue_mouse(&dev,1,0,0,0); /* click */
    C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && out.events==2 && out.buttons==1 && !out.dx);
    queue_mouse(&dev,1,0,0,0); /* held, nothing new */
    C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && out.events==2);
    queue_mouse(&dev,2,-128+1,127,0);
    C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && out.buttons==2 && out.dx==-127 && out.dy==127);
    queue_mouse(&dev,0,0,0,-1);
    C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && out.wheel==-1 && !out.buttons);
    /* A touchpad-mode (absolute) report and an unknown report ID publish nothing and keep the session. */
    {uint8_t *p=dev.queue[dev.queued++];const unsigned n=out.events;memset(p,0,8);put16(p,8);p[2]=4;p[3]=3;
     C(shz_i2ctp_poll(&pad)==SHZ_NO_EVENT && out.events==n && pad.refused==1);
     p=dev.queue[dev.queued++];memset(p,0,8);put16(p,4);p[2]=9;
     C(shz_i2ctp_poll(&pad)==SHZ_NO_EVENT && out.events==n && pad.refused==2);
     p=dev.queue[dev.queued++];memset(p,0,8);put16(p,400); /* longer than wMaxInputLength */
     C(shz_i2ctp_poll(&pad)==SHZ_NO_EVENT && out.events==n && pad.refused==3);
     p=dev.queue[dev.queued++];memset(p,0xff,8); /* all ones: idle bus */
     C(shz_i2ctp_poll(&pad)==SHZ_NO_EVENT && pad.refused==3);}
    dev.head=dev.queued=0;queue_mouse(&dev,1,0,0,0);
    C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && out.buttons==1);
    {const unsigned n=out.events;shz_i2ctp_close(&pad);C(out.events==n+1 && !out.buttons && !pad.open);
     C(shz_i2ctp_poll(&pad)==SHZ_INVALID);shz_i2ctp_close(&pad);C(out.events==n+1);}
    /* The same object probes again after a close. */
    C(shz_i2ctp_probe(&pad,&bus,&sink)==SHZ_DRIVER_OK);
    C(shz_i2ctp_probe(&pad,&bus,&sink)==SHZ_INVALID); /* already open */
    hid_init(&dev,0x15,0x0001,ptp,sizeof(ptp));
    C(start(&dev,0)==SHZ_DRIVER_OK && pad.address==0x15 && pad.descriptor_register==1);
    /* A pad that NAKs its first addressing (asleep) is still found. */
    hid_init(&dev,0x15,0x0001,ptp,sizeof(ptp));dev.nak_next=2;
    C(start(&dev,0)==SHZ_DRIVER_OK && pad.address==0x15);
    /* Second register tried for an address: the first selection returns junk. */
    hid_init(&dev,0x2c,0x0001,ptp,sizeof(ptp));
    C(start(&dev,0)==SHZ_DRIVER_OK && pad.descriptor_register==1 && !dev.bad_writes);
}
static void absent_and_foreign(void) {
    C(start(0,0)==SHZ_NOT_FOUND && !m.data_bytes_written && !pad.open);
    hid_init(&dev,0x10,0x0001,ptp,sizeof(ptp)); /* a touch screen address: never addressed */
    C(start(&dev,0)==SHZ_NOT_FOUND && !dev.writes && !m.data_bytes_written);
    memset(&other,0,sizeof(other));other.kind=OTHER_CHIP;other.address=0x15;
    C(start(&other,0)==SHZ_NOT_FOUND && other.writes==2 && !other.bad_writes);
    hid_init(&dev,0x2c,0x0020,ptp,sizeof(ptp));other.writes=0;
    C(start(&other,&dev)==SHZ_DRIVER_OK && pad.address==0x2c && !other.bad_writes && !dev.bad_writes);
}
static void malformed(void) {
    static const struct {unsigned offset,value;} bad[]={
        {0,29},{2,0x200},{26,1},{20,0},{10,1},{4,4000},{10,600},{4,0}};
    unsigned i;
    for(i=0;i<sizeof(bad)/sizeof(bad[0]);i++) {
        hid_init(&dev,0x2c,0x0020,ptp,sizeof(ptp));put16(dev.desc+bad[i].offset,bad[i].value);
        C(start(&dev,0)==SHZ_NOT_FOUND && !pad.open);
        C(!dev.commands && !dev.bad_writes); /* nothing but register selections before validation */
    }
    hid_init(&dev,0x2c,0x0020,ptp,40); /* report descriptor cut mid-collection */
    C(start(&dev,0)==SHZ_UNSUPPORTED && !pad.open);
    hid_init(&dev,0x2c,0x0020,no_mouse,sizeof(no_mouse));
    C(start(&dev,0)==SHZ_UNSUPPORTED && !pad.open && !out.events);
    hid_init(&dev,0x2c,0x0020,ptp,sizeof(ptp));put16(dev.desc+10,4); /* input register too small for the reports */
    C(start(&dev,0)==SHZ_UNSUPPORTED);
    { /* Large feature counts parse; large data input counts stay refused. */
        struct shz_hid_layout l;uint8_t big[]={0x05,1,0x09,2,0xa1,1,0x09,0x30,0x15,0,0x25,1,0x75,1,0x96,0,1,0x81,2,0xc0};
        C(shz_hid_parse_report(ptp,sizeof(ptp),&l)==SHZ_DRIVER_OK && l.report_count==2);
        C(shz_hid_parse_report(big,sizeof(big),&l)==SHZ_CAPACITY);
        big[15]=0;big[16]=0x20;C(shz_hid_parse_report(big,sizeof(big),&l)==SHZ_CAPACITY);
    }
}
static void nak(void) {
    uint8_t tx[2]={1,0},rx[4];unsigned i;
    hid_init(&dev,0x2c,0x0020,ptp,sizeof(ptp));
    C(start(&dev,0)==SHZ_DRIVER_OK);
    C(shz_lpss_i2c_transfer(&bus,0x33,tx,2,rx,4,100000)==SHZ_IO && bus.abort_source==SHZ_DW_ABRT_ADDR_NOACK);
    dev.nak_data=1;
    C(shz_lpss_i2c_transfer(&bus,0x2c,tx,2,0,0,100000)==SHZ_IO && bus.abort_source==0x08);
    C(shz_lpss_i2c_transfer(&bus,0x2c,tx,2,rx,4,100000)==SHZ_IO && !bus.recoveries);
    dev.nak_data=0;
    C(shz_lpss_i2c_transfer(&bus,0x2c,tx,2,rx,4,100000)==SHZ_DRIVER_OK && !bus.abort_source);
    /* NAK while polling: tolerated as "nothing", then the device is declared gone. */
    dev.nak_reads=1;
    for(i=1;i<SHZ_I2CTP_ERROR_LIMIT;i++)C(shz_i2ctp_poll(&pad)==SHZ_NO_EVENT);
    dev.nak_reads=0;C(shz_i2ctp_poll(&pad)==SHZ_NO_EVENT && !pad.errors);
    dev.nak_reads=1;
    for(i=1;i<SHZ_I2CTP_ERROR_LIMIT;i++)C(shz_i2ctp_poll(&pad)==SHZ_NO_EVENT);
    C(shz_i2ctp_poll(&pad)==SHZ_IO);shz_i2ctp_close(&pad);
    /* Present but NAKs every register selection. */
    hid_init(&dev,0x2c,0x0020,ptp,sizeof(ptp));dev.nak_data=1;
    C(start(&dev,0)==SHZ_NOT_FOUND && !dev.writes);
}
static void timeout(void) {
    uint8_t rx[4];uint64_t t;struct shz_lpss_ops o;
    hid_init(&dev,0x2c,0x0020,ptp,sizeof(ptp));
    C(start(&dev,0)==SHZ_DRIVER_OK);
    m.stuck=1;t=m.time;
    C(shz_lpss_i2c_transfer(&bus,0x2c,0,0,rx,4,5000)==SHZ_TIMEOUT && bus.recoveries==1 && bus.ready);
    C(m.time-t>=5000 && m.time-t<20000 && !m.enable);
    m.stuck=0;C(shz_lpss_i2c_transfer(&bus,0x2c,0,0,rx,4,5000)==SHZ_DRIVER_OK);
    m.stuck=1;C(shz_i2ctp_poll(&pad)==SHZ_TIMEOUT);
    C(shz_i2ctp_poll(&pad)==SHZ_QUARANTINED);shz_i2ctp_close(&pad);
    C(shz_i2ctp_probe(&pad,&bus,&sink)==SHZ_TIMEOUT);
    m.stuck=0;C(shz_i2ctp_probe(&pad,&bus,&sink)==SHZ_DRIVER_OK);
    model_init(&m,0,0);o=ops_for(&m);m.stuck=1;memset(&pad,0,sizeof(pad));
    C(shz_lpss_i2c_open(&bus,&o)==SHZ_DRIVER_OK);
    C(shz_i2ctp_probe(&pad,&bus,&sink)==SHZ_TIMEOUT);
    shz_lpss_i2c_close(&bus);C(!bus.ready && !m.enable);
}
static void replaying_bus(void) {
    unsigned i,n;
    hid_init(&dev,0x2c,0x0020,ptp,sizeof(ptp));
    C(start(&dev,0)==SHZ_DRIVER_OK);
    queue_mouse(&dev,0,4,0,0);memcpy(dev.replay,dev.queue[0],8);dev.replaying=1;
    for(i=0;i<SHZ_I2CTP_REPLAY_LIMIT+50;i++)C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK);
    C(out.events==SHZ_I2CTP_REPLAY_LIMIT+1);n=out.events;
    dev.replay[4]=9;C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && out.events==n+1 && out.dx==9);
}
struct touched {unsigned events;uint16_t x,y;uint8_t down;};
static struct touched finger;
static void on_screen(void *context,uint16_t id,uint16_t x,uint16_t y,uint8_t state) {
    (void)context;(void)id;++finger.events;finger.x=x;finger.y=y;finger.down=state==1;
}
static const struct shz_i2ctp_sink both={&out,on_event,on_screen};
/* A device the firmware declares: only its address is used. */
static int declared(struct target *a,struct target *b,const struct shz_i2ctp_sink *s,uint16_t address) {
    struct shz_lpss_ops o;
    model_init(&m,a,b);o=ops_for(&m);
    memset(&pad,0,sizeof(pad));memset(&out,0,sizeof(out));memset(&bus,0,sizeof(bus));memset(&finger,0,sizeof(finger));
    C(shz_lpss_i2c_open(&bus,&o)==SHZ_DRIVER_OK);
    return shz_i2ctp_open_declared(&pad,&bus,s,address);
}
static void queue_touch(struct target *t,unsigned down,unsigned x,unsigned y) {
    uint8_t *p=t->queue[t->queued++];
    assert(t->queued<=8);
    put16(p,8);p[2]=1;p[3]=(uint8_t)down;put16(p+4,x);put16(p+6,y);
}
static void firmware_declared(void) {
    static const uint16_t registers[]={0x0001,0x0020,0x0000};
    unsigned i;
    for(i=0;i<3;i++) {
        hid_init(&dev,0x0a,registers[i],no_mouse,sizeof(no_mouse));
        C(declared(&dev,0,&both,0x0a)==SHZ_DRIVER_OK && pad.open && pad.screen);
        queue_touch(&dev,1,0x0fff,0);
        C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && finger.events==1 && finger.down==1 && finger.x==0xffff && !finger.y);
        queue_touch(&dev,0,0x0fff,0);
        C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && finger.events==2 && !finger.down);
        C(shz_i2ctp_poll(&pad)==SHZ_NO_EVENT && finger.events==2 && !out.events && !dev.bad_writes);
        shz_i2ctp_close(&pad);C(!pad.open && finger.events==2);
    }
    /* closing while the finger is down lifts it */
    hid_init(&dev,0x0a,0x0001,no_mouse,sizeof(no_mouse));
    C(declared(&dev,0,&both,0x0a)==SHZ_DRIVER_OK);
    queue_touch(&dev,1,100,100);C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && finger.down);
    shz_i2ctp_close(&pad);C(finger.events==2 && !finger.down);
    /* a touchpad at a declared address is the same mouse as before */
    hid_init(&dev,0x2c,0x0020,ptp,sizeof(ptp));
    C(declared(&dev,0,&both,0x2c)==SHZ_DRIVER_OK && !pad.screen);
    queue_mouse(&dev,1,3,4,0);C(shz_i2ctp_poll(&pad)==SHZ_DRIVER_OK && out.dx==3 && out.dy==4 && !finger.events);
    /* no screen wanted */
    hid_init(&dev,0x0a,0x0001,no_mouse,sizeof(no_mouse));
    C(declared(&dev,0,&sink,0x0a)==SHZ_UNSUPPORTED && !pad.open);
    /* nothing there: a chip at another address is never written */
    memset(&other,0,sizeof(other));other.kind=OTHER_CHIP;other.address=0x1a;
    C(declared(&other,0,&both,0x0a)==SHZ_NOT_FOUND && !other.writes);
    C(declared(&other,0,&both,0x05)==SHZ_INVALID && declared(&other,0,&both,0x78)==SHZ_INVALID);
}
int main(void) {
    firmware_declared();
    controller_identity();success();absent_and_foreign();malformed();nak();timeout();replaying_bus();
    printf("LPSS I2C / HID-over-I2C touchpad host model: %u assertions PASS\n",checks);return 0;
}
