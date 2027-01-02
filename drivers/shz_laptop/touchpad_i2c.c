/* SPDX-License-Identifier: GPL-2.0-only */
#include "touchpad_i2c.h"
#include "internal.h"

#define I2CTP_OWNER UINT64_C(0x5348544f55434832)
#define PRESENCE_TRIES 3u

/* Addresses and HID descriptor registers that laptop touchpads commonly use
 * (Elan 15h/0001h, Synaptics and Alps 2Ch/0020h). Deliberately short: selecting
 * a register writes two bytes, which a chip that is not HID-I2C could take as a
 * register write, so addresses typical of codecs, expanders, amplifiers or
 * power controllers are never touched. */
static const struct {uint16_t address,descriptor_register;} candidates[]={
    {0x15,0x0001},{0x2c,0x0020},{0x2c,0x0001},{0x15,0x0020},
};

static int hid_validate(void *context,uint64_t owner,uint64_t generation,uint16_t address) {
    const struct shz_i2ctp *t=context;
    return owner==I2CTP_OWNER && generation==t->generation && address==t->address ?
        SHZ_DRIVER_OK:SHZ_REVOKED;
}
static int hid_transfer(void *context,uint16_t address,const uint8_t *tx,size_t nt,
                        uint8_t *rx,size_t nr,uint32_t timeout) {
    struct shz_i2ctp *t=context;
    return shz_lpss_i2c_transfer(t->bus,address,tx,nt,rx,nr,timeout);
}
static int hid_drain(void *context,uint32_t timeout) {
    (void)context;(void)timeout;return SHZ_DRIVER_OK; /* programmed I/O: nothing detached */
}
static uint64_t hid_now(void *context) {
    struct shz_i2ctp *t=context;return t->bus->ops.now_us(t->bus->ops.context);
}
static void hid_relax(void *context) {
    struct shz_i2ctp *t=context;t->bus->ops.sleep_us(t->bus->ops.context,1000u);
}
static int sink_validate(void *context,uint64_t owner,uint64_t generation) {
    const struct shz_i2ctp *t=context;
    return owner==I2CTP_OWNER && generation==t->generation ? SHZ_DRIVER_OK:SHZ_REVOKED;
}
static int sink_emit(void *context,int32_t x,int32_t y,uint8_t buttons) {
    struct shz_i2ctp *t=context;
    if(x || y || t->wheel || buttons!=t->buttons) {
        t->buttons=buttons;
        t->sink.event(t->sink.context,x,y,buttons,t->wheel);
    }
    return SHZ_DRIVER_OK;
}
/* A read that writes nothing: is anything there to acknowledge the address? */
static int present(struct shz_lpss_i2c *bus,uint16_t address) {
    unsigned i;uint8_t byte;int r=SHZ_IO;
    for(i=0;i<PRESENCE_TRIES;i++) {
        r=shz_lpss_i2c_transfer(bus,address,0,0,&byte,1,SHZ_I2CTP_TIMEOUT_US);
        if(r!=SHZ_IO)break;
        bus->ops.sleep_us(bus->ops.context,5000u); /* a sleeping device may NAK first */
    }
    return r;
}
static int has_relative_mouse(const struct shz_hid_layout *l) {
    unsigned i,j;
    for(i=0;i<l->report_count;i++) {
        if(l->reports[i].pointer_class!=1)continue;
        for(j=0;j<l->count;j++) {
            const struct shz_hid_field *f=l->fields+j;
            if(f->report==l->reports[i].id && f->page==1 && f->usage==0x30 && (f->flags&4u))return 1;
        }
    }
    return 0;
}
/* Bit per candidate sharing this address: no further attempt on it. */
static uint32_t same_address(uint16_t address) {
    uint32_t mask=0;unsigned i;
    for(i=0;i<sizeof(candidates)/sizeof(candidates[0]);i++)if(candidates[i].address==address)mask|=1u<<i;
    return mask;
}
static int has_field(const struct shz_hid_layout *l,uint16_t page,uint16_t usage) {
    unsigned j;
    for(j=0;j<l->count;j++)if(l->fields[j].page==page && l->fields[j].usage==usage)return 1;
    return 0;
}
static int is_screen(const struct shz_hid_layout *l) {
    return l->touchscreen && has_field(l,0x0d,0x42) && has_field(l,1,0x30);
}
static int try_open(struct shz_i2ctp *t,uint16_t address,uint16_t reg) {
    const struct shz_i2c_ops ops={t,hid_validate,hid_transfer,0,hid_drain,hid_now,hid_relax};
    shz_zero(&t->hid,sizeof(t->hid));
    t->address=address;t->descriptor_register=reg;++t->generation;
    return shz_hidi2c_open(&t->hid,&ops,I2CTP_OWNER,t->generation,address,reg,SHZ_I2CTP_TIMEOUT_US);
}
/* A relative mouse is open: bind the pointer adapter. */
static int started(struct shz_i2ctp *t) {
    const struct shz_pointer_sink pointer={t,sink_validate,sink_emit};
    int r;
    shz_zero(&t->adapter,sizeof(t->adapter));
    t->errors=t->replay=0;t->buttons=0;t->wheel=0;t->last_bytes=0;t->screen=0;
    r=shz_pointer_adapter_bind(&t->adapter,&pointer,I2CTP_OWNER,t->generation,1,1);
    if(r)return r;
    t->open=1;return SHZ_DRIVER_OK;
}
int shz_i2ctp_probe(struct shz_i2ctp *t,struct shz_lpss_i2c *bus,const struct shz_i2ctp_sink *sink) {
    unsigned i;int result=SHZ_NOT_FOUND,r;uint32_t skip=0,seen=0;
    if(!t || !bus || !bus->ready || !sink || !sink->event || t->open)return SHZ_INVALID;
    t->bus=bus;t->sink=*sink;
    for(i=0;i<sizeof(candidates)/sizeof(candidates[0]);i++) {
        const uint16_t address=candidates[i].address;
        if(skip&(1u<<i))continue;
        if(!(seen&(1u<<i))) {
            seen|=same_address(address);
            r=present(bus,address);
            if(r==SHZ_IO){skip|=same_address(address);continue;}
            if(r)return r;
        }
        r=try_open(t,address,candidates[i].descriptor_register);
        /* A validated descriptor proves the device; give a failed start one more go. */
        if(r && t->hid.command_known)r=try_open(t,address,candidates[i].descriptor_register);
        if(r==SHZ_TIMEOUT && !t->hid.command_known)return r;
        if(r) {
            if(t->hid.command_known){result=SHZ_UNSUPPORTED;skip|=same_address(address);}
            continue;
        }
        if(!has_relative_mouse(&t->hid.layout)){result=SHZ_UNSUPPORTED;skip|=same_address(address);continue;}
        return started(t);
    }
    return result;
}
int shz_i2ctp_open_declared(struct shz_i2ctp *t,struct shz_lpss_i2c *bus,const struct shz_i2ctp_sink *sink,
                            uint16_t address) {
    /* Synaptics and Alps 0020h, most others 0001h, some Atmel parts 0000h; firmware names it only in AML code. */
    static const uint16_t registers[]={0x0001,0x0020,0x0000};
    unsigned i;int r;
    if(!t || !bus || !bus->ready || !sink || !sink->event || t->open || address<8 || address>0x77)return SHZ_INVALID;
    t->bus=bus;t->sink=*sink;
    r=present(bus,address);
    if(r)return r==SHZ_IO ? SHZ_NOT_FOUND:r;
    for(i=0;i<sizeof(registers)/sizeof(registers[0]);i++) {
        r=try_open(t,address,registers[i]);
        if(r && t->hid.command_known)r=try_open(t,address,registers[i]);
        if(r==SHZ_TIMEOUT && !t->hid.command_known)return r;
        if(r) {
            if(t->hid.command_known)return SHZ_UNSUPPORTED;
            continue;
        }
        t->screen=0;
        if(!has_relative_mouse(&t->hid.layout)) {
            if(!sink->touch || !is_screen(&t->hid.layout))return SHZ_UNSUPPORTED;
            t->screen=1;
            shz_zero(&t->finger,sizeof(t->finger));
            t->errors=0;t->buttons=0;t->open=1;
            return SHZ_DRIVER_OK;
        }
        return started(t);
    }
    return SHZ_NOT_FOUND;
}
static int32_t wheel_of(const struct shz_hid_layout *l,const uint8_t *p,size_t n) {
    struct shz_hid_value values[SHZ_HID_FIELDS];size_t count,i;
    if(shz_hid_decode(l,p,n,values,SHZ_HID_FIELDS,&count))return 0;
    for(i=0;i<count;i++)if(values[i].page==1 && values[i].usage==0x38)return values[i].value;
    return 0;
}
static int same_report(struct shz_i2ctp *t,size_t n) {
    size_t i;
    if(n!=t->last_bytes)return 0;
    for(i=0;i<n;i++)if(t->report[i]!=t->last[i])return 0;
    return 1;
}
int shz_i2ctp_poll(struct shz_i2ctp *t) {
    struct shz_pointer p;size_t n;int r;
    if(!t || !t->open)return SHZ_INVALID;
    r=shz_hidi2c_input(&t->hid,t->report,sizeof(t->report),&n);
    if(r==SHZ_NO_EVENT){t->errors=0;t->last_bytes=0;t->replay=0;return r;}
    if(r) {
        /* The transport stays ready after a NAK or a report it cannot decode. */
        if(t->hid.state!=SHZ_I2C_READY)return r;
        if(r==SHZ_IO)return ++t->errors>=SHZ_I2CTP_ERROR_LIMIT ? r:SHZ_NO_EVENT;
        ++t->refused;return SHZ_NO_EVENT;
    }
    t->errors=0;
    if(t->screen) {
        struct shztouch_contact c[SHZ_HID_CONTACTS];
        uint32_t i,moved=shztouch_report(&t->hid.layout,t->report,(uint32_t)n,&t->finger,c);
        if(!moved)return SHZ_NO_EVENT;
        for(i=0;i<moved;i++)t->sink.touch(t->sink.context,c[i].id,c[i].x,c[i].y,c[i].down);
        ++t->events;
        return SHZ_DRIVER_OK;
    }
    /* Only relative (mouse mode) reports: absolute contact frames are not taken. */
    if(shz_hid_pointer(&t->hid.layout,t->report,n,&p) || !p.relative || p.count!=1) {
        ++t->refused;return SHZ_NO_EVENT;
    }
    t->wheel=wheel_of(&t->hid.layout,t->report,n);
    if((p.contacts[0].x || p.contacts[0].y || t->wheel) && same_report(t,n)) {
        if(t->replay<SHZ_I2CTP_REPLAY_LIMIT)++t->replay;
        else {p.contacts[0].x=0;p.contacts[0].y=0;t->wheel=0;}
    } else t->replay=0;
    shz_copy(t->last,t->report,n);t->last_bytes=(uint16_t)n;
    if(shz_pointer_adapter_input(&t->adapter,&p)){++t->refused;return SHZ_NO_EVENT;}
    ++t->events;
    return SHZ_DRIVER_OK;
}
void shz_i2ctp_close(struct shz_i2ctp *t) {
    if(!t || !t->open)return;
    if(t->screen) {
        uint8_t i;
        for(i=0;i<t->finger.count;i++)
            t->sink.touch(t->sink.context,t->finger.finger[i].id,t->finger.finger[i].x,t->finger.finger[i].y,
                          SHZ_I2CTP_LOST);
        t->finger.count=0;
    } else if(t->buttons) {
        t->buttons=0;
        t->sink.event(t->sink.context,0,0,0,0);
    }
    if(!t->screen)(void)shz_pointer_adapter_close(&t->adapter);
    t->open=0;
}
