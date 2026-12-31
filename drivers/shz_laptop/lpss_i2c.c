/* SPDX-License-Identifier: GPL-2.0-only -- independently authored from public datasheets. */
#include "lpss_i2c.h"

#define LPSS_DISABLE_US 2000u
#define LPSS_TRANSFER_MAX 4096u
/* Backstop for a clock that stops advancing; far above any real timeout. */
#define LPSS_SPIN_LIMIT 0x4000000u

/* PCI device IDs (vendor 8086h) of the LPSS I2C functions, from the chipset
 * datasheets as listed in the public PCI ID repository. UART and SPI functions
 * share the class code and are deliberately absent. */
static const uint16_t lpss_i2c_ids[]={
    /* Skylake / Kaby Lake: LP, H, 200 series, B460/H410 */
    0x9d60,0x9d61,0x9d62,0x9d63,0x9d64,0x9d65, 0xa160,0xa161,0xa162,0xa163,
    0xa2e0,0xa2e1,0xa2e2,0xa2e3, 0xa3e0,0xa3e1,0xa3e2,0xa3e3,
    /* Apollo Lake, Gemini Lake */
    0x5aac,0x5aae,0x5ab0,0x5ab2,0x5ab4,0x5ab6,0x5ab8,0x5aba,
    0x31ac,0x31ae,0x31b0,0x31b2,0x31b4,0x31b6,0x31b8,0x31ba,
    /* Cannon / Whiskey / Coffee Lake: LP, H */
    0x9de8,0x9de9,0x9dea,0x9deb,0x9dc5,0x9dc6, 0xa368,0xa369,0xa36a,0xa36b,
    /* Comet Lake: LP, H */
    0x02e8,0x02e9,0x02ea,0x02eb,0x02c5,0x02c6, 0x06e8,0x06e9,0x06ea,0x06eb,
    /* Ice Lake, Jasper Lake, Elkhart Lake */
    0x34e8,0x34e9,0x34ea,0x34eb,0x34c5,0x34c6, 0x4de8,0x4de9,0x4dea,0x4deb,0x4dc5,0x4dc6,
    0x4b44,0x4b45,0x4b4b,0x4b4c,0x4b78,0x4b79,0x4b7a,0x4b7b,
    /* Tiger Lake: LP, H */
    0xa0e8,0xa0e9,0xa0ea,0xa0eb,0xa0c5,0xa0c6, 0x43e8,0x43e9,0x43ea,0x43eb,0x43ad,0x43ae,0x43d8,
    /* Alder / Raptor Lake: S (600, 700 series), P, N */
    0x7acc,0x7acd,0x7ace,0x7acf,0x7afc,0x7afd, 0x7a4c,0x7a4d,0x7a4e,0x7a4f,0x7a7c,0x7a7d,
    0x51e8,0x51e9,0x51ea,0x51eb,0x51c5,0x51c6,0x51d8,0x51d9, 0x54e8,0x54e9,0x54ea,0x54eb,0x54c5,0x54c6,
    /* Meteor Lake, Arrow Lake (H/U and S), Lunar Lake */
    0x7e78,0x7e79,0x7e7a,0x7e7b,0x7e50,0x7e51, 0x7778,0x7779,0x777a,0x777b,0x7750,0x7751,
    0x7f4c,0x7f4d,0x7f4e,0x7f4f,0x7f7a,0x7f7b, 0xa878,0xa879,0xa87a,0xa87b,0xa850,0xa851,
    /* Panther Lake, Wildcat Lake */
    0xe378,0xe379,0xe37a,0xe37b,0xe350,0xe351, 0xe478,0xe479,0xe47a,0xe47b,0xe450,0xe451,
    0x4d78,0x4d79,0x4d7a,0x4d7b,0x4d50,0x4d51,
};

int shz_lpss_i2c_supported(uint16_t vendor,uint16_t device) {
    size_t i;
    if(vendor!=0x8086u)return 0;
    for(i=0;i<sizeof(lpss_i2c_ids)/sizeof(lpss_i2c_ids[0]);i++)if(lpss_i2c_ids[i]==device)return 1;
    return 0;
}

static uint32_t rd(struct shz_lpss_i2c *c,uint32_t o) {return c->ops.read32(c->ops.context,o);}
static void wr(struct shz_lpss_i2c *c,uint32_t o,uint32_t v) {c->ops.write32(c->ops.context,o,v);}
static uint64_t now(struct shz_lpss_i2c *c) {return c->ops.now_us(c->ops.context);}

struct lpss_wait {uint64_t start;uint32_t limit_us,spins;};
static void wait_start(struct shz_lpss_i2c *c,struct lpss_wait *w,uint32_t us) {
    w->start=now(c);w->limit_us=us;w->spins=0;
}
/* 0 while time remains (after yielding once). */
static int wait_step(struct shz_lpss_i2c *c,struct lpss_wait *w) {
    uint64_t t=now(c);
    if(t<w->start)return SHZ_CLOCK;
    if(t-w->start>=w->limit_us || ++w->spins>=LPSS_SPIN_LIMIT)return SHZ_TIMEOUT;
    c->ops.relax(c->ops.context);
    return SHZ_DRIVER_OK;
}
static int set_enabled(struct shz_lpss_i2c *c,uint32_t on) {
    struct lpss_wait w;int r;
    wr(c,SHZ_DW_ENABLE,on);
    wait_start(c,&w,LPSS_DISABLE_US);
    while((rd(c,SHZ_DW_ENABLE_STATUS)&1u)!=on) {
        r=wait_step(c,&w);if(r)return r;
    }
    return SHZ_DRIVER_OK;
}
static uint32_t fifo_depth(uint32_t field) {
    const uint32_t depth=(field&0xffu)+1u;
    return depth<2u ? 2u:depth;
}
static int configure(struct shz_lpss_i2c *c) {
    uint32_t param;int r;
    wr(c,SHZ_LPSS_RESETS,0);
    wr(c,SHZ_LPSS_RESETS,SHZ_LPSS_RESETS_RELEASE);
    (void)rd(c,SHZ_LPSS_RESETS);
    if(rd(c,SHZ_DW_COMP_TYPE)!=SHZ_DW_COMP_TYPE_VALUE)return SHZ_UNSUPPORTED;
    r=set_enabled(c,0);if(r)return r;
    param=rd(c,SHZ_DW_COMP_PARAM_1);
    c->rx_depth=fifo_depth(param>>8);c->tx_depth=fifo_depth(param>>16);
    wr(c,SHZ_DW_CON,SHZ_DW_CON_VALUE);
    wr(c,SHZ_DW_FS_SCL_HCNT,SHZ_LPSS_FS_HCNT);
    wr(c,SHZ_DW_FS_SCL_LCNT,SHZ_LPSS_FS_LCNT);
    wr(c,SHZ_DW_SDA_HOLD,SHZ_LPSS_SDA_HOLD);
    wr(c,SHZ_DW_INTR_MASK,0);
    wr(c,SHZ_DW_RX_TL,0);
    wr(c,SHZ_DW_TX_TL,0);
    return SHZ_DRIVER_OK;
}
int shz_lpss_i2c_open(struct shz_lpss_i2c *c,const struct shz_lpss_ops *ops) {
    uint32_t caps;int r;
    if(!c || !ops || !ops->read32 || !ops->write32 || !ops->now_us || !ops->relax || !ops->sleep_us)
        return SHZ_INVALID;
    c->ops=*ops;c->ready=0;c->abort_source=0;c->recoveries=0;
    caps=rd(c,SHZ_LPSS_CAPS);
    if(caps==0xffffffffu || (caps&SHZ_LPSS_CAPS_TYPE_MASK))return SHZ_UNSUPPORTED;
    r=configure(c);if(r)return r;
    c->ready=1;return SHZ_DRIVER_OK;
}
/* A stuck transfer: ask the controller to abort, then start over from reset. */
static void recover(struct shz_lpss_i2c *c) {
    struct lpss_wait w;
    wr(c,SHZ_DW_ENABLE,3u);
    wait_start(c,&w,LPSS_DISABLE_US);
    while((rd(c,SHZ_DW_ENABLE)&2u) && !wait_step(c,&w)) {}
    ++c->recoveries;
    if(configure(c))c->ready=0;
}
static int exchange(struct shz_lpss_i2c *c,const uint8_t *tx,size_t nt,uint8_t *rx,size_t nr,
                    struct lpss_wait *w) {
    const size_t total=nt+nr;size_t issued=0,got=0;int r;
    for(;;) {
        const uint32_t raw=rd(c,SHZ_DW_RAW_INTR_STAT);
        if(raw&SHZ_DW_INTR_TX_ABRT) {
            c->abort_source=rd(c,SHZ_DW_TX_ABRT_SOURCE);
            (void)rd(c,SHZ_DW_CLR_TX_ABRT);
            /* The controller sends STOP by itself; let the bus go idle. */
            while((rd(c,SHZ_DW_STATUS)&SHZ_DW_STATUS_MST_ACTIVITY) && !wait_step(c,w)) {}
            return SHZ_IO;
        }
        while(got<nr && (rd(c,SHZ_DW_STATUS)&SHZ_DW_STATUS_RFNE))rx[got++]=(uint8_t)rd(c,SHZ_DW_DATA_CMD);
        while(issued<total && (rd(c,SHZ_DW_STATUS)&SHZ_DW_STATUS_TFNF)) {
            uint32_t command;
            if(issued<nt)command=tx[issued];
            else {
                /* Never request more bytes than the RX FIFO can hold. */
                if(issued-nt-got>=c->rx_depth)break;
                command=SHZ_DW_CMD_READ;
                if(issued==nt && nt)command|=SHZ_DW_CMD_RESTART;
            }
            if(issued+1==total)command|=SHZ_DW_CMD_STOP;
            wr(c,SHZ_DW_DATA_CMD,command);++issued;
        }
        if(issued==total && got==nr) {
            /* Sampled together: an abort that raised STOP since the check above
             * must not pass as success. */
            const uint32_t end=rd(c,SHZ_DW_RAW_INTR_STAT);
            if((end&(SHZ_DW_INTR_STOP_DET|SHZ_DW_INTR_TX_ABRT))==SHZ_DW_INTR_STOP_DET &&
               !(rd(c,SHZ_DW_STATUS)&SHZ_DW_STATUS_MST_ACTIVITY))return SHZ_DRIVER_OK;
        }
        r=wait_step(c,w);if(r)return r;
    }
}
int shz_lpss_i2c_transfer(struct shz_lpss_i2c *c,uint16_t address,const uint8_t *tx,size_t nt,
                          uint8_t *rx,size_t nr,uint32_t timeout_us) {
    struct lpss_wait w;int r;
    if(!c || !c->ready || address<8 || address>0x77 || !timeout_us || (nt && !tx) || (nr && !rx) ||
       (!nt && !nr) || nt>LPSS_TRANSFER_MAX || nr>LPSS_TRANSFER_MAX)return SHZ_INVALID;
    c->abort_source=0;
    wait_start(c,&w,timeout_us);
    while(rd(c,SHZ_DW_STATUS)&SHZ_DW_STATUS_MST_ACTIVITY) {
        r=wait_step(c,&w);if(r){recover(c);return r;}
    }
    r=set_enabled(c,0);
    if(!r){wr(c,SHZ_DW_TAR,address);r=set_enabled(c,1);}
    if(!r){(void)rd(c,SHZ_DW_CLR_INTR);r=exchange(c,tx,nt,rx,nr,&w);}
    if(r==SHZ_TIMEOUT || r==SHZ_CLOCK){recover(c);return r;}
    if(set_enabled(c,0)){recover(c);if(!r)r=SHZ_TIMEOUT;}
    return r;
}
void shz_lpss_i2c_close(struct shz_lpss_i2c *c) {
    if(!c || !c->ready)return;
    (void)set_enabled(c,0);
    c->ready=0;
}
