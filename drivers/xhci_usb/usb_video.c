/* SPDX-License-Identifier: GPL-2.0-only -- see usb_video.h (USB Device Class Definition for Video Devices 1.5). */
#include "usb_video.h"

static uint32_t le16(const uint8_t *p) { return p[0]|((uint32_t)p[1]<<8); }
static uint32_t le32(const uint8_t *p) { return le16(p)|(le16(p+2)<<16); }

static int is_yuy2(const uint8_t *guid)
{
    static const uint8_t yuy2[16]={'Y','U','Y','2',0,0,0x10,0,0x80,0,0,0xaa,0,0x38,0x9b,0x71};
    unsigned i;
    for(i=0;i<16;i++) if(guid[i]!=yuy2[i]) return 0;
    return 1;
}
static void add_mode(struct shzuv_device *o,uint8_t format,uint8_t kind,const uint8_t *d,uint32_t len)
{
    struct shzuv_mode *m;uint64_t largest;
    if(len<26u || o->modes>=SHZUV_MODES) return;
    m=&o->mode[o->modes];
    m->format_index=format;m->frame_index=d[3];m->kind=kind;
    m->width=(uint16_t)le16(d+5);m->height=(uint16_t)le16(d+7);
    m->max_frame=le32(d+17);
    m->interval=le32(d+21);
    if(!m->width || !m->height || m->width>4096u || m->height>4096u) return;
    largest=(uint64_t)m->width*m->height*2u;
    if(kind==SHZUV_YUY2) {
        if(m->width&1u) return;
        m->max_frame=(uint32_t)largest;             /* the image size is exact, whatever the descriptor says */
    } else if(!m->max_frame || m->max_frame>largest+65536u) m->max_frame=(uint32_t)largest;
    if(!m->interval) m->interval=333333u;
    o->modes++;
}
int shzuv_parse(const uint8_t *config,uint32_t length,uint8_t streaming,uint32_t payload_limit,struct shzuv_device *o)
{
    uint32_t pos=0,i;
    int in_control=0,in_stream=0;uint8_t alternate=0,format=0,kind=0,endpoint=0,superspeed_last=0;
    if(!config || !o) return 0;
    for(i=0;i<sizeof(*o);i++) ((uint8_t *)o)[i]=0;
    while(pos+2u<=length) {
        const uint8_t *d=config+pos;const uint32_t len=d[0];
        if(len<2u || len>length-pos) break;
        if(d[1]==4u && len>=9u) {                                  /* interface */
            in_control=d[5]==0x0eu && d[6]==1u;
            in_stream=d[2]==streaming && d[5]==0x0eu && d[6]==2u;
            alternate=d[3];superspeed_last=0;
        } else if(in_control && d[1]==0x24u && len>=5u && d[2]==1u) {      /* VC header */
            o->version=(uint16_t)le16(d+3);
        } else if(in_stream && d[1]==0x24u && len>=3u && !alternate) {
            if(d[2]==1u && len>=7u) endpoint=d[6];                          /* input header */
            else if(d[2]==4u && len>=27u) { format=d[3];kind=is_yuy2(d+5)?SHZUV_YUY2:0; }
            else if(d[2]==6u && len>=11u) { format=d[3];kind=SHZUV_MJPEG; }
            else if((d[2]==5u && kind==SHZUV_YUY2) || (d[2]==7u && kind==SHZUV_MJPEG))
                add_mode(o,format,kind,d,len);
            else if(d[2]==0x10u) kind=0;                                    /* a frame based format: not taken */
        } else if(in_stream && d[1]==5u && len>=7u && alternate && (d[3]&3u)==1u && (d[2]&0x80u)) {
            const uint32_t raw=le16(d+4),packet=raw&0x7ffu,burst=(raw>>11)&3u;
            if(o->alternates<SHZUV_ALTERNATES && packet && packet<=1024u && (!endpoint || d[2]==endpoint)) {
                struct shzuv_alternate *a=&o->alternate[o->alternates];
                a->alternate=alternate;a->endpoint=d[2];a->interval=d[6];a->burst=(uint8_t)burst;
                a->max_packet=(uint16_t)packet;a->payload=packet*(burst+1u);
                o->alternates++;superspeed_last=1;
            }
        } else if(in_stream && d[1]==0x30u && len>=6u && superspeed_last) {   /* SuperSpeed companion */
            struct shzuv_alternate *a=&o->alternate[o->alternates-1u];
            a->burst=d[2]&15u;a->payload=a->max_packet*(uint32_t)(a->burst+1u)*(uint32_t)((d[3]&3u)+1u);
            superspeed_last=0;
        }
        pos+=len;
    }
    {   /* drop the alternates the host cannot take */
        uint32_t kept=0;
        for(i=0;i<o->alternates;i++)
            if(o->alternate[i].payload<=payload_limit) o->alternate[kept++]=o->alternate[i];
        o->alternates=(uint8_t)kept;
    }
    return o->modes && o->alternates;
}
uint32_t shzuv_alternate_for(const struct shzuv_device *o,uint32_t payload)
{
    uint32_t i,best=0;int fits=0;
    for(i=0;i<o->alternates;i++) {
        const uint32_t p=o->alternate[i].payload,b=o->alternate[best].payload;
        if(p>=payload) { if(!fits || p<b) best=i;fits=1; }
        else if(!fits && p>b) best=i;
    }
    return best;
}
uint32_t shzuv_probe_length(const struct shzuv_device *o)
{
    return o->version>=0x150u?48u:o->version>=0x110u?34u:26u;
}
uint32_t shzuv_payload(struct shzuv_assembler *s,const uint8_t *data,uint32_t length,uint8_t *frame,uint32_t capacity,
                       uint32_t exact)
{
    uint32_t header,bytes,i;uint8_t flags,fid;
    if(length<2u) return 0;
    header=data[0];flags=data[1];
    if(header<2u || header>length || header>12u) { s->bad=1;return 0; }
    fid=flags&1u;
    if(!s->started || fid!=s->fid) {       /* the next frame began; one joined halfway fails the size or SOI test */
        s->started=1;s->fid=fid;s->have=0;s->done=0;s->bad=0;
    }
    if(s->done) return 0;
    if(flags&0x40u) s->bad=1;                                      /* ERR */
    bytes=length-header;
    if(bytes) {
        if(bytes>capacity-s->have) { s->bad=1;bytes=capacity-s->have; }
        for(i=0;i<bytes;i++) frame[s->have+i]=data[header+i];
        s->have+=bytes;
    }
    if((flags&2u) || (exact && s->have>=exact)) {                  /* EOF, or the image is complete */
        const uint32_t n=s->have;
        s->done=1;
        if(s->bad || !n) return 0;
        if(exact) return n==exact?n:0;
        return n>=4u && frame[0]==0xffu && frame[1]==0xd8u?n:0;    /* a JPEG starts with SOI */
    }
    return 0;
}
