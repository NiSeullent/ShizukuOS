/* SPDX-License-Identifier: GPL-2.0-only -- see usb_midi.h (USB Device Class Definition for MIDI Devices 1.0, 4). */
#include "usb_midi.h"

static void emit(uint8_t *p,uint8_t cable,uint8_t cin,const uint8_t *m,uint32_t n)
{
    p[0]=(uint8_t)((uint32_t)(cable&15u)<<4|cin);
    p[1]=n>0?m[0]:0;p[2]=n>1?m[1]:0;p[3]=n>2?m[2]:0;
}
/* Data bytes that follow a status byte; -1 for the undefined ones. */
static int data_bytes(uint8_t s)
{
    if(s<0xf0u) return (s&0xe0u)==0xc0u?1:2;                /* program change and channel pressure take one */
    switch(s) {
    case 0xf1u: case 0xf3u: return 1;
    case 0xf2u: return 2;
    case 0xf6u: return 0;
    default: return -1;                                     /* F0/F7 and the real time bytes are handled apart */
    }
}
int shzum_encode(struct shzum_encoder *e,uint8_t cable,uint8_t byte,uint8_t packet[4])
{
    int n;uint32_t cin;
    if(byte>=0xf8u) {                                       /* real time: anywhere, even inside SysEx */
        emit(packet,cable,0xfu,&byte,1);return 1;
    }
    if(byte==0xf0u) {
        e->sysex=1;e->status=0;e->message[0]=byte;e->have=1;return 0;
    }
    if(e->sysex) {
        if(byte==0xf7u) {
            e->message[e->have++]=byte;
            emit(packet,cable,(uint8_t)(4u+e->have),e->message,e->have);    /* 5, 6 or 7 bytes-at-end codes */
            e->sysex=0;e->have=0;return 1;
        }
        if(byte<0x80u) {
            e->message[e->have++]=byte;
            if(e->have<3u) return 0;
            emit(packet,cable,4u,e->message,3);e->have=0;return 1;
        }
        e->sysex=0;e->have=0;                               /* another status ends an unterminated SysEx */
    }
    if(byte&0x80u) {
        e->have=0;e->status=0;
        if((n=data_bytes(byte))<0) return 0;
        if(byte<0xf0u) e->status=byte;
        e->message[0]=byte;e->have=1;e->need=(uint8_t)(n+1);
        if(e->have<e->need) return 0;
    } else {
        if(!e->have) {
            if(!e->status) return 0;
            e->message[0]=e->status;e->have=1;e->need=(uint8_t)(data_bytes(e->status)+1);
        }
        e->message[e->have++]=byte;
        if(e->have<e->need) return 0;
    }
    if(e->message[0]<0xf0u) cin=e->message[0]>>4;
    else cin=e->have==1u?0x5u:e->have==2u?0x2u:0x3u;
    emit(packet,cable,(uint8_t)cin,e->message,e->have);
    e->have=0;
    return 1;
}
uint32_t shzum_decode(const uint8_t packet[4],uint8_t *cable,uint8_t out[3])
{
    static const uint8_t length[16]={0,0,2,3,3,1,2,3,3,3,3,3,2,2,3,1};
    const uint32_t n=length[packet[0]&15u];uint32_t i;
    if(cable) *cable=(uint8_t)(packet[0]>>4);
    for(i=0;i<n;++i) out[i]=packet[1u+i];
    return n;
}
uint32_t shzum_cables(const uint8_t *config,uint32_t length,uint8_t interface,uint8_t address)
{
    uint32_t pos=0;int inside=0,found=0;
    while(config && pos+2u<=length) {
        const uint8_t *d=config+pos;const uint32_t len=d[0];
        if(len<2u || len>length-pos) break;
        if(d[1]==4u && len>=9u) { inside=d[2]==interface && !d[3];found=0; }
        else if(inside && d[1]==5u && len>=7u) found=d[2]==address;
        else if(inside && found && d[1]==0x25u && len>=4u && d[2]==1u) return d[3]>=1u && d[3]<=16u?d[3]:1u;
        pos+=len;
    }
    return 1u;
}
