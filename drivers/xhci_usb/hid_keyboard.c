/* SPDX-License-Identifier: GPL-2.0-only -- original USB boot-keyboard to PS/2 set 1 translation. */
#include "hid_keyboard.h"

/* Usages 0x04..0x65 of the keyboard page; bit 8 marks an E0 prefix. */
#define E(v) (0x100u|(v))
static const uint16_t table[0x66-0x04]={
    /* 04 A..Z */ 0x1e,0x30,0x2e,0x20,0x12,0x21,0x22,0x23,0x17,0x24,0x25,0x26,0x32,0x31,0x18,0x19,
                  0x10,0x13,0x1f,0x14,0x16,0x2f,0x11,0x2d,0x15,0x2c,
    /* 1e 1..0 */ 0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,
    /* 28 */ 0x1c,0x01,0x0e,0x0f,0x39,0x0c,0x0d,0x1a,0x1b,0x2b,0x2b,0x27,0x28,0x29,0x33,0x34,0x35,0x3a,
    /* 3a F1..F12 */ 0x3b,0x3c,0x3d,0x3e,0x3f,0x40,0x41,0x42,0x43,0x44,0x57,0x58,
    /* 46 PrtSc, ScrollLock, Pause */ E(0x37),0x46,0,
    /* 49 */ E(0x52),E(0x47),E(0x49),E(0x53),E(0x4f),E(0x51),E(0x4d),E(0x4b),E(0x50),E(0x48),
    /* 53 NumLock, keypad / * - + Enter */ 0x45,E(0x35),0x37,0x4a,0x4e,E(0x1c),
    /* 59 keypad 1..9 0 . */ 0x4f,0x50,0x51,0x4b,0x4c,0x4d,0x47,0x48,0x49,0x52,0x53,
    /* 64 non-US \, Application */ 0x56,E(0x5d),
};
static const uint16_t modifier_table[8]={0x1d,0x2a,0x38,E(0x5b),E(0x1d),0x36,E(0x38),E(0x5c)};
_Static_assert(sizeof(table)/sizeof(table[0])==0x66-0x04,"usage table");

int hidkbd_scan(uint8_t usage,uint8_t *scan,uint32_t *prefix)
{
    uint32_t v=0;
    if(usage==0x48u) { *scan=0x45u;*prefix=HIDKBD_PAUSE;return 1; }
    if(usage>=0x04u && usage<0x66u) v=table[usage-0x04u];
    else if(usage>=0xe0u && usage<=0xe7u) v=modifier_table[usage-0xe0u];
    else if(usage==0x90u) v=E(0x38);        /* LANG1 (Han/Yeong) sits on right Alt */
    else if(usage==0x91u) v=E(0x1d);        /* LANG2 (Hanja) sits on right Ctrl */
    if(!v) return 0;
    *scan=(uint8_t)v;*prefix=v>>8;return 1;
}
static void emit(const struct hidkbd_sink *s,uint8_t usage,int up)
{
    uint8_t scan;uint32_t prefix;
    if(hidkbd_scan(usage,&scan,&prefix)) s->key(s->context,scan,prefix,up);
}
static int held(const uint8_t *keys,uint8_t usage)
{
    uint32_t i;
    for(i=0;i<6u;++i) if(keys[i]==usage) return 1;
    return 0;
}
void hidkbd_report(struct hidkbd *k,const uint8_t report[8],uint64_t now_us,const struct hidkbd_sink *s)
{
    uint32_t i,changed=(uint32_t)(k->modifiers^report[0]);
    /* ErrorRollOver: too many keys; the report says nothing about what is held. */
    for(i=2;i<8u;++i) if(report[i]==1u) return;
    /* Modifiers go down before the keys they qualify and up after them. */
    for(i=0;i<8u;++i) if((changed&report[0])&(1u<<i)) emit(s,(uint8_t)(0xe0u+i),0);
    for(i=0;i<6u;++i) if(k->keys[i]>3u && !held(report+2,k->keys[i])) {
        emit(s,k->keys[i],1);
        if(k->repeat==k->keys[i]) k->repeat=0;
    }
    for(i=2;i<8u;++i) if(report[i]>3u && !held(k->keys,report[i])) {
        emit(s,report[i],0);
        if(report[i]!=0x48u) { k->repeat=report[i];k->repeat_at_us=now_us+HIDKBD_REPEAT_DELAY_US; }
    }
    for(i=0;i<8u;++i) if((changed&k->modifiers)&(1u<<i)) emit(s,(uint8_t)(0xe0u+i),1);
    k->modifiers=report[0];
    for(i=0;i<6u;++i) k->keys[i]=report[i+2u];
}
void hidkbd_tick(struct hidkbd *k,uint64_t now_us,const struct hidkbd_sink *s)
{
    if(!k->repeat || now_us<k->repeat_at_us) return;
    emit(s,k->repeat,0);
    k->repeat_at_us=now_us+HIDKBD_REPEAT_PERIOD_US;
}
void hidkbd_release(struct hidkbd *k,const struct hidkbd_sink *s)
{
    static const uint8_t none[8]={0};
    hidkbd_report(k,none,0,s);
    k->repeat=0;
}
