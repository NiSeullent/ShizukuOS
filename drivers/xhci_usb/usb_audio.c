/* SPDX-License-Identifier: GPL-2.0-only -- see usb_audio.h. */
#include "usb_audio.h"

enum { D_INTERFACE=4, D_ENDPOINT=5, D_CS_INTERFACE=0x24, D_CS_ENDPOINT=0x25 };
enum { AC_INPUT_TERMINAL=2, AC_OUTPUT_TERMINAL=3, AC_SELECTOR_UNIT=5, AC_FEATURE_UNIT=6, AS_GENERAL=1, AS_FORMAT_TYPE=2 };
#define SOURCE_RATE 48000u
#define UNITS 16u

static uint32_t rd16(const uint8_t *p) { return (uint32_t)p[0]|((uint32_t)p[1]<<8); }
static uint32_t rd24(const uint8_t *p) { return rd16(p)|((uint32_t)p[2]<<16); }

/* Does a Type I format descriptor offer `rate`? */
static int offers(const uint8_t *d,uint32_t len,uint32_t rate)
{
    uint32_t n=d[7],i;
    if(!n) return len>=14u && rd24(d+8)<=rate && rate<=rd24(d+11);       /* continuous range */
    for(i=0;i<n && 8u+i*3u+3u<=len;++i) if(rd24(d+8u+i*3u)==rate) return 1;
    return 0;
}

struct alternate {
    uint8_t number,link,pcm,channels,sixteen,rate48,rate44,endpoint,interval,rate_control,used;
    uint16_t max_packet;
};
static void consider(const struct alternate *a,uint32_t period_scale,struct shzua_format *best,uint8_t *link)
{
    uint32_t rate,period_us,most,score,old;
    if(!a->used || !a->number || !a->pcm || !a->sixteen || !a->endpoint || (a->channels!=1u && a->channels!=2u))
        return;
    rate=a->rate48?48000u:a->rate44?44100u:0u;
    if(!rate || !a->interval || a->interval>8u) return;
    period_us=(1000u/period_scale)<<(a->interval-1u);
    if(period_us>4000u) return;
    most=(rate*(period_us/125u)+7999u)/8000u;                     /* frames in one interval, rounded up */
    if(most*a->channels*2u>a->max_packet) return;
    score=(rate==48000u?4u:0u)+a->channels;
    old=best->alternate?(best->rate==48000u?4u:0u)+best->channels:0u;
    if(score<=old) return;
    best->alternate=a->number;best->endpoint=a->endpoint;best->interval=a->interval;best->channels=a->channels;
    best->rate_control=a->rate_control;best->max_packet=a->max_packet;best->rate=rate;*link=a->link;
}

int shzua_parse(const uint8_t *config,uint32_t length,uint8_t as_interface,uint32_t period_scale,
                struct shzua_format *out)
{
    struct { uint8_t unit,source,mute; } unit[UNITS];
    struct alternate alt={0};
    uint32_t pos=0,units=0,i;
    uint8_t klass=0,sub=0,number=0,link=0,have_ac=0;
    if(!out) return 0;
    *out=(struct shzua_format){0};
    if(!config || (period_scale!=1u && period_scale!=8u)) return 0;
    while(pos+2u<=length) {
        const uint8_t *d=config+pos;
        const uint32_t len=d[0];
        if(len<2u || len>length-pos) break;
        if(d[1]==D_INTERFACE && len>=9u) {
            consider(&alt,period_scale,out,&link);
            alt=(struct alternate){0};
            number=d[2];klass=d[5];sub=d[6];
            if(klass==1u && sub==1u && !have_ac && !d[7]) { out->ac_interface=number;have_ac=1; }
            if(klass==1u && sub==2u && number==as_interface && !d[7]) { alt.number=d[3];alt.used=1; }
        } else if(d[1]==D_CS_INTERFACE && len>=3u && klass==1u && sub==1u) {
            if(d[2]==AC_FEATURE_UNIT && len>=7u && units<UNITS) {
                unit[units].unit=d[3];unit[units].source=d[4];
                unit[units].mute=d[5] && (d[6]&1u);                /* master channel */
                ++units;
            }
        } else if(d[1]==D_CS_INTERFACE && len>=3u && alt.used) {
            if(d[2]==AS_GENERAL && len>=7u) { alt.link=d[3];alt.pcm=rd16(d+5)==1u; }
            else if(d[2]==AS_FORMAT_TYPE && len>=8u && d[3]==1u) {
                alt.channels=d[4];alt.sixteen=d[5]==2u && d[6]==16u;
                alt.rate48=(uint8_t)offers(d,len,48000u);alt.rate44=(uint8_t)offers(d,len,44100u);
            }
        } else if(d[1]==D_ENDPOINT && len>=7u && alt.used) {
            if((d[3]&3u)==1u && !(d[2]&0x80u) && (d[2]&15u) && !alt.endpoint) {
                alt.endpoint=d[2];alt.max_packet=(uint16_t)(rd16(d+4)&0x7ffu);alt.interval=d[6];
            }
        } else if(d[1]==D_CS_ENDPOINT && len>=4u && alt.used && d[2]==1u) {
            alt.rate_control=d[3]&1u;
        }
        pos+=len;
    }
    consider(&alt,period_scale,out,&link);
    if(!out->alternate) return 0;
    for(i=0;i<units;++i) if(unit[i].source==link) { out->feature_unit=unit[i].unit;out->has_mute=unit[i].mute;break; }
    return 1;
}

/* ---------------------------------------------------------------- recording */
static uint32_t input_rate(const uint8_t *d,uint32_t len)
{
    static const uint32_t rates[]={48000u,44100u,32000u,24000u,22050u,16000u,11025u,8000u};
    uint32_t i;
    for(i=0;i<sizeof(rates)/sizeof(rates[0]);++i) if(offers(d,len,rates[i])) return rates[i];
    return 0;
}
struct input_alternate {
    uint8_t number,link,pcm,channels,sixteen,endpoint,interval,rate_control,used;
    uint16_t max_packet;
    uint32_t rate;
};
static void consider_input(const struct input_alternate *a,uint32_t period_scale,struct shzua_input *best,uint8_t *link)
{
    uint32_t period_us,most;
    if(!a->used || !a->number || !a->pcm || !a->sixteen || !a->endpoint || !a->channels || a->channels>8u || !a->rate)
        return;
    if(!a->interval || a->interval>8u || !a->max_packet || a->max_packet>1024u) return;
    period_us=(1000u/period_scale)<<(a->interval-1u);
    if(period_us>4000u) return;
    most=(a->rate*(period_us/125u)+7999u)/8000u;
    if(most*a->channels*2u>a->max_packet) return;
    /* the higher rate, then stereo over mono, then fewer channels */
    if(best->alternate) {
        if(a->rate<best->rate) return;
        if(a->rate==best->rate && !(best->channels==1u && a->channels>1u) &&
           !(a->channels>1u && a->channels<best->channels)) return;
    }
    best->alternate=a->number;best->endpoint=a->endpoint;best->interval=a->interval;best->channels=a->channels;
    best->rate_control=a->rate_control;best->max_packet=a->max_packet;best->rate=a->rate;*link=a->link;
}
int shzua_parse_input(const uint8_t *config,uint32_t length,uint8_t as_interface,uint32_t period_scale,
                      struct shzua_input *out)
{
    struct { uint8_t id,type,source,mute; } unit[UNITS];
    struct input_alternate alt={0};
    uint32_t pos=0,units=0,i,hop;
    uint8_t klass=0,sub=0,number=0,link=0,have_ac=0,at;
    if(!out) return 0;
    *out=(struct shzua_input){0};
    if(!config || (period_scale!=1u && period_scale!=8u)) return 0;
    while(pos+2u<=length) {
        const uint8_t *d=config+pos;
        const uint32_t len=d[0];
        if(len<2u || len>length-pos) break;
        if(d[1]==D_INTERFACE && len>=9u) {
            consider_input(&alt,period_scale,out,&link);
            alt=(struct input_alternate){0};
            number=d[2];klass=d[5];sub=d[6];
            if(klass==1u && sub==1u && !have_ac && !d[7]) { out->ac_interface=number;have_ac=1; }
            if(klass==1u && sub==2u && number==as_interface && !d[7]) { alt.number=d[3];alt.used=1; }
        } else if(d[1]==D_CS_INTERFACE && len>=3u && klass==1u && sub==1u && units<UNITS) {
            unit[units].id=len>3u?d[3]:0;unit[units].type=d[2];unit[units].source=0;unit[units].mute=0;
            if(d[2]==AC_FEATURE_UNIT && len>=7u) {
                unit[units].source=d[4];unit[units].mute=d[5] && (d[6]&1u);++units;
            } else if(d[2]==AC_SELECTOR_UNIT && len>=6u && d[4]) {
                unit[units].source=d[5];++units;
            } else if(d[2]==AC_OUTPUT_TERMINAL && len>=9u) {
                unit[units].source=d[7];++units;
            }
        } else if(d[1]==D_CS_INTERFACE && len>=3u && alt.used) {
            if(d[2]==AS_GENERAL && len>=7u) { alt.link=d[3];alt.pcm=rd16(d+5)==1u; }
            else if(d[2]==AS_FORMAT_TYPE && len>=8u && d[3]==1u) {
                alt.channels=d[4];alt.sixteen=d[5]==2u && d[6]==16u;alt.rate=input_rate(d,len);
            }
        } else if(d[1]==D_ENDPOINT && len>=7u && alt.used) {
            if((d[3]&3u)==1u && (d[2]&0x80u) && (d[2]&15u) && !alt.endpoint) {
                alt.endpoint=d[2];alt.max_packet=(uint16_t)(rd16(d+4)&0x7ffu);alt.interval=d[6];
            }
        } else if(d[1]==D_CS_ENDPOINT && len>=4u && alt.used && d[2]==1u) {
            alt.rate_control=d[3]&1u;
        }
        pos+=len;
    }
    consider_input(&alt,period_scale,out,&link);
    if(!out->alternate) return 0;
    /* walk back from the streaming output terminal to the nearest feature unit */
    at=link;
    for(hop=0;hop<UNITS && at;++hop) {
        for(i=0;i<units && unit[i].id!=at;++i) {}
        if(i==units) break;
        if(unit[i].type==AC_FEATURE_UNIT) { out->feature_unit=unit[i].id;out->has_mute=unit[i].mute;break; }
        at=unit[i].source;
    }
    return 1;
}
void shzua_capture_init(struct shzua_capture *c,uint32_t rate,uint32_t channels)
{
    *c=(struct shzua_capture){0};
    if(rate<8000u || rate>SOURCE_RATE) rate=SOURCE_RATE;
    c->step=(rate<<16)/SOURCE_RATE;
    c->channels=(uint8_t)(!channels?1u:channels>8u?8u:channels);
}
void shzua_capture_bytes(struct shzua_capture *c,const uint8_t *data,uint32_t bytes,shzua_push push,void *context)
{
    const uint32_t frame=c->channels*2u;
    uint32_t at,ch;
    for(at=0;at+frame<=bytes;at+=frame) {
        int16_t now[2],out[2];
        now[0]=(int16_t)rd16(data+at);
        now[1]=c->channels>1u?(int16_t)rd16(data+at+2u):now[0];
        if(!c->primed) { c->previous[0]=now[0];c->previous[1]=now[1];c->primed=1; }
        while(c->phase<0x10000u) {
            for(ch=0;ch<2u;++ch)
                out[ch]=(int16_t)(c->previous[ch]+
                                  (int32_t)(((int64_t)(now[ch]-c->previous[ch])*(int32_t)c->phase)>>16));
            push(context,out);
            c->phase+=c->step;
        }
        c->phase-=0x10000u;
        c->previous[0]=now[0];c->previous[1]=now[1];
    }
}

static void pull_into(struct shzua_convert *c,shzua_pull pull,void *context)
{
    c->next_real=(uint8_t)(pull(context,c->next)!=0);
    if(!c->next_real) { c->next[0]=0;c->next[1]=0; }
}
void shzua_convert_init(struct shzua_convert *c,uint32_t rate,uint32_t channels)
{
    *c=(struct shzua_convert){0};
    if(rate<8000u || rate>SOURCE_RATE) rate=SOURCE_RATE;
    c->step=(SOURCE_RATE<<16)/rate;             /* at most 6.0 in 16.16: fits */
    c->channels=(uint8_t)(channels==1u?1u:2u);
    c->phase=2u<<16;                            /* the first render pulls current and next */
}
uint32_t shzua_render(struct shzua_convert *c,uint8_t *out,uint32_t frames,shzua_pull pull,void *context)
{
    uint32_t i,real=0,ch;
    for(i=0;i<frames;++i) {
        int32_t v[2];
        while(c->phase>=0x10000u) {
            c->current[0]=c->next[0];c->current[1]=c->next[1];c->current_real=c->next_real;
            pull_into(c,pull,context);
            c->phase-=0x10000u;
        }
        /* a dry source is silence: ask again so audio that arrives later starts at once */
        if(!c->current_real && !c->next_real) pull_into(c,pull,context);
        for(ch=0;ch<2u;++ch)
            v[ch]=c->current[ch]+(int32_t)(((int64_t)(c->next[ch]-c->current[ch])*(int32_t)c->phase)>>16);
        if(c->current_real) ++real;
        if(c->channels==1u) v[0]=(v[0]+v[1])/2;
        for(ch=0;ch<c->channels;++ch) { *out++=(uint8_t)v[ch];*out++=(uint8_t)((uint32_t)v[ch]>>8); }
        c->phase+=c->step;
    }
    return real;
}
uint32_t shzua_due(uint32_t rate,uint32_t period_us,uint32_t *remainder)
{
    /* in units of 125 us, so rate*units stays within 32 bits */
    const uint32_t total=*remainder+rate*(period_us/125u);
    *remainder=total%8000u;
    return total/8000u;
}
