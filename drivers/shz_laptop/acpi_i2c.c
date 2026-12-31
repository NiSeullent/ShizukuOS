/* SPDX-License-Identifier: GPL-2.0-only -- see acpi_i2c.h. AML encodings: ACPI 6.5 chapters 20 and 6.4.3.8. */
#include "acpi_i2c.h"

static int same(const uint8_t *p,const char *s,unsigned n)
{
    unsigned i;
    for(i=0;i<n;i++) if(p[i]!=(uint8_t)s[i]) return 0;
    return 1;
}
static int lead(uint8_t c) { return (c>='A' && c<='Z') || c=='_'; }
static int segment(const uint8_t *p)
{
    unsigned i;
    if(!lead(p[0])) return 0;
    for(i=1;i<4;i++) if(!lead(p[i]) && !(p[i]>='0' && p[i]<='9')) return 0;
    return 1;
}
/* The last segment of the NameString at p (p + *used is what follows); 0 when it is none. */
static const uint8_t *name_string(const uint8_t *p,size_t n,size_t *used)
{
    size_t at=0;unsigned segments=1,i;
    while(at<n && (p[at]=='\\' || p[at]=='^')) at++;
    if(at>=n) return 0;
    if(p[at]==0x2e) { segments=2;at++; }
    else if(p[at]==0x2f) { if(at+1>=n) return 0;segments=p[at+1];at+=2; }
    if(!segments || (size_t)segments*4u>n-at) return 0;
    for(i=0;i<segments;i++) if(!segment(p+at+4u*i)) return 0;
    *used=at+4u*segments;
    return p+at+4u*(segments-1u);
}
static void find_scopes(struct shz_acpi_i2c_table *t,const uint8_t *p,size_t n)
{
    size_t i,used;
    t->scopes=0;
    for(i=0;i+7<=n && t->scopes<SHZ_ACPI_I2C_SCOPES;i++) {
        size_t at=i+2,length,extra,k;const uint8_t *name;
        if(p[i]!=0x5b || p[i+1]!=0x82) continue;                 /* ExtOpPrefix DeviceOp */
        extra=p[at]>>6;
        if(extra>=n-at) continue;
        length=extra ? (size_t)(p[at]&0x0f) : (size_t)(p[at]&0x3f);
        for(k=0;k<extra;k++) length|=(size_t)p[at+1+k]<<(4+8*k);
        if(length<=extra+1 || length>n-at) continue;
        name=name_string(p+at+1+extra,length-1-extra,&used);
        if(!name) continue;
        t->scope[t->scopes].start=(uint32_t)i;
        t->scope[t->scopes].end=(uint32_t)(at+length);
        for(k=0;k<4;k++) t->scope[t->scopes].name[k]=(char)name[k];
        t->scope[t->scopes].hid=0;
        t->scopes++;
    }
}
/* The innermost Device around `pos`; SHZ_ACPI_I2C_SCOPES when there is none. */
static uint32_t scope_of(const struct shz_acpi_i2c_table *t,size_t pos)
{
    uint32_t i,best=SHZ_ACPI_I2C_SCOPES,size=0xffffffffu;
    for(i=0;i<t->scopes;i++)
        if(pos>t->scope[i].start && pos<t->scope[i].end && t->scope[i].end-t->scope[i].start<size) {
            best=i;size=t->scope[i].end-t->scope[i].start;
        }
    return best;
}
static int integer(const uint8_t *p,size_t n,uint64_t *v)
{
    unsigned bytes,i;
    if(!n) return 0;
    if(p[0]<=1) { *v=p[0];return 1; }
    bytes=p[0]==0x0a ? 1u : p[0]==0x0b ? 2u : p[0]==0x0c ? 4u : p[0]==0x0e ? 8u : 0u;
    if(!bytes || n<1u+bytes) return 0;
    *v=0;
    for(i=0;i<bytes;i++) *v|=(uint64_t)p[1+i]<<(8*i);
    return 1;
}
static void add_controller(struct shz_acpi_i2c_table *t,const char name[4],uint32_t adr)
{
    unsigned k;
    if(t->controllers>=SHZ_ACPI_I2C_CONTROLLERS) return;
    for(k=0;k<4;k++) t->controller[t->controllers].name[k]=name[k];
    t->controller[t->controllers++].adr=adr;
}
/* I2cSerialBus at p (large item 0x0E): the address and the controller's name. */
static int i2c_resource(const uint8_t *p,size_t n,uint16_t *address,char controller[5])
{
    size_t length,data,source,end,last,i;uint32_t speed;
    if(n<18 || p[0]!=0x8e) return 0;
    length=(size_t)p[1]|((size_t)p[2]<<8);
    if(length>n-3 || length<15 || (p[3]!=1 && p[3]!=2) || p[5]!=1) return 0;      /* revision, bus type I2C */
    if(p[7]&1u) return 0;                                                       /* 10-bit addressing */
    data=(size_t)p[10]|((size_t)p[11]<<8);
    source=12+data;end=3+length;
    if(data<6 || source>=end) return 0;
    speed=(uint32_t)p[12]|((uint32_t)p[13]<<8)|((uint32_t)p[14]<<16)|((uint32_t)p[15]<<24);
    *address=(uint16_t)(p[16]|((uint16_t)p[17]<<8));
    if(!speed || speed>3400000u || *address>0x77) return 0;
    for(i=source;i<end && p[i];i++) if(p[i]<0x20 || p[i]>0x7e) return 0;
    if(i==end || i==source) return 0;
    for(last=i;last>source && p[last-1]!='.' && p[last-1]!='\\' && p[last-1]!='^';last--) {}
    if(i-last>4 || i==last) return 0;
    for(i=0;i<4;i++) controller[i]=p[last] ? (char)p[last++] : '_';          /* "I2C" is stored as "I2C_" */
    controller[4]=0;
    return 1;
}
void shz_acpi_i2c_add(struct shz_acpi_i2c_table *t,const uint8_t *p,size_t n)
{
    static const uint8_t eisa[4]={0x41,0xd0,0x0c,0x50};                         /* EisaId("PNP0C50") */
    size_t i,k;
    if(!t || !p || n>0x1000000u) return;
    find_scopes(t,p,n);
    for(i=0;i<n;i++) {
        uint32_t s;uint64_t v;
        if((i+5<=n && p[i]==0x0c && same(p+i+1,(const char *)eisa,4)) ||
           (i+9<=n && p[i]==0x0d && same(p+i+1,"PNP0C50",8)) || (i+10<=n && p[i]==0x0d && same(p+i+1,"ACPI0C50",9))) {
            if((s=scope_of(t,i))<SHZ_ACPI_I2C_SCOPES) t->scope[s].hid=1;
        } else if(i+6<=n && p[i]==0x08 && same(p+i+1,"_ADR",4) && integer(p+i+5,n-i-5,&v)) {
            if(v>0xffffu && v<=0x001f0007u && (s=scope_of(t,i))<SHZ_ACPI_I2C_SCOPES)
                add_controller(t,t->scope[s].name,(uint32_t)v);
        }
    }
    for(i=0;i<n;i++) {
        uint16_t address;char controller[5];uint32_t s;struct shz_acpi_i2c_device *d;
        if(!i2c_resource(p+i,n-i,&address,controller)) continue;
        s=scope_of(t,i);
        if(s>=SHZ_ACPI_I2C_SCOPES || !t->scope[s].hid) continue;
        if(address<8) { t->computed++;continue; }
        for(k=0;k<t->count;k++) {
            d=&t->device[k];
            if(d->address==address && same((const uint8_t *)d->controller,controller,4)) break;
        }
        if(k<t->count || t->count>=SHZ_ACPI_I2C_DEVICES) continue;
        d=&t->device[t->count++];
        for(k=0;k<4;k++) { d->name[k]=t->scope[s].name[k];d->controller[k]=controller[k]; }
        d->name[4]=d->controller[4]=0;
        d->address=address;d->has_adr=0;d->adr=0;
    }
}
void shz_acpi_i2c_resolve(struct shz_acpi_i2c_table *t)
{
    uint32_t i,k;
    for(i=0;i<t->count;i++)
        for(k=0;k<t->controllers;k++)
            if(same((const uint8_t *)t->controller[k].name,t->device[i].controller,4)) {
                t->device[i].adr=t->controller[k].adr;t->device[i].has_adr=1;
                break;
            }
}
