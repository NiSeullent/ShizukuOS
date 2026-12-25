/* SPDX-License-Identifier: GPL-2.0-only -- host test of the USB boot-keyboard translation. */
#include "hid_keyboard.h"
#include <stdio.h>
#include <string.h>

static char log_text[2048];
static unsigned failures,checks;
static void key(void *c,uint8_t scan,uint32_t prefix,int up)
{
    (void)c;
    sprintf(log_text+strlen(log_text),"%s%s%02x%s ",prefix==1?"e0:":"",prefix==2?"pause:":"",scan,up?"^":"");
}
static void expect(const char *want,const char *what)
{
    ++checks;
    if(strcmp(log_text,want)) { ++failures;printf("FAIL %s: got \"%s\" want \"%s\"\n",what,log_text,want); }
    log_text[0]=0;
}
int main(void)
{
    struct hidkbd k;struct hidkbd_sink s={0,key};uint8_t r[8]={0};unsigned u,mapped=0;
    memset(&k,0,sizeof k);
    r[0]=0x02;r[2]=0x04;hidkbd_report(&k,r,1000,&s);expect("2a 1e ","shift goes down before the key");
    hidkbd_report(&k,r,2000,&s);expect("","an unchanged report emits nothing");
    hidkbd_tick(&k,400000,&s);expect("","no repeat before the delay");
    hidkbd_tick(&k,501000,&s);expect("1e ","first typematic repeat");
    hidkbd_tick(&k,510000,&s);expect("","repeat rate");
    hidkbd_tick(&k,535000,&s);expect("1e ","second repeat");
    r[0]=0;r[2]=0;hidkbd_report(&k,r,600000,&s);expect("1e^ 2a^ ","modifier is released after the key");
    hidkbd_tick(&k,2000000,&s);expect("","a released key stops repeating");
    r[2]=0x52;hidkbd_report(&k,r,0,&s);expect("e0:48 ","cursor keys carry E0");
    r[3]=0x05;hidkbd_report(&k,r,0,&s);expect("30 ","second key");
    memset(r+2,1,6);hidkbd_report(&k,r,0,&s);expect("","rollover keeps the held keys");
    memset(r,0,8);r[2]=0x05;hidkbd_report(&k,r,0,&s);expect("e0:48^ ","slot moves do not re-press");
    hidkbd_release(&k,&s);expect("30^ ","release on unplug");
    memset(r,0,8);r[0]=0x40;hidkbd_report(&k,r,0,&s);expect("e0:38 ","right Alt (Han/Yeong position)");
    hidkbd_release(&k,&s);expect("e0:38^ ","");
    memset(r,0,8);r[2]=0x48;hidkbd_report(&k,r,0,&s);expect("pause:45 ","Pause");
    hidkbd_tick(&k,9000000,&s);expect("","Pause does not repeat");
    for(u=0;u<256;++u) { uint8_t sc;uint32_t p;mapped+=(unsigned)hidkbd_scan((uint8_t)u,&sc,&p); }
    ++checks;
    if(mapped!=0x66-0x04+8+2) { ++failures;printf("FAIL mapped usages %u\n",mapped); }
    printf("test_hid_keyboard: %u checks, %u failed\n",checks,failures);
    return failures!=0;
}
