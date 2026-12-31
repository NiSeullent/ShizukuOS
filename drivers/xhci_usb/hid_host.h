/* SPDX-License-Identifier: GPL-2.0-only -- original multi-device xHCI USB HID host. */
#ifndef SHIZUKU_XHCI_HID_HOST_H
#define SHIZUKU_XHCI_HID_HOST_H
#include "../xhci_native/xhci.h"
#include "../shz_laptop/laptop.h"
#include "usb_function.h"

/* Every keyboard and pointing device behind one xHCI controller: root ports,
 * USB2 hubs (up to five tiers, with transaction translators), composite devices
 * and hot plug. Polling only, serialized by the caller, thread context.
 * The controller must have been opened with xhci_open_host.
 *
 * Handled: USB2 protocol ports, low/full/high speed; boot-protocol keyboards;
 * report-protocol mice, tablets and touch screens (X, Y, wheel, 5 buttons) with
 * boot-mouse fallback when the report descriptor is not understood; other HID
 * interfaces (game controllers, report-protocol keyboards) through the sink's
 * hid_* calls; other classes through struct xhcih_class (usb_function.h), with
 * interrupt and bulk endpoints; endpoint halt recovery. Isochronous OUT for function classes.
 * Not handled: suspend/resume. */
#define XHCIH_DEVICES 24u
#define XHCIH_INTERFACES 4u
#define XHCIH_LAYOUTS 8u        /* pointer interfaces with a parsed report layout */
#define XHCIH_PORTS 256u
#define XHCIH_HUB_PORTS 15u     /* route strings address ports 1..15 */
#define XHCIH_DEVICE_PAGES 12u
#define XHCIH_FUNCTIONS 8u      /* claimed interfaces of function classes */
#define XHCIH_FN_PAGES 7u       /* one ring per endpoint and a bounce page */
#define XHCIH_CONFIG_MAX 4096u
#define XHCIH_LED_NUM 1u
#define XHCIH_LED_CAPS 2u
#define XHCIH_LED_SCROLL 4u

struct xhcih_pointer {
    int32_t x,y,wheel;                      /* wheel: detents, positive away from the user */
    int32_t x_min,x_max,y_min,y_max;        /* logical range when absolute */
    uint8_t absolute,buttons;               /* bit0 left, 1 right, 2 middle, 3 X1, 4 X2 */
};
/* `id` names one interface of one attached device and is never reused. */
struct xhcih_sink {
    void *context;
    void (*keyboard)(void *,uint32_t id,const uint8_t report[8]);
    void (*pointer)(void *,uint32_t id,const struct xhcih_pointer *);
    void (*detached)(void *,uint32_t id);   /* release everything `id` holds down */
    void (*attached)(void *,uint32_t id,uint32_t keyboard,uint32_t port,uint32_t vendor,uint32_t product);
    void (*failed)(void *,uint32_t port,int error,uint32_t stage);
    void (*sleep_us)(void *,uint32_t us);   /* may yield; the clock is ops.now_us */
    /* Optional. A HID interface that is neither a boot keyboard nor a pointer is offered with its report
     * descriptor; a handle > 0 takes it, and `id` is what xhcih_hid_output expects. */
    int (*hid_attach)(void *,const uint8_t *descriptor,uint32_t length,uint16_t vendor,uint16_t product,uint32_t id);
    void (*hid_input)(void *,int handle,const uint8_t *report,uint32_t length);
    void (*hid_poll)(void *,int handle);    /* every host poll; may call xhcih_hid_output */
    void (*hid_detach)(void *,int handle);
    const struct xhcih_class *const *classes;       /* optional function classes, asked in this order */
    uint32_t class_count;
};
enum xhcih_kind { XHCIH_NONE=0, XHCIH_KEYBOARD, XHCIH_MOUSE, XHCIH_BOOT_MOUSE, XHCIH_HID };
struct xhcih_interface {
    uint8_t kind,number,dci,layout,recover,leds,recoveries,queued_on;
    uint16_t mps,transfer,interval;
    uint32_t index,cycle,id;
    int handle;                             /* XHCIH_HID: the sink's handle */
};
struct xhcih_fn_pipe {
    uint8_t address,dci,type,listening,recover,recoveries,done_head,done_count;
    uint16_t mps,interval,stride;
    uint32_t index,cycle;
    uint8_t done_index[16];
    uint16_t done_length[16];
    struct xhci_dma buffer;                 /* receive buffers, allocated by xhcih_fn_listen */
};
struct xhcih_iso {
    struct xhci_dma area;                   /* a page of TRBs, then the packet buffers */
    uint8_t dci,open;
    uint16_t mps;
    uint32_t index,cycle,queued,sequence;
};
#define XHCIH_STREAM_BUFFERS 128u
struct xhcih_stream {
    struct xhci_dma area;                   /* ring page, then the buffers */
    uint32_t max;                           /* bytes per service interval */
    uint16_t packet;                        /* max packet size */
    uint16_t index;                         /* next free TRB */
    uint8_t open,dci,burst,cycle,outstanding,done_head,done_count,address,superspeed;
    uint8_t buffer_of[256];                 /* by TRB */
    struct { uint16_t length;uint8_t buffer; } done[XHCIH_STREAM_BUFFERS];
};
struct xhcih_function {
    struct xhcih *h;
    const struct xhcih_class *cls;          /* NULL: attach refused it */
    struct xhci_dma dma;
    struct xhci_dma bulk;                   /* 64 KiB transfer buffer, allocated by the first large xhcih_fn_bulk */
    void *user;
    uint8_t used,device,number,pipes,no_bulk;
    struct xhcih_fn_pipe pipe[XHCIH_FN_ENDPOINTS];
    struct xhcih_iso iso;
    struct xhcih_stream stream;
};
/* One isochronous IN endpoint (cameras). Every queued transfer has its own page-sized buffer. */
struct xhcih_device {
    struct xhci_dma dma;
    uint8_t used,slot,speed,root_port,depth,hub,hub_ports,parent,parent_port;
    uint8_t tt_slot,tt_port,ttt,interfaces,ep0_broken,power_good,gone;
    uint16_t vendor,product;
    uint32_t route,ep0_packet,ep0_index,ep0_cycle;
    uint8_t child[XHCIH_HUB_PORTS+1u],attempts[XHCIH_HUB_PORTS+1u]; /* child = device index+1 */
    struct xhcih_interface iface[XHCIH_INTERFACES];
};
struct xhcih {
    struct xhci_device *x;
    struct xhcih_sink sink;
    struct xhcih_device device[XHCIH_DEVICES];
    struct shz_hid_layout layout[XHCIH_LAYOUTS];
    uint8_t layout_used[XHCIH_LAYOUTS];
    uint8_t port_major[XHCIH_PORTS],port_type[XHCIH_PORTS];  /* major: 2 or 3 (0: no protocol) */
    uint8_t port_child[XHCIH_PORTS],port_attempts[XHCIH_PORTS];
    uint8_t slot_device[256];               /* device index+1 */
    uint32_t stride,next_id,port_dirty,leds,dead;
    uint64_t next_scan_us,next_hub_us,command_pointer;
    uint32_t command_pending,command_code,command_slot;
    uint32_t transfer_slot,transfer_pending,transfer_code,transfer_residue,transfer_short;
    uint64_t transfer_data,transfer_status;
    /* the one synchronous transfer on another endpoint */
    uint32_t sync_slot,sync_dci,sync_pending,sync_code,sync_residue;
    uint64_t sync_pointer;
    struct xhcih_function function[XHCIH_FUNCTIONS];
    struct shz_hid_layout scratch;          /* report descriptor being examined */
    uint8_t config[XHCIH_CONFIG_MAX];       /* configuration descriptor during enumeration */
    uint8_t packet[1024];                   /* completion handed to a class */
    uint32_t reports,attached,failures;
    int last_error;
};
/* x: READY after xhci_open_host, exclusively owned. h: zeroed caller storage. */
int xhcih_open(struct xhcih *h,struct xhci_device *x,const struct xhcih_sink *sink);
/* Delivers posted reports, handles hot plug and hub ports. A negative return
 * means the controller failed; call xhcih_close. */
int xhcih_poll(struct xhcih *h);
void xhcih_set_leds(struct xhcih *h,uint32_t leds);
/* SET_REPORT(output) to the HID interface `id`; numbered: report[0] is the report ID. From hid_poll only. */
int xhcih_hid_output(struct xhcih *h,uint32_t id,int numbered,const uint8_t *report,uint32_t length);
/* Reports every interface detached, closes the controller, releases DMA.
 * XHCI_QUARANTINED: the controller may still own memory, keep everything. */
int xhcih_close(struct xhcih *h);
#endif
