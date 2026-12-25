/* SPDX-License-Identifier: GPL-2.0-only -- original multi-device xHCI USB HID host. */
#ifndef SHIZUKU_XHCI_HID_HOST_H
#define SHIZUKU_XHCI_HID_HOST_H
#include "../xhci_native/xhci.h"
#include "../shz_laptop/laptop.h"

/* Every keyboard and pointing device behind one xHCI controller: root ports,
 * USB2 hubs (up to five tiers, with transaction translators), composite devices
 * and hot plug. Polling only, serialized by the caller, thread context.
 * The controller must have been opened with xhci_open_host.
 *
 * Handled: USB2 protocol ports, low/full/high speed; boot-protocol keyboards;
 * report-protocol mice, tablets and touch screens (X, Y, wheel, 5 buttons) with
 * boot-mouse fallback when the report descriptor is not understood; endpoint
 * halt recovery. Not handled: SuperSpeed devices (HID devices do not use it),
 * other device classes, non-boot keyboards, suspend/resume. */
#define XHCIH_DEVICES 24u
#define XHCIH_INTERFACES 4u
#define XHCIH_LAYOUTS 8u        /* pointer interfaces with a parsed report layout */
#define XHCIH_PORTS 256u
#define XHCIH_HUB_PORTS 15u     /* route strings address ports 1..15 */
#define XHCIH_DEVICE_PAGES 12u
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
};
enum xhcih_kind { XHCIH_NONE=0, XHCIH_KEYBOARD, XHCIH_MOUSE, XHCIH_BOOT_MOUSE };
struct xhcih_interface {
    uint8_t kind,number,dci,layout,recover,leds,recoveries,queued_on;
    uint16_t mps,transfer,interval;
    uint32_t index,cycle,id;
};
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
    uint8_t port_usb2[XHCIH_PORTS],port_type[XHCIH_PORTS];
    uint8_t port_child[XHCIH_PORTS],port_attempts[XHCIH_PORTS];
    uint8_t slot_device[256];               /* device index+1 */
    uint32_t stride,next_id,port_dirty,leds,dead;
    uint64_t next_scan_us,next_hub_us,command_pointer;
    uint32_t command_pending,command_code,command_slot;
    uint32_t transfer_slot,transfer_pending,transfer_code,transfer_residue,transfer_short;
    uint64_t transfer_data,transfer_status;
    uint32_t reports,attached,failures;
    int last_error;
};
/* x: READY after xhci_open_host, exclusively owned. h: zeroed caller storage. */
int xhcih_open(struct xhcih *h,struct xhci_device *x,const struct xhcih_sink *sink);
/* Delivers posted reports, handles hot plug and hub ports. A negative return
 * means the controller failed; call xhcih_close. */
int xhcih_poll(struct xhcih *h);
void xhcih_set_leds(struct xhcih *h,uint32_t leds);
/* Reports every interface detached, closes the controller, releases DMA.
 * XHCI_QUARANTINED: the controller may still own memory, keep everything. */
int xhcih_close(struct xhcih *h);
#endif
