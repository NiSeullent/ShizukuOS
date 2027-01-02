/* SPDX-License-Identifier: GPL-2.0-only -- function drivers beside HID on the multi-device xHCI host (hid_host.c).
 *
 * A class is offered every interface (alternate setting 0) of a new device that is neither a hub nor claimed HID.
 * The classes are asked in registration order; the first claim() that returns nonzero owns the interface. The host
 * then configures that interface's endpoints and calls attach(). Every callback and every xhcih_fn_* call runs on the
 * USB thread only: another thread queues its request and lets poll() carry it out.
 *
 * Register a class in the table in shizukudos/kernel64/laptop_input_native.c. */
#ifndef SHIZUKU_XHCI_USB_FUNCTION_H
#define SHIZUKU_XHCI_USB_FUNCTION_H
#include <stdint.h>

#define XHCIH_FN_ENDPOINTS 6u
#define XHCIH_FN_TRANSFER_MAX 65536u            /* one xhcih_fn_bulk call */
#define XHCIH_ISO_PACKET_MAX 1024u              /* one service interval of an isochronous endpoint */
#define XHCIH_ISO_DEPTH 48u                     /* packets that can wait on the endpoint */
#define XHCIH_STREAM_PAYLOAD_MAX 3072u          /* one service interval of an isochronous IN endpoint */

struct xhcih_function;                          /* one claimed interface of one attached device */
struct xhcih_usb_id {
    uint16_t vendor,product,bcd_device;
    uint8_t device_class,device_subclass,device_protocol,speed;   /* speed: 1 full, 2 low, 3 high */
};
struct xhcih_usb_endpoint { uint8_t address,attributes,interval; uint16_t max_packet; };
struct xhcih_usb_interface {
    uint8_t number,klass,subclass,protocol,endpoint_count;
    struct xhcih_usb_endpoint endpoint[XHCIH_FN_ENDPOINTS];
};
struct xhcih_class {
    const char *name;
    int (*claim)(void *context,const struct xhcih_usb_id *,const struct xhcih_usb_interface *);
    /* config is the whole configuration descriptor, valid during the call. Nonzero releases the interface. */
    int (*attach)(void *context,struct xhcih_function *,const struct xhcih_usb_id *,
                  const struct xhcih_usb_interface *,const uint8_t *config,uint32_t length);
    /* One completed transfer of an endpoint opened with xhcih_fn_listen. */
    void (*data)(void *context,struct xhcih_function *,uint8_t endpoint,const uint8_t *data,uint32_t length);
    /* Unplug, or the controller failed. `function` is invalid once this returns. */
    void (*detach)(void *context,struct xhcih_function *);
    void (*poll)(void *context,struct xhcih_function *);           /* optional; every host poll */
    void *context;
    uint8_t alternates;         /* may claim an interface whose alternate 0 has no endpoints (audio, video) */
};
/* EP0, any request type (standard, class or vendor; IN or OUT). length <= 4096. 0 on success. */
int xhcih_fn_control(struct xhcih_function *,uint8_t request_type,uint8_t request,uint16_t value,uint16_t index,
                     void *data,uint16_t length,uint32_t *actual);
/* Keeps transfers queued on an interrupt or bulk IN endpoint (max_packet <= 1024); completions arrive in data(). */
int xhcih_fn_listen(struct xhcih_function *,uint8_t endpoint);
/* One bulk or interrupt transfer, either direction, waiting for its completion. 0 on success; a short IN is success
 * with *actual < length. A stalled endpoint is cleared and reported as an error. */
int xhcih_fn_bulk(struct xhcih_function *,uint8_t endpoint,void *data,uint32_t length,uint32_t *actual,uint32_t timeout_us);
/* One isochronous OUT endpoint of an alternate setting: sends SET_INTERFACE and adds the endpoint. */
int xhcih_fn_iso_open(struct xhcih_function *,uint8_t alternate,uint8_t endpoint,uint16_t max_packet,uint8_t interval);
/* Queues one service interval's data. XHCI_NO_MEMORY when XHCIH_ISO_DEPTH packets are waiting. */
int xhcih_fn_iso_write(struct xhcih_function *,const void *data,uint32_t length);
/* Starts what iso_write queued. */
int xhcih_fn_iso_start(struct xhcih_function *);
uint32_t xhcih_fn_iso_queued(const struct xhcih_function *);
/* Drops what is queued; for an endpoint that stopped completing. */
int xhcih_fn_iso_reset(struct xhcih_function *);
/* Stops the endpoint, selects alternate 0 and frees the buffers. */
void xhcih_fn_iso_close(struct xhcih_function *);
/* Whether two functions are interfaces of one attached device. */
int xhcih_fn_same_device(const struct xhcih_function *,const struct xhcih_function *);
/* One isochronous IN endpoint of an alternate setting: sends SET_INTERFACE, adds the endpoint and keeps transfers
 * queued on it. Each service interval's data arrives in the class's data(). max_packet is the packet size (without the
 * high-bandwidth bits), burst the extra packets per interval, payload <= XHCIH_STREAM_PAYLOAD_MAX. */
int xhcih_fn_stream_open(struct xhcih_function *,uint8_t alternate,uint8_t endpoint,uint16_t max_packet,uint8_t burst,
                         uint32_t payload,uint8_t interval);
/* Stops the endpoint, selects alternate 0 and frees the buffers. */
void xhcih_fn_stream_close(struct xhcih_function *);
/* The kernel's private pointer for this function (NULL until set). */
void xhcih_fn_set_user(struct xhcih_function *,void *);
void *xhcih_fn_user(const struct xhcih_function *);
#endif
