/* SPDX-License-Identifier: GPL-2.0-only -- USB Video Class (webcams): the streaming interface's formats and alternate
 * settings, and frames out of payload transfers. Pure functions; test_usb_video.c checks them. */
#ifndef SHZ_USB_VIDEO_H
#define SHZ_USB_VIDEO_H
#include <stdint.h>

#define SHZUV_MODES 32u
#define SHZUV_ALTERNATES 24u
#define SHZUV_YUY2 1u
#define SHZUV_MJPEG 2u

struct shzuv_mode {
    uint8_t format_index,frame_index,kind;
    uint16_t width,height;
    uint32_t interval;          /* 100 ns units per frame */
    uint32_t max_frame;         /* bytes */
};
struct shzuv_alternate {
    uint8_t alternate,endpoint,interval,burst;
    uint16_t max_packet;        /* without the high-bandwidth bits */
    uint32_t payload;           /* bytes per service interval */
};
struct shzuv_device {
    uint16_t version;           /* bcdUVC */
    uint8_t modes,alternates;
    struct shzuv_mode mode[SHZUV_MODES];
    struct shzuv_alternate alternate[SHZUV_ALTERNATES];
};
/* Reads configuration descriptor bytes for VideoStreaming interface `streaming`; `payload_limit` drops alternate
 * settings that carry more per interval than the host takes. Returns 1 when there is a mode and an isochronous IN
 * alternate. */
int shzuv_parse(const uint8_t *config,uint32_t length,uint8_t streaming,uint32_t payload_limit,struct shzuv_device *);
/* The smallest alternate that carries `payload`, else the largest; index into alternate[]. */
uint32_t shzuv_alternate_for(const struct shzuv_device *,uint32_t payload);
/* Length of the probe/commit control for the device's UVC version. */
uint32_t shzuv_probe_length(const struct shzuv_device *);

struct shzuv_assembler {
    uint32_t have;
    uint8_t fid,started,bad,done;
};
/* Appends one service interval's data (payload header + image bytes) to `frame`. Returns the frame's length when this
 * completes one, else 0. `exact` is the frame size of uncompressed formats, 0 for MJPEG. After a nonzero return the
 * caller takes the frame before the next call. */
uint32_t shzuv_payload(struct shzuv_assembler *,const uint8_t *data,uint32_t length,uint8_t *frame,uint32_t capacity,
                       uint32_t exact);
#endif
