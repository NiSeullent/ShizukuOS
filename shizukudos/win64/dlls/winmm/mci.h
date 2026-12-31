/* SPDX-License-Identifier: GPL-2.0-only
 * MCI (mciSendString / mciSendCommand) inside winmm. mci.c owns device ids, aliases, command parsing, "wait" and
 * "notify"; a device type only plays. Positions are in the device's current time format (milliseconds by default).
 * A driver is called from the thread that sends the command, and mode() also from the dispatcher's monitor thread. */
#ifndef SHZ_WINMM_MCI_H
#define SHZ_WINMM_MCI_H

#include <windows.h>
#include <mmsystem.h>

#define MCI_POS_NONE 0xFFFFFFFFu       /* play(): no "from" / no "to" */

typedef struct mci_driver {
    const WCHAR *type;                 /* "waveaudio", "mpegvideo", "sequencer" */
    UINT device_type;                  /* MCI_DEVTYPE_* */
    const WCHAR *const *extensions;    /* ".mid", ..., NULL: files opened without a "type" */

    MCIERROR (*open)(const WCHAR *element, void **instance);
    void (*close)(void *instance);
    MCIERROR (*play)(void *instance, DWORD from, DWORD to);
    MCIERROR (*stop)(void *instance);
    MCIERROR (*pause)(void *instance);
    MCIERROR (*resume)(void *instance);
    MCIERROR (*seek)(void *instance, DWORD to);
    DWORD (*position)(void *instance);
    DWORD (*length)(void *instance);
    DWORD (*mode)(void *instance);     /* MCI_MODE_* */

    /* optional (NULL = MCIERR_UNSUPPORTED_FUNCTION) */
    MCIERROR (*set_time_format)(void *instance, DWORD format /* MCI_FORMAT_* */);
    MCIERROR (*set_volume)(void *instance, DWORD volume /* 0..1000 */, BOOL muted);
    DWORD (*volume)(void *instance);
    MCIERROR (*window)(void *instance, HWND parent, const RECT *destination /* NULL = fill */);
    HWND (*window_handle)(void *instance);
    BOOL (*video_size)(void *instance, SIZE *size);
} mci_driver;

extern const mci_driver shz_mci_waveaudio, shz_mci_mpegvideo, shz_mci_sequencer;

void shz_mci_attach(void);
void shz_mci_detach(int dynamic_unload);

#endif
