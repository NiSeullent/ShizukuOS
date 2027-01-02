/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 microphone capture: NtShzSound ops SHZ_SND_OP_CAPTURE_* (ABI ../abi/shz_audio.h). One stream at a time,
 * 48 kHz 16-bit stereo, owned by one process (the audio service, which shares it with every recording program).
 * The hardware side is an audio_capture_backend (audio.h: AC97 PCM-in, HD Audio input stream).
 *
 * Privacy: sandboxed and logon processes cannot record; the mute switch (set by a signed-in user) replaces everything
 * recorded with silence; CAPTURE_QUERY tells anyone whether the microphone is in use.
 * Lock order: cap_lock, then whatever the backend takes. Independent of audio.c's audio_lock.
 */
#include "proc_internal.h"
#include "audio.h"
#include "../abi/shz_audio.h"

extern int shz_auth_capture_allowed(process_t *);
extern int shz_auth_sound_control_allowed(process_t *);
extern int64_t stack_arg(process_t *p, struct regs *r, unsigned n);

#define CHUNK_FRAMES 128u

static kmutex_t cap_lock;
static struct {
    int used;
    uint64_t handle;
    process_t *owner;
    int pid;
    uint64_t create_tick;
    kobject_t *object;
} cs;
static const audio_capture_backend *cap;
static uint64_t cap_generation;
static uint32_t cap_gain = SHZ_SND_CAPTURE_UNITY, cap_muted;

static int cap_ready(void)
{
    if (!cap) cap = audio_capture_get();
    return cap && cap->probe() == 0;
}

static void cap_release(void)
{
    if (cap->stop()) kprintf("K64 audio: capture DMA did not stop\n");
    if (cs.object) ob_deref(cs.object);
    memset(&cs, 0, sizeof cs);
}

static int cap_owned(process_t *p, uint64_t handle)
{
    return cs.used && handle && cs.handle == handle && cs.owner == p && cs.pid == p->pid && cs.create_tick == p->create_tick;
}

static int32_t cap_out(process_t *p, uint64_t uout, uint64_t out_len, uint64_t uret, const void *src, uint32_t n)
{
    if (!uout || out_len < n) {
        if (uret && copy_to_user(p, uret, &n, 4)) return STATUS_ACCESS_VIOLATION;
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (copy_to_user(p, uout, src, n)) return STATUS_ACCESS_VIOLATION;
    if (uret && copy_to_user(p, uret, &n, 4)) return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

static void cap_scale(int16_t *s, uint32_t n, uint32_t gain)
{
    while (n--) {
        int64_t v = ((int64_t)*s * gain) >> 16;
        *s++ = (int16_t)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
    }
}

static int32_t cap_read(process_t *p, const shz_snd_capture_read_in *in, shz_snd_capture_read_out *out)
{
    int16_t buf[CHUNK_FRAMES * 2];
    uint32_t done = 0, lost_total = 0;
    const uint32_t want = in->length / 4u;
    while (done < want) {
        uint32_t lost = 0;
        const uint32_t ask = want - done < CHUNK_FRAMES ? want - done : CHUNK_FRAMES;
        const uint32_t got = cap->read(buf, ask, &lost);
        lost_total |= lost;
        if (!got) break;
        if (cap_muted) memset(buf, 0, got * 4u);
        else if (cap_gain != SHZ_SND_CAPTURE_UNITY) cap_scale(buf, got * 2u, cap_gain);
        if (copy_to_user(p, in->data + done * 4ull, buf, got * 4u)) return STATUS_ACCESS_VIOLATION;
        done += got;
    }
    out->size = sizeof *out;
    out->bytes = done * 4u;
    out->flags = lost_total ? SHZ_SND_CAPTURE_LOST : 0;
    out->reserved = 0;
    return STATUS_SUCCESS;
}

static int32_t cap_locked(process_t *p, uint32_t op, uint64_t uin, uint32_t in_len, uint64_t uout, uint64_t out_len, uint64_t uret)
{
    int32_t r;
    if (op == SHZ_SND_OP_CAPTURE_QUERY) {
        shz_snd_capture_caps c;
        memset(&c, 0, sizeof c);
        c.size = sizeof c;
        c.present = cap_ready() ? 1u : 0u;
        c.rate = 48000; c.channels = 2; c.bits = 16;
        c.active = cs.used ? 1u : 0u;
        c.muted = cap_muted; c.gain = cap_gain;
        return cap_out(p, uout, out_len, uret, &c, sizeof c);
    }
    if (op == SHZ_SND_OP_CAPTURE_GAIN_SET) {
        shz_snd_capture_gain g;
        if (!shz_auth_sound_control_allowed(p)) return STATUS_ACCESS_DENIED;
        if (in_len != sizeof g) return STATUS_INFO_LENGTH_MISMATCH;
        if (copy_from_user(p, &g, uin, sizeof g)) return STATUS_ACCESS_VIOLATION;
        if (g.size != sizeof g || g.reserved || g.gain > SHZ_SND_CAPTURE_GAIN_MAX || g.muted > 1) return STATUS_INVALID_PARAMETER;
        cap_gain = g.gain; cap_muted = g.muted;
        return STATUS_SUCCESS;
    }
    if (p->teardown || p->terminated) return STATUS_PROCESS_IS_TERMINATING;
    if (op == SHZ_SND_OP_CAPTURE_OPEN) {
        shz_snd_capture_open_in in;
        shz_snd_capture_open_out out;
        if (!shz_auth_capture_allowed(p)) return STATUS_ACCESS_DENIED;
        if (in_len != sizeof in) return STATUS_INFO_LENGTH_MISMATCH;
        if (copy_from_user(p, &in, uin, sizeof in)) return STATUS_ACCESS_VIOLATION;
        if (in.size != sizeof in || in.reserved || !p->object) return STATUS_INVALID_PARAMETER;
        if (!cap_ready()) return STATUS_DEVICE_NOT_READY;
        if (cs.used) return STATUS_DEVICE_BUSY;
        if (cap->start()) return STATUS_DEVICE_NOT_READY;
        cs.used = 1; cs.owner = p; cs.pid = p->pid; cs.create_tick = p->create_tick;
        cs.object = p->object; ob_ref(cs.object);
        cs.handle = ((++cap_generation) << 8) | 0xc3u;
        memset(&out, 0, sizeof out);
        out.size = sizeof out; out.handle = cs.handle; out.rate = 48000; out.channels = 2; out.bits = 16;
        r = cap_out(p, uout, out_len, uret, &out, sizeof out);
        if (r) cap_release();
        return r;
    }
    if (op == SHZ_SND_OP_CAPTURE_READ) {
        shz_snd_capture_read_in in;
        shz_snd_capture_read_out out;
        if (in_len != sizeof in) return STATUS_INFO_LENGTH_MISMATCH;
        if (copy_from_user(p, &in, uin, sizeof in)) return STATUS_ACCESS_VIOLATION;
        if (in.size != sizeof in || in.reserved || in.reserved2 || !in.data || !in.length || in.length % 4u ||
            in.length > SHZ_SND_MAX_WRITE_BYTES) return STATUS_INVALID_PARAMETER;
        if (!cap_owned(p, in.handle)) return STATUS_INVALID_HANDLE;
        r = cap_read(p, &in, &out);
        return r ? r : cap_out(p, uout, out_len, uret, &out, sizeof out);
    }
    if (op == SHZ_SND_OP_CAPTURE_CLOSE) {
        shz_snd_handle_in in;
        if (in_len != sizeof in) return STATUS_INFO_LENGTH_MISMATCH;
        if (copy_from_user(p, &in, uin, sizeof in)) return STATUS_ACCESS_VIOLATION;
        if (in.size != sizeof in) return STATUS_INVALID_PARAMETER;
        if (!cap_owned(p, in.handle)) return STATUS_INVALID_HANDLE;
        cap_release();
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

int32_t sys_ext_capture(process_t *p, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
    int32_t s;
    uint64_t out_len, uret;
    if (num != SYS_NtShzSound) return STATUS_INVALID_SYSTEM_SERVICE;
    if (a3 > 0xffffffffull) return STATUS_INVALID_PARAMETER;
    out_len = (uint32_t)stack_arg(p, r, 5);
    uret = (uint64_t)stack_arg(p, r, 6);
    mutex_lock(&cap_lock);
    s = cap_locked(p, (uint32_t)a1, a2, (uint32_t)a3, a4, out_len, uret);
    mutex_unlock(&cap_lock);
    return s;
}

/* process_teardown(): the owner is dying; recording stops before its slot is reused. */
void audio_capture_teardown(process_t *p)
{
    mutex_lock(&cap_lock);
    if (cs.used && cs.owner == p) cap_release();
    mutex_unlock(&cap_lock);
}
