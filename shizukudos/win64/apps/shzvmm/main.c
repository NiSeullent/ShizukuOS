/* SPDX-License-Identifier: GPL-2.0-only
 * shzvmm.exe <machine folder> [options]
 *
 * The folder holds vm.cfg (name=, memory=, cdrom=, disk=, disksize= in MB, network=, sound=), the saved state
 * (state.bin) and the snapshots (snap\<n>\). A missing disk file is created when disksize= is set. Options:
 *   --port NAME       show the screen and take input for the window, through this port (vmipc.h)
 *   --parent PID      the window's process; only its messages are taken, and if it dies the state is saved
 *   --headless        no window: the text screen goes to the console
 *   --type TEXT       headless: type TEXT once the screen shows --after (\n for Enter)
 *   --after TEXT      headless: what to wait for before typing
 *   --until TEXT      headless: exit 0 when the screen or serial output shows TEXT
 *   --seconds N       headless: stop after N seconds
 *   --shot FILE       headless: write the last picture as a PPM file on exit
 *   --save-after N    headless: save the state after N seconds and exit
 *   --verbose         also print the firmware's debug messages */
#include <windows.h>
#include "shzport.h"
#include "machine.h"

int machine_verbose;
vmipc_t *ipc;

static vmconfig_t config;
static uint32_t disk_mb;
static uint32_t picture[VMIPC_MAX_W * VMIPC_MAX_H];
static char text[8192], last_text[8192];

static void join(char *out, unsigned cap, const char *dir, const char *name)
{
    const size_t n = strlen(dir);
    const int sep = n && dir[n - 1] != '\\' && dir[n - 1] != '/';
    shz_snprintf(out, cap, "%s%s%s", dir, sep ? "\\" : "", name);
}

static void set_message(const char *s)
{
    if (!ipc) return;
    unsigned i = 0;
    for (; s[i] && i < sizeof ipc->message - 1; ++i) ipc->message[i] = s[i];
    ipc->message[i] = 0;
}

static void set_state(uint32_t s) { if (ipc) ipc->state = s; }

static void fail(const char *why)
{
    plat_log("vmm: %s", why);
    set_message(why);
    set_state(VMS_ERROR);
    ExitProcess(1);
}

/* ---------------------------------------------------------------- configuration */
static uint32_t number(const char *s)
{
    uint32_t v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (uint32_t)(*s++ - '0');
    return v;
}

static void copy(char *out, unsigned cap, const char *s)
{
    unsigned i = 0;
    for (; s[i] && i + 1 < cap; ++i) out[i] = s[i];
    out[i] = 0;
}

static int load_config(const char *dir)
{
    static char buf[4096];
    char path[600];
    join(path, sizeof path, dir, "vm.cfg");
    plat_file *f = plat_open(path, 0, 0);
    if (!f) return -1;
    uint64_t n = plat_size(f);
    if (n >= sizeof buf) n = sizeof buf - 1;
    if (plat_pread(f, 0, buf, (uint32_t)n)) n = 0;
    plat_close(f);
    buf[n] = 0;
    config.memory_mb = 256;
    config.network = config.sound = 1;
    copy(config.dir, sizeof config.dir, dir);
    for (char *line = buf; *line; ) {
        char *end = line;
        while (*end && *end != '\n' && *end != '\r') ++end;
        const char c = *end;
        *end = 0;
        char *value = line;
        while (*value && *value != '=') ++value;
        if (*value) {
            *value++ = 0;
            char full[600];
            /* a bare file name belongs to the machine's folder */
            if (*value && !(value[0] && value[1] == ':')) join(full, sizeof full, dir, value);
            else copy(full, sizeof full, value);
            if (!strcmp(line, "name")) copy(config.name, sizeof config.name, value);
            else if (!strcmp(line, "memory")) config.memory_mb = number(value);
            else if (!strcmp(line, "cdrom") && *value) copy(config.iso, sizeof config.iso, full);
            else if (!strcmp(line, "disk") && *value) copy(config.disk, sizeof config.disk, full);
            else if (!strcmp(line, "disksize")) disk_mb = number(value);
            else if (!strcmp(line, "network")) config.network = number(value) != 0;
            else if (!strcmp(line, "sound")) config.sound = number(value) != 0;
        }
        line = end + (c != 0);
        while (*line == '\n' || *line == '\r') ++line;
    }
    return 0;
}

/* ---------------------------------------------------------------- snapshots: the disk and the state of one moment */
static int copy_file(const char *from, const char *to)
{
    static uint8_t buf[1u << 16];
    plat_file *in = plat_open(from, 0, 0);
    if (!in) return -1;
    char tmp[600];
    shz_snprintf(tmp, sizeof tmp, "%s.tmp", to);
    plat_file *out = plat_open(tmp, 1, 1);
    if (!out) { plat_close(in); return -1; }
    const uint64_t size = plat_size(in);
    int bad = 0;
    for (uint64_t at = 0; at < size && !bad; at += sizeof buf) {
        const uint32_t n = size - at < sizeof buf ? (uint32_t)(size - at) : (uint32_t)sizeof buf;
        bad = plat_pread(in, at, buf, n) || plat_pwrite(out, at, buf, n);
    }
    if (!bad) bad = plat_flush(out);
    plat_close(in);
    plat_close(out);
    if (!bad) bad = plat_rename(tmp, to);
    if (bad) plat_remove(tmp);
    return bad ? -1 : 0;
}

static int snapshot(void)
{
    char dir[600], path[600];
    join(dir, sizeof dir, config.dir, "snap");
    plat_mkdir(dir);
    unsigned n = 1;
    for (; n < 1000; ++n) {
        char name[16];
        shz_snprintf(name, sizeof name, "%u", n);
        join(path, sizeof path, dir, name);
        WCHAR w[600];
        MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 600);
        if (GetFileAttributesW(w) == INVALID_FILE_ATTRIBUTES) break;
    }
    if (plat_mkdir(path)) return -1;
    char file[600];
    if (disk_hdd.f) {
        if (disk_flush(&disk_hdd)) return -1;
        join(file, sizeof file, path, "disk.vhd");
        if (copy_file(config.disk, file)) return -1;
    }
    join(file, sizeof file, path, "state.bin");
    return state_save(file, machine_cpu(), machine_ram_bytes()) ? -1 : (int)n;
}

/* ---------------------------------------------------------------- the window */
static HANDLE port, parent;
static DWORD parent_pid;

static void publish(void)
{
    static int blink;
    static uint64_t blink_at;
    const uint64_t now = plat_ns();
    if (now - blink_at > 500000000ull) { blink ^= 1; blink_at = now; }
    uint32_t w = 0, h = 0;
    const int is_text = vga_render(picture, &w, &h, blink);
    if (!ipc || !w || !h) return;
    if (w != ipc->width || h != ipc->height || memcmp(ipc->pixels, picture, (size_t)w * h * 4)) {
        ipc->width = w;
        ipc->height = h;
        ipc->text_mode = (uint32_t)is_text;
        memcpy(ipc->pixels, picture, (size_t)w * h * 4);
        ++ipc->frame_seq;
    }
}

static void input(const vmipc_event *e, unsigned count)
{
    static unsigned buttons;
    for (unsigned i = 0; i < count; ++i) {
        if (e[i].type == VMI_KEY) ps2_key((unsigned)e[i].a, e[i].b, e[i].c);
        else if (e[i].type == VMI_MOUSE) { buttons = (unsigned)e[i].c; ps2_mouse(e[i].a, e[i].b, 0, buttons); }
        else if (e[i].type == VMI_WHEEL) { buttons = (unsigned)e[i].c; ps2_mouse(0, 0, e[i].a, buttons); }
    }
}

static int save(const char *note)
{
    char path[600];
    join(path, sizeof path, config.dir, "state.bin");
    set_state(VMS_SAVING);
    disk_flush(&disk_hdd);
    if (state_save(path, machine_cpu(), machine_ram_bytes())) return -1;
    if (note) set_message(note);
    set_state(VMS_SAVED);
    return 0;
}

/* returns 1 when the process should end */
static int command(uint32_t type, int *paused)
{
    int end = 0;
    switch (type) {
    case VMP_PAUSE: *paused = 1; set_state(VMS_PAUSED); break;
    case VMP_RESUME: *paused = 0; set_state(VMS_RUNNING); break;
    case VMP_POWEROFF: disk_flush(&disk_hdd); set_state(VMS_STOPPED); end = 1; break;
    case VMP_RESET: machine_reset(); *paused = 0; set_state(VMS_RUNNING); break;
    case VMP_SAVE:
        if (!save(0)) end = 1;
        else {
            set_message(!strncmp(config.dir, "C:", 2)
                            ? "상태를 저장하지 못했습니다. 설치하지 않은 상태의 C: 드라이브는 메모리라 큰 파일을 담지 못합니다."
                            : "상태를 저장하지 못했습니다. 디스크 공간을 확인해 주세요.");
            set_state(*paused ? VMS_PAUSED : VMS_RUNNING);
        }
        break;
    case VMP_SNAPSHOT: {
        set_state(VMS_SAVING);
        const int n = snapshot();
        char msg[128];
        if (n < 0) shz_snprintf(msg, sizeof msg, "스냅숏을 만들지 못했습니다. 디스크 공간을 확인해 주세요.");
        else shz_snprintf(msg, sizeof msg, "스냅숏 %d번을 만들었습니다.", n);
        set_message(msg);
        set_state(*paused ? VMS_PAUSED : VMS_RUNNING);
        break;
    }
    default: return 0;
    }
    ++ipc->done;
    return end;
}

static void drop_handles(const shz_port_msg *m, unsigned from)
{
    for (unsigned i = from; i < m->handle_count && i < SHZ_PORT_MAX_HANDLES; ++i)
        CloseHandle((HANDLE)(uintptr_t)m->handles[i]);
}

/* takes every waiting message; returns 1 when the process should end */
static int messages(int *paused)
{
    static vmipc_event events[VMIPC_EVENTS];
    for (unsigned n = 0; n < 32; ++n) {
        shz_port_msg m;
        LARGE_INTEGER none;
        none.QuadPart = 0;
        memset(&m, 0, sizeof m);
        m.size = sizeof m;
        m.data = (uint64_t)(uintptr_t)events;
        m.data_capacity = sizeof events;
        if (NtShzPortReceive(port, &m, &none) != 0) break;
        if (m.sender_pid != parent_pid) {          /* someone else opened the port: nothing of theirs counts */
            drop_handles(&m, 0);
            if (m.flags & SHZ_PORT_MSG_CALL) CloseHandle((HANDLE)(uintptr_t)m.reply);
            continue;
        }
        if (m.type == VMP_ATTACH && m.handle_count >= 1 && !ipc) {
            vmipc_t *view = MapViewOfFile((HANDLE)(uintptr_t)m.handles[0], FILE_MAP_ALL_ACCESS, 0, 0, sizeof *view);
            drop_handles(&m, 0);
            if (view && view->magic == VMIPC_MAGIC && view->version == VMIPC_VERSION) ipc = view;
            continue;
        }
        drop_handles(&m, 0);
        if (m.flags & SHZ_PORT_MSG_CALL) CloseHandle((HANDLE)(uintptr_t)m.reply);
        if (!ipc) continue;
        if (m.type == VMP_INPUT) input(events, m.data_length / sizeof events[0]);
        else if (command(m.type, paused)) return 1;
    }
    return 0;
}

/* opens the port and waits for the window's section */
static int attach(const char *name)
{
    HANDLE send;
    int paused = 0;
    if (NtShzPortCreate(&port, name, &send, 0) < 0) return -1;
    CloseHandle(send);
    parent = OpenProcess(SYNCHRONIZE, FALSE, parent_pid);
    if (!parent) return -1;
    for (unsigned i = 0; i < 1000 && !ipc; ++i) {
        if (messages(&paused)) return -1;
        if (WaitForSingleObject(parent, 0) == WAIT_OBJECT_0) return -1;
        if (!ipc) Sleep(10);
    }
    return ipc ? 0 : -1;
}

/* ---------------------------------------------------------------- headless helpers */
static void type_char(char c)
{
    static const char plain[] = "1234567890-=\0\0qwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./";
    static const char shift[] = "!@#$%^&*()_+\0\0QWERTYUIOP{}\0\0ASDFGHJKL:\"~\0|ZXCVBNM<>?";
    unsigned code = 0;
    int shifted = 0;
    if (c == ' ') code = 0x39;
    else
        for (unsigned i = 0; i < sizeof plain - 1; ++i) {
            if (plain[i] == c) { code = 2 + i; break; }
            if (shift[i] == c) { code = 2 + i; shifted = 1; break; }
        }
    if (!code) return;
    if (shifted) ps2_key(0x2a, 0, 1);
    ps2_key(code, 0, 1);
    ps2_key(code, 0, 0);
    if (shifted) ps2_key(0x2a, 0, 0);
}

static void write_ppm(const char *path)
{
    uint32_t w = 0, h = 0;
    vga_render(picture, &w, &h, 1);
    plat_file *f = plat_open(path, 1, 1);
    if (!f || !w) return;
    char head[64];
    const int n = shz_snprintf(head, sizeof head, "P6\n%u %u\n255\n", w, h);
    plat_pwrite(f, 0, head, (uint32_t)n);
    static uint8_t row[VMIPC_MAX_W * 3];
    for (uint32_t y = 0; y < h; ++y) {
        for (uint32_t x = 0; x < w; ++x) {
            const uint32_t p = picture[y * w + x];
            row[3 * x] = (uint8_t)(p >> 16); row[3 * x + 1] = (uint8_t)(p >> 8); row[3 * x + 2] = (uint8_t)p;
        }
        plat_pwrite(f, (uint64_t)n + (uint64_t)y * w * 3, row, w * 3);
    }
    plat_close(f);
}

static int contains(const char *hay, const char *needle)
{
    for (; *hay; ++hay) {
        unsigned i = 0;
        while (needle[i] && hay[i] == needle[i]) ++i;
        if (!needle[i]) return 1;
    }
    return 0;
}

/* ---------------------------------------------------------------- main */
#define MAX_ARGS 32
static char args[MAX_ARGS][600];

static int split_command_line(void)
{
    const WCHAR *s = GetCommandLineW();
    int argc = 0;
    while (*s && argc < MAX_ARGS) {
        while (*s == ' ') ++s;
        if (!*s) break;
        WCHAR w[600];
        unsigned n = 0;
        int quoted = 0;
        for (; *s && (quoted || *s != ' '); ++s) {
            if (*s == '"') quoted = !quoted;
            else if (n < 599) w[n++] = *s;
        }
        w[n] = 0;
        if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, args[argc], sizeof args[argc], 0, 0)) args[argc][0] = 0;
        ++argc;
    }
    return argc;
}

int main(int unused_argc, char **unused_argv)
{
    (void)unused_argc; (void)unused_argv;
    const char *dir = 0, *port_name = 0, *type = 0, *after = 0, *until = 0, *shot = 0;
    unsigned seconds = 0, save_after = 0;
    const int argc = split_command_line();
    for (int i = 1; i < argc; ++i) {
        const char *a = args[i];
        if (!strcmp(a, "--port") && i + 1 < argc) port_name = args[++i];
        else if (!strcmp(a, "--parent") && i + 1 < argc) parent_pid = number(args[++i]);
        else if (!strcmp(a, "--type") && i + 1 < argc) type = args[++i];
        else if (!strcmp(a, "--after") && i + 1 < argc) after = args[++i];
        else if (!strcmp(a, "--until") && i + 1 < argc) until = args[++i];
        else if (!strcmp(a, "--shot") && i + 1 < argc) shot = args[++i];
        else if (!strcmp(a, "--seconds") && i + 1 < argc) seconds = number(args[++i]);
        else if (!strcmp(a, "--save-after") && i + 1 < argc) save_after = number(args[++i]);
        else if (!strcmp(a, "--verbose")) machine_verbose = 1;
        else if (!strcmp(a, "--headless")) { }
        else if (a[0] == '-') { plat_log("vmm: unknown or incomplete option %s", a); return 2; }
        else dir = a;
    }
    if (port_name && attach(port_name)) return 2;
    if (!dir || load_config(dir)) fail("가상 머신 설정(vm.cfg)을 읽을 수 없습니다.");
    set_state(VMS_STARTING);
    plat_time_init();
    if (config.iso[0] && disk_open(&disk_cd, config.iso, 1)) fail("ISO 파일을 열 수 없습니다.");
    if (config.disk[0] && disk_mb) {
        plat_file *f = plat_open(config.disk, 0, 0);
        if (f) plat_close(f);
        else if (disk_create(config.disk, (uint64_t)disk_mb << 20)) fail("가상 디스크를 만들 수 없습니다. 공간을 확인해 주세요.");
    }
    if (config.disk[0] && disk_open(&disk_hdd, config.disk, 0)) fail("가상 디스크를 열 수 없습니다.");
    static char why[384];
    if (machine_create(&config, "C:\\SHZ\\VM\\BIOS.BIN", "C:\\SHZ\\VM\\VGABIOS.BIN", why, sizeof why)) fail(why);
    nat_init();

    char state_path[600];
    join(state_path, sizeof state_path, config.dir, "state.bin");
    {
        plat_file *f = plat_open(state_path, 0, 0);
        if (f) {
            plat_close(f);
            if (state_load(state_path, machine_cpu(), machine_ram_bytes())) {
                machine_reset();
                set_message("저장된 상태를 읽지 못해 새로 부팅합니다.");
                plat_log("vmm: saved state unusable, cold boot");
            } else
                plat_log("vmm: resumed from the saved state");
            /* a state matches the disk only until the machine runs again */
            plat_remove(state_path);
        }
    }
    plat_log("vmm: machine '%s' running, %u MB", config.name, machine_memory_mb);
    set_state(VMS_RUNNING);

    const uint64_t start = plat_ns();
    uint64_t frame_at = 0, dump_at = 0, io_at = 0, parent_at = 0, typed_at = 0;
    int paused = 0, result = 0;
    unsigned type_pos = 0;
    for (;;) {
        const uint64_t now = plat_ns();
        if (ipc && now - io_at >= 2000000) {
            io_at = now;
            if (messages(&paused)) break;
        }
        if (ipc && now - parent_at >= 500000000ull) {
            parent_at = now;
            if (WaitForSingleObject(parent, 0) == WAIT_OBJECT_0) {
                /* the window is gone: keep the machine's work for next time */
                result = save(0) ? 4 : 0;
                plat_log("vmm: the window exited, state %s", result ? "not saved" : "saved");
                break;
            }
        }
        if (ipc && now - frame_at >= 33000000) { frame_at = now; publish(); }
        if (!ipc && now - dump_at >= 1000000000ull) {
            dump_at = now;
            vga_text(text, sizeof text);
            if (strcmp(text, last_text)) {
                memcpy(last_text, text, sizeof text);
                if (text[0]) {
                    plat_log("---- screen at %u s ----", (unsigned)((now - start) / 1000000000ull));
                    for (char *line = text; *line; ) {
                        char *end = line;
                        while (*end && *end != '\n') ++end;
                        const char c = *end;
                        *end = 0;
                        if (*line) plat_log("| %s", line);
                        *end = c;
                        line = end + (c != 0);
                    }
                }
            }
            if (until && contains(last_text, until)) { plat_log("vmm: reached '%s'", until); break; }
        }
        if (type && !typed_at && (!after || contains(last_text, after)) && now - start > 2000000000ull) typed_at = now;
        if (type && typed_at && type[type_pos] && now - typed_at > 150000000ull) {
            typed_at = now;
            if (type[type_pos] == '\\' && type[type_pos + 1] == 'n') { type_char('\n'); type_pos += 2; }
            else type_char(type[type_pos++]);
        }
        if (seconds && now - start > (uint64_t)seconds * 1000000000ull) { result = until ? 3 : 0; break; }
        if (save_after && now - start > (uint64_t)save_after * 1000000000ull) {
            disk_flush(&disk_hdd);
            result = state_save(state_path, machine_cpu(), machine_ram_bytes()) ? 4 : 0;
            plat_log("vmm: state save %s", result ? "failed" : "done");
            break;
        }
        if (paused) {
            if (ipc) WaitForSingleObject(port, 20);
            else plat_sleep_ms(20);
            continue;
        }
        const int r = machine_run_slice(why, sizeof why);
        if (r == MACHINE_IDLE) {
            /* wait for the next interrupt: a timer period or an event from outside */
            for (unsigned i = 0; i < 2 && !machine_interrupt_waiting(); ++i) {
                if (ipc) {
                    WaitForSingleObject(port, 1);       /* input wakes the machine at once */
                    if (messages(&paused)) goto out;
                } else
                    plat_sleep_ms(1);
                machine_poll();
            }
        } else if (r == MACHINE_HALTED) {
            disk_flush(&disk_hdd);
            set_message("게스트가 전원을 껐습니다.");
            set_state(VMS_STOPPED);
            plat_log("vmm: the guest halted");
            if (ipc) { publish(); }
            break;
        } else if (r == MACHINE_ERROR) {
            disk_flush(&disk_hdd);
            fail(why);
        }
    }
out:
    if (shot) write_ppm(shot);
    disk_flush(&disk_hdd);
    audio_close();
    machine_destroy();
    disk_close(&disk_hdd);
    disk_close(&disk_cd);
    plat_log("vmm: exit %d", result);
    return result;
}
