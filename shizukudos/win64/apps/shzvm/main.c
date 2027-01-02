/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 가상 머신: make a virtual machine, give it an ISO, watch and control its screen, and stop, save,
 * snapshot and restart it. The machine itself runs in shzvmm.exe (one process per running machine); this window talks
 * to it through a port and reads its screen from a section (apps/shzvmm/vmipc.h). Machines live in
 * %APPDATA%\ShizukuVM\<folder>\. */
#include "appkit.h"
#include "shzport.h"
#include "../../../abi/shz_vm.h"
#include "../shzvmm/vmipc.h"

__declspec(dllimport) NTSTATUS NTAPI NtShzVmQuery(shz_vm_info *info);

#define MAX_VMS 24
#define MAX_SNAPS 12
#define SIDE 220
#define BAR 52
#define VMM_EXE L"C:\\SHZ\\SYS64\\SHZVMM.EXE"

enum { ID_NEW = 1, ID_START, ID_BOOT, ID_DELETE, ID_ISO, ID_EJECT, ID_NAME, ID_PAUSE, ID_SAVE, ID_SNAPSHOT, ID_RESET,
       ID_POWER, ID_CAD, ID_NET_ON, ID_NET_OFF, ID_SND_ON, ID_SND_OFF,
       ID_MEM = 20, ID_DISK = 30, ID_VM = 100, ID_RESTORE = 200, ID_DROP = 240 };

static const int MEMORY_CHOICES[] = {128, 256, 512, 1024};
static const int DISK_CHOICES[] = {0, 2048, 8192, 32768};

typedef struct {
    WCHAR folder[32];                    /* directory name under the root */
    WCHAR name[64];
    WCHAR iso[MAX_PATH];
    int memory, disk_mb, network, sound;
} machine;

static machine vms[MAX_VMS];
static int vm_count, chosen = -1, editing_name;
static WCHAR root[MAX_PATH];

static ak_canvas cv;
static ak_buttons bs;
static HWND win;
static WCHAR status[400];
static shz_vm_info host;
static int host_ok;

/* the running machine */
static struct {
    int index;                           /* into vms[], -1 when nothing runs */
    HANDLE process, port, section;
    vmipc_t *ipc;
    WCHAR port_name[48];
    uint32_t frame, state, done;
    int captured, paused_wanted, closing;
    vmipc_event queue[VMIPC_EVENTS];
    unsigned queued;
    RECT screen;                         /* where the guest picture is drawn */
} run = { .index = -1 };

/* ---------------------------------------------------------------- files */
static void vm_path(WCHAR *out, int cap, const machine *m, const WCHAR *leaf)
{
    ak_path_join(out, cap, root, m->folder);
    if (leaf) {
        WCHAR dir[MAX_PATH];
        ak_copy(dir, MAX_PATH, out);
        ak_path_join(out, cap, dir, leaf);
    }
}

static int exists(const WCHAR *path) { return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES; }

static int write_config(const machine *m)
{
    WCHAR path[MAX_PATH];
    static char out[2048];
    char name[200], iso[800];
    DWORD done = 0, n = 0;
    WideCharToMultiByte(CP_UTF8, 0, m->name, -1, name, sizeof name, 0, 0);
    WideCharToMultiByte(CP_UTF8, 0, m->iso, -1, iso, sizeof iso, 0, 0);
    const char *keys[] = {"name=", "\ncdrom=", "\nmemory=", "\ndisk=", "\ndisksize=", "\nnetwork=", "\nsound="};
    char memory[16], disk_mb[16];
    wsprintfA(memory, "%d", m->memory);
    wsprintfA(disk_mb, "%d", m->disk_mb);
    const char *values[] = {name, iso, memory, m->disk_mb ? "disk.vhd" : "", disk_mb, m->network ? "1" : "0",
                            m->sound ? "1" : "0"};
    for (int i = 0; i < 7; ++i) {
        for (const char *p = keys[i]; *p && n + 1 < sizeof out; ++p) out[n++] = *p;
        for (const char *p = values[i]; *p && n + 1 < sizeof out; ++p) out[n++] = *p;
    }
    out[n++] = '\n';
    vm_path(path, MAX_PATH, m, L"vm.cfg");
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) return 0;
    const int ok = WriteFile(f, out, n, &done, 0) && done == n;
    CloseHandle(f);
    return ok;
}

static int read_config(machine *m)
{
    WCHAR path[MAX_PATH];
    static char in[2048];
    DWORD got = 0;
    vm_path(path, MAX_PATH, m, L"vm.cfg");
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (f == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(f, in, sizeof in - 1, &got, 0)) got = 0;
    CloseHandle(f);
    in[got] = 0;
    m->memory = 256;
    m->network = m->sound = 1;
    ak_copy(m->name, 64, m->folder);
    for (char *line = in; *line; ) {
        char *end = line, *value = line;
        while (*end && *end != '\n') ++end;
        const char c = *end;
        *end = 0;
        while (*value && *value != '=') ++value;
        if (*value) {
            *value++ = 0;
            if (!lstrcmpA(line, "name") && *value) MultiByteToWideChar(CP_UTF8, 0, value, -1, m->name, 64);
            else if (!lstrcmpA(line, "cdrom")) MultiByteToWideChar(CP_UTF8, 0, value, -1, m->iso, MAX_PATH);
            else {
                int v = 0;
                for (const char *p = value; *p >= '0' && *p <= '9'; ++p) v = v * 10 + (*p - '0');
                if (!lstrcmpA(line, "memory")) m->memory = v;
                else if (!lstrcmpA(line, "disksize")) m->disk_mb = v;
                else if (!lstrcmpA(line, "network")) m->network = v != 0;
                else if (!lstrcmpA(line, "sound")) m->sound = v != 0;
            }
        }
        line = end + (c != 0);
    }
    m->name[63] = 0;
    return 1;
}

static void load_machines(void)
{
    WIN32_FIND_DATAW fd;
    WCHAR pattern[MAX_PATH];
    vm_count = 0;
    ak_path_join(pattern, MAX_PATH, root, L"*");
    HANDLE h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || fd.cFileName[0] == L'.' || vm_count >= MAX_VMS) continue;
        machine *m = &vms[vm_count];
        ZeroMemory(m, sizeof *m);
        ak_copy(m->folder, 32, fd.cFileName);
        if (read_config(m)) ++vm_count;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void new_machine(void)
{
    if (vm_count >= MAX_VMS) return;
    machine *m = &vms[vm_count];
    ZeroMemory(m, sizeof *m);
    WCHAR path[MAX_PATH];
    int n = 1;
    for (; n < 1000; ++n) {
        ak_copy(m->folder, 32, L"vm");
        ak_cat_u(m->folder, 32, (unsigned)n, 1);
        vm_path(path, MAX_PATH, m, 0);
        if (!exists(path)) break;
    }
    ak_copy(m->name, 64, L"새 가상 머신 ");
    ak_cat_u(m->name, 64, (unsigned)n, 1);
    m->memory = 256;
    m->network = m->sound = 1;
    if (!CreateDirectoryW(path, 0) || !write_config(m)) {
        ak_copy(status, 400, L"가상 머신 폴더를 만들 수 없습니다. 디스크 공간을 확인해 주세요.");
        return;
    }
    chosen = vm_count++;
    status[0] = 0;
}

static void remove_snapshot(const machine *m, int n)
{
    WCHAR dir[MAX_PATH], leaf[32], file[MAX_PATH];
    ak_copy(leaf, 32, L"snap\\");
    ak_cat_u(leaf, 32, (unsigned)n, 1);
    vm_path(dir, MAX_PATH, m, leaf);
    ak_path_join(file, MAX_PATH, dir, L"state.bin");
    DeleteFileW(file);
    ak_path_join(file, MAX_PATH, dir, L"disk.vhd");
    DeleteFileW(file);
    RemoveDirectoryW(dir);
}

/* snapshot numbers present, ascending */
static int snapshots(const machine *m, int *out)
{
    int count = 0;
    for (int n = 1; n < 100 && count < MAX_SNAPS; ++n) {
        WCHAR leaf[48], path[MAX_PATH];
        ak_copy(leaf, 48, L"snap\\");
        ak_cat_u(leaf, 48, (unsigned)n, 1);
        ak_cat(leaf, 48, L"\\state.bin");
        vm_path(path, MAX_PATH, m, leaf);
        if (exists(path)) out[count++] = n;
    }
    return count;
}

/* puts a snapshot's disk and state back; the next start resumes from that moment */
static void restore_snapshot(const machine *m, int n)
{
    WCHAR leaf[48], from[MAX_PATH], to[MAX_PATH];
    ak_copy(leaf, 48, L"snap\\");
    ak_cat_u(leaf, 48, (unsigned)n, 1);
    ak_cat(leaf, 48, L"\\disk.vhd");
    vm_path(from, MAX_PATH, m, leaf);
    vm_path(to, MAX_PATH, m, L"disk.vhd");
    if (exists(from) && !CopyFileW(from, to, FALSE)) goto failed;
    ak_copy(leaf, 48, L"snap\\");
    ak_cat_u(leaf, 48, (unsigned)n, 1);
    ak_cat(leaf, 48, L"\\state.bin");
    vm_path(from, MAX_PATH, m, leaf);
    vm_path(to, MAX_PATH, m, L"state.bin");
    if (!CopyFileW(from, to, FALSE)) goto failed;
    ak_copy(status, 400, L"스냅숏을 되돌렸습니다. ‘이어서 시작’을 누르면 그 순간부터 실행합니다.");
    return;
failed:
    ak_copy(status, 400, L"스냅숏을 되돌리지 못했습니다. 디스크 공간을 확인해 주세요.");
}

/* deletes only what this program created; the ISO stays */
static void delete_machine(int index)
{
    const machine *m = &vms[index];
    WCHAR path[MAX_PATH];
    for (int n = 1; n < 100; ++n) remove_snapshot(m, n);
    static const WCHAR *const files[] = {L"vm.cfg", L"state.bin", L"state.bin.tmp", L"disk.vhd"};
    for (int i = 0; i < 4; ++i) {
        vm_path(path, MAX_PATH, m, files[i]);
        DeleteFileW(path);
    }
    vm_path(path, MAX_PATH, m, L"snap");
    RemoveDirectoryW(path);
    vm_path(path, MAX_PATH, m, 0);
    RemoveDirectoryW(path);
}

/* ---------------------------------------------------------------- the machine process */
static void flush_input(void)
{
    if (!run.port || !run.queued) return;
    shz_port_msg msg;
    ZeroMemory(&msg, sizeof msg);
    msg.size = sizeof msg;
    msg.type = VMP_INPUT;
    msg.data = (uint64_t)(uintptr_t)run.queue;
    msg.data_length = run.queued * (uint32_t)sizeof run.queue[0];
    if (NtShzPortSend(run.port, &msg) >= 0) run.queued = 0;   /* a full queue: keep it for the next tick */
}

static void queue_input(uint32_t type, int a, int b, int c)
{
    if (!run.port) return;
    if (type == VMI_MOUSE && run.queued) {                    /* movements with the same buttons add up */
        vmipc_event *last = &run.queue[run.queued - 1];
        if (last->type == VMI_MOUSE && last->c == c) { last->a += a; last->b += b; return; }
    }
    if (run.queued == VMIPC_EVENTS) flush_input();
    if (run.queued == VMIPC_EVENTS) return;
    vmipc_event *e = &run.queue[run.queued++];
    e->type = type; e->a = a; e->b = b; e->c = c;
}

static void send_command(uint32_t type)
{
    if (!run.port) return;
    shz_port_msg msg;
    ZeroMemory(&msg, sizeof msg);
    msg.size = sizeof msg;
    msg.type = type;
    flush_input();
    if (NtShzPortSend(run.port, &msg) < 0) ak_copy(status, 400, L"가상 머신에 명령을 보내지 못했습니다. 다시 눌러 주세요.");
}

static void release_capture(void)
{
    if (!run.captured) return;
    run.captured = 0;
    ReleaseCapture();
    ShowCursor(TRUE);
    queue_input(VMI_MOUSE, 0, 0, 0);
}

static void end_run(void)
{
    release_capture();
    if (run.ipc) UnmapViewOfFile(run.ipc);
    if (run.section) CloseHandle(run.section);
    if (run.port) CloseHandle(run.port);
    if (run.process) CloseHandle(run.process);
    ZeroMemory(&run, sizeof run);
    run.index = -1;
}

static void start(int index)
{
    static unsigned serial;
    machine *m = &vms[index];
    if (run.index >= 0) return;
    if (!write_config(m)) { ak_copy(status, 400, L"설정을 저장할 수 없습니다. 디스크 공간을 확인해 주세요."); return; }
    run.section = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, sizeof(vmipc_t), 0);
    run.ipc = run.section ? MapViewOfFile(run.section, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(vmipc_t)) : 0;
    if (!run.ipc) { end_run(); ak_copy(status, 400, L"화면에 쓸 메모리가 부족합니다."); return; }
    run.ipc->magic = VMIPC_MAGIC;
    run.ipc->version = VMIPC_VERSION;
    ak_copy(run.port_name, 48, L"shzvm.");
    ak_cat_u(run.port_name, 48, GetCurrentProcessId(), 1);
    ak_cat(run.port_name, 48, L".");
    ak_cat_u(run.port_name, 48, ++serial, 1);
    WCHAR cmd[700], dir[MAX_PATH];
    vm_path(dir, MAX_PATH, m, 0);
    ak_copy(cmd, 700, L"SHZVMM.EXE \"");
    ak_cat(cmd, 700, dir);
    ak_cat(cmd, 700, L"\" --port ");
    ak_cat(cmd, 700, run.port_name);
    ak_cat(cmd, 700, L" --parent ");
    ak_cat_u(cmd, 700, GetCurrentProcessId(), 1);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(VMM_EXE, cmd, 0, 0, FALSE, CREATE_NO_WINDOW, 0, 0, &si, &pi)) {
        end_run();
        ak_copy(status, 400, L"가상 머신 프로세스를 시작하지 못했습니다.");
        return;
    }
    CloseHandle(pi.hThread);
    run.process = pi.hProcess;
    run.index = index;
    status[0] = 0;
}

/* opens the machine's port as soon as it exists and hands it the screen section */
static void connect_machine(void)
{
    char name[48];
    HANDLE port;
    WideCharToMultiByte(CP_UTF8, 0, run.port_name, -1, name, sizeof name, 0, 0);
    if (NtShzPortOpen(&port, name, 0) < 0) return;
    shz_port_msg msg;
    ZeroMemory(&msg, sizeof msg);
    msg.size = sizeof msg;
    msg.type = VMP_ATTACH;
    msg.handle_count = 1;
    msg.handles[0] = (uint64_t)(uintptr_t)run.section;
    if (NtShzPortSend(port, &msg) < 0) { CloseHandle(port); return; }
    run.port = port;
}

static void machine_message(void)
{
    char text[384];
    unsigned i = 0;
    for (; i < sizeof text - 1 && run.ipc->message[i]; ++i) text[i] = run.ipc->message[i];
    text[i] = 0;
    if (i && !MultiByteToWideChar(CP_UTF8, 0, text, -1, status, 400)) status[0] = 0;
}

static void tick(void)
{
    if (run.index < 0) return;
    if (!run.port) connect_machine();
    flush_input();
    if (run.ipc->frame_seq != run.frame) {
        run.frame = run.ipc->frame_seq;
        InvalidateRect(win, 0, FALSE);
    }
    if (run.ipc->state != run.state || run.ipc->done != run.done) {
        run.state = run.ipc->state;
        run.done = run.ipc->done;
        machine_message();
        InvalidateRect(win, 0, FALSE);
    }
    if (WaitForSingleObject(run.process, 0) != WAIT_OBJECT_0) return;
    DWORD code = 0;
    GetExitCodeProcess(run.process, &code);
    const uint32_t state = run.ipc->state;
    machine_message();
    if (state == VMS_SAVED) ak_copy(status, 400, L"상태를 저장했습니다. ‘이어서 시작’으로 계속할 수 있습니다.");
    else if (state == VMS_STOPPED) ak_copy(status, 400, L"가상 머신의 전원이 꺼졌습니다.");
    else if (state != VMS_ERROR) {
        ak_copy(status, 400, L"가상 머신 프로세스가 예기치 않게 끝났습니다 (코드 ");
        ak_cat_u(status, 400, code, 1);
        ak_cat(status, 400, L"). 다시 시작할 수 있습니다.");
    }
    const int closing = run.closing;
    end_run();
    InvalidateRect(win, 0, FALSE);
    if (closing) DestroyWindow(win);
}

/* ---------------------------------------------------------------- drawing */
static const WCHAR *virtualization_problem(void)
{
    if (!host_ok) return L"이 커널에는 ShizukuVM 기능이 없습니다.";
    if (host.backend != SHZ_VM_BACKEND_NONE) return 0;
    switch (host.reason) {
    case SHZ_VM_FIRMWARE_DISABLED:
        return L"CPU 가상화가 꺼져 있습니다. PC의 펌웨어(BIOS/UEFI) 설정에서 AMD SVM 또는 Intel VT-x를 켜 주세요.";
    case SHZ_VM_NO_CPU_SUPPORT:
        return host.flags & SHZ_VM_INFO_UNDER_HYPERVISOR
                   ? L"지금 ShizukuOS를 실행하는 가상 머신이 중첩 가상화를 제공하지 않습니다."
                   : L"이 CPU는 지원하는 하드웨어 가상화 기능(AMD SVM)이 없습니다.";
    case SHZ_VM_NO_NESTED_PAGING: return L"이 CPU에는 중첩 페이징(NPT/EPT)이 없어 가상 머신을 실행할 수 없습니다.";
    case SHZ_VM_NESTED_BROKEN:
        return L"이 환경의 중첩 페이징에 결함이 있어 가상 머신을 안전하게 실행할 수 없습니다.";
    default: return L"CPU 가상화를 켜지 못했습니다.";
    }
}

static void draw_screen(int x, int y, int w, int h)
{
    ak_rect(&cv, x, y, w, h, 0, 0x101014u);
    const vmipc_t *s = run.ipc;
    uint32_t sw = s ? s->width : 0, sh = s ? s->height : 0;
    if (!sw || !sh || sw > VMIPC_MAX_W || sh > VMIPC_MAX_H) {
        ak_text(&cv, x, y, w, h, L"가상 머신을 켜는 중입니다…", 15, 0, 0x9A9AA6u, DT_CENTER);
        SetRectEmpty(&run.screen);
        return;
    }
    int dw = w, dh = (int)((long long)w * sh / sw);
    if (dh > h) { dh = h; dw = (int)((long long)h * sw / sh); }
    if (dw < 1 || dh < 1) return;
    const int ox = x + (w - dw) / 2, oy = y + (h - dh) / 2;
    SetRect(&run.screen, ox, oy, ox + dw, oy + dh);
    static uint32_t column[4096];
    for (int i = 0; i < dw && i < 4096; ++i) column[i] = (uint32_t)((long long)i * sw / dw);
    GdiFlush();
    for (int row = 0; row < dh; ++row) {
        const int cy = oy + row;
        if (cy < 0 || cy >= cv.h) continue;
        const uint32_t *src = s->pixels + (size_t)((long long)row * sh / dh) * sw;
        uint32_t *dst = cv.px + (size_t)cy * cv.w;
        for (int i = 0; i < dw && i < 4096; ++i)
            if (ox + i >= 0 && ox + i < cv.w) dst[ox + i] = 0xFF000000u | src[column[i]];
    }
}

static void row_label(int x, int y, const WCHAR *label)
{
    ak_text(&cv, x, y, 110, 32, label, 13, AK_MEDIUM, AK_MUTED, DT_LEFT);
}

static void draw_settings(int x, int y, int w)
{
    machine *m = &vms[chosen];
    const int field = x + 120, fw = w - 120, busy = run.index >= 0;
    WCHAR path[MAX_PATH];
    vm_path(path, MAX_PATH, m, L"state.bin");
    const int saved = exists(path);
    vm_path(path, MAX_PATH, m, L"disk.vhd");
    const int has_disk = exists(path);

    row_label(x, y, L"이름");
    ak_hotspot(&bs, field, y, fw, 32, ID_NAME);
    ak_rect(&cv, field, y, fw, 32, SHZ_RADIUS_CONTROL, AK_SURFACE);
    ak_frame(&cv, field, y, fw, 32, SHZ_RADIUS_CONTROL, editing_name ? AK_ACCENT : AK_BORDER);
    {
        WCHAR shown[70];
        ak_copy(shown, 70, m->name);
        if (editing_name) ak_cat(shown, 70, L"|");
        ak_text(&cv, field + 10, y, fw - 20, 32, shown, 14, 0, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
    }
    y += 44;

    row_label(x, y, L"메모리");
    {
        static const WCHAR *const labels[] = {L"128 MB", L"256 MB", L"512 MB", L"1 GB"};
        const int ids[] = {ID_MEM, ID_MEM + 1, ID_MEM + 2, ID_MEM + 3};
        int at = -1;
        for (int i = 0; i < 4; ++i) if (MEMORY_CHOICES[i] == m->memory) at = ID_MEM + i;
        ak_segmented(&cv, &bs, field, y, fw < 360 ? fw : 360, 32, 4, ids, labels, at);
    }
    y += 44;

    row_label(x, y, L"가상 디스크");
    if (has_disk) {
        WCHAR t[64] = L"최대 ";
        ak_cat_size(t, 64, (unsigned long long)m->disk_mb << 20);
        ak_cat(t, 64, L" (만든 디스크를 씁니다)");
        ak_text(&cv, field, y, fw, 32, t, 13, 0, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
    } else {
        static const WCHAR *const labels[] = {L"없음", L"2 GB", L"8 GB", L"32 GB"};
        const int ids[] = {ID_DISK, ID_DISK + 1, ID_DISK + 2, ID_DISK + 3};
        int at = -1;
        for (int i = 0; i < 4; ++i) if (DISK_CHOICES[i] == m->disk_mb) at = ID_DISK + i;
        ak_segmented(&cv, &bs, field, y, fw < 360 ? fw : 360, 32, 4, ids, labels, at);
    }
    y += 44;

    row_label(x, y, L"설치 ISO");
    ak_rect(&cv, field, y, fw - 172, 32, SHZ_RADIUS_CONTROL, AK_SURFACE);
    ak_frame(&cv, field, y, fw - 172, 32, SHZ_RADIUS_CONTROL, AK_BORDER);
    ak_text(&cv, field + 10, y, fw - 192, 32, m->iso[0] ? m->iso : L"넣은 ISO 없음", 13, 0, m->iso[0] ? AK_TEXT : AK_FAINT,
            DT_LEFT | DT_PATH_ELLIPSIS);
    ak_button_add(&cv, &bs, field + fw - 164, y, 92, 32, ID_ISO, L"ISO 선택", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, field + fw - 66, y, 66, 32, ID_EJECT, L"빼기", AK_NORMAL, 13);
    y += 44;

    {
        static const WCHAR *const onoff[] = {L"켜기", L"끄기"};
        const int net[] = {ID_NET_ON, ID_NET_OFF}, snd[] = {ID_SND_ON, ID_SND_OFF};
        row_label(x, y, L"네트워크 (NAT)");
        ak_segmented(&cv, &bs, field, y, 160, 32, 2, net, onoff, m->network ? ID_NET_ON : ID_NET_OFF);
        y += 44;
        row_label(x, y, L"소리");
        ak_segmented(&cv, &bs, field, y, 160, 32, 2, snd, onoff, m->sound ? ID_SND_ON : ID_SND_OFF);
        y += 56;
    }

    if (busy)
        ak_text(&cv, field, y, fw, 34, L"다른 가상 머신이 실행 중입니다.", 13, 0, AK_MUTED, DT_LEFT);
    else {
        ak_button_add(&cv, &bs, field, y, 132, 36, ID_START, saved ? L"이어서 시작" : L"시작", AK_PRIMARY, 14);
        if (saved) ak_button_add(&cv, &bs, field + 142, y, 112, 36, ID_BOOT, L"새로 부팅", AK_NORMAL, 14);
        ak_button_add(&cv, &bs, field + fw - 92, y, 92, 36, ID_DELETE, L"삭제", AK_DESTRUCTIVE, 14);
    }
    y += 52;

    int snaps[MAX_SNAPS];
    const int n = snapshots(m, snaps);
    if (n) row_label(x, y, L"스냅숏");
    for (int i = 0; i < n && !busy && y + 30 < cv.h - 36; ++i, y += 36) {
        WCHAR t[32] = L"스냅숏 ";
        ak_cat_u(t, 32, (unsigned)snaps[i], 1);
        ak_text(&cv, field, y, 140, 30, t, 13, 0, AK_TEXT, DT_LEFT);
        ak_button_add(&cv, &bs, field + 150, y, 76, 30, ID_RESTORE + i, L"되돌리기", AK_NORMAL, 13);
        ak_button_add(&cv, &bs, field + 232, y, 60, 30, ID_DROP + i, L"지우기", AK_FLAT, 13);
    }
}

static void paint(void)
{
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_rect(&cv, 0, 0, SIDE, cv.h, 0, AK_SIDEBAR);
    ak_rect(&cv, SIDE, 0, 1, cv.h, 0, AK_LINE);
    ak_text(&cv, 18, 14, SIDE - 24, 22, L"가상 머신", 11, AK_SEMIBOLD, AK_MUTED, DT_LEFT);
    for (int i = 0; i < vm_count && 40 + i * 32 < cv.h - 60; ++i)
        ak_nav(&cv, &bs, 8, 40 + i * 32, SIDE - 16, 30, ID_VM + i, i == run.index ? AK_SYM_PLAY : AK_SYM_DRIVE,
               vms[i].name, i == chosen);
    ak_button_add(&cv, &bs, 12, cv.h - 46, SIDE - 24, 34, ID_NEW, L"새 가상 머신", AK_NORMAL, 13);

    const int x = SIDE + 1, w = cv.w - x;
    const int live = run.index >= 0 && chosen == run.index;
    const int bottom = 30;
    if (live) {
        ak_rect(&cv, x, 0, w, BAR, 0, AK_BG);
        int bx = x + 12;
        const int paused = run.state == VMS_PAUSED;
        ak_button_add(&cv, &bs, bx, 10, 84, 32, ID_PAUSE, paused ? L"계속" : L"일시정지", paused ? AK_PRIMARY : AK_NORMAL, 13);
        bx += 92;
        ak_button_add(&cv, &bs, bx, 10, 96, 32, ID_SAVE, L"저장 후 끄기", AK_NORMAL, 13);
        bx += 104;
        ak_button_add(&cv, &bs, bx, 10, 72, 32, ID_SNAPSHOT, L"스냅숏", AK_NORMAL, 13);
        bx += 80;
        ak_button_add(&cv, &bs, bx, 10, 72, 32, ID_RESET, L"재시작", AK_NORMAL, 13);
        bx += 80;
        ak_button_add(&cv, &bs, bx, 10, 100, 32, ID_CAD, L"Ctrl+Alt+Del", AK_FLAT, 13);
        ak_button_add(&cv, &bs, cv.w - 100, 10, 88, 32, ID_POWER, L"전원 끄기", AK_DESTRUCTIVE, 13);
        draw_screen(x, BAR, w, cv.h - BAR - bottom);
    } else if (chosen >= 0 && chosen < vm_count) {
        ak_text(&cv, x + 24, 14, w - 48, 30, vms[chosen].name, 20, AK_BOLD, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
        const WCHAR *problem = virtualization_problem();
        int y = 56;
        if (problem) {
            ak_rect(&cv, x + 24, y, w - 48, 48, SHZ_RADIUS_CARD, AK_SURFACE);
            ak_frame(&cv, x + 24, y, w - 48, 48, SHZ_RADIUS_CARD, AK_WARN);
            ak_text(&cv, x + 36, y + 4, w - 72, 40, problem, 13, 0, AK_TEXT, DT_LEFT | DT_WORDBREAK);
            y += 60;
        }
        draw_settings(x + 24, y, w - 48 > 640 ? 640 : w - 48);
    } else {
        ak_text(&cv, x, cv.h / 2 - 40, w, 28, L"아직 가상 머신이 없습니다", 18, AK_SEMIBOLD, AK_TEXT, DT_CENTER);
        ak_text(&cv, x, cv.h / 2 - 8, w, 24, L"‘새 가상 머신’을 누르고 설치 ISO를 넣어 시작하세요.", 13, 0, AK_MUTED,
                DT_CENTER);
    }
    const WCHAR *line = run.captured ? L"마우스를 되찾으려면 Ctrl+Alt를 누르세요."
                        : status[0]  ? status
                        : live       ? L"화면을 누르면 마우스를 가상 머신에 연결합니다."
                                     : L"";
    ak_text(&cv, x + 12, cv.h - bottom + 2, w - 24, bottom - 4, line, 12, 0, AK_MUTED, DT_LEFT | DT_END_ELLIPSIS);
}

/* ---------------------------------------------------------------- actions */
static void press(int id)
{
    machine *m = chosen >= 0 && chosen < vm_count ? &vms[chosen] : 0;
    if (id != ID_NAME) editing_name = 0;
    if (id == ID_NEW) { new_machine(); return; }
    if (id >= ID_VM && id < ID_VM + vm_count) { chosen = id - ID_VM; if (run.index < 0) status[0] = 0; return; }
    switch (id) {
    case ID_PAUSE: send_command(run.state == VMS_PAUSED ? VMP_RESUME : VMP_PAUSE); return;
    case ID_SAVE: send_command(VMP_SAVE); return;
    case ID_SNAPSHOT: send_command(VMP_SNAPSHOT); return;
    case ID_RESET:
        if (MessageBoxW(win, L"가상 머신을 다시 시작할까요? 저장하지 않은 작업은 사라집니다.", L"가상 머신",
                        MB_OKCANCEL | MB_ICONWARNING) == IDOK)
            send_command(VMP_RESET);
        return;
    case ID_POWER:
        if (MessageBoxW(win, L"전원을 끌까요? 저장하지 않은 작업은 사라집니다.", L"가상 머신",
                        MB_OKCANCEL | MB_ICONWARNING) == IDOK)
            send_command(VMP_POWEROFF);
        return;
    case ID_CAD:
        queue_input(VMI_KEY, 0x1d, 0, 1); queue_input(VMI_KEY, 0x38, 0, 1); queue_input(VMI_KEY, 0x53, 1, 1);
        queue_input(VMI_KEY, 0x53, 1, 0); queue_input(VMI_KEY, 0x38, 0, 0); queue_input(VMI_KEY, 0x1d, 0, 0);
        flush_input();
        return;
    }
    if (!m) return;
    const int locked = chosen == run.index;
    if (locked) return;
    if (id == ID_NAME) { editing_name = 1; return; }
    if (id >= ID_MEM && id < ID_MEM + 4) m->memory = MEMORY_CHOICES[id - ID_MEM];
    else if (id >= ID_DISK && id < ID_DISK + 4) m->disk_mb = DISK_CHOICES[id - ID_DISK];
    else if (id == ID_NET_ON || id == ID_NET_OFF) m->network = id == ID_NET_ON;
    else if (id == ID_SND_ON || id == ID_SND_OFF) m->sound = id == ID_SND_ON;
    else if (id == ID_EJECT) m->iso[0] = 0;
    else if (id == ID_ISO) {
        WCHAR path[MAX_PATH];
        if (!ak_pick_file(win, L"설치 ISO 선택", L";.iso;", 0, 0, path, MAX_PATH)) return;
        ak_copy(m->iso, MAX_PATH, path);
    } else if (id == ID_START || id == ID_BOOT) {
        const WCHAR *problem = virtualization_problem();
        if (problem) { ak_copy(status, 400, problem); return; }
        if (id == ID_BOOT) {
            WCHAR path[MAX_PATH];
            if (MessageBoxW(win, L"저장된 상태를 버리고 새로 부팅할까요?", L"가상 머신", MB_OKCANCEL | MB_ICONWARNING) != IDOK)
                return;
            vm_path(path, MAX_PATH, m, L"state.bin");
            DeleteFileW(path);
        }
        start(chosen);
        return;
    } else if (id == ID_DELETE) {
        if (run.index >= 0) return;
        if (MessageBoxW(win, L"이 가상 머신의 설정, 가상 디스크, 스냅숏을 모두 지울까요? 되돌릴 수 없습니다. (ISO 파일은 남습니다.)",
                        L"가상 머신 삭제", MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2) != IDOK)
            return;
        delete_machine(chosen);
        load_machines();
        if (chosen >= vm_count) chosen = vm_count - 1;
        return;
    } else if (id >= ID_RESTORE && id < ID_RESTORE + MAX_SNAPS) {
        int snaps[MAX_SNAPS];
        const int n = snapshots(m, snaps), at = id - ID_RESTORE;
        if (at < n && MessageBoxW(win, L"지금의 디스크와 저장 상태를 이 스냅숏으로 바꿀까요?", L"스냅숏 되돌리기",
                                  MB_OKCANCEL | MB_ICONWARNING) == IDOK)
            restore_snapshot(m, snaps[at]);
        return;
    } else if (id >= ID_DROP && id < ID_DROP + MAX_SNAPS) {
        int snaps[MAX_SNAPS];
        const int n = snapshots(m, snaps), at = id - ID_DROP;
        if (at < n && MessageBoxW(win, L"이 스냅숏을 지울까요?", L"스냅숏 지우기", MB_OKCANCEL | MB_ICONWARNING) == IDOK)
            remove_snapshot(m, snaps[at]);
        return;
    } else
        return;
    write_config(m);
}

static void mouse_buttons_event(WPARAM wp)
{
    const int buttons = ((wp & MK_LBUTTON) ? 1 : 0) | ((wp & MK_RBUTTON) ? 2 : 0) | ((wp & MK_MBUTTON) ? 4 : 0);
    queue_input(VMI_MOUSE, 0, 0, buttons);
}

static void screen_center(POINT *p)
{
    p->x = (run.screen.left + run.screen.right) / 2;
    p->y = (run.screen.top + run.screen.bottom) / 2;
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    const int live = run.index >= 0 && chosen == run.index;
    int id;
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: InvalidateRect(w, NULL, FALSE); return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_TIMER: tick(); return 0;
    case WM_MOUSEMOVE:
        if (run.captured) {
            POINT c, s;
            screen_center(&c);
            const int x = (short)LOWORD(lp), y = (short)HIWORD(lp);
            if (x != c.x || y != c.y) {
                const int buttons = ((wp & MK_LBUTTON) ? 1 : 0) | ((wp & MK_RBUTTON) ? 2 : 0) | ((wp & MK_MBUTTON) ? 4 : 0);
                queue_input(VMI_MOUSE, x - c.x, y - c.y, buttons);
                s = c;
                ClientToScreen(w, &s);
                SetCursorPos(s.x, s.y);
                flush_input();
            }
            return 0;
        }
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_RBUTTONDOWN: case WM_RBUTTONUP: case WM_MBUTTONDOWN: case WM_MBUTTONUP:
        if (run.captured) { mouse_buttons_event(wp); flush_input(); }
        return 0;
    case WM_MOUSEWHEEL:
        if (run.captured) { queue_input(VMI_WHEEL, (short)HIWORD(wp) / 120, 0, 0); flush_input(); }
        return 0;
    case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_LBUTTONDBLCLK: {
        const UINT um = m == WM_LBUTTONDBLCLK ? WM_LBUTTONDOWN : m;
        if (run.captured) { mouse_buttons_event(wp); flush_input(); return 0; }
        POINT p = {(short)LOWORD(lp), (short)HIWORD(lp)};
        if (live && um == WM_LBUTTONDOWN && run.state == VMS_RUNNING && PtInRect(&run.screen, p)) {
            POINT c;
            screen_center(&c);
            ClientToScreen(w, &c);
            run.captured = 1;
            SetFocus(w);
            SetCapture(w);
            ShowCursor(FALSE);
            SetCursorPos(c.x, c.y);
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        id = ak_mouse(&bs, w, um, lp);
        if (id) { press(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    }
    case WM_MOUSELEAVE: ak_mouse(&bs, w, m, lp); return 0;
    case WM_CAPTURECHANGED:
        if (run.captured && (HWND)lp != w) { run.captured = 0; ShowCursor(TRUE); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_KILLFOCUS:
        release_capture();
        return 0;
    case WM_KEYDOWN: case WM_KEYUP: case WM_SYSKEYDOWN: case WM_SYSKEYUP:
        if (live && !editing_name) {
            const int down = m == WM_KEYDOWN || m == WM_SYSKEYDOWN;
            const unsigned scan = (lp >> 16) & 0xff;
            const int ext = (lp >> 24) & 1;
            if (scan) queue_input(VMI_KEY, (int)scan, ext, down);
            if (run.captured && down && (wp == VK_CONTROL || wp == VK_MENU) && GetKeyState(VK_CONTROL) < 0 &&
                GetKeyState(VK_MENU) < 0) {
                queue_input(VMI_KEY, 0x1d, 0, 0);
                queue_input(VMI_KEY, 0x38, 0, 0);
                release_capture();
                InvalidateRect(w, NULL, FALSE);
            }
            flush_input();
            return 0;
        }
        break;
    case WM_CHAR:
        if (editing_name && chosen >= 0 && chosen < vm_count) {
            machine *mm = &vms[chosen];
            const int n = ak_len(mm->name);
            if (wp == 8) { if (n) mm->name[n - 1] = 0; }
            else if (wp == 13 || wp == 27) editing_name = 0;
            else if (wp >= 32 && n < 60) { mm->name[n] = (WCHAR)wp; mm->name[n + 1] = 0; }
            write_config(mm);
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_CLOSE:
        if (run.index >= 0) {
            release_capture();
            const int answer = MessageBoxW(w, L"가상 머신이 실행 중입니다. 상태를 저장하고 닫을까요?\n(‘아니요’는 전원을 끕니다.)",
                                           L"가상 머신", MB_YESNOCANCEL | MB_ICONQUESTION);
            if (answer == IDCANCEL || run.index < 0) return 0;
            if (run.port) {
                run.closing = 1;
                send_command(answer == IDYES ? VMP_SAVE : VMP_POWEROFF);
                ak_copy(status, 400, L"가상 머신을 정리하고 닫는 중입니다…");
                InvalidateRect(w, NULL, FALSE);
                return 0;                  /* the timer closes the window when the machine process has ended */
            }
            TerminateProcess(run.process, 1);
        }
        DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        KillTimer(w, 1);
        end_run();
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static void find_root(void)
{
    WCHAR base[MAX_PATH];
    const DWORD n = GetEnvironmentVariableW(L"APPDATA", base, MAX_PATH);
    if (!n || n >= MAX_PATH) ak_copy(base, MAX_PATH, L"C:\\SHZ\\USERDATA");
    CreateDirectoryW(base, 0);
    ak_path_join(root, MAX_PATH, base, L"ShizukuVM");
    CreateDirectoryW(root, 0);
}

int main(void)
{
    find_root();
    /* the ISO picker opens in the current folder: start it at the person's own files, not the system folder */
    WCHAR home[MAX_PATH];
    const DWORD got = GetEnvironmentVariableW(L"USERPROFILE", home, MAX_PATH);
    if (got && got < MAX_PATH) SetCurrentDirectoryW(home);
    host.size = sizeof host;
    host.version = SHZ_VM_ABI_VERSION;
    host_ok = NtShzVmQuery(&host) == 0;
    load_machines();
    if (vm_count) chosen = 0;
    win = ak_window(L"ShzVm", L"가상 머신", proc, 1000, 636, WS_OVERLAPPEDWINDOW);   /* stays above the dock at 768 lines */
    if (!win) return 1;
    SetTimer(win, 1, 30, 0);
    return ak_run();
}
