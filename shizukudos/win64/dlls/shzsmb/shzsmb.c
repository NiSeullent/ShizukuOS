/* SPDX-License-Identifier: GPL-2.0-only
 * shzsmb.dll: the Windows side of the SMB client: Winsock transport, names, errors, the public API of shzsmb.h, the
 * remembered connections and the registration of the MPR provider (np.c). The protocol is in smb2.c / ntlm.c / srvsvc.c.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include "shzsmb_int.h"
#include <bcrypt.h>
#include <winreg.h>
#include "smb2.h"
#include "smb_crypto.h"
#include "ntlm.h"
#include "srvsvc.h"

/* ---------------------------------------------------------------- platform of the core */
void *smb_alloc(size_t n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1); }
void smb_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
int smb_random(void *p, size_t n) { return BCryptGenRandom(0, (PUCHAR)p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0; }
void *smb_mbed_calloc(size_t count, size_t size)
{
    if (size && count > (size_t)-1 / size) return 0;
    return smb_alloc(count * size);
}
void smb_mbed_free(void *p) { smb_free(p); }

typedef struct { SOCKET s; DWORD timeout_ms; } sock_t;

static int wait_io(const sock_t *k, int writing)
{
    fd_set set;
    struct timeval tv;
    FD_ZERO(&set);
    FD_SET(k->s, &set);
    tv.tv_sec = (long)(k->timeout_ms / 1000);
    tv.tv_usec = (long)(k->timeout_ms % 1000) * 1000;
    return select(0, writing ? 0 : &set, writing ? &set : 0, 0, &tv) == 1 ? 0 : -1;
}

static int sock_send(void *ctx, const void *p, size_t n)
{
    const sock_t *k = (const sock_t *)ctx;
    const char *d = (const char *)p;
    while (n) {
        const int chunk = n > 65536 ? 65536 : (int)n;
        int r;
        if (wait_io(k, 1)) return -1;
        r = send(k->s, d, chunk, 0);
        if (r <= 0) return -1;
        d += r;
        n -= (size_t)r;
    }
    return 0;
}

static int sock_recv(void *ctx, void *p, size_t n)
{
    const sock_t *k = (const sock_t *)ctx;
    char *d = (char *)p;
    while (n) {
        const int chunk = n > 65536 ? 65536 : (int)n;
        int r;
        if (wait_io(k, 0)) return -1;
        r = recv(k->s, d, chunk, 0);
        if (r <= 0) return -1;
        d += r;
        n -= (size_t)r;
    }
    return 0;
}

static DWORD sock_connect(sock_t *k, const WCHAR *server, WORD port)
{
    char name[768], service[8];
    struct addrinfo hints, *list = 0, *a;
    DWORD err = ERROR_BAD_NETPATH;
    static LONG started;
    unsigned i = 0, digits = 0;
    WORD v = port;
    char rev[8];

    k->s = INVALID_SOCKET;
    if (!started) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa)) return ERROR_NO_NETWORK;
        InterlockedExchange(&started, 1);
    }
    if (WideCharToMultiByte(CP_UTF8, 0, server, -1, name, sizeof name, 0, 0) <= 0) return ERROR_INVALID_NAME;
    do { rev[digits++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (digits) service[i++] = rev[--digits];
    service[i] = 0;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    if (getaddrinfo(name, service, &hints, &list)) return ERROR_BAD_NETPATH;
    for (a = list; a; a = a->ai_next) {
        SOCKET s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        u_long on = 1, off = 0;
        int ok = 0;
        if (s == INVALID_SOCKET) continue;
        ioctlsocket(s, FIONBIO, &on);
        if (connect(s, a->ai_addr, (int)a->ai_addrlen) == 0) ok = 1;
        else if (WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set w, e;
            struct timeval tv = { (long)(k->timeout_ms / 1000), 0 };
            FD_ZERO(&w);
            FD_ZERO(&e);
            FD_SET(s, &w);
            FD_SET(s, &e);
            if (select(0, 0, &w, &e, &tv) > 0 && FD_ISSET(s, &w) && !FD_ISSET(s, &e)) {
                int so = 0, len = sizeof so;
                ok = !getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so, &len) && !so;
            }
        }
        if (ok) {
            ioctlsocket(s, FIONBIO, &off);
            k->s = s;
            err = ERROR_SUCCESS;
            break;
        }
        closesocket(s);
    }
    freeaddrinfo(list);
    return err;
}

/* ---------------------------------------------------------------- names */
size_t smb_wcopy(WCHAR *dst, size_t cap, const WCHAR *src)
{
    size_t n = 0;
    while (src[n] && n + 1 < cap) { dst[n] = src[n]; ++n; }
    if (cap) dst[n] = 0;
    return n;
}

static WCHAR lower_w(WCHAR c)
{
    WCHAR out = c;
    LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE, &c, 1, &out, 1);
    return out;
}

int smb_wieq(const WCHAR *a, const WCHAR *b)
{
    while (*a && lower_w(*a) == lower_w(*b)) { ++a; ++b; }
    return !*a && !*b;
}

static size_t wadd(WCHAR *dst, size_t cap, size_t at, const WCHAR *src)
{
    return at + smb_wcopy(dst + at, cap - at, src);
}

static int is_sep(WCHAR c) { return c == '\\' || c == '/'; }

DWORD smb_parse_unc(LPCWSTR p, smb_unc *u, int need_share)
{
    size_t i = 0, at;
    memset(u, 0, sizeof *u);
    u->port = 445;
    if (!p || !is_sep(p[0]) || !is_sep(p[1])) return ERROR_BAD_NETPATH;
    p += 2;
    while (*p && !is_sep(*p) && *p != '@') {
        if (i + 1 >= SMB_NAME_MAX) return ERROR_BAD_NETPATH;
        u->server[i++] = *p++;
    }
    if (!i) return ERROR_BAD_NETPATH;
    if (*p == '@') {
        unsigned long port = 0;
        for (++p; *p >= '0' && *p <= '9'; ++p) if ((port = port * 10 + (unsigned)(*p - '0')) > 65535) return ERROR_BAD_NETPATH;
        if (!port || (*p && !is_sep(*p))) return ERROR_BAD_NETPATH;
        u->port = (WORD)port;
    }
    while (is_sep(*p)) ++p;
    for (i = 0; *p && !is_sep(*p); ++p) {
        if (i + 1 >= 81) return ERROR_BAD_NET_NAME;
        u->share[i++] = *p;
    }
    if (need_share && !i) return ERROR_BAD_NET_NAME;
    while (is_sep(*p)) ++p;
    for (i = 0; *p; ++p) {
        if (i + 1 >= 1024) return ERROR_FILENAME_EXCED_RANGE;
        u->inner[i++] = is_sep(*p) ? '\\' : *p;
    }
    while (i && u->inner[i - 1] == '\\') u->inner[--i] = 0;

    at = wadd(u->remote, sizeof u->remote / 2, 0, L"\\\\");
    at = wadd(u->remote, sizeof u->remote / 2, at, u->server);
    if (u->port != 445) {
        WCHAR num[8];
        unsigned v = u->port, n = 0, k;
        do { num[n++] = (WCHAR)('0' + v % 10); v /= 10; } while (v);
        at = wadd(u->remote, sizeof u->remote / 2, at, L"@");
        for (k = n; k; --k) u->remote[at++] = num[k - 1];
    }
    if (u->share[0]) {
        at = wadd(u->remote, sizeof u->remote / 2, at, L"\\");
        wadd(u->remote, sizeof u->remote / 2, at, u->share);
    }
    return ERROR_SUCCESS;
}

/* A path inside a share: relative, '\' separated, no "." or ".." components, no characters NTFS refuses. */
static DWORD inner_path(LPCWSTR p, WCHAR *out, size_t cap)
{
    size_t n = 0, start = 0;
    if (!p) p = L"";
    while (is_sep(*p)) ++p;
    for (;; ++p) {
        if (!*p || is_sep(*p)) {
            const size_t len = n - start;
            if ((len == 1 && out[start] == '.') || (len == 2 && out[start] == '.' && out[start + 1] == '.')) return ERROR_INVALID_NAME;
            if (!*p) break;
            if (!len) continue;
            if (n + 1 >= cap) return ERROR_FILENAME_EXCED_RANGE;
            out[n++] = '\\';
            start = n;
            continue;
        }
        if (*p == ':' || *p == '<' || *p == '>' || *p == '"' || *p == '|' || *p == '*' || *p == '?' || *p < 32) return ERROR_INVALID_NAME;
        if (n + 1 >= cap) return ERROR_FILENAME_EXCED_RANGE;
        out[n++] = *p;
    }
    while (n && out[n - 1] == '\\') --n;
    out[n] = 0;
    return ERROR_SUCCESS;
}

/* ---------------------------------------------------------------- errors */
static DWORD win_error(uint32_t st)
{
    static const struct { uint32_t st; DWORD err; } map[] = {
        { SMB_E_IO, ERROR_NETNAME_DELETED }, { SMB_E_PROTOCOL, ERROR_INVALID_NETNAME }, { SMB_E_NOMEM, ERROR_NOT_ENOUGH_MEMORY },
        { SMB_E_SIGNATURE, ERROR_DATA_CHECKSUM_ERROR }, { SMB_E_GUEST, ERROR_ACCOUNT_RESTRICTION },
        { SMB_E_DIALECT, ERROR_NOT_SUPPORTED }, { SMB_E_NOENCRYPT, ERROR_ENCRYPTION_FAILED }, { SMB_E_DOWNGRADE, ERROR_ACCESS_DENIED },
        { SMB_E_ARGUMENT, ERROR_INVALID_PARAMETER }, { SMB_E_RPC, ERROR_NOT_SUPPORTED },
        { 0xC0000022u, ERROR_ACCESS_DENIED }, { 0xC000006Du, ERROR_LOGON_FAILURE }, { 0xC000006Au, ERROR_INVALID_PASSWORD },
        { 0xC000006Eu, ERROR_ACCOUNT_RESTRICTION }, { 0xC0000072u, ERROR_ACCOUNT_DISABLED }, { 0xC0000234u, ERROR_ACCOUNT_LOCKED_OUT },
        { 0xC0000071u, ERROR_PASSWORD_EXPIRED }, { 0xC00000CCu, ERROR_BAD_NET_NAME }, { 0xC0000034u, ERROR_FILE_NOT_FOUND },
        { 0xC000003Au, ERROR_PATH_NOT_FOUND }, { 0xC000000Fu, ERROR_FILE_NOT_FOUND }, { 0xC0000035u, ERROR_ALREADY_EXISTS },
        { 0xC0000101u, ERROR_DIR_NOT_EMPTY }, { 0xC0000043u, ERROR_SHARING_VIOLATION }, { 0xC00000BAu, ERROR_ACCESS_DENIED },
        { 0xC0000103u, ERROR_DIRECTORY }, { 0xC000007Fu, ERROR_DISK_FULL }, { 0xC0000044u, ERROR_DISK_FULL },
        { 0xC0000033u, ERROR_INVALID_NAME }, { 0xC0000056u, ERROR_ACCESS_DENIED }, { 0xC0000121u, ERROR_ACCESS_DENIED },
        { 0xC0000203u, ERROR_NETNAME_DELETED }, { 0xC000035Cu, ERROR_NETNAME_DELETED }, { 0xC00000C9u, ERROR_NETNAME_DELETED },
        { 0xC0000257u, ERROR_NOT_SUPPORTED }, { 0xC00000BBu, ERROR_NOT_SUPPORTED }, { 0xC000000Du, ERROR_INVALID_PARAMETER },
        { 0xC0000054u, ERROR_LOCK_VIOLATION }, { 0xC00000A2u, ERROR_WRITE_PROTECT }, { 0xC0000011u, ERROR_HANDLE_EOF },
    };
    unsigned i;
    if (!st) return ERROR_SUCCESS;
    for (i = 0; i < sizeof map / sizeof map[0]; ++i)
        if (map[i].st == st) return map[i].err;
    return ERROR_UNEXP_NET_ERR;
}

/* ---------------------------------------------------------------- credentials */
typedef struct {
    WCHAR user[SMB_NAME_MAX], domain[SMB_NAME_MAX];
    BYTE key[16];                                   /* NTOWFv2 */
    DWORD flags;                                    /* SHZSMB_ENCRYPT | SHZSMB_ALLOW_GUEST */
    int anonymous;
} cred_t;

static const WCHAR store_path[] = L"Software\\ShizukuOS\\SMB\\Connections";

static void store_name(const smb_unc *u, WCHAR *out, size_t cap)
{
    size_t i;
    smb_wcopy(out, cap, u->remote + 2);
    for (i = 0; out[i]; ++i) out[i] = out[i] == '\\' ? '|' : lower_w(out[i]);
}

static int reg_read_sz(HKEY k, const WCHAR *value, WCHAR *out, DWORD cap)
{
    DWORD type = 0, size = (cap - 1) * sizeof(WCHAR);
    memset(out, 0, cap * sizeof(WCHAR));
    return !RegQueryValueExW(k, value, 0, &type, (BYTE *)out, &size) && type == REG_SZ;
}

static int read_cred(HKEY k, cred_t *c)
{
    DWORD type = 0, size = 16, n = 4;
    memset(c, 0, sizeof *c);
    if (RegQueryValueExW(k, L"Flags", 0, &type, (BYTE *)&c->flags, &n) || type != REG_DWORD) c->flags = 0;
    c->flags &= SHZSMB_ENCRYPT | SHZSMB_ALLOW_GUEST;
    if (!reg_read_sz(k, L"User", c->user, SMB_NAME_MAX) || !c->user[0]) { c->anonymous = 1; return 1; }
    reg_read_sz(k, L"Domain", c->domain, SMB_NAME_MAX);
    return !RegQueryValueExW(k, L"Key", 0, &type, c->key, &size) && type == REG_BINARY && size == 16;
}

/* The exact share first, then any share of the same server. */
static int stored_lookup(const smb_unc *u, cred_t *c)
{
    HKEY root, k;
    WCHAR name[2 * SMB_NAME_MAX + 16], want[2 * SMB_NAME_MAX + 16];
    size_t prefix;
    DWORD i, n;
    int found = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, store_path, 0, KEY_READ, &root)) return 0;
    store_name(u, want, sizeof want / 2);
    if (u->share[0] && !RegOpenKeyExW(root, want, 0, KEY_READ, &k)) {
        found = read_cred(k, c);
        RegCloseKey(k);
    }
    for (prefix = 0; want[prefix] && want[prefix] != '|'; ++prefix) { }
    for (i = 0; !found && i < 256; ++i) {
        n = sizeof name / 2;
        if (RegEnumKeyExW(root, i, name, &n, 0, 0, 0, 0)) break;
        if (n > prefix && name[prefix] == '|') {
            name[prefix] = 0;
            {
                WCHAR save = want[prefix];
                want[prefix] = 0;
                if (smb_wieq(name, want)) {
                    name[prefix] = '|';
                    if (!RegOpenKeyExW(root, name, 0, KEY_READ, &k)) {
                        found = read_cred(k, c);
                        RegCloseKey(k);
                    }
                }
                want[prefix] = save;
            }
        }
    }
    RegCloseKey(root);
    return found;
}

static DWORD make_cred(const smb_unc *u, const SHZSMB_OPTIONS *o, cred_t *c)
{
    const DWORD flags = o ? o->flags : 0;
    const WCHAR *user = o ? o->user : 0, *password = o ? o->password : 0, *slash;
    WCHAR upper[SMB_NAME_MAX];
    size_t n;
    memset(c, 0, sizeof *c);
    if (!user || !user[0]) {
        if (!(flags & SHZSMB_NO_STORED) && stored_lookup(u, c)) return ERROR_SUCCESS;
        memset(c, 0, sizeof *c);
        c->anonymous = 1;
        c->flags = flags & (SHZSMB_ENCRYPT | SHZSMB_ALLOW_GUEST);
        return ERROR_SUCCESS;
    }
    for (slash = user; *slash && *slash != '\\'; ++slash) { }
    if (*slash) {
        n = (size_t)(slash - user);
        if (n >= SMB_NAME_MAX || smb_wlen((const uint16_t *)slash + 1) >= SMB_NAME_MAX) return ERROR_BAD_USERNAME;
        memcpy(c->domain, user, n * sizeof(WCHAR));
        smb_wcopy(c->user, SMB_NAME_MAX, slash + 1);
    } else {
        if (smb_wlen((const uint16_t *)user) >= SMB_NAME_MAX) return ERROR_BAD_USERNAME;
        smb_wcopy(c->user, SMB_NAME_MAX, user);
    }
    c->flags = flags & (SHZSMB_ENCRYPT | SHZSMB_ALLOW_GUEST);
    if (!password) {
        cred_t stored;
        if (!(flags & SHZSMB_NO_STORED) && stored_lookup(u, &stored) && !stored.anonymous && smb_wieq(stored.user, c->user) &&
            (!c->domain[0] || smb_wieq(stored.domain, c->domain))) {
            *c = stored;
            c->flags |= flags & (SHZSMB_ENCRYPT | SHZSMB_ALLOW_GUEST);
            smb_wipe(&stored, sizeof stored);
            return ERROR_SUCCESS;
        }
        return ERROR_INVALID_PASSWORD;
    }
    memset(upper, 0, sizeof upper);
    n = smb_wlen((const uint16_t *)c->user);
    if (!n || !LCMapStringW(LOCALE_INVARIANT, LCMAP_UPPERCASE, c->user, (int)n, upper, SMB_NAME_MAX - 1)) return ERROR_BAD_USERNAME;
    if (ntlm_ntowfv2((const uint16_t *)password, (const uint16_t *)upper, (const uint16_t *)c->domain, c->key))
        return ERROR_GEN_FAILURE;
    return ERROR_SUCCESS;
}

/* ---------------------------------------------------------------- connections */
struct SHZSMB_SHARE {
    uint32_t magic;
    SRWLOCK lock;
    sock_t sock;
    smb_conn c;
    smb_tree tree;
    int anonymous, open_files, gone;
};
#define SHARE_MAGIC 0x32424d53u

struct SHZSMB_FILE {
    SHZSMB_SHARE *share;
    smb_file f;
};

static void share_free(SHZSMB_SHARE *s)
{
    if (s->sock.s != INVALID_SOCKET) closesocket(s->sock.s);
    smb2_destroy(&s->c);
    s->magic = 0;
    smb_free(s);
}

static DWORD connect_tree(const smb_unc *u, const WCHAR *share_name, const SHZSMB_OPTIONS *o, const cred_t *cred,
                          SHZSMB_SHARE **out)
{
    SHZSMB_SHARE *s = (SHZSMB_SHARE *)smb_alloc(sizeof *s);
    WCHAR workstation[64], target[SMB_NAME_MAX + 8], unc[2 * SMB_NAME_MAX + 8];
    smb_transport io;
    smb_credentials sc;
    uint32_t opt = 0, st;
    DWORD err, n = 16;
    size_t at;

    *out = 0;
    if (!s) return ERROR_NOT_ENOUGH_MEMORY;
    s->magic = SHARE_MAGIC;
    InitializeSRWLock(&s->lock);
    s->sock.timeout_ms = o && o->timeout_ms ? o->timeout_ms : 30000;
    err = sock_connect(&s->sock, u->server, u->port);
    if (err) { smb_free(s); return err; }
    {
        const DWORD flags = (o ? o->flags : 0) | cred->flags;      /* what was asked now, and when the connection was made */
        if (flags & SHZSMB_ENCRYPT) opt |= SMB_OPT_ENCRYPT;
        if (flags & SHZSMB_ALLOW_GUEST) opt |= SMB_OPT_ALLOW_GUEST;
    }
    io.ctx = &s->sock;
    io.send = sock_send;
    io.recv = sock_recv;
    smb2_init(&s->c, &io, opt, o ? o->min_dialect : 0, o ? o->max_dialect : 0);

    memset(workstation, 0, sizeof workstation);
    if (!GetComputerNameW(workstation, &n)) smb_wcopy(workstation, 64, L"SHIZUKU");
    at = wadd(target, sizeof target / 2, 0, L"cifs/");
    wadd(target, sizeof target / 2, at, u->server);
    memset(&sc, 0, sizeof sc);
    sc.user = (const uint16_t *)cred->user;
    sc.domain = (const uint16_t *)cred->domain;
    sc.workstation = (const uint16_t *)workstation;
    sc.target_name = (const uint16_t *)target;
    sc.ntowf = cred->anonymous ? 0 : cred->key;
    s->anonymous = cred->anonymous;

    st = smb2_negotiate(&s->c);
    if (!st) st = smb2_session_setup(&s->c, &sc);
    if (!st) {
        at = wadd(unc, sizeof unc / 2, 0, L"\\\\");
        at = wadd(unc, sizeof unc / 2, at, u->server);
        at = wadd(unc, sizeof unc / 2, at, L"\\");
        wadd(unc, sizeof unc / 2, at, share_name);
        st = smb2_tree_connect(&s->c, (const uint16_t *)unc, &s->tree);
    }
    if (st) { err = win_error(st); share_free(s); return err; }
    *out = s;
    return ERROR_SUCCESS;
}

DLLAPI DWORD WINAPI ShzSmbConnect(LPCWSTR unc, const SHZSMB_OPTIONS *o, SHZSMB_SHARE **out)
{
    smb_unc u;
    cred_t c;
    DWORD err;
    if (!out) return ERROR_INVALID_PARAMETER;
    *out = 0;
    err = smb_parse_unc(unc, &u, 1);
    if (!err) err = make_cred(&u, o, &c);
    if (err) return err;
    err = connect_tree(&u, u.share, o, &c, out);
    smb_wipe(&c, sizeof c);
    return err;
}

static void share_destroy_locked(SHZSMB_SHARE *s)
{
    if (!s->c.dead) {
        smb2_tree_disconnect(&s->c, &s->tree);
        smb2_logoff(&s->c);
    }
    share_free(s);
}

DLLAPI void WINAPI ShzSmbDisconnect(SHZSMB_SHARE *s)
{
    int files;
    if (!s || s->magic != SHARE_MAGIC) return;
    AcquireSRWLockExclusive(&s->lock);
    s->gone = 1;
    files = s->open_files;
    ReleaseSRWLockExclusive(&s->lock);
    if (!files) share_destroy_locked(s);          /* otherwise the last ShzSmbCloseFile does it */
}

#define ENTER(s) do { if (!(s) || (s)->magic != SHARE_MAGIC) return ERROR_INVALID_HANDLE; AcquireSRWLockExclusive(&(s)->lock); } while (0)
#define LEAVE(s) ReleaseSRWLockExclusive(&(s)->lock)

DLLAPI DWORD WINAPI ShzSmbGetInfo(SHZSMB_SHARE *s, SHZSMB_INFO *info)
{
    ENTER(s);
    memset(info, 0, sizeof *info);
    info->dialect = s->c.dialect;
    info->signing = s->c.signing;
    info->encrypted = s->c.encrypt || s->tree.encrypt;
    info->guest = (s->c.session_flags & 1) != 0;
    info->anonymous = s->anonymous || (s->c.session_flags & 2);
    LEAVE(s);
    return ERROR_SUCCESS;
}

/* ---------------------------------------------------------------- directories */
typedef struct { SHZSMB_FIND_CB cb; void *context; int stop; uint32_t count; } list_t;

static void find_data(WIN32_FIND_DATAW *f, const uint16_t *name, uint32_t len, uint32_t attributes, uint64_t size,
                      uint64_t created, uint64_t accessed, uint64_t written)
{
    memset(f, 0, sizeof *f);
    if (len > MAX_PATH - 1) len = MAX_PATH - 1;
    memcpy(f->cFileName, name, len * sizeof(WCHAR));
    f->dwFileAttributes = attributes;
    f->nFileSizeHigh = (DWORD)(size >> 32);
    f->nFileSizeLow = (DWORD)size;
    f->ftCreationTime.dwHighDateTime = (DWORD)(created >> 32);
    f->ftCreationTime.dwLowDateTime = (DWORD)created;
    f->ftLastAccessTime.dwHighDateTime = (DWORD)(accessed >> 32);
    f->ftLastAccessTime.dwLowDateTime = (DWORD)accessed;
    f->ftLastWriteTime.dwHighDateTime = (DWORD)(written >> 32);
    f->ftLastWriteTime.dwLowDateTime = (DWORD)written;
}

static int list_entry(void *context, const smb_dirent *e)
{
    list_t *l = (list_t *)context;
    WIN32_FIND_DATAW f;
    ++l->count;
    if ((e->name_len == 1 && e->name[0] == '.') || (e->name_len == 2 && e->name[0] == '.' && e->name[1] == '.')) return 0;
    find_data(&f, e->name, e->name_len, e->attributes, e->size, e->create_time, e->access_time, e->write_time);
    if (!l->cb(&f, l->context)) l->stop = 1;
    return l->stop;
}

DLLAPI DWORD WINAPI ShzSmbList(SHZSMB_SHARE *s, LPCWSTR directory, LPCWSTR pattern, SHZSMB_FIND_CB cb, void *context)
{
    WCHAR path[1024];
    smb_file dir;
    list_t l = { cb, context, 0, 0 };
    uint32_t st;
    int restart = 1;
    DWORD err;
    if (!cb) return ERROR_INVALID_PARAMETER;
    err = inner_path(directory, path, 1024);
    if (err) return err;
    ENTER(s);
    st = smb2_create(&s->c, &s->tree, (const uint16_t *)path, 0x00100081u, 0, 7, 1, 1, &dir);
    if (!st) {
        while (!l.stop) {
            const uint32_t before = l.count;
            st = smb2_query_directory(&s->c, &s->tree, &dir, (const uint16_t *)(pattern && pattern[0] ? pattern : L"*"), restart,
                                      list_entry, &l);
            restart = 0;
            if (st) break;
            if (l.count == before || l.count > 1000000u) { st = SMB_E_PROTOCOL; break; }
        }
        if (st == SMB_STATUS_NO_MORE_FILES || st == SMB_STATUS_NO_SUCH_FILE) st = 0;
        if (!s->c.dead) smb2_close(&s->c, &s->tree, &dir);
    }
    LEAVE(s);
    return win_error(st);
}

/* Opens path, runs nothing, closes: existence, type, times. */
DLLAPI DWORD WINAPI ShzSmbStat(SHZSMB_SHARE *s, LPCWSTR path_in, WIN32_FIND_DATAW *out)
{
    WCHAR path[1024];
    smb_file f;
    uint32_t st;
    size_t n, cut;
    DWORD err = inner_path(path_in, path, 1024);
    if (err) return err;
    ENTER(s);
    st = smb2_create(&s->c, &s->tree, (const uint16_t *)path, 0x00100080u, 0, 7, 1, 0, &f);
    if (!st) {
        n = smb_wlen((const uint16_t *)path);
        for (cut = n; cut && path[cut - 1] != '\\'; --cut) { }
        find_data(out, (const uint16_t *)path + cut, (uint32_t)(n - cut), f.attributes, f.size, f.create_time, f.access_time,
                  f.write_time);
        smb2_close(&s->c, &s->tree, &f);
    }
    LEAVE(s);
    return win_error(st);
}

/* ---------------------------------------------------------------- files */
DLLAPI DWORD WINAPI ShzSmbOpen(SHZSMB_SHARE *s, LPCWSTR path_in, DWORD access, DWORD disposition, SHZSMB_FILE **out)
{
    static const BYTE dispositions[6] = { 0, 2, 5, 1, 3, 4 };     /* CREATE_NEW..TRUNCATE_EXISTING -> FILE_* */
    WCHAR path[1024];
    SHZSMB_FILE *file;
    uint32_t a = 0, st;
    DWORD err;
    if (!out || disposition < CREATE_NEW || disposition > TRUNCATE_EXISTING) return ERROR_INVALID_PARAMETER;
    *out = 0;
    err = inner_path(path_in, path, 1024);
    if (err) return err;
    if (!path[0]) return ERROR_ACCESS_DENIED;
    if (access & GENERIC_READ) a |= 0x00120089u;
    if (access & GENERIC_WRITE) a |= 0x00120116u;
    if (!a) a = 0x00100080u;
    file = (SHZSMB_FILE *)smb_alloc(sizeof *file);
    if (!file) return ERROR_NOT_ENOUGH_MEMORY;
    ENTER(s);
    st = smb2_create(&s->c, &s->tree, (const uint16_t *)path, a, FILE_ATTRIBUTE_NORMAL, 7, dispositions[disposition], 0x40, &file->f);
    if (!st) { file->share = s; ++s->open_files; }
    LEAVE(s);
    if (st) { smb_free(file); return win_error(st); }
    *out = file;
    return ERROR_SUCCESS;
}

DLLAPI ULONGLONG WINAPI ShzSmbFileSize(SHZSMB_FILE *file) { return file ? file->f.size : 0; }

DLLAPI DWORD WINAPI ShzSmbRead(SHZSMB_FILE *file, ULONGLONG offset, void *buffer, DWORD length, DWORD *done)
{
    SHZSMB_SHARE *s;
    uint32_t st = 0, n;
    DWORD total = 0;
    if (!file || !done || (!buffer && length)) return ERROR_INVALID_PARAMETER;
    *done = 0;
    s = file->share;
    ENTER(s);
    while (total < length) {
        st = smb2_read(&s->c, &s->tree, &file->f, offset + total, (BYTE *)buffer + total, length - total, &n);
        if (st == SMB_STATUS_END_OF_FILE) { st = 0; break; }
        if (st || !n) break;
        total += n;
    }
    LEAVE(s);
    *done = total;
    return win_error(st);
}

DLLAPI DWORD WINAPI ShzSmbWrite(SHZSMB_FILE *file, ULONGLONG offset, const void *buffer, DWORD length, DWORD *done)
{
    SHZSMB_SHARE *s;
    uint32_t st = 0, n;
    DWORD total = 0;
    if (!file || !done || (!buffer && length)) return ERROR_INVALID_PARAMETER;
    *done = 0;
    s = file->share;
    ENTER(s);
    while (total < length) {
        st = smb2_write(&s->c, &s->tree, &file->f, offset + total, (const BYTE *)buffer + total, length - total, &n);
        if (st) break;
        total += n;
    }
    LEAVE(s);
    *done = total;
    return win_error(st);
}

DLLAPI DWORD WINAPI ShzSmbSetEndOfFile(SHZSMB_FILE *file, ULONGLONG size)
{
    SHZSMB_SHARE *s;
    BYTE b[8];
    uint32_t st;
    if (!file) return ERROR_INVALID_PARAMETER;
    s = file->share;
    smb_p64(b, size);
    ENTER(s);
    st = smb2_set_info(&s->c, &s->tree, &file->f, 20, b, 8);        /* FileEndOfFileInformation */
    LEAVE(s);
    return win_error(st);
}

DLLAPI DWORD WINAPI ShzSmbCloseFile(SHZSMB_FILE *file)
{
    SHZSMB_SHARE *s;
    uint32_t st = 0;
    int destroy;
    if (!file) return ERROR_INVALID_PARAMETER;
    s = file->share;
    ENTER(s);
    if (!s->c.dead) st = smb2_close(&s->c, &s->tree, &file->f);
    else st = SMB_E_IO;
    destroy = !--s->open_files && s->gone;
    LEAVE(s);
    smb_free(file);
    if (destroy) share_destroy_locked(s);
    return win_error(st);
}

/* open with `access`, apply one SET_INFO, close */
static DWORD change(SHZSMB_SHARE *s, LPCWSTR path_in, uint32_t options, uint8_t info, const void *data, uint32_t len)
{
    WCHAR path[1024];
    smb_file f;
    uint32_t st;
    DWORD err = inner_path(path_in, path, 1024);
    if (err) return err;
    if (!path[0]) return ERROR_ACCESS_DENIED;
    ENTER(s);
    st = smb2_create(&s->c, &s->tree, (const uint16_t *)path, 0x00110080u, 0, 7, 1, options, &f);
    if (!st) {
        uint32_t st2;
        st = smb2_set_info(&s->c, &s->tree, &f, info, data, len);
        st2 = s->c.dead ? SMB_E_IO : smb2_close(&s->c, &s->tree, &f);
        if (!st) st = st2;
    }
    LEAVE(s);
    return win_error(st);
}

DLLAPI DWORD WINAPI ShzSmbDelete(SHZSMB_SHARE *s, LPCWSTR path)
{
    const BYTE one = 1;
    return change(s, path, 0x40, 13, &one, 1);                      /* FileDispositionInformation */
}

DLLAPI DWORD WINAPI ShzSmbRemoveDirectory(SHZSMB_SHARE *s, LPCWSTR path)
{
    const BYTE one = 1;
    return change(s, path, 1, 13, &one, 1);
}

DLLAPI DWORD WINAPI ShzSmbRename(SHZSMB_SHARE *s, LPCWSTR from, LPCWSTR to, BOOL replace)
{
    WCHAR target[1024];
    BYTE info[20 + 2048 + 8];
    size_t n;
    DWORD err = inner_path(to, target, 1024);
    if (err) return err;
    n = smb_wlen((const uint16_t *)target) * 2;
    if (!n) return ERROR_ACCESS_DENIED;
    memset(info, 0, sizeof info);
    info[0] = replace ? 1 : 0;
    smb_p32(info + 16, (uint32_t)n);
    memcpy(info + 20, target, n);
    return change(s, from, 0, 10, info, (uint32_t)(20 + n < 24 ? 24 : 20 + n));       /* FileRenameInformation */
}

DLLAPI DWORD WINAPI ShzSmbCreateDirectory(SHZSMB_SHARE *s, LPCWSTR path_in)
{
    WCHAR path[1024];
    smb_file f;
    uint32_t st;
    DWORD err = inner_path(path_in, path, 1024);
    if (err) return err;
    if (!path[0]) return ERROR_ALREADY_EXISTS;
    ENTER(s);
    st = smb2_create(&s->c, &s->tree, (const uint16_t *)path, 0x00100080u, 0, 7, 2, 1, &f);
    if (!st) st = smb2_close(&s->c, &s->tree, &f);
    LEAVE(s);
    return win_error(st);
}

/* ---------------------------------------------------------------- copies */
#define COPY_BLOCK (256u * 1024u)

DLLAPI DWORD WINAPI ShzSmbCopyToLocal(SHZSMB_SHARE *s, LPCWSTR remote, LPCWSTR local, BOOL fail_if_exists)
{
    SHZSMB_FILE *in = 0;
    HANDLE out;
    BYTE *buf;
    ULONGLONG off = 0;
    DWORD err, n, put;
    if (!local) return ERROR_INVALID_PARAMETER;
    err = ShzSmbOpen(s, remote, GENERIC_READ, OPEN_EXISTING, &in);
    if (err) return err;
    buf = (BYTE *)smb_alloc(COPY_BLOCK);
    out = buf ? CreateFileW(local, GENERIC_WRITE, 0, 0, fail_if_exists ? CREATE_NEW : CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0)
              : INVALID_HANDLE_VALUE;
    if (out == INVALID_HANDLE_VALUE) err = buf ? GetLastError() : ERROR_NOT_ENOUGH_MEMORY;
    else {
        for (;;) {
            err = ShzSmbRead(in, off, buf, COPY_BLOCK, &n);
            if (err || !n) break;
            if (!WriteFile(out, buf, n, &put, 0) || put != n) { err = GetLastError(); if (!err) err = ERROR_WRITE_FAULT; break; }
            off += n;
        }
        CloseHandle(out);
        if (err) DeleteFileW(local);
    }
    smb_free(buf);
    ShzSmbCloseFile(in);
    return err;
}

DLLAPI DWORD WINAPI ShzSmbCopyFromLocal(SHZSMB_SHARE *s, LPCWSTR local, LPCWSTR remote, BOOL fail_if_exists)
{
    SHZSMB_FILE *out = 0;
    HANDLE in;
    BYTE *buf;
    ULONGLONG off = 0;
    DWORD err, n, put;
    if (!local) return ERROR_INVALID_PARAMETER;
    in = CreateFileW(local, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (in == INVALID_HANDLE_VALUE) return GetLastError();
    buf = (BYTE *)smb_alloc(COPY_BLOCK);
    err = buf ? ShzSmbOpen(s, remote, GENERIC_WRITE, fail_if_exists ? CREATE_NEW : CREATE_ALWAYS, &out) : ERROR_NOT_ENOUGH_MEMORY;
    if (!err) {
        for (;;) {
            if (!ReadFile(in, buf, COPY_BLOCK, &n, 0)) { err = GetLastError(); break; }
            if (!n) break;
            err = ShzSmbWrite(out, off, buf, n, &put);
            if (err) break;
            off += n;
        }
        {
            const DWORD closed = ShzSmbCloseFile(out);
            if (!err) err = closed;
        }
        if (err) ShzSmbDelete(s, remote);                           /* never leave a truncated copy behind */
    }
    smb_free(buf);
    CloseHandle(in);
    return err;
}

/* ---------------------------------------------------------------- share list */
typedef struct { SHZSMB_SHARE_CB cb; void *context; } shares_t;

static void one_share(void *context, const smb_share_info *info)
{
    shares_t *s = (shares_t *)context;
    s->cb((LPCWSTR)info->name, info->type, (LPCWSTR)info->remark, s->context);
}

DLLAPI DWORD WINAPI ShzSmbEnumShares(LPCWSTR server, const SHZSMB_OPTIONS *o, SHZSMB_SHARE_CB cb, void *context)
{
    smb_unc u;
    cred_t c;
    SHZSMB_SHARE *s;
    shares_t sh = { cb, context };
    DWORD err;
    if (!cb) return ERROR_INVALID_PARAMETER;
    err = smb_parse_unc(server, &u, 0);
    if (!err) err = make_cred(&u, o, &c);
    if (err) return err;
    err = connect_tree(&u, L"IPC$", o, &c, &s);
    smb_wipe(&c, sizeof c);
    if (err) return err;
    err = win_error(srvsvc_enum(&s->c, &s->tree, (const uint16_t *)u.server, one_share, &sh));
    share_destroy_locked(s);
    return err;
}

/* ---------------------------------------------------------------- remembered connections */
static DWORD reg_put_sz(HKEY k, const WCHAR *name, const WCHAR *v)
{
    return (DWORD)RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)v, (DWORD)((smb_wlen((const uint16_t *)v) + 1) * 2));
}

DLLAPI DWORD WINAPI ShzSmbUseAdd(LPCWSTR unc, const SHZSMB_OPTIONS *o)
{
    smb_unc u;
    cred_t c;
    SHZSMB_SHARE *s = 0;
    HKEY root, k;
    WCHAR name[2 * SMB_NAME_MAX + 16];
    DWORD err;
    err = smb_parse_unc(unc, &u, 1);
    if (!err) err = make_cred(&u, o, &c);
    if (err) return err;
    err = connect_tree(&u, u.share, o, &c, &s);                     /* only a connection that works is remembered */
    if (!err) {
        ShzSmbDisconnect(s);
        store_name(&u, name, sizeof name / 2);
        err = (DWORD)RegCreateKeyExW(HKEY_CURRENT_USER, store_path, 0, 0, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, 0, &root, 0);
        if (!err) {
            err = (DWORD)RegCreateKeyExW(root, name, 0, 0, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, 0, &k, 0);
            if (!err) {
                err = reg_put_sz(k, L"Remote", u.remote);
                if (!err) err = reg_put_sz(k, L"User", c.anonymous ? L"" : c.user);
                if (!err) err = reg_put_sz(k, L"Domain", c.domain);
                if (!err) err = (DWORD)RegSetValueExW(k, L"Flags", 0, REG_DWORD, (const BYTE *)&c.flags, 4);
                if (!err) err = (DWORD)RegSetValueExW(k, L"Key", 0, REG_BINARY, c.key, c.anonymous ? 0 : 16);
                RegCloseKey(k);
            }
            RegCloseKey(root);
        }
    }
    smb_wipe(&c, sizeof c);
    return err;
}

DLLAPI DWORD WINAPI ShzSmbUseDelete(LPCWSTR unc)
{
    smb_unc u;
    HKEY root;
    WCHAR name[2 * SMB_NAME_MAX + 16];
    DWORD err = ERROR_NOT_CONNECTED, n;
    if (unc) {
        err = smb_parse_unc(unc, &u, 1);
        if (err) return err;
    }
    if (RegOpenKeyExW(HKEY_CURRENT_USER, store_path, 0, KEY_ALL_ACCESS, &root)) return ERROR_NOT_CONNECTED;
    if (unc) {
        store_name(&u, name, sizeof name / 2);
        err = RegDeleteKeyW(root, name) ? ERROR_NOT_CONNECTED : ERROR_SUCCESS;
    } else {
        err = ERROR_SUCCESS;
        for (;;) {
            n = sizeof name / 2;
            if (RegEnumKeyExW(root, 0, name, &n, 0, 0, 0, 0)) break;
            if (RegDeleteKeyW(root, name)) { err = ERROR_ACCESS_DENIED; break; }
        }
    }
    RegCloseKey(root);
    return err;
}

DLLAPI DWORD WINAPI ShzSmbUseEnum(SHZSMB_USE_CB cb, void *context)
{
    HKEY root, k;
    WCHAR name[2 * SMB_NAME_MAX + 16], remote[2 * SMB_NAME_MAX + 16], user[SMB_NAME_MAX];
    DWORD i, n;
    if (!cb) return ERROR_INVALID_PARAMETER;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, store_path, 0, KEY_READ, &root)) return ERROR_SUCCESS;
    for (i = 0; i < 256; ++i) {
        n = sizeof name / 2;
        if (RegEnumKeyExW(root, i, name, &n, 0, 0, 0, 0)) break;
        if (RegOpenKeyExW(root, name, 0, KEY_READ, &k)) continue;
        if (reg_read_sz(k, L"Remote", remote, sizeof remote / 2)) {
            reg_read_sz(k, L"User", user, SMB_NAME_MAX);
            cb(remote, user, context);
        }
        RegCloseKey(k);
    }
    RegCloseKey(root);
    return ERROR_SUCCESS;
}

/* ---------------------------------------------------------------- MPR provider registration */
static const WCHAR provider_key[] = L"System\\CurrentControlSet\\Services\\ShzSmb\\NetworkProvider";
static const WCHAR order_key[] = L"System\\CurrentControlSet\\Control\\NetworkProvider\\Order";
static const WCHAR provider_id[] = L"ShzSmb";

/* rewrites ProviderOrder without our entry, then (add) appends it */
static DWORD provider_order(int add)
{
    HKEY k;
    WCHAR old[512], out[544], item[64];
    size_t i = 0, at = 0, n;
    DWORD err;
    if (add) err = (DWORD)RegCreateKeyExW(HKEY_LOCAL_MACHINE, order_key, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0);
    else err = (DWORD)RegOpenKeyExW(HKEY_LOCAL_MACHINE, order_key, 0, KEY_ALL_ACCESS, &k);
    if (err) return err;
    if (!reg_read_sz(k, L"ProviderOrder", old, 512)) old[0] = 0;
    out[0] = 0;
    while (old[i]) {
        for (n = 0; old[i] && old[i] != ','; ++i) if (n + 1 < 64) item[n++] = old[i];
        item[n] = 0;
        if (old[i] == ',') ++i;
        if (!n || smb_wieq(item, provider_id)) continue;
        if (at) out[at++] = ',';
        at = wadd(out, 544, at, item);
    }
    if (add) {
        if (at) out[at++] = ',';
        wadd(out, 544, at, provider_id);
        err = reg_put_sz(k, L"ProviderOrder", out);
    } else if (out[0]) err = reg_put_sz(k, L"ProviderOrder", out);
    else err = (DWORD)RegDeleteValueW(k, L"ProviderOrder");
    RegCloseKey(k);
    return err;
}

DLLAPI DWORD WINAPI ShzSmbRegisterProvider(void)
{
    HKEY k;
    DWORD err = (DWORD)RegCreateKeyExW(HKEY_LOCAL_MACHINE, provider_key, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0);
    if (err) return err;
    err = reg_put_sz(k, L"ProviderPath", L"C:\\SHZ\\SYS64\\shzsmb.dll");
    if (!err) err = reg_put_sz(k, L"Name", L"ShizukuOS SMB Network");
    RegCloseKey(k);
    return err ? err : provider_order(1);
}

DLLAPI DWORD WINAPI ShzSmbUnregisterProvider(void)
{
    DWORD err = provider_order(0);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, provider_key);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Services\\ShzSmb");
    return err;
}

/* ---------------------------------------------------------------- self test */
DLLAPI DWORD WINAPI ShzSmbSelfTest(void)
{
#include "selftest.inc"
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
