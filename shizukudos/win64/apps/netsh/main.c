/* SPDX-License-Identifier: GPL-2.0-only
 * netsh.exe: the wlan context on wlanapi.dll, and the advfirewall context (advfirewall.c):
 *   netsh wlan show interfaces | networks | profiles | profile name=N
 *   netsh wlan add profile filename=F        netsh wlan delete profile name=N
 *   netsh wlan connect name=N                netsh wlan disconnect
 *   netsh -f script                          one command per line (without "netsh"); stops at the first failure
 * Unlike Windows, "connect" waits for the outcome (and then up to 15 s for an IPv4 address) and exits 1 on failure. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wlanapi.h>
#include <string.h>
#include "shzargs.h"

#define CONNECT_WAIT_MS 45000u
#define SCAN_WAIT_MS 12000u
#define ADDRESS_WAIT_MS 15000u
#define MAX_WORDS 16

int advfirewall(int argc, char **argv);

static HANDLE client;
static GUID ifc;
static HANDLE scan_done, connect_done;
static WCHAR wanted[256];
static volatile LONG started, outcome;

static void print_wide(const WCHAR *w)
{
    char s[1024];
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, s, sizeof s, 0, 0)) s[0] = 0;
    s[sizeof s - 1] = 0;
    shz_puts(s);
}

static void field(const char *name, const WCHAR *value)
{
    printf("    %-24s: ", name);
    print_wide(value);
    printf("\n");
}

static void pad_field(const char *name)
{
    unsigned n = (unsigned)strlen(name);
    printf("    %s", name);
    for (; n < 24; ++n) printf(" ");
    printf(": ");
}

static void print_ssid(const DOT11_SSID *s)
{
    char out[33];
    unsigned i, n = s->uSSIDLength > 32 ? 32 : s->uSSIDLength;
    for (i = 0; i < n; ++i) out[i] = s->ucSSID[i] < 0x20 || s->ucSSID[i] == 0x7f ? '?' : (char)s->ucSSID[i];   /* no terminal escapes */
    out[n] = 0;
    printf("%s", out);
}

static const char *auth_name(int a) { return a == 1 ? "Open" : a == 9 ? "WPA3-Personal" : a == 7 ? "WPA2-Personal" : "Unsupported"; }

static const char *state_name(int s)
{
    switch (s) {
    case wlan_interface_state_connected: return "connected";
    case wlan_interface_state_disconnected: return "disconnected";
    case wlan_interface_state_associating: return "associating";
    case wlan_interface_state_discovering: return "discovering";
    case wlan_interface_state_authenticating: return "authenticating";
    default: return "not ready";
    }
}

static int fail(const char *what, DWORD r)
{
    printf("%s failed (error %u)\n", what, (unsigned)r);
    return 1;
}

static void reason_line(DWORD reason)
{
    WCHAR text[160];
    if (WlanReasonCodeToString(reason, 160, text, 0)) return;
    printf("Reason: ");
    print_wide(text);
    printf(" (0x%x)\n", (unsigned)reason);
}

static VOID WINAPI on_notify(PWLAN_NOTIFICATION_DATA d, PVOID context)
{
    const WLAN_CONNECTION_NOTIFICATION_DATA *c = d->pData;
    (void)context;
    if (d->NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM) return;
    if (d->NotificationCode == wlan_notification_acm_scan_complete || d->NotificationCode == wlan_notification_acm_scan_fail) {
        SetEvent(scan_done);
        return;
    }
    if (d->dwDataSize < sizeof *c || !c || c->wlanConnectionMode != wlan_connection_mode_profile ||
        lstrcmpW(c->strProfileName, wanted))
        return;
    if (d->NotificationCode == wlan_notification_acm_connection_start) started = 1;
    if (d->NotificationCode == wlan_notification_acm_connection_complete && started) {
        outcome = (LONG)c->wlanReasonCode;
        SetEvent(connect_done);
    }
}

/* ------------------------------------------------------------------ address of the radio's adapter */
static int ipv4_address(char *out, size_t cap)
{
    ULONG size = 0;
    IP_ADAPTER_ADDRESSES *list, *a;
    int found = 0;
    if (GetAdaptersAddresses(AF_INET, 0, 0, 0, &size) != ERROR_BUFFER_OVERFLOW || !(list = malloc(size))) return 0;
    if (!GetAdaptersAddresses(AF_INET, 0, 0, list, &size))
        for (a = list; a && !found; a = a->Next) {
            const IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress;
            if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->OperStatus != IfOperStatusUp || !u) continue;
            {
                const unsigned char *b = (const unsigned char *)&((const struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr;
                if (!b[0] || (b[0] == 169 && b[1] == 254) || b[0] == 127) continue;
                snprintf(out, cap, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
                found = 1;
            }
        }
    free(list);
    return found;
}

/* ------------------------------------------------------------------ commands */
static int show_interfaces(void)
{
    WLAN_INTERFACE_INFO_LIST *l = 0;
    WLAN_CONNECTION_ATTRIBUTES *a = 0;
    DWORD r, size = 0;
    ULONG *channel = 0;
    r = WlanEnumInterfaces(client, 0, &l);
    if (r) return fail("WlanEnumInterfaces", r);
    printf("There is 1 interface on the system:\n\n");
    field("Name", L"Wi-Fi");
    field("Description", l->InterfaceInfo[0].strInterfaceDescription);
    pad_field("State");
    printf("%s\n", state_name(l->InterfaceInfo[0].isState));
    WlanFreeMemory(l);
    if (!WlanQueryInterface(client, &ifc, wlan_intf_opcode_current_connection, 0, &size, (PVOID *)&a, 0)) {
        const unsigned char *b = a->wlanAssociationAttributes.dot11Bssid;
        pad_field("SSID");
        print_ssid(&a->wlanAssociationAttributes.dot11Ssid);
        printf("\n");
        pad_field("BSSID");
        printf("%02x:%02x:%02x:%02x:%02x:%02x\n", b[0], b[1], b[2], b[3], b[4], b[5]);
        pad_field("Authentication");
        printf("%s\n", auth_name(a->wlanSecurityAttributes.dot11AuthAlgorithm));
        pad_field("Cipher");
        printf("%s\n", a->wlanSecurityAttributes.bSecurityEnabled ? "CCMP" : "None");
        pad_field("Signal");
        printf("%u%%\n", (unsigned)a->wlanAssociationAttributes.wlanSignalQuality);
        if (!WlanQueryInterface(client, &ifc, wlan_intf_opcode_channel_number, 0, &size, (PVOID *)&channel, 0)) {
            pad_field("Channel");
            printf("%u\n", (unsigned)*channel);
            WlanFreeMemory(channel);
        }
        field("Profile", a->strProfileName);
        WlanFreeMemory(a);
    }
    return 0;
}

static int show_networks(void)
{
    WLAN_AVAILABLE_NETWORK_LIST *l = 0;
    DWORD r, i;
    ResetEvent(scan_done);
    r = WlanScan(client, &ifc, 0, 0, 0);
    if (!r || r == ERROR_BUSY) WaitForSingleObject(scan_done, SCAN_WAIT_MS);
    else return fail("WlanScan", r);
    r = WlanGetAvailableNetworkList(client, &ifc, 0, 0, &l);
    if (r) return fail("WlanGetAvailableNetworkList", r);
    printf("There are %u networks currently visible.\n", (unsigned)l->dwNumberOfItems);
    for (i = 0; i < l->dwNumberOfItems; ++i) {
        const WLAN_AVAILABLE_NETWORK *n = &l->Network[i];
        printf("\nSSID %u : ", (unsigned)(i + 1));
        print_ssid(&n->dot11Ssid);
        printf("\n");
        pad_field("Authentication");
        printf("%s\n", auth_name(n->dot11DefaultAuthAlgorithm));
        pad_field("Encryption");
        printf("%s\n", n->bSecurityEnabled ? "CCMP" : "None");
        pad_field("Signal");
        printf("%u%%\n", (unsigned)n->wlanSignalQuality);
        if (n->strProfileName[0]) field("Profile", n->strProfileName);
    }
    WlanFreeMemory(l);
    return 0;
}

static int show_profiles(void)
{
    WLAN_PROFILE_INFO_LIST *l = 0;
    DWORD r, i;
    r = WlanGetProfileList(client, &ifc, 0, &l);
    if (r) return fail("WlanGetProfileList", r);
    printf("User profiles (%u):\n", (unsigned)l->dwNumberOfItems);
    for (i = 0; i < l->dwNumberOfItems; ++i) field("All User Profile", l->ProfileInfo[i].strProfileName);
    WlanFreeMemory(l);
    return 0;
}

static int show_profile(const WCHAR *name)
{
    LPWSTR xml = 0;
    DWORD r = WlanGetProfile(client, &ifc, name, 0, &xml, 0, 0);
    char out[2048];
    if (r) return fail("WlanGetProfile", r);
    if (WideCharToMultiByte(CP_UTF8, 0, xml, -1, out, sizeof out, 0, 0)) shz_puts(out);
    WlanFreeMemory(xml);
    return 0;
}

static int add_profile(const WCHAR *path)
{
    char raw[8193];
    WCHAR w[8193];
    DWORD got = 0, reason = 0, r;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    int n;
    if (f == INVALID_HANDLE_VALUE) return fail("Opening the profile file", GetLastError());
    if (!ReadFile(f, raw, sizeof raw - 1, &got, 0) || !got) { CloseHandle(f); return fail("Reading the profile file", GetLastError()); }
    CloseHandle(f);
    n = MultiByteToWideChar(CP_UTF8, 0, raw, (int)got, w, 8192);
    if (n <= 0) return fail("Decoding the profile file", ERROR_INVALID_DATA);
    w[n] = 0;
    r = WlanSetProfile(client, &ifc, 0, w, 0, TRUE, 0, &reason);
    SecureZeroMemory(raw, sizeof raw);
    SecureZeroMemory(w, sizeof w);
    if (r) { if (reason) reason_line(reason); return fail("WlanSetProfile", r); }
    printf("Profile is added on interface Wi-Fi.\n");
    return 0;
}

static int connect_profile(const WCHAR *name)
{
    WLAN_CONNECTION_PARAMETERS p;
    DWORD r, start;
    char ip[24];
    memset(&p, 0, sizeof p);
    p.wlanConnectionMode = wlan_connection_mode_profile;
    p.strProfile = name;
    p.dot11BssType = dot11_BSS_type_infrastructure;
    lstrcpynW(wanted, name, 256);
    started = 0;
    ResetEvent(connect_done);
    r = WlanConnect(client, &ifc, &p, 0);
    if (r) return fail("WlanConnect", r);
    if (WaitForSingleObject(connect_done, CONNECT_WAIT_MS) != WAIT_OBJECT_0) {
        printf("The connection did not complete in time.\n");
        return 1;
    }
    if (outcome) {
        printf("The connection failed.\n");
        reason_line((DWORD)outcome);
        return 1;
    }
    printf("Connection completed successfully.\n");
    for (start = GetTickCount(); GetTickCount() - start < ADDRESS_WAIT_MS; Sleep(200))
        if (ipv4_address(ip, sizeof ip)) {
            printf("IPv4 address: %s\n", ip);
            return 0;
        }
    printf("No IPv4 address yet.\n");
    return 0;
}

static int starts_word(const char *s, const char *key, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i)
        if ((s[i] | 32) != key[i]) return 0;                 /* keys are lower case letters */
    return 1;
}

/* "key=value" among the remaining words */
static const WCHAR *argument(int argc, char **argv, const char *key, WCHAR *out, int cap)
{
    int i;
    const size_t n = strlen(key);
    for (i = 0; i < argc; ++i)
        if (starts_word(argv[i], key, n) && argv[i][n] == '=' && argv[i][n + 1]) {
            if (!MultiByteToWideChar(CP_UTF8, 0, argv[i] + n + 1, -1, out, cap)) return 0;
            return out;
        }
    return 0;
}

static int usage(void)
{
    printf("Usage: netsh wlan show interfaces|networks|profiles|profile name=NAME\n"
           "       netsh wlan add profile filename=FILE\n"
           "       netsh wlan delete profile name=NAME\n"
           "       netsh wlan connect name=NAME\n"
           "       netsh wlan disconnect\n"
           "       netsh advfirewall ...\n"
           "       netsh -f SCRIPT\n");
    return 1;
}

/* The WLAN service is only asked for when a wlan command runs: advfirewall works without a radio. */
static int open_wlan(void)
{
    DWORD version = 0, r;
    WLAN_INTERFACE_INFO_LIST *l = 0;
    if (client) return 0;
    r = WlanOpenHandle(2, 0, &version, &client);
    if (r) {
        client = 0;
        printf("The Wireless AutoConfig Service is not running, or there is no wireless interface (error %u).\n", (unsigned)r);
        return 1;
    }
    r = WlanEnumInterfaces(client, 0, &l);
    if (r || !l->dwNumberOfItems) return fail("WlanEnumInterfaces", r);
    ifc = l->InterfaceInfo[0].InterfaceGuid;
    WlanFreeMemory(l);
    scan_done = CreateEventW(0, TRUE, FALSE, 0);
    connect_done = CreateEventW(0, TRUE, FALSE, 0);
    r = WlanRegisterNotification(client, WLAN_NOTIFICATION_SOURCE_ACM, TRUE, on_notify, 0, 0, 0);
    if (r) return fail("WlanRegisterNotification", r);
    return 0;
}

static int command(int argc, char **argv)
{
    WCHAR value[MAX_PATH];
    DWORD r;
    if (argc >= 1 && !lstrcmpiA(argv[0], "advfirewall")) return advfirewall(argc - 1, argv + 1);
    if (argc < 2 || lstrcmpiA(argv[0], "wlan")) return usage();
    if (open_wlan()) return 1;
    if (!lstrcmpiA(argv[1], "show") && argc >= 3) {
        if (!lstrcmpiA(argv[2], "interfaces")) return show_interfaces();
        if (!lstrcmpiA(argv[2], "networks")) return show_networks();
        if (!lstrcmpiA(argv[2], "profiles")) return show_profiles();
        if (!lstrcmpiA(argv[2], "profile") && argument(argc - 3, argv + 3, "name", value, MAX_PATH)) return show_profile(value);
    } else if (!lstrcmpiA(argv[1], "add") && argc >= 3 && !lstrcmpiA(argv[2], "profile") &&
               argument(argc - 3, argv + 3, "filename", value, MAX_PATH)) {
        return add_profile(value);
    } else if (!lstrcmpiA(argv[1], "delete") && argc >= 3 && !lstrcmpiA(argv[2], "profile") &&
               argument(argc - 3, argv + 3, "name", value, MAX_PATH)) {
        r = WlanDeleteProfile(client, &ifc, value, 0);
        if (r) return fail("WlanDeleteProfile", r);
        printf("Profile is deleted from interface Wi-Fi.\n");
        return 0;
    } else if (!lstrcmpiA(argv[1], "connect") && argument(argc - 2, argv + 2, "name", value, MAX_PATH)) {
        return connect_profile(value);
    } else if (!lstrcmpiA(argv[1], "disconnect")) {
        r = WlanDisconnect(client, &ifc, 0);
        if (r) return fail("WlanDisconnect", r);
        printf("Disconnection request was completed successfully.\n");
        return 0;
    }
    return usage();
}

/* Words of a script line; "a b" quoting anywhere inside a word. Modifies the line. */
static int split(char *line, char **words, int cap)
{
    char *in = line, *out;
    int n = 0;
    while (n < cap) {
        int quoted = 0;
        while (*in == ' ' || *in == '\t') ++in;
        if (!*in) break;
        words[n++] = out = in;
        while (*in && (quoted || (*in != ' ' && *in != '\t'))) {
            if (*in == '"') quoted = !quoted; else *out++ = *in;
            ++in;
        }
        if (*in) ++in;
        *out = 0;
    }
    return n;
}

static int script(const char *path)
{
    static char text[16384];
    DWORD got = 0;
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    char *line, *next;
    if (f == INVALID_HANDLE_VALUE) return fail("Opening the script", GetLastError());
    if (!ReadFile(f, text, sizeof text - 1, &got, 0)) got = 0;
    CloseHandle(f);
    text[got] = 0;
    for (line = text; *line; line = next) {
        char *words[MAX_WORDS], *e;
        int n;
        for (e = line; *e && *e != '\r' && *e != '\n'; ++e) { }
        next = *e ? e + 1 : e;
        *e = 0;
        if (!*line || *line == '#') continue;
        printf("netsh> %s\n", line);
        n = split(line, words, MAX_WORDS);
        if (n && command(n, words)) return 1;
    }
    return 0;
}

int main(void)
{
    int argc = 0, rc;
    char **argv = shz_args(&argc);
    if (!argv || argc < 2) return usage();
    if (!strcmp(argv[1], "-f") && argc == 3) rc = script(argv[2]);
    else rc = command(argc - 1, argv + 1);
    if (client) WlanCloseHandle(client, 0);
    return rc;
}
