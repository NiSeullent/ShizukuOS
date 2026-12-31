/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of the WLAN service as a program sees it: wlanapi.dll -> port shz.wlan -> shzwlan.exe -> NtShzWlan, against
 * the TEST radio and the host access points (boot flag shz.wlansim, shizukudos/tests/wlan_ap_sim.py; runner:
 * shizukudos/tests/run_k64_wlan.py --service). Uses only the simulator's networks.
 *
 *   T_WLANSVC.EXE run       WPA2, WPA3, transition and open networks: wrong password, DHCP, ping, deauth and reconnect
 *   T_WLANSVC.EXE save      store auto-connect profiles (first boot of the persistence check)
 *   T_WLANSVC.EXE restore   the stored profile must connect by itself (second boot)
 * "installed" as a second word: accounts exist, so this program must be refused the radio itself.
 * Without an argument (the self-test suite) it prints SKIP and succeeds. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <wlanapi.h>
#include <string.h>
#include "shzcrt.h"
#include "shzargs.h"
#include "../../abi/shz_wlan.h"

long NtShzWlan(ULONG op, void *buffer, ULONG length, ULONG *returned);

static int g_bad;
#define CHECK(cond, ...) do { if (cond) { printf("PASS: " __VA_ARGS__); printf("\n"); } \
                              else { printf("FAIL: " __VA_ARGS__); printf("\n"); ++g_bad; } } while (0)

static HANDLE client;
static GUID ifc;
static HANDLE completed, dropped;               /* auto reset: a connection attempt ended / an established link went */
static volatile LONG complete_reason = -1, completions;

static VOID WINAPI on_notify(PWLAN_NOTIFICATION_DATA d, PVOID context)
{
    const WLAN_CONNECTION_NOTIFICATION_DATA *c = d->pData;
    (void)context;
    if (d->NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM) return;
    if (d->NotificationCode == wlan_notification_acm_connection_complete && c && d->dwDataSize >= sizeof *c) {
        complete_reason = (LONG)c->wlanReasonCode;
        InterlockedIncrement(&completions);
        SetEvent(completed);
    } else if (d->NotificationCode == wlan_notification_acm_disconnected && c && d->dwDataSize >= sizeof *c &&
               c->wlanReasonCode) {
        SetEvent(dropped);
    }
}

static void wide(const char *s, WCHAR *w, int cap) { if (!MultiByteToWideChar(CP_UTF8, 0, s, -1, w, cap)) w[0] = 0; }

static DWORD set_profile(const char *ssid, const char *auth, const char *key, int autoconnect)
{
    static char xml[2048];
    static WCHAR w[2048];
    DWORD reason = 0;
    char keypart[256] = "";
    if (key)
        snprintf(keypart, sizeof keypart, "<sharedKey><keyType>passPhrase</keyType><protected>false</protected>"
                                          "<keyMaterial>%s</keyMaterial></sharedKey>", key);
    snprintf(xml, sizeof xml,
             "<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">"
             "<name>%s</name><SSIDConfig><SSID><name>%s</name></SSID></SSIDConfig><connectionType>ESS</connectionType>"
             "<connectionMode>%s</connectionMode><MSM><security><authEncryption><authentication>%s</authentication>"
             "<encryption>%s</encryption><useOneX>false</useOneX></authEncryption>%s</security></MSM></WLANProfile>",
             ssid, ssid, autoconnect ? "auto" : "manual", auth, key ? "AES" : "none", keypart);
    wide(xml, w, 2048);
    return WlanSetProfile(client, &ifc, 0, w, 0, TRUE, 0, &reason);
}

/* The reason code of the attempt (0 = connected), 0xffffffff when it did not end. */
static DWORD connect_to(const char *profile)
{
    static WCHAR name[64];
    WLAN_CONNECTION_PARAMETERS p;
    wide(profile, name, 64);
    memset(&p, 0, sizeof p);
    p.wlanConnectionMode = wlan_connection_mode_profile;
    p.strProfile = name;
    p.dot11BssType = dot11_BSS_type_infrastructure;
    ResetEvent(completed);
    ResetEvent(dropped);
    if (WlanConnect(client, &ifc, &p, 0)) return 0xffffffffu;
    if (WaitForSingleObject(completed, 60000) != WAIT_OBJECT_0) return 0xffffffffu;
    return (DWORD)complete_reason;
}

/* The DHCP address of an adapter that is up, in host byte order; 0 = none within `ms`. */
static unsigned wait_address(unsigned ms)
{
    const ULONGLONG end = GetTickCount64() + ms;
    do {
        static unsigned char buf[16384];
        ULONG size = sizeof buf;
        IP_ADAPTER_ADDRESSES *a = (IP_ADAPTER_ADDRESSES *)buf;
        if (!GetAdaptersAddresses(AF_INET, 0, 0, a, &size))
            for (; a; a = a->Next) {
                const IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress;
                unsigned ip;
                if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->OperStatus != IfOperStatusUp || !u) continue;
                ip = ntohl(((const struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr.s_addr);
                if (ip >> 8 == (192u << 16 | 168u << 8 | 77u)) return ip;
            }
        Sleep(200);
    } while (GetTickCount64() < end);
    return 0;
}

static int ping_gateway(void)
{
    HANDLE icmp = IcmpCreateFile();
    static unsigned char reply[sizeof(ICMP_ECHO_REPLY) + 64];
    char data[16] = "shizuku-wlansvc";
    int i, ok = 0;
    if (icmp == INVALID_HANDLE_VALUE) return 0;
    for (i = 0; i < 5 && !ok; ++i)
        ok = IcmpSendEcho(icmp, inet_addr("192.168.77.1"), data, sizeof data, 0, reply, sizeof reply, 3000) == 1 &&
             ((ICMP_ECHO_REPLY *)reply)->Status == 0;
    IcmpCloseHandle(icmp);
    return ok;
}

static void online(const char *what)
{
    const unsigned ip = wait_address(30000);
    CHECK(ip != 0, "%s: DHCP address %u.%u.%u.%u", what, ip >> 24, ip >> 16 & 255, ip >> 8 & 255, ip & 255);
    CHECK(ping_gateway(), "%s: ping 192.168.77.1", what);
}

static int auth_of_connection(void)
{
    WLAN_CONNECTION_ATTRIBUTES *a = 0;
    DWORD size = 0;
    int auth;
    if (WlanQueryInterface(client, &ifc, wlan_intf_opcode_current_connection, 0, &size, (PVOID *)&a, 0)) return -1;
    auth = (int)a->wlanSecurityAttributes.dot11AuthAlgorithm;
    WlanFreeMemory(a);
    return auth;
}

static void disconnect(void)
{
    const ULONGLONG end = GetTickCount64() + 10000;
    CHECK(WlanDisconnect(client, &ifc, 0) == 0, "disconnect");
    while (wait_address(0) && GetTickCount64() < end) Sleep(100);
    CHECK(!wait_address(0), "no address after disconnecting");
}

static void networks(void)
{
    static const struct { const char *ssid; int auth; } want[] = {
        { "shz-open", 1 }, { "shz-wpa2", 7 }, { "shz-wpa3", 9 }, { "shz-mixed", 9 } };
    WLAN_AVAILABLE_NETWORK_LIST *l = 0;
    unsigned found = 0, i, j, tries;
    for (tries = 0; tries < 10 && found != 15; ++tries) {
        WlanScan(client, &ifc, 0, 0, 0);
        Sleep(1500);
        if (WlanGetAvailableNetworkList(client, &ifc, 0, 0, &l)) continue;
        for (i = 0; i < l->dwNumberOfItems; ++i)
            for (j = 0; j < 4; ++j) {
                const DOT11_SSID *s = &l->Network[i].dot11Ssid;
                if (s->uSSIDLength == strlen(want[j].ssid) && !memcmp(s->ucSSID, want[j].ssid, s->uSSIDLength) &&
                    (int)l->Network[i].dot11DefaultAuthAlgorithm == want[j].auth)
                    found |= 1u << j;
            }
        WlanFreeMemory(l);
    }
    CHECK(found == 15, "scan lists open, WPA2, WPA3 and transition networks with their security (%x)", found);
}

/* 1: the WlanGetProfile text of `name` carries no key. */
static int profile_hides_key(const char *name, const char *key)
{
    static WCHAR wname[64];
    static char text[4096];
    LPWSTR xml = 0;
    wide(name, wname, 64);
    if (WlanGetProfile(client, &ifc, wname, 0, &xml, 0, 0)) return 0;
    if (!WideCharToMultiByte(CP_UTF8, 0, xml, -1, text, sizeof text, 0, 0)) text[0] = 0;
    WlanFreeMemory(xml);
    return text[0] && !strstr(text, key) && strstr(text, "<protected>true</protected>");
}

static void secured(const char *ssid, const char *auth, const char *password, int want_auth)
{
    DWORD reason;
    CHECK(set_profile(ssid, auth, "not-the-password", 0) == 0, "%s: profile with a wrong password accepted", ssid);
    reason = connect_to(ssid);
    CHECK(reason != 0 && reason != 0xffffffffu, "%s: wrong password rejected (reason %x)", ssid, (unsigned)reason);
    CHECK(!wait_address(1500), "%s: no address with the wrong password", ssid);
    CHECK(set_profile(ssid, auth, password, 0) == 0, "%s: profile with the right password", ssid);
    reason = connect_to(ssid);
    CHECK(reason == 0, "%s: connected (reason %x)", ssid, (unsigned)reason);
    CHECK(auth_of_connection() == want_auth, "%s: authentication %d", ssid, want_auth);
    online(ssid);
    CHECK(profile_hides_key(ssid, password), "%s: WlanGetProfile returns no key", ssid);
}

static void send_command(const char *text)
{
    struct sockaddr_in to;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(7777);
    to.sin_addr.s_addr = inet_addr("192.168.77.1");
    sendto(s, text, (int)strlen(text), 0, (struct sockaddr *)&to, sizeof to);
    closesocket(s);
}

/* The access point throws the station out; the service must bring the link back by itself. */
static void deauth_reconnect(const char *ssid)
{
    LONG before;
    ULONGLONG end;
    ResetEvent(dropped);
    before = completions;
    send_command("deauth");
    CHECK(WaitForSingleObject(dropped, 20000) == WAIT_OBJECT_0, "%s: deauthentication noticed", ssid);
    end = GetTickCount64() + 60000;
    while ((completions == before || complete_reason) && GetTickCount64() < end) Sleep(100);
    CHECK(completions != before && complete_reason == 0, "%s: reconnected by itself", ssid);
    online("after reconnect");
}

/* The radio itself is not for programs: busy (the service has it) on a development boot, refused once accounts exist. */
static void radio_is_guarded(int installed)
{
    ULONG ret = 0;
    const long st = NtShzWlan(SHZ_WLAN_OP_OPEN, 0, 0, &ret);
    CHECK(st == (installed ? (long)0xC0000022 : (long)0x80000011), "this program cannot take the radio (status %x)",
          (unsigned)st);
}

/* A lowered process may look but not change anything. Last: there is no way back. */
static void low_integrity(void)
{
    static BYTE sid[16];
    TOKEN_MANDATORY_LABEL label;
    HANDLE token;
    SID_IDENTIFIER_AUTHORITY mandatory = { { 0, 0, 0, 0, 0, 16 } };
    WLAN_PROFILE_INFO_LIST *l = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &token) || !InitializeSid(sid, &mandatory, 1)) {
        CHECK(0, "low integrity: cannot open the token");
        return;
    }
    *GetSidSubAuthority(sid, 0) = SECURITY_MANDATORY_LOW_RID;
    label.Label.Sid = sid;
    label.Label.Attributes = SE_GROUP_INTEGRITY;
    if (!SetTokenInformation(token, TokenIntegrityLevel, &label, sizeof label + GetLengthSid(sid))) {
        CHECK(0, "low integrity: cannot lower the token (error %u)", (unsigned)GetLastError());
        return;
    }
    CHECK(WlanGetProfileList(client, &ifc, 0, &l) == 0, "low integrity: may list profiles");
    CHECK(WlanDisconnect(client, &ifc, 0) == ERROR_ACCESS_DENIED, "low integrity: may not disconnect");
    CHECK(set_profile("shz-open", "open", 0, 0) == ERROR_ACCESS_DENIED, "low integrity: may not add a profile");
}

static void netsh(const char *args)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char cmd[160];
    DWORD code = 1;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    snprintf(cmd, sizeof cmd, "netsh.exe %s", args);
    if (CreateProcessA("C:\\SHZ\\SYS64\\NETSH.EXE", cmd, 0, 0, TRUE, 0, 0, 0, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 90000);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CHECK(code == 0, "netsh %s", args);
}

/* The kernel's record of the saved profiles is not a file a program may read. */
static void store_is_closed(void)
{
    WCHAR path[] = L"D:\\SHZ\\WLAN\\PROFILES", l;
    int readable = 0, volume = 0;
    for (l = 'D'; l <= 'Z'; ++l) {
        WCHAR setup[] = L"D:\\SHZ\\SETUP";
        HANDLE f;
        path[0] = setup[0] = l;
        if (GetFileAttributesW(setup) == INVALID_FILE_ATTRIBUTES) continue;
        volume = 1;
        f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
        if (f != INVALID_HANDLE_VALUE) { ++readable; CloseHandle(f); }
        else printf("opening %c:\\SHZ\\WLAN\\PROFILES: error %u\n", (char)l, (unsigned)GetLastError());
    }
    CHECK(volume && !readable, "the saved profiles cannot be opened by a program");
}

int main(void)
{
    int argc = 0, installed, i;
    char **argv = shz_args(&argc);
    DWORD version = 0, r = 0;
    WLAN_INTERFACE_INFO_LIST *list = 0;
    WSADATA wsa;
    const char *mode = argc > 1 ? argv[1] : "";

    installed = argc > 2 && !strcmp(argv[2], "installed");
    if (!*mode) {
        printf("SKIP: WLAN service check (run it with an argument, see run_k64_wlan.py --service)\n");
        return 0;
    }
    WSAStartup(MAKEWORD(2, 2), &wsa);
    completed = CreateEventW(0, FALSE, FALSE, 0);
    dropped = CreateEventW(0, FALSE, FALSE, 0);
    for (i = 0; i < 60; ++i) {                                          /* the service may still be starting */
        r = WlanOpenHandle(2, 0, &version, &client);
        if (!r) break;
        Sleep(500);
    }
    CHECK(r == 0, "WlanOpenHandle (error %u)", (unsigned)r);
    if (r) goto out;
    r = WlanEnumInterfaces(client, 0, &list);
    CHECK(r == 0 && list->dwNumberOfItems == 1, "one interface");
    if (r) goto out;
    ifc = list->InterfaceInfo[0].InterfaceGuid;
    WlanFreeMemory(list);
    CHECK(WlanRegisterNotification(client, WLAN_NOTIFICATION_SOURCE_ACM, TRUE, on_notify, 0, 0, 0) == 0, "notifications");

    if (!strcmp(mode, "run")) {
        radio_is_guarded(installed);
        networks();
        secured("shz-wpa2", "WPA2PSK", "shizuku-wpa2-pass", 7);
        netsh("wlan show interfaces");
        disconnect();
        secured("shz-wpa3", "WPA3SAE", "shizuku-wpa3-pass", 9);
        deauth_reconnect("shz-wpa3");
        disconnect();
        secured("shz-mixed", "WPA3SAE", "shizuku-mixed-pass", 9);
        disconnect();
        CHECK(set_profile("shz-open", "open", 0, 0) == 0, "open profile");
        CHECK(connect_to("shz-open") == 0, "shz-open: connected");
        online("shz-open");
        deauth_reconnect("shz-open");
        netsh("wlan show networks");
        netsh("wlan show profiles");
        netsh("wlan disconnect");
        netsh("wlan connect name=shz-wpa2");
        CHECK(ping_gateway(), "ping after netsh connect");
        low_integrity();
    } else if (!strcmp(mode, "save")) {
        radio_is_guarded(installed);
        CHECK(set_profile("shz-wpa2", "WPA2PSK", "shizuku-wpa2-pass", 0) == 0, "manual WPA2 profile saved");
        CHECK(set_profile("shz-wpa3", "WPA3SAE", "shizuku-wpa3-pass", 1) == 0, "auto-connect profile saved");
        CHECK(WaitForSingleObject(completed, 60000) == WAIT_OBJECT_0 && !complete_reason, "it connected by itself");
        online("shz-wpa3");
        store_is_closed();
    } else if (!strcmp(mode, "restore")) {
        WLAN_PROFILE_INFO_LIST *l = 0;
        CHECK(WlanGetProfileList(client, &ifc, 0, &l) == 0 && l->dwNumberOfItems == 2, "both saved profiles are there");
        online("saved profile, no connect request");
        CHECK(auth_of_connection() == 9, "connected with WPA3");
        CHECK(profile_hides_key("shz-wpa3", "shizuku-wpa3-pass"), "WlanGetProfile returns no key");
        CHECK(connect_to("shz-wpa2") == 0, "the saved WPA2 key still connects");
        online("saved WPA2 profile");
        store_is_closed();
    } else {
        CHECK(0, "unknown mode %s", mode);
    }
out:
    printf("T_WLANSVC %s (%d failure(s))\n", g_bad ? "FAIL" : "PASS", g_bad);
    return g_bad ? 1 : 0;
}
