# Wi-Fi: how programs list networks, connect, and read adapter state

The shell and Settings use `wlanapi.dll` (the Windows WLAN API, a subset) for Wi-Fi and `GetAdaptersAddresses`
(`iphlpapi.dll`) for the network adapter. Neither needs elevation.

```
program -> wlanapi.dll -> port shz.wlan -> shzwlan.exe (shzlaunchd service) -> NtShzWlan -> kernel64/wlan_core.c -> radio
```

Source: `shizukudos/win64/dlls/wlanapi`, `win64/apps/shzwlan`, `win64/apps/netsh`, `win64/services/wlan.ini`,
`kernel64/wlan_core.c`. There is one Wi-Fi interface; networks are open, WPA2-Personal or WPA3-Personal with CCMP.
WEP, TKIP and 802.1X (enterprise) are not supported.

## What has been run

Under QEMU against the simulated radio and the access points of `shizukudos/tests/wlan_ap_sim.py` only, on a
development boot and on an installed volume with an account (`shizukudos/tests/run_k64_wlan.py --service` and
`--installed`). **No real radio and no real access point have been used.** The Intel driver (`nic_iwx.c`) is not
covered by these runs.

## Functions

`WlanOpenHandle`, `WlanCloseHandle`, `WlanEnumInterfaces`, `WlanScan`, `WlanGetAvailableNetworkList`,
`WlanGetProfileList`, `WlanSetProfile`, `WlanGetProfile`, `WlanDeleteProfile`, `WlanSetProfilePosition`, `WlanConnect`,
`WlanDisconnect`, `WlanQueryInterface` (autoconf, interface state, radio state, BSS type, current connection, RSSI,
channel), `WlanSetInterface` (radio state, autoconf), `WlanRegisterNotification`, `WlanReasonCodeToString`,
`WlanAllocateMemory`, `WlanFreeMemory`.

Errors worth handling:

| error | meaning |
| --- | --- |
| `ERROR_SERVICE_NOT_ACTIVE` | no radio, or the service cannot run: hide the Wi-Fi page |
| `ERROR_ACCESS_DENIED` | a sandboxed program, or a low integrity program trying to change something |
| `ERROR_BUSY` | (`WlanScan`) a connection or scan is in progress: wait for its notification |
| `ERROR_BAD_PROFILE` | the XML was refused; `WlanSetProfile` also returns a reason code |

## List networks and connect

The connection result arrives as a notification (source `WLAN_NOTIFICATION_SOURCE_ACM`, code
`wlan_notification_acm_connection_complete`, `wlanReasonCode` 0 = connected). The callback runs on a thread of the DLL.

```c
#include <windows.h>
#include <wlanapi.h>
#include <stdio.h>

static HANDLE done;
static DWORD result;

static VOID WINAPI on_wlan(PWLAN_NOTIFICATION_DATA d, PVOID context)
{
    if (d->NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM &&
        d->NotificationCode == wlan_notification_acm_connection_complete) {
        result = ((WLAN_CONNECTION_NOTIFICATION_DATA *)d->pData)->wlanReasonCode;
        SetEvent(done);
    }
}

static const WCHAR profile[] =
    L"<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">"
    L"<name>home</name><SSIDConfig><SSID><name>home</name></SSID></SSIDConfig>"
    L"<connectionType>ESS</connectionType><connectionMode>auto</connectionMode><MSM><security>"
    L"<authEncryption><authentication>WPA3SAE</authentication><encryption>AES</encryption>"
    L"<useOneX>false</useOneX></authEncryption>"
    L"<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>%ls</keyMaterial></sharedKey>"
    L"</security></MSM></WLANProfile>";

int join(const WCHAR *password)     /* password must be XML-escaped */
{
    HANDLE wlan;
    DWORD version, reason, i;
    WLAN_INTERFACE_INFO_LIST *ifs;
    WLAN_AVAILABLE_NETWORK_LIST *nets;
    WLAN_CONNECTION_PARAMETERS p = { wlan_connection_mode_profile, L"home", 0, 0, dot11_BSS_type_infrastructure, 0 };
    WCHAR xml[1024];
    GUID id;

    if (WlanOpenHandle(2, 0, &version, &wlan)) return 1;                        /* no Wi-Fi here */
    if (WlanEnumInterfaces(wlan, 0, &ifs)) return 1;
    id = ifs->InterfaceInfo[0].InterfaceGuid;
    WlanFreeMemory(ifs);
    done = CreateEventW(0, FALSE, FALSE, 0);
    WlanRegisterNotification(wlan, WLAN_NOTIFICATION_SOURCE_ACM, TRUE, on_wlan, 0, 0, 0);

    WlanScan(wlan, &id, 0, 0, 0);                   /* a Settings page refreshes on acm_scan_complete instead */
    Sleep(2000);
    if (!WlanGetAvailableNetworkList(wlan, &id, 0, 0, &nets)) {
        for (i = 0; i < nets->dwNumberOfItems; ++i)
            printf("%.*s %lu%% auth %d\n", (int)nets->Network[i].dot11Ssid.uSSIDLength,
                   nets->Network[i].dot11Ssid.ucSSID, nets->Network[i].wlanSignalQuality,
                   nets->Network[i].dot11DefaultAuthAlgorithm);     /* 1 open, 7 WPA2, 9 WPA3 */
        WlanFreeMemory(nets);
    }

    swprintf(xml, 1024, profile, password);
    if (!WlanSetProfile(wlan, &id, 0, xml, 0, TRUE, 0, &reason) && !WlanConnect(wlan, &id, &p, 0))
        WaitForSingleObject(done, 60000);
    WlanCloseHandle(wlan, 0);
    return (int)result;                             /* 0 connected; else WlanReasonCodeToString(result) */
}
```

Notes for the user interface:

- For a WPA2 network use `WPA2PSK`; for an open one `open` / `none` without `sharedKey`. A network that offers both
  WPA2 and WPA3 is listed as WPA3; a `WPA3SAE` profile connects to it with WPA3.
- A wrong password ends with a non-zero reason code (`PSK_MISMATCH_SUSPECTED`). Ask again; `WlanSetProfile` with
  overwrite replaces the key.
- `connectionMode` `auto` connects by itself when the network is visible. After `WlanDisconnect` the service stays
  disconnected until something calls `WlanConnect` or switches autoconf off and on.
- A link the access point drops is brought back by the service; you see `acm_disconnected`, then
  `acm_connection_complete`.
- `wlan_intf_opcode_current_connection` fails with `ERROR_INVALID_STATE` while disconnected.
- If the service is restarted, notification registrations are lost: register again when a call starts failing.
- `netsh wlan ...` does the same from a terminal.

## Who may do what

The service takes the caller's identity from the kernel, not from the message.

| caller | list, query, notifications | connect, disconnect, profiles, radio |
| --- | --- | --- |
| signed-in user or system program (medium integrity or higher) | yes | yes |
| low integrity | yes | no |
| sandboxed | no | no |

- Profiles are **machine-wide**. Any signed-in user can connect with, replace or delete a profile another user saved.
- No call returns a saved key, to anyone, administrators included. An update that leaves the key out
  (`<protected>true</protected>`) keeps it only for the same SSID and security.
- The radio itself (`NtShzWlan`, except the read-only `INFO`) is given only to `SHZWLAN.EXE` of the read-only system
  image when shzlaunchd starts it, and to elevated or system tokens. On a development boot without any account every
  unrestricted program still has it, as for other privileged operations there.

## What persists

| system | saved profiles |
| --- | --- |
| installed ShizukuFS system volume, writable | survive a reboot |
| live boot from the image | kept in the service's memory; gone at reboot (and if the service dies) |

On an installed system the service cannot write files itself. It passes its profile record to the kernel, which stores
it as `\SHZ\WLAN\PROFILES` on the system volume with the same atomic record store the accounts use (directory 0700,
file 0600, root). **The keys are not encrypted on disk**: a WPA2 profile holds the derived PSK (which is enough to join
that network), a WPA3 profile holds the passphrase. Programs in ShizukuOS cannot open the file while the store guards it;
anyone who can read the disk from outside ShizukuOS can. The guard is set when the service first reads or writes the
record in a boot; before that only the file permissions protect it.

## Adapter state (wired and wireless)

The network stack has **one** adapter besides loopback, whichever controller carries it: the wired one while its cable is
connected, otherwise the Wi-Fi link. `GetAdaptersAddresses` reports it as `Ethernet`,
`IfType == IF_TYPE_ETHERNET_CSMACD`, also when the traffic goes over Wi-Fi.

```c
ULONG size = 16384;
IP_ADAPTER_ADDRESSES *list = malloc(size), *a;
if (!GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, 0, list, &size))
    for (a = list; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        /* a->OperStatus == IfOperStatusUp: link up. a->FirstUnicastAddress: the addresses.
         * a->FirstGatewayAddress, a->FirstDnsServerAddress, a->PhysicalAddress */
    }
free(list);
```

- No such entry: the machine has no network controller. `NotifyIpInterfaceChange` reports changes.
- Wired or wireless: if `WlanOpenHandle` fails there is no Wi-Fi, so the entry is wired. Otherwise compare
  `PhysicalAddress` with the radio's address, `shz_wlan_info.mac` from `NtShzWlan(SHZ_WLAN_OP_INFO, ...)`
  (`abi/shz_wlan.h`, open to any program; `wlanapi.dll` has no call for it): equal means Wi-Fi carries the traffic,
  different means the cable does.
- The state of the unused controller (for example an unplugged cable while on Wi-Fi) is not reported.
