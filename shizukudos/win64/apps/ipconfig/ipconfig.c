/* SPDX-License-Identifier: GPL-2.0-only
 * ipconfig.exe: the adapters' IPv4 and IPv6 configuration from the IP Helper API (ipconfig, ipconfig /all, ipconfig /renew). */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include "shzargs.h"

static int ieq(const char *a, const char *b)
{
    while (*a && *b && (*a | 32) == (*b | 32)) { ++a; ++b; }
    return !*a && !*b;
}

static void row(const char *name, const char *value)
{
    static const char dots[] = " . . . . . . . . . . . . . . . . .";
    char line[256];
    const size_t n = strlen(name);
    /* pad "   name . . . . : value" to the column Windows uses */
    snprintf(line, sizeof line, "   %s%s : %s\n", name, n < sizeof dots - 1 ? dots + n : "", value);
    printf("%s", line);
}

static IP_ADAPTER_INFO *adapters(void)
{
    ULONG n = 0;
    IP_ADAPTER_INFO *a;
    if (GetAdaptersInfo(0, &n) != ERROR_BUFFER_OVERFLOW) return 0;
    a = malloc(n);
    if (!a || GetAdaptersInfo(a, &n) != ERROR_SUCCESS) return 0;
    return a;
}

static const IP_ADAPTER_ADDRESSES *addresses6(void)
{
    ULONG n = 0;
    IP_ADAPTER_ADDRESSES *a;
    const ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS;
    if (GetAdaptersAddresses(AF_INET6, flags, 0, 0, &n) != ERROR_BUFFER_OVERFLOW) return 0;
    a = malloc(n);
    if (!a || GetAdaptersAddresses(AF_INET6, flags, 0, a, &n) != NO_ERROR) return 0;
    return a;
}

/* numeric text with the %zone of a link-local address */
static const char *sa_text(const SOCKET_ADDRESS *sa, char *out, DWORD cap)
{
    if (getnameinfo(sa->lpSockaddr, sa->iSockaddrLength, out, cap, 0, 0, NI_NUMERICHOST)) out[0] = 0;
    return out;
}

/* The IPv6 addresses of the adapter with interface index `index`, labelled as Windows labels them. */
static void rows6(const IP_ADAPTER_ADDRESSES *list, ULONG index)
{
    const IP_ADAPTER_UNICAST_ADDRESS *u;
    char text[80];
    for (; list && list->IfIndex != index; list = list->Next) ;
    if (!list) return;
    for (u = list->FirstUnicastAddress; u; u = u->Next) {
        const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)u->Address.lpSockaddr;
        const unsigned char *b = (const unsigned char *)&s->sin6_addr;
        if (u->DadState != IpDadStatePreferred && u->DadState != IpDadStateDeprecated) continue;
        row(b[0] == 0xfe && (b[1] & 0xc0) == 0x80 ? "Link-local IPv6 Address" : "IPv6 Address", sa_text(&u->Address, text, sizeof text));
    }
}

int main(void)
{
    int argc = 0, all = 0, renew = 0, i;
    char **argv = shz_args(&argc);
    IP_ADAPTER_INFO *a;
    const IP_ADAPTER_ADDRESSES *a6, *six;
    FIXED_INFO *fi = 0;
    ULONG n = 0;

    for (i = 1; i < argc; ++i) {
        const char *s = argv[i];
        if (*s == '/' || *s == '-') ++s;
        if (ieq(s, "all")) all = 1;
        else if (ieq(s, "renew")) renew = 1;
        else {
            printf("Usage: ipconfig [/all] [/renew]\n");
            return ieq(s, "?") || ieq(s, "help") ? 0 : 1;
        }
    }
    a = adapters();
    if (renew) {
        PIP_INTERFACE_INFO ii;
        ULONG size = 0;
        DWORD e = ERROR_NOT_FOUND;
        if (GetInterfaceInfo(0, &size) == ERROR_INSUFFICIENT_BUFFER && (ii = malloc(size)) != 0 &&
            GetInterfaceInfo(ii, &size) == NO_ERROR && ii->NumAdapters > 0)
            e = IpRenewAddress(&ii->Adapter[0]);
        if (e != NO_ERROR) { printf("ipconfig: could not renew the address (error %u)\n", (unsigned)e); return 1; }
        a = adapters();
    }
    if (GetNetworkParams(0, &n) == ERROR_BUFFER_OVERFLOW && (fi = malloc(n)) != 0 && GetNetworkParams(fi, &n) != ERROR_SUCCESS)
        fi = 0;
    a6 = addresses6();

    printf("\nShizukuOS IP Configuration\n\n");
    if (all && fi) row("Host Name", fi->HostName);
    if (!a) {
        printf("   No network adapter is present (only the loopback interface).\n");
        return 0;
    }
    for (; a; a = a->Next) {
        const IP_ADDR_STRING *ip = &a->IpAddressList;
        const int up = ip->IpAddress.String[0] && strcmp(ip->IpAddress.String, "0.0.0.0");
        char mac[32], text[80];
        for (six = a6; six && six->IfIndex != a->Index; six = six->Next) ;
        const int up6 = six && six->OperStatus == IfOperStatusUp && six->FirstUnicastAddress;
        printf("\nEthernet adapter Ethernet:\n\n");
        if (!up && !up6) row("Media State", "Media disconnected");
        if (all) {
            row("Description", a->Description);
            snprintf(mac, sizeof mac, "%02X-%02X-%02X-%02X-%02X-%02X", a->Address[0], a->Address[1], a->Address[2], a->Address[3],
                     a->Address[4], a->Address[5]);
            row("Physical Address", mac);
            row("DHCP Enabled", a->DhcpEnabled ? "Yes" : "No");
        }
        if (!up && !up6) continue;
        if (up6) rows6(a6, a->Index);
        if (up)
            for (; ip; ip = ip->Next) {
                row("IPv4 Address", ip->IpAddress.String);
                row("Subnet Mask", ip->IpMask.String);
            }
        if (up6 && six->FirstGatewayAddress) row("Default Gateway", sa_text(&six->FirstGatewayAddress->Address, text, sizeof text));
        if (strcmp(a->GatewayList.IpAddress.String, "0.0.0.0")) row("Default Gateway", a->GatewayList.IpAddress.String);
        else if (!up6 || !six->FirstGatewayAddress) row("Default Gateway", "");
        if (all) {
            const IP_ADDR_STRING *d;
            if (a->DhcpEnabled) row("DHCP Server", a->DhcpServer.IpAddress.String);
            if (fi)
                for (d = &fi->DnsServerList; d && d->IpAddress.String[0]; d = d->Next) row("DNS Servers", d->IpAddress.String);
            if (six) {
                const IP_ADAPTER_DNS_SERVER_ADDRESS *d6;
                for (d6 = six->FirstDnsServerAddress; d6; d6 = d6->Next) row("DNS Servers", sa_text(&d6->Address, text, sizeof text));
            }
        }
    }
    printf("\n");
    return 0;
}
