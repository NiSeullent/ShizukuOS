/* SPDX-License-Identifier: GPL-2.0-only
 * netsh advfirewall, the part of Windows' context that ShizukuOS has (docs/FIREWALL.md), on NtShzFirewall:
 *   netsh advfirewall show allprofiles [state]
 *   netsh advfirewall set allprofiles state on|off
 *   netsh advfirewall firewall add rule name=N dir=in action=allow|block [protocol=any|TCP|UDP|icmpv4[:8,any]|icmpv6[:128,any]]
 *                                       [localport=any|P[,P|A-B]...] [program=PATH] [enable=yes|no]
 *   netsh advfirewall firewall delete rule name=N|all
 *   netsh advfirewall firewall show rule name=N|all
 * There is one setting for the three profiles. An argument that is not listed here is refused, never ignored: a dropped
 * "remoteip=" or "dir=out" would leave a wider rule than the one asked for. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>
#include "shzcrt.h"
#include "../../../abi/shz_fw.h"

long NtShzFirewall(ULONG op, void *buffer, ULONG length, ULONG *returned);

#define ST_ACCESS_DENIED 0xC0000022u
#define ST_NAME_NOT_FOUND 0xC0000034u
#define ST_NO_RESOURCES 0xC000009Au
#define ST_IO_DEVICE_ERROR 0xC0000185u
#define ST_INVALID_PARAMETER 0xC000000Du

static int failed(long st)
{
    if ((unsigned)st == ST_ACCESS_DENIED) printf("The requested operation requires elevation (Run as administrator).\n");
    else if ((unsigned)st == ST_NO_RESOURCES) printf("No more rules can be added (at most %u).\n", SHZ_FW_MAX_RULES);
    else if ((unsigned)st == ST_IO_DEVICE_ERROR) printf("The settings could not be saved; nothing was changed.\n");
    else if ((unsigned)st == ST_INVALID_PARAMETER) printf("The parameter is incorrect.\n");
    else printf("The firewall request failed (status 0x%08x).\n", (unsigned)st);
    return 1;
}

static int ok(void) { printf("Ok.\n"); return 0; }

static int usage(void)
{
    printf("Usage: netsh advfirewall show allprofiles [state]\n"
           "       netsh advfirewall set allprofiles state on|off\n"
           "       netsh advfirewall firewall add rule name=NAME dir=in action=allow|block\n"
           "             [protocol=TCP|UDP|icmpv4|icmpv6|any] [localport=PORTS] [program=PATH] [enable=yes|no]\n"
           "       netsh advfirewall firewall delete rule name=NAME|all\n"
           "       netsh advfirewall firewall show rule name=NAME|all\n");
    return 1;
}

/* The value of "key=value" (key in lower case), NULL when `word` is another key. */
static const char *value_of(const char *word, const char *key)
{
    for (; *key; ++key, ++word)
        if (((*word >= 'A' && *word <= 'Z') ? *word + 32 : *word) != *key) return 0;
    return *word == '=' ? word + 1 : 0;
}

static int number(const char **s, unsigned *out)
{
    unsigned v = 0, n = 0;
    while (**s >= '0' && **s <= '9' && n < 6) { v = v * 10 + (unsigned)(**s - '0'); ++*s; ++n; }
    *out = v;
    return n && v >= 1 && v <= 65535;
}

static int parse_ports(const char *s, shz_fw_rule *r)
{
    if (!lstrcmpiA(s, "any")) return 1;
    for (;;) {
        unsigned first, last;
        if (r->nports == SHZ_FW_PORT_RANGES || !number(&s, &first)) return 0;
        last = first;
        if (*s == '-') { ++s; if (!number(&s, &last) || last < first) return 0; }
        r->ports[r->nports].first = (uint16_t)first;
        r->ports[r->nports].last = (uint16_t)last;
        ++r->nports;
        if (!*s) return 1;
        if (*s++ != ',') return 0;
    }
}

static int parse_protocol(const char *s, shz_fw_rule *r)
{
    if (!lstrcmpiA(s, "any")) r->protocol = SHZ_FW_PROTO_ANY;
    else if (!lstrcmpiA(s, "tcp")) r->protocol = SHZ_FW_PROTO_TCP;
    else if (!lstrcmpiA(s, "udp")) r->protocol = SHZ_FW_PROTO_UDP;
    else if (!lstrcmpiA(s, "icmpv4") || !lstrcmpiA(s, "icmpv4:8,any")) r->protocol = SHZ_FW_PROTO_ICMPV4;
    else if (!lstrcmpiA(s, "icmpv6") || !lstrcmpiA(s, "icmpv6:128,any")) r->protocol = SHZ_FW_PROTO_ICMPV6;
    else return 0;
    return 1;
}

/* A full path, as the kernel compares it with the program that owns a socket. */
static int parse_program(const char *s, shz_fw_rule *r)
{
    WCHAR in[SHZ_FW_PROGRAM_MAX], full[SHZ_FW_PROGRAM_MAX];
    DWORD n;
    if (!lstrcmpiA(s, "any")) return 1;
    if (!*s || !MultiByteToWideChar(CP_UTF8, 0, s, -1, in, SHZ_FW_PROGRAM_MAX)) return 0;
    n = GetFullPathNameW(in, SHZ_FW_PROGRAM_MAX, full, 0);
    if (!n || n >= SHZ_FW_PROGRAM_MAX) return 0;
    return WideCharToMultiByte(CP_UTF8, 0, full, -1, r->program, SHZ_FW_PROGRAM_MAX, 0, 0) != 0;
}

static int add_rule(int argc, char **argv)
{
    shz_fw_rule r;
    int i, have_name = 0, have_dir = 0;
    long st;
    memset(&r, 0, sizeof r);
    r.size = sizeof r;
    r.enabled = 1;
    for (i = 0; i < argc; ++i) {
        const char *v;
        if ((v = value_of(argv[i], "name")) && !have_name) {
            if (!*v || strlen(v) >= SHZ_FW_NAME_MAX || !lstrcmpiA(v, "all")) {
                printf("A rule name is 1 to %u bytes and not \"all\".\n", SHZ_FW_NAME_MAX - 1);
                return 1;
            }
            memcpy(r.name, v, strlen(v));
            have_name = 1;
        } else if ((v = value_of(argv[i], "dir"))) {
            if (lstrcmpiA(v, "in")) {
                printf("Only inbound rules exist (dir=in): outbound traffic is always allowed.\n");
                return 1;
            }
            have_dir = 1;
        } else if ((v = value_of(argv[i], "action")) && !r.action) {
            if (!lstrcmpiA(v, "allow")) r.action = SHZ_FW_ALLOW;
            else if (!lstrcmpiA(v, "block")) r.action = SHZ_FW_BLOCK;
            else return usage();
        } else if ((v = value_of(argv[i], "protocol"))) {
            if (!parse_protocol(v, &r)) { printf("Unsupported protocol: %s\n", v); return 1; }
        } else if ((v = value_of(argv[i], "localport")) && !r.nports) {
            if (!parse_ports(v, &r)) { printf("Invalid local port list: %s\n", v); return 1; }
        } else if ((v = value_of(argv[i], "program")) && !r.program[0]) {
            if (!parse_program(v, &r)) { printf("Invalid program path: %s\n", v); return 1; }
        } else if ((v = value_of(argv[i], "enable"))) {
            if (!lstrcmpiA(v, "yes")) r.enabled = 1;
            else if (!lstrcmpiA(v, "no")) r.enabled = 0;
            else return usage();
        } else if ((v = value_of(argv[i], "profile")) && !lstrcmpiA(v, "any")) {
            /* every rule applies to all profiles */
        } else {
            printf("Unsupported or repeated argument: %s\n", argv[i]);
            return 1;
        }
    }
    if (!have_name || !have_dir || !r.action) return usage();
    if (r.nports && r.protocol != SHZ_FW_PROTO_TCP && r.protocol != SHZ_FW_PROTO_UDP) {
        printf("localport needs protocol=TCP or protocol=UDP.\n");
        return 1;
    }
    st = NtShzFirewall(SHZ_FW_OP_ADD_RULE, &r, sizeof r, 0);
    return st ? failed(st) : ok();
}

static shz_fw_rule rules[SHZ_FW_MAX_RULES];

static long list_rules(unsigned *count)
{
    ULONG got = 0;
    const long st = NtShzFirewall(SHZ_FW_OP_LIST, rules, sizeof rules, &got);
    *count = st ? 0 : got / (ULONG)sizeof rules[0];
    return st;
}

static long delete_name(const char *name, ULONG *removed)
{
    char n[SHZ_FW_NAME_MAX];
    memset(n, 0, sizeof n);
    memcpy(n, name, strlen(name));
    return NtShzFirewall(SHZ_FW_OP_DELETE_RULE, n, sizeof n, removed);
}

static int no_match(void)
{
    printf("No rules match the specified criteria.\n");
    return 1;
}

static int delete_rule(const char *name)
{
    ULONG removed = 0, total = 0;
    long st;
    if (!lstrcmpiA(name, "all")) {
        unsigned count;
        for (;;) {
            if ((st = list_rules(&count))) return failed(st);
            if (!count) break;
            if ((st = delete_name(rules[0].name, &removed))) return failed(st);
            total += removed;
        }
    } else {
        if (strlen(name) >= SHZ_FW_NAME_MAX) return no_match();
        st = delete_name(name, &total);
        if ((unsigned)st == ST_NAME_NOT_FOUND) return no_match();
        if (st) return failed(st);
    }
    if (!total) return no_match();
    printf("Deleted %u rule(s).\n", (unsigned)total);
    return ok();
}

static void row(const char *key, const char *value)      /* Windows' columns; the CRT's printf has no %-38s */
{
    size_t n;
    printf("%s", key);
    for (n = strlen(key); n < 38; ++n) printf(" ");
    printf("%s\n", value);
}

static void show_one(const shz_fw_rule *r)
{
    char ports[SHZ_FW_PORT_RANGES * 12 + 4];
    unsigned i, n = 0;
    row("Rule Name:", r->name);
    printf("----------------------------------------------------------------------\n");
    row("Enabled:", r->enabled ? "Yes" : "No");
    row("Direction:", "In");
    row("Profiles:", "Domain,Private,Public");
    row("LocalIP:", "Any");
    row("RemoteIP:", "Any");
    row("Protocol:", r->protocol == SHZ_FW_PROTO_TCP ? "TCP" : r->protocol == SHZ_FW_PROTO_UDP ? "UDP" :
        r->protocol == SHZ_FW_PROTO_ICMPV4 ? "ICMPv4" : r->protocol == SHZ_FW_PROTO_ICMPV6 ? "ICMPv6" : "Any");
    for (i = 0; i < r->nports && i < SHZ_FW_PORT_RANGES; ++i) {
        if (r->ports[i].first == r->ports[i].last)
            n += (unsigned)snprintf(ports + n, sizeof ports - n, "%s%u", i ? "," : "", r->ports[i].first);
        else
            n += (unsigned)snprintf(ports + n, sizeof ports - n, "%s%u-%u", i ? "," : "", r->ports[i].first, r->ports[i].last);
    }
    row("LocalPort:", r->nports ? ports : "Any");
    row("RemotePort:", "Any");
    if (r->program[0]) row("Program:", r->program);
    row("Action:", r->action == SHZ_FW_BLOCK ? "Block" : "Allow");
    printf("\n");
}

static int show_rules(const char *name)
{
    unsigned count, i, shown = 0;
    const long st = list_rules(&count);
    if (st) return failed(st);
    for (i = 0; i < count; ++i)
        if (!lstrcmpiA(name, "all") || !lstrcmpiA(name, rules[i].name)) {
            show_one(&rules[i]);
            ++shown;
        }
    return shown ? ok() : no_match();
}

static int get_state(shz_fw_state *s)
{
    const long st = NtShzFirewall(SHZ_FW_OP_STATE, s, sizeof *s, 0);
    return st ? failed(st) : 0;
}

static int show_profiles(void)
{
    static const char *const names[] = {"Domain", "Private", "Public"};
    shz_fw_state s;
    unsigned i;
    if (get_state(&s)) return 1;
    for (i = 0; i < 3; ++i) {
        printf("\n%s Profile Settings:\n----------------------------------------------------------------------\n", names[i]);
        row("State", s.enabled ? "ON" : "OFF");
    }
    printf("\nOne setting applies to all three profiles. Inbound: blocked unless a rule allows it. Outbound: allowed.\n");
    if (s.boot_disabled) printf("Turned off for this boot by the kernel flag shz.nofirewall.\n");
    if (!s.persistent) printf("No installed volume: changes last until the computer restarts.\n");
    return ok();
}

static int set_state(const char *value)
{
    uint32_t on;
    long st;
    if (!lstrcmpiA(value, "on")) on = 1;
    else if (!lstrcmpiA(value, "off")) on = 0;
    else return usage();
    st = NtShzFirewall(SHZ_FW_OP_SET_STATE, &on, sizeof on, 0);
    return st ? failed(st) : ok();
}

/* argv[0] is the word after "advfirewall". */
int advfirewall(int argc, char **argv)
{
    const int profiles = argc >= 2 && (!lstrcmpiA(argv[1], "allprofiles") || !lstrcmpiA(argv[1], "currentprofile"));
    if (argc >= 2 && profiles && !lstrcmpiA(argv[0], "show") && (argc == 2 || (argc == 3 && !lstrcmpiA(argv[2], "state"))))
        return show_profiles();
    if (argc == 4 && profiles && !lstrcmpiA(argv[0], "set") && !lstrcmpiA(argv[2], "state"))
        return set_state(argv[3]);
    if (argc >= 4 && !lstrcmpiA(argv[0], "firewall") && !lstrcmpiA(argv[2], "rule")) {
        const char *name = value_of(argv[3], "name");
        if (!lstrcmpiA(argv[1], "add")) return add_rule(argc - 3, argv + 3);
        if (argc == 4 && name && *name && !lstrcmpiA(argv[1], "delete")) return delete_rule(name);
        if (argc == 4 && name && *name && !lstrcmpiA(argv[1], "show")) return show_rules(name);
    }
    return usage();
}
