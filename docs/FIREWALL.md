# Host firewall

Kernel64 filters inbound traffic (`shizukudos/kernel64/net_fw.c`, IPv4 and IPv6). It follows the Windows default profile.

## Defaults

| Traffic | Default |
| --- | --- |
| Outbound | Allowed. There are no outbound rules. |
| TCP on a connection the computer opened or accepted | Allowed |
| UDP from an address **and port** that the socket has sent to | Allowed |
| Unicast UDP within 3 s of the socket sending to a broadcast or multicast address | Allowed, from anyone |
| DHCP, IPv6 neighbor discovery / router advertisements / MLD | Allowed |
| ICMP / ICMPv6 errors (unreachable, packet too big, ...) about our own traffic | Allowed |
| Loopback (127.0.0.0/8, ::1, our own addresses) | Never filtered |
| Other TCP (a new connection, a stray segment) | Dropped silently: no SYN-ACK, no reset |
| Other UDP | Dropped silently: no port unreachable |
| **Inbound ping** (ICMPv4 and ICMPv6 echo request) | **Ignored**, as Windows does by default. A rule allows it. |

The firewall is on by default. There is one on/off switch and one rule list; netsh shows it under the Domain, Private and
Public headings, which all have the same value.

## Commands

```
netsh advfirewall show allprofiles state
netsh advfirewall set allprofiles state on|off
netsh advfirewall firewall add rule name=NAME dir=in action=allow|block
      [protocol=any|TCP|UDP|icmpv4[:8,any]|icmpv6[:128,any]] [localport=any|80,8000-8010]
      [program=C:\path\app.exe] [enable=yes|no]
netsh advfirewall firewall delete rule name=NAME|all
netsh advfirewall firewall show rule name=NAME|all
```

To answer ping:

```
netsh advfirewall firewall add rule name=ping dir=in action=allow protocol=icmpv4:8,any
netsh advfirewall firewall add rule name=ping dir=in action=allow protocol=icmpv6:128,any
```

- Any block rule that matches wins over every allow rule. A block rule does not cut replies to our own traffic.
- `localport` needs `protocol=TCP` or `UDP`; up to 8 ports or ranges. At most 64 rules.
- A rule without `protocol`, `localport` and `program` matches everything inbound, ping included.
- `program=` matches the executable that created, bound or listened on the receiving socket, by full path (ASCII case
  ignored). A program rule never matches ping or a port nothing is using.
- Arguments netsh does not implement (`remoteip=`, `dir=out`, ...) are refused, not ignored.

Changing anything needs an elevated administrator or system token; on a development boot without accounts any ordinary
program may. Reading is open to every unsandboxed program. Sandboxed programs cannot call the firewall at all.

On an installed volume the state and rules are saved in `SHZ\FIREWALL\rules` (written by the kernel before a change takes
effect; no program can open the directory) and checked field by field when read. A record that fails the check is ignored:
the firewall is **on with no rules**, and the serial log says so. Without an installed volume, changes last until restart.

The boot flag `shz.nofirewall` turns filtering off for that boot without changing the saved settings
(`set allprofiles state on` turns it back on). `tests/run_k64_net.py` uses it for the lossy boot, which checks raw
stack replies (resets, port unreachable, echo) to injected probes; `tests/run_k64_wlan.py` for its simulated access
point's pings.

## API for the Settings app

`NtShzFirewall(op, buffer, length, returned)`, syscall `0x97`, exported by ntdll. Structures and constants are in
`shizukudos/abi/shz_fw.h`; `shizukudos/win64/apps/netsh/advfirewall.c` is a complete user of it.

| op | buffer | notes |
| --- | --- | --- |
| `SHZ_FW_OP_STATE` | out `shz_fw_state` | on/off, boot override, whether changes persist, rule count, generation, drop counters |
| `SHZ_FW_OP_LIST` | out `shz_fw_rule[]` | `STATUS_BUFFER_TOO_SMALL` returns the size needed; 64 rules always fit in one call |
| `SHZ_FW_OP_SET_STATE` | in `uint32_t` 0/1 | |
| `SHZ_FW_OP_ADD_RULE` | in `shz_fw_rule` | zero unused bytes; names may repeat |
| `SHZ_FW_OP_DELETE_RULE` | in `char[64]` name | removes every rule of that name; `returned` is the count |

Errors: `STATUS_ACCESS_DENIED` (not elevated), `STATUS_INVALID_PARAMETER`, `STATUS_INSUFFICIENT_RESOURCES` (64 rules),
`STATUS_IO_DEVICE_ERROR` (could not save, nothing changed), `STATUS_OBJECT_NAME_NOT_FOUND` (delete).

To offer "allow this app", add an allow rule with `program` set and `protocol` any. There is no notification when a
connection is blocked, and the Windows firewall COM and `netsh firewall` interfaces are not implemented.

## Limits

- Each socket remembers its 64 most recent UDP peers; a socket that talks to more loses replies from the oldest. Inbound
  packets create no state, so a flood cannot push out anything.
- After a connection is gone, late segments from its peer are dropped instead of being reset.
- Fragments are reassembled before filtering, in the stack's existing bounded table (4 datagrams per family).
- Unfiltered by design: ARP, and everything listed as allowed above.

## Verification

`python3 shizukudos/tests/run_k64_fw.py` (QEMU): IPv4 connections from the host through `hostfwd`, IPv6 raw probes and a
6000-packet flood from a scripted network, and installed-volume boots for persistence, refusal without elevation and a
tampered record. The guest half is `shizukudos/win64/tests/t_net_fw.c`. Not tested on real hardware.
