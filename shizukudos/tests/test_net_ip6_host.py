#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Builds kernel64/net_ip6.c, net_ip6_nd.c and (the DNS response parser of) net_dns.c unchanged for the host with ASan and
UBSan and runs test_net_ip6_host.c and test_net_dns_host.c.
net.h includes proc_internal.h from its own directory, so the three files are copied next to a stub of it."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
K64 = HERE.parent / "kernel64"

STUB = """#ifndef STUB_PROC_INTERNAL_H
#define STUB_PROC_INTERNAL_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef struct kobject kobject_t;
typedef struct process process_t;
typedef struct irp irp_t;
typedef struct { int x; } ksem_t;
struct regs;
void *kmalloc(size_t n);
void *kzalloc(size_t n); void *kmalloc_large(uint64_t);
void kfree(void *p);
void krandom_get(void *p, size_t n);
#define kprintf(...) ((void)0)
#define KASSERT(c) do { if (!(c)) __builtin_trap(); } while (0)
#endif
"""


def main():
    cc = shutil.which("clang") or shutil.which("gcc")
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for f in ("net.h", "net_ip6.c", "net_ip6_nd.c", "net_dns.c"):
            shutil.copy(K64 / f, d / f)
        shutil.copy(HERE / "test_net_ip6_host.c", d / "test.c")
        (d / "proc_internal.h").write_text(STUB)
        exe = d / "t"
        cmd = [cc, "-g", "-O1", "-Wall", "-Wno-unused-function", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
               "-fno-builtin", "-I", str(d), str(d / "test.c"), str(d / "net_ip6.c"), str(d / "net_ip6_nd.c"), "-o", str(exe)]
        r = subprocess.run(cmd)
        if r.returncode:
            return r.returncode
        rc = subprocess.run([str(exe), *sys.argv[1:]]).returncode
        shutil.copy(HERE / "test_net_dns_host.c", d / "test_dns.c")
        dns = d / "d"                                   # only the parser is exercised: unused functions are dropped
        r = subprocess.run([cc, "-g", "-O1", "-Wno-unused-function", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                            "-fno-builtin", "-ffunction-sections", "-Wl,--gc-sections", "-I", str(d), str(d / "test_dns.c"),
                            "-o", str(dns)])
        if r.returncode:
            return r.returncode
        return rc | subprocess.run([str(dns)]).returncode


if __name__ == "__main__":
    sys.exit(main())
