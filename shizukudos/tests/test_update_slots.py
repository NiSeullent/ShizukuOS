#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host test (ASan, UBSan) of the update format: the kernel's Ed25519 verify (kernel64/ed25519.c) against signatures
made by the `cryptography` package, packages built by tools/make_update.py, and the power-loss rules of the slot record
(abi/shz_slot.h)."""
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))
import make_update  # noqa: E402

HARNESS = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shz_slot.h"
#include "ed25519.h"

static int checks, failed;
#define CHECK(c) do { ++checks; if (!(c)) { ++failed; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static void slots(void)
{
    shz_slot_record_t disk[2], r;
    int cur, at;
    memset(disk, 0, sizeof disk);
    CHECK(shz_slot_current(disk) == -1);                 /* a fresh installation: factory */
    shz_slot_empty(&r);
    at = shz_slot_seal(&r, disk, -1);
    disk[at] = r;
    CHECK(shz_slot_current(disk) == 0 && disk[0].sequence == 1);
    r.pending = SHZ_SLOT_A;
    CHECK(!shz_slot_record_valid(&r));                   /* pending slot without an image */
    r.slot[0] = (shz_slot_info_t){ .release = 2, .kernel_bytes = 100, .initrd_bytes = 100, .manifest_bytes = 96 };
    r.tries = SHZ_SLOT_TRIES;
    cur = shz_slot_current(disk);
    at = shz_slot_seal(&r, disk, cur);
    CHECK(at == 1);                                      /* the current copy is never the one overwritten */
    disk[at] = r;
    CHECK(shz_slot_current(disk) == 1);
    /* a write torn anywhere leaves the previous record in charge */
    for (unsigned n = 1; n < sizeof r; ++n) {
        shz_slot_record_t torn[2] = { disk[0], disk[1] }, next = disk[1];
        next.active = SHZ_SLOT_A;
        next.pending = 0;
        int where = shz_slot_seal(&next, disk, 1);
        CHECK(where == 0);
        memcpy(&torn[0], &next, n);
        const int c = shz_slot_current(torn);
        /* either the old current record, or the complete new one once every changed byte made it */
        CHECK(c == 1 || (c == 0 && !memcmp(&torn[0], &next, sizeof next)));
    }
    for (unsigned i = 0; i < sizeof r * 8; i += 7) {     /* any flipped bit invalidates the copy */
        shz_slot_record_t bad = disk[1];
        ((unsigned char *)&bad)[i / 8] ^= 1u << (i % 8);
        CHECK(!shz_slot_record_valid(&bad));
    }
}

static unsigned char *slurp(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    unsigned char *p;
    long len;
    if (!f) exit(2);
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    rewind(f);
    p = malloc(len ? (size_t)len : 1);
    if (fread(p, 1, (size_t)len, f) != (size_t)len) exit(2);
    fclose(f);
    *n = (size_t)len;
    return p;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "slots")) {
        slots();
    } else if (argc >= 5 && !strcmp(argv[1], "verify")) {       /* sig key message expect */
        size_t ns, nk, nm;
        unsigned char *s = slurp(argv[2], &ns), *k = slurp(argv[3], &nk), *m = slurp(argv[4], &nm);
        const int ok = ns == 64 && nk == 32 && !shz_ed25519_verify(s, m, nm, k);
        CHECK(ok == atoi(argv[5]));
        free(s); free(k); free(m);
    } else if (argc == 4 && !strcmp(argv[1], "package")) {      /* package key */
        size_t n, nk;
        unsigned char *p = slurp(argv[2], &n), *k = slurp(argv[3], &nk);
        shz_update_header_t h;
        CHECK(n > SHZ_UPDATE_PAYLOAD_OFFSET);
        memcpy(&h, p, sizeof h);
        CHECK(shz_update_header_ok(&h));
        CHECK(!shz_ed25519_verify(p + sizeof h, p, sizeof h, k));
        CHECK(h.release == 7 && h.kernel_bytes == 1000 && h.initrd_bytes == 4097 && h.manifest_bytes == 96);
        CHECK(p[SHZ_UPDATE_PAYLOAD_OFFSET] == 'K' && p[SHZ_UPDATE_PAYLOAD_OFFSET + 1024] == 'R');
        CHECK(n == SHZ_UPDATE_PAYLOAD_OFFSET + 1024 + 4608 + 512);
        h.reserved[0] = 1;
        CHECK(!shz_update_header_ok(&h));
        free(p); free(k);
    } else {
        return 2;
    }
    if (failed) printf("%d of %d checks failed\n", failed, checks);
    return failed ? 1 : 0;
}
'''


def main():
    rng = random.Random(1)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "h.c").write_text(HARNESS)
        exe = tmp / "h"
        subprocess.run([os.environ.get("CC", "gcc"), "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        "-I", REPO / "shizukudos/abi", "-I", REPO / "shizukudos/kernel64",
                        tmp / "h.c", REPO / "shizukudos/kernel64/ed25519.c", "-o", exe], check=True)
        runs = 0

        def run(*args):
            nonlocal runs
            runs += 1
            if subprocess.run([exe, *map(str, args)]).returncode:
                raise SystemExit(f"FAIL: {args[0]} (run {runs})")

        def verify(sig, pub, msg, expect):
            for name, data in (("s", sig), ("k", pub), ("m", msg)):
                (tmp / name).write_bytes(data)
            run("verify", tmp / "s", tmp / "k", tmp / "m", int(expect))

        run("slots")
        order = 2**252 + 27742317777372353535851937790883648493
        for i in range(40):
            key = Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))
            pub = key.public_key().public_bytes_raw()
            msg = rng.randbytes(256 if i < 20 else rng.randrange(257))
            sig = key.sign(msg)
            verify(sig, pub, msg, True)
            flip = bytearray(sig)
            flip[rng.randrange(64)] ^= 1 << rng.randrange(8)
            verify(bytes(flip), pub, msg, False)
            if msg:
                other = bytearray(msg)
                other[rng.randrange(len(other))] ^= 1
                verify(sig, pub, bytes(other), False)
            if i < 8:       # the same signature with S + L must not pass, nor another key's verdict
                s = int.from_bytes(sig[32:], "little") + order
                if s < 2**256:
                    verify(sig[:32] + s.to_bytes(32, "little"), pub, msg, False)
                verify(sig, Ed25519PrivateKey.generate().public_key().public_bytes_raw(), msg, False)
        verify(bytes(64), bytes(32), b"", False)
        verify(b"\xff" * 64, b"\xff" * 32, bytes(256), False)
        verify(sig, pub, bytes(257), False)        # over the verifier's message bound
        key = Ed25519PrivateKey.generate()
        (tmp / "pkg").write_bytes(make_update.package(key, 7, b"K" * 1000, b"R" * 4097, b"M" * 96, name="test"))
        (tmp / "pub").write_bytes(key.public_key().public_bytes_raw())
        run("package", tmp / "pkg", tmp / "pub")
    print(f"PASS update format: {runs} harness runs (Ed25519 verify, package layout, slot record power-loss rules)")


if __name__ == "__main__":
    main()
