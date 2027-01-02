# SPDX-License-Identifier: GPL-2.0-only
"""The installed system keeps the parts of the runtime it needs (install/desktop_profile.py).

It once dropped SHZ\\SERVICES and SHZ\\MEDIA, so an installed system had no audio service, no Bluetooth service and no
MIDI SoundFont although the live system did."""
import hashlib
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "install"))
from desktop_profile import desktop_runtime  # noqa: E402

KEPT = ["\\SHZ\\SYS64\\NTDLL.DLL", "\\SHZ\\SYS64\\KERNEL32.DLL", "\\SHZ\\SYS64\\USER32.DLL", "\\SHZ\\SYS64\\GDI32.DLL",
        "\\SHZ\\SYS64\\SHZDESK.EXE", "\\SHZ\\TESTS\\T_HELLO.EXE", "\\SHZ\\SERVICES\\shzaudio.ini",
        "\\SHZ\\SERVICES\\bluetooth.ini", "\\SHZ\\MEDIA\\gm.sf2", "\\SHZ\\MEDIA\\ShizukuStartup.wav", "\\SHZ\\SHZSOUND.INI"]
DROPPED = ["\\SHZ\\TESTS\\T_U_MIX.EXE", "\\SHZ\\SETUP\\SHZSETUP.EXE"]


def archive(names):
    table = 16 + 136 * len(names)
    head, body = b"SHZARC01" + struct.pack("<II", len(names), 0), b""
    for name in names:
        data = name.encode()
        head += name.encode().ljust(120, b"\0") + struct.pack("<QQ", table + len(body), len(data))
        body += data
    return head + body


class DesktopRuntime(unittest.TestCase):
    def test_services_and_media_are_installed(self):
        image = archive(KEPT + DROPPED)
        files = desktop_runtime(image, hashlib.sha256(image).hexdigest())
        self.assertEqual(sorted(path for path, _ in files), sorted(KEPT))
        for path, data in files:
            self.assertEqual(data, path.encode())


if __name__ == "__main__":
    unittest.main()
