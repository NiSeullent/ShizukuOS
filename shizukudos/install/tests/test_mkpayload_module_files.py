# SPDX-License-Identifier: GPL-2.0-only
"""A DLL module with its own suffix (winspool.drv) must be packaged under that name, not as NAME.dll."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mkpayload


class ModuleFileNames(unittest.TestCase):
    def test_receipt_file_name_wins_and_dll_is_the_default(self):
        receipt = {"modules": {"winspool": {"file": "winspool.drv"}, "user32": {}}}
        self.assertEqual(mkpayload.module_files(receipt), ["user32.dll", "winspool.drv"])

    def test_inputs_and_component_runtime_use_the_built_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = Path(tmp)
            for name in (*mkpayload.WIN64_FILES, "ntdll.dll", "kernel32.dll", "winspool.drv"):
                (w / name).write_bytes(name.encode())
            (w / "build-result.json").write_text(json.dumps({"modules": {"winspool": {"file": "winspool.drv"}}}))
            saved = dict(mkpayload.INPUTS)
            try:
                mkpayload.INPUTS.clear()
                mkpayload.INPUTS["win64"] = w
                pinned = mkpayload.pinned_input_hashes()
                files, _, _ = mkpayload.runtime_files()
            finally:
                mkpayload.INPUTS.clear()
                mkpayload.INPUTS.update(saved)
        self.assertEqual(pinned["win64/winspool.drv"], hashlib.sha256(b"winspool.drv").hexdigest())
        self.assertIn(("\\SHZ\\SYS64\\winspool.drv", b"winspool.drv"), files)


if __name__ == "__main__":
    unittest.main()
