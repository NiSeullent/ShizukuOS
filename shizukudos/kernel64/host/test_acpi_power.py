"""Compile Kernel64's ACPI power parser on the host with ASan/UBSan and run it on synthetic tables."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
K = Path(__file__).resolve().parents[1]


class AcpiPower(unittest.TestCase):
    def test_parser(self):
        compiler = os.environ.get('NATIVE_HOST_COMPILER', '/usr/bin/gcc')
        with tempfile.TemporaryDirectory(prefix='shz-acpi-power-') as tmp:
            binary = Path(tmp) / 'acpi'
            cmd = [compiler, '-std=c11', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
                   '-fno-sanitize-recover=all', str(K / 'host/test_acpi_power.c'), str(K / 'acpi_power.c'), '-o', str(binary)]
            built = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=120)
            print(ran.stdout, flush=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
