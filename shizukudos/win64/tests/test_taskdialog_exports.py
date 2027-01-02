#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the built comctl32.dll (Wine comctl32 v6): TaskDialog's ordinals and that every import it names exists.

This is a host check of the PE files that shizukudos/win64/build.py wrote. The modal and control behaviour is
exercised separately by T_TASKDIALOG.EXE inside the guest.
"""
import argparse
from pathlib import Path

import pefile
from test_wsock32_host import pe_exports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path,
                        default=Path(__file__).resolve().parents[3] / "build" / "shizukudos" / "win64")
    args = parser.parse_args()
    dll = args.runtime / "comctl32.dll"
    exports = pe_exports(dll)
    assert exports["TaskDialog"]["ordinal"] == 344 and exports["TaskDialogIndirect"]["ordinal"] == 345
    assert not exports["TaskDialog"]["forwarder"] and not exports["TaskDialogIndirect"]["forwarder"]
    pe = pefile.PE(str(dll))
    checked = 0
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        name = entry.dll.decode("ascii").lower()
        provider = pefile.PE(str(args.runtime / name))
        symbols = provider.DIRECTORY_ENTRY_EXPORT.symbols
        names = {symbol.name for symbol in symbols if symbol.name}
        ordinals = {symbol.ordinal for symbol in symbols}
        for symbol in entry.imports:
            found = symbol.name in names if symbol.name else symbol.ordinal in ordinals
            assert found, f"unresolved runtime import: {name}!{symbol.name or symbol.ordinal}"
            checked += 1
        provider.close()
    pe.close()
    print(f"comctl32.dll: TaskDialog @344, TaskDialogIndirect @345, {checked} imports resolve")


if __name__ == "__main__":
    main()
