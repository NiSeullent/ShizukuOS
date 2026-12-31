# NTWRAP9X derived-owner profile: retired (2026-12-31)

This records a removed design and the failures it left, so the history is not lost.

## What it was
`NTWV_W64_DERIVED_OWNER` was a build profile of the Windows 98 VxD bridge. The VxD issued a token per
Win98 process and wrote it into `capability_id` of every WIN64 request, so Kernel64 could tell which
process was asking. It lived in `ntwrapper/vxd/w64_owner.c`, with derived-owner code in `bridge.c`.

## What happened
- Commit `e521bf5` published a workspace snapshot that had diverged from main. It replaced `bridge.c`
  and `w64_owner.h` with a different owner protocol (`shizukudos/abi/shz_w64_owner.h`, native endpoint
  owners). `w64_owner.c` and its tests stayed behind and no longer compiled.
- `d35c7138` restored the VxD build and noted that the derived-owner bridge and console-reaper cases
  "still fail: they test a profile that e521bf5 replaced".
- The CI job "Original Win98 LE VxD bridge" was red from then on:
  `w64_owner.h:23: include shizukudos/abi/shz_w64_owner.h ... before w64_owner.h`, and
  `subsys64.c definition of slot_by_pid not unique: []` (the console relay it was tested against is gone).

## What was removed
- `ntwrapper/vxd/w64_owner.c`, `tests/test_w64_derived_bridge.c`, `tests/test_w64_console_reaper.c`
- the two derived-owner cases in `ntwrapper/vxd/test.py` and in `tests/test_vxd.py`
- `shizukudos/win64/native_window/tests/test_w64_gui_derived_owner.c`
- the stamper checks inside `ntwin32/win64/tests/w98w64_abi_host.c` (the ABI checks stay and pass again)

## What this leaves open
- Kernel64's WIN64 GUI frame-pull service (`kernel64/w64_gui_service.c`) still requires an attested
  derived-owner VxD on the supervised profile. No VxD on main provides one, so the Win98 GUI route
  (`ntwddm/win98/w64_presenter`) is refused there. This was already the case before the removal.
- `tools/build_w98w64_connection.py` still expects that profile and refuses to emit a connection set.
- To bring the route back, either port the GUI service to the native endpoint owner protocol, or recover
  the old profile: `git show 47b9366:ntwrapper/vxd/bridge.c` (and `w64_owner.h`, `bridge.h`).
