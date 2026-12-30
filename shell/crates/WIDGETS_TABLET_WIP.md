# Work in progress: tablet mode and widgets

`overlay/` and `touch/` were written against the Rust shell of PR #66 (branch claude/project-thread-agqnrf), which
provides `crates/ui` and the workspace. They build only inside that workspace.

Still to do once PR #66 is in main:
- add "crates/overlay" and "crates/touch" to the members in shell/Cargo.toml and update Cargo.lock;
- have shizukudos/win64/build.py build and pack SHZTOUCH.EXE, and start it from the shell;
- delete this file.
