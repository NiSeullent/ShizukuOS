//! SHZSHELL.EXE, the ShizukuOS desktop. The components are drawn by
//! `macrust-ui`; this program puts them on layered windows and talks to the
//! system.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod win;

fn main() {
    #[cfg(windows)]
    win::run();
    #[cfg(not(windows))]
    eprintln!("shzshell is the ShizukuOS desktop. To look at its parts here, run:\n  cargo run --release -p macrust-ui --example preview -- out");
}
