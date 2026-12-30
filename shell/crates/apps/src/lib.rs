//! ShizukuOS Files and Settings. The pixels come from macrust-ui; this crate
//! owns their windows and everything they do to the machine.

pub mod images;
pub mod ops;
pub mod store;
pub mod zip;

#[cfg(windows)]
mod win;

/// `--files [folder]`. Returns when the window closes.
pub fn run_files(args: &[String]) {
    #[cfg(windows)]
    win::files::run(args);
    #[cfg(not(windows))]
    let _ = args;
}

/// `--settings [page]`. Returns when the window closes.
pub fn run_settings(args: &[String]) {
    #[cfg(windows)]
    win::settings::run(args);
    #[cfg(not(windows))]
    let _ = args;
}
