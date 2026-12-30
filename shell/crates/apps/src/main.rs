//! Runs Files and Settings on their own, for testing without the shell:
//! `shzapps.exe --files [folder]`, `shzapps.exe --settings [page]`.
#![windows_subsystem = "windows"]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--settings") => shz_apps::run_settings(&args[1..]),
        Some("--files") => shz_apps::run_files(&args[1..]),
        _ => shz_apps::run_files(&args),
    }
}
