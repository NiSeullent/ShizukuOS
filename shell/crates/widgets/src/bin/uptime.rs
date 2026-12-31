//! SHZUPTIM.EXE: the sample widget provider (docs/WIDGETS.md). It shows how
//! long the system has been running and counts presses of its button.

use std::io::{BufRead, Write};

#[cfg(windows)]
fn uptime_seconds() -> u64 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetTickCount64() -> u64;
    }
    // SAFETY: no arguments, no preconditions.
    unsafe { GetTickCount64() / 1000 }
}

#[cfg(not(windows))]
fn uptime_seconds() -> u64 {
    std::fs::read_to_string("/proc/uptime").ok().and_then(|s| s.split('.').next()?.parse().ok()).unwrap_or(0)
}

fn frame(out: &mut impl Write, presses: u32) -> std::io::Result<()> {
    let s = uptime_seconds();
    writeln!(out, "begin")?;
    writeln!(out, "title 가동 시간")?;
    writeln!(out, "big {}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)?;
    writeln!(out, "line 누른 횟수 {presses}")?;
    writeln!(out, "button count 세기")?;
    writeln!(out, "end")?;
    out.flush()
}

fn main() -> std::io::Result<()> {
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if send.send(line).is_err() {
                return;
            }
        }
        let _ = send.send("quit".into());
    });
    let mut out = std::io::stdout().lock();
    writeln!(out, "shzwidget 1")?;
    let mut presses = 0;
    loop {
        frame(&mut out, presses)?;
        // A new frame when the minute's seconds move, or at once after a press.
        match receive.recv_timeout(std::time::Duration::from_secs(1)) {
            Ok(line) if line == "quit" => break,
            Ok(line) if line == "click count" => presses += 1,
            // "size W H", "hello 1" and anything newer.
            Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}
