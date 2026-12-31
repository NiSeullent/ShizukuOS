//! The processes of other programs' widgets (docs/WIDGETS.md). Their output is
//! polled, never waited for; input is written by a thread per process, so a
//! provider that stops reading cannot stop the widgets.

use std::sync::mpsc::{SyncSender, sync_channel};

use windows::Win32::Foundation::{CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::provider::{Frame, Manifest, Reader, VERSION};

pub struct Provider {
    process: HANDLE,
    out: HANDLE,
    send: Option<SyncSender<String>>,
    reader: Reader,
}

fn pipe() -> Option<(HANDLE, HANDLE)> {
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, bInheritHandle: true.into(), ..Default::default() };
    let (mut read, mut write) = (HANDLE::default(), HANDLE::default());
    // SAFETY: two handles to fill.
    unsafe { CreatePipe(&mut read, &mut write, Some(&sa), 0) }.ok()?;
    Some((read, write))
}

fn close(h: HANDLE) {
    // SAFETY: a handle of ours, closed once.
    unsafe {
        let _ = CloseHandle(h);
    }
}

impl Provider {
    pub fn start(m: &Manifest) -> Option<Provider> {
        let (child_in, our_in) = pipe()?;
        let Some((our_out, child_out)) = pipe() else {
            close(child_in);
            close(our_in);
            return None;
        };
        let mut line: Vec<u16> = format!("\"{}\"", m.exe).encode_utf16().chain([0]).collect();
        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: child_in,
            hStdOutput: child_out,
            hStdError: HANDLE::default(),
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: every pointer lives over the call; only the child's ends are inherited.
        let started = unsafe {
            let _ = SetHandleInformation(our_in, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));
            let _ = SetHandleInformation(our_out, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));
            CreateProcessW(&HSTRING::from(m.exe.as_str()), Some(PWSTR(line.as_mut_ptr())), None, None, true, CREATE_NO_WINDOW, None,
                PCWSTR::null(), &si, &mut pi)
        };
        close(child_in);
        close(child_out);
        if started.is_err() {
            close(our_in);
            close(our_out);
            return None;
        }
        close(pi.hThread);
        let (send, receive) = sync_channel::<String>(16);
        let input = our_in.0 as isize;
        std::thread::spawn(move || {
            let input = HANDLE(input as *mut _);
            for line in receive {
                let mut wrote = 0;
                // SAFETY: this thread owns the handle.
                if unsafe { WriteFile(input, Some(line.as_bytes()), Some(&mut wrote), None) }.is_err() {
                    break;
                }
            }
            close(input);
        });
        let p = Provider { process: pi.hProcess, out: our_out, send: Some(send), reader: Reader::default() };
        p.send(&format!("hello {VERSION}"));
        Some(p)
    }

    pub fn send(&self, line: &str) {
        if let Some(s) = &self.send {
            let _ = s.try_send(format!("{line}\n"));
        }
    }

    /// The newest frame since the last look, and whether the process is alive.
    pub fn poll(&mut self) -> (Option<Frame>, bool) {
        let mut newest = None;
        // At most 64 KiB a look: the rest waits.
        for _ in 0..16 {
            let mut waiting = 0;
            // SAFETY: our read handle.
            if unsafe { PeekNamedPipe(self.out, None, 0, None, Some(&mut waiting), None) }.is_err() || waiting == 0 {
                break;
            }
            let mut chunk = [0u8; 4096];
            let mut got = 0;
            let want = (waiting as usize).min(chunk.len());
            // SAFETY: that many bytes are there to read.
            if unsafe { ReadFile(self.out, Some(&mut chunk[..want]), Some(&mut got), None) }.is_err() {
                break;
            }
            if let Some(f) = self.reader.feed(&chunk[..got as usize]) {
                newest = Some(f);
            }
        }
        // SAFETY: a zero wait on our process handle.
        let alive = unsafe { WaitForSingleObject(self.process, 0) }.0 == 0x102; // WAIT_TIMEOUT
        (newest, alive)
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.send("quit");
        self.send = None;
        // SAFETY: our own child process.
        unsafe {
            if WaitForSingleObject(self.process, 100).0 == 0x102 {
                let _ = TerminateProcess(self.process, 0);
            }
        }
        close(self.process);
        close(self.out);
    }
}
