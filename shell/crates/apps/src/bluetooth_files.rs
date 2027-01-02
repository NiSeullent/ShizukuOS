//! Sending and receiving one file over Bluetooth. BTHSVC.EXE moves the bytes
//! over the radio and never opens files; this side does, with the person's own
//! rights. The layout is shzbt_file_request/reply of shizukudos/win64/include/shzbt.h.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::bluetooth::text;

pub const CHUNK: usize = 8192;
pub const NAME: usize = 256;

pub const FILE_STATUS: u32 = 0;
pub const FILE_SEND: u32 = 1;
pub const FILE_DATA: u32 = 2;
pub const FILE_RECEIVE: u32 = 3;
pub const FILE_READ: u32 = 4;
pub const FILE_CANCEL: u32 = 5;

pub const STATE_SENDING: u32 = 2;
pub const STATE_RECEIVING: u32 = 4;
pub const STATE_DONE: u32 = 5;
pub const STATE_FAILED: u32 = 6;

#[repr(C)]
#[derive(Clone)]
pub struct FileRequest {
    pub size: u32,
    pub protocol: u32,
    pub op: u32,
    pub id: u32,
    pub address: [u8; 6],
    pub address_type: u8,
    pub reserved: u8,
    pub file_size: u64,
    pub length: u32,
    pub reserved2: u32,
    pub name: [u8; NAME],
    pub data: [u8; CHUNK],
}

#[repr(C)]
#[derive(Clone)]
pub struct FileReply {
    pub size: u32,
    pub protocol: u32,
    pub status: i32,
    pub state: u32,
    pub id: u32,
    pub error: i32,
    pub accepted: u32,
    pub length: u32,
    pub file_size: u64,
    pub done: u64,
    pub buffered: u32,
    pub sending: u8,
    pub address: [u8; 6],
    pub reserved: u8,
    pub name: [u8; NAME],
    pub data: [u8; CHUNK],
}

const _: () = assert!(size_of::<FileRequest>() == 8488 && size_of::<FileReply>() == 8512);

impl FileRequest {
    pub fn new(op: u32) -> Box<Self> {
        Box::new(Self {
            size: 0,
            protocol: 0,
            op,
            id: 0,
            address: [0; 6],
            address_type: 0,
            reserved: 0,
            file_size: 0,
            length: 0,
            reserved2: 0,
            name: [0; NAME],
            data: [0; CHUNK],
        })
    }
}

/// `ShzBluetoothFile`, or a stand-in for the tests. `None`: no service answered.
pub trait Service {
    fn call(&mut self, request: &mut FileRequest) -> Option<Box<FileReply>>;
}

#[derive(Clone, Debug, PartialEq)]
pub enum Progress {
    /// Reaching the other device.
    Connecting(String),
    /// Nothing has arrived yet.
    Waiting,
    Sending { name: String, done: u64, total: u64 },
    Receiving { name: String, done: u64, total: u64 },
    Sent(String),
    /// The file, as saved.
    Received(PathBuf),
    Stopped,
    Failed(String),
}

impl Progress {
    pub fn finished(&self) -> bool {
        matches!(self, Self::Sent(_) | Self::Received(_) | Self::Stopped | Self::Failed(_))
    }
}

const NO_SERVICE: &str = "블루투스 서비스가 응답하지 않습니다.";

/// `shzbt_file_reply.error` / `.status`: a code of the stack.
fn reason(code: i32) -> String {
    match code {
        -2 => "다른 파일을 주고받는 중입니다.".to_string(),
        -4 => "블루투스가 꺼져 있거나 켜지는 중입니다.".to_string(),
        -5 => "상대 기기가 응답하지 않았습니다.".to_string(),
        -6 => "먼저 페어링해야 합니다.".to_string(),
        -9 => "상대 기기가 거절했습니다.".to_string(),
        -10 => "상대 기기가 파일 받기를 지원하지 않습니다.".to_string(),
        _ => "파일을 주고받지 못했습니다.".to_string(),
    }
}

struct Session<'a> {
    service: &'a mut dyn Service,
    id: u32,
}

impl Session<'_> {
    fn call(&mut self, request: &mut FileRequest) -> Result<Box<FileReply>, Progress> {
        request.id = self.id;
        let reply = self.service.call(request).ok_or_else(|| Progress::Failed(NO_SERVICE.to_string()))?;
        if reply.status != 0 {
            return Err(Progress::Failed(reason(reply.status)));
        }
        Ok(reply)
    }

    fn cancel(&mut self) {
        let _ = self.call(&mut FileRequest::new(FILE_CANCEL));
    }

    /// The next reply of this transfer, or how it ended.
    fn next(&mut self, request: &mut FileRequest, cancel: &AtomicBool) -> Result<Box<FileReply>, Progress> {
        if cancel.load(Ordering::Relaxed) {
            self.cancel();
            return Err(Progress::Stopped);
        }
        let reply = self.call(request)?;
        if reply.id != self.id {
            return Err(Progress::Failed(reason(0)));
        }
        if reply.state == STATE_FAILED {
            return Err(Progress::Failed(reason(reply.error)));
        }
        Ok(reply)
    }
}

/// Sends the file at `path` to a paired device, reporting how far it is.
pub fn send(
    service: &mut dyn Service,
    address: [u8; 6],
    address_type: u8,
    path: &Path,
    cancel: &AtomicBool,
    report: &mut dyn FnMut(Progress),
) -> Progress {
    match send_steps(service, address, address_type, path, cancel, report) {
        Ok(end) | Err(end) => end,
    }
}

fn send_steps(
    service: &mut dyn Service,
    address: [u8; 6],
    address_type: u8,
    path: &Path,
    cancel: &AtomicBool,
    report: &mut dyn FnMut(Progress),
) -> Result<Progress, Progress> {
    let unreadable = |_| Progress::Failed("파일을 읽지 못했습니다.".to_string());
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut file = File::open(path).map_err(unreadable)?;
    let total = file.metadata().map_err(unreadable)?.len();
    let mut request = FileRequest::new(FILE_SEND);
    if name.is_empty() || name.len() >= NAME {
        return Err(Progress::Failed("파일 이름이 너무 깁니다.".to_string()));
    }
    request.name[..name.len()].copy_from_slice(name.as_bytes());
    request.address = address;
    request.address_type = address_type;
    request.file_size = total;
    let mut session = Session { service, id: 0 };
    report(Progress::Connecting(name.clone()));
    session.id = session.call(&mut request)?.id;

    let mut chunk = [0u8; CHUNK];
    let (mut used, mut have, mut read) = (0, 0, 0u64);
    loop {
        if used == have && read < total {
            let most = CHUNK.min(usize::try_from(total - read).unwrap_or(CHUNK));
            have = match file.read(&mut chunk[..most]) {
                Ok(n) if n > 0 => n,
                // Shorter than it was: the other device would wait for the rest.
                _ => {
                    session.cancel();
                    return Err(Progress::Failed("파일을 읽지 못했습니다.".to_string()));
                }
            };
            used = 0;
            read += have as u64;
        }
        let mut request = FileRequest::new(if used < have { FILE_DATA } else { FILE_STATUS });
        request.length = (have - used) as u32;
        request.data[..have - used].copy_from_slice(&chunk[used..have]);
        let reply = session.next(&mut request, cancel)?;
        if reply.state == STATE_DONE {
            return Ok(Progress::Sent(name));
        }
        used += (reply.accepted as usize).min(have - used);
        if reply.state == STATE_SENDING {
            report(Progress::Sending { name: name.clone(), done: reply.done, total });
        }
        if reply.accepted == 0 {
            std::thread::sleep(Duration::from_millis(30));
        }
    }
}

/// A file name another device chose, as one that is safe to create here.
fn safe_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let name: String = last
        .chars()
        .map(|c| if c.is_control() || ":*?\"<>|".contains(c) { '_' } else { c })
        .collect();
    let name = name.trim_end_matches(['.', ' ']);
    if name.is_empty() { "received".to_string() } else { name.to_string() }
}

/// `folder/name`, or `folder/name (2)` and so on: nothing there is replaced.
fn create_new(folder: &Path, name: &str) -> std::io::Result<(File, PathBuf)> {
    let (stem, extension) = match name.rfind('.') {
        Some(at) if at > 0 => name.split_at(at),
        _ => (name, ""),
    };
    let mut last = std::io::Error::from(std::io::ErrorKind::AlreadyExists);
    for n in 1..100 {
        let path = folder.join(if n == 1 { name.to_string() } else { format!("{stem} ({n}){extension}") });
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// Waits for a paired device to send one file and saves it in `folder`.
pub fn receive(
    service: &mut dyn Service,
    folder: &Path,
    cancel: &AtomicBool,
    report: &mut dyn FnMut(Progress),
) -> Progress {
    let mut saved = None;
    let end = match receive_steps(service, folder, cancel, report, &mut saved) {
        Ok(end) | Err(end) => end,
    };
    // Only what arrived whole is kept.
    if !matches!(end, Progress::Received(_))
        && let Some(path) = saved
    {
        let _ = std::fs::remove_file(path);
    }
    end
}

fn receive_steps(
    service: &mut dyn Service,
    folder: &Path,
    cancel: &AtomicBool,
    report: &mut dyn FnMut(Progress),
    saved: &mut Option<PathBuf>,
) -> Result<Progress, Progress> {
    let unwritable = |_| Progress::Failed("파일을 저장하지 못했습니다.".to_string());
    let mut session = Session { service, id: 0 };
    session.id = session.call(&mut FileRequest::new(FILE_RECEIVE))?.id;
    report(Progress::Waiting);
    let mut file: Option<File> = None;
    let mut written = 0u64;
    loop {
        let reply = session.next(&mut FileRequest::new(FILE_READ), cancel)?;
        let complete = reply.state == STATE_DONE && reply.buffered == 0;
        let length = (reply.length as usize).min(CHUNK);
        if file.is_none() && (length > 0 || complete) {
            let (new, path) = create_new(folder, &safe_name(&text(&reply.name))).map_err(unwritable).inspect_err(
                |_| session.cancel(),
            )?;
            file = Some(new);
            *saved = Some(path);
        }
        if let Some(file) = &mut file
            && let Err(e) = file.write_all(&reply.data[..length])
        {
            session.cancel();
            return Err(unwritable(e));
        }
        written += length as u64;
        if complete {
            let path = saved.clone().unwrap_or_default();
            return Ok(Progress::Received(path));
        }
        if reply.state == STATE_RECEIVING {
            report(Progress::Receiving { name: safe_name(&text(&reply.name)), done: written, total: reply.file_size });
        }
        if length == 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A service that takes 1000 bytes at a time, or hands out a file in pieces.
    #[derive(Default)]
    struct Fake {
        taken: Vec<u8>,
        size: u64,
        offer: Vec<u8>,
        offered: usize,
        name: String,
        fail_at: Option<usize>,
        cancelled: bool,
    }

    impl Service for Fake {
        fn call(&mut self, q: &mut FileRequest) -> Option<Box<FileReply>> {
            // SAFETY: the reply is plain bytes; zero is a value for every field.
            let mut r: Box<FileReply> = unsafe { Box::new(std::mem::zeroed()) };
            r.id = 7;
            r.name[..self.name.len()].copy_from_slice(self.name.as_bytes());
            match q.op {
                FILE_SEND => self.size = q.file_size,
                FILE_DATA => {
                    let n = (q.length as usize).min(1000);
                    self.taken.extend_from_slice(&q.data[..n]);
                    r.accepted = n as u32;
                    r.state = STATE_SENDING;
                }
                FILE_READ => {
                    if self.fail_at.is_some_and(|at| self.offered >= at) {
                        r.state = STATE_FAILED;
                        r.error = -5;
                        return Some(r);
                    }
                    let n = (self.offer.len() - self.offered).min(700);
                    r.data[..n].copy_from_slice(&self.offer[self.offered..self.offered + n]);
                    self.offered += n;
                    r.length = n as u32;
                    r.state = if self.offered == self.offer.len() { STATE_DONE } else { STATE_RECEIVING };
                }
                FILE_CANCEL => self.cancelled = true,
                _ => {}
            }
            if matches!(q.op, FILE_DATA | FILE_STATUS) && self.taken.len() as u64 == self.size {
                r.state = STATE_DONE;
            }
            r.done = self.taken.len() as u64;
            Some(r)
        }
    }

    fn folder(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("shz-bt-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn bytes(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + (i >> 8)) as u8).collect()
    }

    #[test]
    fn a_file_is_sent_whole_in_the_pieces_the_service_takes() {
        let dir = folder("send");
        let path = dir.join("사진.jpg");
        std::fs::write(&path, bytes(20_000)).unwrap();
        let mut service = Fake::default();
        let end = send(&mut service, [1; 6], 0, &path, &AtomicBool::new(false), &mut |_| {});
        assert_eq!(end, Progress::Sent("사진.jpg".to_string()));
        assert_eq!(service.taken, bytes(20_000));

        let stopped = send(&mut Fake::default(), [1; 6], 0, &path, &AtomicBool::new(true), &mut |_| {});
        assert_eq!(stopped, Progress::Stopped);
    }

    #[test]
    fn a_received_file_never_replaces_one_and_is_removed_when_incomplete() {
        let dir = folder("receive");
        std::fs::write(dir.join("a.txt"), "keep").unwrap();
        let offer = || Fake { offer: bytes(5000), name: "../x/a.txt".to_string(), ..Fake::default() };
        let end = receive(&mut offer(), &dir, &AtomicBool::new(false), &mut |_| {});
        assert_eq!(end, Progress::Received(dir.join("a (2).txt")));
        assert_eq!(std::fs::read(dir.join("a (2).txt")).unwrap(), bytes(5000));
        assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "keep");

        let mut broken = Fake { fail_at: Some(1400), ..offer() };
        let end = receive(&mut broken, &dir, &AtomicBool::new(false), &mut |_| {});
        assert!(matches!(end, Progress::Failed(_)), "{end:?}");
        assert!(!dir.join("a (3).txt").exists());
    }

    #[test]
    fn names_from_the_other_device_stay_inside_the_folder() {
        assert_eq!(safe_name("..\\..\\boot.ini"), "boot.ini");
        assert_eq!(safe_name("a:b?.txt. "), "a_b_.txt");
        assert_eq!(safe_name(".."), "received");
        assert_eq!(safe_name(""), "received");
    }
}
