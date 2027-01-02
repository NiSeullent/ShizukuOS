//! bluetoothapis.dll's two ShizukuOS calls, loaded on first use so that an image
//! without the DLL still opens Settings.

use std::path::PathBuf;
use std::sync::OnceLock;

use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Music, FOLDERID_Pictures, FOLDERID_Videos,
};

use super::wide;
use crate::bluetooth::{Command, Snapshot};
use crate::bluetooth_files::{FileReply, FileRequest};

type SnapshotFn = unsafe extern "system" fn(*mut Snapshot) -> u32;
type ControlFn = unsafe extern "system" fn(u32, *const u8, u8, u32, u32, u32, *mut Snapshot) -> u32;

type FileFn = unsafe extern "system" fn(*mut FileRequest, *mut FileReply) -> u32;

const ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;

fn file_api() -> Option<FileFn> {
    static API: OnceLock<Option<FileFn>> = OnceLock::new();
    *API.get_or_init(|| {
        let dll = wide("bluetoothapis.dll");
        // SAFETY: the name is NUL-terminated; the export has this signature (shzbt.h).
        unsafe {
            let lib = LoadLibraryW(dll.as_ptr());
            if lib.is_null() {
                return None;
            }
            let file = GetProcAddress(lib, c"ShzBluetoothFile".as_ptr().cast())?;
            Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, FileFn>(file))
        }
    })
}

/// Where received files go.
pub fn downloads() -> Option<PathBuf> {
    // A fresh account may not have the folder yet; a live boot has no account, and uses the system's folder.
    super::shell::known_or_create(&FOLDERID_Downloads).or_else(|| {
        let shared = PathBuf::from(LIVE_DOWNLOADS);
        std::fs::create_dir_all(&shared).ok().map(|()| shared)
    })
}

const LIVE_DOWNLOADS: &str = "C:\\SHZ\\Downloads";

/// The folders a file to send is picked from.
pub fn user_folders() -> Vec<PathBuf> {
    downloads()
        .into_iter()
        .chain(
            [FOLDERID_Documents, FOLDERID_Pictures, FOLDERID_Desktop, FOLDERID_Music, FOLDERID_Videos]
                .iter()
                .filter_map(super::shell::known),
        )
        .collect()
}

/// One step of a file transfer; `None` when no service answered. Blocks up to 5 s.
pub fn bluetooth_file(request: &mut FileRequest) -> Option<Box<FileReply>> {
    let call = file_api()?;
    // SAFETY: the reply is plain bytes, and zero is a value for every field.
    let mut reply: Box<FileReply> = unsafe { Box::new_zeroed().assume_init() };
    // SAFETY: both structures have the layout the call expects.
    let error = unsafe { call(request, &mut *reply) };
    (error == 0).then_some(reply)
}

fn api() -> Option<(SnapshotFn, ControlFn)> {
    static API: OnceLock<Option<(SnapshotFn, ControlFn)>> = OnceLock::new();
    *API.get_or_init(|| {
        let dll = wide("bluetoothapis.dll");
        // SAFETY: the name is NUL-terminated; the exports have these signatures (shzbt.h).
        unsafe {
            let lib = LoadLibraryW(dll.as_ptr());
            if lib.is_null() {
                return None;
            }
            let snapshot = GetProcAddress(lib, c"ShzBluetoothSnapshot".as_ptr().cast())?;
            let control = GetProcAddress(lib, c"ShzBluetoothControl".as_ptr().cast())?;
            Some((
                std::mem::transmute::<unsafe extern "system" fn() -> isize, SnapshotFn>(snapshot),
                std::mem::transmute::<unsafe extern "system" fn() -> isize, ControlFn>(control),
            ))
        }
    })
}

/// Asks the service for its state, or to do `command`. The state comes back
/// whenever the service answered, also with an error code. Blocks up to 5 s.
pub fn bluetooth(command: Option<&Command>) -> (Option<Box<Snapshot>>, u32) {
    let Some((snapshot, control)) = api() else { return (None, ERROR_DEVICE_NOT_CONNECTED) };
    let mut out = Box::<Snapshot>::default();
    // SAFETY: `out` is the structure the calls fill; the address has 6 bytes.
    let error = unsafe {
        match command {
            None => snapshot(&mut *out),
            Some(c) => control(c.op, c.address.as_ptr(), c.address_type, c.arg, c.serial, c.passkey, &mut *out),
        }
    };
    let answered = out.size as usize == size_of::<Snapshot>();
    (answered.then_some(out), error)
}
