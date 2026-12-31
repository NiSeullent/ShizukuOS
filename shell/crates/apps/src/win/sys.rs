//! What Files and Settings ask the machine, and the few things they set.

use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use macrust_ui::settings::{Account, Adapter};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersInfo, GetNetworkParams, IP_ADAPTER_INDEX_MAP, IP_ADAPTER_INFO, IP_ADDR_STRING, IpRenewAddress,
};
use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::SystemInformation::{
    GetNativeSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, OSVERSIONINFOW, SYSTEM_INFO,
};
use windows_sys::Win32::System::WindowsProgramming::{DRIVE_CDROM, DRIVE_RAMDISK, DRIVE_REMOVABLE, GetComputerNameW, GetUserNameW};
use windows_sys::Win32::UI::Shell::{FOLDERID_RoamingAppData, SHGetKnownFolderPath};
use windows_sys::Win32::UI::WindowsAndMessaging::{HWND_BROADCAST, PostMessageW, RegisterWindowMessageW};

use super::{CoTaskMemFree, wide};

fn from_wide(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

/// A NUL-terminated ANSI field of a system structure.
fn ansi<T>(field: &T) -> String {
    // SAFETY: the field is a byte array; reading stays inside it.
    let bytes = unsafe { std::slice::from_raw_parts((field as *const T).cast::<u8>(), size_of::<T>()) };
    let n = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..n]).trim().to_string()
}

/// %APPDATA%\macRust, the folder the shell keeps settings.txt in.
pub fn data_dir() -> PathBuf {
    let mut path = null_mut();
    // SAFETY: the returned string is freed with CoTaskMemFree.
    let base = unsafe {
        let hr = SHGetKnownFolderPath(&FOLDERID_RoamingAppData, 0, null_mut(), &mut path);
        let found = (hr >= 0 && !path.is_null()).then(|| {
            let mut n = 0;
            while *path.add(n) != 0 {
                n += 1;
            }
            PathBuf::from(String::from_utf16_lossy(std::slice::from_raw_parts(path, n)))
        });
        CoTaskMemFree(path.cast());
        found
    };
    // The same fallback as the shell's, so both read and write one file.
    let base = base.or_else(|| std::env::var_os("APPDATA").map(PathBuf::from)).unwrap_or_else(|| PathBuf::from("C:\\SHZ"));
    let dir = base.join("macRust");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn settings_path() -> PathBuf {
    data_dir().join("settings.txt")
}

/// The "settings.txt changed" message, the same number in every process.
pub fn changed_message() -> u32 {
    static MSG: OnceLock<u32> = OnceLock::new();
    *MSG.get_or_init(|| {
        let name = wide("macRust.SettingsChanged");
        // SAFETY: the name is NUL-terminated.
        unsafe { RegisterWindowMessageW(name.as_ptr()) }
    })
}

/// Writes one setting and tells the shell and the other windows to re-read.
pub fn write_setting(key: &str, value: &str) -> std::io::Result<()> {
    crate::store::write_value(&settings_path(), key, value)?;
    let msg = changed_message();
    if msg != 0 {
        // SAFETY: a registered message without pointers.
        unsafe { PostMessageW(HWND_BROADCAST, msg, 0, 0) };
    }
    Ok(())
}

fn ntdll(name: &std::ffi::CStr) -> Option<unsafe extern "system" fn() -> isize> {
    let dll = wide("ntdll.dll");
    // SAFETY: ntdll is always loaded.
    unsafe { GetProcAddress(GetModuleHandleW(dll.as_ptr()), name.as_ptr().cast()) }
}

/// `shz_snd_output` of abi/shz_audio.h.
#[repr(C)]
#[derive(Default)]
struct Output {
    size: u32,
    left: u32,
    right: u32,
    muted: u32,
}

const SND_OUTPUT_GET: u32 = 8;
const SND_OUTPUT_SET: u32 = 9;

fn sound(op: u32, input: Option<&Output>) -> Option<Output> {
    type NtShzSound = unsafe extern "system" fn(u32, *const Output, u32, *mut Output, u32, *mut u32) -> i32;
    // SAFETY: the export has this signature; both structures are 16 bytes.
    unsafe {
        let call: NtShzSound = std::mem::transmute(ntdll(c"NtShzSound")?);
        let mut out = Output::default();
        let mut len = 0;
        let (p, n) = input.map_or((null(), 0), |i| (i as *const Output, size_of::<Output>() as u32));
        let status = call(op, p, n, &mut out, size_of::<Output>() as u32, &mut len);
        (status >= 0).then_some(out)
    }
}

/// The output level in percent and whether it is muted; `None` without a
/// working sound device.
pub fn volume() -> Option<(u32, bool)> {
    let o = sound(SND_OUTPUT_GET, None)?;
    Some(((o.left.min(0xFFFF) * 100 + 0x7FFF) / 0xFFFF, o.muted != 0))
}

pub fn set_volume(percent: u32, muted: bool) -> bool {
    let level = (percent.min(100) * 0xFFFF + 50) / 100;
    let input = Output { size: size_of::<Output>() as u32, left: level, right: level, muted: muted as u32 };
    sound(SND_OUTPUT_SET, Some(&input)).is_some()
}

pub fn user_name() -> String {
    let mut buf = [0u16; 257];
    let mut n = buf.len() as u32;
    // SAFETY: n is the buffer's length.
    let ok = unsafe { GetUserNameW(buf.as_mut_ptr(), &mut n) };
    if ok != 0 { from_wide(&buf) } else { String::new() }
}

/// `shz_auth_reply` of abi/shz_auth.h.
#[repr(C)]
#[derive(Default)]
struct AuthReply {
    version: u32,
    flags: u32,
    accounts: u32,
    reserved: u32,
    uid: u32,
    session: u32,
    integrity: u32,
    roles: u32,
    subject_flags: u32,
    subject_reserved: u32,
    auth_id: u64,
    child_pid: u64,
}

const AUTH_QUERY: usize = 0x200;
const ROLE_ADMIN: u32 = 1;

pub fn account() -> Option<Account> {
    type NtShzToken = unsafe extern "system" fn(usize, usize, usize, usize) -> i32;
    let mut reply = AuthReply::default();
    // SAFETY: the kernel writes at most the size passed.
    let status = unsafe {
        let call: NtShzToken = std::mem::transmute(ntdll(c"NtShzToken")?);
        call(AUTH_QUERY, 0, size_of::<AuthReply>(), (&raw mut reply) as usize)
    };
    if status < 0 || reply.version != 1 {
        return None;
    }
    let user = user_name();
    (!user.is_empty()).then_some(Account { user, admin: reply.roles & ROLE_ADMIN != 0, count: reply.accounts })
}

pub struct Volume {
    pub letter: char,
    pub label: String,
    pub file_system: String,
    pub ram: bool,
    pub removable: bool,
    pub total: u64,
    pub free: u64,
}

impl Volume {
    pub fn root(&self) -> String {
        format!("{}:\\", self.letter)
    }

    /// What the drive is called in the sidebar.
    pub fn title(&self) -> String {
        let fallback = if self.ram {
            "시스템"
        } else if self.removable {
            "이동식 디스크"
        } else {
            "로컬 디스크"
        };
        let name = if self.label.is_empty() { fallback } else { &self.label };
        format!("{name} ({}:)", self.letter)
    }
}

/// Every drive letter that answers; optical and empty drives do not.
pub fn volumes() -> Vec<Volume> {
    // SAFETY: no arguments.
    let mask = unsafe { GetLogicalDrives() };
    (0..26)
        .filter(|i| mask & (1 << i) != 0)
        .filter_map(|i| {
            let letter = (b'A' + i as u8) as char;
            let root = wide(&format!("{letter}:\\"));
            let mut label = [0u16; 261];
            let mut fs = [0u16; 261];
            let (mut free, mut total) = (0u64, 0u64);
            // SAFETY: the buffers are as long as the lengths passed.
            unsafe {
                let kind = GetDriveTypeW(root.as_ptr());
                if GetDiskFreeSpaceExW(root.as_ptr(), &mut free, &mut total, null_mut()) == 0 {
                    return None;
                }
                GetVolumeInformationW(
                    root.as_ptr(),
                    label.as_mut_ptr(),
                    label.len() as u32,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    fs.as_mut_ptr(),
                    fs.len() as u32,
                );
                Some(Volume {
                    letter,
                    label: from_wide(&label),
                    file_system: from_wide(&fs),
                    // "SHZFS" is the in-memory system volume.
                    ram: kind == DRIVE_RAMDISK || from_wide(&fs) == "SHZFS",
                    removable: kind == DRIVE_REMOVABLE || kind == DRIVE_CDROM,
                    total,
                    free,
                })
            }
        })
        .collect()
}

fn addresses(first: &IP_ADDR_STRING) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut node: *const IP_ADDR_STRING = first;
    while !node.is_null() && out.len() < 8 {
        // SAFETY: the list lives in the buffer the system filled.
        let n = unsafe { &*node };
        let ip = ansi(&n.IpAddress);
        if !ip.is_empty() && ip != "0.0.0.0" {
            out.push((ip, ansi(&n.IpMask)));
        }
        node = n.Next;
    }
    out
}

fn dns_servers() -> Vec<String> {
    let mut size = 0u32;
    // SAFETY: the first call only reports the size.
    unsafe { GetNetworkParams(null_mut(), &mut size) };
    if size == 0 || size > 1 << 20 {
        return Vec::new();
    }
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    let info = buf.as_mut_ptr().cast();
    // SAFETY: the buffer is aligned and holds `size` bytes.
    unsafe {
        if GetNetworkParams(info, &mut size) != 0 {
            return Vec::new();
        }
        addresses(&(*info).DnsServerList).into_iter().map(|(ip, _)| ip).collect()
    }
}

pub fn adapters() -> Vec<Adapter> {
    let mut size = 0u32;
    // SAFETY: the first call only reports the size.
    unsafe { GetAdaptersInfo(null_mut(), &mut size) };
    if size == 0 || size > 1 << 20 {
        return Vec::new();
    }
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    let first: *mut IP_ADAPTER_INFO = buf.as_mut_ptr().cast();
    // SAFETY: the buffer is aligned and holds `size` bytes.
    if unsafe { GetAdaptersInfo(first, &mut size) } != 0 {
        return Vec::new();
    }
    let dns = dns_servers();
    let mut out = Vec::new();
    let mut node: *const IP_ADAPTER_INFO = first;
    while !node.is_null() && out.len() < 8 {
        // SAFETY: the list lives in `buf`.
        let a = unsafe { &*node };
        let ips = addresses(&a.IpAddressList);
        let connected = !ips.is_empty();
        let mut rows = Vec::new();
        for (ip, mask) in ips {
            rows.push(("IP 주소".to_string(), ip));
            rows.push(("서브넷 마스크".to_string(), mask));
        }
        if let Some((gateway, _)) = addresses(&a.GatewayList).into_iter().next() {
            rows.push(("라우터".to_string(), gateway));
        }
        if connected && !dns.is_empty() {
            rows.push(("DNS".to_string(), dns.join(", ")));
        }
        let mac: Vec<String> = a.Address.iter().take(a.AddressLength as usize).map(|b| format!("{b:02X}")).collect();
        if !mac.is_empty() {
            rows.push(("하드웨어 주소".to_string(), mac.join(":")));
        }
        rows.push(("주소 받기".to_string(), if a.DhcpEnabled != 0 { "자동(DHCP)" } else { "직접 입력" }.to_string()));
        let name = ansi(&a.Description);
        out.push(Adapter {
            name: if name.is_empty() { "이더넷".to_string() } else { name },
            connected,
            rows,
            renew: (a.DhcpEnabled != 0).then_some(a.Index),
        });
        node = a.Next;
    }
    out
}

/// Asks for a new DHCP lease; the Win32 error on failure.
pub fn renew(index: u32) -> Result<(), u32> {
    // SAFETY: an all-zero map is valid; only the index is read.
    let mut map: IP_ADAPTER_INDEX_MAP = unsafe { zeroed() };
    map.Index = index;
    match unsafe { IpRenewAddress(&map) } {
        0 => Ok(()),
        e => Err(e),
    }
}

fn cpu_name() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::__cpuid;
        // SAFETY: CPUID exists on every x86-64 processor.
        #[allow(unused_unsafe)]
        let leaf = |n| unsafe { __cpuid(n) };
        if leaf(0x8000_0000).eax >= 0x8000_0004 {
            let bytes: Vec<u8> = (0x8000_0002u32..=0x8000_0004)
                .flat_map(|n| {
                    let r = leaf(n);
                    [r.eax, r.ebx, r.ecx, r.edx].into_iter().flat_map(u32::to_le_bytes)
                })
                .collect();
            let n = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
            return String::from_utf8_lossy(&bytes[..n]).split_whitespace().collect::<Vec<_>>().join(" ");
        }
    }
    "x86-64".to_string()
}

fn gib(bytes: u64) -> String {
    format!("{:.1}GB", bytes as f64 / (1u64 << 30) as f64)
}

/// The rows of "이 컴퓨터".
pub fn about() -> Vec<(String, String)> {
    let mut rows = vec![("운영체제".to_string(), "ShizukuOS".to_string())];
    let mut name = [0u16; 64];
    let mut n = name.len() as u32;
    // SAFETY: n is the buffer's length.
    if unsafe { GetComputerNameW(name.as_mut_ptr(), &mut n) } != 0 {
        rows.push(("컴퓨터 이름".to_string(), from_wide(&name)));
    }
    rows.push(("프로세서".to_string(), cpu_name()));
    // SAFETY: both structures are sized as the system expects.
    unsafe {
        let mut info: SYSTEM_INFO = zeroed();
        GetNativeSystemInfo(&mut info);
        rows.push(("논리 프로세서".to_string(), format!("{}개", info.dwNumberOfProcessors)));
        let mut memory: MEMORYSTATUSEX = zeroed();
        memory.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut memory) != 0 {
            rows.push(("메모리".to_string(), format!("{} (사용 가능 {})", gib(memory.ullTotalPhys), gib(memory.ullAvailPhys))));
        }
        type RtlGetVersion = unsafe extern "system" fn(*mut OSVERSIONINFOW) -> i32;
        if let Some(f) = ntdll(c"RtlGetVersion") {
            let call: RtlGetVersion = std::mem::transmute(f);
            let mut v: OSVERSIONINFOW = zeroed();
            v.dwOSVersionInfoSize = size_of::<OSVERSIONINFOW>() as u32;
            if call(&mut v) >= 0 {
                rows.push((
                    "Windows API 버전".to_string(),
                    format!("{}.{} (빌드 {})", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber),
                ));
            }
        }
    }
    rows
}
