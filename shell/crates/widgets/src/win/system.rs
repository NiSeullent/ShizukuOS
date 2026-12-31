//! What the widgets read from the system and from the person's files.

use std::path::PathBuf;
use std::rc::Rc;

use macrust_ui::gfx;
use macrust_ui::tiny_skia::{ColorU8, Pixmap};
use shz_overlay::settings;
use windows::Win32::Foundation::{FILETIME, HWND, RECT};
use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetLogicalDrives};
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime, GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::GetSystemTimes;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GetWindowTextW, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
};
use windows::core::{HSTRING, PCWSTR, w};

use crate::draw::{Battery, Drive};
use crate::provider::{self, Manifest};
use crate::store::MAX_FILE;
use crate::time::DateTime;

pub fn now() -> (DateTime, DateTime) {
    // SAFETY: plain queries.
    let (l, u) = unsafe { (GetLocalTime(), GetSystemTime()) };
    let dt = |t: windows::Win32::Foundation::SYSTEMTIME| DateTime {
        year: t.wYear as i32,
        month: (t.wMonth as u32).clamp(1, 12),
        day: (t.wDay as u32).clamp(1, 31),
        hour: t.wHour as u32,
        minute: t.wMinute as u32,
        second: t.wSecond as u32,
    };
    (dt(l), dt(u))
}

/// Processor load from the change of the system times.
#[derive(Default)]
pub struct Cpu {
    last: Option<(u64, u64)>,
}

impl Cpu {
    pub fn percent(&mut self) -> Option<u8> {
        let (mut idle, mut kernel, mut user) = (FILETIME::default(), FILETIME::default(), FILETIME::default());
        // SAFETY: three FILETIMEs to fill.
        unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)) }.ok()?;
        let n = |f: FILETIME| (f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64;
        let now = (n(idle), n(kernel) + n(user));
        let last = self.last.replace(now)?;
        let (idle, total) = (now.0.saturating_sub(last.0), now.1.saturating_sub(last.1));
        (total > 0).then(|| (100 - (idle.min(total) * 100 / total)) as u8)
    }
}

/// Used and total physical memory.
pub fn memory() -> (u64, u64) {
    let mut m = MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    // SAFETY: m has its size set.
    if unsafe { GlobalMemoryStatusEx(&mut m) }.is_err() {
        return (0, 0);
    }
    (m.ullTotalPhys.saturating_sub(m.ullAvailPhys), m.ullTotalPhys)
}

pub fn drives() -> Vec<Drive> {
    // SAFETY: a plain query.
    let mask = unsafe { GetLogicalDrives() };
    (2..26)
        .filter(|i| mask & (1 << i) != 0)
        .filter_map(|i| {
            let letter = (b'A' + i) as char;
            let (mut free, mut total) = (0u64, 0u64);
            // SAFETY: two counters to fill.
            unsafe { GetDiskFreeSpaceExW(&HSTRING::from(format!("{letter}:\\")), Some(&mut free), Some(&mut total), None) }.ok()?;
            (total > 0).then_some(Drive { letter, free, total })
        })
        .collect()
}

pub fn battery() -> Option<Battery> {
    let mut s = SYSTEM_POWER_STATUS::default();
    // SAFETY: s to fill.
    unsafe { GetSystemPowerStatus(&mut s) }.ok()?;
    // 128: no system battery; 255: unknown.
    if s.BatteryFlag == 128 || s.BatteryFlag == 255 {
        return None;
    }
    Some(Battery { percent: (s.BatteryLifePercent <= 100).then_some(s.BatteryLifePercent), charging: s.ACLineStatus == 1 })
}

pub fn music_window() -> Option<HWND> {
    // SAFETY: a plain search.
    unsafe { FindWindowW(w!("ShzMusic"), PCWSTR::null()) }.ok().filter(|h| !h.is_invalid())
}

pub fn title(h: HWND) -> String {
    let mut buf = [0u16; 300];
    // SAFETY: the buffer and its length.
    let n = unsafe { GetWindowTextW(h, &mut buf) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

pub fn work_area(screen: (i32, i32)) -> RECT {
    let mut r = RECT { left: 0, top: 0, right: screen.0, bottom: screen.1 };
    // SAFETY: r is a RECT.
    unsafe {
        let _ = SystemParametersInfoW(SPI_GETWORKAREA, 0, Some(&mut r as *mut _ as *mut _), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0));
    }
    r
}

/// A text file of the person's, cut at MAX_FILE; "" when there is none.
pub fn read(path: &PathBuf) -> String {
    use std::io::Read;
    let mut bytes = Vec::new();
    if let Ok(f) = std::fs::File::open(path) {
        let _ = f.take(MAX_FILE as u64).read_to_end(&mut bytes);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn profile_dir(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_else(|| "C:\\SHZ".into())).join(name)
}

/// The pictures a photo widget goes through: the person's, else the system's.
pub fn pictures(folder: &str) -> Vec<PathBuf> {
    let list = |dir: PathBuf| -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| {
                let ext = p.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
                matches!(ext.as_deref(), Some("jpg" | "jpeg" | "png"))
            })
            .take(500)
            .collect();
        v.sort();
        v
    };
    let own = list(if folder.is_empty() { profile_dir("Pictures") } else { PathBuf::from(folder) });
    if own.is_empty() && folder.is_empty() { list(PathBuf::from("C:\\SHZ\\WALL")) } else { own }
}

/// A picture at most `side` pixels wide or high. Files over 16 MiB and
/// pictures over 40 million pixels are skipped.
pub fn picture(path: &PathBuf, side: u32) -> Option<Rc<Pixmap>> {
    use zune_jpeg::JpegDecoder;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    if std::fs::metadata(path).ok()?.len() > 16 << 20 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let pm = if bytes.starts_with(&[0xff, 0xd8]) {
        let options = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGBA).set_max_width(8192).set_max_height(8192);
        let mut d = JpegDecoder::new_with_options(&bytes, options);
        let pixels = d.decode().ok()?;
        let info = d.info()?;
        let size = macrust_ui::tiny_skia::IntSize::from_wh(info.width as u32, info.height as u32)?;
        Pixmap::from_vec(pixels, size)?
    } else {
        // Width and height of the header, before the decoder allocates.
        let dim = |at: usize| bytes.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64);
        if dim(16)?.saturating_mul(dim(20)?) > 40_000_000 {
            return None;
        }
        Pixmap::decode_png(&bytes).ok()?
    };
    let pm = if pm.width() > side || pm.height() > side { gfx::shrink(&pm, side) } else { pm };
    // Opaque: the widget's card is the picture itself.
    let mut pm = pm;
    for p in pm.pixels_mut() {
        let c = p.demultiply();
        *p = ColorU8::from_rgba(c.red(), c.green(), c.blue(), 255).premultiply();
    }
    Some(Rc::new(pm))
}

/// The quick launch entries: the desktop's catalogue ids.
const PROGRAMS: [(&str, &str, &str, &str); 9] = [
    ("files", "파일", "C:\\SHZ\\SYS64\\SHZSHELL.EXE", "--files"),
    ("browser", "Terrasphere", "C:\\SHZ\\SYS64\\TERRASPHERE.EXE", ""),
    ("editor", "편집기", "C:\\SHZ\\SYS64\\EDITOR.EXE", ""),
    ("settings", "설정", "C:\\SHZ\\SYS64\\SHZSHELL.EXE", "--settings"),
    ("paint", "그림판", "C:\\SHZ\\SYS64\\PAINT.EXE", ""),
    ("calculator", "계산기", "C:\\SHZ\\SYS64\\CALC.EXE", ""),
    ("music", "음악", "C:\\SHZ\\SYS64\\MUSIC.EXE", ""),
    ("terminal", "터미널", "C:\\SHZ\\SYS64\\CMD.EXE", ""),
    ("taskmgr", "작업 관리자", "C:\\SHZ\\SYS64\\TASKMGR.EXE", ""),
];

pub struct Program {
    pub name: &'static str,
    pub exe: &'static str,
    pub args: &'static str,
    pub icon: Option<Rc<Pixmap>>,
}

/// `widgets.launch` (ids, comma separated) or the usual ones; those installed.
pub fn programs(choice: Option<&String>) -> Vec<Program> {
    let wanted: Vec<&str> = match choice {
        Some(s) => s.split(',').map(str::trim).collect(),
        None => PROGRAMS.iter().map(|p| p.0).collect(),
    };
    wanted
        .iter()
        .filter_map(|id| PROGRAMS.iter().find(|p| p.0 == *id))
        .filter(|p| std::path::Path::new(p.2).exists())
        .take(16)
        .map(|&(id, name, exe, args)| {
            let icon = [128, 256, 64]
                .iter()
                .find_map(|n| std::fs::read(format!("C:\\SHZ\\ICONS\\{id}_{n}.png")).ok())
                .and_then(|b| Pixmap::decode_png(&b).ok())
                .map(Rc::new);
            Program { name, exe, args, icon }
        })
        .collect()
}

/// The providers the system and the person have installed.
pub fn manifests() -> Vec<Manifest> {
    let mut out: Vec<Manifest> = Vec::new();
    for dir in [PathBuf::from("C:\\SHZ\\WIDGETS"), settings::data_dir().join("widgets")] {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten().take(64) {
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()).is_some_and(|x| x.eq_ignore_ascii_case("widget"))
                && let Some(m) = provider::manifest(&read(&path))
                && !out.iter().any(|o| o.id == m.id)
            {
                out.push(m);
            }
        }
    }
    out
}
