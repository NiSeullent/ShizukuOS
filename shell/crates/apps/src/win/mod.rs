//! The Win32 side of both windows: one captionless layered top-level window
//! per process, painted from a premultiplied pixmap.
//!
//! An [`App`] never calls anything that sends a message back to its own window
//! while it is borrowed; what would (minimize, zoom, close) is queued as a
//! [`Chrome`] request and carried out afterwards.

pub mod bluetooth;
pub mod files;
pub mod settings;
mod shell;
pub(crate) mod sys;

use std::cell::{Cell, RefCell};
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::time::Instant;

use macrust_ui::Mods;
use macrust_ui::text::{Face, Text};
use macrust_ui::tiny_skia::{Color, Pixmap};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    AC_SRC_ALPHA, AC_SRC_OVER, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BLENDFUNCTION, BeginPaint, CreateCompatibleDC,
    CreateDIBSection, DIB_RGB_COLORS, DeleteObject, EndPaint, HBITMAP, HDC, PAINTSTRUCT, SelectObject,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_CONTROL, VK_F4, VK_MENU,
    VK_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// In Win32_UI_Controls, a feature not otherwise needed.
const WM_MOUSELEAVE: u32 = 0x02A3;
const TIMER_ANIM: usize = 1;
const EDGE: i32 = 6;

// From ole32: windows-sys would bind it to combase, which does not export it here.
#[link(name = "ole32")]
unsafe extern "system" {
    pub(crate) fn CoTaskMemFree(block: *const core::ffi::c_void);
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// A rectangle of the window the compositor should put glass behind
/// (`DWM_SHZ_GLASS`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Glass {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub radius: u32,
    pub material: u32,
    pub tint: u32,
    pub flags: u32,
}

/// Sidebar or panel glass.
pub const GLASS_REGULAR: u32 = 0;
pub const GLASS_DARK: u32 = 1;
pub const GLASS_LIGHT: u32 = 2;
/// The window draws its own edge; the compositor adds none.
pub const GLASS_NO_RIM: u32 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Chrome {
    Close,
    Minimize,
    Zoom,
}

/// Both windows read what they need of it.
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub enum Input {
    Move { x: f32, y: f32, mods: Mods, held: bool },
    Down { x: f32, y: f32, mods: Mods, double: bool },
    Up { x: f32, y: f32, mods: Mods },
    RightDown { x: f32, y: f32, mods: Mods },
    RightUp { x: f32, y: f32, mods: Mods },
    Leave,
    /// The capture was taken away: nothing stays held.
    Cancel,
    /// In wheel units of 120 per notch, positive away from the user.
    Wheel { delta: f32, horizontal: bool, mods: Mods },
    Key { vk: u16, mods: Mods },
    Char(char),
    Active(bool),
    Timer(usize),
}

pub trait App {
    /// Client size in pixels. `framed` is false while maximized.
    fn resize(&mut self, w: u32, h: u32, rounded: bool);
    fn set_glass(&mut self, on: bool);
    fn glass(&self) -> Vec<Glass>;
    fn draw(&mut self, pm: &mut Pixmap);
    fn input(&mut self, input: Input);
    fn is_caption(&mut self, x: f32, y: f32) -> bool;
    fn take_dirty(&mut self) -> bool;
    fn animating(&self) -> bool;
    fn tick(&mut self, dt: f32);
    fn take_chrome(&mut self) -> Vec<Chrome>;
    /// A registered or application message.
    fn message(&mut self, _msg: u32, _wp: WPARAM, _lp: LPARAM) {}
}

struct Surface {
    dc: HDC,
    bmp: HBITMAP,
    bits: *mut u32,
    size: (i32, i32),
    pm: Pixmap,
}

impl Surface {
    fn prepare(&mut self, w: i32, h: i32) -> bool {
        if self.size == (w, h) {
            return true;
        }
        // SAFETY: the DC and bitmap belong to this surface; the old bitmap is
        // deleted only after another one is selected.
        unsafe {
            let mut bmi: BITMAPINFO = zeroed();
            bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = w;
            bmi.bmiHeader.biHeight = -h;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;
            let mut bits = null_mut();
            let bmp = CreateDIBSection(self.dc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            let Some(pm) = Pixmap::new(w as u32, h as u32) else { return false };
            if bmp.is_null() || bits.is_null() {
                return false;
            }
            SelectObject(self.dc, bmp);
            if !self.bmp.is_null() {
                DeleteObject(self.bmp);
            }
            self.bmp = bmp;
            self.bits = bits.cast();
            self.pm = pm;
            self.size = (w, h);
        }
        true
    }

    fn present(&self, hwnd: HWND) {
        let (w, h) = self.size;
        if self.bits.is_null() {
            return;
        }
        // SAFETY: the DIB holds exactly w * h 32-bit pixels.
        let dst = unsafe { std::slice::from_raw_parts_mut(self.bits, (w * h) as usize) };
        for (d, s) in dst.iter_mut().zip(self.pm.data().chunks_exact(4)) {
            // Premultiplied RGBA to premultiplied BGRA.
            *d = u32::from_le_bytes([s[2], s[1], s[0], s[3]]);
        }
        let size = SIZE { cx: w, cy: h };
        let src = POINT { x: 0, y: 0 };
        let blend =
            BLENDFUNCTION { BlendOp: AC_SRC_OVER as u8, BlendFlags: 0, SourceConstantAlpha: 255, AlphaFormat: AC_SRC_ALPHA as u8 };
        // SAFETY: a null destination point leaves the window where it is.
        unsafe {
            UpdateLayeredWindow(hwnd, null_mut(), null(), &size, self.dc, &src, 0, &blend, ULW_ALPHA);
        }
    }
}

type SetGlass = unsafe extern "system" fn(HWND, *const Glass, u32) -> i32;

thread_local! {
    static APP: RefCell<Option<Box<dyn App>>> = const { RefCell::new(None) };
    static SURFACE: RefCell<Option<Surface>> = const { RefCell::new(None) };
    static SET_GLASS: Cell<Option<SetGlass>> = const { Cell::new(None) };
    static SENT_GLASS: RefCell<Vec<Glass>> = const { RefCell::new(Vec::new()) };
    static MIN_SIZE: Cell<(i32, i32)> = const { Cell::new((320, 240)) };
    static TICK: Cell<Option<Instant>> = const { Cell::new(None) };
    static SURROGATE: Cell<u16> = const { Cell::new(0) };
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    /// A repaint was asked for while the app was borrowed.
    static PENDING: Cell<bool> = const { Cell::new(false) };
}

pub struct Spec {
    pub class: &'static str,
    pub title: &'static str,
    pub size: (i32, i32),
    pub min: (i32, i32),
}

/// Creates the window and runs its message loop until it closes.
pub fn run(spec: Spec, make: impl FnOnce(HWND) -> Box<dyn App>) {
    let class = wide(spec.class);
    let title = wide(spec.title);
    MIN_SIZE.set(spec.min);
    // SAFETY: plain window creation; every pointer outlives its call.
    unsafe {
        let instance = GetModuleHandleW(null());
        let mut wc: WNDCLASSEXW = zeroed();
        wc.cbSize = size_of::<WNDCLASSEXW>() as u32;
        wc.style = CS_DBLCLKS;
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = instance;
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.lpszClassName = class.as_ptr();
        RegisterClassExW(&wc);

        let mut work: RECT = zeroed();
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut work).cast(), 0) == 0 || work.right <= work.left {
            work = RECT { left: 0, top: 0, right: GetSystemMetrics(SM_CXSCREEN), bottom: GetSystemMetrics(SM_CYSCREEN) };
        }
        let w = spec.size.0.min(work.right - work.left);
        let h = spec.size.1.min(work.bottom - work.top);
        let x = work.left + (work.right - work.left - w) / 2;
        let y = work.top + (work.bottom - work.top - h) / 2;
        let hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_APPWINDOW,
            class.as_ptr(),
            title.as_ptr(),
            // No WS_THICKFRAME: ShizukuOS would inset the client area by it
            // whatever WM_NCCALCSIZE says. Edge resizing is started below.
            WS_POPUP | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU,
            x,
            y,
            w,
            h,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            return;
        }
        let dc = CreateCompatibleDC(null_mut());
        SURFACE.set(Some(Surface { dc, bmp: null_mut(), bits: null_mut(), size: (0, 0), pm: Pixmap::new(1, 1).expect("1x1") }));
        let glass = load_glass();
        // Zero rectangles clears the glass; succeeding means it is there.
        let has_glass = glass.filter(|f| f(hwnd, null(), 0) >= 0);
        SET_GLASS.set(has_glass);
        let mut app = make(hwnd);
        app.set_glass(has_glass.is_some());
        APP.set(Some(app));
        flush(hwnd, true);
        ShowWindow(hwnd, SW_SHOWNORMAL);
        SetForegroundWindow(hwnd);
        flush(hwnd, true);

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    APP.set(None);
}

fn load_glass() -> Option<SetGlass> {
    let dll = wide("dwmapi.dll");
    // SAFETY: the export, when present, has the documented signature.
    unsafe {
        let lib = LoadLibraryW(dll.as_ptr());
        if lib.is_null() {
            return None;
        }
        let f = GetProcAddress(lib, c"DwmShzSetGlass".as_ptr().cast())?;
        Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, SetGlass>(f))
    }
}

fn with_app<R>(f: impl FnOnce(&mut dyn App) -> R) -> Option<R> {
    APP.with(|cell| cell.try_borrow_mut().ok().and_then(|mut a| a.as_mut().map(|a| f(a.as_mut()))))
}

fn send(hwnd: HWND, input: Input) {
    with_app(|a| a.input(input));
    flush(hwnd, false);
}

/// Carries out the window requests and repaints what changed.
fn flush(hwnd: HWND, force: bool) {
    let Some(chrome) = with_app(|a| a.take_chrome()) else {
        PENDING.set(true);
        return;
    };
    for c in chrome {
        // SAFETY: our own window.
        unsafe {
            match c {
                Chrome::Close => {
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
                Chrome::Minimize => {
                    ShowWindow(hwnd, SW_MINIMIZE);
                }
                Chrome::Zoom => {
                    ShowWindow(hwnd, if IsZoomed(hwnd) != 0 { SW_RESTORE } else { SW_MAXIMIZE });
                }
            }
        }
    }
    // SAFETY: our own window.
    let (w, h, zoomed) = unsafe {
        if IsIconic(hwnd) != 0 {
            return;
        }
        // The window's size, not the client's: the whole window is drawn
        // (WM_NCCALCSIZE), and present() sets the window to the size drawn, so
        // any client inset would shrink it on every frame (seen on ShizukuOS).
        let mut r: RECT = zeroed();
        GetWindowRect(hwnd, &mut r);
        (r.right - r.left, r.bottom - r.top, IsZoomed(hwnd) != 0)
    };
    if w <= 0 || h <= 0 {
        return;
    }
    let pending = PENDING.replace(false);
    let painted = SURFACE.with(|s| {
        let Ok(mut s) = s.try_borrow_mut() else { return None };
        let s = s.as_mut()?;
        let resized = s.size != (w, h);
        if !s.prepare(w, h) {
            return None;
        }
        with_app(|app| {
            if resized {
                app.resize(w as u32, h as u32, !zoomed);
            }
            let dirty = app.take_dirty();
            if !(dirty || resized || force || pending) {
                return (None, app.animating());
            }
            s.pm.fill(Color::TRANSPARENT);
            app.draw(&mut s.pm);
            (Some(app.glass()), app.animating())
        })
        .inspect(|(glass, _)| {
            if glass.is_some() {
                s.present(hwnd);
            }
        })
    });
    let Some((glass, animating)) = painted else { return };
    if let (Some(glass), Some(set)) = (glass, SET_GLASS.get()) {
        let changed = SENT_GLASS.with_borrow(|old| *old != glass);
        // SAFETY: the pointer and count describe the vector.
        if changed && unsafe { set(hwnd, glass.as_ptr(), glass.len() as u32) } >= 0 {
            SENT_GLASS.set(glass);
        }
    }
    // SAFETY: our own window and timer.
    unsafe {
        if animating {
            if TICK.get().is_none() {
                TICK.set(Some(Instant::now()));
                SetTimer(hwnd, TIMER_ANIM, 15, None);
            }
        } else if TICK.take().is_some() {
            KillTimer(hwnd, TIMER_ANIM);
        }
    }
}

fn mods() -> Mods {
    // SAFETY: reads this thread's key state.
    let down = |vk: u16| unsafe { GetKeyState(vk as i32) } < 0;
    Mods { ctrl: down(VK_CONTROL), shift: down(VK_SHIFT), alt: down(VK_MENU) }
}

fn point(lp: LPARAM) -> (i32, i32) {
    ((lp & 0xFFFF) as u16 as i16 as i32, ((lp >> 16) & 0xFFFF) as u16 as i16 as i32)
}

fn hit_test(hwnd: HWND, lp: LPARAM) -> LRESULT {
    let (sx, sy) = point(lp);
    let mut r: RECT = unsafe { zeroed() };
    // SAFETY: our own window.
    let zoomed = unsafe {
        GetWindowRect(hwnd, &mut r);
        IsZoomed(hwnd) != 0
    };
    if !zoomed {
        let left = sx < r.left + EDGE;
        let right = sx >= r.right - EDGE;
        let top = sy < r.top + EDGE;
        let bottom = sy >= r.bottom - EDGE;
        let code = match (left, right, top, bottom) {
            (true, _, true, _) => Some(HTTOPLEFT),
            (_, true, true, _) => Some(HTTOPRIGHT),
            (true, _, _, true) => Some(HTBOTTOMLEFT),
            (_, true, _, true) => Some(HTBOTTOMRIGHT),
            (true, ..) => Some(HTLEFT),
            (_, true, ..) => Some(HTRIGHT),
            (_, _, true, _) => Some(HTTOP),
            (_, _, _, true) => Some(HTBOTTOM),
            _ => None,
        };
        if let Some(c) = code {
            return c as LRESULT;
        }
    }
    let (x, y) = ((sx - r.left) as f32, (sy - r.top) as f32);
    if with_app(|a| a.is_caption(x, y)) == Some(true) { HTCAPTION as LRESULT } else { HTCLIENT as LRESULT }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let client = || {
        let (x, y) = point(lp);
        (x as f32, y as f32)
    };
    match msg {
        WM_NCCALCSIZE if wp != 0 => 0,
        WM_NCHITTEST => hit_test(hwnd, lp),
        WM_NCLBUTTONDOWN if (HTLEFT..=HTBOTTOMRIGHT).contains(&(wp as u32)) => {
            let edge = wp as u32 - HTLEFT + WMSZ_LEFT;
            // SAFETY: the system's own sizing loop on our window.
            unsafe { DefWindowProcW(hwnd, WM_SYSCOMMAND, (SC_SIZE | edge) as WPARAM, lp) }
        }
        WM_SIZING => {
            // SAFETY: lp points at the rectangle being proposed.
            let r = unsafe { &mut *(lp as *mut RECT) };
            let (w, h) = MIN_SIZE.get();
            let edge = wp as u32;
            if r.right - r.left < w {
                if matches!(edge, WMSZ_LEFT | WMSZ_TOPLEFT | WMSZ_BOTTOMLEFT) {
                    r.left = r.right - w;
                } else {
                    r.right = r.left + w;
                }
            }
            if r.bottom - r.top < h {
                if matches!(edge, WMSZ_TOP | WMSZ_TOPLEFT | WMSZ_TOPRIGHT) {
                    r.top = r.bottom - h;
                } else {
                    r.bottom = r.top + h;
                }
            }
            1
        }
        WM_GETMINMAXINFO => {
            // SAFETY: lp points at the system's MINMAXINFO.
            let info = unsafe { &mut *(lp as *mut MINMAXINFO) };
            let (w, h) = MIN_SIZE.get();
            info.ptMinTrackSize = POINT { x: w, y: h };
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            // SAFETY: validates our own window.
            unsafe {
                let mut ps: PAINTSTRUCT = zeroed();
                BeginPaint(hwnd, &mut ps);
                EndPaint(hwnd, &ps);
            }
            flush(hwnd, true);
            0
        }
        WM_SIZE => {
            flush(hwnd, false);
            0
        }
        WM_ACTIVATE => {
            send(hwnd, Input::Active((wp & 0xFFFF) as u32 != WA_INACTIVE));
            unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
        }
        WM_MOUSEMOVE => {
            if !TRACKING.get() {
                let mut t = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                // SAFETY: our own window.
                unsafe { TrackMouseEvent(&mut t) };
                TRACKING.set(true);
            }
            let (x, y) = client();
            send(hwnd, Input::Move { x, y, mods: mods(), held: wp & 0x0001 != 0 });
            0
        }
        WM_MOUSELEAVE => {
            TRACKING.set(false);
            send(hwnd, Input::Leave);
            0
        }
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            // SAFETY: our own window.
            unsafe { SetCapture(hwnd) };
            let (x, y) = client();
            send(hwnd, Input::Down { x, y, mods: mods(), double: msg == WM_LBUTTONDBLCLK });
            0
        }
        WM_LBUTTONUP => {
            let (x, y) = client();
            send(hwnd, Input::Up { x, y, mods: mods() });
            // SAFETY: releases the capture taken above.
            unsafe { ReleaseCapture() };
            0
        }
        WM_RBUTTONDOWN | WM_RBUTTONDBLCLK => {
            let (x, y) = client();
            send(hwnd, Input::RightDown { x, y, mods: mods() });
            0
        }
        WM_RBUTTONUP => {
            let (x, y) = client();
            send(hwnd, Input::RightUp { x, y, mods: mods() });
            0
        }
        WM_CAPTURECHANGED => {
            send(hwnd, Input::Cancel);
            0
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
            let delta = ((wp >> 16) & 0xFFFF) as u16 as i16 as f32;
            send(hwnd, Input::Wheel { delta, horizontal: msg == WM_MOUSEHWHEEL, mods: mods() });
            0
        }
        WM_KEYDOWN => {
            send(hwnd, Input::Key { vk: wp as u16, mods: mods() });
            0
        }
        WM_SYSKEYDOWN if wp as u16 != VK_F4 && wp as u32 != 0x20 => {
            send(hwnd, Input::Key { vk: wp as u16, mods: mods() });
            0
        }
        WM_SYSCHAR if wp as u32 != 0x20 => 0,
        WM_CHAR => {
            let unit = wp as u16;
            let c = match unit {
                0xD800..=0xDBFF => {
                    SURROGATE.set(unit);
                    None
                }
                0xDC00..=0xDFFF => char::decode_utf16([SURROGATE.take(), unit]).next().and_then(Result::ok),
                _ => char::from_u32(unit as u32),
            };
            // Backspace (and Ctrl+Backspace) are editing characters: the
            // Korean IME takes a composed syllable back with one.
            if let Some(c) = c.filter(|&c| !c.is_control() || c == '\u{8}' || c == '\u{7f}') {
                send(hwnd, Input::Char(c));
            }
            0
        }
        WM_TIMER => {
            if wp == TIMER_ANIM {
                if let Some(before) = TICK.get() {
                    let now = Instant::now();
                    TICK.set(Some(now));
                    let dt = now.duration_since(before).as_secs_f32().min(0.1);
                    with_app(|a| a.tick(dt));
                }
                flush(hwnd, false);
            } else {
                send(hwnd, Input::Timer(wp));
            }
            0
        }
        WM_DESTROY => {
            // SAFETY: ends this thread's loop.
            unsafe { PostQuitMessage(0) };
            0
        }
        m if m >= WM_APP => {
            if with_app(|a| a.message(m, wp, lp)).is_none() {
                // Borrowed: deliver it again once the call in progress is done.
                // SAFETY: our own window.
                unsafe { PostMessageW(hwnd, m, wp, lp) };
            }
            flush(hwnd, false);
            // SAFETY: system messages in this range keep their default.
            unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
        }
        // SAFETY: everything else is the system's.
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

/// Pretendard as the design system installs it, then whatever Korean face the
/// image has, then the bundled Inter.
pub fn fonts() -> Text {
    let load = |name: &str| -> Option<Face> {
        let data = std::fs::read(format!(r"C:\SHZ\FONTS\{name}")).ok()?;
        Face::from_static(data.leak())
    };
    let pretendard = (|| {
        Some(Text::new(load("Pretendard-Regular.otf")?, load("Pretendard-Medium.otf")?, load("Pretendard-SemiBold.otf")?))
    })();
    let mut text = pretendard.unwrap_or_else(Text::bundled);
    for name in ["NotoSansKR.otf", "NotoSans.ttf"] {
        if let Some(face) = load(name) {
            text.add_fallback(face);
        }
    }
    text
}

pub(crate) fn ticks_ms() -> u64 {
    // SAFETY: no arguments, no failure.
    unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
}
