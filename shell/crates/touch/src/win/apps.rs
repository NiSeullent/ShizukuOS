//! Application windows in tablet mode: maximised, two side by side, or moved
//! up while the keyboard is open.

use std::collections::HashSet;

use macrust_ui::WinRect;
use macrust_ui::gfx::{fill, rgba, surface};
use shz_overlay::surface::Surface;
use shz_overlay::win as sys;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::Input::Touch::{
    CloseTouchInputHandle, GetTouchInputInfo, HTOUCHINPUT, REGISTER_TOUCH_WINDOW_FLAGS, RegisterTouchWindow,
    TOUCHEVENTF_UP, TOUCHINPUT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GW_OWNER, GWL_EXSTYLE, GWL_STYLE, GetForegroundWindow, GetWindow, GetWindowLongW, GetWindowRect,
    GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, IsZoomed, MA_NOACTIVATE, PostMessageW, SC_MAXIMIZE,
    SC_RESTORE, SPI_GETWORKAREA, SW_RESTORE, SWP_NOACTIVATE, SWP_NOZORDER, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
    SetForegroundWindow, SetWindowPos, ShowWindow, SystemParametersInfoW, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEACTIVATE,
    WM_MOUSEMOVE, WM_SYSCOMMAND, WM_TOUCH, WS_CAPTION, WS_EX_APPWINDOW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_MAXIMIZEBOX, WS_THICKFRAME,
};
use windows::core::{BOOL, PCWSTR, w};

pub const DIVIDER_CLASS: PCWSTR = w!("ShzSplitDivider");
const DIVIDER_W: i32 = 16;

/// Programs' main windows, front to back: what tablet mode arranges.
pub fn app_windows() -> Vec<HWND> {
    unsafe extern "system" fn each(hwnd: HWND, lp: LPARAM) -> BOOL {
        // SAFETY: lp is the vector below, alive during the enumeration.
        unsafe {
            let list = &mut *(lp.0 as *mut Vec<HWND>);
            let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
            let ex = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
            let mut pid = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if IsWindowVisible(hwnd).as_bool()
                && !IsIconic(hwnd).as_bool()
                && GetWindow(hwnd, GW_OWNER).map(|o| o.is_invalid()).unwrap_or(true)
                // A framed window that can be resized, or an application that draws its own frame and can be
                // maximised (Settings and Files have no caption style).
                && (style & WS_CAPTION.0 == WS_CAPTION.0 && style & (WS_THICKFRAME.0 | WS_MAXIMIZEBOX.0) != 0
                    || ex & WS_EX_APPWINDOW.0 != 0 && style & WS_MAXIMIZEBOX.0 != 0)
                && ex & (WS_EX_TOOLWINDOW.0 | WS_EX_NOACTIVATE.0) == 0
                && pid != GetCurrentProcessId()
            {
                list.push(hwnd);
            }
        }
        true.into()
    }
    let mut list: Vec<HWND> = Vec::new();
    // SAFETY: the callback only runs during the call.
    unsafe {
        let _ = EnumWindows(Some(each), LPARAM(&mut list as *mut _ as isize));
    }
    list
}

fn command(hwnd: HWND, sc: u32) {
    // SAFETY: posting to another program's window.
    unsafe {
        let _ = PostMessageW(Some(hwnd), WM_SYSCOMMAND, WPARAM(sc as usize), LPARAM(0));
    }
}

/// Maximises each window once, when it appears.
pub fn maximize_new(done: &mut HashSet<isize>, split: Option<&Split>) {
    let windows = app_windows();
    done.retain(|&h| unsafe { IsWindow(Some(HWND(h as *mut _))) }.as_bool());
    for h in windows {
        if split.is_some_and(|s| s.holds(h)) {
            continue;
        }
        if done.insert(h.0 as isize) && !unsafe { IsZoomed(h) }.as_bool() {
            command(h, SC_MAXIMIZE);
        }
    }
}

/// A new screen size or work area leaves maximised windows where they were: maximise them again.
pub fn refit(done: &HashSet<isize>) {
    for &h in done {
        let h = HWND(h as *mut _);
        // SAFETY: plain queries.
        if unsafe { IsWindow(Some(h)).as_bool() && IsZoomed(h).as_bool() } {
            command(h, SC_RESTORE);
            command(h, SC_MAXIMIZE);
        }
    }
}

pub fn restore_all(done: &mut HashSet<isize>) {
    for h in done.drain() {
        let h = HWND(h as *mut _);
        // SAFETY: plain queries.
        if unsafe { IsWindow(Some(h)).as_bool() && IsZoomed(h).as_bool() } {
            command(h, SC_RESTORE);
        }
    }
}

pub fn work_area(screen: (i32, i32)) -> RECT {
    let mut r = RECT { left: 0, top: 0, right: screen.0, bottom: screen.1 };
    // SAFETY: r is a RECT.
    unsafe {
        let _ = SystemParametersInfoW(SPI_GETWORKAREA, 0, Some(&mut r as *mut _ as *mut _), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0));
    }
    r
}

fn place(h: HWND, x: i32, y: i32, w: i32, height: i32) {
    // SAFETY: moving another program's window.
    unsafe {
        if IsZoomed(h).as_bool() {
            let _ = ShowWindow(h, SW_RESTORE);
        }
        let _ = SetWindowPos(h, None, x, y, w, height, SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

/// A window made shorter so that the keyboard does not cover it.
pub struct Lifted {
    hwnd: HWND,
    rect: RECT,
    zoomed: bool,
}

pub fn lift_above(top: i32, ours: HWND) -> Option<Lifted> {
    // SAFETY: plain queries.
    let front = unsafe { GetForegroundWindow() };
    if front == ours || !app_windows().contains(&front) {
        return None;
    }
    let mut r = RECT::default();
    unsafe { GetWindowRect(front, &mut r) }.ok()?;
    if r.bottom <= top {
        return None;
    }
    let zoomed = unsafe { IsZoomed(front) }.as_bool();
    let y = r.top.max(0).min(top - 160);
    place(front, r.left.max(0), y, r.right - r.left.max(0), top - y);
    Some(Lifted { hwnd: front, rect: r, zoomed })
}

impl Lifted {
    pub fn restore(self) {
        // SAFETY: plain queries and posts.
        if !unsafe { IsWindow(Some(self.hwnd)) }.as_bool() {
            return;
        }
        let r = self.rect;
        place(self.hwnd, r.left, r.top, r.right - r.left, r.bottom - r.top);
        if self.zoomed {
            command(self.hwnd, SC_MAXIMIZE);
        }
    }
}

/// Two programs side by side with a divider that can be dragged.
pub struct Split {
    left: HWND,
    right: HWND,
    work: RECT,
    x: i32,
    bar: Surface,
    dragging: bool,
}

impl Split {
    /// The window in front goes left, the next one right.
    pub fn begin(work: RECT, _owner: HWND) -> Option<Split> {
        let windows = app_windows();
        let [left, right, ..] = windows[..] else { return None };
        let bar = Surface::new(DIVIDER_CLASS, "ShizukuOS Split", WS_EX_NOACTIVATE, true);
        // SAFETY: our own window.
        unsafe {
            let _ = RegisterTouchWindow(bar.hwnd, REGISTER_TOUCH_WINDOW_FLAGS(0));
        }
        let mut s = Split { left, right, work, x: (work.left + work.right) / 2, bar, dragging: false };
        s.arrange();
        // SAFETY: bring both above the others, the left one active.
        unsafe {
            let _ = SetForegroundWindow(right);
            let _ = SetForegroundWindow(left);
        }
        s.bar.raise();
        sys::log("SHZ-TOUCH", "split view");
        Some(s)
    }

    pub fn divider(&self) -> HWND {
        self.bar.hwnd
    }

    pub fn holds(&self, h: HWND) -> bool {
        h == self.left || h == self.right
    }

    pub fn alive(&self) -> bool {
        // SAFETY: plain queries.
        [self.left, self.right].iter().all(|&h| unsafe { IsWindow(Some(h)).as_bool() && !IsIconic(h).as_bool() })
    }

    fn arrange(&mut self) {
        let w = self.work;
        let half = DIVIDER_W / 2;
        place(self.left, w.left, w.top, self.x - half - w.left, w.bottom - w.top);
        place(self.right, self.x + half, w.top, w.right - self.x - half, w.bottom - w.top);
        self.draw();
    }

    fn draw(&mut self) {
        let h = self.work.bottom - self.work.top;
        self.bar.prepare(WinRect { x: self.x - DIVIDER_W / 2, y: self.work.top, w: DIVIDER_W, h });
        if let Some(p) = surface(0.0, 0.0, DIVIDER_W as f32, h as f32, 0.0) {
            fill(&mut self.bar.pm, &p, rgba(20, 20, 24, 0.55));
        }
        if let Some(p) = surface(5.0, h as f32 / 2.0 - 28.0, 6.0, 56.0, 3.0) {
            fill(&mut self.bar.pm, &p, rgba(255, 255, 255, 0.9));
        }
        self.bar.present();
    }

    fn drag(&mut self, x: i32) {
        self.x = x.clamp(self.work.left + 40, self.work.right - 40);
        self.draw();
    }

    /// Near an edge: that side closes and the other fills the screen.
    fn drop_at(&mut self) {
        self.dragging = false;
        let w = self.work.right - self.work.left;
        if self.x - self.work.left < w / 6 {
            command(self.right, SC_MAXIMIZE);
            self.close_bar(self.right);
        } else if self.work.right - self.x < w / 6 {
            command(self.left, SC_MAXIMIZE);
            self.close_bar(self.left);
        } else {
            self.arrange();
        }
    }

    fn close_bar(&mut self, keep: HWND) {
        self.bar.hide();
        // With both sides the same window, `alive` still holds and `holds`
        // excludes only it; the next gesture starts over.
        self.left = keep;
        self.right = keep;
    }

    /// Both back to full screen.
    pub fn end(mut self) {
        self.bar.hide();
        for h in [self.left, self.right] {
            // SAFETY: plain query.
            if unsafe { IsWindow(Some(h)) }.as_bool() {
                command(h, SC_MAXIMIZE);
            }
        }
    }

    pub fn message(&mut self, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
        match msg {
            WM_TOUCH => {
                let mut t = [TOUCHINPUT::default(); 10];
                let n = (wp.0 & 0xffff).min(10);
                let h = HTOUCHINPUT(lp.0 as *mut _);
                // SAFETY: room for n contacts.
                if n > 0 && unsafe { GetTouchInputInfo(h, &mut t[..n], size_of::<TOUCHINPUT>() as i32) }.is_ok() {
                    if t[0].dwFlags.0 & TOUCHEVENTF_UP.0 != 0 {
                        self.drop_at();
                    } else {
                        self.drag(t[0].x / 100);
                    }
                }
                // SAFETY: the handle of this message.
                unsafe {
                    let _ = CloseTouchInputHandle(h);
                }
            }
            WM_LBUTTONDOWN => {
                self.dragging = true;
                // SAFETY: our own window.
                unsafe { windows::Win32::UI::Input::KeyboardAndMouse::SetCapture(self.bar.hwnd) };
            }
            WM_MOUSEMOVE if self.dragging => {
                let (x, _) = sys::point(lp);
                self.drag(self.x - DIVIDER_W / 2 + x);
            }
            WM_LBUTTONUP if self.dragging => {
                // SAFETY: releases our own capture.
                unsafe {
                    let _ = windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();
                }
                self.drop_at();
            }
            WM_MOUSEACTIVATE => return Some(LRESULT(MA_NOACTIVATE as isize)),
            _ => return None,
        }
        Some(LRESULT(0))
    }
}
