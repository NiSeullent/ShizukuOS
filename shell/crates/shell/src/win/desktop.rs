//! The desktop window: the wallpaper, painted normally (not layered) so the
//! compositor copies it instead of blending a whole screen.

use macrust_ui::tiny_skia::Pixmap;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BeginPaint, DIB_RGB_COLORS, EndPaint, InvalidateRect, PAINTSTRUCT, SetDIBitsToDevice,
    UpdateWindow,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, HWND_BOTTOM, SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,  SetWindowPos,
    ShowWindow, WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows::core::{PCWSTR, w};

use super::sys;

pub struct Desktop {
    pub hwnd: HWND,
    /// Top-down BGRX rows.
    bits: Vec<u8>,
    w: i32,
    h: i32,
}

impl Desktop {
    pub fn new(w: i32, h: i32) -> Self {
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW,
                super::surface::CLASS,
                w!("ShizukuOS Desktop"),
                WS_POPUP,
                0,
                0,
                w,
                h,
                None,
                None,
                GetModuleHandleW(PCWSTR::null()).ok().map(Into::into),
                None,
            )
        }
        .unwrap_or_default();
        Self { hwnd, bits: Vec::new(), w, h }
    }

    /// Registers as the shell window, below everything.
    pub fn show(&self) -> bool {
        unsafe {
            let registered = sys::set_shell_window(self.hwnd);
            let _ = ShowWindow(self.hwnd, SW_SHOWNOACTIVATE);
            let _ = SetWindowPos(self.hwnd, Some(HWND_BOTTOM), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            registered
        }
    }

    pub fn set_wallpaper(&mut self, pm: &Pixmap) {
        self.bits.clear();
        self.bits.extend(pm.data().chunks_exact(4).flat_map(|p| [p[2], p[1], p[0], 255]));
        self.w = pm.width() as i32;
        self.h = pm.height() as i32;
        unsafe {
            let _ = InvalidateRect(Some(self.hwnd), None, false);
            let _ = UpdateWindow(self.hwnd);
        }
    }

    pub fn paint(&self) -> bool {
        let mut ps = PAINTSTRUCT::default();
        unsafe {
            let dc = BeginPaint(self.hwnd, &mut ps);
            let mut lines = 0;
            if self.bits.len() == (self.w * self.h * 4) as usize {
                let bmi = BITMAPINFO {
                    bmiHeader: BITMAPINFOHEADER {
                        biSize: size_of::<BITMAPINFOHEADER>() as u32,
                        biWidth: self.w,
                        biHeight: -self.h,
                        biPlanes: 1,
                        biBitCount: 32,
                        biCompression: BI_RGB.0,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                lines = SetDIBitsToDevice(dc, 0, 0, self.w as u32, self.h as u32, 0, 0, 0, self.h as u32, self.bits.as_ptr().cast(), &bmi, DIB_RGB_COLORS);
            }
            let _ = EndPaint(self.hwnd, &ps);
            if lines == 0 {
                sys::log("desktop paint failed");
            }
            lines != 0
        }
    }
}
