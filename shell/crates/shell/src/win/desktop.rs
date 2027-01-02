//! The desktop window: the wallpaper, painted normally (not layered) so the
//! compositor copies it instead of blending a whole screen.

use macrust_ui::tiny_skia::Pixmap;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BeginPaint, DIB_RGB_COLORS, EndPaint, GetDC, HDC, PAINTSTRUCT, ReleaseDC, SetDIBitsToDevice,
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

    /// The screen changed: covers the new one. Nothing is drawn until the next picture arrives.
    pub fn resize(&mut self, w: i32, h: i32) {
        self.bits.clear();
        self.w = w;
        self.h = h;
        // SAFETY: the shell's own window.
        unsafe {
            let _ = SetWindowPos(self.hwnd, Some(HWND_BOTTOM), 0, 0, w, h, SWP_NOACTIVATE);
        }
    }

    /// Takes the new picture and draws it now; `false` if nothing was drawn.
    /// (A WM_PAINT sent while the shell is busy could not be served.)
    pub fn set_wallpaper(&mut self, pm: &Pixmap) -> bool {
        self.bits.clear();
        self.bits.extend(pm.data().chunks_exact(4).flat_map(|p| [p[2], p[1], p[0], 255]));
        self.w = pm.width() as i32;
        self.h = pm.height() as i32;
        unsafe {
            let dc = GetDC(Some(self.hwnd));
            let drawn = self.blit(dc);
            ReleaseDC(Some(self.hwnd), dc);
            drawn
        }
    }

    pub fn paint(&self) {
        let mut ps = PAINTSTRUCT::default();
        unsafe {
            let dc = BeginPaint(self.hwnd, &mut ps);
            self.blit(dc);
            let _ = EndPaint(self.hwnd, &ps);
        }
    }

    fn blit(&self, dc: HDC) -> bool {
        if self.bits.len() != (self.w * self.h * 4) as usize {
            return false;
        }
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
        // SAFETY: the rows are as large as the header says.
        let lines = unsafe {
            SetDIBitsToDevice(dc, 0, 0, self.w as u32, self.h as u32, 0, 0, 0, self.h as u32, self.bits.as_ptr().cast(), &bmi, DIB_RGB_COLORS)
        };
        if lines == 0 {
            sys::log("desktop paint failed");
        }
        lines != 0
    }
}
