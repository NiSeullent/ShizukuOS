//! Shared by SHZTOUCH.EXE (tablet mode and the touch keyboard) and
//! SHZWIDGT.EXE (widgets): programs that draw with `macrust-ui` on layered
//! windows of their own, next to the desktop shell.

pub mod settings;

#[cfg(windows)]
pub mod surface;
#[cfg(windows)]
pub mod win;

use macrust_ui::text::{Face, Text};

/// Pretendard (Latin and Korean) from the system image, the bundled Inter when
/// it is missing, and the Noto faces for what neither has. The same faces as
/// the desktop shell.
pub fn fonts() -> Text {
    let dir = std::env::var("SHZ_FONT_DIR").unwrap_or_else(|_| "C:\\SHZ\\FONTS".into());
    let face = |name: &str| -> Option<Face> {
        // Read once for the life of the process.
        let data: &'static [u8] = Box::leak(std::fs::read(std::path::Path::new(&dir).join(name)).ok()?.into_boxed_slice());
        Face::from_static(data)
    };
    let mut text = match (face("Pretendard-Regular.otf"), face("Pretendard-Medium.otf"), face("Pretendard-Bold.otf")) {
        (Some(r), Some(m), Some(b)) => Text::new(r, m, b),
        _ => Text::bundled(),
    };
    for (rank, name) in [(0u8, "NotoSansKR.otf"), (1, "NotoSans.ttf")] {
        if let Some(f) = face(name) {
            text.add_fallback_ranked(f, rank);
        }
    }
    text
}
