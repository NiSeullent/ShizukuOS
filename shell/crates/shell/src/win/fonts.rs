//! The desktop's faces: Pretendard (Latin and Korean) from the image, with
//! the bundled Inter as the fallback when it is missing.

use macrust_ui::text::{Face, Text};

use super::sys;

/// Reads a font once for the life of the process.
fn face(path: &str) -> Option<Face> {
    let data: &'static [u8] = Box::leak(std::fs::read(path).ok()?.into_boxed_slice());
    let face = Face::from_static(data);
    if face.is_none() {
        sys::log(format!("font does not parse: {path}"));
    }
    face
}

fn pretendard(weight: &str) -> Option<Face> {
    face(&format!("C:\\SHZ\\FONTS\\Pretendard-{weight}.otf"))
}

pub fn load() -> Text {
    let mut text = match (pretendard("Regular"), pretendard("Medium"), pretendard("Bold")) {
        (Some(r), Some(m), Some(b)) => Text::new(r, m, b),
        _ => {
            sys::log("Pretendard is missing; using Inter");
            Text::bundled()
        }
    };
    // Korean and other scripts the primary faces lack.
    if let Some(f) = face("C:\\SHZ\\FONTS\\NotoSansKR.otf") {
        text.add_fallback(f);
    }
    if let Some(f) = face("C:\\SHZ\\FONTS\\NotoSans.ttf") {
        text.add_fallback_ranked(f, 1);
    }
    text
}
