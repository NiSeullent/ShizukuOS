//! The picture behind everything: C:\SHZ\WALL\<name>-light.jpg / -dark.jpg,
//! or the person's own JPEG when the setting is a path, scaled to cover the
//! screen; a drawn gradient when there is none.

use macrust_ui::tiny_skia::{FilterQuality, IntSize, Pixmap, PixmapPaint, Transform};
use zune_jpeg::JpegDecoder;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;

use super::sys;

fn decode(path: &str) -> Option<Pixmap> {
    let bytes = std::fs::read(path).ok()?;
    let options = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGBA);
    let mut decoder = JpegDecoder::new_with_options(&bytes, options);
    let pixels = decoder.decode().ok()?;
    let info = decoder.info()?;
    Pixmap::from_vec(pixels, IntSize::from_wh(info.width as u32, info.height as u32)?)
}

pub fn load(name: &str, dark: bool, w: u32, h: u32) -> Pixmap {
    let path = if name.contains('\\') {
        name.to_string()
    } else {
        format!("C:\\SHZ\\WALL\\{name}-{}.jpg", if dark { "dark" } else { "light" })
    };
    let cover = decode(&path).and_then(|src| {
        let mut out = Pixmap::new(w, h)?;
        let k = (w as f32 / src.width() as f32).max(h as f32 / src.height() as f32);
        let (dx, dy) = ((w as f32 - src.width() as f32 * k) / 2.0, (h as f32 - src.height() as f32 * k) / 2.0);
        let paint = PixmapPaint { quality: FilterQuality::Bilinear, ..Default::default() };
        out.draw_pixmap(0, 0, src.as_ref(), &paint, Transform::from_row(k, 0.0, 0.0, k, dx, dy), None);
        Some(out)
    });
    cover.unwrap_or_else(|| {
        sys::log(format!("no wallpaper at {path}; drawing one"));
        macrust_ui::wallpaper::procedural(w, h, dark)
    })
}
