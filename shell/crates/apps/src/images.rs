//! Pictures from disk as shell images: PNG (icons) and JPEG (wallpapers).

use std::path::Path;
use std::rc::Rc;

use macrust_ui::gfx::Image;
use macrust_ui::tiny_skia::Pixmap;

/// Refused above this many pixels, so a huge file cannot exhaust memory.
const MAX_PIXELS: u64 = 40_000_000;
const MAX_BYTES: u64 = 64 << 20;

pub fn load(path: &Path, max_side: u32) -> Option<Rc<Image>> {
    if std::fs::metadata(path).ok()?.len() > MAX_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    decode(&bytes, max_side).map(|pm| Rc::new(Image::new(pm)))
}

/// The picture, shrunk so that neither side is longer than `max_side`.
pub fn decode(bytes: &[u8], max_side: u32) -> Option<Pixmap> {
    let pm = if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        let width = u32::from_be_bytes(bytes.get(16..20)?.try_into().ok()?);
        let height = u32::from_be_bytes(bytes.get(20..24)?.try_into().ok()?);
        if width as u64 * height as u64 > MAX_PIXELS {
            return None;
        }
        Pixmap::decode_png(bytes).ok()?
    } else if bytes.starts_with(&[0xFF, 0xD8]) {
        jpeg(bytes)?
    } else {
        return None;
    };
    Some(shrink(pm, max_side))
}

fn jpeg(bytes: &[u8]) -> Option<Pixmap> {
    use zune_jpeg::JpegDecoder;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    let options = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGBA);
    let mut d = JpegDecoder::new_with_options(bytes, options);
    d.decode_headers().ok()?;
    let (w, h) = d.dimensions()?;
    if w as u64 * h as u64 > MAX_PIXELS {
        return None;
    }
    let data = d.decode().ok()?;
    let mut pm = Pixmap::new(w as u32, h as u32)?;
    if data.len() != pm.data().len() {
        return None;
    }
    pm.data_mut().copy_from_slice(&data);
    // Opaque, so premultiplied and straight alpha are the same.
    for px in pm.data_mut().chunks_exact_mut(4) {
        px[3] = 255;
    }
    Some(pm)
}

/// Box-filtered downscale.
fn shrink(pm: Pixmap, max_side: u32) -> Pixmap {
    let (w, h) = (pm.width(), pm.height());
    let long = w.max(h);
    if long <= max_side || max_side == 0 {
        return pm;
    }
    let nw = ((w as u64 * max_side as u64 / long as u64) as u32).max(1);
    let nh = ((h as u64 * max_side as u64 / long as u64) as u32).max(1);
    let Some(mut out) = Pixmap::new(nw, nh) else { return pm };
    let src = pm.data();
    for y in 0..nh {
        let y0 = (y as u64 * h as u64 / nh as u64) as u32;
        let y1 = (((y + 1) as u64 * h as u64 / nh as u64) as u32).max(y0 + 1);
        for x in 0..nw {
            let x0 = (x as u64 * w as u64 / nw as u64) as u32;
            let x1 = (((x + 1) as u64 * w as u64 / nw as u64) as u32).max(x0 + 1);
            let mut sum = [0u32; 4];
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let i = ((sy * w + sx) * 4) as usize;
                    for c in 0..4 {
                        sum[c] += src[i + c] as u32;
                    }
                }
            }
            let n = (y1 - y0) * (x1 - x0);
            let o = ((y * nw + x) * 4) as usize;
            for c in 0..4 {
                out.data_mut()[o + c] = (sum[c] / n) as u8;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_round_trip_and_shrink() {
        let mut pm = Pixmap::new(200, 100).unwrap();
        pm.fill(macrust_ui::tiny_skia::Color::from_rgba8(10, 20, 30, 255));
        let out = decode(&pm.encode_png().unwrap(), 50).unwrap();
        assert_eq!((out.width(), out.height()), (50, 25));
        assert_eq!(&out.data()[..4], &[10, 20, 30, 255]);
        assert!(decode(b"not a picture", 50).is_none());
    }

    #[test]
    fn jpeg_wallpapers_decode() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../shizukudos/win64/design/wallpapers/drop-light.jpg");
        let img = load(&p, 224).unwrap();
        assert_eq!(img.base().width(), 224);
    }
}
