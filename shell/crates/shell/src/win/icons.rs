//! App icons: C:\SHZ\ICONS\<id>_<size>.png, straight alpha.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use macrust_ui::gfx::Image;
use macrust_ui::tiny_skia::Pixmap;

#[derive(Default)]
pub struct Icons {
    cache: RefCell<HashMap<String, Option<Rc<Image>>>>,
}

impl Icons {
    pub fn get(&self, id: &str) -> Option<Rc<Image>> {
        if let Some(hit) = self.cache.borrow().get(id) {
            return hit.clone();
        }
        let image = [128, 256, 64].iter().find_map(|size| load(&format!("C:\\SHZ\\ICONS\\{id}_{size}.png")));
        self.cache.borrow_mut().insert(id.to_string(), image.clone());
        image
    }
}

fn load(path: &str) -> Option<Rc<Image>> {
    let bytes = std::fs::read(path).ok()?;
    // tiny-skia premultiplies straight-alpha PNGs as it decodes.
    Pixmap::decode_png(&bytes).ok().map(|pm| Rc::new(Image::new(pm)))
}
