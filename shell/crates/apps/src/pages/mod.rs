//! The pages of Settings. To add one, write `pages/<name>.rs` implementing
//! [`PageSource`] and list it in [`all`]; the window draws, searches, resets
//! and restores it. An id with a dot ("network.wifi") is a sub-page.
//!
//! Every control must change or report something real.

mod about;
mod appearance;
mod bluetooth;
mod datetime;
mod display;
mod dock;
mod files;
mod keyboard;
mod network;
mod sound;
mod storage;
mod theme;
mod users;
mod wallpaper;

use macrust_ui::settings::{PageSource, Values};

pub fn all() -> Vec<Box<dyn PageSource>> {
    vec![
        Box::new(bluetooth::Bluetooth::default()),
        Box::new(network::Network::default()),
        Box::new(theme::Themes::default()),
        Box::new(appearance::Appearance),
        Box::new(wallpaper::Wallpaper::default()),
        Box::new(dock::Dock),
        Box::new(display::Display),
        Box::new(sound::Sound::default()),
        Box::new(keyboard::Keyboard),
        Box::new(keyboard::Shortcuts),
        Box::new(files::Files),
        Box::new(users::Users),
        Box::new(datetime::DateTime::default()),
        Box::new(storage::Storage::default()),
        Box::new(about::About),
    ]
}

/// Puts back what outlives no restart by itself (a device's volume): every
/// page applies the keys settings.txt holds.
pub fn restore(pages: &mut [Box<dyn PageSource>], values: &Values) {
    for page in pages {
        let keys: Vec<&str> = page.defaults().iter().map(|d| d.0).collect();
        for key in keys {
            // What the system keeps itself must not be overwritten by an old copy.
            if values.has(key) && !page.kept_by_system().contains(&key) {
                let _ = page.apply(key, values);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_every_key_has_one_owner() {
        let pages = all();
        let mut ids: Vec<_> = pages.iter().map(|p| p.info().id).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n);
        for id in &ids {
            if let Some((parent, _)) = id.rsplit_once('.') {
                assert!(ids.contains(&parent), "{id} has no parent page");
            }
        }
        let mut keys: Vec<_> = pages.iter().flat_map(|p| p.defaults().iter().map(|d| d.0).collect::<Vec<_>>()).collect();
        keys.sort_unstable();
        let n = keys.len();
        keys.dedup();
        assert_eq!(keys.len(), n);
    }

    #[test]
    fn every_stored_row_has_a_default_on_its_page() {
        use macrust_ui::settings::Control;
        let pages = all();
        let mut values = Values::default();
        for p in &pages {
            for (k, d) in p.defaults() {
                values.default_to(k, d);
            }
        }
        for p in &pages {
            for row in p.groups(&values).into_iter().flat_map(|g| g.rows) {
                let stored = matches!(
                    row.control,
                    Control::Switch | Control::Choice(_) | Control::Slider { .. } | Control::Gallery(_)
                );
                if stored {
                    assert!(p.defaults().iter().any(|d| d.0 == row.key), "{}: {}", p.info().id, row.key);
                }
            }
        }
    }
}
