//! The theme in force: what the window manager, the shell's own drawing and the
//! system sounds take from it.

use macrust_ui::settings::Values;
use shz_theme::{Sounds, Theme};

use super::settings::Settings;
use super::sys;

/// The theme the settings ask for.
pub fn load(s: &Settings) -> Theme {
    use shz_apps::theme::{ACCENT, GLASS, THEME};
    let mut values = Values::default();
    values.set(THEME, s.theme.as_str());
    values.set(ACCENT, s.theme_accent.as_str());
    values.set(GLASS, s.theme_glass.as_str());
    shz_apps::theme::current(&values, &shz_apps::theme::folder())
}

/// Hands `theme` to the window manager (which repaints every window), to the
/// shell's drawing and to the sound scheme.
pub fn apply(theme: &Theme) {
    let bytes = theme.to_kernel();
    sys::set_theme(&bytes);
    // The default theme is the built-in design; drawing it from the tokens keeps it exact.
    macrust_ui::theme::use_theme((bytes != Theme::default().to_kernel()).then_some(&bytes));
    sys::set_system_sounds(theme.sounds != Sounds::Off);
}
