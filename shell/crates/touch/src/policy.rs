//! What tablet mode and the system gestures do, apart from the calls that do it.

/// `tablet.mode` in settings.txt.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    /// On while there is a touch screen and no keyboard.
    #[default]
    Auto,
    On,
    Off,
}

impl Mode {
    pub fn parse(s: &str) -> Mode {
        match s {
            "on" => Mode::On,
            "off" => Mode::Off,
            _ => Mode::Auto,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Mode::Auto => "auto",
            Mode::On => "on",
            Mode::Off => "off",
        }
    }
}

/// The bits of user32's ShzTabletState.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Hardware {
    pub tablet: bool,
    pub touch: bool,
    pub keyboard: bool,
}

impl Hardware {
    pub fn from_bits(b: u32) -> Self {
        Self { tablet: b & 1 != 0, touch: b & 2 != 0, keyboard: b & 4 != 0 }
    }
}

/// Should tablet mode be on? `changed` tells whether the hardware differs from
/// the last look, so that a manual switch in automatic mode lasts until a
/// keyboard is plugged in or removed.
pub fn wanted(mode: Mode, hw: Hardware, last: Option<Hardware>) -> Option<bool> {
    match mode {
        Mode::On => (!hw.tablet).then_some(true),
        Mode::Off => hw.tablet.then_some(false),
        Mode::Auto => {
            let changed = last.is_none_or(|l| l.touch != hw.touch || l.keyboard != hw.keyboard);
            let want = hw.touch && !hw.keyboard;
            (changed && want != hw.tablet).then_some(want)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Command {
    Launcher,
    Search,
    Overview,
    ShowDesktop,
    NextApp,
    PreviousApp,
    ControlCenter,
    Notifications,
    Widgets,
    Split,
    Keyboard,
}

/// System gesture codes of shztouch.h (SHZ_SYSG_*), with the screen point.
pub fn gesture(code: u32, x: i32, _y: i32, width: i32) -> Option<Command> {
    Some(match code {
        1 => Command::Split,                                           // left edge
        2 => Command::Widgets,                                         // right edge
        3 => if x > width / 2 { Command::ControlCenter } else { Command::Notifications }, // top edge
        4 => if x > width * 85 / 100 { Command::Keyboard } else { Command::Launcher }, // bottom edge
        5 => Command::NextApp,                                         // three fingers left
        6 => Command::PreviousApp,
        7 => Command::Overview,
        8 | 9 => Command::ShowDesktop,                                 // three down, pinch
        10 => Command::Launcher,                                       // spread
        11 => Command::Search,                                         // three finger tap
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_mode_follows_the_keyboard_but_respects_a_manual_switch() {
        let tablet = Hardware { tablet: false, touch: true, keyboard: false };
        assert_eq!(wanted(Mode::Auto, tablet, None), Some(true));
        // the user switched it off again; nothing changed, so it stays off
        assert_eq!(wanted(Mode::Auto, tablet, Some(tablet)), None);
        let docked = Hardware { tablet: true, touch: true, keyboard: true };
        assert_eq!(wanted(Mode::Auto, docked, Some(Hardware { keyboard: false, ..docked })), Some(false));
        let desktop = Hardware { tablet: false, touch: false, keyboard: true };
        assert_eq!(wanted(Mode::Auto, desktop, None), None);
        assert_eq!(wanted(Mode::On, desktop, None), Some(true));
        assert_eq!(wanted(Mode::Off, docked, Some(docked)), Some(false));
    }

    #[test]
    fn gestures() {
        assert_eq!(gesture(3, 100, 0, 1000), Some(Command::Notifications));
        assert_eq!(gesture(3, 900, 0, 1000), Some(Command::ControlCenter));
        assert_eq!(gesture(4, 500, 0, 1000), Some(Command::Launcher));
        assert_eq!(gesture(4, 990, 0, 1000), Some(Command::Keyboard));
        assert_eq!(gesture(99, 0, 0, 1000), None);
    }
}
