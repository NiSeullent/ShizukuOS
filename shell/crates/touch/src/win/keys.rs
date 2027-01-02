//! What the keyboard and the gestures type.

use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, SendInput, VIRTUAL_KEY,
    VK_A, VK_BACK, VK_D, VK_LEFT, VK_LWIN, VK_MENU, VK_N, VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB,
};
use windows::Win32::UI::WindowsAndMessaging::{HWND_BROADCAST, PostMessageW};

use crate::keyboard::Output;
use crate::policy::Command;

fn key(vk: VIRTUAL_KEY, scan: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT { r#type: INPUT_KEYBOARD, Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: vk, wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: 0 } } }
}

fn tap(list: &mut Vec<INPUT>, vk: VIRTUAL_KEY) {
    list.push(key(vk, 0, KEYBD_EVENT_FLAGS(0)));
    list.push(key(vk, 0, KEYEVENTF_KEYUP));
}

fn inject(list: &[INPUT]) {
    if !list.is_empty() {
        // SAFETY: well formed records of the right size.
        unsafe { SendInput(list, size_of::<INPUT>() as i32) };
    }
}

pub fn send(out: &Output) {
    let mut list = Vec::new();
    match out {
        Output::Text(e) => {
            for _ in 0..e.erase {
                tap(&mut list, VK_BACK);
            }
            for u in e.insert.encode_utf16() {
                list.push(key(VIRTUAL_KEY(0), u, KEYEVENTF_UNICODE));
                list.push(key(VIRTUAL_KEY(0), u, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
            }
        }
        Output::Backspace => tap(&mut list, VK_BACK),
        Output::Enter => tap(&mut list, VK_RETURN),
        Output::Left => tap(&mut list, VK_LEFT),
        Output::Right => tap(&mut list, VK_RIGHT),
        Output::Hide | Output::Redraw => {}
    }
    inject(&list);
}

/// The desktop shell's own shortcuts, so that gestures need nothing new of it.
pub fn chord(c: Command) {
    let (mods, vk): (&[VIRTUAL_KEY], VIRTUAL_KEY) = match c {
        Command::Launcher => (&[], VK_LWIN),
        Command::Search => (&[VK_LWIN], VK_SPACE),
        Command::Overview => (&[VK_LWIN], VK_TAB),
        Command::ShowDesktop => (&[VK_LWIN], VK_D),
        Command::NextApp => (&[VK_MENU], VK_TAB),
        Command::PreviousApp => (&[VK_MENU, VK_SHIFT], VK_TAB),
        Command::ControlCenter => (&[VK_LWIN], VK_A),
        Command::Notifications => (&[VK_LWIN], VK_N),
        Command::Widgets | Command::Split | Command::Keyboard => return,
    };
    let mut list: Vec<INPUT> = mods.iter().map(|&m| key(m, 0, KEYBD_EVENT_FLAGS(0))).collect();
    tap(&mut list, vk);
    list.extend(mods.iter().rev().map(|&m| key(m, 0, KEYEVENTF_KEYUP)));
    inject(&list);
}

pub fn broadcast(msg: u32) {
    // SAFETY: a registered message with no data.
    unsafe {
        let _ = PostMessageW(Some(HWND_BROADCAST), msg, WPARAM(0), LPARAM(0));
    }
}
