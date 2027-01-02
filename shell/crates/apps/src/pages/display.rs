use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::machine;

pub struct Display;

/// Sizes too small for the Settings window itself are left to programs that ask for them.
fn roomy(w: u32, h: u32) -> bool {
    w.min(h) >= 600
}

fn parse_size(text: &str) -> Option<(u32, u32)> {
    let (w, h) = text.split_once('x')?;
    Some((w.parse().ok()?, h.parse().ok()?))
}

impl PageSource for Display {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "display",
            title: "디스플레이",
            summary: "화면의 해상도와 방향을 정합니다.",
            section: Section::Devices,
            order: 1,
            color: 0x007AFF,
            icon: Icon::Display,
            keywords: "모니터 화면 해상도 배율 회전 세로 resolution rotation monitor screen scale",
        }
    }

    // The turn comes first: a stored size is the size of the turned screen.
    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[("rotation", "0"), ("resolution", "")]
    }

    fn sync(&mut self, values: &mut Values) {
        let (w, h) = machine::screen();
        if w > 0 {
            values.set("resolution", format!("{w}x{h}"));
            values.set("rotation", machine::display_modes().1.to_string());
        }
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        let (w, h) = machine::screen();
        let modes = machine::display_modes().0;
        let size = if w > 0 { format!("{w} × {h}") } else { "알 수 없음".to_string() };
        if modes.is_empty() {
            return vec![Group::titled("화면", vec![Row::info("해상도", size), Row::info("배율", "100% (96 DPI)")])];
        }
        let sizes: Vec<(String, String)> = modes
            .iter()
            .filter(|m| roomy(m.0, m.1) || (m.0 as i32, m.1 as i32) == (w, h))
            .map(|(w, h)| (format!("{w}x{h}"), format!("{w} × {h}")))
            .collect();
        let turns = [("0", "가로"), ("90", "세로"), ("180", "가로 (뒤집기)"), ("270", "세로 (뒤집기)")];
        vec![
            Group::titled(
                "화면",
                vec![
                    Row::choice("resolution", "해상도", &sizes),
                    Row::choice("rotation", "화면 방향", &turns),
                    Row::info("배율", "100% (96 DPI)"),
                ],
            )
            .footer("바꾼 설정은 다음에 로그인할 때도 적용됩니다."),
        ]
    }

    fn apply(&mut self, key: &str, values: &Values) -> Result<(), String> {
        let (w, h) = machine::screen();
        if w <= 0 {
            return Ok(());
        }
        let (mut w, mut h) = (w as u32, h as u32);
        let mut turn = machine::display_modes().1;
        match key {
            "resolution" => match parse_size(values.get("resolution")) {
                Some(size) => (w, h) = size,
                None => return Ok(()),
            },
            "rotation" => {
                let Ok(new) = values.get("rotation").parse::<u32>() else { return Ok(()) };
                if (new / 90) % 2 != (turn / 90) % 2 {
                    (w, h) = (h, w);
                }
                turn = new;
            }
            _ => return Ok(()),
        }
        if machine::set_display(w, h, turn) {
            Ok(())
        } else {
            Err("이 화면에서는 쓸 수 없는 설정입니다.".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_size_reads_back() {
        assert_eq!(parse_size("1280x720"), Some((1280, 720)));
        assert_eq!(parse_size(""), None);
        assert!(roomy(768, 1024) && !roomy(640, 480));
    }
}
