use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::machine;

pub struct Display;

impl PageSource for Display {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "display",
            title: "디스플레이",
            summary: "연결된 화면의 해상도를 봅니다.",
            section: Section::Devices,
            order: 1,
            color: 0x007AFF,
            icon: Icon::Display,
            keywords: "모니터 화면 해상도 배율 resolution monitor screen scale",
        }
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        let (w, h) = machine::screen();
        let size = if w > 0 { format!("{w} × {h}") } else { "알 수 없음".to_string() };
        vec![
            Group::titled("화면", vec![Row::info("해상도", size), Row::info("배율", "100% (96 DPI)")])
                .footer("지금은 해상도를 컴퓨터가 켜질 때 정합니다. 켜진 뒤에는 바꿀 수 없습니다."),
        ]
    }
}
