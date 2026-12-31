use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, RESET_ALL, Row, Section, Values};

use crate::machine;

pub struct About;

impl PageSource for About {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "about",
            title: "이 컴퓨터",
            summary: "운영체제와 하드웨어 정보를 보고, 설정을 초기화합니다.",
            section: Section::System,
            order: 9,
            color: 0x007AFF,
            icon: Icon::About,
            keywords: "정보 버전 프로세서 메모리 초기화 about version system reset",
        }
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        vec![
            Group::new(machine::about().into_iter().map(|(k, v)| Row::info(k, v)).collect()),
            Group::titled(
                "초기화",
                vec![
                    Row::button(RESET_ALL, "모든 설정 초기화", "초기화")
                        .note("설정 앱의 모든 항목을 처음 값으로 되돌립니다. 파일은 지워지지 않습니다.")
                        .destructive("모든 설정을 처음 값으로 되돌릴까요?"),
                ],
            ),
        ]
    }
}
