use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

/// The keys here are read by the Files app.
pub struct Files;

impl PageSource for Files {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "files",
            title: "파일",
            summary: "파일 앱이 폴더를 보여 주는 방식을 정합니다.",
            section: Section::Apps,
            order: 1,
            color: 0x1E90FF,
            icon: Icon::Files,
            keywords: "탐색기 폴더 정렬 숨김 파일 explorer finder folder sort hidden",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[
            ("files_view", "icons"),
            ("files_sort", "name"),
            ("files_sort_ascending", "true"),
            ("files_folders_first", "true"),
            ("files_show_pathbar", "true"),
            ("files_show_preview", "false"),
            ("files_show_hidden", "false"),
        ]
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        vec![
            Group::titled(
                "보기",
                vec![
                    Row::choice("files_view", "보기 방식", &[("icons", "아이콘"), ("list", "목록"), ("columns", "계층")]),
                    Row::choice(
                        "files_sort",
                        "정렬 기준",
                        &[("name", "이름"), ("modified", "수정한 날짜"), ("size", "크기"), ("kind", "종류")],
                    ),
                    Row::switch("files_sort_ascending", "오름차순"),
                    Row::switch("files_folders_first", "폴더를 위에 두기"),
                ],
            ),
            Group::titled(
                "창",
                vec![
                    Row::switch("files_show_pathbar", "경로 막대 보이기").note("창 아래에 현재 폴더의 경로를 보입니다."),
                    Row::switch("files_show_preview", "미리 보기 패널").note("선택한 파일의 내용과 정보를 옆에 보입니다."),
                    Row::switch("files_show_hidden", "숨긴 파일 보이기"),
                ],
            ),
        ]
    }
}
