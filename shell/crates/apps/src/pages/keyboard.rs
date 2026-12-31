use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

pub struct Keyboard;

impl PageSource for Keyboard {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "keyboard",
            title: "키보드",
            summary: "한글 입력 방법과 단축키를 봅니다.",
            section: Section::Devices,
            order: 3,
            color: 0x8E8E93,
            icon: Icon::Keyboard,
            keywords: "자판 한글 영어 한영 입력 언어 IME keyboard shortcut language",
        }
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        vec![
            Group::titled("한글 입력", vec![Row::info("한/영 전환", "Shift + Space"), Row::info("한글 자판", "두벌식")])
                .footer("영문 자판은 US 배열입니다."),
        ]
    }
}

pub struct Shortcuts;

impl PageSource for Shortcuts {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "keyboard.shortcuts",
            title: "키보드 단축키",
            summary: "파일 앱과 설정에서 쓰는 단축키입니다.",
            section: Section::Devices,
            order: 1,
            color: 0x8E8E93,
            icon: Icon::Keyboard,
            keywords: "핫키 hotkey shortcut ctrl",
        }
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        let rows = |list: &[(&str, &str)]| list.iter().map(|&(a, b)| Row::info(a, b)).collect();
        vec![
            Group::titled(
                "파일",
                rows(&[
                    ("복사 · 잘라내기 · 붙여넣기", "Ctrl+C · Ctrl+X · Ctrl+V"),
                    ("휴지통으로 · 완전히 삭제", "Delete · Shift+Delete"),
                    ("이름 바꾸기 · 정보 보기", "F2 · Alt+Enter"),
                    ("미리 보기 · 실행 취소", "Space · Ctrl+Z"),
                    ("경로 입력 · 검색", "Ctrl+L · Ctrl+F"),
                ]),
            ),
            Group::titled(
                "설정",
                rows(&[("설정 검색", "Ctrl+F"), ("뒤로 · 앞으로", "Alt+← · Alt+→"), ("창 닫기", "Ctrl+W")]),
            ),
        ]
    }
}
