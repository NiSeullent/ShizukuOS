use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::machine;

pub struct Users;

impl PageSource for Users {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "users",
            title: "사용자",
            summary: "계정과 암호, 화면 잠금을 관리합니다.",
            section: Section::Account,
            order: 1,
            color: 0xFF9500,
            icon: Icon::Users,
            keywords: "계정 관리자 추가 삭제 암호 비밀번호 화면 잠금 자동 account user admin password lock",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[("lock_after", "10")]
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        let minutes = [("1", "1분"), ("5", "5분"), ("10", "10분"), ("15", "15분"), ("30", "30분"), ("0", "안 함")];
        let minutes: Vec<(String, String)> = minutes.iter().map(|&(v, l)| (v.to_string(), l.to_string())).collect();
        let lock = Group::titled("화면 잠금", vec![Row::choice("lock_after", "자동 잠금", &minutes)])
            .footer("이 시간 동안 입력이 없으면 화면을 잠급니다. 풀 때는 계정 암호를 씁니다.");
        let account = match machine::account() {
            Some(a) => Group::new(vec![
                Row::info("계정 번호", a.uid.to_string()),
                Row::info("계정 종류", if a.admin { "관리자" } else { "일반 사용자" }),
                Row::info("이 컴퓨터의 계정 수", format!("{}개", a.count)),
            ]),
            None => Group::new(vec![Row::info("사용자", "계정 정보를 읽을 수 없습니다")]),
        };
        let manage = Group::new(vec![
            Row::button("users.password", "암호", "암호 바꾸기"),
            Row::button("users.accounts", "사용자 계정", "계정 관리")
                .note("계정을 추가하거나 지웁니다. 관리자 암호가 필요합니다."),
        ]);
        vec![account, manage, lock]
    }

    fn action(&mut self, id: &str, _: &str, _: &mut Values) -> Result<Option<String>, String> {
        let argument = match id {
            "users.password" => "--password",
            "users.accounts" => "--accounts",
            _ => return Err("알 수 없는 동작입니다.".to_string()),
        };
        if !machine::run(r"C:\SHZ\SYS64\LOCK.EXE", argument) {
            return Err("계정 창을 열 수 없습니다.".to_string());
        }
        Ok(None)
    }
}
