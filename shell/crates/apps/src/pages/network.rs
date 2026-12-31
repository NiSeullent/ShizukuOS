use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::machine::{self, Adapter};

#[derive(Default)]
pub struct Network {
    adapters: Vec<Adapter>,
}

impl PageSource for Network {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "network",
            title: "네트워크",
            summary: "유선 네트워크의 연결 상태와 IP 주소를 봅니다.",
            section: Section::Connect,
            order: 10,
            color: 0x34C759,
            icon: Icon::Network,
            keywords: "이더넷 유선 인터넷 IP DNS DHCP ethernet network lan",
        }
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        if self.adapters.is_empty() {
            return vec![Group::new(vec![Row::info("네트워크 어댑터", "찾은 어댑터가 없습니다")])];
        }
        self.adapters
            .iter()
            .map(|a| {
                let mut rows = vec![Row::info("상태", if a.connected { "연결됨" } else { "연결 안 됨" })];
                rows.extend(a.rows.iter().map(|(k, v)| Row::info(k.clone(), v.clone())));
                if let Some(index) = a.renew {
                    rows.push(
                        Row::button(format!("network.renew:{index}"), "IP 주소 자동 설정", "다시 받기")
                            .note("DHCP 서버에서 주소를 새로 받습니다."),
                    );
                }
                Group::titled(a.name.clone(), rows)
            })
            .collect()
    }

    fn action(&mut self, id: &str, _: &str, _: &mut Values) -> Result<Option<String>, String> {
        let index = id.strip_prefix("network.renew:").and_then(|i| i.parse().ok()).ok_or("알 수 없는 동작입니다.")?;
        machine::renew(index).map_err(|code| format!("주소를 새로 받지 못했습니다. (오류 {code})"))?;
        Ok(Some("주소를 새로 요청했습니다.".to_string()))
    }

    fn refresh(&mut self) -> bool {
        let now = machine::adapters();
        let changed = now != self.adapters;
        self.adapters = now;
        changed
    }
}
