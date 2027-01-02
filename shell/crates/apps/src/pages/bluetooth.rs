//! Bluetooth: the radio, pairing with its questions, and the devices. BTHSVC.EXE
//! keeps all of it; the page asks on a thread of its own, since a call may wait
//! five seconds, and shows what came back.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use macrust_ui::settings::{Group, Icon, PageInfo, PageSource, Row, Section, Values};

use crate::bluetooth::*;
use crate::bluetooth_files::{self as files, FileReply, FileRequest, Progress};
use crate::machine;

/// How long a click waits for the answer before the page moves on without it.
const CLICK_WAIT: Duration = Duration::from_millis(1500);
/// How long the first showing waits, so the page does not flash "checking".
const FIRST_WAIT: Duration = Duration::from_millis(300);

type Answer = (Option<Command>, Option<Box<Snapshot>>, u32);

struct Link {
    ask: Sender<Option<Command>>,
    answers: Receiver<Answer>,
}

impl Link {
    fn start() -> Self {
        let (ask, asked) = channel::<Option<Command>>();
        let (answer, answers) = channel();
        std::thread::spawn(move || {
            for command in asked {
                let (state, error) = machine::bluetooth(command.as_ref());
                if answer.send((command, state, error)).is_err() {
                    break;
                }
            }
        });
        Self { ask, answers }
    }
}

/// The service, reached through bluetoothapis.dll.
struct Service;

impl files::Service for Service {
    fn call(&mut self, request: &mut FileRequest) -> Option<Box<FileReply>> {
        machine::bluetooth_file(request)
    }
}

/// A file being sent or received on a thread of its own, or how it ended.
struct Transfer {
    progress: Receiver<Progress>,
    cancel: Arc<AtomicBool>,
    shown: Progress,
}

/// What a transfer thread does; it stops when the page is gone.
fn transfer(first: Progress, work: impl FnOnce(&AtomicBool, &mut dyn FnMut(Progress)) -> Progress + Send + 'static) -> Transfer {
    let (tell, progress) = channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = cancel.clone();
    std::thread::spawn(move || {
        let end = work(&stop, &mut |p| {
            if tell.send(p).is_err() {
                stop.store(true, Ordering::Relaxed);
            }
        });
        let _ = tell.send(end);
    });
    Transfer { progress, cancel, shown: first }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// The newest files in the person's folders.
fn recent(folders: &[PathBuf]) -> Vec<PathBuf> {
    let mut found: Vec<_> = folders
        .iter()
        .filter_map(|f| std::fs::read_dir(f).ok())
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let data = e.metadata().ok()?;
            let shown = data.is_file() && !name.starts_with('.') && !name.eq_ignore_ascii_case("desktop.ini");
            shown.then(|| (data.modified().ok(), e.path()))
        })
        .collect();
    found.sort_by(|a, b| b.cmp(a));
    found.into_iter().take(12).map(|(_, path)| path).collect()
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn percent(done: u64, total: u64) -> String {
    match total {
        0 => format!("{} KB", done / 1024),
        _ => format!("{}%", done.min(total) * 100 / total),
    }
}

/// Phones and computers take files.
fn takes_files(d: &Device) -> bool {
    d.address_type == 0 && matches!((d.class_of_device >> 8) & 0x1F, 1 | 2)
}

#[derive(Default)]
pub struct Bluetooth {
    transfer: Option<Transfer>,
    /// The device a file is being picked for, and the files to pick from.
    picking: Option<([u8; 6], Vec<PathBuf>)>,
    link: Option<Link>,
    /// Requests sent and not yet answered.
    open: u32,
    state: Option<Box<Snapshot>>,
    /// The service did not answer the last request.
    silent: bool,
    /// Why a request that answered late failed.
    problem: Option<String>,
}

impl Bluetooth {
    fn send(&mut self, command: Option<Command>) {
        let link = self.link.get_or_insert_with(Link::start);
        if link.ask.send(command).is_ok() {
            self.open += 1;
        }
    }

    /// Takes one answer; `true` when the page shows something else now.
    fn take(&mut self, (command, state, error): Answer) -> bool {
        self.open = self.open.saturating_sub(1);
        let silent = state.is_none();
        let changed = silent != self.silent || (state.is_some() && state != self.state);
        self.silent = silent;
        self.state = state;
        if command.is_some() && error == 0 {
            self.problem = None;
        }
        changed
    }

    /// Does `command` and reports its failure, when the answer is quick enough.
    fn perform(&mut self, command: Command) -> Result<(), String> {
        self.problem = None;
        self.send(Some(command));
        let end = Instant::now() + CLICK_WAIT;
        while let Some(link) = &self.link {
            let Ok(answer) = link.answers.recv_timeout(end.saturating_duration_since(Instant::now())) else { break };
            let (mine, error) = (answer.0 == Some(command), answer.2);
            self.take(answer);
            if mine {
                return if error == 0 { Ok(()) } else { Err(failure(error)) };
            }
        }
        Ok(())
    }

    fn command(&self, id: &str, input: &str) -> Result<Command, String> {
        let unknown = || "알 수 없는 동작입니다.".to_string();
        let state = self.state.as_ref().ok_or("블루투스 서비스가 응답하지 않습니다.")?;
        let prompt = |accept: bool, passkey: u32| Command {
            op: OP_ANSWER,
            address: state.prompt_address,
            arg: accept as u32,
            serial: state.prompt_serial,
            passkey,
            ..Command::default()
        };
        match id {
            // One key for start and stop (and for connect and disconnect below), so
            // that keyboard focus stays on the button when its label changes.
            "bluetooth.search" => {
                return Ok(Command { op: OP_SCAN, arg: (state.scanning == 0) as u32, ..Command::default() });
            }
            "bluetooth.accept" => return Ok(prompt(true, 0)),
            // Handled by `files`, which asks nothing of the radio's switchboard.
            "bluetooth.receive" | "bluetooth.stop" | "bluetooth.nofile" => return Err(unknown()),
            "bluetooth.reject" => return Ok(prompt(false, 0)),
            "bluetooth.passkey" => {
                let digits = input.trim();
                let valid = !digits.is_empty() && digits.len() <= 6 && digits.bytes().all(|c| c.is_ascii_digit());
                let passkey = digits.parse().ok().filter(|_| valid).ok_or("숫자 6자리를 입력하세요.")?;
                return Ok(prompt(true, passkey));
            }
            _ => {}
        }
        let (verb, address) = id.split_once('/').ok_or_else(unknown)?;
        let op = match verb {
            "bluetooth.pair" => OP_PAIR,
            "bluetooth.link" => OP_CONNECT,
            "bluetooth.forget" => OP_FORGET,
            _ => return Err(unknown()),
        };
        let device = state
            .devices()
            .iter()
            .find(|d| address_text(d.address) == address)
            .ok_or("기기가 목록에서 사라졌습니다. 다시 검색하세요.")?;
        let op = if op == OP_CONNECT && device.flags & CONNECTED != 0 { OP_DISCONNECT } else { op };
        Ok(Command { op, address: device.address, address_type: device.address_type, ..Command::default() })
    }

    fn busy(&self) -> bool {
        self.transfer.as_ref().is_some_and(|t| !t.shown.finished())
    }

    /// The buttons that move files; `None` when `id` is another one.
    fn file_action(&mut self, id: &str) -> Option<Result<(), String>> {
        const BUSY_NOW: &str = "다른 파일을 주고받는 중입니다.";
        Some(match id {
            "bluetooth.receive" if self.busy() => Err(BUSY_NOW.to_string()),
            "bluetooth.receive" => match machine::downloads() {
                Some(folder) => {
                    self.transfer = Some(transfer(Progress::Waiting, move |cancel, report| {
                        files::receive(&mut Service, &folder, cancel, report)
                    }));
                    Ok(())
                }
                None => Err("다운로드 폴더가 없습니다.".to_string()),
            },
            "bluetooth.stop" => {
                if let Some(t) = &self.transfer {
                    t.cancel.store(true, Ordering::Relaxed);
                }
                Ok(())
            }
            "bluetooth.nofile" => {
                self.picking = None;
                Ok(())
            }
            _ => {
                if let Some(address) = id.strip_prefix("bluetooth.send/") {
                    let device = self.state.as_ref()?.devices().iter().find(|d| address_text(d.address) == address)?;
                    self.picking = Some((device.address, recent(&machine::user_folders())));
                    Ok(())
                } else {
                    let index: usize = id.strip_prefix("bluetooth.file/")?.parse().ok()?;
                    let (address, list) = self.picking.as_ref()?;
                    let (address, path) = (*address, list.get(index)?.clone());
                    if self.busy() {
                        return Some(Err(BUSY_NOW.to_string()));
                    }
                    self.picking = None;
                    self.transfer = Some(transfer(Progress::Connecting(file_name(&path)), move |cancel, report| {
                        files::send(&mut Service, address, 0, &path, cancel, report)
                    }));
                    Ok(())
                }
            }
        })
    }

    fn transfers(&self) -> Group {
        let receive = || {
            Row::button("bluetooth.receive", "파일 받기", "받기")
                .note("휴대전화나 컴퓨터에서 보내는 파일을 다운로드 폴더에 저장합니다.")
        };
        let stop = |label: String| Row::button("bluetooth.stop", label, "중지");
        let rows = match self.transfer.as_ref().map(|t| &t.shown) {
            None => vec![receive()],
            Some(Progress::Connecting(name)) => {
                vec![stop(format!("{name} 연결 중…")).note("상대 기기에서 파일 받기를 허용하세요.")]
            }
            Some(Progress::Waiting) => {
                vec![stop("파일을 기다리는 중…".to_string()).note("상대 기기에서 이 컴퓨터로 파일을 보내세요.")]
            }
            Some(Progress::Sending { name, done, total }) => {
                vec![stop(format!("{name} 보내는 중 · {}", percent(*done, *total)))]
            }
            Some(Progress::Receiving { name, done, total }) => {
                vec![stop(format!("{name} 받는 중 · {}", percent(*done, *total)))]
            }
            Some(Progress::Sent(name)) => vec![Row::info("보냈습니다", name.clone()), receive()],
            Some(Progress::Received(path)) => {
                vec![Row::info("받았습니다", file_name(path)).note("다운로드 폴더에 저장했습니다."), receive()]
            }
            Some(Progress::Stopped) => vec![Row::info("파일 전송", "중지했습니다"), receive()],
            Some(Progress::Failed(why)) => vec![Row::info("파일 전송 실패", why.clone()), receive()],
        };
        Group::titled("파일", rows)
    }

    fn picker(&self, s: &Snapshot) -> Option<Group> {
        let (address, list) = self.picking.as_ref()?;
        let who = s.find(*address).map_or_else(|| address_text(*address), title);
        let mut rows: Vec<Row> = list
            .iter()
            .enumerate()
            .map(|(i, path)| {
                let folder = path.parent().map(file_name).unwrap_or_default();
                Row::button(format!("bluetooth.file/{i}"), file_name(path), "보내기").note(folder)
            })
            .collect();
        if rows.is_empty() {
            rows.push(Row::info("파일", "다운로드, 문서, 사진 폴더에 파일이 없습니다"));
        }
        rows.push(Row::button("bluetooth.nofile", "보내지 않으려면", "취소"));
        Some(Group::titled(format!("{who}에 보낼 파일"), rows))
    }

    /// The pairing question that is waiting for the person.
    fn question(s: &Snapshot) -> Option<Group> {
        let who = s.find(s.prompt_address).map_or_else(|| address_text(s.prompt_address), title);
        let number = format!("{:06}", s.prompt_number);
        let reject = |label: &str, button: &str| Row::button("bluetooth.reject", label, button);
        let rows = match s.prompt {
            PROMPT_CONFIRM_NUMBER => vec![
                Row::info("확인 번호", number),
                Row::button("bluetooth.accept", "기기에도 같은 번호가 보이면", "일치함"),
                reject("번호가 다르면", "취소"),
            ],
            PROMPT_SHOW_PASSKEY => vec![
                Row::info("기기에서 입력할 번호", number).note("이 번호를 입력한 뒤 Enter를 누르세요."),
                reject("페어링 그만두기", "취소"),
            ],
            PROMPT_ENTER_PASSKEY => vec![
                Row::submit_text("bluetooth.passkey", "기기에 보이는 번호", "6자리 숫자", "확인").max_len(6),
                reject("페어링 그만두기", "취소"),
            ],
            PROMPT_CONFIRM_PAIR => vec![
                Row::button("bluetooth.accept", "이 기기가 페어링을 요청했습니다", "허용"),
                reject("요청을 받지 않으려면", "거부"),
            ],
            _ => return None,
        };
        Some(Group::titled(format!("페어링: {who}"), rows))
    }

    fn mine(d: &Device) -> Group {
        let address = address_text(d.address);
        let busy = d.flags & BUSY != 0;
        let connected = d.flags & CONNECTED != 0;
        let status = if busy {
            "연결 중…"
        } else if connected {
            "연결됨"
        } else {
            "연결 안 됨"
        };
        let mut note = kind(d).to_string();
        if !busy && d.last_error != 0 {
            note = join(&note, stack_failure(d.last_error));
        }
        let button = if connected { "연결 해제" } else { "연결" };
        let mut rows = vec![Row::button(format!("bluetooth.link/{address}"), status, button).note(note).enabled(!busy)];
        if takes_files(d) {
            rows.push(Row::button(format!("bluetooth.send/{address}"), "파일 보내기", "파일 고르기"));
        }
        rows.push(
            Row::button(format!("bluetooth.forget/{address}"), "등록된 기기", "지우기")
                .destructive(format!("{}의 페어링을 지울까요?", title(d))),
        );
        Group::titled(title(d), rows)
    }

    fn nearby(s: &Snapshot) -> Group {
        let scanning = s.scanning != 0;
        let (label, button) = if scanning { ("검색 중…", "중지") } else { ("기기 검색", "검색") };
        let search = Row::button("bluetooth.search", label, button);
        let mut rows = vec![search.note("연결할 기기를 페어링 모드로 바꾼 뒤 검색하세요.")];
        rows.extend(s.devices().iter().filter(|d| d.flags & PAIRED == 0 && d.flags & (FOUND | BUSY) != 0).map(|d| {
            let busy = d.flags & BUSY != 0;
            let mut note = kind(d).to_string();
            if busy {
                note = join(&note, "페어링 중…");
            } else if d.last_error != 0 {
                note = join(&note, stack_failure(d.last_error));
            }
            Row::button(format!("bluetooth.pair/{}", address_text(d.address)), title(d), "페어링")
                .note(note)
                .enabled(!busy)
        }));
        Group::titled("주변 기기", rows)
    }
}

fn address_text(a: [u8; 6]) -> String {
    format!("{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", a[5], a[4], a[3], a[2], a[1], a[0])
}

fn title(d: &Device) -> String {
    let name = text(&d.name);
    if name.is_empty() { address_text(d.address) } else { name }
}

/// What the device is, from what it does or from what it says it is.
fn kind(d: &Device) -> &'static str {
    let major = (d.class_of_device >> 8) & 0x1F;
    if d.flags & GAMEPAD != 0 || d.appearance == 0x03C4 {
        "게임패드"
    } else if d.flags & KEYBOARD != 0 || d.appearance == 0x03C1 {
        "키보드"
    } else if d.flags & POINTER != 0 || d.appearance == 0x03C2 {
        "마우스"
    } else if d.flags & AUDIO != 0 || major == 4 {
        "오디오 기기"
    } else if d.flags & INPUT != 0 || major == 5 {
        "입력 장치"
    } else if major == 1 {
        "컴퓨터"
    } else if major == 2 {
        "휴대전화"
    } else {
        ""
    }
}

fn join(a: &str, b: &str) -> String {
    if a.is_empty() { b.to_string() } else { format!("{a} · {b}") }
}

/// `shzbt_device.last_error`: a code of the stack.
fn stack_failure(code: i16) -> &'static str {
    match code {
        -5 => "기기가 응답하지 않았습니다",
        -6 => "페어링이 거절되었습니다",
        -10 => "지원하지 않는 기기입니다",
        _ => "연결에 실패했습니다",
    }
}

/// The Win32 code a call returns.
fn failure(code: u32) -> String {
    match code {
        21 => "블루투스가 꺼져 있거나 켜지는 중입니다.".to_string(),
        50 => "지원하지 않는 기기입니다.".to_string(),
        170 => "다른 작업 중입니다. 잠시 뒤 다시 해 보세요.".to_string(),
        1167 => "블루투스 서비스가 응답하지 않습니다.".to_string(),
        1168 => "기기를 찾을 수 없습니다. 다시 검색하세요.".to_string(),
        1244 => "먼저 페어링해야 합니다.".to_string(),
        1460 => "기기가 응답하지 않았습니다.".to_string(),
        _ => format!("블루투스 요청에 실패했습니다. (오류 {code})"),
    }
}

impl PageSource for Bluetooth {
    fn info(&self) -> PageInfo {
        PageInfo {
            id: "bluetooth",
            title: "블루투스",
            summary: "키보드, 마우스, 헤드폰 같은 무선 기기를 연결합니다.",
            section: Section::Connect,
            order: 5,
            color: 0x007AFF,
            icon: Icon::Bluetooth,
            keywords: "블루투스 무선 페어링 헤드폰 이어폰 스피커 키보드 마우스 게임패드 bluetooth pair wireless",
        }
    }

    fn defaults(&self) -> &[(&'static str, &'static str)] {
        &[("bluetooth.on", "true"), ("bluetooth.discoverable", "false")]
    }

    /// The service remembers whether the radio is on; being visible ends with it.
    fn kept_by_system(&self) -> &[&str] {
        &["bluetooth.on", "bluetooth.discoverable"]
    }

    fn groups(&self, _: &Values) -> Vec<Group> {
        let Some(s) = self.state.as_deref() else {
            let text = if self.silent { "블루투스 서비스가 응답하지 않습니다" } else { "확인 중…" };
            return vec![Group::new(vec![Row::info("블루투스", text)])];
        };
        if s.present == 0 {
            return vec![Group::new(vec![
                Row::info("블루투스", "어댑터가 없습니다").note("USB 블루투스 어댑터를 꽂으면 여기에 나타납니다."),
            ])];
        }
        let status = match s.state {
            STATE_STARTING => "켜는 중…",
            STATE_FAILED => {
                "어댑터를 시작하지 못했습니다. 펌웨어를 따로 넣어야 하는 Intel·Realtek 어댑터는 아직 지원하지 않습니다."
            }
            _ => "",
        };
        let on = s.enabled != 0 && s.state == STATE_ON;
        let mut rows = vec![Row::switch("bluetooth.on", "블루투스").note(status)];
        if on {
            rows.push(
                Row::switch("bluetooth.discoverable", "다른 기기에서 검색 허용")
                    .note(format!("켜면 \"{}\"(으)로 보입니다.", text(&s.name))),
            );
        }
        let mut main = Group::new(rows);
        if s.keys_persist == 0 {
            main = main.footer("설치하지 않고 실행 중이라 전원을 끄면 페어링이 지워집니다.");
        }
        if let Some(problem) = &self.problem {
            main = main.footer(problem.clone());
        }
        let mut groups = vec![main];
        if !on {
            return groups;
        }
        groups.extend(Self::question(s));
        groups.extend(self.picker(s));
        groups.extend(s.devices().iter().filter(|d| d.flags & PAIRED != 0).map(Self::mine));
        if s.devices().iter().any(|d| d.flags & PAIRED != 0) {
            groups.push(self.transfers());
        }
        groups.push(Self::nearby(s));
        groups
    }

    fn apply(&mut self, key: &str, v: &Values) -> Result<(), String> {
        // Without a radio there is nothing to change ("reset" reaches every page).
        if !self.state.as_ref().is_some_and(|s| s.present != 0) {
            return Ok(());
        }
        let op = match key {
            "bluetooth.on" => OP_POWER,
            "bluetooth.discoverable" if self.state.as_ref().is_some_and(|s| s.state == STATE_ON) => OP_DISCOVERABLE,
            _ => return Ok(()),
        };
        self.perform(Command { op, arg: v.on(key) as u32, ..Command::default() })
    }

    fn action(&mut self, id: &str, input: &str, _: &mut Values) -> Result<Option<String>, String> {
        if let Some(done) = self.file_action(id) {
            done?;
            return Ok(None);
        }
        let command = self.command(id, input)?;
        self.perform(command)?;
        Ok(None)
    }

    fn sync(&mut self, v: &mut Values) {
        if let Some(s) = self.state.as_deref().filter(|s| s.present != 0) {
            v.set("bluetooth.on", (s.enabled != 0).to_string());
            v.set("bluetooth.discoverable", (s.discoverable != 0).to_string());
        }
    }

    fn refresh(&mut self) -> bool {
        let first = self.link.is_none();
        let mut changed = false;
        while let Some(Ok(answer)) = self.link.as_ref().map(|l| l.answers.try_recv()) {
            let (command, error) = (answer.0, answer.2);
            changed |= self.take(answer);
            if command.is_some() && error != 0 {
                self.problem = Some(failure(error));
                changed = true;
            }
        }
        if let Some(t) = &mut self.transfer {
            while let Ok(p) = t.progress.try_recv() {
                changed |= p != t.shown;
                t.shown = p;
            }
        }
        if self.open == 0 {
            self.send(None);
        }
        if first && let Some(Ok(answer)) = self.link.as_ref().map(|l| l.answers.recv_timeout(FIRST_WAIT)) {
            changed |= self.take(answer);
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use macrust_ui::settings::Control;

    fn name(text: &str) -> [u8; NAME] {
        let mut out = [0; NAME];
        out[..text.len()].copy_from_slice(text.as_bytes());
        out
    }

    /// A radio with a paired keyboard and headphones found nearby.
    fn page() -> Bluetooth {
        let mut s = Box::<Snapshot>::default();
        s.present = 1;
        s.enabled = 1;
        s.state = STATE_ON;
        s.keys_persist = 1;
        s.name = name("SHIZUKU-PC");
        s.count = 2;
        s.device[0] = Device {
            address: [1, 0, 0, 0, 0, 0xC0],
            flags: PAIRED | CONNECTED | KEYBOARD | INPUT,
            name: name("Keyboard"),
            ..Device::default()
        };
        s.device[1] = Device {
            address: [2, 0, 0, 0, 0, 0xC0],
            address_type: 1,
            flags: FOUND,
            class_of_device: 0x240404,
            ..Device::default()
        };
        Bluetooth { state: Some(s), ..Bluetooth::default() }
    }

    fn keys(page: &Bluetooth) -> Vec<String> {
        page.groups(&Values::default()).iter().flat_map(|g| g.rows.iter().map(|r| r.key.clone())).collect()
    }

    #[test]
    fn paired_and_nearby_devices_get_their_buttons() {
        let page = page();
        let keys = keys(&page);
        assert!(keys.contains(&"bluetooth.link/C0:00:00:00:00:01".to_string()), "{keys:?}");
        assert_eq!(page.command("bluetooth.link/C0:00:00:00:00:01", "").unwrap().op, OP_DISCONNECT);
        assert_eq!(page.command("bluetooth.search", "").unwrap().arg, 1);
        assert!(keys.contains(&"bluetooth.forget/C0:00:00:00:00:01".to_string()));
        assert!(keys.contains(&"bluetooth.pair/C0:00:00:00:00:02".to_string()));
        assert!(keys.contains(&"bluetooth.search".to_string()));
        let c = page.command("bluetooth.pair/C0:00:00:00:00:02", "").unwrap();
        assert_eq!((c.op, c.address, c.address_type), (OP_PAIR, [2, 0, 0, 0, 0, 0xC0], 1));
        assert!(page.command("bluetooth.pair/C0:00:00:00:00:09", "").is_err());
    }

    #[test]
    fn a_pairing_question_is_answered_with_its_serial() {
        let mut page = page();
        let s = page.state.as_mut().unwrap();
        s.prompt = PROMPT_ENTER_PASSKEY;
        s.prompt_serial = 7;
        s.prompt_address = s.device[1].address;
        assert!(keys(&page).contains(&"bluetooth.passkey".to_string()));
        let c = page.command("bluetooth.passkey", " 004217 ").unwrap();
        assert_eq!((c.op, c.arg, c.serial, c.passkey), (OP_ANSWER, 1, 7, 4217));
        for bad in ["", "12a4", "1234567", "-1", "+1"] {
            assert!(page.command("bluetooth.passkey", bad).is_err(), "{bad:?}");
        }
        assert_eq!(page.command("bluetooth.reject", "").unwrap().arg, 0);

        let s = page.state.as_mut().unwrap();
        s.prompt = PROMPT_SHOW_PASSKEY;
        s.prompt_number = 42;
        let shown = page.groups(&Values::default()).into_iter().flat_map(|g| g.rows).any(|r| {
            matches!(r.control, Control::Info(ref n) if n == "000042")
        });
        assert!(shown);
    }

    #[test]
    fn a_radio_that_is_off_shows_only_its_switch() {
        let mut page = page();
        let s = page.state.as_mut().unwrap();
        s.enabled = 0;
        s.state = 0;
        assert_eq!(keys(&page), ["bluetooth.on"]);
        let mut v = Values::default();
        page.sync(&mut v);
        assert_eq!(v.get("bluetooth.on"), "false");
        page.state.as_mut().unwrap().present = 0;
        assert_eq!(keys(&page), [""]);
        // Nothing to switch: no error, and nothing is asked of the service.
        assert!(page.apply("bluetooth.on", &v).is_ok() && page.link.is_none());
    }

    #[test]
    fn a_paired_phone_gets_files_sent_and_received() {
        let mut page = page();
        let s = page.state.as_mut().unwrap();
        s.device[0].class_of_device = 0x5A020C;
        s.device[0].flags = PAIRED;
        let all = keys(&page);
        assert!(all.contains(&"bluetooth.send/C0:00:00:00:00:01".to_string()), "{all:?}");
        assert!(all.contains(&"bluetooth.receive".to_string()));

        assert!(page.action("bluetooth.send/C0:00:00:00:00:01", "", &mut Values::default()).is_ok());
        assert!(keys(&page).contains(&"bluetooth.nofile".to_string()));
        page.picking.as_mut().unwrap().1 = vec![PathBuf::from("Documents").join("a.txt")];
        assert!(keys(&page).contains(&"bluetooth.file/0".to_string()));
        assert!(page.action("bluetooth.file/9", "", &mut Values::default()).is_err());
        assert!(page.action("bluetooth.file/0", "", &mut Values::default()).is_ok());
        assert!(page.picking.is_none() && keys(&page).contains(&"bluetooth.stop".to_string()));
        // No service here: the transfer ends by itself and says why.
        let t = page.transfer.as_mut().unwrap();
        while !t.shown.finished() {
            t.shown = t.progress.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        assert!(matches!(t.shown, Progress::Failed(_)), "{:?}", t.shown);
        assert!(!page.busy() && keys(&page).contains(&"bluetooth.receive".to_string()));
    }

    #[test]
    fn the_newest_files_are_offered_first() {
        let dir = std::env::temp_dir().join(format!("shz-bt-recent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for (i, name) in ["old", "new", ".hidden", "desktop.ini"].iter().enumerate() {
            let file = std::fs::File::create(dir.join(name)).unwrap();
            let at = std::time::UNIX_EPOCH + Duration::from_secs(1000 + i as u64);
            file.set_modified(at).unwrap();
        }
        assert_eq!(recent(std::slice::from_ref(&dir)), [dir.join("new"), dir.join("old")]);
    }

    #[test]
    fn without_a_service_the_page_says_so() {
        let mut page = Bluetooth::default();
        page.refresh();
        for _ in 0..50 {
            if page.silent {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
            page.refresh();
        }
        if cfg!(not(windows)) {
            assert!(page.silent);
            assert!(page.action("bluetooth.search", "", &mut Values::default()).is_err());
        }
    }
}
