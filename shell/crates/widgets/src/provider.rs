//! Widgets that other programs supply, interface version 1 (docs/WIDGETS.md).
//! The program runs as its own process, started only when the person has put
//! its widget somewhere; it talks in lines over its standard input and output.
//! Everything it sends is bounded and treated as text.

pub const VERSION: u32 = 1;
pub const MAX_LINE: usize = 512;
const MAX_ROWS: usize = 16;
const MAX_TEXT: usize = 120;
const MAX_MANIFEST: usize = 4096;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub exe: String,
    pub sizes: Vec<crate::model::Size>,
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect::<String>().trim().to_string()
}

/// A `*.widget` file: `key = value` lines with widget = 1, id, name, exe and
/// optionally sizes = s,m,l.
pub fn manifest(text: &str) -> Option<Manifest> {
    if text.len() > MAX_MANIFEST {
        return None;
    }
    let kv = shz_overlay::settings::parse(text.trim_start_matches('\u{feff}'));
    if kv.get("widget")?.parse::<u32>().ok()? != VERSION {
        return None;
    }
    let id = kv.get("id")?.to_string();
    let ok = !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    let name = clean(kv.get("name")?);
    let exe = kv.get("exe")?.to_string();
    // A full path on a drive: never something found by searching.
    let full = exe.len() > 3 && exe.len() < 260 && exe.as_bytes()[0].is_ascii_alphabetic() && &exe[1..3] == ":\\" && !exe.contains('"');
    let mut sizes: Vec<_> = kv.get("sizes").map_or("s,m,l", |s| s).split(',').filter_map(|s| crate::model::Size::from_id(s.trim())).collect();
    sizes.dedup();
    (ok && full && !name.is_empty() && !sizes.is_empty()).then_some(Manifest { id, name, exe, sizes })
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Row {
    Big(String),
    Line(String),
    Bar(u8, String),
    Button(String, String),
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Frame {
    pub title: String,
    pub rows: Vec<Row>,
}

/// Collects the provider's output into frames.
#[derive(Default)]
pub struct Reader {
    partial: Vec<u8>,
    /// A line longer than MAX_LINE is being thrown away.
    overflow: bool,
    greeted: bool,
    building: Option<Frame>,
}

impl Reader {
    /// Feeds bytes; returns the newest complete frame among them.
    pub fn feed(&mut self, bytes: &[u8]) -> Option<Frame> {
        let mut done = None;
        for &b in bytes {
            if b == b'\n' {
                if !std::mem::take(&mut self.overflow) {
                    let line = String::from_utf8_lossy(&self.partial).into_owned();
                    if let Some(f) = self.line(line.trim_end_matches('\r')) {
                        done = Some(f);
                    }
                }
                self.partial.clear();
            } else if self.partial.len() < MAX_LINE {
                self.partial.push(b);
            } else {
                self.overflow = true;
            }
        }
        done
    }

    fn line(&mut self, line: &str) -> Option<Frame> {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        if !self.greeted {
            self.greeted = word == "shzwidget" && rest.trim() == "1";
            return None;
        }
        match word {
            "begin" => self.building = Some(Frame::default()),
            "end" => return self.building.take(),
            _ => {
                let f = self.building.as_mut()?;
                if word == "title" {
                    f.title = clean(rest);
                } else if f.rows.len() < MAX_ROWS {
                    let row = match word {
                        "big" => Row::Big(clean(rest)),
                        "line" => Row::Line(clean(rest)),
                        "bar" => {
                            let (n, label) = rest.split_once(' ').unwrap_or((rest, ""));
                            Row::Bar(n.parse::<u32>().ok()?.min(100) as u8, clean(label))
                        }
                        "button" => {
                            let (id, label) = rest.split_once(' ')?;
                            let id_ok = !id.is_empty() && id.len() <= 32 && id.chars().all(|c| c.is_ascii_graphic());
                            id_ok.then(|| Row::Button(id.to_string(), clean(label)))?
                        }
                        // Unknown words are for later versions.
                        _ => return None,
                    };
                    f.rows.push(row);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Size;

    #[test]
    fn manifests_need_a_full_path_and_a_plain_id() {
        let good = "widget = 1\nid = sample.uptime\nname = 가동 시간\nexe = C:\\SHZ\\SYS64\\SHZUPTIM.EXE\nsizes = s,m\n";
        let m = manifest(good).unwrap();
        assert_eq!((m.id.as_str(), m.sizes.clone()), ("sample.uptime", vec![Size::Small, Size::Medium]));
        assert_eq!(manifest(&good.replace("C:\\SHZ\\SYS64\\", "")), None);
        assert_eq!(manifest(&good.replace("widget = 1", "widget = 2")), None);
        assert_eq!(manifest(&good.replace("sample.uptime", "a\tb")), None);
        assert_eq!(manifest(&"x".repeat(5000)), None);
    }

    #[test]
    fn frames_are_read_in_pieces_and_bounded() {
        let mut r = Reader::default();
        assert_eq!(r.feed(b"begin\nend\n"), None, "nothing before the greeting");
        assert_eq!(r.feed(b"shzwidget 1\r\nbegin\ntitle Up"), None);
        let f = r.feed(b"time\nbig 3:12\nbar 250 load\nbutton go Go now\nfuture x\nbar ? x\nend\n").unwrap();
        assert_eq!(f.title, "Uptime");
        assert_eq!(f.rows, vec![Row::Big("3:12".into()), Row::Bar(100, "load".into()), Row::Button("go".into(), "Go now".into())]);
        let long = [b"begin\nline ".to_vec(), vec![b'a'; 100_000], b"\nline ok\nend\n".to_vec()].concat();
        assert_eq!(r.feed(&long).unwrap().rows, vec![Row::Line("ok".into())]);
        let many = format!("begin\n{}end\n", "line x\n".repeat(100));
        assert_eq!(r.feed(many.as_bytes()).unwrap().rows.len(), MAX_ROWS);
    }
}
