//! What the file manager does to disks. The rules, in order: never overwrite,
//! never delete what has not been copied and compared, and never turn a failed
//! move to the trash into a permanent delete.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TRASH_DIR: &str = ".ShizukuTrash";
const CHUNK: usize = 256 * 1024;

/// Shared with the worker: the bytes done, and a request to stop.
#[derive(Default)]
pub struct Progress {
    pub cancel: AtomicBool,
    pub done: AtomicU64,
    pub total: AtomicU64,
}

impl Progress {
    fn check(&self) -> io::Result<()> {
        if self.cancel.load(Ordering::Relaxed) { Err(io::ErrorKind::Interrupted.into()) } else { Ok(()) }
    }
}

fn fail(kind: io::ErrorKind, what: &str) -> io::Error {
    io::Error::new(kind, what.to_string())
}

/// Whether anything, a dangling link included, has this path.
pub fn exists(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

/// A name nothing in `taken` has: "a.txt", "a 복사본.txt", "a 복사본 2.txt".
/// Folders keep dots in the name whole.
pub fn free_name(name: &str, dir: bool, word: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 && !dir => name.split_at(i),
        _ => (name, ""),
    };
    let first = format!("{stem} {word}{ext}");
    if !taken(&first) {
        return first;
    }
    (2..).map(|n| format!("{stem} {word} {n}{ext}")).find(|c| !taken(c)).unwrap_or(first)
}

/// The path `src` gets inside `dir` without overwriting anything there.
pub fn free_target(src: &Path, dir: &Path, word: &str) -> io::Result<PathBuf> {
    let name = src.file_name().ok_or_else(|| fail(io::ErrorKind::InvalidInput, "drive root"))?.to_string_lossy();
    let name = free_name(&name, src.is_dir(), word, |n| exists(&dir.join(n)));
    Ok(dir.join(name))
}

/// Whether `inner` is `outer` or lies in it, ignoring case as the disks do.
pub fn within(inner: &Path, outer: &Path) -> bool {
    let norm = |p: &Path| {
        let mut s = p.to_string_lossy().replace('/', "\\").to_lowercase();
        while s.ends_with('\\') {
            s.pop();
        }
        s
    };
    let (i, o) = (norm(inner), norm(outer));
    i == o || (i.starts_with(&o) && i.as_bytes().get(o.len()) == Some(&b'\\'))
}

/// Folders the system needs: moving or deleting them breaks the running
/// system or a user's profile. Drive roots are refused too.
pub fn protected(p: &str) -> bool {
    let s = p.replace('/', "\\").to_lowercase();
    let s = s.trim_end_matches('\\');
    let parts: Vec<&str> = s.split('\\').collect();
    if parts.len() < 2 || parts[0].len() != 2 || !parts[0].ends_with(':') {
        return parts.len() < 2;
    }
    matches!(
        parts[1..],
        ["shz"] | ["shz", "sys64" | "fonts" | "icons" | "wall" | "accounts" | "media"] | ["users"] | ["users", _] | [".shizukutrash"]
    ) || (parts.len() > 3 && parts[1] == "shz" && parts[2] == "sys64")
}

fn copy_file(src: &Path, dst: &Path, progress: &Progress) -> io::Result<()> {
    let mut from = File::open(src)?;
    let before = from.metadata()?;
    let mut to = OpenOptions::new().write(true).create_new(true).open(dst)?;
    let result = (|| {
        let mut buf = vec![0u8; CHUNK];
        loop {
            progress.check()?;
            let n = from.read(&mut buf)?;
            if n == 0 {
                break;
            }
            to.write_all(&buf[..n])?;
            progress.done.fetch_add(n as u64, Ordering::Relaxed);
        }
        to.sync_all()?;
        compare(src, dst, progress)?;
        let after = fs::metadata(src)?;
        if after.len() != before.len() || after.modified().ok() != before.modified().ok() {
            return Err(fail(io::ErrorKind::Other, "source changed while copying"));
        }
        // The copy keeps the original's time where the file system allows.
        if let Ok(t) = before.modified() {
            let _ = to.set_modified(t);
        }
        Ok(())
    })();
    drop(to);
    if result.is_err() {
        let _ = fs::remove_file(dst);
    }
    result
}

fn read_full(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut at = 0;
    while at < buf.len() {
        match f.read(&mut buf[at..])? {
            0 => break,
            n => at += n,
        }
    }
    Ok(at)
}

fn compare(a: &Path, b: &Path, progress: &Progress) -> io::Result<()> {
    let (mut a, mut b) = (File::open(a)?, File::open(b)?);
    let (mut x, mut y) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
    loop {
        progress.check()?;
        let n = read_full(&mut a, &mut x)?;
        let m = read_full(&mut b, &mut y)?;
        if n != m || x[..n] != y[..m] {
            return Err(fail(io::ErrorKind::InvalidData, "copy does not match the original"));
        }
        if n == 0 {
            return Ok(());
        }
    }
}

/// Bytes under `p`, links not followed.
pub fn size_of(p: &Path, progress: &Progress) -> io::Result<u64> {
    progress.check()?;
    let m = fs::symlink_metadata(p)?;
    if !m.is_dir() {
        return Ok(m.len());
    }
    let mut sum = 0;
    for e in fs::read_dir(p)? {
        sum += size_of(&e?.path(), progress)?;
    }
    Ok(sum)
}

/// Copies a file or folder to `dst`, which must not exist. All or nothing:
/// on any failure, what this call created is removed again.
pub fn copy_item(src: &Path, dst: &Path, progress: &Progress) -> io::Result<()> {
    if within(dst, src) {
        return Err(fail(io::ErrorKind::InvalidInput, "a folder cannot be copied into itself"));
    }
    if exists(dst) {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let mut made: Vec<(PathBuf, bool)> = Vec::new();
    let result = copy_tree(src, dst, progress, &mut made);
    if result.is_err() {
        // Only what we made, newest first; a folder someone else put files
        // into meanwhile stays.
        for (p, dir) in made.iter().rev() {
            let _ = if *dir { fs::remove_dir(p) } else { fs::remove_file(p) };
        }
    }
    result
}

fn copy_tree(src: &Path, dst: &Path, progress: &Progress, made: &mut Vec<(PathBuf, bool)>) -> io::Result<()> {
    progress.check()?;
    let m = fs::symlink_metadata(src)?;
    if m.file_type().is_symlink() {
        return Err(fail(io::ErrorKind::Unsupported, "links are not copied"));
    }
    if m.is_dir() {
        fs::create_dir(dst)?;
        made.push((dst.to_path_buf(), true));
        for e in fs::read_dir(src)? {
            let e = e?;
            copy_tree(&e.path(), &dst.join(e.file_name()), progress, made)?;
        }
    } else {
        copy_file(src, dst, progress)?;
        made.push((dst.to_path_buf(), false));
    }
    Ok(())
}

/// Deletes for good. Links are removed, never followed.
pub fn remove_tree(p: &Path, progress: &Progress) -> io::Result<()> {
    progress.check()?;
    let m = fs::symlink_metadata(p)?;
    if m.is_dir() {
        for e in fs::read_dir(p)? {
            remove_tree(&e?.path(), progress)?;
        }
        fs::remove_dir(p)
    } else {
        fs::remove_file(p)
    }
}

/// Renames within a volume and fails rather than replace.
pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<u16>>();
        let (a, b) = (wide(from), wide(to));
        // No MOVEFILE_REPLACE_EXISTING and no COPY_ALLOWED.
        if unsafe { windows_sys::Win32::Storage::FileSystem::MoveFileExW(a.as_ptr(), b.as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        // A change of letter case names the same file only on Windows.
        if exists(to) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        fs::rename(from, to)
    }
}

fn other_volume(e: &io::Error) -> bool {
    // ERROR_NOT_SAME_DEVICE, EXDEV.
    e.raw_os_error() == Some(if cfg!(windows) { 17 } else { 18 })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Moved {
    Done,
    /// Copied to another volume, but the original could not be removed.
    OriginalKept,
}

/// Moves `src` to `dst`, which must not exist. Across volumes the copy is
/// verified before anything of the original is removed.
pub fn move_item(src: &Path, dst: &Path, progress: &Progress) -> io::Result<Moved> {
    if protected(&src.to_string_lossy()) {
        return Err(fail(io::ErrorKind::PermissionDenied, "system folder"));
    }
    if within(dst, src) && !same_path(src, dst) {
        return Err(fail(io::ErrorKind::InvalidInput, "a folder cannot be moved into itself"));
    }
    match rename_noreplace(src, dst) {
        Ok(()) => Ok(Moved::Done),
        Err(e) if other_volume(&e) => {
            progress.total.fetch_add(size_of(src, progress)?, Ordering::Relaxed);
            copy_item(src, dst, progress)?;
            // A cancel from here on would leave half an original: finish.
            let finish = Progress::default();
            Ok(if remove_tree(src, &finish).is_ok() { Moved::Done } else { Moved::OriginalKept })
        }
        Err(e) => Err(e),
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    within(a, b) && within(b, a)
}

// ---------------------------------------------------------------------------
// The trash: one folder per volume, each item in its own numbered folder next
// to a small record of where it came from. Moving there is a rename, so it
// cannot lose data half way.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trashed {
    /// The item now.
    pub path: PathBuf,
    pub original: PathBuf,
    /// Seconds since 1970.
    pub time: u64,
    record: PathBuf,
}

/// "X:\.ShizukuTrash" for "X:\...".
pub fn trash_root(path: &str) -> Option<PathBuf> {
    let drive = path.get(..3)?;
    let b = drive.as_bytes();
    (b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        .then(|| PathBuf::from(format!("{}:\\{TRASH_DIR}", b[0].to_ascii_uppercase() as char)))
}

fn new_id() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    format!("{t:x}-{:x}-{:x}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Moves `src` into the trash folder `root` of its volume.
pub fn trash(src: &Path, root: &Path) -> io::Result<Trashed> {
    if protected(&src.to_string_lossy()) || within(src, root) || within(root, src) {
        return Err(fail(io::ErrorKind::PermissionDenied, "cannot go to the trash"));
    }
    let name = src.file_name().ok_or_else(|| fail(io::ErrorKind::InvalidInput, "drive root"))?;
    fs::symlink_metadata(src)?;
    if !exists(root) {
        fs::create_dir(root)?;
        hide(root);
    }
    let id = new_id();
    let dir = root.join(&id);
    let record = root.join(format!("{id}.info"));
    let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    // The record comes first: a power cut leaves at worst a record with no
    // item, which listing skips.
    let mut f = OpenOptions::new().write(true).create_new(true).open(&record)?;
    let text = format!("SHZFINDER1\npath={}\ntime={time}\n", src.to_string_lossy());
    let written = f.write_all(text.as_bytes()).and_then(|()| f.sync_all());
    drop(f);
    let path = dir.join(name);
    let moved = written.and_then(|()| fs::create_dir(&dir)).and_then(|()| rename_noreplace(src, &path));
    if let Err(e) = moved {
        let _ = fs::remove_dir(&dir);
        let _ = fs::remove_file(&record);
        return Err(e);
    }
    Ok(Trashed { path, original: src.to_path_buf(), time, record })
}

#[cfg(windows)]
fn hide(p: &Path) {
    use std::os::windows::ffi::OsStrExt;
    let w: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
    unsafe { windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(w.as_ptr(), 0x2) };
}

#[cfg(not(windows))]
fn hide(_: &Path) {}

/// What the trash folder `root` holds, newest first.
pub fn list_trash(root: &Path) -> Vec<Trashed> {
    let Ok(entries) = fs::read_dir(root) else { return Vec::new() };
    let mut out: Vec<Trashed> = entries
        .filter_map(|e| {
            let record = e.ok()?.path();
            if record.extension()? != "info" {
                return None;
            }
            let text = fs::read_to_string(&record).ok()?;
            let mut lines = text.lines();
            if lines.next()? != "SHZFINDER1" {
                return None;
            }
            let original = PathBuf::from(lines.next()?.strip_prefix("path=")?);
            let time = lines.next()?.strip_prefix("time=")?.parse().ok()?;
            // The record names only the original; the item is always the one
            // next to it, whatever the record says.
            let name = match original.to_string_lossy().rsplit(['\\', '/']).next() {
                Some(n) if !n.is_empty() && n != ".." => n.to_string(),
                _ => return None,
            };
            let path = record.with_extension("").join(name);
            exists(&path).then_some(Trashed { path, original, time, record })
        })
        .collect();
    out.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| a.path.cmp(&b.path)));
    out
}

fn forget(t: &Trashed) {
    if let Some(dir) = t.path.parent() {
        let _ = fs::remove_dir(dir);
    }
    let _ = fs::remove_file(&t.record);
}

/// Puts an item back. Something now at its old place is left alone, and the
/// item stays in the trash.
pub fn restore(t: &Trashed) -> io::Result<()> {
    if let Some(parent) = t.original.parent() {
        fs::create_dir_all(parent)?;
    }
    rename_noreplace(&t.path, &t.original)?;
    forget(t);
    Ok(())
}

/// Deletes a trashed item for good.
pub fn purge(t: &Trashed, progress: &Progress) -> io::Result<()> {
    remove_tree(&t.path, progress)?;
    forget(t);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("shz-ops-{tag}-{}", new_id()));
            fs::create_dir_all(&p).unwrap();
            Tmp(p)
        }
        fn file(&self, name: &str, body: &str) -> PathBuf {
            let p = self.0.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();
            p
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn names_never_collide() {
        let taken = ["a.txt", "a copy.txt", "v1.2"];
        let t = |n: &str| taken.contains(&n);
        assert_eq!(free_name("b.txt", false, "copy", t), "b.txt");
        assert_eq!(free_name("a.txt", false, "copy", t), "a copy 2.txt");
        assert_eq!(free_name("v1.2", true, "copy", t), "v1.2 copy");
    }

    #[test]
    fn copy_keeps_both_and_never_replaces() {
        let t = Tmp::new("copy");
        let a = t.file("src/a.txt", "one");
        let old = t.file("dst/a.txt", "old");
        let p = Progress::default();
        assert_eq!(copy_item(&a, &old, &p).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&old).unwrap(), "old");
        let to = free_target(&a, old.parent().unwrap(), "copy").unwrap();
        copy_item(&a, &to, &p).unwrap();
        assert_eq!(fs::read_to_string(to).unwrap(), "one");
    }

    #[test]
    fn folders_copy_whole_and_not_into_themselves() {
        let t = Tmp::new("tree");
        t.file("src/d/e/f.txt", "deep");
        let src = t.0.join("src/d");
        let p = Progress::default();
        assert!(copy_item(&src, &src.join("x"), &p).is_err());
        let dst = t.0.join("copy");
        copy_item(&src, &dst, &p).unwrap();
        assert_eq!(fs::read_to_string(dst.join("e/f.txt")).unwrap(), "deep");
    }

    #[test]
    fn a_cancelled_copy_leaves_nothing() {
        let t = Tmp::new("cancel");
        t.file("src/d/a", "a");
        let p = Progress::default();
        p.cancel.store(true, Ordering::Relaxed);
        let dst = t.0.join("out");
        assert!(copy_item(&t.0.join("src/d"), &dst, &p).is_err());
        assert!(!exists(&dst));
    }

    #[test]
    fn move_refuses_to_replace() {
        let t = Tmp::new("move");
        let a = t.file("a", "a");
        let b = t.file("b", "b");
        assert!(move_item(&a, &b, &Progress::default()).is_err());
        assert_eq!(fs::read_to_string(&a).unwrap(), "a");
        assert_eq!(fs::read_to_string(&b).unwrap(), "b");
    }

    #[test]
    fn trash_and_put_back() {
        let t = Tmp::new("trash");
        let root = t.0.join(TRASH_DIR);
        let a = t.file("docs/a.txt", "keep me");
        let x = trash(&a, &root).unwrap();
        assert!(!exists(&a));
        assert_eq!(list_trash(&root), vec![x.clone()]);
        // Something new at the old place is not replaced.
        t.file("docs/a.txt", "new");
        assert!(restore(&x).is_err());
        assert_eq!(fs::read_to_string(&a).unwrap(), "new");
        fs::remove_file(&a).unwrap();
        restore(&x).unwrap();
        assert_eq!(fs::read_to_string(&a).unwrap(), "keep me");
        assert!(list_trash(&root).is_empty());
    }

    #[test]
    fn a_folder_goes_to_the_trash_whole_and_can_be_purged() {
        let t = Tmp::new("purge");
        let root = t.0.join(TRASH_DIR);
        t.file("d/x", "1");
        let x = trash(&t.0.join("d"), &root).unwrap();
        purge(&x, &Progress::default()).unwrap();
        assert!(list_trash(&root).is_empty());
        assert!(!exists(&x.path));
    }

    #[test]
    fn system_folders_are_protected() {
        for p in ["C:\\", "c:", "C:\\SHZ", "C:\\SHZ\\SYS64", "C:\\SHZ\\SYS64\\CALC.EXE", "E:\\Users", "E:\\Users\\1000"] {
            assert!(protected(p), "{p}");
        }
        for p in ["C:\\work", "E:\\Users\\1000\\Documents", "E:\\SHZ\\DOCUMENTS\\a.txt", "D:\\file"] {
            assert!(!protected(p), "{p}");
        }
        assert_eq!(trash_root("e:\\a\\b"), Some(PathBuf::from("E:\\.ShizukuTrash")));
        assert_eq!(trash_root("\\\\srv\\x"), None);
    }
}
