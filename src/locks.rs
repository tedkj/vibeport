//! Who holds a file (or the files of a folder) open: Windows' Restart Manager (`RmStartSession`,
//! `RmRegisterResources`, `RmGetList`), the API installers use to ask "who has this open?". No
//! admin needed; programs running as administrator stay out of sight of a non-elevated caller.
//!
//! A folder registers its files (breadth first, the first 2000, said so). The Restart Manager
//! answers per session, not per file, so which files each holder has is found by splitting: a
//! session on each of `FAN` parts of a set that has holders, depth first, down to single files,
//! within `split_budget`; past it, a group is told as "one or more of N files".
//!
//! What a session costs is mostly the held files in its set (~120-600 ms each, measured; a
//! free file costs ~0.05 ms), so every level of splitting costs about one first session, and
//! the first held file is named after about 1/(FAN-1) of one. Eight parts a level (four levels
//! for 2000 files) instead of halves (eleven) costs a third as much; a budget of sessions or a
//! fixed 2 s was no bound at all or named nothing. So the budget follows the
//! first session: four of them (all of a few levels), at least 5 s, at most 15 s.
//!
//! The Restart Manager takes no path of 260 UTF-16 units or more (os error 29, whatever
//! LongPathsEnabled says): such a file is checked by its 8.3 short name where the volume has
//! those, and counted as not checked otherwise.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const FOLDER_LIMIT: usize = 2000;
/// Parts a set with holders is split into.
pub const FAN: usize = 8;
/// The least and the most time spent telling held files apart after the first session.
pub const SPLIT_TIME: Duration = Duration::from_secs(5);
pub const SPLIT_CAP: Duration = Duration::from_secs(15);

/// Time to spend telling held files apart, after a first session that took `first`.
pub fn split_budget(first: Duration) -> Duration {
    SPLIT_TIME.max(first * 4).min(SPLIT_CAP)
}
/// The longest path the Restart Manager takes is one less than this (MAX_PATH).
pub const RM_PATH_LIMIT: usize = 260;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Unknown,
    Window,
    OtherWindow,
    Service,
    Explorer,
    Console,
    Critical,
}

impl Kind {
    pub fn from_rm(t: i32) -> Kind {
        match t {
            1 => Kind::Window,
            2 => Kind::OtherWindow,
            3 => Kind::Service,
            4 => Kind::Explorer,
            5 => Kind::Console,
            1000 => Kind::Critical,
            _ => Kind::Unknown,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Kind::Window | Kind::OtherWindow => "app",
            Kind::Service => "service",
            Kind::Explorer => "Explorer",
            Kind::Console => "console",
            Kind::Critical => "critical",
            Kind::Unknown => "process",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    pub pid: u32,
    /// FILETIME of the process' start, as the Restart Manager reports it.
    pub start: u64,
    /// The Restart Manager's name for it (a window title's app name, or the service's).
    pub app: String,
    /// For a service: its short name ("Spooler").
    pub service: String,
    pub kind: Kind,
}

impl Holder {
    pub fn is_explorer(&self, exe: &str) -> bool {
        self.kind == Kind::Explorer || exe.eq_ignore_ascii_case("explorer.exe")
    }
}

/// One holder and what it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub holder: Holder,
    /// The files known to be held by it.
    pub files: Vec<PathBuf>,
    /// Files in groups not told apart (the budget ran out): it holds one or more of them.
    pub among: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub target: PathBuf,
    pub is_dir: bool,
    /// Files registered (1 for a file; 0 when it was stopped before the Restart Manager was asked).
    pub files: usize,
    /// The folder has more files than `FOLDER_LIMIT`: only the first were checked.
    pub truncated: bool,
    /// Subfolders that could not be listed (no permission).
    pub unreadable_dirs: usize,
    /// Files with paths too long for the Restart Manager and no short name: not checked (and
    /// not in `files`).
    pub too_long: usize,
    pub held: Vec<Held>,
    /// The file has the read-only attribute.
    pub read_only: bool,
    /// It is on a share or a mapped network drive: the Restart Manager knows only this PC's
    /// programs, so one on another PC that has it open is never among `held`.
    pub on_network: bool,
}

/// What the user typed or pasted, as a path (see `clean_os`).
pub fn clean_path(input: &str) -> Option<PathBuf> {
    clean_os(std::ffi::OsStr::new(input))
}

/// The one normaliser for a path from outside (typed, pasted, dropped, on the command line):
/// spaces and quotes around it go ("Copy as path" adds them; `C:\x"` is what Windows makes
/// of a quoted argument ending in a backslash), nothing left is no path. A relative path, or
/// one with `/`, `.` or `..` in it, is made whole; an absolute one keeps its exact units:
/// Windows' own tidying drops a trailing dot or space, so `end.` would be checked as `end`.
pub fn clean_os(input: &std::ffi::OsStr) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let units: Vec<u16> = input.encode_wide().collect();
    let space = |u: &u16| char::from_u32(u32::from(*u)).is_some_and(char::is_whitespace);
    let quote = |u: &u16| *u == u16::from(b'"');
    let trim = |mut s: &[u16], f: &dyn Fn(&u16) -> bool| {
        while s.first().is_some_and(f) {
            s = &s[1..];
        }
        while s.last().is_some_and(f) {
            s = &s[..s.len() - 1];
        }
        s.to_vec()
    };
    let t = trim(&trim(&trim(&units, &space), &quote), &space);
    if t.is_empty() {
        return None;
    }
    let p = PathBuf::from(std::ffi::OsString::from_wide(&t));
    let tidy = t.contains(&u16::from(b'/')) || t.split(|&c| c == u16::from(b'\\')).any(|c| c == [u16::from(b'.')] || c == [u16::from(b'.'), u16::from(b'.')]);
    Some(if p.is_absolute() && !tidy { p } else { std::path::absolute(&p).unwrap_or(p) })
}

/// `p` in its verbatim form (`\\?\C:\...`, `\\?\UNC\server\share\...`), for the calls that
/// read it: nothing is tidied away (a trailing dot or space stays), no MAX_PATH. Holders and
/// notes still name `p` itself.
pub fn verbatim(p: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let w: Vec<u16> = p.as_os_str().encode_wide().collect();
    let pre = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let v = if w.starts_with(&pre(r"\\?\")) || w.starts_with(&pre(r"\\.\")) || !p.is_absolute() {
        w
    } else if w.starts_with(&pre(r"\\")) {
        [pre(r"\\?\UNC\"), w[2..].to_vec()].concat()
    } else {
        [pre(r"\\?\"), w].concat()
    };
    PathBuf::from(std::ffi::OsString::from_wide(&v))
}

/// A name in `p` ends in a dot or a space: Windows' plain paths cannot reach it.
fn needs_verbatim(p: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    p.components().any(|c| match c {
        std::path::Component::Normal(n) => n.encode_wide().last().is_some_and(|u| u == u16::from(b'.') || u == u16::from(b' ')),
        _ => false,
    })
}

/// The first `limit` files under `dir`, breadth first (its own files before its subfolders'),
/// without following links or junctions. `stop` is asked between folders. Folders are read
/// through their verbatim form (a folder named `x.` is listed as itself).
pub fn walk(dir: &Path, limit: usize, stop: &dyn Fn() -> bool) -> (Vec<PathBuf>, bool, usize) {
    walk_with(dir, limit, stop, &|d: &Path| {
        let rd = std::fs::read_dir(verbatim(d))?;
        Ok(Box::new(rd.map(|e| e.and_then(|e| Ok((e.file_name(), e.file_type()?))))))
    })
}

/// One folder's entries as `walk_with` takes them (read as they are needed): each a name and
/// its type, or the error that broke the listing off.
pub type Entries = std::io::Result<Box<dyn Iterator<Item = std::io::Result<(std::ffi::OsString, std::fs::FileType)>>>>;

/// `walk` over `list`. A folder that cannot be listed, or whose listing breaks off, counts as a
/// folder not read (what came before the break is kept).
pub fn walk_with(dir: &Path, limit: usize, stop: &dyn Fn() -> bool, list: &dyn Fn(&Path) -> Entries) -> (Vec<PathBuf>, bool, usize) {
    let mut files = Vec::new();
    let mut unreadable = 0;
    let mut queue = VecDeque::from([dir.to_path_buf()]);
    while let Some(d) = queue.pop_front() {
        if stop() {
            break;
        }
        let Ok(entries) = list(&d) else {
            unreadable += 1;
            continue;
        };
        let mut subdirs = Vec::new();
        for e in entries {
            let Ok((name, ft)) = e else {
                unreadable += 1;
                break;
            };
            if ft.is_symlink() {
                continue; // a link or junction is not the folder's own content
            }
            if ft.is_dir() {
                subdirs.push(d.join(name));
            } else {
                if files.len() == limit {
                    return (files, true, unreadable);
                }
                files.push(d.join(name));
            }
        }
        queue.extend(subdirs);
    }
    (files, false, unreadable)
}

pub type Query<'a> = dyn FnMut(&[PathBuf]) -> Result<Vec<Holder>, String> + 'a;

/// Which holder holds which of `files`, asking `query` (one Restart Manager session per call);
/// `more` is asked before every session after the first (false: tell the rest as groups).
pub fn attribute(files: &[PathBuf], query: &mut Query, more: &mut dyn FnMut() -> bool, stop: &dyn Fn() -> bool) -> Result<Vec<Held>, String> {
    let all = query(files)?;
    let mut out: Vec<Held> = Vec::new();
    for h in &all {
        entry(&mut out, h);
    }
    if !all.is_empty() {
        split(files, all, query, more, &mut out, stop)?;
    }
    // One that let go between two sessions holds nothing now.
    out.retain(|h| !h.files.is_empty() || h.among > 0);
    Ok(out)
}

fn entry<'a>(out: &'a mut Vec<Held>, h: &Holder) -> &'a mut Held {
    let i = match out.iter().position(|x| x.holder.pid == h.pid && x.holder.start == h.start) {
        Some(i) => i,
        None => {
            out.push(Held { holder: h.clone(), files: Vec::new(), among: 0 });
            out.len() - 1
        }
    };
    &mut out[i]
}

fn split(files: &[PathBuf], here: Vec<Holder>, query: &mut Query, more: &mut dyn FnMut() -> bool, out: &mut Vec<Held>, stop: &dyn Fn() -> bool) -> Result<(), String> {
    if files.len() == 1 {
        for h in &here {
            entry(out, h).files.push(files[0].clone());
        }
        return Ok(());
    }
    for part in files.chunks(files.len().div_ceil(FAN)) {
        if stop() {
            return Ok(()); // a newer check came: this answer is dropped anyway
        }
        if !more() {
            // Not told apart: each holder here may hold some of them.
            for h in &here {
                entry(out, h).among += part.len();
            }
            continue;
        }
        let hs = query(part)?;
        if !hs.is_empty() {
            split(part, hs, query, more, out, stop)?;
        }
    }
    Ok(())
}

struct Session(u32);

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::System::RestartManager::RmEndSession(self.0) };
    }
}

/// One Restart Manager session over `files`: the processes that have any of them open.
pub fn rm_query(files: &[PathBuf]) -> Result<Vec<Holder>, String> {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::RestartManager::{CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmGetList, RmRegisterResources, RmStartSession};
    let words = |e: u32| std::io::Error::from_raw_os_error(e as i32).to_string();
    let mut handle = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    let r = unsafe { RmStartSession(&mut handle, 0, key.as_mut_ptr()) };
    if r != ERROR_SUCCESS {
        return Err(format!("The Restart Manager would not start: {}", words(r)));
    }
    let session = Session(handle);
    let wide: Vec<Vec<u16>> = files.iter().map(|f| crate::host::wide_path(f)).collect();
    let ptrs: Vec<*const u16> = wide.iter().map(|w| w.as_ptr()).collect();
    let r = unsafe { RmRegisterResources(session.0, ptrs.len() as u32, ptrs.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) };
    if r != ERROR_SUCCESS {
        return Err(format!("The Restart Manager would not take the files: {}", words(r)));
    }
    let mut room = 16u32;
    for _ in 0..6 {
        let mut list: Vec<RM_PROCESS_INFO> = vec![RM_PROCESS_INFO::default(); room as usize];
        let (mut needed, mut count, mut reasons) = (0u32, room, 0u32);
        let r = unsafe { RmGetList(session.0, &mut needed, &mut count, list.as_mut_ptr(), &mut reasons) };
        if r == ERROR_SUCCESS {
            list.truncate(count as usize);
            return Ok(list.iter().map(holder_of).collect());
        }
        if r != ERROR_MORE_DATA {
            return Err(format!("The Restart Manager could not list the processes: {}", words(r)));
        }
        room = needed + 8;
    }
    Err("The list of processes kept growing while it was read".into())
}

fn holder_of(p: &windows_sys::Win32::System::RestartManager::RM_PROCESS_INFO) -> Holder {
    let z = |w: &[u16]| -> String { crate::procs::clean(&String::from_utf16_lossy(&w[..w.iter().position(|&c| c == 0).unwrap_or(w.len())])) };
    Holder {
        pid: p.Process.dwProcessId,
        start: crate::procs::filetime(p.Process.ProcessStartTime),
        app: z(&p.strAppName),
        service: z(&p.strServiceShortName),
        kind: Kind::from_rm(p.ApplicationType),
    }
}

fn read_only(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_READONLY, GetFileAttributesW, INVALID_FILE_ATTRIBUTES};
    let a = unsafe { GetFileAttributesW(crate::host::wide_path(path).as_ptr()) };
    a != INVALID_FILE_ATTRIBUTES && a & FILE_ATTRIBUTE_READONLY != 0
}

fn units(p: &Path) -> usize {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().count()
}

/// The 8.3 short form of `p` (on a volume without short names: `p` itself, unchanged).
pub fn short_name(p: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    // The \\?\ form takes no '/', '..' or relative path: make it whole first.
    let p = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let w: Vec<u16> = p.as_os_str().encode_wide().collect();
    let pre = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    // The \\?\ form lets the call itself take a path past MAX_PATH.
    let mut long = if w.starts_with(&pre("\\\\?\\")) {
        w
    } else if w.starts_with(&pre("\\\\")) {
        [pre("\\\\?\\UNC\\"), w[2..].to_vec()].concat()
    } else {
        [pre("\\\\?\\"), w].concat()
    };
    long.push(0);
    let mut buf = vec![0u16; 512];
    let n = loop {
        let n = unsafe { GetShortPathNameW(long.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            break n;
        }
        buf.resize(n, 0);
    };
    buf.truncate(n);
    let out = if buf.starts_with(&pre("\\\\?\\UNC\\")) {
        [pre("\\\\"), buf[8..].to_vec()].concat()
    } else if buf.starts_with(&pre("\\\\?\\")) {
        buf[4..].to_vec()
    } else {
        buf
    };
    Some(PathBuf::from(std::ffi::OsString::from_wide(&out)))
}

/// `files` as the Restart Manager can take them: one too long for it is asked by its short
/// name (`asked`: the original to the form queried) or, without one that fits, counted.
fn fit(files: Vec<PathBuf>, short: &dyn Fn(&Path) -> Option<PathBuf>) -> (Vec<PathBuf>, HashMap<PathBuf, PathBuf>, usize) {
    let mut asked = HashMap::new();
    let mut too_long = 0;
    let kept = files
        .into_iter()
        .filter(|f| {
            // A name ending in a dot or a space: asked by its verbatim form (a plain one is
            // tidied into another file's name, and "nothing holds it" would be a wrong answer).
            if needs_verbatim(f) {
                let v = verbatim(f);
                if units(&v) < RM_PATH_LIMIT {
                    asked.insert(f.clone(), v);
                    return true;
                }
            } else if units(f) < RM_PATH_LIMIT {
                return true;
            }
            match short(f).filter(|s| units(s) < RM_PATH_LIMIT) {
                Some(s) => {
                    asked.insert(f.clone(), s);
                    true
                }
                None => {
                    too_long += 1;
                    false
                }
            }
        })
        .collect();
    (kept, asked, too_long)
}

/// `path` is a share's, or on a drive letter Windows calls a network drive (`drive_type`).
fn on_network(path: &Path, drive_type: &dyn Fn(u8) -> u32) -> bool {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(p)) = path.components().next() else { return false };
    match p.kind() {
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => true,
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => drive_type(d) == 4, // DRIVE_REMOTE
        _ => false,
    }
}

fn drive_type(letter: u8) -> u32 {
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: a NUL-terminated drive root.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) }
}

/// Check `path` (a file, or a folder's files) with `query` as the Restart Manager and `short`
/// for the short names of paths too long for it.
pub fn check_with(path: &Path, query: &mut Query, short: &dyn Fn(&Path) -> Option<PathBuf>, stop: &dyn Fn() -> bool) -> Result<Report, String> {
    let cannot = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => format!("Not found: {}", path.display()),
        std::io::ErrorKind::PermissionDenied => format!("This account may not look at {}", path.display()),
        _ => format!("Cannot look at {}: {e}", path.display()),
    };
    // Read through the verbatim form: `end.` is looked at as itself, not as `end`.
    let meta = std::fs::metadata(verbatim(path)).map_err(cannot)?;
    if meta.is_dir() {
        // A folder this account may not list is an error, not an empty folder.
        std::fs::read_dir(verbatim(path)).map_err(cannot)?;
    }
    let mut rep = Report { target: path.to_path_buf(), is_dir: meta.is_dir(), on_network: on_network(path, &drive_type), ..Report::default() };
    let files = if rep.is_dir {
        let (files, truncated, unreadable) = walk(path, FOLDER_LIMIT, stop);
        rep.truncated = truncated;
        rep.unreadable_dirs = unreadable;
        files
    } else {
        rep.read_only = read_only(&verbatim(path));
        vec![path.to_path_buf()]
    };
    let (files, asked, too_long) = fit(files, short);
    if !rep.is_dir && too_long > 0 {
        return Err(format!("Too deep for the Restart Manager ({RM_PATH_LIMIT}+ characters, no short name): {}", path.display()));
    }
    rep.too_long = too_long;
    // Told to stop while it was still listing: nobody was asked about any of them.
    if stop() || files.is_empty() {
        return Ok(rep);
    }
    rep.files = files.len();
    // Holders are told against the original paths; only the session sees the short ones.
    let mut q = |set: &[PathBuf]| -> Result<Vec<Holder>, String> {
        if asked.is_empty() {
            return query(set);
        }
        query(&set.iter().map(|f| asked.get(f).unwrap_or(f).clone()).collect::<Vec<_>>())
    };
    // `more` is first asked right after the first session: that is when the budget is known.
    let begun = Instant::now();
    let mut until: Option<Instant> = None;
    let mut more = || {
        let now = Instant::now();
        now < *until.get_or_insert_with(|| now + split_budget(now - begun))
    };
    rep.held = attribute(&files, &mut q, &mut more, stop)?;
    Ok(rep)
}

/// Check `path` with the system's Restart Manager.
pub fn check(path: &Path, stop: &dyn Fn() -> bool) -> Result<Report, String> {
    check_with(path, &mut |f: &[PathBuf]| rm_query(f), &short_name, stop)
}

/// The likely reasons a delete still fails when nothing holds it.
pub fn reasons(rep: &Report, elevated: bool) -> Vec<String> {
    let mut v = Vec::new();
    if rep.on_network {
        v.push("It is on the network: a program on another PC may have it open, and VibePort sees only the programs on this PC.".to_string());
    }
    if rep.read_only {
        v.push("It is read-only: untick Read-only in its Properties first.".to_string());
    }
    v.push(if rep.is_dir { "This account may not be allowed to change it or something in it (its permissions)." } else { "This account may not be allowed to change it (its permissions)." }.to_string());
    if !elevated {
        v.push("A program running as administrator may hold it: run VibePort as administrator to see those.".to_string());
    }
    if rep.is_dir {
        v.push("A program (a console window, often) may be working inside it: its current folder is not a lock the Restart Manager sees.".to_string());
    }
    v
}
