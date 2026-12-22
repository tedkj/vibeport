//! Processes: the system's list (every process with its name, start time, parent and session,
//! in one `NtQuerySystemInformation` call, no handles opened), the facts about one of them that
//! need a handle (path, command line, user, whether it may be ended) and ending one.
//!
//! A process is always named by its PID *and* its start time: a PID is reused as soon as its
//! process is gone, so a PID alone could point at a stranger (a cached path, or worse, the
//! process an End would hit).

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};

/// A process in the system's list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    /// FILETIME (100 ns since 1601, UTC); 0 for the Idle and System processes.
    pub start: u64,
    pub session: u32,
}

/// Text from outside (process names, Restart Manager names, account names, errors) as it may be
/// shown or copied, at most 255 characters (see `clean_max`).
pub fn clean(s: &str) -> String {
    clean_max(s, 255)
}

/// The most of a command line shown: Windows allows 32K characters; the detail
/// panel shows the start and its tooltip the rest of these.
pub const CMDLINE_MAX: usize = 4096;

/// Outside text as it may be shown: invisible characters gone, runs of whitespace (a newline
/// or tab included) one space, so nothing can split a copied line or a row, trimmed, at most
/// `max` characters (an ellipsis marks a cut). The template's `text.rs`.
pub fn clean_max(s: &str, max: usize) -> String {
    clean_cut(s, max).0
}

/// `clean_max`, and whether it cut the text (its result may then be `max` or `max - 1`
/// characters: a cut that lands on a space drops the space).
pub fn clean_cut(s: &str, max: usize) -> (String, bool) {
    let mut out = String::with_capacity(s.len().min(max * 4));
    let mut space = false;
    let mut n = 0usize;
    let mut cut = false;
    for c in s.chars() {
        if c.is_whitespace() || c == '\u{2028}' || c == '\u{2029}' {
            space = !out.is_empty();
            continue;
        }
        if invisible(c) {
            continue;
        }
        if space {
            if n + 1 >= max {
                cut = true;
                break;
            }
            out.push(' ');
            n += 1;
            space = false;
        }
        if n >= max {
            cut = true;
            break;
        }
        out.push(c);
        n += 1;
    }
    if cut {
        // Room for the ellipsis: drop the last character (never a byte: chars only).
        out.pop();
        out.push('…');
    }
    (out, cut)
}

/// Characters that change how the text around them reads without showing themselves: controls,
/// bidirectional embeddings, overrides, isolates and marks, zero-width spaces and line
/// separators, the soft hyphen and the Unicode tag characters (U+E0000..U+E007F). The joiners
/// U+200C (ZWNJ) and U+200D (ZWJ) are not among them: emoji sequences and Persian, Arabic and
/// Indic names need them (family rule, 2026-10-20). The template's `text.rs`
/// function as is.
pub fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}')
}

fn wide_lossy(w: &[u16], max: usize) -> String {
    clean_max(&String::from_utf16_lossy(w), max)
}

fn read<T: Copy>(buf: &[u8], at: usize) -> Option<T> {
    let end = at.checked_add(std::mem::size_of::<T>())?;
    // SAFETY: inside the buffer; plain old data.
    (end <= buf.len()).then(|| unsafe { std::ptr::read_unaligned(buf.as_ptr().add(at) as *const T) })
}

// SYSTEM_PROCESS_INFORMATION on x64 (the layout every process tool reads; winternl.h hides
// these fields in Reserved1/Reserved2).
const OFF_CREATE: usize = 0x20;
const OFF_NAME_LEN: usize = 0x38;
const OFF_NAME_PTR: usize = 0x40;
const OFF_PID: usize = 0x50;
const OFF_PPID: usize = 0x58;
const OFF_SESSION: usize = 0x64;
const ENTRY_MIN: usize = 0x68;

#[cfg(not(target_pointer_width = "64"))]
compile_error!("The process list layout is the x64 one.");

/// The entries of a SystemProcessInformation buffer. `base` is the address the buffer had when
/// Windows filled it: names point into it. A name pointing outside is left empty, an entry
/// running past the end ends the walk.
pub fn parse_list(buf: &[u8], base: usize) -> Vec<Proc> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        if at + ENTRY_MIN > buf.len() {
            break;
        }
        let next = read::<u32>(buf, at).unwrap_or(0) as usize;
        let start = read::<u64>(buf, at + OFF_CREATE).unwrap_or(0);
        let len = read::<u16>(buf, at + OFF_NAME_LEN).unwrap_or(0) as usize;
        let ptr = read::<u64>(buf, at + OFF_NAME_PTR).unwrap_or(0) as usize;
        let pid = read::<u64>(buf, at + OFF_PID).unwrap_or(0) as u32;
        let ppid = read::<u64>(buf, at + OFF_PPID).unwrap_or(0) as u32;
        let session = read::<u32>(buf, at + OFF_SESSION).unwrap_or(0);
        let mut name = String::new();
        if ptr >= base && len > 0 && len.is_multiple_of(2) {
            let off = ptr - base;
            if off.checked_add(len).is_some_and(|e| e <= buf.len()) {
                let w: Vec<u16> = (0..len / 2).filter_map(|i| read::<u16>(buf, off + i * 2)).collect();
                name = wide_lossy(&w, 255);
            }
        }
        if name.is_empty() {
            name = match pid {
                0 => "System Idle Process".into(),
                4 => "System".into(),
                _ => String::new(),
            };
        }
        out.push(Proc { pid, ppid, name, start, session });
        if next == 0 {
            break;
        }
        at += next;
    }
    out
}

/// Every running process.
pub fn list() -> Result<Vec<Proc>, String> {
    use windows_sys::Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemProcessInformation};
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    // The size that fitted last time (the list is read every few seconds; asking twice each time
    // would double its cost).
    static LAST: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(512 * 1024);
    let mut size: u32 = LAST.load(std::sync::atomic::Ordering::Relaxed);
    for _ in 0..8 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut need = 0u32;
        let bytes = (buf.len() * 8) as u32;
        // SAFETY: the buffer is ours and as large as said.
        let st = unsafe { NtQuerySystemInformation(SystemProcessInformation, buf.as_mut_ptr().cast(), bytes, &mut need) };
        if st >= 0 {
            LAST.store(size, std::sync::atomic::Ordering::Relaxed);
            let base = buf.as_ptr() as usize;
            // SAFETY: a u64 buffer seen as its bytes.
            let b = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8) };
            return Ok(parse_list(b, base));
        }
        if st != STATUS_INFO_LENGTH_MISMATCH {
            return Err(format!("Windows did not give the process list (status {st:#x})"));
        }
        size = need.max(size).saturating_add(128 * 1024);
    }
    Err("The process list kept growing while it was read".into())
}

pub fn filetime(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

/// Now, as a FILETIME.
pub fn now() -> u64 {
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    let mut ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    filetime(ft)
}

/// A FILETIME as local wall-clock time: (year, month, day, hour, minute, second).
pub fn local(ft: u64) -> Option<(u16, u16, u16, u16, u16, u16)> {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    if ft == 0 {
        return None;
    }
    let f = FILETIME { dwLowDateTime: ft as u32, dwHighDateTime: (ft >> 32) as u32 };
    unsafe {
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        let mut loc: SYSTEMTIME = std::mem::zeroed();
        if FileTimeToSystemTime(&f, &mut utc) == 0 || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut loc) == 0 {
            return None;
        }
        Some((loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute, loc.wSecond))
    }
}

/// What a handle to the process tells (read on a worker: a domain account's name may need the
/// network). Every field the system would not give is None.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Facts {
    /// The process could be opened at all (to query it).
    pub opened: bool,
    /// The PID now belongs to another process (or none): nothing else here is filled in.
    pub gone: bool,
    pub path: Option<PathBuf>,
    /// The command line as shown (`clean_cut`: odd whitespace one space, invisible characters
    /// gone, at most `CMDLINE_MAX`): the window's detail panel.
    pub cmdline: Option<String>,
    /// The command line was cut at `CMDLINE_MAX` (its last part may be the start of anything).
    pub cmdline_cut: bool,
    /// The same command line as Windows holds it, never cleaned (at most `CMDLINE_MAX`
    /// characters, cut on a character): for a masker, which reads the characters `cmdline` has
    /// cleaned away (a no-break space inside one argument, a soft hyphen before an option) as the
    /// warning signs they are. Set with `cmdline` by `set_cmdline`, never shown as it is.
    pub cmdline_raw: Option<String>,
    /// `cmdline_raw` was cut at `CMDLINE_MAX`.
    pub cmdline_raw_cut: bool,
    pub user: Option<String>,
    /// The token named an account whose name could not be looked up (a domain controller out
    /// of reach): not "protected", and asked again rather than kept.
    pub user_unknown: bool,
    /// Runs elevated (as administrator).
    pub elevated: Option<bool>,
    /// Windows marks it critical: ending it stops the computer.
    pub critical: Option<bool>,
    /// This account may end it (PROCESS_TERMINATE was granted).
    pub can_end: bool,
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn open(pid: u32, access: u32) -> Option<Handle> {
    use windows_sys::Win32::System::Threading::OpenProcess;
    let h = unsafe { OpenProcess(access, 0, pid) };
    // Not `then_some(Handle(h))`: that builds the Handle first and drops it, and CloseHandle(null)
    // overwrites the last error a caller reads next ("no such process" read as "invalid handle").
    if h.is_null() { None } else { Some(Handle(h)) }
}

fn start_of(h: &Handle) -> Option<u64> {
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    let z = || FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z(), z(), z(), z());
    (unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) } != 0).then(|| filetime(c))
}

fn image_path(h: &Handle) -> Option<PathBuf> {
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // Kept as an OsString: a path Rust cannot spell is still the path Explorer needs.
    (unsafe { QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut len) } != 0).then(|| PathBuf::from(OsString::from_wide(&buf[..len as usize])))
}

/// The process's command line as Windows holds it (nothing cleaned or cut: `set_cmdline` does both).
fn command_line(h: &Handle) -> Option<String> {
    use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
    let mut size = 4096u32;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut need = 0u32;
        let st = unsafe { NtQueryInformationProcess(h.0, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut need) };
        if st >= 0 {
            let base = buf.as_ptr() as usize;
            // SAFETY: a u64 buffer seen as its bytes.
            let b = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8) };
            return unicode_string_raw(b, base, 0);
        }
        if need <= size {
            return None;
        }
        size = need + 64;
    }
    None
}

/// A UNICODE_STRING at `at` whose text lies inside the same buffer (as Windows returns them).
pub fn unicode_string_at(buf: &[u8], base: usize, at: usize) -> Option<String> {
    unicode_string_cut(buf, base, at).map(|t| t.0)
}

/// `unicode_string_at`, and whether the text was cut at `CMDLINE_MAX` (`clean_cut`).
pub fn unicode_string_cut(buf: &[u8], base: usize, at: usize) -> Option<(String, bool)> {
    unicode_string_raw(buf, base, at).map(|s| clean_cut(&s, CMDLINE_MAX))
}

/// The text of a UNICODE_STRING at `at` as it is, nothing cleaned or cut.
pub fn unicode_string_raw(buf: &[u8], base: usize, at: usize) -> Option<String> {
    let len = read::<u16>(buf, at)? as usize;
    let ptr = read::<u64>(buf, at + 8)? as usize;
    if len == 0 {
        return Some(String::new());
    }
    let off = ptr.checked_sub(base)?;
    if off.checked_add(len)? > buf.len() {
        return None;
    }
    let w: Vec<u16> = (0..len / 2).filter_map(|i| read::<u16>(buf, off + i * 2)).collect();
    Some(String::from_utf16_lossy(&w))
}

/// At most `max` characters of `s` as they are (cut on a character, never a byte), and whether
/// it was cut.
pub fn raw_cut(s: &str, max: usize) -> (String, bool) {
    match s.char_indices().nth(max) {
        Some((i, _)) => (s[..i].to_string(), true),
        None => (s.to_string(), false),
    }
}

/// A process's command line into `f`, from the text Windows holds (`raw`): `cmdline` as shown
/// (`clean_cut`) and `cmdline_raw` as it is (`raw_cut`), both at most `CMDLINE_MAX`. The one way
/// both are filled (the engine and the tests' fakes alike).
pub fn set_cmdline(f: &mut Facts, raw: &str) {
    let (shown, cut) = clean_cut(raw, CMDLINE_MAX);
    let (kept, raw_was_cut) = raw_cut(raw, CMDLINE_MAX);
    f.cmdline = Some(shown);
    f.cmdline_cut = cut;
    f.cmdline_raw = Some(kept);
    f.cmdline_raw_cut = raw_was_cut;
}

/// The account's name (None: not given; or not looked up, then the flag says so) and elevation.
fn token_user(h: &Handle) -> (Option<String>, bool, Option<bool>) {
    use windows_sys::Win32::Security::{GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser};
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let mut tok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(h.0, TOKEN_QUERY, &mut tok) } == 0 {
        return (None, false, None);
    }
    let tok = Handle(tok);
    let mut buf = vec![0u64; 64];
    let mut need = 0u32;
    let mut user = None;
    let mut unknown = false;
    if unsafe { GetTokenInformation(tok.0, TokenUser, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut need) } != 0 {
        let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let (mut name, mut dom) = (vec![0u16; 256], vec![0u16; 256]);
        let (mut nl, mut dl) = (name.len() as u32, dom.len() as u32);
        let mut use_: SID_NAME_USE = 0;
        if unsafe { LookupAccountSidW(std::ptr::null(), tu.User.Sid, name.as_mut_ptr(), &mut nl, dom.as_mut_ptr(), &mut dl, &mut use_) } != 0 {
            let (n, d) = (wide_lossy(&name[..nl as usize], 255), wide_lossy(&dom[..dl as usize], 255));
            user = Some(if d.is_empty() { n } else { format!("{d}\\{n}") });
        } else {
            unknown = true;
        }
    }
    let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let elevated = (unsafe { GetTokenInformation(tok.0, TokenElevation, (&mut el as *mut TOKEN_ELEVATION).cast(), 4, &mut need) } != 0).then_some(el.TokenIsElevated != 0);
    (user, unknown, elevated)
}

fn break_on_termination(h: &Handle) -> Option<bool> {
    use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBreakOnTermination};
    let mut v: u32 = 0;
    let st = unsafe { NtQueryInformationProcess(h.0, ProcessBreakOnTermination, (&mut v as *mut u32).cast(), 4, std::ptr::null_mut()) };
    (st >= 0).then_some(v != 0)
}

/// What `facts_with` reads beyond the path and the account (the window reads it all).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Want {
    /// The command line.
    pub cmdline: bool,
    /// Whether Windows marks it critical, and whether this account may end it (an open that
    /// asks for PROCESS_TERMINATE: nothing is ended).
    pub end_check: bool,
}

/// The facts about the process `pid` that started at `start` (0: whichever has the PID now).
pub fn facts(pid: u32, start: u64) -> Facts {
    facts_with(pid, start, Want { cmdline: true, end_check: true })
}

/// `facts`, reading only what `want` asks beyond the path, the account and its elevation (the
/// command line's least rights: a query-only open when `end_check` is false). Fields not read stay
/// None / false.
pub fn facts_with(pid: u32, start: u64, want: Want) -> Facts {
    use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE};
    let mut f = Facts::default();
    let Some(h) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
        // No such process (any more) is not "protected": it is gone.
        if unsafe { windows_sys::Win32::Foundation::GetLastError() } == windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER {
            f.opened = true;
            f.gone = true;
        }
        return f;
    };
    f.opened = true;
    if start != 0 && start_of(&h).is_some_and(|s| s != start) {
        f.gone = true;
        return f;
    }
    f.path = image_path(&h);
    if want.cmdline
        && let Some(raw) = command_line(&h)
    {
        set_cmdline(&mut f, &raw);
    }
    let (user, unknown, elevated) = token_user(&h);
    f.user = user;
    f.user_unknown = unknown;
    f.elevated = elevated;
    if want.end_check {
        f.critical = break_on_termination(&h).or_else(|| open(pid, PROCESS_QUERY_INFORMATION).and_then(|h2| break_on_termination(&h2)));
        // The rights `end` asks for: offering End and then failing on them would be worse.
        f.can_end = open(pid, PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE).is_some();
    }
    f
}

/// End the process `pid` that started at `start`, and wait (up to 3 s) until it is gone. The
/// start time is checked on the handle that ends it: a PID handed to a new process since it was
/// shown is never touched. Whether Windows marks it critical is read again while that handle is
/// held: a process can mark itself critical after its facts were read, and ending it then would
/// stop the computer. It is ended only when that read says it is not critical.
pub fn end(pid: u32, start: u64) -> Result<(), String> {
    end_with(pid, start, 1)
}

/// `end` for Restart Explorer, with the exit code of a crash: Windows starts the shell again by
/// itself after one, but takes code 1 as an exit somebody wanted and leaves the desktop gone.
pub fn end_explorer(pid: u32, start: u64) -> Result<(), String> {
    end_with(pid, start, 0xFFFF_FFFF)
}

fn end_with(pid: u32, start: u64, code: u32) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, GetLastError, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject};
    let Some(h) = open(pid, PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE) else {
        let e = unsafe { GetLastError() };
        return Err(if e == ERROR_ACCESS_DENIED {
            "Windows does not let this account end it. Run VibePort as administrator to end it.".into()
        } else {
            "It has already ended.".into()
        });
    };
    match start_of(&h) {
        Some(s) if start == 0 || s == start => {}
        _ => return Err(format!("It has already ended (PID {pid} now belongs to another process).")),
    }
    // Read as `facts_with` reads it. While `h` is held the PID cannot pass to another process, so
    // the second open by PID is the same process.
    if let Some(why) = critical_refusal(break_on_termination(&h).or_else(|| open(pid, PROCESS_QUERY_INFORMATION).and_then(|h2| break_on_termination(&h2)))) {
        return Err(why.into());
    }
    if unsafe { TerminateProcess(h.0, code) } == 0 {
        return Err(format!("Windows refused: {}", std::io::Error::last_os_error()));
    }
    if unsafe { WaitForSingleObject(h.0, 3000) } != WAIT_OBJECT_0 {
        return Err("It was told to end but has not gone yet.".into());
    }
    Ok(())
}

/// What `end`'s fresh read of the critical flag lets it do: only a "not critical" ends the
/// process. An answer that could not be read refuses as "critical" does: the window's End may
/// rest on facts read earlier, and ending a critical process stops the computer.
fn critical_refusal(critical: Option<bool>) -> Option<&'static str> {
    match critical {
        Some(false) => None,
        Some(true) => Some("Windows marks it critical (ending it would stop the computer)."),
        None => Some("Windows does not say whether it is critical (ending it could stop the computer)."),
    }
}

/// This process runs elevated.
pub fn self_elevated() -> bool {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    // A pseudo handle: closing it is harmless, but it is not ours to close.
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    // Only the elevation: no account name lookup (a domain account's may need the network).
    let mut tok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
        return false;
    }
    let tok = Handle(tok);
    let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut need = 0u32;
    (unsafe { GetTokenInformation(tok.0, TokenElevation, (&mut el as *mut TOKEN_ELEVATION).cast(), 4, &mut need) } != 0) && el.TokenIsElevated != 0
}

/// Is `pid` still the process that started at `start`? Ok(true) yes, Ok(false) it has ended (or
/// the PID is someone else's now), Err when Windows will not say (a protected process).
// Err is the third answer ("Windows will not say"), with nothing more to carry.
#[allow(clippy::result_unit_err)]
pub fn still(pid: u32, start: u64) -> Result<bool, ()> {
    use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, GetLastError};
    use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
    use windows_sys::Win32::System::Threading::GetExitCodeProcess;
    const STILL_ACTIVE: u32 = 259;
    match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Some(h) => match start_of(&h) {
            Some(s) if s != start => Ok(false),
            Some(_) => {
                // Ended, but someone still holds a handle to it (it lingers as an object).
                let mut code = 0u32;
                Ok(unsafe { GetExitCodeProcess(h.0, &mut code) } == 0 || code == STILL_ACTIVE)
            }
            None => Err(()),
        },
        None if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER => Ok(false),
        None => Err(()),
    }
}

/// The first wait before facts with a part that could not be read are asked again; it doubles
/// with each try that fails again, up to `RETRY_MAX_MS`.
pub const RETRY_FIRST_MS: u64 = 5_000;
pub const RETRY_MAX_MS: u64 = 60_000;

impl Facts {
    /// A part that could not be read this time and is worth asking again: the account's name
    /// (a domain controller out of reach), or whether it is critical when End would otherwise
    /// be offered. Never latched: asked again on the backoff.
    pub fn partial(&self) -> bool {
        !self.gone && (self.user_unknown || (self.critical.is_none() && self.can_end))
    }
}

/// One cached answer, and when it is asked again if it is partial.
struct Cached {
    facts: Facts,
    /// Tries that came back partial in a row.
    tries: u32,
    /// Clock ms from which it is asked again (u64::MAX: never, or a try is on its way).
    due: u64,
}

/// The facts asked for, cached by PID *and* start time: a reused PID is a different process
/// and never gets the old one's facts. Partial facts are kept (what was read stays on screen)
/// and asked again on a bounded backoff, never at every refresh.
#[derive(Default)]
pub struct FactCache {
    map: HashMap<(u32, u64), Cached>,
}

impl FactCache {
    pub fn get(&self, pid: u32, start: u64) -> Option<&Facts> {
        self.map.get(&(pid, start)).map(|c| &c.facts)
    }

    /// An answer that came at `now` (clock ms). A partial one is due again after the backoff.
    pub fn put(&mut self, pid: u32, start: u64, f: Facts, now: u64) {
        let tries = if f.partial() { self.map.get(&(pid, start)).map_or(0, |c| c.tries) + 1 } else { 0 };
        let due = if tries == 0 { u64::MAX } else { now.saturating_add(RETRY_FIRST_MS.saturating_mul(1 << (tries - 1).min(16)).min(RETRY_MAX_MS)) };
        self.map.insert((pid, start), Cached { facts: f, tries, due });
    }

    /// Whether the facts are partial and their wait is over; if so, they count as asked (not
    /// due again until the answer comes).
    pub fn take_due(&mut self, pid: u32, start: u64, now: u64) -> bool {
        match self.map.get_mut(&(pid, start)) {
            Some(c) if now >= c.due => {
                c.due = u64::MAX;
                true
            }
            _ => false,
        }
    }

    /// Forget processes that are no longer running (`alive` holds the running (pid, start)s).
    pub fn retain_alive(&mut self, alive: &std::collections::HashSet<(u32, u64)>) {
        self.map.retain(|k, _| alive.contains(k));
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// A job object whose processes end when its handle closes: when the owner drops it, and when
/// VibePort ends however it ends (a crash, Task Manager), since Windows closes the handle then.
/// The tests' children and netsh go in one.
pub struct Job(HANDLE);

// SAFETY: a job handle may be used and closed from any thread.
unsafe impl Send for Job {}

impl Job {
    pub fn new() -> Result<Job, String> {
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
        };
        // SAFETY: a fresh unnamed job; the limits struct is zeroed and sized.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let job = Job(job);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
            if SetInformationJobObject(job.0, JobObjectExtendedLimitInformation, (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(), size) == 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            Ok(job)
        }
    }

    /// Put a child just started into the job.
    pub fn take(&self, child: &std::process::Child) -> Result<(), String> {
        use std::os::windows::io::AsRawHandle;
        // SAFETY: both handles are valid for the call.
        if unsafe { windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(self.0, child.as_raw_handle() as HANDLE) } == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: our handle, closed once.
        unsafe { CloseHandle(self.0) };
    }
}
