//! Everything the controller asks of Windows, behind one trait: the tests hand it a scripted
//! computer (`fake::FakeOs`), the app the real one.

use crate::locks::Report;
use crate::procs::{Facts, Proc};
use crate::tables::Endpoint;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Local wall-clock time: (year, month, day, hour, minute, second).
pub type Local = (u16, u16, u16, u16, u16, u16);

pub trait Os: Send + Sync {
    fn endpoints(&self) -> Result<Vec<Endpoint>, String>;
    fn processes(&self) -> Result<Vec<Proc>, String>;
    /// Is `pid` still the process that started at `start`? Err: Windows will not say.
    // Err is the third answer ("Windows will not say"), with nothing more to carry.
    #[allow(clippy::result_unit_err)]
    fn still(&self, pid: u32, start: u64) -> Result<bool, ()>;
    /// Path, command line, user, what may be done to it (needs a handle; may be slow).
    fn facts(&self, pid: u32, start: u64) -> Facts;
    /// Who holds `path` (a file, or a folder's files) open. `stop`: a newer check came.
    fn check(&self, path: &Path, stop: &dyn Fn() -> bool) -> Result<Report, String>;
    fn end(&self, pid: u32, start: u64) -> Result<(), String>;
    /// End Explorer and see it back (Windows restarts the shell itself; started here if not).
    /// Only one of this session: `OTHER_SESSION` for another's.
    fn restart_explorer(&self, pid: u32, start: u64) -> Result<(), String>;
    fn reverse(&self, ip: IpAddr) -> crate::names::Lookup;
    /// Now, as a FILETIME.
    fn now(&self) -> u64;
    fn local(&self, filetime: u64) -> Option<Local>;
    fn elevated(&self) -> bool;
    fn windows_dir(&self) -> PathBuf;
    /// The reserved (excluded) port ranges and the dynamic ranges (one netsh run; ~50 ms).
    fn reserved(&self) -> crate::reserved::Snapshot;
    /// Bind TCP `port` (IPv4 and IPv6, exclusively, never listening) and close it at once: is it
    /// usable? UDP is not bound: the UDP table lists every UDP socket.
    fn test_bind(&self, port: u16) -> crate::reserved::Bind;
}

pub struct RealOs;

impl Os for RealOs {
    fn endpoints(&self) -> Result<Vec<Endpoint>, String> {
        crate::tables::all()
    }

    fn processes(&self) -> Result<Vec<Proc>, String> {
        crate::procs::list()
    }

    fn still(&self, pid: u32, start: u64) -> Result<bool, ()> {
        crate::procs::still(pid, start)
    }

    fn facts(&self, pid: u32, start: u64) -> Facts {
        crate::procs::facts(pid, start)
    }

    fn check(&self, path: &Path, stop: &dyn Fn() -> bool) -> Result<Report, String> {
        crate::locks::check(path, stop)
    }

    fn end(&self, pid: u32, start: u64) -> Result<(), String> {
        crate::procs::end(pid, start)
    }

    fn restart_explorer(&self, pid: u32, start: u64) -> Result<(), String> {
        let list = crate::procs::list()?;
        let session = explorer_session(&list, pid, start, std::process::id())?;
        // The Explorers running before the end: one not among them afterwards was started since.
        let earlier: Vec<(u32, u64)> = list.iter().filter(|p| p.session == session && p.name.eq_ignore_ascii_case("explorer.exe")).map(|p| (p.pid, p.start)).collect();
        // Whether it is the shell (the desktop and taskbar), not a folder window's own process.
        let was_shell = shell_pid() == Some(pid);
        crate::procs::end_explorer(pid, start)?;
        // By its full path, started in System32 (family fix 2026-10-23).
        let launch = || crate::host::explorer_command().and_then(|mut c| spawn_apart(&mut c).map(|_| ()).map_err(|e| e.to_string()));
        explorer_back(pid, start, session, was_shell, &earlier, &crate::procs::list, &shell_pid, &|| std::thread::sleep(std::time::Duration::from_millis(100)), &launch)
    }

    fn reverse(&self, ip: IpAddr) -> crate::names::Lookup {
        use crate::names::Reverse;
        crate::names::SystemDns.reverse(ip)
    }

    fn now(&self) -> u64 {
        crate::procs::now()
    }

    fn local(&self, filetime: u64) -> Option<Local> {
        crate::procs::local(filetime)
    }

    fn elevated(&self) -> bool {
        crate::procs::self_elevated()
    }

    fn windows_dir(&self) -> PathBuf {
        // From Windows, never the environment (family fix 2026-10-23).
        crate::host::windows_dir(false).unwrap_or_else(|| PathBuf::from("C:\\Windows"))
    }

    fn reserved(&self) -> crate::reserved::Snapshot {
        crate::reserved::read()
    }

    fn test_bind(&self, port: u16) -> crate::reserved::Bind {
        crate::reserved::test_bind(port)
    }
}

/// Starts `c` with nothing of this program's own input and output: the Explorer it starts runs on
/// long after VibePort-cli has ended, and one that holds the pipe a script reads the answer from
/// keeps that script waiting for as long. Null for its own three is not enough: Windows hands
/// every inheritable handle on to it, and the three this program was given are such handles.
fn spawn_apart(c: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    use std::os::windows::io::AsRawHandle;
    use std::process::Stdio;
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    for h in [std::io::stdin().as_raw_handle(), std::io::stdout().as_raw_handle(), std::io::stderr().as_raw_handle()] {
        // SAFETY: this process's own standard handle, only a flag of it changed; with none (null)
        // the call fails and nothing is changed.
        unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) };
    }
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
}

/// The process that owns this desktop's shell window (the desktop and taskbar), if there is one.
fn shell_pid() -> Option<u32> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
    // SAFETY: GetShellWindow takes nothing and may return null, checked before use;
    // GetWindowThreadProcessId writes one u32 into a local that outlives the call.
    unsafe {
        let w = GetShellWindow();
        if w.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(w, &mut pid);
        (pid != 0).then_some(pid)
    }
}

/// Restart Explorer's answer for an Explorer of another signed-in user.
pub const OTHER_SESSION: &str = "It belongs to another signed-in user, so it was left alone.";

/// The session of Explorer `pid` (started at `start`), when it is the session of `own_pid` (this
/// process) too. In another one nothing here can see its desktop, or start it again there.
fn explorer_session(list: &[Proc], pid: u32, start: u64, own_pid: u32) -> Result<u32, String> {
    let session = list.iter().find(|p| p.pid == pid && p.start == start).map(|p| p.session).ok_or("Explorer has already ended.")?;
    if list.iter().any(|p| p.pid == own_pid && p.session != session) {
        return Err(OTHER_SESSION.into());
    }
    Ok(session)
}

/// After Explorer `pid` (started at `start`, in `session`) was ended: see an Explorer back,
/// starting one (`launch`) only when none came. Windows starts the shell again by itself
/// (winlogon's AutoRestartShell); starting a second one then would only open a folder window.
/// An ended shell is back only when the shell window (the desktop and taskbar) is, owned by
/// another process: an Explorer started after the old shell may be only a folder window's own
/// process. It waits up to 10 s (100 waits) for that. If by then an explorer.exe runs that was
/// not among `earlier` (those running before the end), Windows is starting the shell again but
/// is slow (a loaded PC): it waits up to `SHELL_STARTING_WAITS` more for the shell window and
/// starts nothing, as a second one would only open a folder window; if the window is still not
/// up, `EXPLORER_STARTING` says so. Otherwise it starts Explorer, and is done only when the shell
/// window came within another 10 s; if not, while that Explorer runs, it waits the same longer
/// bound and answers `EXPLORER_STARTING` as well. An ended folder-window Explorer waits up to
/// 4 s for a newer explorer.exe, then needs none while any Explorer runs (the shell runs on).
#[allow(clippy::too_many_arguments)]
fn explorer_back(pid: u32, start: u64, session: u32, was_shell: bool, earlier: &[(u32, u64)], list: &dyn Fn() -> Result<Vec<Proc>, String>, shell: &dyn Fn() -> Option<u32>, wait: &dyn Fn(), launch: &dyn Fn() -> Result<(), String>) -> Result<(), String> {
    let explorer = |p: &Proc| p.session == session && p.name.eq_ignore_ascii_case("explorer.exe");
    // An Explorer started after the end: a folder window's process left from before never counts.
    let started_since = || -> Result<bool, String> { Ok(list()?.iter().any(|p| explorer(p) && !earlier.contains(&(p.pid, p.start)))) };
    // The shell window's owner is not the ended process: another PID, or that PID taken by a
    // process started after it.
    let shell_back = || -> Result<bool, String> {
        Ok(match shell() {
            Some(owner) if owner != pid => true,
            Some(owner) => list()?.iter().any(|p| p.pid == owner && p.start > start),
            None => false,
        })
    };
    let back = || -> Result<bool, String> {
        if was_shell {
            return shell_back();
        }
        Ok(list()?.iter().any(|p| explorer(p) && p.start > start))
    };
    // A new Explorer runs but the shell window is slow: wait longer, starting nothing.
    let starting = || -> Result<(), String> {
        for _ in 0..SHELL_STARTING_WAITS {
            wait();
            if shell_back()? {
                return Ok(());
            }
        }
        Err(if started_since()? { EXPLORER_STARTING } else { SHELL_NOT_BACK }.into())
    };
    for _ in 0..if was_shell { 100 } else { 40 } {
        wait();
        if back()? {
            return Ok(());
        }
    }
    if was_shell && started_since()? {
        return starting();
    }
    if !was_shell && list()?.iter().any(explorer) {
        return Ok(());
    }
    launch().map_err(|e| format!("Explorer ended but could not be started again: {e}. Start it from Task Manager (Run new task: explorer)."))?;
    if !was_shell {
        return Ok(());
    }
    for _ in 0..100 {
        wait();
        if shell_back()? {
            return Ok(());
        }
    }
    // The Explorer it started still runs, only slow on a loaded PC: the same longer wait.
    if started_since()? {
        return starting();
    }
    Err(SHELL_NOT_BACK.into())
}

/// How long an ended shell waits for its desktop window once a new Explorer runs, after the
/// first 10 s (or the 10 s after starting one): 20 s more (200 waits of 100 ms), 30 s in all.
const SHELL_STARTING_WAITS: u32 = 200;

const SHELL_NOT_BACK: &str = "Explorer was started again, but the desktop and taskbar have not come back. If they stay away, start it from Task Manager (Run new task: explorer).";

/// Restart Explorer's answer when a new Explorer runs but its desktop and taskbar were not up
/// within 30 s: not done yet, and not failed.
pub const EXPLORER_STARTING: &str = "Explorer is still starting. If the taskbar does not come back, start explorer from Task Manager.";

/// The process list, read in full only when the tables say it may have changed: reading it
/// costs ~5 ms (Windows fills in every thread of every process), the tables ~0.5 ms. Read in
/// full at the first look and every 10 s (the "running" count), and at once when a table names
/// a PID not known yet, a known PID is no longer the process it was (reused or ended), or the
/// process the detail panel shows has ended.
#[derive(Default)]
pub struct ProcWatch {
    known: std::collections::HashMap<u32, Proc>,
    /// PIDs the tables name that the last full list did not have (a socket left behind by a
    /// process that has gone), with the endpoints they had then: asking again each second would
    /// not find them either, unless such a PID gains an endpoint (a new process got the PID).
    /// Endpoints by what they are, not their state: a lingering socket walks FIN_WAIT_1 to 2.
    missing: std::collections::HashMap<u32, Vec<Socket>>,
    last_full: Option<u64>,
}

pub const FULL_EVERY_MS: u64 = 10_000;

type Socket = (crate::tables::Proto, std::net::SocketAddr, Option<std::net::SocketAddr>);

fn socket(e: &Endpoint) -> Socket {
    (e.proto, e.local, e.remote)
}

impl ProcWatch {
    pub fn look(&mut self, os: &dyn Os, eps: &[Endpoint], watch: Option<(u32, u64)>, now_ms: u64) -> Result<Vec<Proc>, String> {
        let mut pids: Vec<u32> = eps.iter().map(|e| e.pid).filter(|p| *p != 0 && *p != 4).collect();
        pids.sort_unstable();
        pids.dedup();
        let changed = |pid: u32, start: u64| os.still(pid, start) == Ok(false);
        let full = self.last_full.is_none_or(|t| now_ms.saturating_sub(t) >= FULL_EVERY_MS)
            || pids.iter().any(|p| match self.known.get(p) {
                Some(k) => changed(*p, k.start),
                // Only losing endpoints (FIN_WAIT rows draining) needs no new list.
                None => !self.missing.get(p).is_some_and(|seen| eps.iter().filter(|e| e.pid == *p).all(|e| seen.contains(&socket(e)))),
            })
            || watch.is_some_and(|(p, s)| p != 0 && self.known.get(&p).is_some_and(|k| k.start == s) && changed(p, s));
        if full {
            self.known = os.processes()?.into_iter().map(|p| (p.pid, p)).collect();
            self.missing = pids.iter().copied().filter(|p| !self.known.contains_key(p)).map(|p| (p, eps.iter().filter(|e| e.pid == p).map(socket).collect())).collect();
            self.last_full = Some(now_ms);
        }
        Ok(self.known.values().cloned().collect())
    }
}

/// The DNS half of an `Os`, for `names::Names`.
pub struct OsDns(pub std::sync::Arc<dyn Os>);

impl crate::names::Reverse for OsDns {
    fn reverse(&self, ip: IpAddr) -> crate::names::Lookup {
        self.0.reverse(ip)
    }
}
