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
        let session = list.iter().find(|p| p.pid == pid && p.start == start).map(|p| p.session).ok_or("Explorer has already ended.")?;
        // Whether it is the shell (the desktop and taskbar), not a folder window's own process.
        let was_shell = shell_pid() == Some(pid);
        crate::procs::end(pid, start)?;
        if explorer_back(pid, start, session, was_shell, &crate::procs::list, &shell_pid, &|| std::thread::sleep(std::time::Duration::from_millis(100)))? {
            return Ok(());
        }
        // By its full path, started in System32 (family fix 2026-10-23).
        crate::host::explorer_command()
            .and_then(|mut c| c.spawn().map(|_| ()).map_err(|e| e.to_string()))
            .map_err(|e| format!("Explorer ended but could not be started again: {e}. Start it from Task Manager (Run new task: explorer)."))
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

/// After Explorer `pid` (started at `start`, in `session`) was ended: is an Explorer back, so
/// none needs starting? Windows starts the shell again by itself (winlogon's AutoRestartShell);
/// starting a second one then would only open a folder window. So it waits up to 4 s (40 waits)
/// for a newer explorer.exe. Then an ended folder-window Explorer needs none while any Explorer
/// runs (the shell runs on), but an ended shell needs the shell window back: another Explorer
/// left running may be only a folder window's own process, with no desktop or taskbar.
fn explorer_back(pid: u32, start: u64, session: u32, was_shell: bool, list: &dyn Fn() -> Result<Vec<Proc>, String>, shell: &dyn Fn() -> Option<u32>, wait: &dyn Fn()) -> Result<bool, String> {
    let explorer = |p: &Proc| p.session == session && p.name.eq_ignore_ascii_case("explorer.exe");
    for _ in 0..40 {
        wait();
        if list()?.iter().any(|p| explorer(p) && p.start > start) {
            return Ok(true);
        }
    }
    if was_shell {
        return Ok(shell().is_some_and(|p| p != pid));
    }
    Ok(list()?.iter().any(explorer))
}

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
