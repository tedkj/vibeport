//! A scripted computer for the window tests: processes, endpoints, facts, names and lock
//! holders the test sets and changes, with every action (End process, Restart Explorer)
//! recorded instead of done. In the library (not cfg(test)) so the window tests, a separate
//! crate, can drive the real controller with it; LTO drops it from the exe.

use crate::locks::{Holder, Kind, Report};
use crate::os::{Local, Os};
use crate::procs::{Facts, Proc};
use crate::reserved::{Bind, Dynamic, Range, Snapshot};
use crate::tables::{Endpoint, Proto, TcpState};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// 2026-10-19 00:00:00 UTC as a FILETIME.
pub const DAY: u64 = (1_792_368_000 + 11_644_473_600) * 10_000_000;
pub const SEC: u64 = 10_000_000;

#[derive(Default)]
pub struct FakeState {
    pub endpoints: Vec<Endpoint>,
    pub procs: Vec<Proc>,
    pub facts: HashMap<u32, Facts>,
    pub names: HashMap<IpAddr, String>,
    /// Files (by exact path) and who holds them.
    pub held: HashMap<PathBuf, Vec<Holder>>,
    pub table_error: Option<String>,
    pub end_error: Option<String>,
    /// What Restart Explorer answers instead of Ok.
    pub restart_error: Option<String>,
    /// How long Restart Explorer takes (ms).
    pub restart_ms: u64,
    pub ended: Vec<(u32, u64)>,
    pub restarted: Vec<(u32, u64)>,
    pub facts_asked: Vec<u32>,
    pub checks: usize,
    /// Full process lists read.
    pub lists: usize,
    /// PIDs Windows will not say anything about (`still` answers Err).
    pub protected: Vec<u32>,
    pub now: u64,
    pub elevated: bool,
    /// What `reserved` answers (None: nothing reserved, the default dynamic ranges).
    pub reserved: Option<Snapshot>,
    pub reserved_reads: usize,
    /// What a test bind (TCP) answers, by port; otherwise in use when a TCP endpoint has the
    /// port, forbidden in a reserved TCP range, free.
    pub binds: Vec<(u16, Bind)>,
    /// Test binds made (TCP ports).
    pub bind_tests: Vec<u16>,
}

#[derive(Clone)]
pub struct FakeOs {
    pub st: Arc<Mutex<FakeState>>,
}

pub fn tcp(local: &str, remote: Option<&str>, state: TcpState, pid: u32) -> Endpoint {
    Endpoint { proto: Proto::Tcp, local: local.parse().unwrap(), remote: remote.map(|r| r.parse::<SocketAddr>().unwrap()), state: Some(state), pid }
}

pub fn udp(local: &str, pid: u32) -> Endpoint {
    Endpoint { proto: Proto::Udp, local: local.parse().unwrap(), remote: None, state: None, pid }
}

pub fn proc_(pid: u32, name: &str, started_secs_into_day: u64) -> Proc {
    Proc { pid, ppid: 1, name: name.into(), start: DAY + started_secs_into_day * SEC, session: 1 }
}

/// A process's facts as the engine delivers them: the command line through the engine's own
/// `set_cmdline` (shown and raw, as `facts_with` fills them).
fn facts(path: &str, cmd: &str, user: &str) -> Facts {
    let mut f = Facts { opened: true, gone: false, path: Some(path.into()), user: Some(user.into()), user_unknown: false, elevated: Some(false), critical: Some(false), can_end: true, ..Facts::default() };
    crate::procs::set_cmdline(&mut f, cmd);
    f
}

/// Nothing reserved; the default dynamic range (49152-65535) everywhere.
pub fn quiet_reserved() -> Snapshot {
    let d = Dynamic { start: 49152, count: 16384 };
    Snapshot { excluded: std::array::from_fn(|_| Ok(Vec::new())), dynamic: std::array::from_fn(|_| Ok(d)) }
}

/// A machine with Hyper-V's NAT (WSL, Docker): runtime blocks among dev ports on TCP, the
/// dynamic range moved down to 1025 for TCP (the update that started it all), an administered
/// range for both protocols.
pub fn hyperv_reserved() -> Snapshot {
    let r = |start, end, admin| Range { start, end, admin };
    let tcp = vec![r(1080, 1179, false), r(2869, 2869, false), r(2950, 3049, false), r(5357, 5357, false), r(50000, 50059, true)];
    let udp = vec![r(50000, 50059, true)];
    let low = Dynamic { start: 1025, count: 64511 };
    let std = Dynamic { start: 49152, count: 16384 };
    Snapshot { excluded: [Ok(tcp.clone()), Ok(tcp), Ok(udp.clone()), Ok(udp)], dynamic: [Ok(low), Ok(low), Ok(std), Ok(std)] }
}

impl FakeOs {
    pub fn empty() -> FakeOs {
        let st = FakeState { now: DAY + (14 * 3600 + 3 * 60 + 11) * SEC, ..FakeState::default() };
        FakeOs { st: Arc::new(Mutex::new(st)) }
    }

    /// A believable Windows box: the kernel's and services' listeners, a browser's
    /// connections, an editor talking to itself on loopback, a dev server, a TIME_WAIT, a
    /// long IPv6 connection, and a protected lsass.
    pub fn showcase() -> FakeOs {
        let os = FakeOs::empty();
        {
            let mut s = os.st.lock().unwrap();
            s.procs = vec![
                Proc { pid: 0, ppid: 0, name: "System Idle Process".into(), start: 0, session: 0 },
                Proc { pid: 4, ppid: 0, name: "System".into(), start: 0, session: 0 },
                proc_(788, "lsass.exe", 20),
                proc_(1100, "svchost.exe", 25),
                proc_(2200, "svchost.exe", 26),
                proc_(2700, "spoolsv.exe", 30),
                proc_(5520, "explorer.exe", 60),
                proc_(1234, "chrome.exe", 8 * 3600),
                proc_(900, "Code.exe", 9 * 3600),
                proc_(4312, "node.exe", 13 * 3600 + 40 * 60),
                proc_(6100, "OneDrive.exe", 70),
                proc_(7000, "ms-teams.exe", 8 * 3600 + 5),
                proc_(3300, "postgres.exe", 40),
            ];
            s.endpoints = vec![
                tcp("0.0.0.0:135", None, TcpState::Listen, 1100),
                tcp("[::]:135", None, TcpState::Listen, 1100),
                tcp("0.0.0.0:445", None, TcpState::Listen, 4),
                tcp("[::]:445", None, TcpState::Listen, 4),
                tcp("0.0.0.0:49664", None, TcpState::Listen, 788),
                tcp("0.0.0.0:5432", None, TcpState::Listen, 3300),
                tcp("127.0.0.1:8080", None, TcpState::Listen, 4312),
                tcp("[::1]:8080", None, TcpState::Listen, 4312),
                tcp("192.168.1.20:52011", Some("142.250.74.36:443"), TcpState::Established, 1234),
                tcp("192.168.1.20:52044", Some("151.101.1.69:443"), TcpState::Established, 1234),
                tcp("192.168.1.20:52000", Some("1.1.1.1:443"), TcpState::TimeWait, 0),
                tcp("127.0.0.1:50100", Some("127.0.0.1:50101"), TcpState::Established, 900),
                tcp("127.0.0.1:50101", Some("127.0.0.1:50100"), TcpState::Established, 900),
                tcp("192.168.1.20:52100", Some("13.107.42.14:443"), TcpState::Established, 6100),
                tcp("[2a02:2121:4f:8100:1d3c:9a1e:77b0:2f41]:52200", Some("[2603:1063:2200:10::1fe:443]:443"), TcpState::Established, 7000),
                tcp("192.168.1.20:52120", Some("52.112.120.18:443"), TcpState::CloseWait, 7000),
                udp("0.0.0.0:5353", 2200),
                udp("[::]:5353", 2200),
                udp("0.0.0.0:5355", 2200),
                udp("0.0.0.0:5353", 1234),
                udp("192.168.1.20:61010", 1234),
                udp("0.0.0.0:137", 4),
            ];
            let mut f = HashMap::new();
            f.insert(1100, Facts { can_end: false, ..facts("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\system32\\svchost.exe -k RPCSS -p", "NT AUTHORITY\\NETWORK SERVICE") });
            f.insert(2200, Facts { can_end: false, ..facts("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\system32\\svchost.exe -k NetworkService -p -s Dnscache", "NT AUTHORITY\\NETWORK SERVICE") });
            f.insert(2700, Facts { can_end: false, ..facts("C:\\Windows\\System32\\spoolsv.exe", "C:\\Windows\\System32\\spoolsv.exe", "NT AUTHORITY\\SYSTEM") });
            f.insert(788, Facts { opened: true, critical: None, can_end: false, ..Facts::default() });
            f.insert(4, Facts::default());
            f.insert(5520, facts("C:\\Windows\\explorer.exe", "C:\\Windows\\Explorer.EXE", "TEDBOX\\ted"));
            f.insert(1234, facts("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" --profile-directory=Default", "TEDBOX\\ted"));
            f.insert(900, facts("C:\\Users\\ted\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe", "\"C:\\Users\\ted\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe\" --type=utility", "TEDBOX\\ted"));
            f.insert(4312, facts("C:\\Program Files\\nodejs\\node.exe", "\"C:\\Program Files\\nodejs\\node.exe\" server.js --port 8080", "TEDBOX\\ted"));
            f.insert(6100, facts("C:\\Users\\ted\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe", "\"C:\\Users\\ted\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background", "TEDBOX\\ted"));
            f.insert(7000, facts("C:\\Program Files\\WindowsApps\\MSTeams_8wekyb3d8bbwe\\ms-teams.exe", "\"C:\\Program Files\\WindowsApps\\MSTeams_8wekyb3d8bbwe\\ms-teams.exe\" msteams:system-initiated", "TEDBOX\\ted"));
            f.insert(3300, Facts { elevated: Some(true), can_end: false, ..facts("C:\\Program Files\\PostgreSQL\\17\\bin\\postgres.exe", "\"C:\\Program Files\\PostgreSQL\\17\\bin\\postgres.exe\" -D \"C:\\Program Files\\PostgreSQL\\17\\data\"", "NT AUTHORITY\\NETWORK SERVICE") });
            s.facts = f;
            s.names.insert("142.250.74.36".parse().unwrap(), "arn09s22-in-f4.1e100.net".into());
            s.names.insert("1.1.1.1".parse().unwrap(), "one.one.one.one".into());
            s.names.insert("52.112.120.18".parse().unwrap(), "s-0005.s-msedge.net".into());
            s.reserved = Some(hyperv_reserved());
        }
        os
    }

    pub fn holder(pid: u32, start: u64, app: &str, kind: Kind, service: &str) -> Holder {
        Holder { pid, start, app: app.into(), service: service.into(), kind }
    }

    /// `path` is held by these.
    pub fn hold(&self, path: &Path, holders: Vec<Holder>) {
        self.st.lock().unwrap().held.insert(path.to_path_buf(), holders);
    }

    pub fn start_of(&self, pid: u32) -> u64 {
        self.st.lock().unwrap().procs.iter().find(|p| p.pid == pid).map(|p| p.start).unwrap_or(0)
    }

    pub fn with(&self, f: impl FnOnce(&mut FakeState)) {
        f(&mut self.st.lock().unwrap());
    }
}

/// FILETIME to a UTC wall clock (the tests' "local" time: the same on every machine).
pub fn utc(ft: u64) -> Option<Local> {
    if ft == 0 {
        return None;
    }
    let secs = (ft / SEC) as i64 - 11_644_473_600;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    Some((y as u16, m as u16, d as u16, (rem / 3600) as u16, (rem % 3600 / 60) as u16, (rem % 60) as u16))
}

impl Os for FakeOs {
    fn endpoints(&self) -> Result<Vec<Endpoint>, String> {
        let s = self.st.lock().unwrap();
        match &s.table_error {
            Some(e) => Err(e.clone()),
            None => Ok(s.endpoints.clone()),
        }
    }

    fn processes(&self) -> Result<Vec<Proc>, String> {
        let mut s = self.st.lock().unwrap();
        s.lists += 1;
        Ok(s.procs.clone())
    }

    fn still(&self, pid: u32, start: u64) -> Result<bool, ()> {
        let s = self.st.lock().unwrap();
        if s.protected.contains(&pid) {
            return Err(());
        }
        Ok(s.procs.iter().any(|p| p.pid == pid && p.start == start))
    }

    fn facts(&self, pid: u32, start: u64) -> Facts {
        let mut s = self.st.lock().unwrap();
        s.facts_asked.push(pid);
        let alive = s.procs.iter().any(|p| p.pid == pid && (start == 0 || p.start == start));
        if !alive {
            return Facts { opened: true, gone: true, ..Facts::default() };
        }
        s.facts.get(&pid).cloned().unwrap_or_default()
    }

    fn check(&self, path: &Path, stop: &dyn Fn() -> bool) -> Result<Report, String> {
        let held = {
            let mut s = self.st.lock().unwrap();
            s.checks += 1;
            s.held.clone()
        };
        let mut query = |files: &[PathBuf]| -> Result<Vec<Holder>, String> {
            let mut out: Vec<Holder> = Vec::new();
            for f in files {
                for h in held.get(f).into_iter().flatten() {
                    if !out.iter().any(|o| o.pid == h.pid && o.start == h.start) {
                        out.push(h.clone());
                    }
                }
            }
            Ok(out)
        };
        // No short names: the fake holds files by their exact paths.
        crate::locks::check_with(path, &mut query, &|_: &Path| None, stop)
    }

    fn end(&self, pid: u32, start: u64) -> Result<(), String> {
        let mut s = self.st.lock().unwrap();
        if let Some(e) = s.end_error.clone() {
            return Err(e);
        }
        if !s.procs.iter().any(|p| p.pid == pid && p.start == start) {
            return Err("It has already ended.".into());
        }
        s.ended.push((pid, start));
        s.procs.retain(|p| p.pid != pid);
        s.endpoints.retain(|e| e.pid != pid);
        for hs in s.held.values_mut() {
            hs.retain(|h| h.pid != pid);
        }
        Ok(())
    }

    fn restart_explorer(&self, pid: u32, start: u64) -> Result<(), String> {
        let ms = self.st.lock().unwrap().restart_ms;
        std::thread::sleep(std::time::Duration::from_millis(ms));
        let mut s = self.st.lock().unwrap();
        if let Some(e) = s.restart_error.clone() {
            return Err(e);
        }
        s.restarted.push((pid, start));
        for hs in s.held.values_mut() {
            hs.retain(|h| h.pid != pid);
        }
        if let Some(p) = s.procs.iter_mut().find(|p| p.pid == pid) {
            p.pid = 9100;
            p.start += 3600 * SEC;
        }
        Ok(())
    }

    fn reverse(&self, ip: IpAddr) -> crate::names::Lookup {
        match self.st.lock().unwrap().names.get(&ip) {
            Some(n) => crate::names::Lookup::Name(n.clone()),
            None => crate::names::Lookup::NoName,
        }
    }

    fn now(&self) -> u64 {
        self.st.lock().unwrap().now
    }

    fn local(&self, filetime: u64) -> Option<Local> {
        utc(filetime)
    }

    fn elevated(&self) -> bool {
        self.st.lock().unwrap().elevated
    }

    fn windows_dir(&self) -> PathBuf {
        PathBuf::from("C:\\Windows")
    }

    fn reserved(&self) -> Snapshot {
        let mut s = self.st.lock().unwrap();
        s.reserved_reads += 1;
        s.reserved.clone().unwrap_or_else(quiet_reserved)
    }

    fn test_bind(&self, port: u16) -> Bind {
        let mut s = self.st.lock().unwrap();
        s.bind_tests.push(port);
        if let Some((_, b)) = s.binds.iter().find(|(n, _)| *n == port) {
            return b.clone();
        }
        if s.endpoints.iter().any(|e| e.proto == Proto::Tcp && e.local.port() == port) {
            return Bind::InUse;
        }
        let reserved = s.reserved.clone().unwrap_or_else(quiet_reserved);
        if matches!(crate::reserved::reserve(&reserved, Proto::Tcp, port), crate::reserved::Reserve::Yes { .. }) {
            return Bind::Forbidden;
        }
        Bind::Free
    }
}
