//! What the Ports table shows (pure): each tracked endpoint as a line with its process' name and
//! remote name, the quick toggles and the filter, the sort (a total order: every comparison
//! ends on the row's unique key), the cells, the summary tiles, the copied text.

use crate::diff::{Key, Mark, Row, Tracker};
use crate::filter::{Filter, Subject};
use crate::procs::Proc;
use crate::tables::{Endpoint, Proto, TcpState, addr_text};
use crate::wellknown;
use crate::{PortRow, PortSummary};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;

/// One endpoint as the window sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub key: Key,
    pub ep: Endpoint,
    pub mark: Mark,
    pub name: String,
    pub rname: Option<String>,
}

/// The name of a PID 0 row (TIME_WAIT and other connections their program has let go of).
pub const NO_PROCESS: &str = "(no process)";
/// The name of a row whose process is gone.
pub const EXITED: &str = "(exited)";

/// The process name for a row: its image name, `NO_PROCESS` for PID 0, `EXITED` when the
/// process is gone.
pub fn proc_name(pid: u32, start: u64, procs: &HashMap<u32, Proc>) -> String {
    if pid == 0 {
        return NO_PROCESS.into();
    }
    match procs.get(&pid) {
        Some(p) if start == 0 || p.start == start => {
            if p.name.is_empty() {
                "(unnamed)".into()
            } else {
                p.name.clone()
            }
        }
        _ => EXITED.into(),
    }
}

/// A path as shown on screen or copied: without invisible format characters (a file named
/// `invoice\u{202E}fdp.exe` would read "invoiceexe.pdf"). Never used to build a path.
pub fn shown(p: &std::path::Path) -> String {
    crate::procs::clean_max(&p.display().to_string(), 2048)
}

/// The lines of the tracker at `now`, names filled in.
pub fn lines(t: &Tracker, now: u64, procs: &HashMap<u32, Proc>, names: &dyn Fn(IpAddr) -> Option<String>) -> Vec<Line> {
    t.rows().map(|r| line(r, now, procs, names)).collect()
}

pub fn line(r: &Row, now: u64, procs: &HashMap<u32, Proc>, names: &dyn Fn(IpAddr) -> Option<String>) -> Line {
    Line { key: r.key, ep: r.ep, mark: Tracker::mark(r, now), name: proc_name(r.key.pid, r.key.start, procs), rname: r.ep.remote.and_then(|a| names(a.ip())) }
}

/// The quick toggles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Toggles {
    pub listening: bool,
    pub hide_loopback: bool,
    /// 0 both, 1 IPv4, 2 IPv6.
    pub family: u8,
    /// 0 both, 1 TCP, 2 UDP.
    pub proto: u8,
}

/// Everything the filter's text can find in a line, lower case.
pub fn haystack(l: &Line) -> String {
    let e = &l.ep;
    let mut s = format!("{} {} {}{} {}", l.name.to_lowercase(), e.pid, e.proto.name().to_lowercase(), if e.v6() { " tcp6 udp6 ipv6" } else { " ipv4" }, crate::tables::addr_port(e.local).to_lowercase());
    if let Some(n) = wellknown::name(e.local.port(), e.proto) {
        s.push(' ');
        s.push_str(n);
    }
    if let Some(r) = e.remote {
        s.push(' ');
        s.push_str(&crate::tables::addr_port(r).to_lowercase());
        if let Some(n) = wellknown::name(r.port(), e.proto) {
            s.push(' ');
            s.push_str(n);
        }
    }
    if let Some(st) = e.state {
        s.push(' ');
        s.push_str(&st.name().to_lowercase());
    }
    if let Some(n) = &l.rname {
        s.push(' ');
        s.push_str(&n.to_lowercase());
    }
    s
}

pub fn passes(l: &Line, t: &Toggles, f: &Filter) -> bool {
    let e = &l.ep;
    if t.listening && !e.listening() {
        return false;
    }
    if t.hide_loopback && e.loopback() {
        return false;
    }
    match t.family {
        1 if e.v6() => return false,
        2 if !e.v6() => return false,
        _ => {}
    }
    match t.proto {
        1 if e.proto != Proto::Tcp => return false,
        2 if e.proto != Proto::Udp => return false,
        _ => {}
    }
    if f.is_empty() {
        return true;
    }
    let hay = haystack(l);
    f.matches(&Subject { pid: e.pid, local_port: e.local.port(), remote_port: e.remote.map(|r| r.port()), haystack: &hay })
}

/// The table's columns, as the sort knows them (the header's order).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Col {
    #[default]
    Process,
    Pid,
    Proto,
    Local,
    LocalPort,
    Remote,
    RemotePort,
    State,
    Name,
}

impl Col {
    pub const ALL: [Col; 9] = [Col::Process, Col::Pid, Col::Proto, Col::Local, Col::LocalPort, Col::Remote, Col::RemotePort, Col::State, Col::Name];

    pub fn from_index(i: i32) -> Col {
        Col::ALL.get(i.max(0) as usize).copied().unwrap_or(Col::Process)
    }

    pub fn index(self) -> i32 {
        Col::ALL.iter().position(|c| *c == self).unwrap_or(0) as i32
    }
}

fn text_cmp(a: &str, b: &str) -> Ordering {
    // Case-blind first, then exact: both are total orders on strings, so this is one too. ASCII
    // names (nearly all) compare without allocating: their lower case is the same either way.
    if a == b {
        return Ordering::Equal;
    }
    let blind = if a.is_ascii() && b.is_ascii() { a.bytes().map(|c| c.to_ascii_lowercase()).cmp(b.bytes().map(|c| c.to_ascii_lowercase())) } else { a.to_lowercase().cmp(&b.to_lowercase()) };
    blind.then_with(|| a.cmp(b))
}

/// The order of two lines by `col` (ascending), always ending on their unique keys.
pub fn compare(a: &Line, b: &Line, col: Col) -> Ordering {
    let by = match col {
        Col::Process => text_cmp(&a.name, &b.name).then(a.key.pid.cmp(&b.key.pid)),
        Col::Pid => a.key.pid.cmp(&b.key.pid),
        Col::Proto => (a.ep.proto, a.ep.v6()).cmp(&(b.ep.proto, b.ep.v6())),
        Col::Local => a.ep.local.ip().cmp(&b.ep.local.ip()).then(a.ep.local.port().cmp(&b.ep.local.port())),
        Col::LocalPort => a.ep.local.port().cmp(&b.ep.local.port()),
        Col::Remote => a.ep.remote.map(|r| r.ip()).cmp(&b.ep.remote.map(|r| r.ip())).then(a.ep.remote.map(|r| r.port()).cmp(&b.ep.remote.map(|r| r.port()))),
        Col::RemotePort => a.ep.remote.map(|r| r.port()).cmp(&b.ep.remote.map(|r| r.port())),
        Col::State => state_rank(a.ep.state).cmp(&state_rank(b.ep.state)),
        Col::Name => match (&a.rname, &b.rname) {
            (Some(x), Some(y)) => text_cmp(x, y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        },
    };
    by.then_with(|| a.key.cmp(&b.key))
}

/// States in the order people scan them: listeners, then live connections, then the rest.
fn state_rank(s: Option<TcpState>) -> (u8, Option<TcpState>) {
    match s {
        Some(TcpState::Listen) => (0, s),
        Some(TcpState::Established) => (1, s),
        None => (3, s),
        Some(_) => (2, s),
    }
}

/// Rows without a live process go after the named ones in the Process sort, either way: '('
/// sorts before every letter, so the first screen would be TIME_WAIT leftovers. "(unnamed)" is
/// a live process and stays with the named.
fn tail_rank(l: &Line) -> u8 {
    if l.key.pid == 0 {
        2
    } else if l.name == EXITED {
        1
    } else {
        0
    }
}

/// The table's order of two lines. Still a total order: a total key first, then the total compare.
pub fn order(a: &Line, b: &Line, col: Col, asc: bool) -> Ordering {
    let by = || if asc { compare(a, b, col) } else { compare(b, a, col) };
    if col == Col::Process { tail_rank(a).cmp(&tail_rank(b)).then_with(by) } else { by() }
}

pub fn sort(lines: &mut [Line], col: Col, asc: bool) {
    lines.sort_by(|a, b| order(a, b, col, asc));
}

/// The window refreshes every second. Keep one set of endpoint and process names
/// for both the table and the detail panel, regardless of the order on screen.
pub(crate) fn sorted_rows(lines: &[Line], col: Col, asc: bool, keep: impl Fn(&Line) -> bool) -> Vec<&Line> {
    let mut shown: Vec<_> = lines.iter().filter(|l| keep(l)).collect();
    shown.sort_by(|a, b| order(a, b, col, asc));
    shown
}

fn port_cells(port: u16, proto: Proto) -> (String, String) {
    (port.to_string(), wellknown::name(port, proto).unwrap_or("").to_string())
}

/// The table row for `l` (its `id` is its place in the frame).
pub fn row(l: &Line, id: usize, selected: bool) -> PortRow {
    let e = &l.ep;
    let (lport, lsvc) = port_cells(e.local.port(), e.proto);
    let (rport, rsvc) = e.remote.map(|r| port_cells(r.port(), e.proto)).unwrap_or_default();
    let raddr = e.remote.map(addr_text).unwrap_or_default();
    let state = e.state.map(|s| s.name()).unwrap_or_default();
    let mut a11y = vec![l.name.clone(), format!("PID {}", e.pid), e.proto.name().to_string(), format!("local {} port {}{}", addr_text(e.local), lport, if lsvc.is_empty() { String::new() } else { format!(" {lsvc}") })];
    if !raddr.is_empty() {
        a11y.push(format!("remote {raddr} port {rport}{}", if rsvc.is_empty() { String::new() } else { format!(" {rsvc}") }));
    }
    if !state.is_empty() {
        a11y.push(state.clone());
    }
    if let Some(n) = &l.rname {
        a11y.push(n.clone());
    }
    match l.mark {
        Mark::New => a11y.push("new".into()),
        Mark::Changed => a11y.push("state changed".into()),
        Mark::Closed => a11y.push("closed".into()),
        Mark::Steady => {}
    }
    PortRow {
        id: id as i32,
        name: l.name.as_str().into(),
        pid: e.pid.to_string().into(),
        proto: if e.v6() { format!("{}v6", e.proto.name()) } else { e.proto.name().to_string() }.into(),
        laddr: addr_text(e.local).into(),
        lport: lport.into(),
        lsvc: lsvc.into(),
        raddr: raddr.into(),
        rport: rport.into(),
        rsvc: rsvc.into(),
        state: state.into(),
        rname: l.rname.clone().unwrap_or_default().into(),
        mark: match l.mark {
            Mark::Steady => 0,
            Mark::New => 1,
            Mark::Changed => 2,
            Mark::Closed => 3,
        },
        selected,
        a11y: a11y.join(", ").into(),
    }
}

/// The summary tiles over every open endpoint (the filter does not change them: the status
/// line says how many of them are shown).
pub fn summary(open: &[&Line], running: usize) -> PortSummary {
    let listen_tcp = open.iter().filter(|l| l.ep.state == Some(TcpState::Listen)).count();
    let udp = open.iter().filter(|l| l.ep.proto == Proto::Udp).count();
    let est = open.iter().filter(|l| l.ep.state == Some(TcpState::Established)).count();
    let tcp = open.len() - udp;
    let closing = tcp - listen_tcp - est;
    let mut pids: Vec<u32> = open.iter().map(|l| l.key.pid).filter(|p| *p != 0).collect();
    pids.sort_unstable();
    pids.dedup();
    let v6 = open.iter().filter(|l| l.ep.v6()).count();
    PortSummary {
        listening: (listen_tcp + udp).to_string().into(),
        listening_sub: format!("{listen_tcp} tcp · {udp} udp").into(),
        established: est.to_string().into(),
        established_sub: if closing > 0 { format!("{closing} other states") } else { String::new() }.into(),
        processes: pids.len().to_string().into(),
        processes_sub: format!("of {running} running").into(),
        tcpudp: format!("{tcp} / {udp}").into(),
        tcpudp_sub: format!("{} v4 · {v6} v6", open.len() - v6).into(),
    }
}

/// Copy row: one line a person can paste anywhere.
pub fn copy_text(l: &Line) -> String {
    let e = &l.ep;
    let mut s = format!("{} (PID {}) {} {}", l.name, e.pid, e.proto.name(), crate::tables::addr_port(e.local));
    if let Some(r) = e.remote {
        s.push_str(&format!(" -> {}", crate::tables::addr_port(r)));
    }
    if let Some(st) = e.state {
        s.push(' ');
        s.push_str(&st.name());
    }
    if let Some(n) = &l.rname {
        s.push(' ');
        s.push_str(n);
    }
    s
}

/// One endpoint as a detail line.
pub fn endpoint_line(l: &Line) -> crate::EndpointLine {
    let e = &l.ep;
    crate::EndpointLine {
        proto: if e.v6() { format!("{}v6", e.proto.name()) } else { e.proto.name().to_string() }.into(),
        local: crate::tables::addr_port(e.local).into(),
        remote: e.remote.map(crate::tables::addr_port).unwrap_or_default().into(),
        state: e.state.map(|s| s.name()).unwrap_or_default().into(),
        closed: l.mark == Mark::Closed,
    }
}

pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A span of seconds in words: "40 s", "12 min", "3 h 12 min", "4 days 2 h".
pub fn duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    if secs < 60 {
        format!("{secs} s")
    } else if secs < 3600 {
        format!("{m} min")
    } else if d == 0 {
        if m == 0 { format!("{h} h") } else { format!("{h} h {m} min") }
    } else if h == 0 {
        plural(d as usize, "day", "days")
    } else {
        format!("{} {h} h", plural(d as usize, "day", "days"))
    }
}

pub fn clock(t: crate::os::Local) -> String {
    format!("{:02}:{:02}:{:02}", t.3, t.4, t.5)
}

pub fn date_time(t: crate::os::Local) -> String {
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.0, t.1, t.2, t.3, t.4, t.5)
}
