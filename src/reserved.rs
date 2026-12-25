//! The ports Windows keeps from programs: the excluded (reserved) port ranges and the dynamic
//! range, for TCP and UDP, IPv4 and IPv6.
//!
//! No documented Win32 call lists the excluded ranges (iphlpapi only creates, deletes and looks
//! up persistent reservations by token; netsh reads them through the undocumented NSI), so they
//! come from one `netsh` run with eight commands on its standard input, each between marker
//! commands netsh echoes back verbatim in its "command not found" message. netsh's words are
//! localised; only what is not is read: the dash line, rows of two ASCII numbers and an optional
//! `*`, and the numbers at the ends of the dynamic range's two lines. Each of the eight slots is
//! its own answer: one that cannot be read is unknown with the reason, never "none".

use crate::tables::Proto;

/// One excluded range (both ends included). `admin`: netsh's `*`, an administered exclusion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Range {
    pub start: u16,
    pub end: u16,
    pub admin: bool,
}

impl Range {
    pub fn contains(&self, port: u16) -> bool {
        self.start <= port && port <= self.end
    }

    pub fn ports(&self) -> u32 {
        u32::from(self.end) - u32::from(self.start) + 1
    }
}

/// A dynamic (ephemeral) port range: `count` ports from `start`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dynamic {
    pub start: u16,
    pub count: u32,
}

impl Dynamic {
    pub fn end(&self) -> u16 {
        (u32::from(self.start) + self.count - 1).min(65_535) as u16
    }

    pub fn contains(&self, port: u16) -> bool {
        self.start <= port && port <= self.end()
    }
}

/// The four (protocol, IPv6?) slots, in the order of the arrays below and of netsh's commands.
pub const SLOTS: [(Proto, bool); 4] = [(Proto::Tcp, false), (Proto::Tcp, true), (Proto::Udp, false), (Proto::Udp, true)];

pub fn slot(proto: Proto, v6: bool) -> usize {
    (if proto == Proto::Udp { 2 } else { 0 }) + usize::from(v6)
}

/// "IPv6 UDP"
pub fn slot_name(i: usize) -> String {
    let (p, v6) = SLOTS[i];
    format!("{} {}", if v6 { "IPv6" } else { "IPv4" }, p.name())
}

/// Eight answers, each on its own.
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub excluded: [Result<Vec<Range>, String>; 4],
    pub dynamic: [Result<Dynamic, String>; 4],
}

impl Snapshot {
    /// Nothing could be read, for one reason.
    pub fn unknown(why: &str) -> Snapshot {
        Snapshot { excluded: std::array::from_fn(|_| Err(why.to_string())), dynamic: std::array::from_fn(|_| Err(why.to_string())) }
    }

    /// The slots that could not be read, with why: ("IPv6 UDP", "netsh did not list them").
    pub fn failures(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for i in 0..4 {
            if let Err(e) = &self.excluded[i] {
                out.push((format!("{} reserved ranges", slot_name(i)), e.clone()));
            }
        }
        for i in 0..4 {
            if let Err(e) = &self.dynamic[i] {
                out.push((format!("{} dynamic range", slot_name(i)), e.clone()));
            }
        }
        out
    }
}

/// netsh's commands: excluded ranges for the four slots, then their dynamic ranges, each
/// between markers (`vibeport-mark-0` before the first, `-8` after the last).
pub fn script() -> String {
    let mut s = String::new();
    let mut k = 0;
    for kind in ["excludedportrange", "dynamicport"] {
        for (p, v6) in SLOTS {
            s.push_str(&format!("{MARK}{k}\r\ninterface {} show {kind} {}\r\n", if v6 { "ipv6" } else { "ipv4" }, if p == Proto::Udp { "udp" } else { "tcp" }));
            k += 1;
        }
    }
    s.push_str(&format!("{MARK}{k}\r\n"));
    s
}

const MARK: &str = "vibeport-mark-";

/// netsh's bytes as text: UTF-16 when they are (a BOM, or NULs at odd places: a code page's text
/// has none, UTF-16 has one in every ASCII character, even in Arabic or Japanese), else through
/// `oem` (the console's OEM code page), else byte by byte with every byte >= 0x80 as U+FFFD
/// (only ASCII is read; no DBCS trail byte is an ASCII digit, space, colon, `*` or `-`).
pub fn decode(bytes: &[u8], oem: &dyn Fn(&[u8]) -> Option<String>) -> String {
    let utf16 = |b: &[u8]| String::from_utf16_lossy(&b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>());
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest);
    }
    if bytes.len() >= 8 {
        let odd_zero = bytes.iter().skip(1).step_by(2).filter(|b| **b == 0).count();
        let even_zero = bytes.iter().step_by(2).filter(|b| **b == 0).count();
        if odd_zero * 10 >= bytes.len() / 2 && odd_zero > even_zero * 4 {
            return utf16(bytes);
        }
    }
    oem(bytes).unwrap_or_else(|| bytes.iter().map(|b| if *b < 0x80 { *b as char } else { '\u{FFFD}' }).collect())
}

/// A line as read: invisible marks (bidi, zero-width) gone, netsh's prompt at its start gone.
fn tidy(line: &str) -> String {
    // A tab stays (it parts netsh's columns as a space does); every other invisible character,
    // the CR and other controls included, goes.
    let mut s: String = line.chars().filter(|&c| c == '\t' || !crate::procs::invisible(c)).collect();
    while let Some(rest) = s.trim_start().strip_prefix("netsh>") {
        s = rest.to_string();
    }
    s
}

/// The line index of marker `k` (the marker as a whole token: `-1` is not the start of `-10`).
fn marker_line(lines: &[String], k: usize, from: usize) -> Option<usize> {
    let m = format!("{MARK}{k}");
    (from..lines.len()).find(|&i| {
        let l = &lines[i];
        l.match_indices(&m).any(|(at, _)| !l[at + m.len()..].starts_with(|c: char| c.is_ascii_digit()) && !l[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '-'))
    })
}

/// The eight sections: the lines between marker k and marker k + 1 (None: a marker is missing,
/// the answer was cut short or is not netsh's).
pub fn sections(text: &str) -> Vec<Option<Vec<String>>> {
    let lines: Vec<String> = text.split('\n').map(tidy).collect();
    let mut out = Vec::with_capacity(8);
    let mut at = marker_line(&lines, 0, 0);
    for k in 0..8 {
        let next = at.and_then(|a| marker_line(&lines, k + 1, a + 1));
        out.push(match (at, next) {
            (Some(a), Some(b)) => Some(lines[a + 1..b].to_vec()),
            _ => None,
        });
        at = next;
    }
    out
}

fn is_dashes(t: &str) -> bool {
    t.contains("---") && t.chars().all(|c| c == '-' || c.is_whitespace())
}

fn number(w: &str) -> Option<u32> {
    (!w.is_empty() && w.len() <= 6 && w.bytes().all(|b| b.is_ascii_digit())).then(|| w.parse().ok()).flatten()
}

/// What netsh said instead of a table (its first words, cleaned and cut): for the reason.
fn said(lines: &[String]) -> String {
    let first = lines.iter().map(|l| crate::procs::clean(l.trim())).find(|l| !l.is_empty() && !l.chars().all(|c| c == '\u{FFFD}' || c.is_whitespace()));
    match first {
        Some(t) => {
            let t: String = t.chars().take(120).collect();
            format!("netsh did not list them ({t})")
        }
        None => "netsh did not list them".into(),
    }
}

/// One excluded-ranges section.
pub fn parse_excluded(lines: &[String]) -> Result<Vec<Range>, String> {
    let Some(dash) = lines.iter().position(|l| is_dashes(l.trim())) else { return Err(said(lines)) };
    let mut out = Vec::new();
    for l in &lines[dash + 1..] {
        let t = l.trim();
        if is_dashes(t) {
            return Err("netsh's answer could not be read (a second table)".into());
        }
        if !t.chars().any(|c| c.is_numeric()) {
            continue; // the footer, in any language
        }
        let bad = || Err(format!("netsh's answer could not be read (\"{}\")", crate::procs::clean(t).chars().take(60).collect::<String>()));
        let w: Vec<&str> = t.split_ascii_whitespace().collect();
        let (Some(a), Some(b)) = (w.first().and_then(|w| number(w)), w.get(1).and_then(|w| number(w))) else { return bad() };
        let admin = match &w[2..] {
            [] => false,
            ["*"] => true,
            _ => return bad(),
        };
        if a == 0 || a > 65_535 || b > 65_535 || a > b {
            return bad();
        }
        out.push(Range { start: a as u16, end: b as u16, admin });
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The number a line ends with ("Start Port      : 49152"), when it ends with one after
/// something else.
fn trailing_number(t: &str) -> Option<u32> {
    let digits = t.len() - t.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    if digits == 0 || digits == t.len() {
        return None;
    }
    let (head, num) = t.split_at(t.len() - digits);
    if head.ends_with(|c: char| c.is_alphanumeric()) {
        return None;
    }
    number(num)
}

/// One dynamic-range section.
pub fn parse_dynamic(lines: &[String]) -> Result<Dynamic, String> {
    let Some(dash) = lines.iter().position(|l| is_dashes(l.trim())) else { return Err(said(lines)) };
    let two: Vec<&str> = lines[dash + 1..].iter().map(|l| l.trim()).filter(|t| !t.is_empty()).take(2).collect();
    let bad = || Err::<Dynamic, String>("netsh's answer could not be read (the dynamic range)".into());
    let [a, b] = two.as_slice() else { return bad() };
    let (Some(start), Some(count)) = (trailing_number(a), trailing_number(b)) else { return bad() };
    if start == 0 || start > 65_535 || count == 0 || start + count - 1 > 65_535 {
        return bad();
    }
    Ok(Dynamic { start: start as u16, count })
}

/// netsh's whole answer, read into the eight slots.
pub fn from_text(text: &str) -> Snapshot {
    let secs = sections(text);
    let cut = "netsh's answer was cut short or is not netsh's";
    let ex = |i: usize| secs[i].as_deref().map_or_else(|| Err(cut.to_string()), parse_excluded);
    let dy = |i: usize| secs[4 + i].as_deref().map_or_else(|| Err(cut.to_string()), parse_dynamic);
    Snapshot { excluded: [ex(0), ex(1), ex(2), ex(3)], dynamic: [dy(0), dy(1), dy(2), dy(3)] }
}

/// The longest netsh may take, and the most of its answer read.
pub const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
pub const MAX_OUTPUT: u64 = 1 << 20;

/// Read them from Windows: one netsh run (System32's, by its full path, started in System32,
/// no window), the script on its standard input, ended after `TIMEOUT`.
pub fn read() -> Snapshot {
    let Some(sys) = crate::host::windows_dir(true) else { return Snapshot::unknown("System32 is not known") };
    match run(&sys.join("netsh.exe"), &[], &sys, script().as_bytes(), TIMEOUT) {
        Ok(bytes) => from_text(&decode(&bytes, &oem)),
        Err(e) => Snapshot::unknown(&e),
    }
}

/// Bytes in the console's OEM code page (what a console program writes into a pipe).
fn oem(bytes: &[u8]) -> Option<String> {
    use windows_sys::Win32::Globalization::{CP_OEMCP, MultiByteToWideChar};
    if bytes.is_empty() || bytes.len() > i32::MAX as usize {
        return Some(String::new());
    }
    // SAFETY: lengths are given; the first call sizes the buffer, the second fills it.
    unsafe {
        let n = MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), bytes.len() as i32, std::ptr::null_mut(), 0);
        if n <= 0 {
            return None;
        }
        let mut w = vec![0u16; n as usize];
        let n = MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), bytes.len() as i32, w.as_mut_ptr(), n);
        (n > 0).then(|| String::from_utf16_lossy(&w[..n as usize]))
    }
}

/// A console program's standard output, its input given, ended after `timeout`.
pub fn run(exe: &std::path::Path, args: &[&str], dir: &std::path::Path, input: &[u8], timeout: std::time::Duration) -> Result<Vec<u8>, String> {
    use std::io::{Read, Write};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut child = Command::new(exe)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("netsh could not be started: {e}"))?;
    // In a job that ends it with VibePort, however VibePort ends: a netsh wedged in NSI reads
    // no standard input, so its end of file would not stop it. Held to the end
    // of this call; one that cannot be made leaves the timeout as the only guard.
    let _job = crate::procs::Job::new().and_then(|j| j.take(&child).map(|_| j)).ok();
    let mut out = child.stdout.take().ok_or("netsh could not be started: no output")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut out).take(MAX_OUTPUT).read_to_end(&mut buf);
        buf
    });
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input); // dropped here: netsh reads to the end and quits
    }
    let t0 = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if t0.elapsed() < timeout => std::thread::sleep(std::time::Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(format!("netsh did not answer within {} s", timeout.as_secs()));
            }
        }
    }
    // The exit code says nothing: the markers are commands netsh does not know.
    reader.join().map_err(|_| "netsh's answer could not be read".to_string())
}

// ---------- what it means ----------

/// One row of the Reserved table: a range, with the families that list it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeRow {
    pub proto: Proto,
    pub range: Range,
    pub v4: bool,
    pub v6: bool,
}

impl RangeRow {
    pub fn family(&self) -> &'static str {
        match (self.v4, self.v6) {
            (true, true) => "IPv4 + IPv6",
            (true, false) => "IPv4",
            _ => "IPv6",
        }
    }

    pub fn kind(&self) -> &'static str {
        if self.range.admin { "administered" } else { "runtime" }
    }
}

/// The table's rows: IPv4 and IPv6 merged when they list the same range; by protocol, start,
/// end, kind, then family (a total order: no two rows share all of them).
pub fn rows(s: &Snapshot) -> Vec<RangeRow> {
    let mut out: Vec<RangeRow> = Vec::new();
    for (i, (proto, v6)) in SLOTS.iter().enumerate() {
        let Ok(list) = &s.excluded[i] else { continue };
        for r in list {
            match out.iter_mut().find(|x| x.proto == *proto && x.range == *r) {
                Some(x) if *v6 => x.v6 = true,
                Some(x) => x.v4 = true,
                None => out.push(RangeRow { proto: *proto, range: *r, v4: !v6, v6: *v6 }),
            }
        }
    }
    out.sort_by_key(|r| (r.proto == Proto::Udp, r.range.start, r.range.end, r.range.admin, !r.v4, !r.v6));
    out
}

/// Is `port` reserved for `proto`?
#[derive(Clone, Debug, PartialEq)]
pub enum Reserve {
    No,
    /// The range (IPv4's when both have one) and which families reserve the port.
    Yes { range: Range, v4: bool, v6: bool },
    /// A family could not be read and none says yes.
    Unknown(String),
}

pub fn reserve(s: &Snapshot, proto: Proto, port: u16) -> Reserve {
    let hit = |v6: bool| s.excluded[slot(proto, v6)].as_ref().ok().and_then(|l| l.iter().find(|r| r.contains(port)).copied());
    let (a, b) = (hit(false), hit(true));
    if let Some(range) = a.or(b) {
        return Reserve::Yes { range, v4: a.is_some(), v6: b.is_some() };
    }
    for v6 in [false, true] {
        if let Err(e) = &s.excluded[slot(proto, v6)] {
            return Reserve::Unknown(format!("{}: {e}", slot_name(slot(proto, v6))));
        }
    }
    Reserve::No
}

/// The dynamic range `port` is in, for `proto` (IPv4's first); Err when a family could not be
/// read and none has it.
pub fn dynamic(s: &Snapshot, proto: Proto, port: u16) -> Result<Option<Dynamic>, String> {
    let ok: Vec<Dynamic> = [false, true].iter().filter_map(|v6| s.dynamic[slot(proto, *v6)].as_ref().ok().copied()).collect();
    if let Some(d) = ok.iter().find(|d| d.contains(port)) {
        return Ok(Some(*d));
    }
    for v6 in [false, true] {
        if let Err(e) = &s.dynamic[slot(proto, v6)] {
            return Err(e.clone());
        }
    }
    Ok(None)
}

/// What one protocol's port is, for the answer card.
#[derive(Clone, Debug, PartialEq)]
pub struct PortState {
    pub proto: Proto,
    /// An open endpoint here has it as its local port.
    pub in_use: bool,
    /// None: not read yet.
    pub reserve: Option<Reserve>,
    pub dynamic: Option<Result<Option<Dynamic>, String>>,
    /// What a real bind of it said (None: not tried yet). "Usable" is this answer; the tables
    /// say who has it when they can.
    pub bind: Option<Bind>,
}

impl PortState {
    pub fn of(s: Option<&Snapshot>, proto: Proto, port: u16, in_use: bool, bind: Option<Bind>) -> PortState {
        PortState { proto, in_use, reserve: s.map(|s| reserve(s, proto, port)), dynamic: s.map(|s| dynamic(s, proto, port)), bind }
    }

    pub fn reserved(&self) -> bool {
        matches!(self.reserve, Some(Reserve::Yes { .. }))
    }

    /// "in use" (the tables name who), "in use, reserved", "reserved", "in use (owner not
    /// visible)" (the bind failed with 10048 and no table shows a holder: a socket bound without
    /// listening), "refused (access forbidden)" (10013 outside any reserved range), "free",
    /// "dynamic range", "unknown", "checking…".
    pub fn word(&self) -> String {
        if self.in_use {
            return if self.reserved() { "in use, reserved" } else { "in use" }.into();
        }
        if self.reserved() {
            return "reserved".into();
        }
        match &self.bind {
            None => "checking…".into(),
            Some(Bind::InUse) => "in use (owner not visible)".into(),
            Some(Bind::Forbidden) => "refused (access forbidden)".into(),
            Some(Bind::Unknown(_)) => "unknown".into(),
            // Only TCP has a real bind result. UDP also needs the reservation lists.
            Some(Bind::Free) if self.proto == Proto::Udp && self.reserve.is_none() => "checking…".into(),
            Some(Bind::Free) if self.proto == Proto::Udp && matches!(self.reserve, Some(Reserve::Unknown(_))) => "unknown".into(),
            Some(Bind::Free) => match &self.dynamic {
                Some(Ok(Some(_))) => "dynamic range".into(),
                _ => "free".into(),
            },
        }
    }
}

// ---------- a real bind ----------

/// What binding a port said, for one protocol (IPv4 and IPv6 together).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bind {
    /// Bound and closed at once: usable now.
    Free,
    /// WSAEADDRINUSE (10048): something here holds it, seen in a table or not.
    InUse,
    /// WSAEACCES (10013): a reserved range, another program's exclusive socket, or a policy.
    Forbidden,
    /// Any other answer, in words.
    Unknown(String),
}

/// Bind TCP `port` on IPv4's and IPv6's any-address with SO_EXCLUSIVEADDRUSE (nothing may share
/// it, so any socket on that port in that family makes it fail, a socket bound without listening
/// too: the TCP tables do not list those), never listen, and close it at once. IPv6 only where
/// this computer has it. Blocking for microseconds; called off the window's thread.
///
/// TCP only (11-04): every bound UDP socket is in the UDP table the answer already reads, and a
/// UDP bind on the any-address with a fixed port is a listening socket to Windows Firewall, which
/// then asks the user to allow VibePort. A TCP socket that never calls listen() takes no
/// connection, and Windows Firewall asks about listening programs.
pub fn test_bind(port: u16) -> Bind {
    bind_test(port, false)
}

/// `test_bind` on 127.0.0.1 and ::1 instead (`loopback`): what the tests run, since a bind on the
/// any-address in a test is what the rules forbid.
fn bind_test(port: u16, loopback: bool) -> Bind {
    use windows_sys::Win32::Networking::WinSock::{WSACleanup, WSADATA, WSAStartup};
    let mut data: WSADATA = unsafe { std::mem::zeroed() };
    // SAFETY: a plain out-struct; paired with WSACleanup below.
    if unsafe { WSAStartup(0x0202, &mut data) } != 0 {
        return Bind::Unknown("Windows sockets could not be started".into());
    }
    let r = combine([bind_one(false, port, loopback), bind_one(true, port, loopback)]);
    unsafe { WSACleanup() };
    r
}

/// The families' answers as one: in use over forbidden over unknown over free. None: no such
/// family on this computer.
pub fn combine(each: [Option<Bind>; 2]) -> Bind {
    let all: Vec<Bind> = each.into_iter().flatten().collect();
    if all.contains(&Bind::InUse) {
        Bind::InUse
    } else if all.contains(&Bind::Forbidden) {
        Bind::Forbidden
    } else if let Some(u) = all.iter().find(|b| matches!(b, Bind::Unknown(_))) {
        u.clone()
    } else if all.is_empty() {
        Bind::Unknown("this computer has neither IPv4 nor IPv6".into())
    } else {
        Bind::Free
    }
}

/// SO_EXCLUSIVEADDRUSE on socket `s` before its bind (and IPV6_V6ONLY on IPv6: each family is
/// bound on its own). Err: the WinError.
fn exclusive(s: windows_sys::Win32::Networking::WinSock::SOCKET, v6: bool) -> Result<(), i32> {
    use windows_sys::Win32::Networking::WinSock::*;
    let on: i32 = 1;
    // SAFETY: an open socket of the caller's; an i32 option of the size given.
    let opt = |level: i32, name: i32| unsafe { setsockopt(s, level, name, (&on as *const i32).cast(), 4) };
    if opt(SOL_SOCKET, SO_EXCLUSIVEADDRUSE) != 0 || (v6 && opt(IPPROTO_IPV6, IPV6_V6ONLY) != 0) {
        return Err(unsafe { WSAGetLastError() });
    }
    Ok(())
}

/// A TCP socket for the family that no child process inherits: a netsh started meanwhile would
/// otherwise keep the port held after the probe closes it. INVALID_SOCKET when none was made.
fn tcp_socket(v6: bool) -> windows_sys::Win32::Networking::WinSock::SOCKET {
    use windows_sys::Win32::Networking::WinSock::*;
    // SAFETY: no protocol info; the socket is the caller's to close.
    unsafe { WSASocketW(if v6 { AF_INET6 } else { AF_INET } as i32, SOCK_STREAM, IPPROTO_TCP, std::ptr::null(), 0, WSA_FLAG_NO_HANDLE_INHERIT) }
}

fn bind_one(v6: bool, port: u16, loopback: bool) -> Option<Bind> {
    use windows_sys::Win32::Networking::WinSock::*;
    // SAFETY: a socket of our own, closed on every path; the address structs are zeroed and
    // sized for the family they are bound with.
    unsafe {
        let s = tcp_socket(v6);
        if s == INVALID_SOCKET {
            let e = WSAGetLastError();
            return if e == WSAEAFNOSUPPORT { None } else { Some(Bind::Unknown(format!("no socket could be made (WinError {e})"))) };
        }
        let r = if let Err(e) = exclusive(s, v6) {
            Err(e)
        } else if v6 {
            let mut a: SOCKADDR_IN6 = std::mem::zeroed();
            a.sin6_family = AF_INET6;
            a.sin6_port = port.to_be();
            if loopback {
                a.sin6_addr.u.Byte[15] = 1;
            }
            if bind(s, (&a as *const SOCKADDR_IN6).cast(), std::mem::size_of::<SOCKADDR_IN6>() as i32) == 0 { Ok(()) } else { Err(WSAGetLastError()) }
        } else {
            let mut a: SOCKADDR_IN = std::mem::zeroed();
            a.sin_family = AF_INET;
            a.sin_port = port.to_be();
            if loopback {
                a.sin_addr.S_un.S_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            }
            if bind(s, (&a as *const SOCKADDR_IN).cast(), std::mem::size_of::<SOCKADDR_IN>() as i32) == 0 { Ok(()) } else { Err(WSAGetLastError()) }
        };
        closesocket(s);
        Some(match r {
            Ok(()) => Bind::Free,
            Err(e) if e == WSAEADDRINUSE => Bind::InUse,
            Err(e) if e == WSAEACCES => Bind::Forbidden,
            Err(e) => Bind::Unknown(format!("binding it failed with WinError {e}")),
        })
    }
}

/// "TCP reserved · UDP free"
pub fn verdict(states: &[PortState]) -> String {
    states.iter().map(|s| format!("{} {}", s.proto.name(), s.word())).collect::<Vec<_>>().join(" · ")
}

/// "50000-50059" or "5357"
pub fn span(r: &Range) -> String {
    if r.start == r.end { r.start.to_string() } else { format!("{}-{}", r.start, r.end) }
}
