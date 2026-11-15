//! Every TCP and UDP endpoint of this computer with the process that owns it: iphlpapi's
//! `GetExtendedTcpTable` / `GetExtendedUdpTable` (`TCP_TABLE_OWNER_PID_ALL`,
//! `UDP_TABLE_OWNER_PID`), IPv4 and IPv6. No admin needed. The unsafe part is the call and its
//! buffer; the rows are read out of the bytes by plain, tested functions.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

/// MIB_TCP_STATE, as netstat and TCPView spell them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Unknown(u32),
}

impl TcpState {
    pub fn from_mib(v: u32) -> TcpState {
        match v {
            1 => TcpState::Closed,
            2 => TcpState::Listen,
            3 => TcpState::SynSent,
            4 => TcpState::SynReceived,
            5 => TcpState::Established,
            6 => TcpState::FinWait1,
            7 => TcpState::FinWait2,
            8 => TcpState::CloseWait,
            9 => TcpState::Closing,
            10 => TcpState::LastAck,
            11 => TcpState::TimeWait,
            12 => TcpState::DeleteTcb,
            v => TcpState::Unknown(v),
        }
    }

    pub fn name(self) -> String {
        match self {
            TcpState::Closed => "CLOSED".into(),
            TcpState::Listen => "LISTEN".into(),
            TcpState::SynSent => "SYN_SENT".into(),
            TcpState::SynReceived => "SYN_RCVD".into(),
            TcpState::Established => "ESTABLISHED".into(),
            TcpState::FinWait1 => "FIN_WAIT1".into(),
            TcpState::FinWait2 => "FIN_WAIT2".into(),
            TcpState::CloseWait => "CLOSE_WAIT".into(),
            TcpState::Closing => "CLOSING".into(),
            TcpState::LastAck => "LAST_ACK".into(),
            TcpState::TimeWait => "TIME_WAIT".into(),
            TcpState::DeleteTcb => "DELETE_TCB".into(),
            TcpState::Unknown(v) => format!("STATE {v}"),
        }
    }
}

/// One socket: a TCP connection or listener, or a bound UDP endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub proto: Proto,
    pub local: SocketAddr,
    /// None for a TCP listener and for UDP (no peer).
    pub remote: Option<SocketAddr>,
    /// TCP only.
    pub state: Option<TcpState>,
    pub pid: u32,
}

impl Endpoint {
    pub fn listening(&self) -> bool {
        self.proto == Proto::Udp || self.state == Some(TcpState::Listen)
    }

    pub fn v6(&self) -> bool {
        self.local.is_ipv6()
    }

    /// Local address on the loopback (127/8, ::1, or an IPv4-mapped 127/8).
    pub fn loopback(&self) -> bool {
        is_loopback(self.local.ip())
    }
}

pub fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback(),
        IpAddr::V6(a) => a.is_loopback() || a.to_ipv4_mapped().is_some_and(|m| m.is_loopback()),
    }
}

/// A port as the tables store it: the low 16 bits of a DWORD, in network byte order.
pub fn port_from_dword(d: u32) -> u16 {
    u16::from_be(d as u16)
}

/// An IPv4 address as the tables store it: the four bytes in network order in memory.
pub fn v4_from_dword(d: u32) -> Ipv4Addr {
    Ipv4Addr::from(d.to_ne_bytes())
}

/// An IPv6 socket address with its scope (link-local addresses need it: fe80::1%12).
pub fn v6_addr(bytes: [u8; 16], scope: u32, port_dword: u32) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(bytes), port_from_dword(port_dword), 0, scope))
}

fn v4_addr(addr: u32, port_dword: u32) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(v4_from_dword(addr), port_from_dword(port_dword)))
}

/// Rows of a table: a DWORD count, then `count` rows of `T` (4-byte aligned, from offset 4).
/// A count that does not fit the bytes is cut to what does (never read past the buffer).
fn rows<T: Copy>(buf: &[u8]) -> Vec<T> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let size = std::mem::size_of::<T>();
    let fit = (buf.len() - 4) / size;
    (0..n.min(fit))
        // SAFETY: inside the buffer (checked above); the row types are plain old data.
        .map(|i| unsafe { std::ptr::read_unaligned(buf.as_ptr().add(4 + i * size) as *const T) })
        .collect()
}

use windows_sys::Win32::NetworkManagement::IpHelper::{MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID};

pub fn parse_tcp4(buf: &[u8]) -> Vec<Endpoint> {
    rows::<MIB_TCPROW_OWNER_PID>(buf)
        .into_iter()
        .map(|r| {
            let state = TcpState::from_mib(r.dwState);
            Endpoint {
                proto: Proto::Tcp,
                local: v4_addr(r.dwLocalAddr, r.dwLocalPort),
                remote: (state != TcpState::Listen).then(|| v4_addr(r.dwRemoteAddr, r.dwRemotePort)),
                state: Some(state),
                pid: r.dwOwningPid,
            }
        })
        .collect()
}

pub fn parse_tcp6(buf: &[u8]) -> Vec<Endpoint> {
    rows::<MIB_TCP6ROW_OWNER_PID>(buf)
        .into_iter()
        .map(|r| {
            let state = TcpState::from_mib(r.dwState);
            Endpoint {
                proto: Proto::Tcp,
                local: v6_addr(r.ucLocalAddr, r.dwLocalScopeId, r.dwLocalPort),
                remote: (state != TcpState::Listen).then(|| v6_addr(r.ucRemoteAddr, r.dwRemoteScopeId, r.dwRemotePort)),
                state: Some(state),
                pid: r.dwOwningPid,
            }
        })
        .collect()
}

pub fn parse_udp4(buf: &[u8]) -> Vec<Endpoint> {
    rows::<MIB_UDPROW_OWNER_PID>(buf)
        .into_iter()
        .map(|r| Endpoint { proto: Proto::Udp, local: v4_addr(r.dwLocalAddr, r.dwLocalPort), remote: None, state: None, pid: r.dwOwningPid })
        .collect()
}

pub fn parse_udp6(buf: &[u8]) -> Vec<Endpoint> {
    rows::<MIB_UDP6ROW_OWNER_PID>(buf)
        .into_iter()
        .map(|r| Endpoint { proto: Proto::Udp, local: v6_addr(r.ucLocalAddr, r.dwLocalScopeId, r.dwLocalPort), remote: None, state: None, pid: r.dwOwningPid })
        .collect()
}

/// The sizing loop: ask, grow to what the call says it needs (plus room for sockets opened
/// meanwhile), ask again. The buffer is u64s, so its rows are aligned.
fn fetch(call: impl Fn(*mut core::ffi::c_void, &mut u32) -> u32, what: &str) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    let mut size: u32 = 16 * 1024;
    for _ in 0..8 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut got = (buf.len() * 8) as u32;
        let r = call(buf.as_mut_ptr().cast(), &mut got);
        if r == NO_ERROR {
            // SAFETY: a u64 buffer seen as its bytes (the row count inside says how many are used).
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8) };
            return Ok(bytes.to_vec());
        }
        if r != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!("Windows did not give the {what} table: {}", std::io::Error::from_raw_os_error(r as i32)));
        }
        size = got.max(size).saturating_add(8 * 1024);
    }
    Err(format!("The {what} table kept growing while it was read"))
}

/// Every endpoint, TCP and UDP, IPv4 and IPv6.
pub fn all() -> Result<Vec<Endpoint>, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    let tcp = |af: u16| move |p: *mut core::ffi::c_void, n: &mut u32| unsafe { GetExtendedTcpTable(p, n, 0, af as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
    let udp = |af: u16| move |p: *mut core::ffi::c_void, n: &mut u32| unsafe { GetExtendedUdpTable(p, n, 0, af as u32, UDP_TABLE_OWNER_PID, 0) };
    let mut out = parse_tcp4(&fetch(tcp(AF_INET), "TCP")?);
    out.extend(parse_tcp6(&fetch(tcp(AF_INET6), "TCP IPv6")?));
    out.extend(parse_udp4(&fetch(udp(AF_INET), "UDP")?));
    out.extend(parse_udp6(&fetch(udp(AF_INET6), "UDP IPv6")?));
    Ok(out)
}

/// An address with its port as people write it: 10.0.0.1:443, [fe80::1%12]:443.
pub fn addr_port(a: SocketAddr) -> String {
    a.to_string()
}

/// The address alone, with an IPv6 scope: 10.0.0.1, fe80::1%12.
pub fn addr_text(a: SocketAddr) -> String {
    match a {
        SocketAddr::V4(v) => v.ip().to_string(),
        SocketAddr::V6(v) if v.scope_id() != 0 => format!("{}%{}", v.ip(), v.scope_id()),
        SocketAddr::V6(v) => v.ip().to_string(),
    }
}
