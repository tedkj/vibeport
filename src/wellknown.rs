//! Well-known port names, shown beside the numbers: a small built-in table of the ports people
//! actually ask about, each for the protocol it runs on (53 is DNS on both; 123 is NTP on UDP
//! only, so a TCP 123 gets no name).

use crate::tables::Proto;

#[derive(Clone, Copy)]
enum On {
    Tcp,
    Udp,
    Both,
}

const TABLE: &[(u16, &str, On)] = &[
    (20, "ftp-data", On::Tcp),
    (21, "ftp", On::Tcp),
    (22, "ssh", On::Tcp),
    (23, "telnet", On::Tcp),
    (25, "smtp", On::Tcp),
    (53, "dns", On::Both),
    (67, "dhcp", On::Udp),
    (68, "dhcp", On::Udp),
    (69, "tftp", On::Udp),
    (80, "http", On::Tcp),
    (88, "kerberos", On::Both),
    (110, "pop3", On::Tcp),
    (123, "ntp", On::Udp),
    (135, "rpc", On::Tcp),
    (137, "netbios-ns", On::Udp),
    (138, "netbios-dgm", On::Udp),
    (139, "netbios", On::Tcp),
    (143, "imap", On::Tcp),
    (161, "snmp", On::Udp),
    (389, "ldap", On::Both),
    (443, "https", On::Tcp),
    (443, "quic", On::Udp),
    (445, "smb", On::Tcp),
    (465, "smtps", On::Tcp),
    (500, "ike", On::Udp),
    (514, "syslog", On::Udp),
    (546, "dhcpv6", On::Udp),
    (547, "dhcpv6", On::Udp),
    (587, "submission", On::Tcp),
    (636, "ldaps", On::Tcp),
    (853, "dns-tls", On::Tcp),
    (993, "imaps", On::Tcp),
    (995, "pop3s", On::Tcp),
    (1433, "mssql", On::Tcp),
    (1900, "ssdp", On::Udp),
    (3306, "mysql", On::Tcp),
    (3389, "rdp", On::Both),
    (3702, "ws-discovery", On::Udp),
    (4500, "ipsec-nat", On::Udp),
    (5353, "mdns", On::Udp),
    (5355, "llmnr", On::Udp),
    (5432, "postgres", On::Tcp),
    (5900, "vnc", On::Tcp),
    (5985, "winrm", On::Tcp),
    (6379, "redis", On::Tcp),
    (8080, "http-alt", On::Tcp),
    (8443, "https-alt", On::Tcp),
    (27017, "mongodb", On::Tcp),
];

/// The port's well-known name for `proto`, if it has one.
pub fn name(port: u16, proto: Proto) -> Option<&'static str> {
    TABLE.iter().find(|(p, _, on)| *p == port && matches!((on, proto), (On::Both, _) | (On::Tcp, Proto::Tcp) | (On::Udp, Proto::Udp))).map(|t| t.1)
}

/// Every name in the table: a filter word naming a service ("https") matches its ports.
pub fn ports_named(word: &str) -> Vec<(u16, Proto)> {
    let mut out = Vec::new();
    for (p, n, on) in TABLE {
        if n.eq_ignore_ascii_case(word) {
            match on {
                On::Tcp => out.push((*p, Proto::Tcp)),
                On::Udp => out.push((*p, Proto::Udp)),
                On::Both => {
                    out.push((*p, Proto::Tcp));
                    out.push((*p, Proto::Udp));
                }
            }
        }
    }
    out
}
