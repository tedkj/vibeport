//! Remote names: reverse DNS of the remote addresses on screen, asked on a few worker threads,
//! each address once per run (answers and "no name" both cached), cleaned before they are
//! shown. A lookup that failed (no answer, a DNS server that is down) is not an answer: it is
//! asked again after `RETRY`, never cached as "no name". The window is woken once per batch of
//! answers, not once per answer. At most `QUEUE` lookups wait; past that an address is asked
//! by a later refresh (SNB2).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// What a reverse lookup said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    Name(String),
    /// The DNS answered: the address has no name.
    NoName,
    /// No answer (a timeout, a server that is down): unknown, asked again later.
    Failed,
}

pub trait Reverse: Send + Sync {
    fn reverse(&self, ip: IpAddr) -> Lookup;
}

/// How long a failed lookup waits before it is asked again.
pub const RETRY: Duration = Duration::from_secs(30);

/// Addresses not worth a DNS question: nothing out there names them.
pub fn askable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast()),
        IpAddr::V6(a) => !(a.is_unspecified() || a.is_loopback() || a.is_multicast()) && a.to_ipv4_mapped().is_none_or(|m| askable(IpAddr::V4(m))),
    }
}

/// A name from the network: cleaned as all outside text (`procs::clean`: the template's
/// invisible characters gone, whitespace one space, at most 255 characters; IN-VibePort-1), no
/// trailing dot: dots and spaces at the end go together until neither is left (RIN2-8).
pub fn clean(name: &str) -> Option<String> {
    let s = crate::procs::clean(name);
    let s = s.trim_end_matches(['.', ' ']).to_string();
    (!s.is_empty() && s.parse::<IpAddr>().is_err()).then_some(s)
}

/// Threads asking the DNS (a lookup that times out holds its thread for seconds).
const WORKERS: usize = 4;

/// Lookups waiting for a worker at most; one past it is not asked now, and asked again by a
/// later refresh (SNB2, as VibeTrace's IN-VibeTrace-1). Spoofed SYNs from rotating sources
/// bring new remote addresses faster than four workers answer them.
pub const QUEUE: usize = 256;

struct Shared {
    known: Mutex<HashMap<IpAddr, Option<String>>>,
    /// Lookups that failed, and when: asked again after `retry`.
    failed: Mutex<HashMap<IpAddr, Instant>>,
    /// An answer arrived since the window last looked.
    fresh: AtomicBool,
}

impl Shared {
    fn answer(&self, ip: IpAddr, l: Lookup) {
        match l {
            Lookup::Failed => {
                self.failed.lock().unwrap().insert(ip, Instant::now());
            }
            Lookup::Name(n) => {
                self.known.lock().unwrap().insert(ip, clean(&n));
            }
            Lookup::NoName => {
                self.known.lock().unwrap().insert(ip, None);
            }
        }
    }
}

pub struct Names {
    lookup: Arc<dyn Reverse>,
    shared: Arc<Shared>,
    asked: Mutex<HashSet<IpAddr>>,
    tx: Mutex<Option<mpsc::SyncSender<IpAddr>>>,
    inline: bool,
    wake: Arc<dyn Fn() + Send + Sync>,
    /// How long a failed lookup waits (`RETRY`; the tests shorten it).
    pub retry: Duration,
}

impl Names {
    /// `inline`: answer on the calling thread (the tests).
    pub fn new(lookup: Arc<dyn Reverse>, inline: bool, wake: Arc<dyn Fn() + Send + Sync>) -> Names {
        Names { lookup, shared: Arc::new(Shared { known: Mutex::default(), failed: Mutex::default(), fresh: AtomicBool::new(false) }), asked: Mutex::default(), tx: Mutex::new(None), inline, wake, retry: RETRY }
    }

    /// The cached name of `ip`, if one came back.
    pub fn name(&self, ip: IpAddr) -> Option<String> {
        self.shared.known.lock().unwrap().get(&ip).cloned().flatten()
    }

    /// Ask for `ip`'s name (once; a failed lookup again after `retry`).
    pub fn want(&self, ip: IpAddr) {
        if !askable(ip) {
            return;
        }
        if !self.asked.lock().unwrap().insert(ip) {
            let mut failed = self.shared.failed.lock().unwrap();
            if !failed.get(&ip).is_some_and(|t| t.elapsed() >= self.retry) {
                return;
            }
            failed.remove(&ip);
        }
        if self.inline {
            self.shared.answer(ip, self.lookup.reverse(ip));
            self.shared.fresh.store(true, Ordering::Relaxed);
            return;
        }
        let mut tx = self.tx.lock().unwrap();
        let tx = tx.get_or_insert_with(|| {
            let (tx, rx) = mpsc::sync_channel::<IpAddr>(QUEUE);
            let rx = Arc::new(Mutex::new(rx));
            for _ in 0..WORKERS {
                let (rx, lookup, shared, wake) = (rx.clone(), self.lookup.clone(), self.shared.clone(), self.wake.clone());
                std::thread::spawn(move || {
                    loop {
                        let next = rx.lock().unwrap().recv();
                        let Ok(ip) = next else { return };
                        shared.answer(ip, lookup.reverse(ip));
                        // One wake-up per batch: the window clears `fresh` when it redraws.
                        if !shared.fresh.swap(true, Ordering::AcqRel) {
                            wake();
                        }
                    }
                });
            }
            tx
        });
        if let Err(mpsc::TrySendError::Full(_)) = tx.try_send(ip) {
            // The queue is full (SNB2): not asked now. Forgotten as asked, so the next refresh
            // that still shows the address asks again; nothing waits without end.
            self.asked.lock().unwrap().remove(&ip);
        }
    }

    /// Whether answers arrived since the last call.
    pub fn take_fresh(&self) -> bool {
        self.shared.fresh.swap(false, Ordering::AcqRel)
    }

    /// Past `KEEP` cached names, forget those not in `keep` (a browser meets thousands of
    /// addresses a day; the cache must not grow for as long as the app runs).
    pub fn trim(&self, keep: &HashSet<IpAddr>) {
        let mut asked = self.asked.lock().unwrap();
        if asked.len() <= KEEP {
            return;
        }
        asked.retain(|ip| keep.contains(ip));
        self.shared.known.lock().unwrap().retain(|ip, _| keep.contains(ip));
        self.shared.failed.lock().unwrap().retain(|ip, _| keep.contains(ip));
    }

    pub fn cached(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

/// Names kept before the cache is trimmed to what is on screen.
pub const KEEP: usize = 4096;

/// The system's reverse DNS (GetNameInfoW with NI_NAMEREQD): "host not found" and "no data"
/// are the DNS saying there is no name; anything else is a lookup that failed.
pub struct SystemDns;

impl Reverse for SystemDns {
    fn reverse(&self, ip: IpAddr) -> Lookup {
        use windows_sys::Win32::Networking::WinSock::*;
        static STARTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        // SAFETY: WSADATA is plain data that WSAStartup fills in; `d` lives across the call.
        let started = *STARTED.get_or_init(|| unsafe {
            let mut d: WSADATA = std::mem::zeroed();
            WSAStartup(0x0202, &mut d) == 0
        });
        // Winsock did not start, so no lookup can work: each one is a failed lookup (no name
        // shown, nothing cached as "no name").
        if !started {
            return Lookup::Failed;
        }
        let mut host = vec![0u16; NI_MAXHOST as usize];
        let r = unsafe {
            match ip {
                IpAddr::V4(a) => {
                    let mut sa: SOCKADDR_IN = std::mem::zeroed();
                    sa.sin_family = AF_INET;
                    sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.octets());
                    GetNameInfoW((&sa as *const SOCKADDR_IN).cast(), size_of::<SOCKADDR_IN>() as i32, host.as_mut_ptr(), host.len() as u32, std::ptr::null_mut(), 0, NI_NAMEREQD as i32)
                }
                IpAddr::V6(a) => {
                    let mut sa: SOCKADDR_IN6 = std::mem::zeroed();
                    sa.sin6_family = AF_INET6;
                    sa.sin6_addr.u.Byte = a.octets();
                    GetNameInfoW((&sa as *const SOCKADDR_IN6).cast(), size_of::<SOCKADDR_IN6>() as i32, host.as_mut_ptr(), host.len() as u32, std::ptr::null_mut(), 0, NI_NAMEREQD as i32)
                }
            }
        };
        if r != 0 {
            return match unsafe { WSAGetLastError() } {
                WSAHOST_NOT_FOUND | WSANO_DATA => Lookup::NoName,
                _ => Lookup::Failed,
            };
        }
        let len = host.iter().position(|&c| c == 0).unwrap_or(host.len());
        Lookup::Name(String::from_utf16_lossy(&host[..len]))
    }
}
