//! What changed between two looks at the tables (pure: no clock, no OS). A row is one endpoint of
//! one process: its protocol, both addresses, its PID and that process' start time (a reused PID
//! is a new row), and which of several identical sockets it is. New rows are marked for 3 s, a
//! changed state for 3 s, and a row that went away lingers for 3 s, greyed, before it goes (as
//! TCPView does).

use crate::tables::{Endpoint, Proto};
use std::collections::HashMap;
use std::net::SocketAddr;

pub const FRESH_MS: u64 = 3000;
pub const LINGER_MS: u64 = 3000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub pid: u32,
    /// The owning process' start time (FILETIME; 0 when unknown).
    pub start: u64,
    /// Which of several sockets alike in all of the above (UDP sockets can share a port).
    pub nth: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub key: Key,
    pub ep: Endpoint,
    /// When it appeared (ms); 0 when it was already there at the first look.
    pub born: u64,
    /// When its TCP state last changed (ms); 0 never.
    pub changed: u64,
    /// When it went away (ms): it lingers, greyed.
    pub gone: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Steady,
    New,
    Changed,
    Closed,
}

/// What an update did, for the tests and the status line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub added: usize,
    pub closed: usize,
    pub changed: usize,
    pub dropped: usize,
}

pub struct Tracker {
    rows: HashMap<Key, Row>,
    baseline: bool,
}

impl Default for Tracker {
    fn default() -> Self {
        Tracker { rows: HashMap::new(), baseline: true }
    }
}

/// Keys for one look, in table order: identical sockets get 0, 1, 2...
pub fn keys(current: &[(Endpoint, u64)]) -> Vec<Key> {
    let mut seen: HashMap<(Proto, SocketAddr, Option<SocketAddr>, u32, u64), u32> = HashMap::new();
    current
        .iter()
        .map(|(e, start)| {
            let n = seen.entry((e.proto, e.local, e.remote, e.pid, *start)).or_insert(0);
            let k = Key { proto: e.proto, local: e.local, remote: e.remote, pid: e.pid, start: *start, nth: *n };
            *n += 1;
            k
        })
        .collect()
}

impl Tracker {
    /// The next look is a fresh start: nothing in it is new, nothing missing lingers (the window
    /// was not looking in between).
    pub fn rebase(&mut self) {
        self.baseline = true;
    }

    /// A new look at the tables (`current`: each endpoint with its process' start time) at `now`.
    pub fn update(&mut self, now: u64, current: &[(Endpoint, u64)]) -> Change {
        let mut ch = Change::default();
        let base = std::mem::replace(&mut self.baseline, false);
        let ks = keys(current);
        let mut seen = std::collections::HashSet::with_capacity(ks.len());
        for (k, (ep, _)) in ks.into_iter().zip(current) {
            seen.insert(k);
            match self.rows.get_mut(&k) {
                Some(r) => {
                    if r.gone.is_some() {
                        // Back within its linger: a new socket, as far as anyone can tell.
                        r.gone = None;
                        r.born = if base { 0 } else { now };
                        r.changed = 0;
                        ch.added += 1;
                    } else if r.ep.state != ep.state && !base {
                        r.changed = now;
                        ch.changed += 1;
                    }
                    r.ep = *ep;
                }
                None => {
                    self.rows.insert(k, Row { key: k, ep: *ep, born: if base { 0 } else { now }, changed: 0, gone: None });
                    if !base {
                        ch.added += 1;
                    }
                }
            }
        }
        self.rows.retain(|k, r| {
            if seen.contains(k) {
                return true;
            }
            if base {
                ch.dropped += 1;
                return false;
            }
            match r.gone {
                None => {
                    r.gone = Some(now);
                    ch.closed += 1;
                    true
                }
                Some(g) if now.saturating_sub(g) >= LINGER_MS => {
                    ch.dropped += 1;
                    false
                }
                Some(_) => true,
            }
        });
        ch
    }

    pub fn mark(r: &Row, now: u64) -> Mark {
        if r.gone.is_some() {
            Mark::Closed
        } else if r.born > 0 && now < r.born + FRESH_MS {
            Mark::New
        } else if r.changed > 0 && now < r.changed + FRESH_MS {
            Mark::Changed
        } else {
            Mark::Steady
        }
    }

    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        self.rows.values()
    }

    pub fn get(&self, k: &Key) -> Option<&Row> {
        self.rows.get(k)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Rows still open (not lingering).
    pub fn open(&self) -> impl Iterator<Item = &Row> {
        self.rows.values().filter(|r| r.gone.is_none())
    }
}
