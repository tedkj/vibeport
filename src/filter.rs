//! The Ports filter: words separated by spaces, all of which must match (AND).
//!
//! - `:443` or a bare `443`: that port, local or remote (exactly).
//! - `pid:1234`: that process ID.
//! - anything else: text found in the process name, an address, a port, the state, the
//!   protocol, a well-known port name or the remote name (case-blind). `::1` and other IPv6
//!   pieces are text.
//!
//! Half-typed words (`pid:`, `:`) are left out until they say something; a word that cannot
//! mean anything (`pid:abc`, `:99999`) makes the filter invalid, with the reason.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Term {
    Port(u16),
    Pid(u32),
    Text(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub terms: Vec<Term>,
    /// Why the filter means nothing (the field shows it invalid; nothing matches).
    pub error: Option<String>,
}

fn port(s: &str) -> Result<u16, String> {
    s.parse::<u16>().map_err(|_| format!("{s} is not a port: ports are 0 to 65535"))
}

pub fn parse(input: &str) -> Filter {
    let mut f = Filter::default();
    for w in input.split_whitespace() {
        let lower = w.to_lowercase();
        if let Some(rest) = lower.strip_prefix("pid:") {
            if rest.is_empty() {
                continue;
            }
            match rest.parse::<u32>() {
                Ok(p) => f.terms.push(Term::Pid(p)),
                Err(_) => {
                    f.error.get_or_insert(format!("pid: wants a process ID (a number), not {rest}"));
                }
            }
            continue;
        }
        if let Some(rest) = lower.strip_prefix(':') {
            if rest.is_empty() {
                continue;
            }
            if rest.chars().all(|c| c.is_ascii_digit()) {
                match port(rest) {
                    Ok(p) => f.terms.push(Term::Port(p)),
                    Err(e) => {
                        f.error.get_or_insert(e);
                    }
                }
                continue;
            }
        }
        if !lower.is_empty() && lower.chars().all(|c| c.is_ascii_digit()) {
            match port(&lower) {
                Ok(p) => f.terms.push(Term::Port(p)),
                Err(e) => {
                    f.error.get_or_insert(e);
                }
            }
            continue;
        }
        f.terms.push(Term::Text(lower));
    }
    f
}

/// What a row offers the filter.
pub struct Subject<'a> {
    pub pid: u32,
    pub local_port: u16,
    pub remote_port: Option<u16>,
    /// Everything text can match, lower case, separated by spaces.
    pub haystack: &'a str,
}

impl Filter {
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty() && self.error.is_none()
    }

    pub fn matches(&self, s: &Subject) -> bool {
        if self.error.is_some() {
            return false;
        }
        self.terms.iter().all(|t| match t {
            Term::Port(p) => s.local_port == *p || s.remote_port == Some(*p),
            Term::Pid(p) => s.pid == *p,
            Term::Text(w) => s.haystack.contains(w.as_str()),
        })
    }

    /// "What's on port N?": the filter is just one port.
    pub fn port_question(&self) -> Option<u16> {
        match (self.terms.as_slice(), &self.error) {
            ([Term::Port(p)], None) => Some(*p),
            _ => None,
        }
    }
}
