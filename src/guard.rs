//! Which processes End process may touch, and why not when it may not (pure). Windows' own
//! core processes are never offered, whatever the account: ending one stops the computer or
//! signs everyone out. A process this account cannot end says so instead of failing later.

use std::path::Path;

/// What is known about the process End would hit.
#[derive(Clone, Debug)]
pub struct Candidate<'a> {
    pub pid: u32,
    pub name: &'a str,
    /// Its image path, if it could be read.
    pub path: Option<&'a Path>,
    /// Windows marks it critical (ending it is a blue screen), if that could be read.
    pub critical: Option<bool>,
    /// This account may end it (PROCESS_TERMINATE).
    pub can_end: bool,
    /// The process has ended (or its PID belongs to another one now).
    pub gone: bool,
    /// The facts are still being read.
    pub pending: bool,
    /// This app's own PID.
    pub own_pid: u32,
    /// This app runs as administrator.
    pub elevated: bool,
    /// The Windows folder (C:\Windows).
    pub windows_dir: &'a Path,
}

/// Windows' core processes and why each must stay.
const CORE: &[(&str, &str)] = &[
    ("csrss.exe", "it runs the Windows subsystem; ending it stops the computer"),
    ("wininit.exe", "it starts and watches Windows' services; ending it stops the computer"),
    ("services.exe", "it runs every Windows service; ending it stops the computer"),
    ("lsass.exe", "it signs everyone in and keeps their passwords; ending it restarts the computer"),
    ("smss.exe", "it starts every Windows session; ending it stops the computer"),
    ("winlogon.exe", "it runs your sign-in; ending it signs you out at once"),
    ("lsaiso.exe", "it guards credentials for the kernel; ending it stops the computer"),
    ("system", "it is the Windows kernel"),
    ("registry", "it is the Windows kernel's registry"),
    ("secure system", "it is the Windows kernel's secure half"),
    ("memory compression", "it is the Windows kernel's memory manager"),
    ("system idle process", "it is the Windows kernel's idle time, not a program"),
];

fn under(path: &Path, dir: &Path) -> bool {
    let (p, d) = (path.to_string_lossy().to_lowercase(), dir.to_string_lossy().to_lowercase());
    let d = d.trim_end_matches('\\');
    !d.is_empty() && p.starts_with(d) && p[d.len()..].starts_with('\\')
}

/// Ok when End process may be offered; else the reason, in words for the button's tooltip and
/// the toast.
pub fn may_end(c: &Candidate) -> Result<(), String> {
    if c.pid == 0 || c.pid == 4 {
        return Err(format!("{} is Windows itself, not a program.", if c.pid == 0 { "System Idle Process" } else { "System" }));
    }
    if c.pid == c.own_pid {
        return Err("That is VibePort itself: close its window instead.".into());
    }
    if c.gone {
        return Err("It has already ended.".into());
    }
    let lower = c.name.to_lowercase();
    if let Some((_, why)) = CORE.iter().find(|(n, _)| *n == lower) {
        // Windows' own copy (or one whose path cannot be read). A csrss.exe running from
        // Downloads is not Windows': it may go.
        if c.path.is_none_or(|p| under(p, c.windows_dir)) {
            return Err(format!("{} is part of Windows: {why}.", c.name));
        }
    }
    if c.critical == Some(true) {
        return Err(format!("Windows marks {} critical: ending it stops the computer.", c.name));
    }
    if c.pending {
        return Err("Reading what Windows allows…".into());
    }
    // Not knowing is not "not critical": ending a critical process stops the computer.
    if c.critical.is_none() && c.can_end {
        return Err(format!("Windows does not say whether {} is critical: VibePort leaves it.", c.name));
    }
    if !c.can_end {
        return Err(if c.elevated {
            "Windows does not let even an administrator end it (a protected process).".into()
        } else {
            "Windows does not let this account end it. Run VibePort as administrator to end it.".into()
        });
    }
    Ok(())
}
