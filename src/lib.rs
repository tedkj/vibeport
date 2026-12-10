//! VibePort: who is using that port, and who is locking that file. A VibeWare app: Rust and Slint
//! on the software renderer, one small exe, no runtime beside it.
//!
//! The engine (`tables`, `procs`, `locks`, `names`) reads Windows; `diff`, `filter`, `view`,
//! `guard` and `wellknown` decide what it means (pure, unit-tested); `controller` ties it to the
//! window, which only lays out and draws.

pub mod check;
pub mod cli;
// The command line's shared plumbing is the vibeware-cli library, the same for every
// VibeWare app; the module names are the ones these files had here.
pub use vibeware_cli::{cli_core, cli_guard, cli_runs};
pub mod cli_mask;
pub mod controller;
pub mod dialogs;
pub mod diff;
pub mod fake;
pub mod filter;
pub mod guard;
pub mod host;
pub mod locks;
pub mod names;
pub mod os;
pub mod portable;
pub mod prefs;
pub mod procs;
pub mod reserved;
pub mod tables;
pub mod text;
pub mod trust;
pub mod view;
pub mod wellknown;

use serde::{Deserialize, Serialize};

slint::include_modules!();

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The sort columns as prefs.json spells them (the table's order).
pub const SORT_NAMES: [&str; 9] = ["process", "pid", "proto", "local", "lport", "remote", "rport", "state", "name"];

/// What the window remembers between runs (prefs.json in %APPDATA%\com.tedkj.vibeport).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// "dark" or "light" once the user has picked one; until then the system's choice.
    pub theme: Option<String>,
    /// "ports", "reserved" or "locks".
    pub tab: String,
    pub listening: bool,
    pub hide_loopback: bool,
    /// "all", "ipv4" or "ipv6".
    pub family: String,
    /// "all", "tcp" or "udp".
    pub proto: String,
    /// Reverse DNS of remote addresses.
    pub names: bool,
    pub sort: String,
    pub asc: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs { theme: None, tab: "ports".into(), listening: false, hide_loopback: false, family: "all".into(), proto: "all".into(), names: true, sort: "process".into(), asc: true }
    }
}

impl Prefs {
    pub fn dark(&self) -> bool {
        match self.theme.as_deref() {
            Some("dark") => true,
            Some("light") => false,
            _ => host::system_dark(),
        }
    }

    /// Only the values the window offers survive a hand-edited file; the rest fall back.
    pub fn sanitized(mut self) -> Prefs {
        let d = Prefs::default();
        if !["ports", "reserved", "locks"].contains(&self.tab.as_str()) {
            self.tab = d.tab;
        }
        if !["all", "ipv4", "ipv6"].contains(&self.family.as_str()) {
            self.family = d.family;
        }
        if !["all", "tcp", "udp"].contains(&self.proto.as_str()) {
            self.proto = d.proto;
        }
        if !SORT_NAMES.contains(&self.sort.as_str()) {
            self.sort = d.sort;
        }
        if !matches!(self.theme.as_deref(), None | Some("dark") | Some("light")) {
            self.theme = None;
        }
        self
    }

    pub fn toggles(&self) -> view::Toggles {
        view::Toggles {
            listening: self.listening,
            hide_loopback: self.hide_loopback,
            family: ["all", "ipv4", "ipv6"].iter().position(|f| *f == self.family).unwrap_or(0) as u8,
            proto: ["all", "tcp", "udp"].iter().position(|f| *f == self.proto).unwrap_or(0) as u8,
        }
    }

    pub fn col(&self) -> view::Col {
        view::Col::from_index(SORT_NAMES.iter().position(|s| *s == self.sort).unwrap_or(0) as i32)
    }
}

/// The window with the theme it should start in. The controller wires the rest.
pub fn window(prefs: &prefs::Store<Prefs>) -> Result<AppWindow, slint::PlatformError> {
    use slint::ComponentHandle;
    let ui = AppWindow::new()?;
    // Read before the controller sets a damaged file aside: its theme falls back to the system's.
    ui.global::<Theme>().set_dark(prefs::read::<Prefs>(prefs.path()).unwrap_or_default().dark());
    ui.set_version(VERSION.into());
    Ok(ui)
}
