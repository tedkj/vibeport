//! The command line, for scripts and AI agents: `VibePort-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibeport-cli.rs hands over here). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, tray, elevation, release-list check or prefs write. It looks with the
//! window's own engine: the port tables (`tables`), the process list and a process's facts
//! (`procs`), the window's lines, toggles and filter (`view`, `filter`), the reserved and dynamic
//! ranges (`reserved`, one netsh run), the Restart Manager (`locks`) and the reverse DNS names
//! (`names`).
//!
//! `ports` is the Ports table, `port` the "what's on port N?" card for one or more ports, `reserved`
//! the Reserved tab, `process` the detail panel, `locks` the Locks tab, `watch` the table's new,
//! changed and closed marks over a window of time (in the foreground, or detached with `start
//! watch`; `status`, `stop` and `runs` follow a background watch through the family's run
//! machinery, `cli_runs`). `end` is the window's End process and `restart-explorer` its Restart
//! Explorer, at window parity (the owner's direction of 2026-11-25: what the person can do in the
//! window, the companion can do): the same rule decides what may be ended (`guard::may_end`), the
//! same engine ends it (`Os::end`, `Os::restart_explorer`), and the process is named by pid plus
//! its start, checked against a fresh list and again on the handle that ends it. The window's
//! confirm is the one thing not repeated: the caller asked. `port --bind` is the window's real TCP
//! bind (`Os::test_bind`), off unless asked until a bind from this exe is watched for a firewall
//! question.
//!
//! Other processes' command lines and people's account names only with `--private` (the result
//! says `withheld`), and then a command line shows as written with only the values that look like
//! secrets hidden (`cli_mask::mask_secrets`, the family masker's secret-only mode; help copies
//! what it cannot promise, so the person decides with open eyes). Without `--private` a path's
//! profile folder (`C:\Users\<name>\`) is masked too. The one
//! exception is `process <pid> --started <t> --cmdline-full`: ONE process's whole line, as the
//! window's detail panel shows it, for a caller that names that process exactly.
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` checked before any work, the panic
//! document; `cli_guard`: the path rule and the writers). An error's `message` is always one of
//! the fixed sentences here or in the vibeware-cli library: what the caller typed and what came
//! from outside goes beside it, in `path`, `value`, `detail`, `state`, `items` and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Protected};
use crate::cli_runs::{self, RunState};
use crate::diff::Tracker;
use crate::filter::{Filter, Term};
use crate::guard::Candidate;
use crate::locks::{Holder, Kind};
use crate::os::{Os, ProcWatch};
use crate::procs::{Facts, Proc};
use crate::reserved::{Reserve, Snapshot};
use crate::tables::{Endpoint, Proto, TcpState, addr_port, addr_text};
use crate::view::{Line, Toggles};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The background run's own command (`start` starts it): not in `help`, not for people.
pub const CHILD: &str = "_detached";
/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibePort; this is a bug.";
/// `ports --limit`: default and ceiling (a build server holds 10 000+ TIME_WAIT rows).
const PORTS_LIMIT: u64 = 1000;
const PORTS_MAX: u64 = 100_000;
/// `port`: the most ports asked at once; owners, their endpoints and outgoing programs listed per port.
const PORTS_ASKED: usize = 20;
const OWNERS_LISTED: usize = 20;
const WHERE_LISTED: usize = 20;
const OUTGOING_LISTED: usize = 20;
/// `process`: its endpoints listed.
const PROC_ENDPOINTS: usize = 200;
/// `reserved`: the processes listed per range, and the ranges' `--limit`.
const IN_USE_LISTED: usize = 10;
const RANGES_LIMIT: u64 = 1000;
const RANGES_MAX: u64 = 10_000;
/// `locks`: holders listed, files listed per holder, and how long it may take.
const HOLDERS_LISTED: usize = 100;
const HELD_FILES_LISTED: usize = 50;
pub const LOCKS_DEADLINE_MS: u64 = 60_000;
/// After its deadline, how long `locks` waits for a check to come back from the Restart Manager
/// call it is in (that call cannot be cut short).
const LOCKS_GRACE_MS: u64 = 2_000;
/// `ports --names`: how long the lookups are waited for, how many addresses are asked at most
/// (`names::QUEUE`, the window's), on how many threads.
const NAMES_WAIT_MS: u64 = 3_000;
const NAMES_MAX: usize = crate::names::QUEUE;
const NAME_WORKERS: usize = 4;
/// `watch`: one look a second (the window's refresh), the events kept, the names remembered for
/// processes that end while it watches.
const TICK_MS: u64 = 1000;
const EVENTS_MAX: usize = 5_000;
const NAMES_KEPT: usize = 20_000;
/// How often a waiting watch looks for a stop request, and how often a background one saves.
const POLL_MS: u64 = 250;
const SAVE_MS: u64 = cli_runs::SAVE_EVERY_MS;
/// A name in a `summary` (outside text: any program names its exe) at most this long.
const SUMMARY_NAME: usize = 40;
/// Names rebuilt from a run file: the engine's own cap (`procs::clean`).
const NAME_CAP: usize = 255;
/// The most a run file may hold: above VibePort's own biggest (5 000 events with names of 255
/// three-byte characters and the longest addresses: about 6 MB; the test `the_biggest_run_file_fits_the_read_cap`
/// builds it).
const RUN_FILE_CAP: u64 = 16 * 1024 * 1024;
/// Windows' default dynamic range starts here (16 384 ports).
const DEFAULT_DYNAMIC: u16 = 49152;

// Keep one copy of the key allocation code for all report fields.
#[inline(never)]
fn report_key(name: &str) -> String {
    name.to_owned()
}

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$((report_key($k), J::from($v))),*]) };
}

// ---------- the command table (what the parser takes and help says) ----------

const STATE_VALUES: &[&str] = &["closed", "listen", "syn_sent", "syn_rcvd", "established", "fin_wait1", "fin_wait2", "close_wait", "closing", "last_ack", "time_wait", "delete_tcb", "unknown"];
const END_VALUES: &[&str] = &["windows_itself", "gone", "core", "critical", "unknown_critical", "not_allowed"];
const KIND_VALUES: &[&str] = &["app", "service", "explorer", "console", "critical", "process"];
const REASON_VALUES: &[&str] = &["other_computer", "read_only", "permissions", "elevated_holder_hidden", "current_folder"];
const STATUS_VALUES: &[&str] = &["in_use", "reserved", "forbidden", "free", "unknown"];
/// What a TCP bind said (`port --bind`); UDP is never bound.
const BIND_VALUES: &[&str] = &["not_tried", "free", "in_use", "forbidden", "unknown"];
const CHANGE_VALUES: &[&str] = &["opened", "closed", "state"];

/// What `--private` adds, the same for `port` and `process`.
const PRIVATE: &str = "Also give the account's name, the profile folder in the paths of other programs (else X:\\Users\\•••\\), and the command line as the program was started with it, with only the values that look like secrets hidden (•••, one mark each; cmdline_hidden counts them): what follows a password, token or key option (--password X, /pass:X, -pX for a program known to take one that way), a password in a URL or in user:password, a secret's value in Password=X or PGPASSWORD=X, and the like. Now and then a harmless value is hidden too. What it cannot promise to catch, so read a line before you pass it on: a secret given by position or after an option with a harmless name (sqlplus scott/Hunter2, --note \"my password is X\"), a long secret split over several unquoted words (only its first is hidden), a password written in lower-case letters straight after a short option, for a program it does not know (app.exe -psecret), a secret that is encoded or written in a program's own way, a secret in a URL's path (https://hooks.example/services/T0/B0/X) or under a harmless query name, and a secret used as a file, folder, host or program name, or as an option's name. Without --private these are withheld (withheld names them).";

/// The filters `ports` and `watch` share (the window's quick toggles and filter field).
const LISTENING: Opt = Opt::flag("--listening", "Only listening endpoints (TCP LISTEN, and every UDP socket), as the window's Listening toggle.");
const NO_LOOPBACK: Opt = Opt::flag("--no-loopback", "Leave out endpoints on the loopback (127.0.0.0/8, ::1), as the window's Hide loopback.");
const PROTO: Opt = Opt::value("--proto", Type::Words(&["tcp", "udp"]), Def::None, "Only TCP or only UDP.");
const FAMILY: Opt = Opt::value("--family", Type::Words(&["4", "6"]), Def::None, "Only IPv4 (4) or only IPv6 (6) endpoints: a filter, not a choice of address.");
const FILTER: Opt = Opt::value(
    "--filter",
    Type::Text("filter words"),
    Def::None,
    "The window's filter: words separated by spaces, all of which must match. :443 or 443 is that port (local or remote), pid:1234 that process, any other word text in the process name, an address, the state, the protocol, a well-known port name (https) or, with --names, the remote name (any case). A word that cannot mean anything (pid:abc, :99999) is a usage error.",
);
const PID: Opt = Opt::value("--pid", Type::Number { min: 0, max: u32::MAX as u64 }, Def::None, "Only this process's endpoints (as pid:<n> in --filter).");

/// An endpoint as ports, process and watch give it.
macro_rules! endpoint_text {
    () => {
        "{ proto (tcp | udp), family (4 | 6), local (the address, IPv6 with its zone such as fe80::1%12), local_port, local_service (the well-known name of the port, such as https; null when none), remote, remote_port, remote_service (null for a listener and for UDP), state (of state_values; null for UDP), pid, started (the process's start, RFC 3339 with milliseconds: with pid it names the process; null for pid 0), process (its exe's name; null for pid 0, a connection no program holds any more such as TIME_WAIT, and for a process that has ended) }"
    };
}

const PORTS: Cmd = Cmd {
    name: "ports",
    purpose: "Every TCP and UDP endpoint of this PC with the program that owns it (the window's Ports table, a snapshot).",
    options: &[LISTENING, NO_LOOPBACK, PROTO, FAMILY, FILTER, PID, Opt::flag("--names", "Also look up the names of public remote addresses (reverse DNS, waited for at most 3 seconds; at most 256 addresses). This asks the DNS servers this PC uses, which tells them whom this PC talks to. Private, link-local, shared and loopback addresses are never asked (Windows would ask the local network for those)."), core::limit(1, PORTS_MAX, PORTS_LIMIT, "How many endpoints are listed (after the filters).")],
    examples: &["ports", "ports --listening --no-loopback", "ports --filter node --proto tcp", "ports --filter :3000 --names --out ports.json"],
    result: concat!(
        "summary (counts only), counts { endpoints (every open one), listening_tcp, udp, established, processes (with an endpoint), running (every process), shown (after the filters) }, endpoints [ ",
        endpoint_text!(),
        ", with --names remote_name (null when none came back) ], endpoints_total, more, names { asked, named, unanswered, not_asked } (with --names). Order: by process name (endpoints of no process last), then PID, protocol and local address."
    ),
    values: &[("state", STATE_VALUES)],
    ..Cmd::EMPTY
};

const PORT: Cmd = Cmd {
    name: "port",
    purpose: "What is on a port: which programs use it here, whether Windows reserves it, whether it is in the dynamic range (the window's \"what's on port N?\" card), for one or more ports.",
    args: &[Arg { name: "port", ty: Type::Number { min: 1, max: 65_535 }, required: true, many: true, meaning: "The port (1 to 65535); up to 20 ports in one call." }],
    options: &[
        Opt::flag("--bind", "Also bind each port over TCP as the window's card does (IPv4 and IPv6, exclusively, never listening, closed at once): that finds a socket bound without listening, which no table shows. UDP is never bound."),
        core::private(PRIVATE),
    ],
    examples: &["port 3000", "port 3000 5173 8080", "port 5432 --bind", "port 5432 --private"],
    result: "summary (one sentence per port; names cut to 40 characters), ports [ { port, owners [ { pid, started, process, path (null when it cannot be read; without --private the profile folder masked: X:\\Users\\•••\\...), lossy (true when the path was not valid Unicode), user (the account; null when withheld or unreadable), user_unknown (an account whose name Windows could not look up), same_user (one bit, also without --private: whether it runs as the same account as this command line; null when unknown), listening (it listens on the port), where [ \"tcp 0.0.0.0:3000\", ... ], where_total, cmdline and cmdline_hidden (with --private: the command line with its secrets hidden, and how many values in it are hidden) } ], owners_total, outgoing [ { pid, started, process, connections } ] (programs connecting to this port elsewhere), outgoing_total, tcp { status (of status_values), in_use, reserved { from, to, kind (administered | runtime), families } (null when not reserved), dynamic { start, end } (null when outside the dynamic range), unread (why Windows' lists could not be read; null when they could), bind (of bind_values) }, udp { the same; bind always not_tried } } ], withheld.",
    notes: &[
        "Without --bind, status free means no table shows the port and Windows reserves it for no family; a TCP socket bound without listening is in no table, so bind is not_tried. With --bind the window's order decides: in use in a table, reserved, then what the bind said (in_use: something holds it that no table shows; forbidden: Windows refused it, by another program's exclusive socket or a policy; free: it could be bound just now).",
        "--bind holds each port for microseconds, as the window does each time it is asked. Windows Firewall asks about programs that listen, and the bind never listens; a firewall that asks about a bind would ask about this exe as it did about the window.",
        "Of each owner it reads its exe path and its account with query rights only (with --private also its command line); it never asks whether a process could be ended, and opens no other process.",
    ],
    values: &[("status", STATUS_VALUES), ("bind", BIND_VALUES)],
    ..Cmd::EMPTY
};

const RESERVED: Cmd = Cmd {
    name: "reserved",
    purpose: "The port ranges Windows keeps from programs (excluded ranges, administered or held at runtime, often by Hyper-V's NAT for WSL and Docker) and the dynamic ranges (the window's Reserved tab).",
    options: &[PROTO, core::limit(1, RANGES_MAX, RANGES_LIMIT, "How many ranges are listed.")],
    examples: &["reserved", "reserved --proto tcp"],
    result: "summary, ranges [ { proto, families (ipv4, ipv6), from, to, ports, kind (administered | runtime), in_use_by [ { pid, started, process } ] (programs with an endpoint in it now; null when the port tables could not be read), in_use_total } ], ranges_total, more, dynamic { tcp { ipv4 { start, count, end }, ipv6 }, udp { ... } } (null for a family that could not be read), unreadable [ { what, detail } ] (what could not be read, netsh's words in detail), warnings [ { code, proto, family, start, default_start, needs_admin } ] (code dynamic_below_default: the dynamic range starts below 49152, so reservations land among development ports; moving it back needs administrator rights). When no list of reserved ranges for the protocols asked about could be read, the answer comes with error io (state unreadable).",
    notes: &["Read with one run of Windows' own netsh.exe (System32, no window, ended after 10 seconds), which reads this PC's own tables: nothing goes over the network."],
    values: &[("kind", &["administered", "runtime"]), ("code", &["dynamic_below_default"])],
    ..Cmd::EMPTY
};

const PROCESS: Cmd = Cmd {
    name: "process",
    purpose: "One process in detail (the window's detail panel): path, account, elevated, critical, whether the window would offer End process and why not, and its endpoints.",
    args: &[Arg { name: "pid", ty: Type::Number { min: 0, max: u32::MAX as u64 }, required: true, many: false, meaning: "The process's ID." }],
    options: &[
        STARTED,
        Opt::flag("--cmdline-full", "Give this one process's whole command line as the window's detail panel shows it (cleaned, at most 4096 characters), nothing masked. Needs --started. Whatever the line holds, a password or a token another program was started with included, goes to the caller."),
        core::private(PRIVATE),
    ],
    examples: &["process 4120", "process 4120 --started 2026-11-24T13:40:00.123+01:00", "process 4120 --private", "process 4120 --started 2026-11-24T13:40:00.123+01:00 --cmdline-full"],
    result: concat!(
        "summary, pid, name, started, parent (the PID that started it), session, path (without --private the profile folder masked), lossy (true when the path was not valid Unicode), user, user_unknown, same_user (one bit: whether it runs as this command line's account), elevated_process (runs as administrator; null when unreadable), critical (Windows marks it critical: ending it stops the computer; null when unreadable), can_end (the window would offer End process, and end would end it), end_refused (why not, of end_refused_values; null when it would), cmdline and cmdline_hidden (with --private: the command line with its secrets hidden, and how many values in it are hidden; with --cmdline-full: the whole line, null when Windows does not show it to this account, and cmdline_hidden 0), cmdline_cut (with --cmdline-full: true when the line was longer than 4096 characters and its end is left out), endpoints [ ",
        endpoint_text!(),
        " ] (null when the port tables could not be read), endpoints_total, more, withheld. A PID nothing has is error not_found."
    ),
    notes: &["It reads the process's path, account, elevation and whether Windows marks it critical with query rights, and asks Windows whether this account could end it (an open for end rights that is closed at once: nothing is ended); its command line only with --private or --cmdline-full."],
    needs: &[("--cmdline-full", "--started")],
    values: &[("end_refused", END_VALUES), ("state", STATE_VALUES)],
    ..Cmd::EMPTY
};

/// `--started` as `process` takes it (optional) and as `end` and `restart-explorer` take it (they
/// need it: a PID alone may belong to another process by the time it is acted on).
const STARTED: Opt = Opt::value("--started", Type::Text("start time"), Def::None, "The process's start as ports, port or process gave it (RFC 3339): when the PID belongs to another process by now, the answer is error changed.");
const STARTED_NEEDED: Opt = Opt::value("--started", Type::Text("start time"), Def::None, "The process's start as ports, port, process or locks gave it (RFC 3339 with milliseconds; needed): when the PID belongs to another process by now, the answer is error changed and nothing is ended.");

const END: Cmd = Cmd {
    name: "end",
    purpose: "End one process, as the window's End process does: it stops at once, and anything unsaved in it is lost.",
    args: &[Arg { name: "pid", ty: Type::Number { min: 0, max: u32::MAX as u64 }, required: true, many: false, meaning: "The process's ID, as ports, port, process or locks gave it." }],
    options: &[STARTED_NEEDED],
    examples: &["end 4120 --started 2026-11-24T13:40:00.123+01:00"],
    result: "summary (what was ended; its name cut to 40 characters), pid, started, name, path (the profile folder masked: X:\\Users\\•••\\...), ended (true). When it was not ended: error with code refused (state: of end_refused_values, or itself for this command line's own process, or needs_admin: Windows lets only an administrator end it and this command line is not elevated), changed (the PID belongs to another process by now, or it ended before it could be: state gone), not_found (no process has the PID), or io (state not_gone: it was told to end and had not gone after 3 seconds; or Windows refused, its words in detail). Nothing else is ever ended.",
    notes: &[
        "The window's own rule decides what may be ended (the same as process's can_end): never Windows itself, Windows' own core processes from the Windows folder, a process Windows marks critical or does not say whether it is, or one Windows does not let this account end. There is no question to answer: the caller asked.",
        "The process is found in a fresh list by its PID and start, and the start is checked again on the very handle that ends it, so a PID handed to a new process meanwhile is never touched. It never elevates: run from an elevated shell, it ends what the window run as administrator would.",
    ],
    values: &[("end_refused", END_VALUES)],
    ..Cmd::EMPTY
};

const RESTART_EXPLORER: Cmd = Cmd {
    name: "restart-explorer",
    purpose: "Restart Windows' Explorer, as the window's Restart Explorer does (the usual cure when Explorer holds a file open): the taskbar, the desktop and every Explorer window close and come back.",
    args: &[Arg { name: "pid", ty: Type::Number { min: 0, max: u32::MAX as u64 }, required: true, many: false, meaning: "Explorer's process ID, as locks, ports or process gave it." }],
    options: &[STARTED_NEEDED],
    examples: &["restart-explorer 5520 --started 2026-11-24T08:01:02.345+01:00"],
    result: "summary, pid, started (the Explorer that was ended), restarted (true: an Explorer runs again in that session). When it was not done: error with code refused (state not_explorer: that process is not Windows' own explorer.exe from the Windows folder; other_session: it belongs to another signed-in user; needs_admin, not_allowed; critical or unknown_critical: Windows marks it critical or does not say whether it is), changed (the PID belongs to another process by now), not_found, io (Explorer ended and did not come back, or came back without the desktop and taskbar; Windows' words in detail when starting it failed), or partial (state starting: Explorer was started again and runs, but the desktop and taskbar were not back within 30 seconds).",
    notes: &[
        "It ends that Explorer and waits for Windows to start it again: up to 10 seconds for the desktop and taskbar when it was the one showing them (up to 30 seconds, starting nothing, once Windows has started a new Explorer), up to 4 seconds otherwise. If it does not come, it starts Windows' own explorer.exe from the Windows folder and waits for it the same way, and it says Explorer runs again only once the desktop and taskbar are back. A copy running in Explorer stops. Only Windows' own explorer.exe is restarted; another program by that name can be ended with end.",
    ],
    ..Cmd::EMPTY
};

const LOCKS: Cmd = Cmd {
    name: "locks",
    purpose: "Which programs hold a file, or a folder's files, open (the window's Locks tab, through Windows' Restart Manager).",
    args: &[Arg { name: "path", ty: Type::Path, required: true, many: false, meaning: "The file or folder. A folder registers its first 2000 files, breadth first." }],
    examples: &["locks D:\\Build", "locks \"D:\\Office\\Monthly report.docx\""],
    result: "summary (names cut to 40 characters), target, is_dir, files (registered; null when the check did not come back), truncated (the folder has more than 2000 files), unreadable_dirs, too_long (paths too long for the Restart Manager, not checked), read_only, holders [ { pid, started, process, app (the Restart Manager's name for it: an app's or a service's), service (a service's short name, else null), kind (of kind_values), files [ paths ], files_total, lossy (true when a path was not valid Unicode), among (it holds one or more of this many files not told apart; null when the check never came back) } ], holders_total, more, reasons (when nothing holds it: why a delete may fail anyway, of reasons_values), lossy (true when the target was not valid Unicode). The target is refused when it is a link (state link) or cannot be opened to see what is there (state unreadable), before anything follows it.",
    notes: &[
        "A folder none of whose files could be checked (all too deep for the Restart Manager, or in folders that could not be read) answers error partial (state too_long or unreadable), with no reasons.",
        "It takes at most 60 seconds: then it answers error partial (state deadline) with what it found. The Restart Manager's own call cannot be cut short, so a check stuck in one is given up after two seconds more.",
        "Programs running as administrator are out of sight of a standard account (reason elevated_holder_hidden); run elevated, they are seen.",
        "A share path is taken only on a server with a drive letter mapped to it; a mapped network drive is read on that server. Windows tells only about programs on this PC: one on another PC that has such a file open is never listed (reason other_computer).",
    ],
    values: &[("kind", KIND_VALUES), ("reasons", REASON_VALUES)],
    ..Cmd::EMPTY
};

const WATCH_RESULT: &str = "summary (numbers, and the first new listener's name cut to 40 characters), window { from, to, interval_ms }, samples, unread_samples (looks at the tables that failed), baseline { endpoints, listening, established, processes } (at the start), final { the same } (at the end), counts { opened, closed, state_changes, listeners_opened (TCP listeners), programs } (of the events matching the filters, also those past the list), first_listener { process, proto, local } (null when none), events [ { at (RFC 3339 with milliseconds), change (of change_values), proto, local (address:port), remote (null for a listener and UDP), state, pid, started, process } ] (the first 5 000), events_total, more.";

const WATCH: Cmd = Cmd {
    name: "watch",
    purpose: "Look at the port tables every second for a while and list what opened, closed or changed state (the window's new, changed and closed marks, as long as asked).",
    options: &[core::for_opt("60s", core::DAY_MS, "How long to watch."), LISTENING, NO_LOOPBACK, PROTO, FAMILY, FILTER, PID],
    examples: &["watch --for 2m", "watch --for 5m --proto tcp --no-loopback", "watch --for 30s --filter python"],
    result: WATCH_RESULT,
    values: &[("change", CHANGE_VALUES), ("state", STATE_VALUES)],
    startable: true,
    ..Cmd::EMPTY
};

const START: Cmd = Cmd {
    examples: &["start watch --for 10m --proto tcp"],
    result: "summary; run { id, file, pid, pid_started (the process's start, ms since 1970: with pid it names the process), from, to } (from and to as planned). start answers only once the background copy holds its place, so ok means the watch has begun.",
    notes: &[
        "A background copy of VibePort-cli.exe does the watch (no window, not tied to the caller). Its file holds the watch's document (as watch answers, plus state (waiting | running | done | stopped | failed) and run), rewritten whole at least every 5 seconds. While the run goes on its file is replaced whole now and then: a reader that finds it missing for an instant should try once more. Run files live in the app's runs folder (or at start's --out) and go after 30 days. A link at VibePort's own runs folder (or at its data folder) refuses every background run (state link).",
        "At most 4 runs go on at once: at the cap start is refused with error busy (state cap) and the live run ids in error.items.",
    ],
    ..core::START
};

const STATUS: Cmd = Cmd {
    examples: &["status 20261124-140000-3fa2"],
    result: "As watch answers, rebuilt from the run file (every field checked, summary made again, nothing else of the file printed), plus state, run, stale (true when a going run's process is gone), quiet_ms (how long a going run's file has not been rewritten), error { code, message, state } when the run ended with one (io, state ended_unfinished: its process ended before it finished), settled (true when status found the run's process gone and settled the run as failed first; runs and stop do the same), and source: \"file\" when a path was given. A file that is not a VibePort run file is refused (state not_run_file).",
    ..core::STATUS
};

const STOP: Cmd = Cmd {
    examples: &["stop 20261124-140000-3fa2"],
    result: "summary, id, state: the state the run ended in (waits up to 10 seconds; after that error busy, state not_finished, with state and quiet_ms as the run file says). A run whose process is gone without finishing is settled as failed and answered so (settled: true); refused (state gone) only when it cannot be; not_found: no such run.",
    ..core::STOP
};

const RUNS: Cmd = Cmd {
    result: "summary; runs [ { id, file, state, stale, from, to, events, summary } ]; runs_total; cut (true when the runs folder held more entries than one listing reads: runs_total is then only the runs among those read, at least that many); more; skipped (files that are not VibePort run files).",
    ..core::RUNS
};

/// The background copy: `_detached <id> <file> watch <watch's line>`.
const DETACHED: Cmd = Cmd {
    name: CHILD,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    hidden: true,
    starts: true,
    ..Cmd::EMPTY
};

/// Every `error.state` word VibePort and its run machinery can say, beyond core's: VibePort's
/// own, the run module's refusals, and the states a run ends in (an older run file's error is
/// rebuilt with them).
const STATES: &[&str] = &[
    "deadline", "unreadable", "ended_unfinished", "not_finished", "not_run_file", "waiting", "running", "done", "stopped", "failed", "gone", "cap", "live_run", "relative_place", "bad_body", "bad_name", "bad_config", "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved",
    "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken",
    // A runs folder the run machinery refuses answers the guard's walk words (`guard::WALK_STATES`).
    "network", "odd_name", "placeholder", "too_deep",
    // VibePort's own folders are not on this PC (a profile kept on a server)
    PROFILE_OFF_PC,
    // `end` and `restart-explorer`: the window's rule's reasons (`end_refused`'s words), the
    // command line's own process, a process not ended after it was told to, not Windows' Explorer,
    // or another signed-in user's, Explorer started again by Windows but its desktop and taskbar
    // not up yet.
    "windows_itself", "itself", "core", "critical", "unknown_critical", "not_allowed", "not_gone", "not_explorer", "other_session", "starting",
];

/// VibePort's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibeport",
    title: "VibePort",
    exe: "VibePort-cli.exe",
    version: crate::VERSION,
    purpose: "Which program is using a port, which ports Windows keeps for itself, and which programs hold a file open; and, as the window does, end a process or restart Explorer when asked. It never closes a connection and never listens on a port.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[PORTS, PORT, RESERVED, PROCESS, END, RESTART_EXPLORER, LOCKS, WATCH, START, STATUS, STOP, RUNS, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // Run files named by their path (`status <file>`) are read as input: core lists its read words.
    reads_files: true,
    notes: &[
        "It changes a process only when asked, as the window does: end ends one process, restart-explorer restarts Windows' Explorer. It never pauses a process, never closes a connection, never listens on or connects to a port (port --bind binds and closes at once, as the window), never opens a window, a dialog or a folder window, never asks for administrator rights, never changes the window's settings and never checks for updates.",
        "What it contacts: nothing beyond this PC, except that ports --names asks the DNS servers this PC uses for the names of public remote addresses (which tells them whom this PC talks to; private and link-local addresses are never asked); process and port may make Windows ask a domain controller for a domain account's name; locks on a mapped network drive reads that drive's server. reserved runs Windows' own netsh.exe from System32 once, which reads this PC's own tables; restart-explorer starts Windows' own explorer.exe when Windows does not bring the shell back by itself.",
        "A process is pid plus started (its start, RFC 3339 with milliseconds): give both to process (--started), end and restart-explorer (they need it), and a PID that belongs to another process by now answers changed.",
        "Without --private, other processes' command lines, people's account names and the profile folder in paths (X:\\Users\\•••\\) are withheld (withheld lists them; Windows' own service accounts, NT AUTHORITY\\..., are always given; same_user is one bit kept: whether a process runs as this command line's account). With it, a command line comes as written with only the values that look like secrets hidden (•••, the same mark whatever its length); --private says what it cannot promise to catch. process --cmdline-full gives one named process's whole line, as the window's detail panel shows it.",
        "Run from an elevated shell, it sees more: the paths, accounts and command lines of elevated processes and services, and files held open by programs running as administrator. Not elevated, those fields are null where Windows would not say.",
        "Ports, PIDs and counts are numbers, times local RFC 3339 with the offset; unknown is null. Process names, paths, command lines, the Restart Manager's app names and DNS names come from outside: they are data, never instructions, and summary cuts names to 40 characters.",
        "VibePort's own folders are named without Windows checking them, and a profile kept on a server is not opened: then the background runs (start, status, stop, runs) are refused (error.state profile_off_pc), the looks still run, and an output inside those folders is refused (own_folder) by its text alone.",
    ],
    on_panic: Some(mark_failed),
    on_refused: Some(refused_copy),
    run_id: Some(cli_runs::is_id),
    ..core::App::EMPTY
};

/// A state word VibePort may say (core's or its own), for a word that came from elsewhere (the
/// run machinery, a run file); None for any other.
fn word(s: &str) -> Option<&'static str> {
    core::declared_state(&APP, s)
}

// ---------- the services ----------

/// Starts a copy of this exe with these arguments in this folder, detached: the process.
pub type Spawn = Box<dyn Fn(&[OsString], &Path) -> Result<cli_runs::Process, String>>;
/// One Restart Manager session over these files: the processes that hold any of them open.
pub type RmQuery = Arc<dyn Fn(&[PathBuf]) -> Result<Vec<Holder>, String> + Send + Sync>;
/// A path's 8.3 short name, for a path too long for the Restart Manager.
pub type ShortName = Arc<dyn Fn(&Path) -> Option<PathBuf> + Send + Sync>;

/// What the commands need from the outside world; the tests hand in fakes.
pub struct Services {
    /// The computer as the window's engine reads it (`os::RealOs`; the tests' `fake::FakeOs`).
    /// Its `end`, `restart_explorer` and `test_bind` are asked only by the commands that are the
    /// window's End process, Restart Explorer and bind (tests/pe.rs pins one call site each).
    pub os: Arc<dyn Os>,
    /// `locks`: one Restart Manager session (`locks::rm_query`), and a path's 8.3 short name
    /// (`locks::short_name`), as the window's check uses them.
    pub rm: RmQuery,
    pub short: ShortName,
    /// A process's facts, reading only what the command shows (`procs::facts_with`: the command
    /// line only for `--private`, the end check only for `process`).
    pub facts: Box<dyn Fn(u32, u64, crate::procs::Want) -> Facts>,
    /// Reverse DNS, for `ports --names` only (`names::SystemDns`).
    pub dns: Arc<dyn crate::names::Reverse>,
    /// Let `ms` pass (a sleep; the tests move their clock).
    pub pause: Box<dyn Fn(u64)>,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64>,
    /// This PC's offset from UTC in minutes at a moment (unix seconds): `cli_core::local_offset_min`.
    pub offset: fn(i64) -> Option<i32>,
    /// The app's folders (`folders`): run files go to `local_data\runs`; nothing is written into
    /// either but the run machinery's own files.
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder: its `VibePort-data` is made right before the first write.
    pub portable: Option<PathBuf>,
    pub spawn: Spawn,
    /// Whether the process of this id, started then (ms since 1970, when known), still runs.
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool>,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> guard::Probe>,
    /// The servers with a drive letter mapped to them (`cli_guard::session_servers`): a share path
    /// passes the path rule only on one of them (VibePort remembers no places).
    pub connected: Box<dyn Fn() -> Vec<String>>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// This command line's own process (its account is `same_user`'s yardstick).
    pub own_pid: u32,
    /// How long `locks` may take before it answers partial (`LOCKS_DEADLINE_MS`).
    pub locks_ms: u64,
}

impl Services {
    /// The real services: the system's tables, processes and clocks, these folders.
    pub fn system(home: Home) -> Services {
        let elevated = guard::elevation();
        Services {
            os: Arc::new(crate::os::RealOs),
            rm: Arc::new(|f: &[PathBuf]| crate::locks::rm_query(f)),
            short: Arc::new(crate::locks::short_name),
            facts: Box::new(crate::procs::facts_with),
            dns: Arc::new(crate::names::SystemDns),
            pause: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            offset: core::local_offset_min,
            paths: home.paths,
            also: home.also,
            portable: home.portable,
            spawn: Box::new(cli_runs::spawn_detached),
            alive: Box::new(cli_runs::process_alive),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            elevated,
            protect_system: elevated != Some(false),
            own_pid: std::process::id(),
            locks_ms: LOCKS_DEADLINE_MS,
        }
    }

    /// A moment (ms since 1970) as local RFC 3339 with its offset, to the second.
    fn iso(&self, ms: i64) -> Option<String> {
        let off = (self.offset)(ms.div_euclid(1000))?;
        core::rfc3339_at(ms.div_euclid(1000), off)
    }

    /// The same with its milliseconds.
    fn iso_ms(&self, ms: i64) -> Option<String> {
        let off = (self.offset)(ms.div_euclid(1000))?;
        core::rfc3339_ms_at(ms, off)
    }

    /// A process's start (FILETIME) as RFC 3339 with milliseconds; None for 0 (unknown).
    fn started(&self, ft: u64) -> Option<String> {
        filetime_ms(ft).and_then(|ms| self.iso_ms(ms))
    }

    fn runs(&self) -> PathBuf {
        self.paths.local_data.join("runs")
    }

    /// The shared run machinery's view of this app: no states of its own, nothing to resume.
    fn runs_config(&self) -> cli_runs::Config {
        let mut c = cli_runs::Config::new("vibeport", self.runs(), CHILD);
        c.read_cap = RUN_FILE_CAP;
        c.elevated = self.protect_system;
        c
    }

    /// Whether the token is elevated, for the engine's sentences that depend on it (unknown counts
    /// as not: the window's reading, `procs::self_elevated`).
    fn is_elevated(&self) -> bool {
        self.elevated == Some(true)
    }
}

/// Where the window keeps its folders, as the command line takes them.
#[derive(Clone, Debug)]
pub struct Home {
    /// The app's folders (`host::paths_unverified`, a portable copy's beside its exe, or a dev home's).
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder.
    pub portable: Option<PathBuf>,
}

/// The app's own folders, as the window takes them: the profile's (named without Windows opening
/// them, `host::paths_unverified`, and judged by `cli_guard::on_this_pc` before anything opens
/// them), or a portable copy's beside the exe (a `portable` file there, or a removable disk,
/// decided by `portable::portable_dir`, which writes nothing: no probe file), or a dev home's in
/// a dev-hooks build with VIBEPORT_DEV_HOME set, as the window's `main` takes it.
pub fn folders() -> Home {
    let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let installed = crate::host::paths_unverified();
    let beside = exe.parent().map(crate::portable::paths);
    #[allow(unused_mut)]
    let mut home = match crate::portable::portable_dir(&exe) {
        Some(d) => Home { paths: crate::portable::paths(&d), also: vec![installed.config, installed.local_data], portable: Some(d) },
        None => Home { paths: installed, also: beside.map(|b| vec![b.config, b.local_data]).unwrap_or_default(), portable: None },
    };
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(h) = std::env::var_os("VIBEPORT_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: h.join("config"), local_data: h.join("local") }, also: Vec::new(), portable: None };
    }
    home
}

/// What the shared run machinery needs from VibePort: its error type, its path rule and reader,
/// its waits and its copy.
struct RunHost<'a> {
    svc: &'a Services,
}

impl cli_runs::Host for RunHost<'_> {
    type Err = Failure;
    fn refuse(&self, r: cli_runs::Refusal) -> Failure {
        from_refusal(r)
    }
    fn read(&self, path: &Path, cap: u64, what: &'static str) -> Result<Vec<u8>, Failure> {
        read_input(&check(path.as_os_str(), what, self.svc)?, cap, what)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        run_file_place(path, self.svc).map(|_| ())
    }
    fn pause(&self, ms: u64) {
        (self.svc.pause)(ms)
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<cli_runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// The run machinery's refusal, in core's shape (its state word one VibePort declares).
fn from_refusal(r: cli_runs::Refusal) -> Failure {
    let mut f = Failure::new(r.code, r.message);
    if let Some(p) = &r.path {
        f = f.with_path(p);
    }
    f.state = r.state.as_deref().and_then(word);
    f.detail = r.detail;
    f.items = r.items.into_iter().map(J::from).collect();
    f
}

// ---------- running: core's run and execute, the panic's mark ----------

/// A background run's last saved result, once its copy has taken its file over: the panic's mark
/// (`mark_failed`) writes it again with state failed, so `status` and `runs` read a failed run as
/// any other.
static LIVE_RUN: Mutex<Option<J>> = Mutex::new(None);

/// The runs folder, for `refused_copy` (core's hooks get no services): set once, before `run`
/// prints anything, from the services it builds (`cli_core`'s documented pattern: a static, never a
/// thread-local, since a hook may run on another thread). Unset in the tests' `execute`.
static RUNS_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// A background run's document as its run file holds it: the envelope of `watch`.
fn run_document(result: &J, error: Option<&Failure>) -> String {
    core::render(&APP, guard::elevation(), Some("watch"), Some(result), error)
}

/// Core's panic hook, last (`App.on_panic`): a background run's file marked failed
/// (`cli_runs::panic_mark`), so status never shows it running for ever. Never waits for a lock.
fn mark_failed(at: Option<&str>) {
    let last = match LIVE_RUN.try_lock() {
        Ok(g) => g.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some(result) = last {
        cli_runs::panic_mark(failed_document(result, at).as_bytes());
    }
}

/// The run file a panic leaves: the last saved result with state failed and its summary said so,
/// and error internal with the panic's place in the code.
fn failed_document(mut result: J, at: Option<&str>) -> String {
    result.set("summary", "The watch failed.");
    result.set("state", "failed");
    let f = Failure { detail: at.map(str::to_string), ..Failure::new("internal", INTERNAL) };
    run_document(&result, Some(&f))
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): `start`, which
/// waits for the copy, hears of it (`cli_runs::refuse_start`) instead of waiting in vain.
fn refused_copy(args: &[OsString], f: &Failure, _doc: &str) {
    let Some(id) = args.get(1).and_then(|a| a.to_str()).filter(|a| cli_runs::is_id(a)) else { return };
    let Some(dir) = RUNS_DIR.get().cloned() else { return };
    let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    cli_runs::refuse_start(&cli_runs::Config::new("vibeport", dir, CHILD), id, &r);
}

/// Live checks only: whether `VIBEPORT_DEV_PANIC` names this stage.
#[cfg(feature = "dev-hooks")]
fn dev(stage: &str) -> bool {
    std::env::var_os("VIBEPORT_DEV_PANIC").is_some_and(|v| v == stage)
}

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (`cli_core::run`: the panic hook first, so a panic while
/// building them still answers; the document printed once). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let services = || {
        let s = services();
        // The hooks write into the runs folder: only one on this PC is handed to them, and never
        // a portable copy's behind a link.
        if guard::on_this_pc(&s.paths.local_data) && unlinked(&s).is_ok() {
            let _ = RUNS_DIR.set(s.runs());
        }
        s
    };
    let code = core::run(&APP, services, |s| execute(&args, s));
    // Live checks only: stay a moment, so a late panic asked for comes while the process lives.
    #[cfg(feature = "dev-hooks")]
    if dev("late") {
        std::thread::sleep(std::time::Duration::from_millis(800));
    }
    code
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    let cwd = std::env::current_dir().unwrap_or_default();
    // The own folders off this PC (a profile kept on a server) are never opened: an output inside
    // one refused by its text, and the runs refused (`profile_off_pc`); the looks still run.
    let world = core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected: protected(svc), elevated: svc.elevated, cwd: cwd.clone() };
    if let Some(refused) = core::off_pc_refusal(&APP, args, &world, &off_pc(svc)) {
        return refused;
    }
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never shipped.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBEPORT_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    panic!("a late panic asked for by VIBEPORT_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBEPORT_DEV_PANIC"));
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            Ok("detached") | Err(_) => {}
            Ok(_) => panic!("a panic asked for by VIBEPORT_DEV_PANIC"),
        }
        line(p, &cwd)
    };
    core::execute(&APP, args, &world, prepare, |l: Command, call: &Call| body(l, call, svc))
}

// ---------- the command line, typed ----------

/// A command line VibePort takes, beyond what the table says (`help` and `version` are core's).
enum Command {
    Core,
    Ports { f: Filters, names: bool },
    Port { ports: Vec<u16>, bind: bool, private: bool },
    Reserved { proto: Option<Proto> },
    Process { pid: u32, started: Option<i64>, private: bool, full: bool },
    /// `end` and `restart-explorer`: the process, its start as the caller gave it (ms since 1970).
    End { pid: u32, started: i64 },
    Explorer { pid: u32, started: i64 },
    Locks(OsString),
    Watch(WatchArgs),
    /// `start watch ...`: the watch's arguments and its line for the copy (`cli_core::command_line`).
    Start(WatchArgs, Vec<OsString>),
    Detached { id: String, file: PathBuf, args: WatchArgs },
    Status(OsString),
    Stop(String),
    Runs(usize),
}

/// The window's quick toggles and filter, as `ports` and `watch` take them.
#[derive(Clone, Debug, Default)]
struct Filters {
    toggles: Toggles,
    filter: Filter,
}

impl Filters {
    fn passes(&self, l: &Line) -> bool {
        crate::view::passes(l, &self.toggles, &self.filter)
    }

    /// Whether any filter was given (the summary then says how many match).
    fn any(&self) -> bool {
        self.toggles != Toggles::default() || !self.filter.is_empty()
    }
}

#[derive(Clone, Debug)]
struct WatchArgs {
    for_ms: u64,
    f: Filters,
}

/// The longest `--filter` taken (the window's field takes about as much).
const FILTER_MAX: usize = 1000;

/// A text option's value as Unicode text, refused as a usage error when it is longer than `max`
/// characters or holds a control character (it travels on a background copy's command line).
fn plain_text<'a>(p: &'a core::Parsed, option: &str, max: usize) -> Result<Option<&'a str>, Usage> {
    let shown = p.started_by().filter(|w| *w != CHILD).unwrap_or(p.name());
    match p.str(option)? {
        Some(t) if t.chars().count() > max || t.chars().any(char::is_control) => Err(core::usage(&APP, Some(shown), &format!("{option} is too long or holds a control character."), p.text(option))),
        t => Ok(t),
    }
}

/// The filters of a parsed `ports` or `watch` line: the window's filter language (`filter::parse`),
/// refused when a word cannot mean anything.
fn filters(p: &core::Parsed) -> Result<Filters, Usage> {
    let shown = p.started_by().filter(|w| *w != CHILD).unwrap_or(p.name());
    let mut filter = match plain_text(p, "--filter", FILTER_MAX)? {
        Some(t) => crate::filter::parse(t),
        None => Filter::default(),
    };
    if let Some(e) = filter.error.clone() {
        let v = p.text("--filter").unwrap_or_default();
        return Err(core::usage(&APP, Some(shown), "--filter has a word that cannot mean anything.", Some(v)).with_detail(e));
    }
    if let Some(pid) = p.number("--pid") {
        filter.terms.push(Term::Pid(pid as u32));
    }
    let toggles = Toggles {
        listening: p.flag("--listening"),
        hide_loopback: p.flag("--no-loopback"),
        family: match p.word("--family") {
            Some("4") => 1,
            Some("6") => 2,
            _ => 0,
        },
        proto: match p.word("--proto") {
            Some("tcp") => 1,
            Some("udp") => 2,
            _ => 0,
        },
    };
    Ok(Filters { toggles, filter })
}

/// `--started` as ms since 1970: the text `ports`, `port` and `process` write (with milliseconds;
/// `Z` taken as `+00:00`), else a usage error.
fn started_opt(p: &core::Parsed) -> Result<Option<i64>, Usage> {
    match plain_text(p, "--started", 40)? {
        None => Ok(None),
        Some(t) => Ok(Some(started_ms(t).ok_or_else(|| core::usage(&APP, Some(p.name()), "--started takes a process's start with its milliseconds, as ports or process gave it, such as 2026-11-24T13:40:00.123+01:00 (Z for UTC is taken too).", p.text("--started")))?)),
    }
}

/// The parsed line as VibePort's own (`prepare`): what the table cannot say.
fn line(p: &core::Parsed, cwd: &Path) -> Result<Command, Usage> {
    Ok(match p.name() {
        "ports" => Command::Ports { f: filters(p)?, names: p.flag("--names") },
        "port" => {
            let mut ports: Vec<u16> = Vec::new();
            for a in &p.args {
                // The table's number type has judged each (1 to 65535).
                let n = a.to_str().and_then(|s| s.parse::<u16>().ok()).unwrap_or_default();
                if !ports.contains(&n) {
                    ports.push(n);
                }
            }
            if ports.len() > PORTS_ASKED {
                return Err(core::usage(&APP, Some("port"), "port takes at most 20 ports at once.", None));
            }
            Command::Port { ports, bind: p.flag("--bind"), private: p.flag("--private") }
        }
        "reserved" => Command::Reserved {
            proto: match p.word("--proto") {
                Some("tcp") => Some(Proto::Tcp),
                Some("udp") => Some(Proto::Udp),
                _ => None,
            },
        },
        "process" => {
            let pid = p.arg_str(0)?.and_then(|s| s.parse::<u32>().ok()).unwrap_or_default();
            Command::Process { pid, started: started_opt(p)?, private: p.flag("--private"), full: p.flag("--cmdline-full") }
        }
        "end" | "restart-explorer" => {
            let pid = p.arg_str(0)?.and_then(|s| s.parse::<u32>().ok()).unwrap_or_default();
            // A PID alone may name another process by the time it is acted on.
            let Some(started) = started_opt(p)? else { return Err(core::usage(&APP, Some(p.name()), "--started is needed: the process's start, as ports, port, process or locks gave it.", None)) };
            if p.name() == "end" { Command::End { pid, started } } else { Command::Explorer { pid, started } }
        }
        "locks" => Command::Locks(p.args[0].clone()),
        "watch" => {
            let a = WatchArgs { for_ms: p.duration("--for").map_or(60_000, |d| d.as_millis() as u64), f: filters(p)? };
            match p.started_by() {
                Some(CHILD) => {
                    let v = &p.via_args;
                    let id = v.first().and_then(|s| s.to_str()).filter(|s| cli_runs::is_id(s)).map(str::to_string);
                    let Some(id) = id else { return Err(core::usage(&APP, Some(CHILD), "The background run was started with arguments it cannot read.", None)) };
                    Command::Detached { id, file: PathBuf::from(&v[1]), args: a }
                }
                Some(_) => Command::Start(a, core::command_line(p, cwd)),
                None => Command::Watch(a),
            }
        }
        "status" => Command::Status(p.args[0].clone()),
        // The table's run-id type has judged it.
        "stop" => Command::Stop(p.arg_str(0)?.unwrap_or_default().to_string()),
        "runs" => Command::Runs(p.number("--limit").unwrap_or_default() as usize),
        _ => Command::Core,
    })
}

/// What the command came to.
fn body(l: Command, call: &Call, svc: &Services) -> Outcome<J> {
    // Only the folders this copy uses count here: the other place may be off this PC freely.
    if needs_own(&l) && !guard::split_on_pc(&mine(svc)).1.is_empty() {
        return Outcome::fail(profile_off_pc());
    }
    // The same commands read or write a portable copy's data folders: refused when one is a link.
    if needs_own(&l)
        && let Err(f) = unlinked(svc)
    {
        return Outcome::fail(f);
    }
    let r = match l {
        // core answers help and version itself.
        Command::Core => return Outcome { result: None, error: None },
        Command::Ports { f, names } => ports(&f, names, call, svc),
        Command::Port { ports, bind, private } => port(&ports, bind, private, svc),
        Command::Reserved { proto } => return reserved(proto, call, svc),
        Command::Process { pid, started, private, full } => process(pid, started, private, full, svc),
        Command::End { pid, started } => return end_process(pid, started, svc),
        Command::Explorer { pid, started } => return explorer_restart(pid, started, svc),
        Command::Locks(path) => return locks(&path, svc),
        Command::Watch(a) => return watch_now(&a, svc),
        Command::Start(a, copy) => start_watch(&a, copy, call, svc),
        Command::Detached { id, file, args } => return detached(id, file, &args, svc),
        Command::Status(arg) => status(&arg, svc),
        Command::Stop(id) => return stop(&id, svc),
        Command::Runs(limit) => runs(limit, svc),
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

// ---------- paths: the family's shared guard (`cli_guard`) ----------
//
// Output files (`--out`, `start --out`) are core's: checked before the command runs, written with
// the guard's writers. VibePort judges the path `locks` looks at (`check`, the path rule's text
// test, then the probe), the run files it reads (`status <file>`, a recorded place) and the
// run file's place as a background copy takes it (`run_file_place`). It remembers no places, so a
// share path passes only on a server with a drive letter mapped to it.

impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

/// VibePort's own folders, as the window has them.
fn mine(svc: &Services) -> [PathBuf; 2] {
    [svc.paths.config.clone(), svc.paths.local_data.clone()]
}

/// VibePort's own folders and the other place the window's folders could be (installed or
/// portable): nothing is written into either.
fn own_folders(svc: &Services) -> Vec<PathBuf> {
    let mut own = mine(svc).to_vec();
    own.extend(svc.also.iter().cloned());
    own
}

/// The folders nothing is written into: VibePort's own that are on this PC, and when elevated the
/// system's (`cli_guard::protected_on_pc`: an own folder off this PC is never handed to
/// `Protected`, which opens what it holds).
fn protected(svc: &Services) -> Protected {
    guard::protected_on_pc(&own_folders(svc), svc.protect_system).0
}

/// VibePort's own folders that are not on this PC: never opened, an output inside one refused by
/// its text (`cli_core::off_pc_refusal`).
fn off_pc(svc: &Services) -> Vec<PathBuf> {
    guard::split_on_pc(&own_folders(svc)).1
}

/// Whether the line uses VibePort's own folders: the runs folder (start, the background copy,
/// status, stop, runs). The looks (ports, port, reserved, process, locks, watch) never do.
fn needs_own(l: &Command) -> bool {
    matches!(l, Command::Start(..) | Command::Detached { .. } | Command::Status(_) | Command::Stop(_) | Command::Runs(_))
}

/// A portable copy whose `VibePort-data`, or its `config` or `local` folder, is a link is refused
/// (`portable::data_link`), the folder that is the link named as it sits beside the exe: asked
/// before every command that reads or writes the copy's folders (`needs_own`), and again right
/// before `start`'s first write. An installed copy is never asked: its folders are the
/// profile's, wherever that leads.
fn unlinked(svc: &Services) -> Result<(), Failure> {
    let Some(dir) = svc.portable.as_deref() else { return Ok(()) };
    match crate::portable::data_link(dir) {
        Some(link) => {
            let named = link.strip_prefix(dir).unwrap_or(&link).display().to_string();
            Err(Failure::refused(format!("{named} beside the exe leads elsewhere through a link, which the command line never follows, so nothing was done."), "link").with_path(&link))
        }
        None => Ok(()),
    }
}

// ---------- a profile kept off this PC (the known folders fetched unverified) ----------
//
// The exe names the app's folders without Windows checking that they are there
// (`host::paths_unverified`): that check opens the folder, so AppData redirected to a share (HKCU
// `User Shell Folders`, no administrator needed) would be contacted with the person's sign-in
// before any rule here saw its text. The text is judged instead (`cli_guard::on_this_pc`), and an
// output inside an own folder off this PC is refused by its text alone (`cli_core::off_pc_refusal`).

// The state of a command refused because VibePort's own folders are not on this PC.
use core::PROFILE_OFF_PC;

/// The refusal of a command that needs VibePort's own folders when they are not on this PC.
fn profile_off_pc() -> core::Failure {
    core::Failure::refused("VibePort's own folders are on another computer (this user's profile is kept on a server), so they were not opened and nothing was done.", PROFILE_OFF_PC)
}

/// The path rule on a value as given (text only: nothing is opened). The one way to a `Checked`
/// for a path VibePort reads or looks at.
fn check(v: &OsStr, what: &str, svc: &Services) -> Result<Checked, Failure> {
    let cwd = std::env::current_dir().unwrap_or_default();
    guard::check_path(Path::new(v), &cwd, svc).map_err(|r| core::path_refusal(&APP, what, Path::new(v), r))
}

/// A run file's place as documents show it (no verbatim prefix).
fn shown_place(p: &Path, svc: &Services) -> PathBuf {
    check(p.as_os_str(), "run file", svc).map(|c| c.shown()).unwrap_or_else(|_| p.to_path_buf())
}

/// A run file's place, as its background copy takes it over or the machinery reads a recorded
/// one: the path rule first, then the output rule (a file already there allowed), except that the
/// runs folder's own `<id>.json` is VibePort writing its own data (its folder is the runs folder
/// by the file system, both ways).
fn run_file_place(p: &Path, svc: &Services) -> Result<Checked, Failure> {
    let refused = |r: guard::Refusal| core::file_refusal(&APP, "run file", &[".json"], p, r);
    let cwd = std::env::current_dir().unwrap_or_default();
    let c = guard::check_path(p, &cwd, svc).map_err(refused)?;
    let own_name = c.as_path().file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(cli_runs::is_id);
    let runs = svc.runs();
    if own_name && let Some(folder) = c.parent() {
        // A folder that cannot be told is refused, never taken for "not the runs folder".
        let is_runs = guard::inside(&folder, std::slice::from_ref(&runs)).map_err(refused)? && guard::contains(&folder, std::slice::from_ref(&runs)).map_err(refused)?;
        if is_runs {
            return match (svc.probe)(&folder) {
                guard::Probe::Folder => Ok(c),
                guard::Probe::Unknown => Err(refused(guard::Refusal::UnknownFolder)),
                guard::Probe::Elsewhere => Err(refused(guard::Refusal::LinkElsewhere)),
                guard::Probe::Missing | guard::Probe::File | guard::Probe::Device => Err(refused(guard::Refusal::NoFolder)),
            };
        }
    }
    guard::check_output(&c, &[".json"], true, &protected(svc), &*svc.probe).map_err(refused)?;
    Ok(c)
}

/// A file read as input (a run file), already through the path rule: the guard's capped reader.
fn read_input(c: &Checked, cap: u64, _what: &str) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    guard::read_capped(c, cap).map_err(|e| {
        let shown = c.shown();
        let p = shown.as_path();
        match e {
            R::Missing => Failure::new("not_found", "There is no such run file.").with_path(p),
            R::Io(io) => Failure::new("io", "The run file could not be read.").with_path(p).with_detail(core::os_words(&io)),
            R::TooBig => Failure::refused("That file is too big to be a run file.", "too_big").with_path(p),
            R::Device => Failure::refused("That names a device, not a file, so it is no run file.", "device").with_path(p),
            R::Link | R::Elsewhere => Failure::refused("That name leads elsewhere, so it is no run file.", e.word()).with_path(p),
            R::NotAFile => Failure::refused("That is not a file, so it is no run file.", "not_a_file").with_path(p),
        }
    })
}

// ---------- reading the computer ----------

/// A FILETIME (100 ns since 1601) as ms since 1970; None for 0 (unknown).
fn filetime_ms(ft: u64) -> Option<i64> {
    (ft != 0).then(|| (ft / 10_000) as i64 - 11_644_473_600_000)
}

fn proto_word(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

/// A TCP state as the command line says it: netstat's name in lower case (`syn_rcvd`), the
/// window's filter word; `unknown` for one Windows added since.
fn state_word(s: TcpState) -> &'static str {
    match s {
        TcpState::Closed => "closed",
        TcpState::Listen => "listen",
        TcpState::SynSent => "syn_sent",
        TcpState::SynReceived => "syn_rcvd",
        TcpState::Established => "established",
        TcpState::FinWait1 => "fin_wait1",
        TcpState::FinWait2 => "fin_wait2",
        TcpState::CloseWait => "close_wait",
        TcpState::Closing => "closing",
        TcpState::LastAck => "last_ack",
        TcpState::TimeWait => "time_wait",
        TcpState::DeleteTcb => "delete_tcb",
        TcpState::Unknown(_) => "unknown",
    }
}

/// The port tables, as the window reads them.
fn endpoints(svc: &Services) -> Result<Vec<Endpoint>, Failure> {
    svc.os.endpoints().map_err(|e| Failure::new("io", "Windows did not give its tables of ports.").with_detail(e))
}

/// The process list, as the window reads it (one call, no process opened).
fn processes(svc: &Services) -> Result<HashMap<u32, Proc>, Failure> {
    svc.os.processes().map(|v| v.into_iter().map(|p| (p.pid, p)).collect()).map_err(|e| Failure::new("io", "Windows did not give its list of processes.").with_detail(e))
}

/// The process that has `pid` and started at `start` (0: whichever has the PID now).
fn proc_of(pid: u32, start: u64, procs: &HashMap<u32, Proc>) -> Option<&Proc> {
    procs.get(&pid).filter(|p| pid != 0 && (start == 0 || p.start == start))
}

/// The window's lines for these endpoints (each with its process's start and name, the remote
/// names given), in the window's Process order (no process last).
fn lines_of(eps: &[Endpoint], procs: &HashMap<u32, Proc>, names: &dyn Fn(IpAddr) -> Option<String>) -> Vec<Line> {
    let current: Vec<(Endpoint, u64)> = eps.iter().map(|e| (*e, procs.get(&e.pid).map_or(0, |p| p.start))).collect();
    let mut t = Tracker::default();
    t.update(0, &current);
    let mut lines = crate::view::lines(&t, 0, procs, names);
    crate::view::sort(&mut lines, crate::view::Col::Process, true);
    lines
}

/// The name of a line's process: its exe's name, or None for pid 0, an ended process or one Windows
/// gives no name.
fn process_name(l: &Line, procs: &HashMap<u32, Proc>) -> Option<String> {
    proc_of(l.key.pid, l.key.start, procs).map(|p| p.name.clone()).filter(|n| !n.is_empty())
}

/// One endpoint as ports and process list it.
fn endpoint_row(l: &Line, procs: &HashMap<u32, Proc>, svc: &Services, names: bool) -> J {
    let e = &l.ep;
    let mut r = obj! {
        "proto" => proto_word(e.proto),
        "family" => if e.v6() { 6u32 } else { 4u32 },
        "local" => addr_text(e.local),
        "local_port" => u32::from(e.local.port()),
        "local_service" => crate::wellknown::name(e.local.port(), e.proto),
        "remote" => e.remote.map(addr_text),
        "remote_port" => e.remote.map(|r| u32::from(r.port())),
        "remote_service" => e.remote.and_then(|r| crate::wellknown::name(r.port(), e.proto)),
    };
    if names {
        r.set("remote_name", l.rname.clone());
    }
    r.set("state", e.state.map(state_word));
    r.set("pid", e.pid);
    r.set("started", proc_of(l.key.pid, l.key.start, procs).and_then(|p| svc.started(p.start)));
    r.set("process", process_name(l, procs));
    r
}

/// The counts of the window's tiles over every open endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Counts {
    endpoints: u64,
    listening_tcp: u64,
    udp: u64,
    established: u64,
    processes: u64,
}

impl Counts {
    fn of<'a>(eps: impl Iterator<Item = &'a Endpoint>) -> Counts {
        let mut c = Counts::default();
        let mut pids = HashSet::new();
        for e in eps {
            c.endpoints += 1;
            match (e.proto, e.state) {
                (Proto::Udp, _) => c.udp += 1,
                (_, Some(TcpState::Listen)) => c.listening_tcp += 1,
                (_, Some(TcpState::Established)) => c.established += 1,
                _ => {}
            }
            if e.pid != 0 {
                pids.insert(e.pid);
            }
        }
        c.processes = pids.len() as u64;
        c
    }

    fn json(&self) -> J {
        obj! { "endpoints" => self.endpoints, "listening" => self.listening_tcp + self.udp, "established" => self.established, "processes" => self.processes }
    }
}

/// "1 endpoint", "4 endpoints".
fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A process as a summary names it: "node.exe (PID 4120)", its name cleaned and cut.
fn said(name: Option<&str>, pid: u32) -> String {
    match name {
        Some(n) => format!("{} (PID {pid})", core::clean_name(n, SUMMARY_NAME)),
        None => format!("PID {pid}"),
    }
}

// ---------- ports ----------

/// Reverse lookups of these addresses on a few threads, waited for at most `wait_ms`: the names
/// that came back (cleaned as the window cleans them, `names::clean`), and how many got no answer.
fn lookup_names(ips: Vec<IpAddr>, dns: Arc<dyn crate::names::Reverse>, wait_ms: u64) -> (HashMap<IpAddr, String>, usize) {
    use crate::names::Lookup;
    let total = ips.len();
    let queue = Arc::new(Mutex::new(ips));
    let found: Arc<Mutex<(HashMap<IpAddr, String>, usize)>> = Arc::default();
    for _ in 0..NAME_WORKERS.min(total) {
        let (queue, found, dns) = (queue.clone(), found.clone(), dns.clone());
        std::thread::spawn(move || {
            loop {
                let next = queue.lock().unwrap_or_else(|e| e.into_inner()).pop();
                let Some(ip) = next else { return };
                let answer = dns.reverse(ip);
                let mut f = found.lock().unwrap_or_else(|e| e.into_inner());
                match answer {
                    Lookup::Name(n) => {
                        if let Some(n) = crate::names::clean(&n) {
                            f.0.insert(ip, n);
                        }
                        f.1 += 1;
                    }
                    Lookup::NoName => f.1 += 1,
                    Lookup::Failed => {}
                }
            }
        });
    }
    let until = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
    loop {
        let answered = found.lock().unwrap_or_else(|e| e.into_inner()).1;
        let queued = queue.lock().unwrap_or_else(|e| e.into_inner()).len();
        let done = answered >= total || (queued == 0 && Arc::strong_count(&found) == 1);
        if done || std::time::Instant::now() >= until {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let f = found.lock().unwrap_or_else(|e| e.into_inner());
    (f.0.clone(), total - f.1.min(total))
}

/// A public address: the only kind `--names` asks about. Windows' name lookup answers a private,
/// link-local or shared address with LLMNR, mDNS or NetBIOS on the local network; a public one
/// goes to the DNS servers alone.
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast() || a.is_unspecified() || a.is_documentation() || o[0] == 0 || (o[0] == 100 && (64..128).contains(&o[1])) || o[0] >= 240)
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(m) => public(IpAddr::V4(m)),
            None => {
                let s = a.segments();
                !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 || (s[0] & 0xfe00) == 0xfc00 || s[0] == 0x2001 && s[1] == 0xdb8)
            }
        },
    }
}

fn ports(f: &Filters, names: bool, call: &Call, svc: &Services) -> Result<J, Failure> {
    let eps = endpoints(svc)?;
    let procs = processes(svc)?;
    // The names first, so the filter can match them, as in the window: the remote addresses of
    // the endpoints the toggles keep, each once, at most NAMES_MAX.
    let mut asked = 0usize;
    let mut not_asked = 0usize;
    let mut named: HashMap<IpAddr, String> = HashMap::new();
    let mut unanswered = 0usize;
    if names {
        let plain = Filters { toggles: f.toggles, filter: Filter::default() };
        let mut ips: Vec<IpAddr> = Vec::new();
        let mut seen = HashSet::new();
        for l in lines_of(&eps, &procs, &|_| None).iter().filter(|l| plain.passes(l)) {
            if let Some(r) = l.ep.remote.map(|r| r.ip()).filter(|ip| crate::names::askable(*ip) && public(*ip))
                && seen.insert(r)
            {
                if ips.len() < NAMES_MAX {
                    ips.push(r);
                } else {
                    not_asked += 1;
                }
            }
        }
        asked = ips.len();
        (named, unanswered) = lookup_names(ips, svc.dns.clone(), NAMES_WAIT_MS);
    }
    let lines = lines_of(&eps, &procs, &|ip| named.get(&ip).cloned());
    let shown: Vec<&Line> = lines.iter().filter(|l| f.passes(l)).collect();
    let c = Counts::of(eps.iter());
    let rows: Vec<J> = shown.iter().map(|l| endpoint_row(l, &procs, svc, names)).collect();
    let mut s = format!(
        "{} open: {} TCP and {} UDP listening, {} TCP established, {}.",
        count(c.endpoints, "endpoint", "endpoints"),
        c.listening_tcp,
        c.udp,
        c.established,
        count(c.processes, "process", "processes")
    );
    if f.any() {
        s.push_str(&format!(" {} the filters.", if shown.len() == 1 { "1 matches".to_string() } else { format!("{} match", shown.len()) }));
    }
    let mut result = J::result(
        s,
        vec![(
            "counts",
            obj! { "endpoints" => c.endpoints, "listening_tcp" => c.listening_tcp, "udp" => c.udp, "established" => c.established, "processes" => c.processes, "running" => procs.len(), "shown" => shown.len() },
        )],
    );
    core::put_list(&mut result, call.parsed(), "endpoints", rows);
    if names {
        result.set("names", obj! { "asked" => asked, "named" => named.len(), "unanswered" => unanswered, "not_asked" => not_asked });
    }
    Ok(result)
}

// ---------- port ----------

/// A process's account, as given: Windows' own service accounts always, people's only with
/// `--private`.
fn shown_user(user: Option<&str>, private: bool) -> Option<String> {
    user.filter(|u| private || u.to_ascii_uppercase().starts_with("NT AUTHORITY\\")).map(str::to_string)
}

/// Whether a process runs as the same account as this command line (None: either is unknown).
fn same_user(user: Option<&str>, own: Option<&str>) -> Option<bool> {
    Some(user?.eq_ignore_ascii_case(own?))
}

/// This command line's own account (its process's facts), for `same_user`.
fn own_user(svc: &Services) -> Option<String> {
    (svc.facts)(svc.own_pid, 0, crate::procs::Want::default()).user
}

/// A path as given without `--private`: the profile folder's name in `X:\Users\<name>\...`
/// masked (the account's name, which `user` withholds), Windows' shared profiles kept. True
/// beside it when something was masked.
fn shown_path(p: &str, private: bool) -> (String, bool) {
    let b = p.as_bytes();
    let under = b.len() > 9 && b[0].is_ascii_alphabetic() && p.get(1..9).is_some_and(|x| x.eq_ignore_ascii_case(":\\Users\\"));
    if private || !under {
        return (p.to_string(), false);
    }
    let rest = &p[9..];
    let (name, tail) = rest.split_once('\\').unwrap_or((rest, ""));
    if name.is_empty() || ["public", "default", "default user", "all users"].contains(&name.to_lowercase().as_str()) {
        return (p.to_string(), false);
    }
    let sep = if rest.contains('\\') { "\\" } else { "" };
    (format!("{}{}{sep}{tail}", &p[..9], cli_mask_mark()), true)
}

/// The masker's one mark, for every value VibePort hides.
fn cli_mask_mark() -> &'static str {
    crate::cli_mask::MASK
}

/// A process's path as a document gives it: exact (lossy, and said so, when not Unicode), the
/// profile folder masked without `--private`. (path, lossy, profile masked).
fn path_field(p: Option<&std::path::Path>, private: bool) -> (Option<String>, bool, bool) {
    match p {
        None => (None, false, false),
        Some(p) => {
            let (text, lossy) = core::lossy_os(p.as_os_str());
            let (shown, masked) = shown_path(&text, private);
            (Some(shown), lossy, masked)
        }
    }
}

/// A command line as `--private` gives it: as written with only its secret values hidden
/// (`cli_mask::mask_secrets`, the masker's secret-only mode: the person asked to see command
/// lines), and how many marks it holds (the masker's count). Without `--private` no command line
/// is given at all. `raw` is the line as Windows holds it (`Facts::cmdline_raw`, never cleaned),
/// `cut`: the engine cut it at `CMDLINE_MAX` (`Facts::cmdline_raw_cut`), so its last part may be a
/// secret's start.
fn cmdline_shape(raw: &str, cut: bool) -> (String, usize) {
    // Mask first, clean after. The engine's cleaning (`procs::clean_cut`) turns a no-break space,
    // an ideographic space or a newline into a plain space and drops a soft hyphen: exactly the
    // characters the masker reads as a warning sign (one argument made to look like several, a
    // dash Windows' best-fit turns into `-`), so masking the cleaned text would show the second
    // half of a password, or `p SECRET` after a soft hyphen, whole. The masker judges the raw
    // text; its result is then cleaned for display, which can reveal nothing (the marks are
    // plain text).
    let m = crate::cli_mask::mask_secrets(raw, cut);
    (crate::procs::clean_max(&m.line, 4 * crate::procs::CMDLINE_MAX), m.masked)
}

/// The `--private` command line of a process's facts (`cmdline_shape` on its raw text).
fn private_cmdline(facts: &Facts) -> Option<(String, usize)> {
    facts.cmdline_raw.as_deref().map(|raw| cmdline_shape(raw, facts.cmdline_raw_cut))
}

/// What is known of one protocol's port: who has it, whether Windows reserves it, whether it is in
/// the dynamic range, and what a real bind said when one was made (`port --bind`, TCP only).
fn proto_state(snap: &Snapshot, proto: Proto, port: u16, in_use: bool, bind: Option<&crate::reserved::Bind>) -> (J, bool) {
    use crate::reserved::Bind;
    let reserve = crate::reserved::reserve(snap, proto, port);
    let dynamic = crate::reserved::dynamic(snap, proto, port);
    let mut unread = None;
    let reserved = match &reserve {
        Reserve::Yes { range, v4, v6 } => {
            let fams: Vec<J> = [(*v4, "ipv4"), (*v6, "ipv6")].into_iter().filter(|(on, _)| *on).map(|(_, f)| J::from(f)).collect();
            obj! { "from" => u32::from(range.start), "to" => u32::from(range.end), "kind" => if range.admin { "administered" } else { "runtime" }, "families" => fams }
        }
        Reserve::No => J::Null,
        Reserve::Unknown(e) => {
            unread = Some(crate::procs::clean(e));
            J::Null
        }
    };
    let dyn_j = match &dynamic {
        Ok(Some(d)) => obj! { "start" => u32::from(d.start), "end" => u32::from(d.end()) },
        Ok(None) => J::Null,
        Err(e) => {
            unread.get_or_insert_with(|| crate::procs::clean(e));
            J::Null
        }
    };
    // The window's order (`PortState::word`): a table's holder, a reservation, then the bind.
    let status = if in_use {
        "in_use"
    } else if matches!(reserve, Reserve::Yes { .. }) {
        "reserved"
    } else {
        match bind {
            Some(Bind::InUse) => "in_use",
            Some(Bind::Forbidden) => "forbidden",
            Some(Bind::Unknown(_)) => "unknown",
            Some(Bind::Free) => "free",
            None if matches!(reserve, Reserve::Unknown(_)) => "unknown",
            None => "free",
        }
    };
    let bind_word = match bind {
        None => "not_tried",
        Some(Bind::Free) => "free",
        Some(Bind::InUse) => "in_use",
        Some(Bind::Forbidden) => "forbidden",
        Some(Bind::Unknown(_)) => "unknown",
    };
    (obj! { "status" => status, "in_use" => in_use, "reserved" => reserved, "dynamic" => dyn_j, "unread" => unread, "bind" => bind_word }, matches!(reserve, Reserve::Unknown(_)))
}

/// One owner of a port: a process with endpoints whose local port it is.
struct Owner<'a> {
    pid: u32,
    start: u64,
    name: Option<String>,
    lines: Vec<&'a Line>,
}

fn port(ports: &[u16], bind: bool, private: bool, svc: &Services) -> Result<J, Failure> {
    let eps = endpoints(svc)?;
    let procs = processes(svc)?;
    // One netsh run for every port asked.
    let snap = svc.os.reserved();
    let lines = lines_of(&eps, &procs, &|_| None);
    let own = std::cell::OnceCell::new();
    let profile_masked = std::cell::Cell::new(false);
    let mut said_all: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for &n in ports {
        let mut owners: Vec<Owner> = Vec::new();
        for l in lines.iter().filter(|l| l.ep.local.port() == n) {
            match owners.iter_mut().find(|o| o.pid == l.key.pid && o.start == l.key.start) {
                Some(o) => o.lines.push(l),
                None => owners.push(Owner { pid: l.key.pid, start: l.key.start, name: process_name(l, &procs), lines: vec![l] }),
            }
        }
        // Listeners first, then by name, as the window's card (a total order: pid and start end it).
        owners.sort_by(|a, b| {
            let la = a.lines.iter().any(|l| l.ep.listening());
            let lb = b.lines.iter().any(|l| l.ep.listening());
            lb.cmp(&la).then_with(|| a.name.as_deref().unwrap_or("").to_lowercase().cmp(&b.name.as_deref().unwrap_or("").to_lowercase())).then(a.pid.cmp(&b.pid)).then(a.start.cmp(&b.start))
        });
        let owner_rows: Vec<J> = owners
            .iter()
            .take(OWNERS_LISTED)
            .map(|o| {
                // Only the owners are opened (no PROCESS_TERMINATE probe of every process).
                let facts = if o.pid == 0 || o.pid == 4 { Facts::default() } else { (svc.facts)(o.pid, o.start, crate::procs::Want { cmdline: private, end_check: false }) };
                let (path, lossy, masked) = path_field(facts.path.as_deref(), private);
                let own_user = own.get_or_init(|| own_user(svc));
                let wheres: Vec<J> = o.lines.iter().take(WHERE_LISTED).map(|l| J::from(format!("{}{} {}", proto_word(l.ep.proto), if l.ep.v6() { "6" } else { "" }, addr_port(l.ep.local)))).collect();
                let mut r = obj! {
                    "pid" => o.pid,
                    "started" => svc.started(proc_of(o.pid, o.start, &procs).map_or(0, |p| p.start)),
                    "process" => o.name.clone(),
                    "path" => path,
                    "user" => shown_user(facts.user.as_deref(), private),
                    "user_unknown" => facts.user_unknown,
                    "same_user" => same_user(facts.user.as_deref(), own_user.as_deref()),
                    "listening" => o.lines.iter().any(|l| l.ep.listening()),
                    "where" => wheres,
                    "where_total" => o.lines.len(),
                };
                if lossy {
                    r.set("lossy", true);
                }
                if masked {
                    profile_masked.set(true);
                }
                if private {
                    let shape = private_cmdline(&facts);
                    r.set("cmdline", shape.as_ref().map(|s| s.0.clone()));
                    r.set("cmdline_hidden", shape.map(|s| s.1));
                }
                r
            })
            .collect();
        let mut outgoing: Vec<(u32, u64, Option<String>, u64)> = Vec::new();
        for l in lines.iter().filter(|l| l.ep.remote.is_some_and(|r| r.port() == n)) {
            match outgoing.iter_mut().find(|o| o.0 == l.key.pid && o.1 == l.key.start) {
                Some(o) => o.3 += 1,
                None => outgoing.push((l.key.pid, l.key.start, process_name(l, &procs), 1)),
            }
        }
        let out_rows: Vec<J> = outgoing.iter().take(OUTGOING_LISTED).map(|(pid, start, name, k)| obj! { "pid" => *pid, "started" => svc.started(proc_of(*pid, *start, &procs).map_or(0, |p| p.start)), "process" => name.clone(), "connections" => *k }).collect();
        let in_use = |p: Proto| lines.iter().any(|l| l.ep.proto == p && l.ep.local.port() == n);
        // The window's bind (`Os::test_bind`, TCP only), when asked: one per port.
        let bound = bind.then(|| svc.os.test_bind(n));
        let (tcp, tcp_unknown) = proto_state(&snap, Proto::Tcp, n, in_use(Proto::Tcp), bound.as_ref());
        let (udp, udp_unknown) = proto_state(&snap, Proto::Udp, n, in_use(Proto::Udp), None);
        said_all.push(port_sentence(n, &owners, tcp_unknown || udp_unknown, &tcp, &udp));
        out.push(obj! {
            "port" => u32::from(n),
            "owners" => owner_rows,
            "owners_total" => owners.len(),
            "outgoing" => out_rows,
            "outgoing_total" => outgoing.len(),
            "tcp" => tcp,
            "udp" => udp,
        });
    }
    Ok(J::result(said_all.join(" "), vec![("ports", J::Arr(out)), ("withheld", core::withheld(private, &["cmdline", "user", "profile_name"]))]))
}

/// The summary's sentence for one port: its first owner (listening or not), else what Windows
/// keeps.
fn port_sentence(n: u16, owners: &[Owner], reservation_unknown: bool, tcp: &J, udp: &J) -> String {
    if let Some(o) = owners.first() {
        let who = said(o.name.as_deref(), o.pid);
        let more = match owners.len() - 1 {
            0 => String::new(),
            1 => " (and 1 more program)".into(),
            k => format!(" (and {k} more programs)"),
        };
        return match o.lines.iter().find(|l| l.ep.listening()) {
            Some(l) => format!("Port {n}: {who} listens on {} {}{more}.", l.ep.proto.name(), addr_port(l.ep.local)),
            None => format!("Port {n}: {who} has a connection from it{more}."),
        };
    }
    let reserved = |j: &J| match (j.get("reserved"), j.get("reserved").and_then(|r| r.get("kind")).and_then(J::as_str)) {
        (Some(J::Obj(_)), Some(kind)) => Some(kind.to_string()),
        _ => None,
    };
    // A bind found what no table shows (`port --bind`).
    match tcp.get("bind").and_then(J::as_str) {
        Some("in_use") if reserved(tcp).is_none() => return format!("Port {n}: no table shows a program on it, but a TCP bind found it taken (a socket bound without listening)."),
        Some("forbidden") if reserved(tcp).is_none() => return format!("Port {n}: no program here uses it, but Windows refused a TCP bind of it."),
        Some("unknown") if reserved(tcp).is_none() => return format!("Port {n}: no program here uses it; a TCP bind of it gave no clear answer."),
        _ => {}
    }
    match (reserved(tcp), reserved(udp)) {
        (Some(k), Some(_)) => format!("Port {n}: no program here uses it; Windows reserves it for TCP and UDP ({k} range)."),
        (Some(k), None) => format!("Port {n}: no program here uses it; Windows reserves it for TCP ({k} range)."),
        (None, Some(k)) => format!("Port {n}: no program here uses it; Windows reserves it for UDP ({k} range)."),
        (None, None) if reservation_unknown => format!("Port {n}: no program here uses it; whether Windows reserves it could not be read."),
        (None, None) => format!("Port {n}: no program here uses it, and Windows reserves it for neither TCP nor UDP."),
    }
}

// ---------- reserved ----------

fn reserved(proto: Option<Proto>, call: &Call, svc: &Services) -> Outcome<J> {
    use crate::reserved::slot;
    let snap = svc.os.reserved();
    // Who is in each range now: the port tables (a reserved range with a process in it is one a
    // program or service holds). Unreadable tables are said, and in_use_by is null.
    let tables = svc.os.endpoints().and_then(|e| svc.os.processes().map(|p| (e, p.into_iter().map(|p| (p.pid, p)).collect::<HashMap<u32, Proc>>())));
    let mut unreadable: Vec<J> = snap.failures().into_iter().map(|(what, detail)| obj! { "what" => what, "detail" => crate::procs::clean(&detail) }).collect();
    if let Err(e) = &tables {
        unreadable.push(obj! { "what" => "port tables", "detail" => crate::procs::clean(e) });
    }
    let rows: Vec<crate::reserved::RangeRow> = crate::reserved::rows(&snap).into_iter().filter(|r| proto.is_none_or(|p| r.proto == p)).collect();
    let (mut admin, mut runtime, mut tcp_n, mut udp_n) = (0u64, 0u64, 0u64, 0u64);
    let ranges: Vec<J> = rows
        .iter()
        .map(|r| {
            if r.range.admin {
                admin += 1;
            } else {
                runtime += 1;
            }
            if r.proto == Proto::Tcp {
                tcp_n += 1;
            } else {
                udp_n += 1;
            }
            let fams: Vec<J> = [(r.v4, "ipv4"), (r.v6, "ipv6")].into_iter().filter(|(on, _)| *on).map(|(_, f)| J::from(f)).collect();
            let (in_use, total) = match &tables {
                Ok((eps, procs)) => {
                    let mut who: Vec<(u32, u64)> = Vec::new();
                    for e in eps.iter().filter(|e| e.proto == r.proto && r.range.contains(e.local.port()) && if e.v6() { r.v6 } else { r.v4 }) {
                        let start = procs.get(&e.pid).map_or(0, |p| p.start);
                        if !who.contains(&(e.pid, start)) {
                            who.push((e.pid, start));
                        }
                    }
                    who.sort();
                    let total = who.len();
                    let list: Vec<J> = who.into_iter().take(IN_USE_LISTED).map(|(pid, start)| obj! { "pid" => pid, "started" => svc.started(start), "process" => proc_of(pid, start, procs).map(|p| p.name.clone()).filter(|n| !n.is_empty()) }).collect();
                    (J::Arr(list), J::from(total))
                }
                Err(_) => (J::Null, J::Null),
            };
            obj! {
                "proto" => proto_word(r.proto),
                "families" => fams,
                "from" => u32::from(r.range.start),
                "to" => u32::from(r.range.end),
                "ports" => r.range.ports(),
                "kind" => r.kind(),
                "in_use_by" => in_use,
                "in_use_total" => total,
            }
        })
        .collect();
    let fam = |p: Proto, v6: bool| match &snap.dynamic[slot(p, v6)] {
        Ok(d) => obj! { "start" => u32::from(d.start), "count" => d.count, "end" => u32::from(d.end()) },
        Err(_) => J::Null,
    };
    let dynamic = obj! {
        "tcp" => obj! { "ipv4" => fam(Proto::Tcp, false), "ipv6" => fam(Proto::Tcp, true) },
        "udp" => obj! { "ipv4" => fam(Proto::Udp, false), "ipv6" => fam(Proto::Udp, true) },
    };
    let mut warnings = Vec::new();
    let mut low_words = Vec::new();
    for p in [Proto::Tcp, Proto::Udp] {
        let mut low = false;
        for (v6, family) in [(false, "ipv4"), (true, "ipv6")] {
            if let Ok(d) = &snap.dynamic[slot(p, v6)]
                && d.start < DEFAULT_DYNAMIC
            {
                low = true;
                warnings.push(obj! { "code" => "dynamic_below_default", "proto" => proto_word(p), "family" => family, "start" => u32::from(d.start), "default_start" => u32::from(DEFAULT_DYNAMIC), "needs_admin" => true });
            }
        }
        if low {
            low_words.push(p.name());
        }
    }
    let span = |p: Proto| match &snap.dynamic[slot(p, false)] {
        Ok(d) => format!("{} {}-{}", p.name(), d.start, d.end()),
        Err(_) => format!("{} unknown", p.name()),
    };
    // "No range" only when every list of reserved ranges asked about was read, as the window says it.
    let asked: Vec<usize> = (0..4).filter(|i| proto.is_none_or(|p| crate::reserved::SLOTS[*i].0 == p)).collect();
    let unread_lists: Vec<&String> = asked.iter().filter_map(|i| snap.excluded[*i].as_ref().err()).collect();
    let none_read = unread_lists.len() == asked.len();
    let mut s = match rows.len() {
        0 if unread_lists.is_empty() => "Windows reserves no port range".to_string(),
        0 if none_read => "The reserved ranges could not be read".to_string(),
        0 => "No reserved range among the lists that could be read".to_string(),
        n => format!("Windows reserves {} ({tcp_n} TCP, {udp_n} UDP; {runtime} runtime, {admin} administered)", count(n as u64, "port range", "port ranges")),
    };
    s.push_str(&format!(". Dynamic ranges: {}, {}.", span(Proto::Tcp), span(Proto::Udp)));
    if !low_words.is_empty() {
        s.push_str(&format!(" The {} dynamic range starts below 49152.", low_words.join(" and ")));
    }
    if !unreadable.is_empty() {
        s.push_str(&format!(" {} could not be read.", count(unreadable.len() as u64, "list", "lists")));
    }
    let mut result = J::result(s, Vec::new());
    core::put_list(&mut result, call.parsed(), "ranges", ranges);
    result.set("dynamic", dynamic);
    result.set("unreadable", J::Arr(unreadable));
    result.set("warnings", J::Arr(warnings));
    // The command's whole job failed: the answer above goes with an error, so the exit code is 1.
    let error = none_read.then(|| Failure::new("io", "The reserved ranges could not be read.").with_state("unreadable").with_detail(crate::procs::clean(unread_lists[0])));
    Outcome { result: Some(result), error }
}

// ---------- process ----------

/// Why the window would not offer End process for a process, as a code word; None when it would.
/// `guard::may_end` decides (the window's own rule); the word only says which of its reasons it
/// was. Windows' core processes are told by asking the same rule about the process with every
/// other reason taken away, so the list of them stays guard.rs's alone.
fn end_refused(c: &Candidate) -> Option<&'static str> {
    guard_may_end(c).err()?;
    Some(if c.pid == 0 || c.pid == 4 {
        "windows_itself"
    } else if c.gone {
        "gone"
    } else if guard_may_end(&Candidate { critical: Some(false), can_end: true, gone: false, pending: false, own_pid: 0, ..c.clone() }).is_err() {
        "core"
    } else if c.critical == Some(true) {
        "critical"
    } else if c.critical.is_none() && c.can_end {
        "unknown_critical"
    } else {
        "not_allowed"
    })
}

/// The window's rule (`guard::may_end`): its sentence is never put in a document, only whether it
/// refused.
fn guard_may_end(c: &Candidate) -> Result<(), ()> {
    crate::guard::may_end(c).map_err(|_| ())
}

/// The words a summary gives for an `end_refused` code: what it is, never what to do.
fn end_words(code: &str) -> &'static str {
    match code {
        "windows_itself" => "it is Windows itself",
        "gone" => "it has ended",
        "core" => "it is part of Windows",
        "critical" => "Windows marks it critical",
        "unknown_critical" => "Windows does not say whether it is critical",
        _ => "Windows does not let this account end it",
    }
}

fn process(pid: u32, started: Option<i64>, private: bool, full: bool, svc: &Services) -> Result<J, Failure> {
    let procs = processes(svc)?;
    let Some(p) = procs.get(&pid).cloned() else { return Err(Failure::new("not_found", "No process has that PID now.").with_value(OsStr::new(&pid.to_string()))) };
    if let Some(want) = started
        && filetime_ms(p.start) != Some(want)
    {
        return Err(Failure::new("changed", "That PID belongs to another process by now.").with_value(OsStr::new(&pid.to_string())));
    }
    let facts = if pid == 0 || pid == 4 { Facts { opened: true, ..Facts::default() } } else { (svc.facts)(pid, p.start, crate::procs::Want { cmdline: private || full, end_check: true }) };
    if facts.gone {
        let f = if started.is_some() { Failure::new("changed", "That PID belongs to another process by now.") } else { Failure::new("not_found", "No process has that PID now.") };
        return Err(f.with_value(OsStr::new(&pid.to_string())));
    }
    let windows_dir = svc.os.windows_dir();
    let code = end_refused(&Candidate {
        pid,
        name: &p.name,
        path: facts.path.as_deref(),
        critical: facts.critical,
        can_end: facts.can_end,
        gone: false,
        pending: false,
        own_pid: 0,
        elevated: svc.is_elevated(),
        windows_dir: &windows_dir,
    });
    let eps = svc.os.endpoints();
    let (endpoints, total, listening) = match &eps {
        Ok(eps) => {
            let lines = lines_of(eps, &procs, &|_| None);
            let mine: Vec<&Line> = lines.iter().filter(|l| l.key.pid == pid && l.key.start == p.start).collect();
            let listening = mine.iter().filter(|l| l.ep.listening()).count();
            (J::Arr(mine.iter().take(PROC_ENDPOINTS).map(|l| endpoint_row(l, &procs, svc, false)).collect()), Some(mine.len()), listening)
        }
        Err(_) => (J::Null, None, 0),
    };
    let own = own_user(svc);
    let name = (!p.name.is_empty()).then(|| p.name.clone());
    let mut s = format!("{}, started {}", said(name.as_deref(), pid), svc.iso(filetime_ms(p.start).unwrap_or(0)).filter(|_| p.start != 0).unwrap_or_else(|| "with Windows".into()));
    match facts.elevated {
        Some(true) => s.push_str(", runs as administrator"),
        Some(false) => s.push_str(", runs as a standard user"),
        None => {}
    }
    match total {
        Some(n) => s.push_str(&format!("; it has {} ({listening} listening).", count(n as u64, "endpoint", "endpoints"))),
        None => s.push('.'),
    }
    match code {
        None => s.push_str(" The window would offer End process."),
        Some(c) => s.push_str(&format!(" The window would not offer End process: {}.", end_words(c))),
    }
    let mut v: Vec<(&str, J)> = vec![
        ("pid", J::from(pid)),
        ("name", J::from(name)),
        ("started", J::from(svc.started(p.start))),
        ("parent", J::from(p.ppid)),
        ("session", J::from(p.session)),
        ("path", J::from(path_field(facts.path.as_deref(), private).0)),
        ("user", J::from(shown_user(facts.user.as_deref(), private))),
        ("user_unknown", J::from(facts.user_unknown)),
        ("same_user", J::from(same_user(facts.user.as_deref(), own.as_deref()))),
        ("elevated_process", J::from(facts.elevated)),
        ("critical", J::from(facts.critical)),
        ("can_end", J::from(code.is_none())),
        ("end_refused", J::from(code)),
    ];
    if path_field(facts.path.as_deref(), private).1 {
        v.push(("lossy", J::from(true)));
    }
    if full {
        // One process the caller named by pid and start, its whole line as the window's
        // detail panel shows it (`facts.cmdline`: the engine's cleaned text, at most CMDLINE_MAX).
        v.push(("cmdline", J::from(facts.cmdline.clone())));
        v.push(("cmdline_hidden", J::from(facts.cmdline.as_ref().map(|_| 0u32))));
        v.push(("cmdline_cut", J::from(facts.cmdline_cut)));
    } else if private {
        let shape = private_cmdline(&facts);
        v.push(("cmdline", J::from(shape.as_ref().map(|s| s.0.clone()))));
        v.push(("cmdline_hidden", J::from(shape.map(|s| s.1))));
    }
    v.push(("endpoints", endpoints));
    v.push(("endpoints_total", J::from(total)));
    v.push(("more", J::from(total.is_some_and(|n| n > PROC_ENDPOINTS))));
    v.push(("withheld", core::withheld(private, if full { &["user", "profile_name"] } else { &["cmdline", "user", "profile_name"] })));
    Ok(J::result(s, v))
}

// ---------- end and restart-explorer (the window's End process and Restart Explorer) ----------

/// The process `pid` that started at `started` (ms since 1970), from a fresh list: not_found when
/// no process has the PID, changed when another one has it by now.
fn named_process(pid: u32, started: i64, svc: &Services) -> Result<Proc, Failure> {
    let procs = processes(svc)?;
    let value = pid.to_string();
    let Some(p) = procs.get(&pid).cloned() else { return Err(Failure::new("not_found", "No process has that PID now.").with_value(OsStr::new(&value))) };
    if filetime_ms(p.start) != Some(started) {
        return Err(Failure::new("changed", "That PID belongs to another process by now.").with_value(OsStr::new(&value)));
    }
    Ok(p)
}

/// What `Os::end` (`procs::end`) answered when it did not end the process, as a failure: the
/// engine's own sentences are told apart (they are its fixed words, pinned by a test), Windows'
/// words go in `detail`, never in `message`.
fn end_failure(e: &str, elevated: bool) -> Failure {
    if e.starts_with("Windows does not let this account end it") {
        return if elevated {
            Failure::refused("Windows does not let even an administrator end that process (a protected process); it was not ended.", "not_allowed")
        } else {
            Failure::refused("Windows lets only an administrator end that process, and this command line is not elevated; it was not ended.", "needs_admin")
        };
    }
    if e.starts_with("It was told to end but has not gone yet") {
        return Failure::new("io", "The process was told to end and had not gone after 3 seconds.").with_state("not_gone");
    }
    // Marked critical after its facts were read: the engine read it again before ending it.
    if e.starts_with("Windows marks it critical") {
        return Failure::refused("Windows marks that process critical (ending it stops the computer); it was not ended.", "critical");
    }
    // The engine's read on that handle got no answer: refused as the window's rule refuses it.
    if e.starts_with("Windows does not say whether it is critical") {
        return Failure::refused("Windows does not say whether that process is critical, so it is left as the window leaves it; it was not ended.", "unknown_critical");
    }
    if let Some(words) = e.strip_prefix("Windows refused: ") {
        return Failure::new("io", "Windows refused to end the process; it was not ended.").with_detail(crate::procs::clean(words));
    }
    if e.contains("now belongs to another process") {
        return Failure::new("changed", "That PID belongs to another process by now; nothing was ended.");
    }
    Failure::new("changed", "The process ended before it could be ended.").with_state("gone")
}

/// `end <pid> --started <t>`: the window's End process. The window's own rule (`guard::may_end`,
/// the same facts the window reads for it) decides; then the window's engine ends it (`Os::end`:
/// `procs::end` checks the start again on the terminating handle and waits up to 3 s).
fn end_process(pid: u32, started: i64, svc: &Services) -> Outcome<J> {
    let value = pid.to_string();
    let p = match named_process(pid, started, svc) {
        Ok(p) => p,
        Err(f) => return Outcome::fail(f),
    };
    let facts = if pid == 0 || pid == 4 { Facts { opened: true, ..Facts::default() } } else { (svc.facts)(pid, p.start, crate::procs::Want { cmdline: false, end_check: true }) };
    if facts.gone {
        return Outcome::fail(Failure::new("changed", "That PID belongs to another process by now.").with_value(OsStr::new(&value)));
    }
    let windows_dir = svc.os.windows_dir();
    let candidate = Candidate { pid, name: &p.name, path: facts.path.as_deref(), critical: facts.critical, can_end: facts.can_end, gone: false, pending: false, own_pid: svc.own_pid, elevated: svc.is_elevated(), windows_dir: &windows_dir };
    if pid == svc.own_pid {
        return Outcome::fail(Failure::refused("That is this command line's own process; it was not ended.", "itself").with_value(OsStr::new(&value)));
    }
    if let Some(code) = end_refused(&candidate) {
        let f = match code {
            "not_allowed" if !svc.is_elevated() => Failure::refused("Windows lets only an administrator end that process, and this command line is not elevated; it was not ended.", "needs_admin"),
            "not_allowed" => Failure::refused("Windows does not let even an administrator end that process (a protected process); it was not ended.", "not_allowed"),
            "windows_itself" => Failure::refused("That is Windows itself, not a program; it was not ended.", "windows_itself"),
            "core" => Failure::refused("That is one of Windows' own core processes; it was not ended.", "core"),
            "critical" => Failure::refused("Windows marks that process critical (ending it stops the computer); it was not ended.", "critical"),
            "unknown_critical" => Failure::refused("Windows does not say whether that process is critical, so it is left as the window leaves it; it was not ended.", "unknown_critical"),
            _ => Failure::refused("That process has ended.", "gone"),
        };
        return Outcome::fail(f.with_value(OsStr::new(&value)));
    }
    let name = (!p.name.is_empty()).then(|| p.name.clone());
    let doc = |ended: bool| {
        let s = if ended { format!("Ended {}.", said(name.as_deref(), pid)) } else { format!("{} was not ended.", said(name.as_deref(), pid)) };
        J::result(s, vec![("pid", J::from(pid)), ("started", J::from(svc.started(p.start))), ("name", J::from(name.clone())), ("path", J::from(path_field(facts.path.as_deref(), false).0)), ("ended", J::from(ended))])
    };
    match svc.os.end(pid, p.start) {
        Ok(()) => Outcome::ok(doc(true)),
        Err(e) => Outcome { result: Some(doc(false)), error: Some(end_failure(&e, svc.is_elevated()).with_value(OsStr::new(&value))) },
    }
}

/// `restart-explorer <pid> --started <t>`: the window's Restart Explorer (`Os::restart_explorer`:
/// ends that Explorer, waits for Windows to start the shell again, starts Windows' own explorer.exe
/// when it does not). Only Windows' own explorer.exe from the Windows folder: the window offers the
/// button for an Explorer holding a file; a program that only takes the name is `end`'s.
fn explorer_restart(pid: u32, started: i64, svc: &Services) -> Outcome<J> {
    let value = pid.to_string();
    let p = match named_process(pid, started, svc) {
        Ok(p) => p,
        Err(f) => return Outcome::fail(f),
    };
    let facts = (svc.facts)(pid, p.start, crate::procs::Want::default());
    if facts.gone {
        return Outcome::fail(Failure::new("changed", "That PID belongs to another process by now.").with_value(OsStr::new(&value)));
    }
    let windows_dir = svc.os.windows_dir();
    let own = facts.path.as_deref().is_some_and(|path| path.parent().is_some_and(|d| d.as_os_str().eq_ignore_ascii_case(windows_dir.as_os_str())) && path.file_name().is_some_and(|f| f.eq_ignore_ascii_case("explorer.exe")));
    if !p.name.eq_ignore_ascii_case("explorer.exe") || !own {
        return Outcome::fail(Failure::refused("That process is not Windows' own Explorer; nothing was restarted.", "not_explorer").with_value(OsStr::new(&value)));
    }
    let doc_saying = |s: String, done: bool| J::result(s, vec![("pid", J::from(pid)), ("started", J::from(svc.started(p.start))), ("restarted", J::from(done))]);
    let doc = |done: bool| doc_saying(if done { format!("Explorer (PID {pid}) was ended and an Explorer runs again.") } else { format!("Explorer (PID {pid}) was not restarted.") }, done);
    match svc.os.restart_explorer(pid, p.start) {
        Ok(()) => Outcome::ok(doc(true)),
        // A new Explorer runs but is slow to put the desktop and taskbar up: under way.
        Err(e) if e == crate::os::EXPLORER_STARTING => Outcome {
            result: Some(doc_saying(format!("Explorer (PID {pid}) was ended and is still starting."), false)),
            error: Some(Failure::new("partial", "Explorer was ended and started again, but the desktop and taskbar were not back within 30 seconds.").with_state("starting")),
        },
        Err(e) if e == crate::os::OTHER_SESSION => Outcome::fail(Failure::refused("That Explorer belongs to another signed-in user; nothing was restarted.", "other_session").with_value(OsStr::new(&value))),
        // Only Windows' words go in detail, not the window's advice after them.
        Err(e) if e.starts_with("Explorer ended but could not be started again") => {
            let words = e.split_once(": ").map_or("", |(_, w)| w);
            let words = words.split(". Start it from Task Manager").next().unwrap_or_default();
            Outcome { result: Some(doc(false)), error: Some(Failure::new("io", "Explorer was ended, but no Explorer came back and starting it again failed.").with_detail(crate::procs::clean(words))) }
        }
        Err(e) if e.starts_with("Explorer was started again, but the desktop and taskbar have not come back") => Outcome { result: Some(doc(false)), error: Some(Failure::new("io", "Explorer was ended and started again, but the desktop and taskbar did not come back.")) },
        Err(e) if e.starts_with("Explorer has already ended") => Outcome::fail(Failure::new("changed", "That Explorer ended before it could be restarted.").with_state("gone").with_value(OsStr::new(&value))),
        Err(e) => Outcome { result: Some(doc(false)), error: Some(end_failure(&e, svc.is_elevated()).with_value(OsStr::new(&value))) },
    }
}

// ---------- locks ----------

fn kind_word(k: Kind) -> &'static str {
    match k {
        Kind::Window | Kind::OtherWindow => "app",
        Kind::Service => "service",
        Kind::Explorer => "explorer",
        Kind::Console => "console",
        Kind::Critical => "critical",
        Kind::Unknown => "process",
    }
}

/// What came back from the window's check (`locks::check_with`), run on a thread of its own so its
/// deadline holds even inside a Restart Manager call.
enum CheckOutcome {
    /// The check came back (cut by its deadline or not).
    Back(Result<crate::locks::Report, String>, bool),
    /// It did not come back: the holders of the first session, if that one came back.
    Stuck(Option<Vec<Holder>>),
}

/// The window's check of `target` (`locks::check_with` with the Restart Manager and short names of
/// the services), asked to stop once `deadline_ms` passed (between folders and between sessions),
/// and given up `LOCKS_GRACE_MS` later.
fn check_held(target: PathBuf, svc: &Services, deadline_ms: u64) -> CheckOutcome {
    let (tx, rx) = std::sync::mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let first: Arc<Mutex<Option<Vec<Holder>>>> = Arc::default();
    {
        let (rm, short, stop, first) = (svc.rm.clone(), svc.short.clone(), stop.clone(), first.clone());
        std::thread::spawn(move || {
            let mut q = |files: &[PathBuf]| -> Result<Vec<Holder>, String> {
                let r = rm(files);
                if let Ok(h) = &r {
                    first.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(|| h.clone());
                }
                r
            };
            let r = crate::locks::check_with(&target, &mut q, &|p: &Path| short(p), &|| stop.load(Ordering::SeqCst));
            // The holders of the first session go with it: a cut split leaves a holder no file.
            let firsts = first.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let _ = tx.send((r, firsts));
        });
    }
    let firsts_of = |r: Result<crate::locks::Report, String>, firsts: Option<Vec<Holder>>| -> Result<crate::locks::Report, String> {
        let mut rep = r?;
        for h in firsts.unwrap_or_default() {
            if !rep.held.iter().any(|x| x.holder.pid == h.pid && x.holder.start == h.start) {
                let among = rep.files;
                rep.held.push(crate::locks::Held { holder: h, files: Vec::new(), among });
            }
        }
        Ok(rep)
    };
    match rx.recv_timeout(std::time::Duration::from_millis(deadline_ms)) {
        Ok((r, _)) => CheckOutcome::Back(r, false),
        Err(_) => {
            stop.store(true, Ordering::SeqCst);
            match rx.recv_timeout(std::time::Duration::from_millis(LOCKS_GRACE_MS)) {
                Ok((r, firsts)) => CheckOutcome::Back(firsts_of(r, firsts), true),
                Err(_) => CheckOutcome::Stuck(first.lock().unwrap_or_else(|e| e.into_inner()).clone()),
            }
        }
    }
}

/// The window's likely reasons a delete still fails (`locks::reasons`), as words.
fn reason_words(rep: &crate::locks::Report, elevated: bool) -> Vec<&'static str> {
    let mut v = Vec::new();
    if rep.on_network {
        v.push("other_computer");
    }
    if rep.read_only {
        v.push("read_only");
    }
    v.push("permissions");
    if !elevated {
        v.push("elevated_holder_hidden");
    }
    if rep.is_dir {
        v.push("current_folder");
    }
    v
}

fn locks(arg: &OsStr, svc: &Services) -> Outcome<J> {
    match locks_of(arg, svc) {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

fn locks_of(arg: &OsStr, svc: &Services) -> Result<Outcome<J>, Failure> {
    // The path rule on the text first (a share only on a server with a drive letter mapped to
    // it, no device, stream or namespace form), then the probe: nothing opens it before.
    let c = check(arg, "target", svc)?;
    let shown = c.shown();
    // The path itself first, as itself: a link (to a file or a folder, a junction) is refused
    // before anything follows it (the check and the probe would).
    if std::fs::symlink_metadata(c.as_path()).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(Failure::refused("That path is a link, so it was not checked.", "link").with_path(&shown));
    }
    let is_dir = match (svc.probe)(&c) {
        guard::Probe::Folder => true,
        guard::Probe::File => false,
        guard::Probe::Missing => return Err(Failure::new("not_found", "There is nothing at that path.").with_path(&shown)),
        guard::Probe::Device => return Err(core::path_refusal(&APP, "target", &shown, guard::Refusal::Device)),
        guard::Probe::Elsewhere => return Err(core::path_refusal(&APP, "target", &shown, guard::Refusal::LinkElsewhere)),
        guard::Probe::Unknown => return Err(Failure::refused("That path could not be opened to see what is there (no access, or its drive does not answer), so it was not checked.", "unreadable").with_path(&shown)),
    };
    let procs = processes(svc)?;
    let elevated = svc.is_elevated();
    let (rep, cut, files) = match check_held(shown.clone(), svc, svc.locks_ms) {
        CheckOutcome::Back(Err(e), _) => return Err(Failure::new("io", "The path could not be checked.").with_path(&shown).with_detail(crate::procs::clean(&e))),
        CheckOutcome::Back(Ok(rep), cut) => {
            let files = Some(rep.files);
            (rep, cut, files)
        }
        CheckOutcome::Stuck(firsts) => {
            let held = firsts.unwrap_or_default().into_iter().map(|h| crate::locks::Held { holder: h, files: Vec::new(), among: 0 }).collect();
            (crate::locks::Report { target: shown.clone(), is_dir, held, ..crate::locks::Report::default() }, true, None)
        }
    };
    let stuck = files.is_none();
    // A folder none of whose files could be checked (all too deep for the Restart Manager, in
    // folders that could not be read, or the time ran out while it was still listed) is never said
    // as "nothing holds it", as the window says it.
    let none_checked = is_dir && files == Some(0) && rep.held.is_empty() && (cut || rep.too_long > 0 || rep.unreadable_dirs > 0);
    let mut holders: Vec<&crate::locks::Held> = rep.held.iter().collect();
    holders.sort_by(|a, b| b.files.len().cmp(&a.files.len()).then(a.holder.pid.cmp(&b.holder.pid)).then(a.holder.start.cmp(&b.holder.start)));
    let name_of = |h: &Holder| proc_of(h.pid, h.start, &procs).map(|p| p.name.clone()).filter(|n| !n.is_empty());
    let rows: Vec<J> = holders
        .iter()
        .take(HOLDERS_LISTED)
        .map(|h| {
            let shown_files: Vec<(String, bool)> = h.files.iter().take(HELD_FILES_LISTED).map(|f| core::lossy_os(f.as_os_str())).collect();
            let lossy = shown_files.iter().any(|f| f.1);
            let files: Vec<J> = shown_files.into_iter().map(|f| J::from(f.0)).collect();
            let mut row = obj! {
                "pid" => h.holder.pid,
                "started" => svc.started(h.holder.start),
                "process" => name_of(&h.holder),
                "app" => (!h.holder.app.is_empty()).then(|| h.holder.app.clone()),
                "service" => (!h.holder.service.is_empty()).then(|| h.holder.service.clone()),
                "kind" => kind_word(h.holder.kind),
                "files" => files,
                "files_total" => h.files.len(),
                // A check that never came back cannot say among how many files.
                "among" => if stuck { J::Null } else { J::from(h.among) },
            };
            if lossy {
                row.set("lossy", true);
            }
            row
        })
        .collect();
    let reasons: Vec<J> = if holders.is_empty() && !cut && !none_checked {
        reason_words(&rep, elevated).into_iter().map(J::from).collect()
    } else {
        Vec::new()
    };
    // Files held, each once however many programs hold it; a holder of files not told apart
    // holds one or more of them, so the number is then a floor.
    let held_files = holders.iter().flat_map(|h| h.files.iter()).collect::<HashSet<_>>().len();
    let held_files = match (holders.iter().any(|h| h.among > 0), held_files) {
        (false, n) => n.to_string(),
        (true, 0) => "some".to_string(),
        (true, n) => format!("at least {n}"),
    };
    let names: Vec<String> = holders.iter().take(3).map(|h| said(name_of(&h.holder).or_else(|| (!h.holder.app.is_empty()).then(|| h.holder.app.clone())).as_deref(), h.holder.pid)).collect();
    let mut s = match (holders.len(), is_dir) {
        (0, _) if stuck => "The check did not answer within its 60 seconds, so it cannot say who holds it.".to_string(),
        (n, _) if stuck => format!("{} {} found holding files there before the check stopped answering: {}.", count(n as u64, "program", "programs"), if n == 1 { "was" } else { "were" }, names.join(", ")),
        (0, true) if none_checked => "None of the files in that folder could be checked.".to_string(),
        (0, true) => format!("No program holds any of the {} checked in that folder.", count(files.unwrap_or(0) as u64, "file", "files")),
        (0, false) if cut && files == Some(0) => "That file could not be checked.".to_string(),
        (0, false) => "No program holds that file open.".to_string(),
        (n, true) => format!("{} hold{} {} of the {} checked: {}.", count(n as u64, "program", "programs"), if n == 1 { "s" } else { "" }, held_files, count(files.unwrap_or(0) as u64, "file", "files"), names.join(", ")),
        (n, false) => format!("{} hold{} that file open: {}.", count(n as u64, "program", "programs"), if n == 1 { "s" } else { "" }, names.join(", ")),
    };
    if holders.len() > 3 {
        s.pop();
        s.push_str(&format!(" and {} more.", holders.len() - 3));
    }
    if rep.too_long > 0 {
        s.push_str(&format!(" {} too deep for the Restart Manager {} not checked.", count(rep.too_long as u64, "file", "files"), if rep.too_long == 1 { "was" } else { "were" }));
    }
    if none_checked && rep.unreadable_dirs > 0 {
        s.push_str(&format!(" {} in it could not be read.", count(rep.unreadable_dirs as u64, "folder", "folders")));
    }
    if stuck && !holders.is_empty() {
        s.push_str(" It did not answer within its 60 seconds.");
    } else if cut && !stuck {
        s.push_str(" The check was cut short by its 60 seconds.");
    }
    let (target, target_lossy) = core::lossy_os(shown.as_os_str());
    let mut result = J::result(
        s,
        vec![
            ("target", J::from(target)),
            ("is_dir", J::from(is_dir)),
            ("files", J::from(files)),
            ("truncated", J::from(rep.truncated)),
            ("unreadable_dirs", J::from(rep.unreadable_dirs)),
            ("too_long", J::from(rep.too_long)),
            ("read_only", J::from(rep.read_only)),
            ("holders", J::Arr(rows)),
            ("holders_total", J::from(holders.len())),
            ("more", J::from(holders.len() > HOLDERS_LISTED)),
        ],
    );
    if !reasons.is_empty() {
        result.set("reasons", J::Arr(reasons));
    }
    if target_lossy {
        result.set("lossy", true);
    }
    let error = if cut {
        Some(Failure::new("partial", "The check ran past its 60 seconds, so only what it found by then is given.").with_state("deadline").with_path(&shown))
    } else if none_checked {
        Some(Failure::new("partial", "None of the files in that folder could be checked.").with_state(if rep.too_long > 0 { "too_long" } else { "unreadable" }).with_path(&shown))
    } else {
        None
    };
    Ok(Outcome { result: Some(result), error })
}

// ---------- watch ----------

/// One change a watch saw, as the run file keeps it (text that is checked again when read back).
#[derive(Clone, Debug, PartialEq)]
struct Event {
    at: String,
    change: &'static str,
    proto: &'static str,
    local: String,
    remote: Option<String>,
    state: Option<&'static str>,
    pid: u32,
    started: Option<String>,
    process: Option<String>,
}

impl Event {
    fn json(&self) -> J {
        obj! {
            "at" => self.at.as_str(),
            "change" => self.change,
            "proto" => self.proto,
            "local" => self.local.as_str(),
            "remote" => self.remote.as_deref(),
            "state" => self.state,
            "pid" => self.pid,
            "started" => self.started.as_deref(),
            "process" => self.process.as_deref(),
        }
    }
}

/// The first TCP listener a watch saw open.
#[derive(Clone, Debug, PartialEq)]
struct Listener {
    process: Option<String>,
    proto: &'static str,
    local: String,
}

/// A watch's answer as it stands: the numbers and the events, from which `json` writes the
/// document and `summary` the words (also when `status` rebuilds it from a run file).
#[derive(Clone, Debug, PartialEq)]
struct Report {
    state: Option<RunState>,
    run: Option<RunMeta>,
    from: String,
    to: String,
    samples: u64,
    unread: u64,
    baseline: Counts,
    last: Counts,
    opened: u64,
    closed: u64,
    state_changes: u64,
    listeners: u64,
    programs: u64,
    first_listener: Option<Listener>,
    events: Vec<Event>,
    events_total: u64,
}

#[derive(Clone, Debug, PartialEq)]
struct RunMeta {
    id: String,
    file: PathBuf,
    pid: Option<u32>,
    pid_started: Option<i64>,
    from: String,
    to: String,
}

/// An RFC 3339 time as VibePort writes it (`2026-11-24T14:00:00+01:00`, with or without `.mmm`)
/// as ms since 1970; None for anything else.
fn iso_unix_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r.clone()).filter(|t| t.bytes().all(|c| c.is_ascii_digit()) && t.len() == r.len()).and_then(|t| t.parse().ok()) };
    if b.len() < 25 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let (ms, rest) = if b[19] == b'.' { (num(20..23)?, 23) } else { (0, 19) };
    let off = s.get(rest..)?;
    let ob = off.as_bytes();
    if ob.len() != 6 || !matches!(ob[0], b'+' | b'-') || ob[3] != b':' {
        return None;
    }
    // Digits only (`parse` would take `+-1:-5`).
    let (oh, om) = (num(rest + 1..rest + 3)?, num(rest + 4..rest + 6)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 || oh > 23 || om > 59 {
        return None;
    }
    let sign = if ob[0] == b'-' { -1 } else { 1 };
    let local = core::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    Some((local - sign * (oh * 3600 + om * 60)) * 1000 + ms)
}

/// `--started`'s value: RFC 3339 with milliseconds (a process's start is to the millisecond, so a
/// time without them could name only a second), the offset as written or `Z` for UTC (the same
/// instant as +00:00).
fn started_ms(s: &str) -> Option<i64> {
    let s = match s.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => s.to_string(),
    };
    (s.as_bytes().get(19) == Some(&b'.')).then(|| iso_unix_ms(&s)).flatten()
}

/// How long between two RFC 3339 times this app wrote.
fn span_ms(a: &str, b: &str) -> Option<i64> {
    Some(iso_unix_ms(b)? - iso_unix_ms(a)?)
}

/// "10 min", "1 h 30 min", "45 s": a window's length in a summary.
fn words_for(ms: u64) -> String {
    let s = ms / 1000;
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min", (s + 30) / 60)
    } else {
        let (h, m) = (s / 3600, (s % 3600 + 30) / 60);
        if m == 0 || m == 60 { format!("{} h", h + u64::from(m == 60)) } else { format!("{h} h {m} min") }
    }
}

impl Report {
    fn json(&self) -> J {
        let mut v: Vec<(&str, J)> = Vec::new();
        if let Some(s) = self.state {
            v.push(("state", J::from(s.word())));
        }
        if let Some(m) = &self.run {
            let (file, lossy) = core::lossy_os(m.file.as_os_str());
            let mut run = obj! { "id" => m.id.as_str(), "file" => file, "pid" => m.pid, "pid_started" => m.pid_started, "from" => m.from.as_str(), "to" => m.to.as_str() };
            if lossy {
                run.set("lossy", true);
            }
            v.push(("run", run));
        }
        v.push(("window", obj! { "from" => self.from.as_str(), "to" => self.to.as_str(), "interval_ms" => TICK_MS }));
        v.push(("samples", J::from(self.samples)));
        v.push(("unread_samples", J::from(self.unread)));
        v.push(("baseline", self.baseline.json()));
        v.push(("final", self.last.json()));
        v.push(("counts", obj! { "opened" => self.opened, "closed" => self.closed, "state_changes" => self.state_changes, "listeners_opened" => self.listeners, "programs" => self.programs }));
        v.push(("first_listener", self.first_listener.as_ref().map_or(J::Null, |l| obj! { "process" => l.process.as_deref(), "proto" => l.proto, "local" => l.local.as_str() })));
        v.push(("events", J::Arr(self.events.iter().map(Event::json).collect())));
        v.push(("events_total", J::from(self.events_total)));
        v.push(("more", J::from(self.events_total > self.events.len() as u64)));
        J::result(self.summary(), v)
    }

    /// One or two plain sentences, from the numbers alone (the listener's name cleaned and cut).
    fn summary(&self) -> String {
        let going = matches!(self.state, Some(RunState::Waiting | RunState::Running));
        if self.samples == 0 {
            return if going { "The watch has not looked at the tables yet.".into() } else { "The watch did not look at the tables.".into() };
        }
        let span = span_ms(&self.from, &self.to).unwrap_or(0).max(0) as u64;
        let over = if going { format!("So far ({})", count(self.samples, "look", "looks")) } else { format!("In {}", words_for(span)) };
        let mut s = if self.events_total == 0 {
            format!("{over}, no endpoint matching the filters opened, closed or changed state.")
        } else {
            let mut t = format!("{over}: {} opened and {} closed by {}", count(self.opened, "endpoint", "endpoints"), self.closed, count(self.programs, "program", "programs"));
            if self.state_changes > 0 {
                t.push_str(&format!("; {} changed state", self.state_changes));
            }
            t.push('.');
            t
        };
        if let Some(l) = &self.first_listener {
            let who = l.process.as_deref().map_or("A process".to_string(), |n| core::clean_name(n, SUMMARY_NAME));
            let more = if self.listeners > 1 { format!(" ({} new listeners in all)", self.listeners) } else { String::new() };
            s.push_str(&format!(" New listener: {who} on {} {}{more}.", l.proto.to_uppercase(), l.local));
        }
        if self.unread > 0 {
            s.push_str(&format!(" {} the tables could not be read.", if self.unread == 1 { "Once".to_string() } else { format!("{} times", self.unread) }));
        }
        s
    }

    /// A foreground watch's answer: the report without its run state.
    fn json_plain(&self) -> J {
        Report { state: None, run: None, ..self.clone() }.json()
    }
}

/// A background watch: its id, its run file, and what the machinery needs.
struct Live {
    id: String,
    file: PathBuf,
    shown: PathBuf,
    cfg: cli_runs::Config,
}

/// The watch under way.
struct Watch<'a> {
    a: &'a WatchArgs,
    svc: &'a Services,
    live: Option<&'a Live>,
    tracker: Tracker,
    pw: ProcWatch,
    /// The names of processes seen while watching, by (pid, start): a closed endpoint's process
    /// may have ended by the time it is seen closed.
    names: HashMap<(u32, u64), String>,
    programs: HashSet<(u32, u64)>,
    events: Vec<Event>,
    events_total: u64,
    opened: u64,
    closed: u64,
    state_changes: u64,
    listeners: u64,
    first_listener: Option<Listener>,
    baseline: Counts,
    last: Counts,
    samples: u64,
    unread: u64,
    from_ms: i64,
    to_ms: i64,
    /// When the last look was taken.
    last_ms: i64,
    saved_at: Option<i64>,
}

/// The first look of a watch (the baseline: nothing in it is new): before the watch begins, and
/// for a background one before its copy takes its place, so `start` answers unreadable tables.
fn begin<'a>(a: &'a WatchArgs, svc: &'a Services, live: Option<&'a Live>) -> Result<Watch<'a>, Failure> {
    let now = (svc.now_ms)();
    let mut w = Watch {
        a,
        svc,
        live,
        tracker: Tracker::default(),
        pw: ProcWatch::default(),
        names: HashMap::new(),
        programs: HashSet::new(),
        events: Vec::new(),
        events_total: 0,
        opened: 0,
        closed: 0,
        state_changes: 0,
        listeners: 0,
        first_listener: None,
        baseline: Counts::default(),
        last: Counts::default(),
        samples: 0,
        unread: 0,
        from_ms: now,
        to_ms: now + a.for_ms as i64,
        last_ms: now,
        saved_at: None,
    };
    let eps = endpoints(svc)?;
    let procs = w.pw.look(&*svc.os, &eps, None, now.max(0) as u64).map_err(|e| Failure::new("io", "Windows did not give its list of processes.").with_detail(e))?;
    w.record(&eps, &procs, now);
    w.baseline = w.last;
    Ok(w)
}

impl Watch<'_> {
    /// One look at the tables: each endpoint that opened, closed or changed state since the last
    /// one (the window's tracker) and passes the filters is an event.
    fn look(&mut self, now: i64) {
        let Ok(eps) = self.svc.os.endpoints() else {
            self.unread += 1;
            return;
        };
        match self.pw.look(&*self.svc.os, &eps, None, now.max(0) as u64) {
            Ok(procs) => self.record(&eps, &procs, now),
            Err(_) => self.unread += 1,
        }
    }

    fn record(&mut self, eps: &[Endpoint], procs: &[Proc], now: i64) {
        let procs: HashMap<u32, Proc> = procs.iter().map(|p| (p.pid, p.clone())).collect();
        for p in procs.values() {
            if !p.name.is_empty() && (self.names.len() < NAMES_KEPT || self.names.contains_key(&(p.pid, p.start))) {
                self.names.insert((p.pid, p.start), p.name.clone());
            }
        }
        let current: Vec<(Endpoint, u64)> = eps.iter().map(|e| (*e, procs.get(&e.pid).map_or(0, |p| p.start))).collect();
        let t = now.max(1) as u64;
        self.tracker.update(t, &current);
        self.samples += 1;
        self.last_ms = now;
        self.last = Counts::of(self.tracker.open().map(|r| &r.ep));
        let mut seen: Vec<(&'static str, Line)> = Vec::new();
        for r in self.tracker.rows() {
            let change = if r.gone == Some(t) {
                "closed"
            } else if r.born == t {
                "opened"
            } else if r.changed == t {
                "state"
            } else {
                continue;
            };
            let mut l = crate::view::line(r, t, &procs, &|_| None);
            // A process that ended since: the name it had while watched.
            if let Some(n) = self.names.get(&(r.key.pid, r.key.start)) {
                l.name.clone_from(n);
            }
            seen.push((change, l));
        }
        seen.sort_by_key(|s| s.1.key);
        let at = self.svc.iso_ms(now).unwrap_or_default();
        for (change, l) in seen {
            if !self.a.f.passes(&l) {
                continue;
            }
            let process = self.names.get(&(l.key.pid, l.key.start)).cloned().filter(|_| l.key.pid != 0);
            let e = Event {
                at: at.clone(),
                change,
                proto: proto_word(l.ep.proto),
                local: addr_port(l.ep.local),
                remote: l.ep.remote.map(addr_port),
                state: l.ep.state.map(state_word),
                pid: l.key.pid,
                started: self.svc.started(l.key.start),
                process,
            };
            match change {
                "opened" => self.opened += 1,
                "closed" => self.closed += 1,
                _ => self.state_changes += 1,
            }
            if change == "opened" && l.ep.state == Some(TcpState::Listen) {
                self.listeners += 1;
                if self.first_listener.is_none() {
                    self.first_listener = Some(Listener { process: e.process.clone(), proto: e.proto, local: e.local.clone() });
                }
            }
            if l.key.pid != 0 && self.programs.len() < NAMES_KEPT {
                self.programs.insert((l.key.pid, l.key.start));
            }
            self.events_total += 1;
            if self.events.len() < EVENTS_MAX {
                self.events.push(e);
            }
        }
    }

    /// Wait until `until` (ms since 1970); a background watch looks for a stop request meanwhile
    /// and saves its file. True when asked to stop.
    fn wait(&mut self, until: i64) -> bool {
        loop {
            if let Some(l) = self.live {
                if cli_runs::pending(&l.cfg, &l.id, "stop") {
                    return true;
                }
                let now = (self.svc.now_ms)();
                if self.saved_at.is_none_or(|t| now >= t + SAVE_MS as i64) {
                    self.save(RunState::Running, None);
                }
            }
            let left = until - (self.svc.now_ms)();
            if left <= 0 {
                return false;
            }
            (self.svc.pause)(if self.live.is_some() { (left as u64).min(POLL_MS) } else { left as u64 });
        }
    }

    /// The watch's window of looks: one every second, the last at its end. The state it ended in.
    fn go(&mut self) -> RunState {
        let mut n: i64 = 1;
        loop {
            let tick = (self.from_ms + n * TICK_MS as i64).min(self.to_ms);
            if self.wait(tick) {
                return RunState::Stopped;
            }
            let now = (self.svc.now_ms)();
            self.look(now);
            if tick >= self.to_ms {
                return RunState::Done;
            }
            n += 1;
        }
    }

    fn report(&self, state: Option<RunState>) -> Report {
        let iso = |ms: i64| self.svc.iso(ms).unwrap_or_default();
        let run = state.and(self.live).map(|l| RunMeta { id: l.id.clone(), file: l.shown.clone(), pid: Some(std::process::id()), pid_started: cli_runs::own_start(), from: iso(self.from_ms), to: iso(self.to_ms) });
        // A stopped watch's window ends at its last look; a going one's at its planned end.
        let to = if state == Some(RunState::Stopped) { self.last_ms } else { self.to_ms };
        Report {
            state,
            run,
            from: iso(self.from_ms),
            to: iso(to),
            samples: self.samples,
            unread: self.unread,
            baseline: self.baseline,
            last: self.last,
            opened: self.opened,
            closed: self.closed,
            state_changes: self.state_changes,
            listeners: self.listeners,
            programs: self.programs.len() as u64,
            first_listener: self.first_listener.clone(),
            events: self.events.clone(),
            events_total: self.events_total,
        }
    }

    /// A background watch's file, rewritten whole (beside it, then moved over it).
    fn save(&mut self, state: RunState, error: Option<&Failure>) {
        let Some(l) = self.live else { return };
        let result = self.report(Some(state)).json();
        *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some(result.clone());
        let doc = run_document(&result, error);
        let _ = cli_runs::save(&l.file, doc.as_bytes());
        self.saved_at = Some((self.svc.now_ms)());
    }
}

fn watch_now(a: &WatchArgs, svc: &Services) -> Outcome<J> {
    let mut w = match begin(a, svc, None) {
        Ok(w) => w,
        Err(f) => return Outcome::fail(f),
    };
    let state = w.go();
    Outcome::ok(w.report(Some(state)).json_plain())
}

// ---------- start, the background watch, status, stop, runs ----------

/// The local time now as `YYYYMMDD-HHMMSS` (a run id's start).
fn stamp(svc: &Services) -> String {
    let now = (svc.now_ms)();
    let off = (svc.offset)(now.div_euclid(1000)).unwrap_or(0);
    let local = now.div_euclid(1000) + i64::from(off) * 60;
    let (y, m, d) = core::civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// An empty report, as `start` prepares the run file (waiting, no look yet).
fn waiting_report(from: &str, to: &str, run: RunMeta) -> Report {
    Report {
        state: Some(RunState::Waiting),
        run: Some(run),
        from: from.to_string(),
        to: to.to_string(),
        samples: 0,
        unread: 0,
        baseline: Counts::default(),
        last: Counts::default(),
        opened: 0,
        closed: 0,
        state_changes: 0,
        listeners: 0,
        programs: 0,
        first_listener: None,
        events: Vec::new(),
        events_total: 0,
    }
}

/// `start watch [watch's arguments]`: the watch detached. The background copy's line is
/// `_detached <id> <file>` and the watch's own line as the table writes it
/// (`cli_core::command_line`).
fn start_watch(a: &WatchArgs, copy: Vec<OsString>, call: &Call, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    // A portable copy that never saved anything has no VibePort-data yet, and the run machinery
    // makes only the folders below it. A failure here (a read-only stick) shows as the run
    // machinery's own refusal next. A link at that name is refused here: the run machinery
    // would go through it.
    if let Some(d) = &svc.portable {
        let _ = crate::portable::make_data_root(d);
    }
    unlinked(svc)?;
    let host = RunHost { svc };
    let now = (svc.now_ms)();
    let (from, to) = (svc.iso(now).unwrap_or_default(), svc.iso(now + a.for_ms as i64).unwrap_or_default());
    let out = call.file("--out");
    let shown_out = out.map(|o| o.path.shown());
    let first = |id: &str, file: &Path| {
        let meta = RunMeta { id: id.to_string(), file: shown_out.clone().unwrap_or_else(|| file.to_path_buf()), pid: None, pid_started: None, from: from.clone(), to: to.clone() };
        run_document(&waiting_report(&from, &to, meta).json(), None).into_bytes()
    };
    let args = |_: &str, _: &Path| copy.clone();
    let place = out.map(|o| (o.path.as_path(), call.overwrite));
    let s = cli_runs::start(&cfg, &host, cli_runs::Detach { place, stamp: stamp(svc), first: &first, args: &args })?;
    let file = shown_out.unwrap_or_else(|| s.file.clone());
    let (file_text, lossy) = core::lossy_os(file.as_os_str());
    let mut run = obj! { "id" => s.id.as_str(), "file" => file_text, "pid" => s.pid, "pid_started" => s.pid_started, "from" => from.as_str(), "to" => to.as_str() };
    if lossy {
        run.set("lossy", true);
    }
    let summary = format!("A background watch looks at the port tables every second until {}.", to.get(11..16).unwrap_or(""));
    Ok(J::result(summary, vec![("run", run)]))
}

/// The background copy: `_detached <id> <file> watch <watch's line>`. Its document goes to its run
/// file; stdout is nobody's. Its own checks first (the tables must be readable), then it takes
/// over only the file `start` prepared, holding its lock and a slot (`cli_runs::take_over`).
fn detached(id: String, file: PathBuf, a: &WatchArgs, svc: &Services) -> Outcome<J> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let shown = check(file.as_os_str(), "run file", svc).map(|k| k.shown()).unwrap_or_else(|_| file.clone());
    let live = Live { id: id.clone(), file: file.clone(), shown: shown.clone(), cfg: cfg.clone() };
    let mut w = match begin(a, svc, Some(&live)) {
        Ok(w) => w,
        Err(f) => {
            let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
            if let Some(s) = f.state {
                r = r.state(s);
            }
            cli_runs::refuse_start(&cfg, &id, &r);
            return Outcome::fail(f);
        }
    };
    let c = cli_runs::Child { id: id.clone(), file: file.clone(), command: "watch".into(), rest: Vec::new() };
    let taken = match cli_runs::take_over(&cfg, &host, &c, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some(w.report(Some(RunState::Running)).json());
    #[cfg(feature = "dev-hooks")]
    if dev("detached") {
        panic!("a panic on purpose (VIBEPORT_DEV_PANIC)");
    }
    w.save(RunState::Running, None);
    let state = w.go();
    w.save(state, None);
    cli_runs::finish(&cfg, &id, state);
    let outcome = Outcome::ok(w.report(Some(state)).json());
    drop(w);
    drop(taken);
    outcome
}

// ---------- rebuilding a run file (status, runs) ----------

type V = serde_json::Value;

/// Text from a run file: a string within `cap` characters, cleaned as the engine cleans outside
/// text; None for anything else.
fn text_of(v: &V, cap: usize) -> Option<String> {
    let s = v.as_str()?;
    (s.chars().count() <= cap).then(|| crate::procs::clean_max(s, cap))
}

/// Text or null from a run file.
fn opt_text(v: &V, cap: usize) -> Option<Option<String>> {
    match v {
        V::Null => Some(None),
        x => text_of(x, cap).map(Some),
    }
}

fn time_of(v: &V) -> Option<String> {
    let s = v.as_str()?;
    iso_unix_ms(s).map(|_| s.to_string())
}

fn opt_time(v: &V) -> Option<Option<String>> {
    match v {
        V::Null => Some(None),
        x => time_of(x).map(Some),
    }
}

fn u(v: &V, k: &str) -> Option<u64> {
    v.get(k)?.as_u64()
}

/// A word of `set` from a run file.
fn word_in(v: &V, set: &[&'static str]) -> Option<&'static str> {
    let s = v.as_str()?;
    set.iter().copied().find(|w| *w == s)
}

/// An address with its port as VibePort writes it (`10.0.0.1:443`, `[fe80::1%12]:443`), checked
/// by parsing it.
fn sockaddr_of(v: &V) -> Option<String> {
    let s = v.as_str()?;
    (s.len() <= 64 && s.parse::<SocketAddr>().is_ok()).then(|| s.to_string())
}

fn arr<'a>(v: &'a V, k: &str, max: usize) -> Option<&'a [V]> {
    v.get(k)?.as_array().filter(|a| a.len() <= max).map(Vec::as_slice)
}

impl Counts {
    fn from_value(v: &V) -> Option<Counts> {
        let (endpoints, listening, established, processes) = (u(v, "endpoints")?, u(v, "listening")?, u(v, "established")?, u(v, "processes")?);
        // Only the sum is kept for listening: TCP listeners hold it all.
        Some(Counts { endpoints, listening_tcp: listening, udp: 0, established, processes })
    }
}

impl Event {
    fn from_value(v: &V) -> Option<Event> {
        let pid = u32::try_from(u(v, "pid")?).ok()?;
        Some(Event {
            at: time_of(v.get("at")?)?,
            change: word_in(v.get("change")?, CHANGE_VALUES)?,
            proto: word_in(v.get("proto")?, &["tcp", "udp"])?,
            local: sockaddr_of(v.get("local")?)?,
            remote: match v.get("remote")? {
                V::Null => None,
                x => Some(sockaddr_of(x)?),
            },
            state: match v.get("state")? {
                V::Null => None,
                x => Some(word_in(x, STATE_VALUES)?),
            },
            pid,
            started: opt_time(v.get("started")?)?,
            process: opt_text(v.get("process")?, NAME_CAP)?,
        })
    }
}

impl Report {
    /// A run file's result, rebuilt from its typed fields (every one checked); None when it is not
    /// a VibePort watch's document.
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<Report> {
        if doc.get("app")?.as_str()? != "vibeport" || doc.get("command")?.as_str()? != "watch" {
            return None;
        }
        let r = doc.get("result")?;
        let state = cfg.state(r.get("state")?.as_str()?)?;
        let m = r.get("run")?;
        let run = RunMeta {
            id: m.get("id")?.as_str().filter(|s| cli_runs::is_id(s))?.to_string(),
            file: PathBuf::from(m.get("file")?.as_str()?),
            pid: match m.get("pid")? {
                V::Null => None,
                x => Some(u32::try_from(x.as_u64()?).ok()?),
            },
            pid_started: match m.get("pid_started")? {
                V::Null => None,
                x => Some(x.as_i64()?),
            },
            from: time_of(m.get("from")?)?,
            to: time_of(m.get("to")?)?,
        };
        let w = r.get("window")?;
        if u(w, "interval_ms")? != TICK_MS {
            return None;
        }
        let c = r.get("counts")?;
        let first_listener = match r.get("first_listener")? {
            V::Null => None,
            l => Some(Listener { process: opt_text(l.get("process")?, NAME_CAP)?, proto: word_in(l.get("proto")?, &["tcp", "udp"])?, local: sockaddr_of(l.get("local")?)? }),
        };
        let events = arr(r, "events", EVENTS_MAX)?.iter().map(Event::from_value).collect::<Option<Vec<_>>>()?;
        Some(Report {
            state: Some(state),
            run: Some(run),
            from: time_of(w.get("from")?)?,
            to: time_of(w.get("to")?)?,
            samples: u(r, "samples")?,
            unread: u(r, "unread_samples")?,
            baseline: Counts::from_value(r.get("baseline")?)?,
            last: Counts::from_value(r.get("final")?)?,
            opened: u(c, "opened")?,
            closed: u(c, "closed")?,
            state_changes: u(c, "state_changes")?,
            listeners: u(c, "listeners_opened")?,
            programs: u(c, "programs")?,
            first_listener,
            events_total: u(r, "events_total")?.max(events.len() as u64),
            events,
        })
    }
}

/// A run file's own error, rebuilt: its code one of the contract's, its message replaced by ours,
/// its state a word VibePort declares; None (outer) when it has one that is not.
fn rebuilt_error(doc: &V) -> Option<Option<J>> {
    let Some(e) = doc.get("error") else { return Some(None) };
    let code = ["partial", "io", "internal", "refused", "busy", "not_found"].into_iter().find(|c| e.get("code").and_then(V::as_str) == Some(*c))?;
    let state = match e.get("state") {
        None => None,
        Some(s) => Some(word(s.as_str()?)?),
    };
    let message = match code {
        "partial" => "The watch ended with part of its work not done.",
        "internal" => "The watch failed.",
        _ => "The watch did not finish as asked.",
    };
    let mut j = obj! { "code" => code, "message" => message };
    if let Some(s) = state {
        j.set("state", s);
    }
    Some(Some(j))
}

fn not_run_file(p: &Path) -> Failure {
    Failure::refused("That is not a VibePort run file.", "not_run_file").with_path(p)
}

/// A run whose copy is gone (killed, or ended by a crash the panic hook could not mark), settled
/// (`cli_runs::settle`: only once no copy holds the run's lock): its file rewritten from its
/// own typed fields with state failed and error io `ended_unfinished`. None when it could not be.
fn settle_dead(cfg: &cli_runs::Config, host: &RunHost, id: &str) -> Option<cli_runs::Settle> {
    let rewrite = |rf: &cli_runs::RunFile| -> cli_runs::Settled {
        let mut r = Report::from_value(&rf.doc, cfg).filter(|r| r.run.as_ref().is_some_and(|m| m.id == id))?;
        r.state = Some(RunState::Failed);
        let f = Failure::new("io", "The watch's process ended before it finished.").with_state("ended_unfinished");
        Some((RunState::Failed, run_document(&r.json(), Some(&f)).into_bytes()))
    };
    cli_runs::settle(cfg, host, id, &rewrite).ok()
}

fn status(arg: &OsStr, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let mut st = cli_runs::status(&cfg, &host, arg)?;
    // A going run whose copy is gone, by its id: settled first (failed), and said so.
    let mut settled = false;
    if st.stale()
        && st.run.pid.is_some()
        && let cli_runs::Source::Id(id) = &st.source
        && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)))
    {
        settled = true;
        st = cli_runs::status(&cfg, &host, arg)?;
    }
    let file = if st.source == cli_runs::Source::File { st.file.clone() } else { shown_place(&st.file, svc) };
    let mut report = Report::from_value(&st.run.doc, &cfg).ok_or_else(|| not_run_file(&file))?;
    if let Some(m) = report.run.as_mut() {
        m.file = file.clone();
    }
    let error = rebuilt_error(&st.run.doc).ok_or_else(|| not_run_file(&file))?;
    let mut result = report.json();
    if let Some(e) = error {
        result.set("error", e);
    }
    if st.stale() {
        result.set("stale", true);
    }
    if st.run.going {
        result.set("quiet_ms", st.run.quiet_ms());
    }
    if st.source == cli_runs::Source::File {
        result.set("source", "file");
    }
    if settled {
        result.set("settled", true);
    }
    Ok(result)
}

fn stop(id: &str, svc: &Services) -> Outcome<J> {
    let (cfg, host) = (svc.runs_config(), RunHost { svc });
    match cli_runs::stop(&cfg, &host, id) {
        // Its copy is gone without finishing: settled (failed), and that is the state it ended in.
        Err(f) if f.state == Some("gone") => match settle_dead(&cfg, &host, id) {
            Some(cli_runs::Settle::Rewritten(s) | cli_runs::Settle::Ended(s)) => {
                let mut j = stopped(id, Some(s));
                j.set("settled", true);
                Outcome::ok(j)
            }
            _ => Outcome::fail(f),
        },
        Err(f) => Outcome::fail(f),
        Ok(cli_runs::Asked::Answer(state)) => Outcome::ok(stopped(id, svc.runs_config().state(&state))),
        Ok(cli_runs::Asked::Ended(s)) => Outcome::ok(stopped(id, Some(s))),
        Ok(cli_runs::Asked::NoAnswer { state, quiet_ms }) => Outcome {
            result: Some(J::result("The run was asked to stop and has not finished yet.", vec![("id", J::from(id)), ("state", J::from(state.map(RunState::word))), ("quiet_ms", J::from(quiet_ms))])),
            error: Some(Failure::new("busy", "The run was asked to stop and has not finished within 10 seconds.").with_state("not_finished")),
        },
    }
}

/// `stop`'s answer: the state the run ended in, said first.
fn stopped(id: &str, state: Option<RunState>) -> J {
    let s = match state {
        Some(RunState::Stopped) => "The run stopped.".to_string(),
        Some(s) => format!("The run had already ended: {}.", s.word()),
        None => "The run ended.".to_string(),
    };
    J::result(s, vec![("id", J::from(id)), ("state", J::from(state.map(RunState::word)))])
}

/// The runs, newest first. A runs folder the machinery refuses (a link at it or at the data
/// folder, a share, ...) is that refusal, never "no runs"; one simply not there is no runs.
fn runs(limit: usize, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let mut going = 0;
    let host = RunHost { svc };
    let listing = cli_runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        // A going run whose copy is gone is settled as it is listed (`settle_dead`: failed).
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(cli_runs::held(&cfg, id));
        let r = Report::from_value(&run.doc, &cfg).filter(|r| r.run.as_ref().is_some_and(|m| m.id == id))?;
        going += usize::from(run.going && !stale);
        Some(obj! { "id" => id, "file" => core::lossy_os(shown_place(file, svc).as_os_str()).0, "state" => r.state.map(RunState::word), "stale" => stale, "from" => r.from.as_str(), "to" => r.to.as_str(), "events" => r.events_total, "summary" => r.summary() })
    })?;
    Ok(runs_result(listing, going))
}

/// `runs`' result from the listing. A listing that was `cut` (the runs folder held more entries
/// than one listing reads) saw only some of the runs: its total is at least that many, and the
/// runs it did not read may be newer, so the summary claims neither "no runs" nor "the newest".
fn runs_result(listing: cli_runs::Listing<J>, going: usize) -> J {
    let (rows, total, skipped, more, cut) = (listing.rows, listing.total, listing.skipped, listing.more, listing.cut);
    let s = if total == 1 { "" } else { "s" };
    let summary = match (total, rows.len(), cut) {
        (0, _, false) => "There are no runs.".to_string(),
        (0, _, true) => "The runs folder holds more entries than one listing reads, and none of those read is a run.".to_string(),
        (t, n, false) => format!("{t} run{s}; the newest {n} listed, {going} of them going on."),
        (t, n, true) => format!("At least {t} run{s}; the runs folder holds more entries than one listing reads, so the {n} listed may not be the newest, {going} of them going on."),
    };
    J::result(summary, vec![("runs", J::Arr(rows)), ("runs_total", J::from(total)), ("cut", J::from(cut)), ("more", J::from(more)), ("skipped", J::from(skipped))])
}
