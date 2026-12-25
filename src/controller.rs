//! The window's brain, on the UI thread. Every second (Ports tab, not paused) it asks a worker
//! for the tables and the process list; the answer comes back through the inbox and one wake-up.
//! Facts that need a process handle (path, command line, user, may it be ended), lock checks,
//! reverse DNS and End process all run on workers too: nothing triggered by input waits on
//! Windows here. The .slint files lay out what it hands them; every word is chosen here or in
//! `view`.

use crate::check::{Dot, Fetched, Local, Release, Rows};
use crate::diff::{Key, Mark, Tracker};
use crate::filter::Filter;
use crate::guard::{self, Candidate};
use crate::locks::{Held, Report};
use crate::names::Names;
use crate::os::{Os, OsDns};
use crate::portable::Mode;
use crate::prefs::{Change, Store};
use crate::procs::{Facts, FactCache, Proc};
use crate::tables::{Endpoint, Proto, TcpState};
use crate::view::{self, Col, Line, Toggles};
use crate::reserved::{Bind, PortState, Reserve, Snapshot};
use crate::{AppWindow, CheckDot, CheckRow, EndpointLine, HolderRow, LockInfo, PortAnswer, PortRow, Prefs, ProcDetail, RangeLine, ReservedInfo, SORT_NAMES, Theme, ToastItem, ToastKind};
use slint::platform::Key as K;
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError, channel};

/// How often the Ports tab looks at the tables.
pub const REFRESH_MS: u64 = 1000;
/// Endpoints of one process listed in its detail panel.
const ENDPOINTS_SHOWN: usize = 200;

pub const TAB_PORTS: i32 = 0;
pub const TAB_RESERVED: i32 = 1;
pub const TAB_LOCKS: i32 = 2;
/// The tabs as prefs.json spells them (in their order).
const TAB_NAMES: [&str; 3] = ["ports", "reserved", "locks"];

/// How often the reserved ranges are read while they are looked at (the Reserved tab, or a
/// port question on Ports).
pub const RESERVED_EVERY_MS: u64 = 60_000;
/// Entering the Reserved tab or a new port question reads them again when older than this.
pub const RESERVED_FRESH_MS: u64 = 10_000;
/// UDP's state for "usable?" while the endpoint tables are unread (UDP is never bound, so no bind can say it is free).
const UDP_UNREAD: &str = "the tables could not be read";
const UDP_NOT_YET: &str = "the tables are not read yet";

/// A file or folder picker over the window (owner HWND, folder?, done).
pub type Pick = Box<dyn Fn(Option<isize>, bool, Box<dyn FnOnce(Option<PathBuf>) + Send>)>;
/// An action's work (End process, Restart Explorer), run off the UI thread.
pub type Work = Box<dyn FnOnce() + Send>;
/// The endpoints and the processes behind them, or why not.
type PortsRead = Result<(Vec<Endpoint>, Vec<Proc>), String>;
/// A lock check's answer for its check number: who holds the path, or why not.
type LockRead = (u64, Result<(Report, Vec<Proc>), String>);
/// Asks the ports worker for a read (with the focused process, if any).
type PortsTx = mpsc::Sender<Option<(u32, u64)>>;

/// What the controller needs from the outside world; the tests hand it fakes.
pub struct Services {
    pub os: Arc<dyn Os>,
    /// Tests: no threads anywhere (every answer inline).
    pub manual: bool,
    /// From any thread: run `App::pump` on the UI thread soon.
    pub wake: Arc<dyn Fn() + Send + Sync>,
    /// Milliseconds since some start (the row marks' clock).
    pub clock: Box<dyn Fn() -> u64>,
    pub copy: Box<dyn Fn(&str) -> bool>,
    pub reveal: Box<dyn Fn(&Path)>,
    pub pick: Pick,
    pub own_pid: u32,
    /// Manual mode: runs an action's work (End process, Restart Explorer); a test may hold it
    /// back to see the window while it runs. None: at once.
    pub act: Option<Box<dyn Fn(Work)>>,
    /// A web page in the browser (About's link).
    pub open_url: Box<dyn Fn(&str)>,
    /// The install check's offline half, on its worker: this copy's files, their signatures and
    /// hashes (`trust::inspect_from`; true: installed, so the uninstaller too).
    pub inspect: Fetcher<bool, Local>,
    /// The install check's online half, on its worker: the release list at a path on the site,
    /// waited for at most `release.wait`. Only `main` hands in the real one (the exe's
    /// `net::fetch_release_list`, in no test build); the tests hand in fakes.
    pub fetch: Fetcher<str, Fetched>,
    /// What the check holds the list to: the app, its version, the list's key, the code signer.
    pub release: Release,
    /// Installed, or a portable copy (settings beside the exe, or in memory on a read-only stick).
    pub mode: Mode,
}

/// A blocking call the check's worker makes.
pub type Fetcher<A, R> = Arc<dyn Fn(&A) -> R + Send + Sync>;

impl Services {
    /// The real services. `fetch` is the release-list fetcher: `main` hands in the exe's
    /// `net::fetch_release_list`, and is the only place that names it.
    pub fn system(wake: Arc<dyn Fn() + Send + Sync>, fetch: Fetcher<str, Fetched>, mode: Mode) -> Services {
        // The exe's identity as this process started from it, taken now, before an install
        // could replace it, and handed to every check.
        let started = crate::trust::exe_identity();
        let t0 = std::time::Instant::now();
        Services {
            os: Arc::new(crate::os::RealOs),
            manual: false,
            wake,
            clock: Box::new(move || t0.elapsed().as_millis() as u64 + 1),
            copy: Box::new(|t| crate::host::copy_text(t).is_ok()),
            reveal: Box::new(|p| {
                let _ = crate::host::reveal(p, true);
            }),
            pick: Box::new(|owner, folder, done| {
                let title = if folder { "Pick a folder to check" } else { "Pick a file to check" };
                crate::dialogs::pick(owner, folder, title, None, done)
            }),
            own_pid: std::process::id(),
            act: None,
            // The shell can take a moment: never on the window's thread.
            open_url: Box::new(|u| {
                let u = u.to_string();
                std::thread::spawn(move || {
                    let _ = crate::host::open_url(&u);
                });
            }),
            inspect: Arc::new(move |installed: &bool| crate::trust::inspect_from(started, &crate::trust::own_exe(), *installed)),
            fetch,
            release: Release::this(),
            mode,
        }
    }
}

/// How often the window looks whether a running check has its answer.
const CHECK_POLL_MS: u64 = 50;

/// What Windows records of any program it runs, said in the Portable chip's tip.
const PORTABLE_TRACE: &str = "Nothing goes to this PC's profile or registry, but Windows still records that a program ran (Prefetch, recent-programs lists), and Restart Manager, which tells who holds a file, leaves a short-lived note in the registry.";

/// `fetch` on a thread of its own, waited for at most `deadline` (FETCH_DEADLINE):
/// past it the answer is `TimedOut`, whatever the site or a proxy is doing, and the thread is
/// left to end by itself (the real fetcher's read loop stops at the same deadline, and WinHTTP's
/// own timeouts bound each step); its late answer goes nowhere.
fn fetch_within(fetch: Fetcher<str, Fetched>, path: String, deadline: Duration) -> Fetched {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(fetch(&path));
    });
    match rx.recv_timeout(deadline) {
        Ok(f) => f,
        Err(RecvTimeoutError::Timeout) => Fetched::TimedOut,
        Err(RecvTimeoutError::Disconnected) => Fetched::Failed("the fetch stopped before it answered".into()),
    }
}

/// What workers hand back to the UI thread.
#[derive(Default)]
struct Inbox {
    ports: Option<PortsRead>,
    facts: Vec<(u32, u64, Facts)>,
    lock: Option<LockRead>,
    done: Vec<Done>,
    picked: Vec<PathBuf>,
    /// The prefs thread set a garbled prefs.json aside.
    prefs_aside: bool,
    /// A read of the reserved ranges, with the number of the read it answers.
    reserved: Option<(u64, Snapshot)>,
    /// A test bind (its number, the port, TCP's and UDP's answers).
    bind: Option<(u64, u16, [Bind; 2])>,
}

impl Inbox {
    // A newer answer can already be waiting for the UI when an older worker finishes.
    fn publish_bind(&mut self, seq: u64, port: u16, result: [Bind; 2]) {
        if self.bind.as_ref().is_none_or(|(pending, _, _)| *pending < seq) {
            self.bind = Some((seq, port, result));
        }
    }
}

fn refused_bind_note(reserve: Option<&Reserve>) -> String {
    match reserve {
        None => "Checking whether Windows reserves it…".into(),
        Some(Reserve::Unknown(e)) => format!("Whether Windows reserves it could not be read ({}): a reservation there would explain it.", crate::procs::clean(e)),
        Some(Reserve::No) => "No reserved range holds it: another program holds it exclusively, or a policy blocks it.".into(),
        Some(Reserve::Yes { .. }) => "Windows reserves this port.".into(),
    }
}

/// The last test bind of the port asked about.
#[derive(Clone, Debug, Default)]
struct Bound {
    port: u16,
    seq: u64,
    /// TCP's and UDP's answers (UDP's always free: it is not bound, its table is the answer);
    /// the last ones for this port while it is tried again.
    result: Option<[Bind; 2]>,
    /// Whether the tables showed TCP and UDP in use when it was tried (a change tries again).
    in_use: [bool; 2],
}

/// A change to the prefs, kept by the store until it is written and put onto the newest prefs
/// on disk right before each write (an absolute setter: it may be applied more than once); the
/// sender, when there is one, hears when the store has it.
type PrefsChange = (Change<Prefs>, Option<mpsc::Sender<()>>);

enum Done {
    Ended { name: String, pid: u32, result: Result<(), String>, tab: i32 },
    Explorer { result: Result<(), String> },
}

/// The action a confirm dialog waits to do.
#[derive(Clone, Debug, PartialEq)]
enum Action {
    End { pid: u32, start: u64, name: String, tab: i32 },
    Explorer { pid: u32, start: u64 },
}

#[derive(Default)]
struct State {
    prefs: Prefs,
    tab: i32,
    paused: bool,
    tracker: Tracker,
    procs: HashMap<u32, Proc>,
    have_tables: bool,
    table_error: Option<String>,
    /// When the tables last came (FILETIME), for the paused status line.
    updated: u64,
    ports_busy: bool,
    /// F5 while paused: the next answer is taken, then it stays paused.
    take_next: bool,
    facts: FactCache,
    facts_pending: HashSet<(u32, u64)>,
    filter: Filter,
    toggles: Toggles,
    col: Col,
    asc: bool,
    /// The rows on screen, in order (a click hands back an index into this).
    frame: Vec<Key>,
    selected: Option<Key>,
    /// The process in the Ports detail panel: the selected row's, kept when its row goes.
    focus: Option<(u32, u64)>,
    scroll_seq: i32,
    // ---- locks ----
    lock_seq: u64,
    lock_path: Option<PathBuf>,
    checking: bool,
    report: Option<Result<Report, String>>,
    /// The process list as of the last check (names the holders).
    lock_procs: HashMap<u32, Proc>,
    checked_at: u64,
    holders: Vec<(u32, u64)>,
    holder_sel: Option<(u32, u64)>,
    lock_scroll_seq: i32,
    // ---- reserved ports ----
    reserved: Option<Snapshot>,
    /// The read running (its number); an answer for another number does nothing.
    reserved_busy: Option<u64>,
    reserved_seq: u64,
    /// F5 while a read ran: one more read when it lands (the one running may predate the
    /// change the user is looking for).
    reserved_again: bool,
    /// When the last read came: the clock's ms (for "older than") and a FILETIME (the status).
    reserved_at: Option<u64>,
    reserved_time: u64,
    /// The port the filter last asked about (a new question reads again when old).
    question: Option<u16>,
    bind_seq: u64,
    bound: Option<Bound>,
    // ---- dialogs, toasts ----
    pending: Option<Action>,
    acting: bool,
    toasts: Vec<ToastItem>,
    toast_seq: i32,
    /// Per toast: its newest timer's number (older ones do nothing) and its full time (ms).
    toast_time: HashMap<i32, (u64, u64)>,
    /// The install check: its number (an answer for another one does nothing), and while it
    /// runs, where its answer comes from.
    check_seq: u64,
    check_rx: Option<Receiver<(u64, Rows)>>,
}

pub struct App {
    ui: Weak<AppWindow>,
    svc: Services,
    store: Store<Prefs>,
    names: Names,
    inbox: Arc<Mutex<Inbox>>,
    /// The current lock check (older ones stop at their next folder and are dropped).
    lock_now: Arc<AtomicU64>,
    st: RefCell<State>,
    rows: Rc<VecModel<PortRow>>,
    endpoints: Rc<VecModel<EndpointLine>>,
    holders: Rc<VecModel<HolderRow>>,
    ranges: Rc<VecModel<RangeLine>>,
    toasts: Rc<VecModel<ToastItem>>,
    timer: Timer,
    /// Every minute: the reserved ranges again, while someone looks at them.
    reserved_timer: Timer,
    ports_tx: RefCell<Option<PortsTx>>,
    /// Manual mode: the process list's watch (the worker keeps its own).
    watch: RefCell<crate::os::ProcWatch>,
    facts_tx: RefCell<Option<mpsc::Sender<(u32, u64)>>>,
    /// Facts asked again (a part could not be read): a worker of their own.
    retry_tx: RefCell<Option<mpsc::Sender<(u32, u64)>>>,
    elevated: bool,
    windows_dir: PathBuf,
    /// The prefs thread: changes go in here (reading prefs.json is the disk too: a profile on
    /// a share that does not answer). Exit waits for it (`close_prefs`).
    prefs_tx: RefCell<Option<mpsc::Sender<PrefsChange>>>,
    prefs_thread: RefCell<Option<std::thread::JoinHandle<()>>>,
    /// Restart Explorer's thread: exit waits for it (`finish_restart`).
    restart_thread: RefCell<Option<std::thread::JoinHandle<()>>>,
    pumping: Cell<bool>,
    check_rows: Rc<VecModel<CheckRow>>,
    check_timer: Timer,
    me: RefCell<std::rc::Weak<App>>,
}

/// Whether an open endpoint in the tables has `port` as its local port: TCP's, UDP's.
fn in_use_now(t: &Tracker, port: u16) -> [bool; 2] {
    let has = |p: Proto| t.rows().any(|r| r.gone.is_none() && r.ep.proto == p && r.ep.local.port() == port);
    [has(Proto::Tcp), has(Proto::Udp)]
}

fn s(t: impl AsRef<str>) -> SharedString {
    t.as_ref().into()
}

fn key_is(text: &str, k: K) -> bool {
    let c: char = k.into();
    text.chars().eq(std::iter::once(c))
}

/// Bring a model in line with `rows`, touching only the rows that changed.
fn sync<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        if i < model.row_count() {
            if model.row_data(i).as_ref() != Some(&r) {
                model.set_row_data(i, r);
            }
        } else {
            model.push(r);
        }
    }
    while model.row_count() > n {
        model.remove(model.row_count() - 1);
    }
}

impl App {
    /// Wire the controller to a window made by `crate::window`.
    pub fn attach(ui: &AppWindow, store: Store<Prefs>, svc: Services) -> Rc<App> {
        let (prefs, aside) = store.load_at_start();
        let prefs = prefs.sanitized();
        let names = Names::new(Arc::new(OsDns(svc.os.clone())), svc.manual, svc.wake.clone());
        let elevated = svc.os.elevated();
        let windows_dir = svc.os.windows_dir();
        let tab = TAB_NAMES.iter().position(|t| *t == prefs.tab).unwrap_or(0) as i32;
        let st = State { tab, toggles: prefs.toggles(), col: prefs.col(), asc: prefs.asc, prefs, ..State::default() };
        let app = Rc::new(App {
            ui: ui.as_weak(),
            svc,
            store,
            names,
            inbox: Arc::default(),
            lock_now: Arc::default(),
            st: RefCell::new(st),
            rows: Rc::new(VecModel::default()),
            endpoints: Rc::new(VecModel::default()),
            holders: Rc::new(VecModel::default()),
            ranges: Rc::new(VecModel::default()),
            toasts: Rc::new(VecModel::default()),
            timer: Timer::default(),
            reserved_timer: Timer::default(),
            ports_tx: RefCell::new(None),
            watch: RefCell::default(),
            facts_tx: RefCell::new(None),
            retry_tx: RefCell::new(None),
            elevated,
            windows_dir,
            prefs_tx: RefCell::new(None),
            prefs_thread: RefCell::new(None),
            restart_thread: RefCell::new(None),
            pumping: Cell::new(false),
            check_rows: Rc::new(VecModel::default()),
            check_timer: Timer::default(),
            me: RefCell::new(std::rc::Weak::new()),
        });
        *app.me.borrow_mut() = Rc::downgrade(&app);
        app.start_prefs();
        ui.set_rows(ModelRc::from(app.rows.clone()));
        ui.set_endpoints(ModelRc::from(app.endpoints.clone()));
        ui.set_holders(ModelRc::from(app.holders.clone()));
        ui.set_ranges(ModelRc::from(app.ranges.clone()));
        ui.set_toasts(ModelRc::from(app.toasts.clone()));
        ui.set_check_rows(ModelRc::from(app.check_rows.clone()));
        app.show_rows(&Rows::idle());
        // About's version line.
        let bits = if cfg!(target_pointer_width = "64") { "64-bit" } else { "32-bit" };
        let how = if app.svc.mode.portable() { "portable" } else { "installed for you" };
        ui.set_about_line(s(format!("version {} · {bits} · {how}", crate::VERSION)));
        // The Portable chip: where the settings are, and what Windows records anyway.
        ui.set_portable(app.svc.mode.portable());
        let data = app.svc.mode.dir().map(|d| d.join(crate::portable::DATA).display().to_string()).unwrap_or_default();
        ui.set_portable_tip(s(match &app.svc.mode {
            Mode::Portable { .. } => format!("Settings are kept in {data}. {PORTABLE_TRACE}"),
            // A link is named as the reason: that folder may well be writable, and the saved
            // settings are still read through it.
            Mode::ReadOnly { link: None, .. } => format!("{data} cannot be written: settings are kept until VibePort closes. {PORTABLE_TRACE}"),
            Mode::ReadOnly { link: Some(l), .. } => format!("{} is a link, so VibePort writes nothing there: changes are kept until VibePort closes. {PORTABLE_TRACE}", l.display()),
            Mode::Installed => String::new(),
        }));
        ui.set_status_right(s(if elevated { "administrator" } else { "standard user" }));
        app.wire(ui);
        app.show_prefs();
        if let Some(a) = aside {
            app.toast(&format!("The settings file could not be read: kept as {}, defaults used.", a.display()), ToastKind::Error);
        }
        if matches!(app.svc.mode, Mode::ReadOnly { .. }) {
            app.toast("Portable, read-only: settings will not be kept.", ToastKind::Info);
        }
        app.tab_changed();
        app
    }

    fn wire(self: &Rc<Self>, ui: &AppWindow) {
        macro_rules! on {
            ($setter:ident, |$a:ident $(, $arg:ident)*| $body:expr) => {{
                let w = Rc::downgrade(self);
                ui.$setter(move |$($arg),*| {
                    let Some($a) = w.upgrade() else { return Default::default() };
                    $body
                });
            }};
        }
        on!(on_toggle_theme, |a| a.toggle_theme());
        on!(on_copy_text, |a, t| a.copy(&t, false));
        on!(on_toast_dismissed, |a, id| a.drop_toast(id));
        on!(on_toast_action, |a, id| a.drop_toast(id));
        on!(on_tab_picked, |a, i| a.tab_picked(i));
        on!(on_filter_edited, |a, t| a.filter_edited(&t));
        on!(on_pause_clicked, |a| a.pause_clicked());
        on!(on_toggle, |a, k, v| a.toggle(k, v));
        on!(on_sort, |a, c| a.sort_clicked(c));
        on!(on_row_clicked, |a, i| a.row_clicked(i));
        on!(on_holder_clicked, |a, i| a.holder_clicked(i));
        on!(on_reveal, |a| a.reveal());
        on!(on_copy_row, |a| a.copy_row(false));
        on!(on_end_clicked, |a| a.end_clicked());
        on!(on_explorer_clicked, |a| a.explorer_clicked());
        on!(on_lock_path_accepted, |a, t| a.lock_path_accepted(&t));
        on!(on_lock_path_edited, |a, _t| a.lock_path_edited());
        on!(on_browse, |a, folder| a.browse(folder));
        on!(on_recheck, |a| a.recheck());
        on!(on_read_reserved, |a| a.read_again());
        on!(on_copy_reserved, |a| a.copy_reserved(false));
        on!(on_confirm_accepted, |a| a.confirm_accepted());
        on!(on_confirm_cancelled, |a| a.confirm_cancelled());
        on!(on_dialogs_closed, |a| a.dialogs_closed());
        on!(on_key, |a, t, c, sh| a.key(&t, c, sh));
        on!(on_check_install, |a| a.check_install());
        on!(on_open_site, |a| (a.svc.open_url)(crate::check::SITE));
    }

    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    /// The status line, with `Portable · ` in front for a portable copy.
    fn portable_status(&self, status: String) -> String {
        if self.svc.mode.portable() && !status.is_empty() { format!("Portable · {status}") } else { status }
    }

    // ---------- About's install check ----------

    /// "Check this install": one at a time, on a worker (it reads the files and may go online);
    /// the window looks for the answer every CHECK_POLL_MS meanwhile and goes on. Closing About
    /// leaves it running: the answer lands in the rows, which About shows when it opens again.
    fn check_install(&self) {
        let Some(ui) = self.ui() else { return };
        let seq = {
            let mut st = self.st.borrow_mut();
            if st.check_rx.is_some() {
                return;
            }
            st.check_seq += 1;
            st.check_seq
        };
        let (tx, rx) = channel();
        self.st.borrow_mut().check_rx = Some(rx);
        ui.set_checking(true);
        let (inspect, fetch, release) = (self.svc.inspect.clone(), self.svc.fetch.clone(), self.svc.release.clone());
        // Installed: the uninstaller and the command line are checked too; a portable copy has
        // only its exe to compare.
        let installed = !self.svc.mode.portable();
        std::thread::spawn(move || {
            let local = inspect(&installed);
            // The exe updated or replaced under this one while it ran: nothing to compare.
            let rows = if local.replaced {
                crate::check::replaced_rows(&release, &local)
            } else {
                let fetched = fetch_within(fetch, crate::check::list_path(release.app), release.wait);
                crate::check::rows(&release, &local, fetched)
            };
            let _ = tx.send((seq, rows));
        });
        let w = self.me.borrow().clone();
        self.check_timer.start(TimerMode::Repeated, Duration::from_millis(CHECK_POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll_check();
            }
        });
    }

    /// The check's answer, once it is there: the rows, and the button back.
    fn poll_check(&self) {
        let got = {
            let st = self.st.borrow();
            let Some(rx) = st.check_rx.as_ref() else { return };
            match rx.try_recv() {
                Ok((seq, rows)) => Some((seq == st.check_seq).then_some(rows)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Some(Rows::stopped())),
            }
        };
        let Some(rows) = got else { return };
        self.check_timer.stop();
        self.st.borrow_mut().check_rx = None;
        if let Some(rows) = rows {
            self.show_rows(&rows);
        }
        if let Some(ui) = self.ui() {
            ui.set_checking(false);
            ui.set_checked(true);
        }
    }

    fn show_rows(&self, rows: &Rows) {
        let dot = |d: Dot| match d {
            Dot::Idle => CheckDot::Idle,
            Dot::Ok => CheckDot::Ok,
            Dot::Warn => CheckDot::Warn,
            Dot::Danger => CheckDot::Danger,
        };
        let all: Vec<CheckRow> = rows.all().iter().map(|(name, r)| CheckRow { name: s(name), text: s(&r.text), dot: dot(r.dot) }).collect();
        self.check_rows.set_vec(all);
    }

    fn me(&self) -> std::rc::Weak<App> {
        self.me.borrow().clone()
    }

    /// One change to the prefs: in memory at once, and by the prefs thread onto the newest
    /// saved ones (another instance's choices survive; nothing is written while the file cannot
    /// be read, so a window that started blind never writes its defaults over it). The window's
    /// thread never reads prefs.json for it, and never takes a later read over its own state, so
    /// no change is lost or shown undone. `change` sets, never toggles. Manual mode (the tests)
    /// waits until the store has it.
    fn save_prefs(&self, change: impl Fn(&mut Prefs) + Send + Sync + 'static) {
        change(&mut self.st.borrow_mut().prefs);
        let (ack, heard) = if self.svc.manual {
            let (a, h) = mpsc::channel();
            (Some(a), Some(h))
        } else {
            (None, None)
        };
        let sent = self.prefs_tx.borrow().as_ref().is_some_and(|tx| tx.send((Arc::new(change), ack)).is_ok());
        if sent && let Some(h) = heard {
            let _ = h.recv();
            self.pump();
        }
    }

    fn start_prefs(&self) {
        let (tx, rx) = mpsc::channel::<PrefsChange>();
        let (store, inbox, wake) = (self.store.clone(), self.inbox.clone(), self.svc.wake.clone());
        let h = std::thread::spawn(move || {
            while let Ok((f, ack)) = rx.recv() {
                store.change(Arc::new(move |p: &mut Prefs| {
                    *p = std::mem::take(p).sanitized();
                    f(p);
                }));
                if store.take_garbled() {
                    inbox.lock().unwrap().prefs_aside = true;
                    wake();
                }
                if let Some(a) = ack {
                    let _ = a.send(());
                }
            }
        });
        *self.prefs_tx.borrow_mut() = Some(tx);
        *self.prefs_thread.borrow_mut() = Some(h);
    }

    /// At exit (and when a test's window goes): the changes still queued go to the store first
    /// (at most two seconds), which then writes what is unwritten onto the file as it is now, on
    /// a thread of its own, waited for at most two seconds too: a prefs file on a share that
    /// stopped answering never holds the window's thread for good (as in VibePing).
    /// A prefs thread still busy then is not waited for: at exit the process ends it,
    /// and the changes it had not written are lost, unsaid. A file that still cannot be read gets
    /// nothing (the change is lost, the other instance's prefs are not).
    pub fn close_prefs(&self) {
        self.prefs_tx.borrow_mut().take();
        let limit = Duration::from_secs(2);
        if let Some(h) = self.prefs_thread.borrow_mut().take() {
            let start = std::time::Instant::now();
            while !h.is_finished() && start.elapsed() < limit {
                std::thread::sleep(Duration::from_millis(2));
            }
            if !h.is_finished() {
                return;
            }
            let _ = h.join();
        }
        let store = self.store.clone();
        let (tx, rx) = channel::<()>();
        std::thread::spawn(move || {
            store.flush();
            let _ = tx.send(());
        });
        let _ = rx.recv_timeout(limit);
    }

    /// At exit: a Restart Explorer still under way is waited for, so closing the window never
    /// leaves the PC without its desktop and taskbar (Explorer ended, and nobody left to start it
    /// again). Its own waits bound this one (`os::explorer_back`: a few seconds as a rule, about 45 at most).
    pub fn finish_restart(&self) {
        if let Some(h) = self.restart_thread.borrow_mut().take() {
            let _ = h.join();
        }
    }

    fn show_prefs(&self) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        ui.set_tab(st.tab);
        ui.set_opt_listening(st.toggles.listening);
        ui.set_opt_loopback(st.toggles.hide_loopback);
        ui.set_opt_family(st.toggles.family as i32);
        ui.set_opt_proto(st.toggles.proto as i32);
        ui.set_opt_names(st.prefs.names);
        ui.set_sort_col(st.col.index());
        ui.set_sort_asc(st.asc);
        ui.set_paused(st.paused);
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else { return };
        let theme = ui.global::<Theme>();
        let dark = !theme.get_dark();
        theme.set_dark(dark);
        self.save_prefs(move |p| p.theme = Some(if dark { "dark" } else { "light" }.into()));
    }

    // ---------- the inbox ----------

    /// Everything the workers handed back (called on the UI thread by `wake`, and inline in
    /// manual mode).
    pub fn pump(&self) {
        if self.pumping.replace(true) {
            return;
        }
        loop {
            let (ports, facts, lock, done, picked, aside, reserved, bind) = {
                let mut ib = self.inbox.lock().unwrap();
                (ib.ports.take(), std::mem::take(&mut ib.facts), ib.lock.take(), std::mem::take(&mut ib.done), std::mem::take(&mut ib.picked), std::mem::take(&mut ib.prefs_aside), ib.reserved.take(), ib.bind.take())
            };
            if aside {
                // Gone bad while the window was open: set aside by the save, never written over.
                let name = self.store.path().with_extension("json.broken");
                self.toast(&format!("The settings file could not be read: kept as {}, this window's settings saved in its place.", name.display()), ToastKind::Error);
            }
            let names = self.names.take_fresh();
            let nothing_else = ports.is_none() && facts.is_empty() && lock.is_none() && done.is_empty() && picked.is_empty() && reserved.is_none() && bind.is_none();
            // Names alone wait for the next refresh (a second at most) when one is coming: no
            // second redraw per second for them.
            if nothing_else && (!names || self.timer.running()) {
                break;
            }
            if let Some(r) = ports {
                self.tables_came(r);
            }
            if let Some((seq, snap)) = reserved {
                self.reserved_came(seq, snap);
            }
            if let Some((seq, port, r)) = bind {
                let mut st = self.st.borrow_mut();
                if let Some(b) = st.bound.as_mut().filter(|b| b.seq == seq && b.port == port) {
                    b.result = Some(r);
                }
            }
            {
                let mut st = self.st.borrow_mut();
                let now = (self.svc.clock)();
                for (pid, start, f) in facts {
                    st.facts_pending.remove(&(pid, start));
                    st.facts.put(pid, start, f, now);
                }
            }
            if let Some((seq, r)) = lock {
                self.check_came(seq, r);
            }
            for d in done {
                self.action_done(d);
            }
            if let Some(p) = picked.into_iter().next() {
                self.check(p);
            }
            self.rebuild();
        }
        self.pumping.set(false);
    }

    // ---------- tabs, the refresh ----------

    fn tab_picked(&self, i: i32) {
        let i = if (0..TAB_NAMES.len() as i32).contains(&i) { i } else { TAB_PORTS };
        if self.st.borrow().tab == i {
            return;
        }
        self.st.borrow_mut().tab = i;
        self.save_prefs(move |p| p.tab = TAB_NAMES[i as usize].into());
        self.tab_changed();
    }

    /// The refresh runs only while the Ports tab is on screen and not paused; coming back to it
    /// is a fresh start (nothing that changed while nobody looked is marked new).
    fn tab_changed(&self) {
        let (tab, paused) = {
            let st = self.st.borrow();
            (st.tab, st.paused)
        };
        if let Some(ui) = self.ui() {
            ui.set_tab(tab);
        }
        if tab == TAB_PORTS {
            // Coming back is a fresh look, paused or not (the visit elsewhere was not watched).
            self.st.borrow_mut().tracker.rebase();
        }
        if tab == TAB_PORTS && !paused {
            self.start_timer();
            self.refresh();
        } else {
            self.timer.stop();
        }
        match tab {
            TAB_PORTS => {
                // The first look only: on Ports they are read again for a port question.
                self.start_reserved_timer();
                self.read_reserved(false, u64::MAX);
            }
            TAB_RESERVED => {
                self.start_reserved_timer();
                self.read_reserved(false, RESERVED_FRESH_MS);
                self.tables_once();
            }
            _ => self.reserved_timer.stop(),
        }
        self.rebuild();
    }

    /// One look at the tables whatever Pause says (IN USE BY on the Reserved tab).
    fn tables_once(&self) {
        self.st.borrow_mut().take_next = true;
        self.refresh();
    }

    // ---------- reserved ports ----------

    fn start_reserved_timer(&self) {
        if self.reserved_timer.running() {
            return;
        }
        let w = self.me();
        self.reserved_timer.start(TimerMode::Repeated, Duration::from_millis(RESERVED_EVERY_MS), move || {
            if let Some(a) = w.upgrade() {
                a.reserved_tick();
            }
        });
    }

    /// Every minute, while someone looks at them: the Reserved tab, or a port question on Ports
    /// (not paused). Not while minimized.
    fn reserved_tick(&self) {
        let looking = {
            let st = self.st.borrow();
            st.tab == TAB_RESERVED || (st.tab == TAB_PORTS && !st.paused && st.filter.port_question().is_some())
        };
        if looking && !self.ui().is_some_and(|ui| ui.window().is_minimized()) {
            self.read_reserved(false, RESERVED_EVERY_MS / 2);
        }
    }

    /// Read the reserved ranges on a worker, unless a read runs (then `force` asks for one more
    /// after it) or the last one is younger than `fresh_ms`. Each read carries its number; an
    /// answer for another does nothing.
    fn read_reserved(&self, force: bool, fresh_ms: u64) {
        let now = (self.svc.clock)();
        let seq = {
            let mut st = self.st.borrow_mut();
            if st.reserved_busy.is_some() {
                st.reserved_again |= force;
                return;
            }
            if !force && st.reserved_at.is_some_and(|t| now.saturating_sub(t) < fresh_ms) {
                return;
            }
            st.reserved_seq += 1;
            st.reserved_busy = Some(st.reserved_seq);
            st.reserved_seq
        };
        let (os, inbox, wake) = (self.svc.os.clone(), self.inbox.clone(), self.svc.wake.clone());
        let work = move || {
            let snap = os.reserved();
            inbox.lock().unwrap().reserved = Some((seq, snap));
            wake();
        };
        if self.svc.manual {
            match &self.svc.act {
                Some(act) => act(Box::new(work)),
                None => work(),
            }
            self.pump();
        } else {
            std::thread::spawn(work);
        }
    }

    /// Read again now (F5 and the button on the Reserved tab), with the tables for IN USE BY.
    fn read_again(&self) {
        self.read_reserved(true, 0);
        if self.st.borrow().tab == TAB_RESERVED {
            self.tables_once();
        }
        self.rebuild();
    }

    fn reserved_came(&self, seq: u64, snap: Snapshot) {
        let now = (self.svc.clock)();
        let (again, tab) = {
            let mut st = self.st.borrow_mut();
            if st.reserved_busy != Some(seq) {
                return; // not the read that runs: nothing
            }
            st.reserved_busy = None;
            st.reserved = Some(snap);
            st.reserved_at = Some(now);
            st.reserved_time = self.svc.os.now();
            (std::mem::take(&mut st.reserved_again), st.tab)
        };
        if tab == TAB_RESERVED {
            self.tables_once();
        }
        // The bind again with each read (once a minute while asked about, F5).
        self.test_port();
        if again {
            self.read_reserved(true, 0);
        }
    }

    /// A real bind of the port asked about, TCP, IPv4 and IPv6, on a worker: when the question
    /// is new, with each read of the reserved ranges, and when the tables start or stop showing
    /// it in use. Each carries its number; an older answer does nothing. A bind holds the port
    /// for microseconds, a few times a minute at most. UDP is never bound: the
    /// UDP table lists every bound UDP socket, and a fixed-port UDP bind on the any-address would
    /// make Windows Firewall ask the user about VibePort (11-04).
    fn test_port(&self) {
        let (seq, port) = {
            let mut st = self.st.borrow_mut();
            let Some(port) = st.filter.port_question().filter(|p| *p != 0) else { return };
            st.bind_seq += 1;
            let in_use = in_use_now(&st.tracker, port);
            let result = st.bound.as_ref().filter(|b| b.port == port).and_then(|b| b.result.clone());
            st.bound = Some(Bound { port, seq: st.bind_seq, result, in_use });
            (st.bind_seq, port)
        };
        let (os, inbox, wake) = (self.svc.os.clone(), self.inbox.clone(), self.svc.wake.clone());
        let work = move || {
            let r = [os.test_bind(port), Bind::Free];
            inbox.lock().unwrap().publish_bind(seq, port, r);
            wake();
        };
        if self.svc.manual {
            match &self.svc.act {
                Some(act) => act(Box::new(work)),
                None => work(),
            }
            self.pump();
        } else {
            std::thread::spawn(work);
        }
    }

    fn start_timer(&self) {
        if self.timer.running() {
            return;
        }
        let w = self.me();
        self.timer.start(TimerMode::Repeated, Duration::from_millis(REFRESH_MS), move || {
            if let Some(a) = w.upgrade() {
                a.refresh();
            }
        });
    }

    fn pause_clicked(&self) {
        let paused = {
            let mut st = self.st.borrow_mut();
            st.paused = !st.paused;
            st.paused
        };
        if let Some(ui) = self.ui() {
            ui.set_paused(paused);
        }
        if paused {
            self.timer.stop();
            self.rebuild();
        } else {
            // Picks up where it was: what changed meanwhile is marked as such.
            self.start_timer();
            self.refresh();
        }
    }

    /// Ask for the tables (once at a time: a slow answer is not stacked up behind).
    pub fn refresh(&self) {
        if self.st.borrow().ports_busy {
            return;
        }
        // Minimized: nobody looks (the next look after it is restored catches up).
        if self.ui().is_some_and(|ui| ui.window().is_minimized()) && self.st.borrow().have_tables {
            return;
        }
        let focus = {
            let mut st = self.st.borrow_mut();
            st.ports_busy = true;
            st.focus
        };
        if self.svc.manual {
            let os = &*self.svc.os;
            let now = (self.svc.clock)();
            let r = os.endpoints().and_then(|e| self.watch.borrow_mut().look(os, &e, focus, now).map(|p| (e, p)));
            self.inbox.lock().unwrap().ports = Some(r);
            self.pump();
            return;
        }
        let mut tx = self.ports_tx.borrow_mut();
        let tx = tx.get_or_insert_with(|| {
            let (tx, rx) = mpsc::channel::<Option<(u32, u64)>>();
            let (os, inbox, wake) = (self.svc.os.clone(), self.inbox.clone(), self.svc.wake.clone());
            std::thread::spawn(move || {
                let mut watch = crate::os::ProcWatch::default();
                let t0 = std::time::Instant::now();
                while let Ok(focus) = rx.recv() {
                    let now = t0.elapsed().as_millis() as u64;
                    let r = os.endpoints().and_then(|e| watch.look(&*os, &e, focus, now).map(|p| (e, p)));
                    inbox.lock().unwrap().ports = Some(r);
                    wake();
                }
            });
            tx
        });
        let _ = tx.send(focus);
    }

    fn tables_came(&self, r: Result<(Vec<Endpoint>, Vec<Proc>), String>) {
        let now = (self.svc.clock)();
        let mut st = self.st.borrow_mut();
        st.ports_busy = false;
        if st.paused && st.have_tables && !std::mem::take(&mut st.take_next) {
            return; // asked before Pause: the table stays as it was
        }
        st.take_next = false;
        match r {
            Ok((eps, procs)) => {
                st.procs = procs.into_iter().map(|p| (p.pid, p)).collect();
                let with: Vec<(Endpoint, u64)> = eps.into_iter().map(|e| (e, st.procs.get(&e.pid).map(|p| p.start).unwrap_or(0))).collect();
                st.tracker.update(now, &with);
                let alive: HashSet<(u32, u64)> = st.procs.values().map(|p| (p.pid, p.start)).collect();
                st.facts.retain_alive(&alive);
                st.have_tables = true;
                st.table_error = None;
                st.updated = self.svc.os.now();
                let remote: HashSet<std::net::IpAddr> = st.tracker.rows().filter_map(|r| r.ep.remote.map(|a| a.ip())).collect();
                self.names.trim(&remote);
            }
            Err(e) => st.table_error = Some(e),
        }
        // The port asked about came or went in the tables: bind it again.
        let flipped = st.bound.as_ref().is_some_and(|b| Some(b.port) == st.filter.port_question() && b.in_use != in_use_now(&st.tracker, b.port));
        drop(st);
        if flipped {
            self.test_port();
        }
    }

    // ---------- facts ----------

    /// The facts of a process, or None while they are first read (asked for once). Facts with
    /// a part that could not be read stay as they are while that part is asked again, on a
    /// backoff and on a worker of its own (a lookup that hangs for seconds never holds up
    /// another process's first read).
    fn facts_of(&self, pid: u32, start: u64) -> Option<Facts> {
        let now = (self.svc.clock)();
        let cached = {
            let mut st = self.st.borrow_mut();
            st.facts.get(pid, start).cloned().map(|f| (f, st.facts.take_due(pid, start, now)))
        };
        if let Some((f, due)) = cached {
            if !due {
                return Some(f);
            }
            if self.svc.manual {
                let fresh = self.svc.os.facts(pid, start);
                self.st.borrow_mut().facts.put(pid, start, fresh.clone(), now);
                return Some(fresh);
            }
            let mut tx = self.retry_tx.borrow_mut();
            let tx = tx.get_or_insert_with(|| self.facts_worker());
            let _ = tx.send((pid, start));
            return Some(f);
        }
        if pid == 0 {
            return Some(Facts::default());
        }
        // Start unknown and not in the list: it has gone (asking by PID alone could read a
        // stranger that has the PID now).
        if start == 0 && pid != 4 && !self.st.borrow().procs.contains_key(&pid) && !self.st.borrow().lock_procs.contains_key(&pid) {
            return Some(Facts { opened: true, gone: true, ..Facts::default() });
        }
        if !self.st.borrow_mut().facts_pending.insert((pid, start)) {
            return None;
        }
        if self.svc.manual {
            let f = self.svc.os.facts(pid, start);
            let mut st = self.st.borrow_mut();
            st.facts_pending.remove(&(pid, start));
            st.facts.put(pid, start, f.clone(), now);
            return Some(f);
        }
        let mut tx = self.facts_tx.borrow_mut();
        let tx = tx.get_or_insert_with(|| self.facts_worker());
        let _ = tx.send((pid, start));
        None
    }

    /// A worker that reads facts in order and hands them to the inbox.
    fn facts_worker(&self) -> mpsc::Sender<(u32, u64)> {
        let (tx, rx) = mpsc::channel::<(u32, u64)>();
        let (os, inbox, wake) = (self.svc.os.clone(), self.inbox.clone(), self.svc.wake.clone());
        std::thread::spawn(move || {
            while let Ok((pid, start)) = rx.recv() {
                let f = os.facts(pid, start);
                inbox.lock().unwrap().facts.push((pid, start, f));
                wake();
            }
        });
        tx
    }

    // ---------- the Ports bar and table ----------

    fn filter_edited(&self, text: &str) {
        let asked = {
            let mut st = self.st.borrow_mut();
            st.filter = crate::filter::parse(text);
            let q = st.filter.port_question();
            let new = q != st.question;
            st.question = q;
            new && q.is_some()
        };
        if asked {
            self.read_reserved(false, RESERVED_FRESH_MS);
            self.test_port();
        }
        self.rebuild();
    }

    fn toggle(&self, kind: i32, value: i32) {
        let v = value.clamp(0, 2) as u8;
        {
            let mut st = self.st.borrow_mut();
            match kind {
                0 => st.toggles.listening = v != 0,
                1 => st.toggles.hide_loopback = v != 0,
                2 => st.toggles.family = v,
                3 => st.toggles.proto = v,
                _ => {}
            }
        }
        self.save_prefs(move |p| match kind {
            0 => p.listening = v != 0,
            1 => p.hide_loopback = v != 0,
            2 => p.family = ["all", "ipv4", "ipv6"][v as usize].into(),
            3 => p.proto = ["all", "tcp", "udp"][v as usize].into(),
            _ => p.names = v != 0,
        });
        self.show_prefs();
        self.rebuild();
    }

    fn sort_clicked(&self, c: i32) {
        let col = Col::from_index(c);
        let asc = {
            let mut st = self.st.borrow_mut();
            st.asc = if st.col == col { !st.asc } else { true };
            st.col = col;
            st.asc
        };
        self.save_prefs(move |p| {
            p.sort = SORT_NAMES[col.index() as usize].into();
            p.asc = asc;
        });
        self.show_prefs();
        self.rebuild();
    }

    fn row_clicked(&self, i: i32) {
        {
            let mut st = self.st.borrow_mut();
            let Some(k) = usize::try_from(i).ok().and_then(|i| st.frame.get(i).copied()) else { return };
            st.selected = Some(k);
            st.focus = Some((k.pid, k.start));
        }
        self.rebuild();
    }

    fn holder_clicked(&self, i: i32) {
        {
            let mut st = self.st.borrow_mut();
            let Some(h) = usize::try_from(i).ok().and_then(|i| st.holders.get(i).copied()) else { return };
            st.holder_sel = Some(h);
        }
        self.rebuild();
    }

    /// Up/Down through the current tab's table.
    fn step(&self, down: bool) -> bool {
        let mut st = self.st.borrow_mut();
        if st.tab == TAB_RESERVED {
            return false; // its rows are not selectable
        }
        if st.tab == TAB_PORTS {
            let n = st.frame.len();
            if n == 0 {
                return false;
            }
            let at = st.selected.and_then(|k| st.frame.iter().position(|f| *f == k));
            let i = match at {
                None if down => 0,
                None => n - 1,
                Some(i) if down => (i + 1).min(n - 1),
                Some(i) => i.saturating_sub(1),
            };
            let k = st.frame[i];
            st.selected = Some(k);
            st.focus = Some((k.pid, k.start));
            st.scroll_seq += 1;
        } else {
            let n = st.holders.len();
            if n == 0 {
                return false;
            }
            let at = st.holder_sel.and_then(|h| st.holders.iter().position(|x| *x == h));
            let i = match at {
                None if down => 0,
                None => n - 1,
                Some(i) if down => (i + 1).min(n - 1),
                Some(i) => i.saturating_sub(1),
            };
            st.holder_sel = Some(st.holders[i]);
            st.lock_scroll_seq += 1;
        }
        true
    }

    fn key(&self, text: &str, ctrl: bool, _shift: bool) -> bool {
        if key_is(text, K::UpArrow) || key_is(text, K::DownArrow) {
            let used = self.step(key_is(text, K::DownArrow));
            if used {
                self.rebuild();
            }
            return used;
        }
        if key_is(text, K::Escape) {
            let mut st = self.st.borrow_mut();
            let had = match st.tab {
                TAB_PORTS => st.focus.take().is_some() | st.selected.take().is_some(),
                TAB_LOCKS => st.holder_sel.take().is_some(),
                _ => false,
            };
            drop(st);
            if had {
                self.rebuild();
            }
            return had;
        }
        if key_is(text, K::F5) {
            let tab = self.st.borrow().tab;
            if tab == TAB_PORTS {
                // Also while paused: one look, then it stays paused.
                self.st.borrow_mut().take_next = true;
                self.refresh();
            } else if tab == TAB_RESERVED {
                self.read_again();
            } else if !self.st.borrow().checking {
                self.recheck();
            }
            return true;
        }
        if key_is(text, K::Delete) {
            let can = self.detail_target().is_some_and(|t| self.end_check(&t).is_ok());
            if can {
                self.end_clicked();
            }
            return can;
        }
        if ctrl && text.eq_ignore_ascii_case("c") {
            return self.copy_row(true);
        }
        false
    }

    // ---------- the detail's actions ----------

    /// The process in the detail panel: (pid, start, name).
    fn detail_target(&self) -> Option<(u32, u64, String)> {
        let st = self.st.borrow();
        match st.tab {
            TAB_PORTS => {
                let (pid, start) = st.focus?;
                Some((pid, start, view::proc_name(pid, start, &st.procs)))
            }
            TAB_LOCKS => {
                let (pid, start) = st.holder_sel?;
                Some((pid, start, self.holder_name(&st, pid, start)))
            }
            _ => None,
        }
    }

    fn holder_name(&self, st: &State, pid: u32, start: u64) -> String {
        match st.lock_procs.get(&pid) {
            Some(p) if p.start == start && !p.name.is_empty() => p.name.clone(),
            _ => self.held(st, pid, start).map(|h| h.holder.app.clone()).filter(|a| !a.is_empty()).unwrap_or_else(|| "(exited)".into()),
        }
    }

    fn held<'a>(&self, st: &'a State, pid: u32, start: u64) -> Option<&'a Held> {
        match &st.report {
            Some(Ok(r)) => r.held.iter().find(|h| h.holder.pid == pid && h.holder.start == start),
            _ => None,
        }
    }

    /// May End process be offered for `t`? (The reason when not.)
    fn end_check(&self, t: &(u32, u64, String)) -> Result<(), String> {
        let (pid, start, name) = t;
        let (gone, acting) = {
            let st = self.st.borrow();
            let list = if st.tab == TAB_LOCKS { &st.lock_procs } else { &st.procs };
            (!list.get(pid).is_some_and(|p| p.start == *start), st.acting)
        };
        if acting {
            return Err("Ending a process…".into());
        }
        let f = if gone && *pid != 0 && *pid != 4 { Some(Facts { opened: true, gone: true, ..Facts::default() }) } else { self.facts_of(*pid, *start) };
        let pending = f.is_none();
        let f = f.unwrap_or_default();
        guard::may_end(&Candidate {
            pid: *pid,
            name,
            path: f.path.as_deref(),
            critical: f.critical,
            can_end: f.can_end,
            gone: gone || f.gone,
            pending,
            own_pid: self.svc.own_pid,
            elevated: self.elevated,
            windows_dir: &self.windows_dir,
        })
    }

    fn reveal(&self) {
        let Some((pid, start, _)) = self.detail_target() else { return };
        if let Some(p) = self.facts_of(pid, start).and_then(|f| f.path) {
            (self.svc.reveal)(&p);
        }
    }

    /// Copy the selected row (Ports) or holder (Locks). From the keyboard a toast says so (the
    /// button shows its check).
    fn copy_row(&self, say: bool) -> bool {
        if self.st.borrow().tab == TAB_RESERVED {
            return self.copy_reserved(say);
        }
        let text = {
            let st = self.st.borrow();
            if st.tab == TAB_PORTS {
                let Some(k) = st.selected else { return false };
                let Some(r) = st.tracker.get(&k) else { return false };
                let l = view::line(r, (self.svc.clock)(), &st.procs, &|ip| if st.prefs.names { self.names.name(ip) } else { None });
                view::copy_text(&l)
            } else {
                let Some((pid, start)) = st.holder_sel else { return false };
                let Some(h) = self.held(&st, pid, start) else { return false };
                let name = self.holder_name(&st, pid, start);
                let what = match (h.files.as_slice(), h.among) {
                    ([one], 0) => view::shown(one),
                    (fs, 0) => fs.iter().map(|f| view::shown(f)).collect::<Vec<_>>().join("; "),
                    ([], n) => format!("one or more of {n} files"),
                    (fs, n) => format!("{}, maybe more among {n} others", fs.iter().map(|f| view::shown(f)).collect::<Vec<_>>().join("; ")),
                };
                format!("{name} (PID {pid}, {}) holds {what}", h.holder.kind.word())
            }
        };
        self.copy(&text, say)
    }

    fn copy(&self, text: &str, say: bool) -> bool {
        let ok = (self.svc.copy)(text);
        if !ok {
            self.toast("Could not copy: the clipboard is busy.", ToastKind::Error);
        } else if say {
            self.toast("Copied.", ToastKind::Ok);
        }
        ok
    }

    fn end_clicked(&self) {
        let Some(t) = self.detail_target() else { return };
        if let Err(e) = self.end_check(&t) {
            self.toast(&e, ToastKind::Error);
            return;
        }
        let (pid, start, name) = t;
        let path = self.facts_of(pid, start).and_then(|f| f.path).map(|p| view::shown(&p));
        let tab = self.st.borrow().tab;
        self.st.borrow_mut().pending = Some(Action::End { pid, start, name: name.clone(), tab });
        if let Some(ui) = self.ui() {
            ui.set_confirm_title(s(format!("End {name}?")));
            ui.set_confirm_text(s(format!("{}It stops at once: anything unsaved in it is lost.", match path {
                Some(p) => format!("PID {pid}, {p}. "),
                None => format!("PID {pid}. "),
            })));
            ui.set_confirm_action(s("End process"));
            ui.set_confirm_open(true);
        }
    }

    fn explorer_clicked(&self) {
        // A second restart while one runs would find the old Explorer gone and say it failed.
        if self.st.borrow().acting {
            return;
        }
        let Some((pid, start, name)) = self.detail_target() else { return };
        let is_explorer = {
            let st = self.st.borrow();
            self.held(&st, pid, start).is_some_and(|h| h.holder.is_explorer(&name))
        };
        if !is_explorer {
            return;
        }
        self.st.borrow_mut().pending = Some(Action::Explorer { pid, start });
        if let Some(ui) = self.ui() {
            ui.set_confirm_title(s("Restart Explorer?"));
            ui.set_confirm_text(s("The taskbar, the desktop and every Explorer window close and come back in a moment. A copy running in Explorer stops."));
            ui.set_confirm_action(s("Restart Explorer"));
            ui.set_confirm_open(true);
        }
    }

    fn confirm_cancelled(&self) {
        self.st.borrow_mut().pending = None;
        if let Some(ui) = self.ui() {
            ui.set_confirm_open(false);
        }
    }

    fn confirm_accepted(&self) {
        let Some(action) = self.st.borrow_mut().pending.take() else { return };
        if let Some(ui) = self.ui() {
            ui.set_confirm_open(false);
        }
        self.st.borrow_mut().acting = true;
        let restart = matches!(action, Action::Explorer { .. });
        let (os, inbox, wake) = (self.svc.os.clone(), self.inbox.clone(), self.svc.wake.clone());
        let work = move || {
            let d = match action {
                Action::End { pid, start, name, tab } => Done::Ended { name, pid, result: os.end(pid, start), tab },
                Action::Explorer { pid, start } => Done::Explorer { result: os.restart_explorer(pid, start) },
            };
            inbox.lock().unwrap().done.push(d);
            wake();
        };
        if self.svc.manual {
            match &self.svc.act {
                Some(act) => act(Box::new(work)),
                None => work(),
            }
            self.pump();
        } else {
            let h = std::thread::spawn(work);
            if restart {
                *self.restart_thread.borrow_mut() = Some(h);
            }
        }
        self.rebuild();
    }

    fn action_done(&self, d: Done) {
        self.st.borrow_mut().acting = false;
        match d {
            Done::Ended { name, pid, result: Ok(()), tab } => {
                self.toast(&format!("Ended {name} (PID {pid})."), ToastKind::Ok);
                if tab == TAB_PORTS {
                    self.st.borrow_mut().take_next = true; // also while paused
                    self.refresh();
                } else {
                    self.recheck();
                }
            }
            Done::Ended { name, result: Err(e), .. } => self.toast(&format!("Could not end {name}: {e}"), ToastKind::Error),
            Done::Explorer { result: Ok(()) } => {
                self.toast("Explorer restarted.", ToastKind::Ok);
                self.recheck();
            }
            // A new Explorer is still bringing the desktop and taskbar back: under way, not
            // failed. Up as long as an error: its last words are the way back, read without a
            // taskbar.
            Done::Explorer { result: Err(e) } if e == crate::os::EXPLORER_STARTING => {
                self.toast_for(&e, ToastKind::Info, 10_000);
                self.recheck();
            }
            Done::Explorer { result: Err(e) } => {
                self.toast(&format!("Could not restart Explorer: {e}"), ToastKind::Error);
                self.recheck();
            }
        }
    }

    // ---------- locks ----------

    /// Paths from the command line or dropped on the window: the first is checked.
    pub fn open_paths(&self, paths: Vec<PathBuf>) {
        let n = paths.len();
        let Some(first) = paths.into_iter().next() else { return };
        // The same normaliser as a typed path: quotes and spaces go; a shell hands over "." or
        // "C:/data" as typed, checked (and told) as the whole path.
        let Some(first) = crate::locks::clean_os(first.as_os_str()) else { return };
        if self.st.borrow().tab != TAB_LOCKS {
            self.st.borrow_mut().tab = TAB_LOCKS;
            self.tab_changed();
        }
        if n > 1 {
            self.toast(&format!("Checking the first of {n} items: one at a time."), ToastKind::Info);
        }
        self.check(first);
    }

    fn lock_path_edited(&self) {
        if let Some(ui) = self.ui() {
            ui.set_lock_path_invalid(false);
        }
    }

    fn lock_path_accepted(&self, text: &str) {
        match crate::locks::clean_path(text) {
            Some(p) => self.check(p),
            None => {
                if let Some(ui) = self.ui() {
                    ui.set_lock_path_invalid(true);
                }
                self.toast("Paste or type the path of a file or folder.", ToastKind::Error);
            }
        }
    }

    fn browse(&self, folder: bool) {
        let (inbox, wake, manual) = (self.inbox.clone(), self.svc.wake.clone(), self.svc.manual);
        let done: Box<dyn FnOnce(Option<PathBuf>) + Send> = Box::new(move |p| {
            if let Some(p) = p {
                inbox.lock().unwrap().picked.push(p);
                if !manual {
                    wake();
                }
            }
        });
        (self.svc.pick)(self.owner(), folder, done);
        if manual {
            self.pump();
        }
    }

    fn owner(&self) -> Option<isize> {
        use slint::winit_030::WinitWindowAccessor;
        use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let ui = self.ui()?;
        ui.window()
            .with_winit_window(|w| match w.window_handle().ok()?.as_raw() {
                RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
                _ => None,
            })
            .flatten()
    }

    fn recheck(&self) {
        let p = self.st.borrow().lock_path.clone();
        if let Some(p) = p {
            self.check(p);
        }
    }

    /// Check `path` on a worker; a newer check makes this one stop and its answer is dropped.
    pub fn check(&self, path: PathBuf) {
        let seq = {
            let mut st = self.st.borrow_mut();
            st.lock_seq += 1;
            st.lock_path = Some(path.clone());
            st.checking = true;
            st.lock_seq
        };
        self.lock_now.store(seq, Ordering::Release);
        if let Some(ui) = self.ui() {
            ui.set_lock_path(s(path.display().to_string()));
            ui.set_lock_path_invalid(false);
        }
        let (os, inbox, wake, now) = (self.svc.os.clone(), self.inbox.clone(), self.svc.wake.clone(), self.lock_now.clone());
        let work = move || {
            let stop = || now.load(Ordering::Acquire) != seq;
            let r = os.check(&path, &stop).and_then(|rep| os.processes().map(|p| (rep, p)));
            let mut ib = inbox.lock().unwrap();
            // Asked again under the inbox's lock: a newer check's answer is never overwritten.
            if !stop() && ib.lock.as_ref().is_none_or(|(s, _)| *s < seq) {
                ib.lock = Some((seq, r));
                drop(ib);
                wake();
            }
        };
        if self.svc.manual {
            work();
            self.pump();
        } else {
            std::thread::spawn(work);
        }
        self.rebuild();
    }

    fn check_came(&self, seq: u64, r: Result<(Report, Vec<Proc>), String>) {
        let mut st = self.st.borrow_mut();
        if seq != st.lock_seq {
            return;
        }
        st.checking = false;
        st.checked_at = self.svc.os.now();
        match r {
            Ok((rep, procs)) => {
                st.lock_procs = procs.into_iter().map(|p| (p.pid, p)).collect();
                // The selection stays on a holder that still holds.
                if let Some(h) = st.holder_sel
                    && !rep.held.iter().any(|x| (x.holder.pid, x.holder.start) == h)
                {
                    st.holder_sel = None;
                }
                st.report = Some(Ok(rep));
            }
            Err(e) => {
                st.holder_sel = None;
                st.report = Some(Err(e));
            }
        }
    }

    // ---------- toasts ----------

    fn toast(&self, text: &str, kind: ToastKind) {
        self.toast_for(text, kind, if kind == ToastKind::Error { 10_000 } else { 5_000 });
    }

    /// A toast that stays up for `ms`.
    fn toast_for(&self, text: &str, kind: ToastKind, ms: u64) {
        let id = {
            let mut st = self.st.borrow_mut();
            st.toast_seq += 1;
            let id = st.toast_seq;
            st.toasts.push(ToastItem { id, text: s(text), kind, action: s("") });
            let n = st.toasts.len();
            if n > 3 {
                let gone: Vec<i32> = st.toasts.drain(..n - 3).map(|t| t.id).collect();
                for g in gone {
                    st.toast_time.remove(&g);
                }
            }
            id
        };
        self.push_toasts();
        self.arm_toast(id, ms);
    }

    /// A toast's timer. Behind a dialog a toast stays in sight (inert) but cannot be acted on, so
    /// its time does not run out while a dialog is open: `dialogs_closed` gives it its full time
    /// again (the family's rule, as in VibeRename). An older timer of a toast does nothing.
    fn arm_toast(&self, id: i32, ms: u64) {
        let seq = {
            let mut st = self.st.borrow_mut();
            let t = st.toast_time.entry(id).or_insert((0, ms));
            t.0 += 1;
            t.0
        };
        let w = self.me();
        Timer::single_shot(Duration::from_millis(ms), move || {
            let Some(a) = w.upgrade() else { return };
            let current = a.st.borrow().toast_time.get(&id).is_some_and(|t| t.0 == seq);
            if current && !a.ui().is_some_and(|ui| ui.get_dialog_open()) {
                a.drop_toast(id);
            }
        });
    }

    fn dialogs_closed(&self) {
        let all: Vec<(i32, u64)> = self.st.borrow().toast_time.iter().map(|(id, t)| (*id, t.1)).collect();
        for (id, ms) in all {
            self.arm_toast(id, ms);
        }
    }

    fn drop_toast(&self, id: i32) {
        {
            let mut st = self.st.borrow_mut();
            st.toasts.retain(|t| t.id != id);
            st.toast_time.remove(&id);
        }
        self.push_toasts();
    }

    fn push_toasts(&self) {
        let items = self.st.borrow().toasts.clone();
        sync(&self.toasts, items);
    }

    // ---------- drawing ----------

    /// Everything on screen from the current state.
    pub fn rebuild(&self) {
        let Some(ui) = self.ui() else { return };
        let tab = self.st.borrow().tab;
        match tab {
            TAB_PORTS => self.rebuild_ports(&ui),
            TAB_RESERVED => self.rebuild_reserved(&ui),
            _ => self.rebuild_locks(&ui),
        }
    }

    fn rebuild_ports(&self, ui: &AppWindow) {
        let now = (self.svc.clock)();
        let show_names = self.st.borrow().prefs.names;
        // Names for the remote addresses (asked once each, answered on workers).
        if show_names {
            let st = self.st.borrow();
            for r in st.tracker.open() {
                if let Some(a) = r.ep.remote {
                    self.names.want(a.ip());
                }
            }
        }
        let names = |ip| if show_names { self.names.name(ip) } else { None };
        let (frame, rows, lines_all, summary, status, warn, scroll) = {
            let st = self.st.borrow();
            let lines = view::lines(&st.tracker, now, &st.procs, &names);
            let open: Vec<&Line> = lines.iter().filter(|l| l.mark != Mark::Closed).collect();
            let running = st.procs.keys().filter(|p| **p != 0).count();
            let summary = view::summary(&open, running);
            let mut shown: Vec<Line> = lines.iter().filter(|l| view::passes(l, &st.toggles, &st.filter)).cloned().collect();
            view::sort(&mut shown, st.col, st.asc);
            let frame: Vec<Key> = shown.iter().map(|l| l.key).collect();
            let rows: Vec<PortRow> = shown.iter().enumerate().map(|(i, l)| view::row(l, i, st.selected == Some(l.key))).collect();
            let total = open.len();
            let procs = {
                let mut p: Vec<u32> = open.iter().map(|l| l.key.pid).filter(|p| *p != 0).collect();
                p.sort_unstable();
                p.dedup();
                p.len()
            };
            let shown_open = shown.iter().filter(|l| l.mark != Mark::Closed).count();
            let count = if shown_open == total { view::plural(total, "endpoint", "endpoints") } else { format!("{shown_open} of {}", view::plural(total, "endpoint", "endpoints")) };
            let (status, warn) = if let Some(e) = &st.table_error {
                (format!("Could not read the tables: {e}"), true)
            } else if !st.have_tables {
                ("Reading the tables…".to_string(), false)
            } else if st.paused {
                let at = self.svc.os.local(st.updated).map(view::clock).unwrap_or_default();
                (format!("Paused · {count} · {} as of {at}", view::plural(procs, "process", "processes")), false)
            } else {
                (format!("{count} · {} · updated every second", view::plural(procs, "process", "processes")), false)
            };
            let scroll = st.selected.and_then(|k| frame.iter().position(|f| *f == k)).map(|i| (i as i32, st.scroll_seq));
            (frame, rows, lines, summary, status, warn, scroll)
        };
        {
            let mut st = self.st.borrow_mut();
            // A selected row that has gone (after its linger) lets go; its process stays in
            // the detail panel.
            if let Some(k) = st.selected
                && st.tracker.get(&k).is_none()
            {
                st.selected = None;
            }
            st.frame = frame;
        }
        sync(&self.rows, rows);
        ui.set_summary(summary);
        ui.set_status_left(s(self.portable_status(status)));
        ui.set_status_warn(warn);
        if let Some((i, seq)) = scroll {
            ui.set_scroll_to(i);
            ui.set_scroll_seq(seq);
        }
        let (invalid, tip, empty) = {
            let st = self.st.borrow();
            let empty = if !st.have_tables {
                "Reading the tables…".to_string()
            } else if st.frame.is_empty() && st.filter.port_question().is_some() {
                String::new() // the answer above says it
            } else if st.frame.is_empty() {
                if st.filter.error.is_some() { "The filter means nothing yet." } else { "Nothing matches the filter and toggles." }.into()
            } else {
                String::new()
            };
            (st.filter.error.is_some(), st.filter.error.clone().unwrap_or_default(), empty)
        };
        ui.set_filter_invalid(invalid);
        ui.set_filter_tip(s(tip));
        ui.set_table_note(s(empty));
        ui.set_answer(self.answer(&lines_all));
        let (detail, eps) = self.port_detail(&lines_all);
        ui.set_detail(detail);
        sync(&self.endpoints, eps);
    }

    /// The Reserved tab: the ranges Windows keeps from programs, who has a port in them, and the
    /// dynamic ranges.
    fn rebuild_reserved(&self, ui: &AppWindow) {
        let now = (self.svc.clock)();
        let (info, rows, status, warn, lines, invalid, tip) = {
            let st = self.st.borrow();
            let lines = view::lines(&st.tracker, now, &st.procs, &|_| None);
            let open: Vec<&Line> = lines.iter().filter(|l| l.mark != Mark::Closed).collect();
            let mut info = ReservedInfo { busy: st.reserved_busy.is_some(), ..ReservedInfo::default() };
            let mut out = Vec::new();
            let (status, warn) = match &st.reserved {
                None => {
                    for v in [&mut info.tcp, &mut info.udp, &mut info.tcp_dyn, &mut info.udp_dyn] {
                        *v = s("…");
                    }
                    info.empty = s("Reading the reserved ranges…");
                    ("Reading the reserved ranges…".to_string(), false)
                }
                Some(snap) => {
                    let all = crate::reserved::rows(snap);
                    let question = st.filter.port_question();
                    for proto in [Proto::Tcp, Proto::Udp] {
                        let (v, sub) = range_tile(snap, proto, &all);
                        let (dv, dsub, low) = dynamic_tile(snap, proto);
                        if proto == Proto::Tcp {
                            (info.tcp, info.tcp_sub, info.tcp_dyn, info.tcp_dyn_sub, info.tcp_warn) = (s(v), s(sub), s(dv), s(dsub), low);
                        } else {
                            (info.udp, info.udp_sub, info.udp_dyn, info.udp_dyn_sub, info.udp_warn) = (s(v), s(sub), s(dv), s(dsub), low);
                        }
                    }
                    for r in &all {
                        let users = in_use(r, &open);
                        let pids: Vec<u32> = users.iter().map(|u| u.0).collect();
                        let used = users_text(&users);
                        let hay = format!("{} {} {} {} {} {} {}", r.proto.name(), r.range.start, r.range.end, crate::reserved::span(&r.range), r.family(), r.kind(), users.iter().map(|u| u.1.as_str()).collect::<Vec<_>>().join(" ")).to_lowercase();
                        if !range_passes(&st.filter, r, &pids, &hay) {
                            continue;
                        }
                        let ports = r.range.ports() as usize;
                        out.push(RangeLine {
                            proto: s(r.proto.name()),
                            from: s(r.range.start.to_string()),
                            to: s(r.range.end.to_string()),
                            ports: s(ports.to_string()),
                            family: s(r.family()),
                            kind: s(r.kind()),
                            inuse: s(&used),
                            marked: question.is_some_and(|p| r.range.contains(p)),
                            a11y: s(format!("{} {}, {}, {}, {}{}", r.proto.name(), crate::reserved::span(&r.range), view::plural(ports, "port", "ports"), r.family(), r.kind(), if used.is_empty() { String::new() } else { format!(", in use by {used}") })),
                        });
                    }
                    info.note = s(reserved_note(snap));
                    let failures = snap.failures();
                    info.empty = s(if st.filter.error.is_some() {
                        "The filter means nothing yet.".to_string()
                    } else if !out.is_empty() || question.is_some() {
                        String::new() // the card above says it
                    } else if !all.is_empty() {
                        "No reserved range matches the filter.".into()
                    } else if snap.excluded.iter().all(|e| e.is_ok()) {
                        "Windows reserves no ports for TCP or UDP.".into()
                    } else {
                        "No reserved range among the lists that could be read.".into()
                    });
                    let ports: usize = all.iter().map(|r| r.range.ports() as usize).sum();
                    let count = if out.len() == all.len() { view::plural(all.len(), "range", "ranges") } else { format!("{} of {}", out.len(), view::plural(all.len(), "range", "ranges")) };
                    let at = self.svc.os.local(st.reserved_time).map(view::clock).unwrap_or_default();
                    // IN USE BY and the card's "in use" come from the tables of that moment, read
                    // with each read of the ranges, not every second here.
                    let endpoints = if st.have_tables { format!("endpoints at {}", self.svc.os.local(st.updated).map(view::clock).unwrap_or_default()) } else { "endpoints not read yet".into() };
                    let base = format!("{count} · {} reserved · read at {at} · {endpoints} · read again every minute", view::plural(ports, "port", "ports"));
                    match failures.first() {
                        Some((what, why)) => {
                            let more = if failures.len() > 1 { format!(" (and {} more)", failures.len() - 1) } else { String::new() };
                            (format!("{what} could not be read: {}{more} · {base}", crate::procs::clean(why)), true)
                        }
                        None => (base, false),
                    }
                }
            };
            (info, out, status, warn, lines, st.filter.error.is_some(), st.filter.error.clone().unwrap_or_default())
        };
        sync(&self.ranges, rows);
        ui.set_reserved(info);
        ui.set_status_left(s(self.portable_status(status)));
        ui.set_status_warn(warn);
        ui.set_filter_invalid(invalid);
        ui.set_filter_tip(s(tip));
        ui.set_answer(self.answer(&lines));
        ui.set_detail(ProcDetail::default());
        sync(&self.endpoints, Vec::new());
    }

    /// The whole list as text (Copy on the Reserved tab, Ctrl+C there).
    fn copy_reserved(&self, say: bool) -> bool {
        let text = {
            let st = self.st.borrow();
            let Some(snap) = &st.reserved else {
                drop(st);
                self.toast("Nothing to copy yet: the reserved ranges are still being read.", ToastKind::Info);
                return false;
            };
            let lines = view::lines(&st.tracker, (self.svc.clock)(), &st.procs, &|_| None);
            let open: Vec<&Line> = lines.iter().filter(|l| l.mark != Mark::Closed).collect();
            let mut out: Vec<String> = Vec::new();
            for r in crate::reserved::rows(snap) {
                let used = users_text(&in_use(&r, &open));
                out.push(format!("{} {} ({}) {}, {}{}", r.proto.name(), crate::reserved::span(&r.range), view::plural(r.range.ports() as usize, "port", "ports"), r.family(), r.kind(), if used.is_empty() { String::new() } else { format!(", in use by {used}") }));
            }
            if out.is_empty() && snap.excluded.iter().all(|e| e.is_ok()) {
                out.push("Windows reserves no ports for TCP or UDP.".into());
            }
            for (i, d) in snap.dynamic.iter().enumerate() {
                if let Ok(d) = d {
                    out.push(format!("{} dynamic range {}-{} ({})", crate::reserved::slot_name(i), d.start, d.end(), view::plural(d.count as usize, "port", "ports")));
                }
            }
            for (what, why) in snap.failures() {
                out.push(format!("{what} could not be read: {}", crate::procs::clean(&why)));
            }
            out.join("\r\n")
        };
        self.copy(&text, say)
    }

    /// "What's on port N?" when the filter is just a port.
    fn answer(&self, lines: &[Line]) -> PortAnswer {
        let Some(port) = self.st.borrow().filter.port_question() else { return PortAnswer::default() };
        let open: Vec<&Line> = lines.iter().filter(|l| l.mark != Mark::Closed).collect();
        if port == 0 {
            return PortAnswer { shown: true, title: s("PORT 0"), main: s("Port 0 is not a port to bind: it asks Windows for any free port."), none: true, ..PortAnswer::default() };
        }
        // Is it usable? For TCP and UDP: in use here, reserved by Windows, in a dynamic range.
        let states: Vec<PortState> = {
            let st = self.st.borrow();
            let bound = st.bound.as_ref().filter(|b| b.port == port).and_then(|b| b.result.clone());
            // UDP is never bound: only the UDP table can say no UDP socket has the port. While no
            // table was read, or the last read failed, UDP is unknown, never free.
            let udp_unread = if st.table_error.is_some() {
                Some(UDP_UNREAD)
            } else if !st.have_tables {
                Some(UDP_NOT_YET)
            } else {
                None
            };
            [Proto::Tcp, Proto::Udp]
                .into_iter()
                .enumerate()
                .map(|(i, p)| {
                    let bind = match udp_unread {
                        Some(why) if p == Proto::Udp => Some(Bind::Unknown(why.into())),
                        _ => bound.as_ref().map(|b| b[i].clone()),
                    };
                    PortState::of(st.reserved.as_ref(), p, port, open.iter().any(|l| l.ep.proto == p && l.ep.local.port() == port), bind)
                })
                .collect()
        };
        let verdict = s(crate::reserved::verdict(&states));
        let warn = states.iter().any(|x| x.reserved());
        let mut a = self.owner_answer(port, &open, &states);
        a.verdict = verdict;
        a.warn = warn;
        a
    }

    /// The card's words: who has the port here, or (nobody) whether Windows keeps it.
    fn owner_answer(&self, port: u16, open: &[&Line], states: &[PortState]) -> PortAnswer {
        let mut owners: Vec<(u32, u64, String, Vec<&Line>)> = Vec::new();
        for l in open.iter().filter(|l| l.ep.local.port() == port) {
            match owners.iter_mut().find(|o| o.0 == l.key.pid && o.1 == l.key.start) {
                Some(o) => o.3.push(l),
                None => owners.push((l.key.pid, l.key.start, l.name.clone(), vec![l])),
            }
        }
        // Listeners first, then by name (a total order: pid and start end it).
        owners.sort_by(|a, b| {
            let la = a.3.iter().any(|l| l.ep.listening());
            let lb = b.3.iter().any(|l| l.ep.listening());
            lb.cmp(&la).then_with(|| a.2.to_lowercase().cmp(&b.2.to_lowercase())).then(a.0.cmp(&b.0)).then(a.1.cmp(&b.1))
        });
        let title = s(format!("PORT {port}"));
        let Some((pid, start, name, ls)) = owners.first() else {
            // Nobody here has it: does Windows keep it?
            let reserved: Vec<(Proto, Reserve)> = states.iter().filter_map(|x| x.reserve.clone().filter(|r| matches!(r, Reserve::Yes { .. })).map(|r| (x.proto, r))).collect();
            if let Some((_, Reserve::Yes { range, v4, v6 })) = reserved.first() {
                let protos = reserved.iter().map(|(p, _)| p.name()).collect::<Vec<_>>().join(" and ");
                let fam = crate::reserved::RangeRow { proto: Proto::Tcp, range: *range, v4: *v4, v6: *v6 }.family();
                let sub = if range.admin {
                    format!("Administered range {} ({fam}): set with netsh or by an installer.", crate::reserved::span(range))
                } else {
                    format!("Runtime range {} ({fam}), most often Hyper-V's NAT (WSL, Docker).", crate::reserved::span(range))
                };
                return PortAnswer { shown: true, title, main: s(format!("Windows reserves port {port} for {protos}: binding it fails with WinError 10013 (access forbidden).")), sub: s(sub), ..PortAnswer::default() };
            }
            // No table shows a holder, and the bind says it is taken: a socket bound without
            // listening (the tables list listeners and connections only), or an exclusive one.
            let failed = |b: Bind| states.iter().filter(|x| x.bind.as_ref() == Some(&b)).map(|x| x.proto.name()).collect::<Vec<_>>().join(" and ");
            let taken = failed(Bind::InUse);
            if !taken.is_empty() {
                return PortAnswer {
                    shown: true,
                    title,
                    main: s(format!("Something on this computer holds port {port} for {taken}, and no table shows what.")),
                    sub: s("Binding it fails with WinError 10048 (address in use): a socket bound without listening is in no table."),
                    ..PortAnswer::default()
                };
            }
            let refused = failed(Bind::Forbidden);
            if !refused.is_empty() {
                // Only TCP is bound. A refusal can arrive before its reservation lists.
                let sub = refused_bind_note(states.iter().find(|x| x.bind == Some(Bind::Forbidden)).and_then(|x| x.reserve.as_ref()));
                return PortAnswer { shown: true, title, main: s(format!("Windows refuses port {port} for {refused}: binding it fails with WinError 10013 (access forbidden).")), sub: s(sub), ..PortAnswer::default() };
            }
            let out: Vec<&&Line> = open.iter().filter(|l| l.ep.remote.is_some_and(|r| r.port() == port)).collect();
            if out.is_empty() {
                let dynamic = states.iter().find_map(|x| match &x.dynamic {
                    Some(Ok(Some(d))) => Some(*d),
                    _ => None,
                });
                let unknown = states.iter().find_map(|x| match &x.reserve {
                    Some(Reserve::Unknown(e)) => Some(e.clone()),
                    _ => None,
                });
                // UDP's "unknown" is the unread UDP table (it is never bound), said on its own.
                let udp_unread = states.iter().find_map(|x| match &x.bind {
                    Some(Bind::Unknown(e)) if x.proto == Proto::Udp => Some(e.clone()),
                    _ => None,
                });
                let bind_unknown = states.iter().find_map(|x| match &x.bind {
                    Some(Bind::Unknown(e)) if x.proto != Proto::Udp => Some(e.clone()),
                    _ => None,
                });
                let sub = if let Some(e) = bind_unknown {
                    format!("Whether it can be bound is not known: {}", crate::procs::clean(&e))
                } else if let Some(e) = unknown {
                    format!("Whether Windows reserves it could not be read: {}", crate::procs::clean(&e))
                } else if states.iter().any(|x| x.reserve.is_none()) {
                    "Checking whether Windows reserves it…".into()
                } else if states.iter().any(|x| x.bind.is_none()) {
                    "Trying to bind it…".into()
                } else if udp_unread.is_some() {
                    "TCP binds it (IPv4 and IPv6); only the UDP table can say whether a UDP socket has it.".into()
                } else if let Some(d) = dynamic {
                    format!("Free now, but in Windows' dynamic range ({}-{}): Windows may hand it to an outgoing connection.", d.start, d.end())
                } else {
                    "TCP binds it (IPv4 and IPv6), no UDP socket has it, and Windows reserves it for neither.".into()
                };
                let main = match &udp_unread {
                    Some(why) => format!("Whether anything uses port {port} is not known: {why}."),
                    None => format!("Nothing on this computer uses port {port}."),
                };
                return PortAnswer { shown: true, title, main: s(main), sub: s(sub), none: true, ..PortAnswer::default() };
            }
            let mut who: Vec<String> = out.iter().map(|l| l.name.clone()).collect();
            who.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()).then_with(|| a.cmp(b)));
            who.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
            let more = if who.len() > 3 { format!(" and {} more", who.len() - 3) } else { String::new() };
            return PortAnswer {
                shown: true,
                title,
                main: s(format!("Nothing here listens on port {port}.")),
                sub: s(format!("{} go out to port {port} elsewhere: {}{more}.", view::plural(out.len(), "connection", "connections"), who.iter().take(3).cloned().collect::<Vec<_>>().join(", "))),
                none: true,
                ..PortAnswer::default()
            };
        };
        let listening = ls.iter().any(|l| l.ep.listening());
        let mut wheres: Vec<String> = ls.iter().map(|l| format!("{} {}", if l.ep.v6() { format!("{}v6", l.ep.proto.name()) } else { l.ep.proto.name().to_string() }, crate::tables::addr_text(l.ep.local))).collect();
        wheres.sort();
        wheres.dedup();
        let more_where = if wheres.len() > 3 { format!(" and {} more", wheres.len() - 3) } else { String::new() };
        let what = if listening { "listens on" } else { "uses it in" };
        let others = if owners.len() > 1 { format!(" · {} more", view::plural(owners.len() - 1, "process uses it", "processes use it")) } else { String::new() };
        let main = if *pid == 0 {
            format!("A connection its program has let go of ({}) {what} {}{more_where}{others}", ls[0].ep.state.map(|s| s.name()).unwrap_or_default(), wheres.iter().take(3).cloned().collect::<Vec<_>>().join(", "))
        } else {
            format!("{name} (PID {pid}) {what} {}{more_where}{others}", wheres.iter().take(3).cloned().collect::<Vec<_>>().join(", "))
        };
        let sub = if *pid == 0 {
            "No process owns it any more; Windows keeps it a little while.".to_string()
        } else {
            match self.facts_of(*pid, *start) {
                None => "Reading its command line…".into(),
                Some(f) => match (f.cmdline, f.path) {
                    (Some(c), _) if !c.is_empty() => c,
                    (_, Some(p)) => view::shown(&p),
                    _ => "Its command line is protected: Windows does not show it to this account.".into(),
                },
            }
        };
        PortAnswer { shown: true, title, main: s(main), sub: s(sub), ..PortAnswer::default() }
    }

    /// The facts lines of a detail panel.
    fn facts_lines(&self, d: &mut ProcDetail, pid: u32, start: u64, alive: bool) -> Option<Facts> {
        let protected = "(protected: Windows does not show it to this account)";
        if !alive {
            d.badge = s("exited");
            return None;
        }
        let f = self.facts_of(pid, start);
        match &f {
            None => {
                d.path = s("Reading…");
                d.cmdline = s("Reading…");
                d.user = s("Reading…");
            }
            Some(f) if !alive || f.gone => {
                d.badge = s("exited");
            }
            Some(f) => {
                d.path = s(f.path.as_ref().map(|p| view::shown(p)).unwrap_or_else(|| protected.into()));
                d.cmdline = s(f.cmdline.clone().filter(|c| !c.is_empty()).unwrap_or_else(|| protected.into()));
                d.user = s(f.user.clone().unwrap_or_else(|| if f.user_unknown { "(could not be read: Windows could not look up the account's name; asked again shortly)".into() } else { protected.into() }));
                if f.elevated == Some(true) {
                    d.badge = s("administrator");
                } else if !f.opened {
                    d.badge = s("protected");
                }
                d.can_reveal = f.path.is_some();
            }
        }
        if start != 0
            && let Some(t) = self.svc.os.local(start)
        {
            let secs = self.svc.os.now().saturating_sub(start) / 10_000_000;
            d.started = s(format!("{} · {} ago", view::date_time(t), view::duration(secs)));
        }
        f
    }

    fn port_detail(&self, lines: &[Line]) -> (ProcDetail, Vec<EndpointLine>) {
        let Some((pid, start)) = self.st.borrow().focus else { return (ProcDetail::default(), Vec::new()) };
        let (name, alive) = {
            let st = self.st.borrow();
            (view::proc_name(pid, start, &st.procs), pid == 0 || st.procs.get(&pid).is_some_and(|p| p.start == start))
        };
        let mut d = ProcDetail { shown: true, name: s(&name), pid: s(format!("PID {pid}")), ..ProcDetail::default() };
        if pid == 0 {
            d.badge = s("no process");
            d.note = s("Connections its program has closed or let go of: TIME_WAIT keeps a closed connection up to 2 minutes, so late packets are not taken for a new one.");
        } else if pid == 4 {
            d.badge = s("Windows kernel");
            d.note = s("The Windows kernel listens for SMB (445), NetBIOS (137-139) and http.sys, through which IIS, WinRM and other services take their ports.");
        } else {
            self.facts_lines(&mut d, pid, start, alive);
        }
        let mut mine: Vec<Line> = lines.iter().filter(|l| l.key.pid == pid && l.key.start == start).cloned().collect();
        view::sort(&mut mine, Col::LocalPort, true);
        d.endpoints_title = s(format!("ENDPOINTS · {}", mine.iter().filter(|l| l.mark != Mark::Closed).count()));
        if mine.len() > ENDPOINTS_SHOWN {
            d.endpoints_more = s(format!("+{} more", mine.len() - ENDPOINTS_SHOWN));
        }
        let eps = mine.iter().take(ENDPOINTS_SHOWN).map(view::endpoint_line).collect();
        let sel = {
            let st = self.st.borrow();
            st.selected.and_then(|k| st.tracker.get(&k)).map(|r| r.ep)
        };
        d.can_copy = sel.is_some();
        if let Some(ep) = sel
            && ep.proto == Proto::Tcp
            && ep.state != Some(TcpState::Listen)
        {
            d.close_shown = true;
            d.close_tip = s(if self.elevated { "Closing one connection is not in this version." } else { "Closing one connection needs administrator rights, which VibePort does not ask for." });
        }
        match self.end_check(&(pid, start, name)) {
            Ok(()) => {
                d.end_enabled = true;
                d.end_tip = s("End this process (Del)");
            }
            Err(e) => d.end_tip = s(e),
        }
        (d, eps)
    }

    fn rebuild_locks(&self, ui: &AppWindow) {
        let elevated = self.elevated;
        let (info, rows, status, warn, scroll, sel) = {
            let st = self.st.borrow();
            let mut info = LockInfo::default();
            let mut rows = Vec::new();
            let mut status = "Drop a file or folder on the window, or paste its path above.".to_string();
            let mut warn = false;
            let mut holders: Vec<(u32, u64)> = Vec::new();
            if let Some(p) = &st.lock_path {
                info.name = s(p.file_name().map(|n| crate::procs::clean(&n.to_string_lossy())).unwrap_or_else(|| view::shown(p)));
                info.folder = s(p.parent().map(|d| format!("in {}", view::shown(d))).unwrap_or_default());
            }
            if st.checking {
                info.state = 1;
                info.message = s("Checking…");
                if let Some(p) = &st.lock_path {
                    status = format!("Checking {}…", view::shown(p));
                }
            } else {
                match &st.report {
                    None => {}
                    Some(Err(e)) => {
                        info.state = 3;
                        let e = crate::procs::clean(e);
                        info.message = s(&e);
                        status = e;
                        warn = true;
                    }
                    Some(Ok(rep)) => {
                        info.state = 2;
                        info.kind = s(if rep.is_dir { "FOLDER" } else { "FILE" });
                        let at = self.svc.os.local(st.checked_at).map(view::clock).unwrap_or_default();
                        info.checked = s(&at);
                        info.holders = s(rep.held.len().to_string());
                        info.holders_sub = s(if rep.held.len() == 1 { "process" } else { "processes" });
                        info.files = s(rep.files.to_string());
                        info.files_sub = s(if rep.truncated { "the first" } else if rep.files == 1 { "file" } else { "files" });
                        let mut notes = Vec::new();
                        if rep.truncated {
                            notes.push(format!("Checked the first {} files of the folder (it has more).", crate::locks::FOLDER_LIMIT));
                        }
                        if rep.unreadable_dirs > 0 {
                            notes.push(format!("{} could not be read in full.", view::plural(rep.unreadable_dirs, "folder", "folders")));
                        }
                        if rep.too_long > 0 {
                            notes.push(format!("{} too deep for the Restart Manager {} not checked.", view::plural(rep.too_long, "file", "files"), if rep.too_long == 1 { "was" } else { "were" }));
                        }
                        info.note = s(notes.join(" "));
                        let what = if rep.is_dir { "the folder" } else { "the file" };
                        // Files may be there: too deep, or in folders that could not be read.
                        let none_checked = rep.files == 0 && (rep.too_long > 0 || rep.unreadable_dirs > 0);
                        if rep.held.is_empty() {
                            info.message = s(if rep.is_dir && none_checked {
                                format!("None of the files in {} could be checked.", info.name)
                            } else if rep.is_dir && rep.files == 0 {
                                format!("{} has no files, so nothing holds any open.", info.name)
                            } else if rep.is_dir {
                                format!("Nothing holds a file in {} open.", info.name)
                            } else {
                                format!("Nothing holds {} open.", info.name)
                            });
                            // Why a delete may still fail, once something was checked.
                            if !none_checked {
                                info.reasons = s(crate::locks::reasons(rep, elevated).iter().map(|r| format!("· {r}")).collect::<Vec<_>>().join("\n"));
                            }
                            status = if none_checked {
                                format!("Checked {} at {at}: none of its files could be checked", view::shown(&rep.target))
                            } else {
                                format!("Checked {} at {at}: nothing holds {what} open", view::shown(&rep.target))
                            };
                        } else {
                            status = format!("Checked {} at {at}: {} {}", view::shown(&rep.target), view::plural(rep.held.len(), "process holds", "processes hold"), what);
                        }
                        // Holders by name, then PID and start (a total order).
                        let mut list: Vec<(&Held, String)> = rep.held.iter().map(|h| (h, self.holder_name(&st, h.holder.pid, h.holder.start))).collect();
                        list.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()).then_with(|| a.1.cmp(&b.1)).then(a.0.holder.pid.cmp(&b.0.holder.pid)).then(a.0.holder.start.cmp(&b.0.holder.start)));
                        for (i, (h, name)) in list.iter().enumerate() {
                            let key = (h.holder.pid, h.holder.start);
                            holders.push(key);
                            let holds = holds_text(h, rep);
                            let app = match (h.holder.app.as_str(), h.holder.service.as_str()) {
                                ("", "") => String::new(),
                                (a, "") => a.to_string(),
                                ("", sv) => sv.to_string(),
                                (a, sv) if a.eq_ignore_ascii_case(sv) => a.to_string(),
                                (a, sv) => format!("{a} ({sv})"),
                            };
                            rows.push(HolderRow {
                                id: i as i32,
                                name: s(name),
                                pid: s(h.holder.pid.to_string()),
                                kind: s(h.holder.kind.word()),
                                app: s(&app),
                                holds: s(&holds),
                                selected: st.holder_sel == Some(key),
                                a11y: s(format!("{name}, PID {}, {}, {app}, holds {holds}", h.holder.pid, h.holder.kind.word())),
                            });
                        }
                    }
                }
            }
            let scroll = st.holder_sel.and_then(|h| holders.iter().position(|x| *x == h)).map(|i| (i as i32, st.lock_scroll_seq));
            (info, rows, status, warn, scroll, holders)
        };
        self.st.borrow_mut().holders = sel;
        sync(&self.holders, rows);
        ui.set_lock(info);
        ui.set_status_left(s(self.portable_status(status)));
        ui.set_status_warn(warn);
        if let Some((i, seq)) = scroll {
            ui.set_lock_scroll_to(i);
            ui.set_lock_scroll_seq(seq);
        }
        let d = self.lock_detail();
        ui.set_detail(d);
        sync(&self.endpoints, Vec::new());
    }

    fn lock_detail(&self) -> ProcDetail {
        let Some((pid, start)) = self.st.borrow().holder_sel else { return ProcDetail::default() };
        let (name, alive, kind, service, holds, explorer) = {
            let st = self.st.borrow();
            let name = self.holder_name(&st, pid, start);
            let Some(h) = self.held(&st, pid, start) else { return ProcDetail::default() };
            let rep = match &st.report {
                Some(Ok(r)) => r,
                _ => return ProcDetail::default(),
            };
            let holds = match (h.files.as_slice(), h.among) {
                ([one], 0) => view::shown(one),
                (fs, 0) => format!("{}: {}", view::plural(fs.len(), "file", "files"), fs.iter().take(20).map(|f| view::shown(f.strip_prefix(&rep.target).unwrap_or(f))).collect::<Vec<_>>().join(", ")),
                ([], n) => format!("one or more of {n} files (not told apart)"),
                (fs, n) => format!("{}: {}; maybe more among {n} files not told apart", view::plural(fs.len(), "file", "files"), fs.iter().take(20).map(|f| view::shown(f.strip_prefix(&rep.target).unwrap_or(f))).collect::<Vec<_>>().join(", ")),
            };
            (name.clone(), st.lock_procs.get(&pid).is_some_and(|p| p.start == start), h.holder.kind, h.holder.service.clone(), holds, h.holder.is_explorer(&name))
        };
        let explorer_enabled = !self.st.borrow().acting;
        let mut d = ProcDetail { shown: true, name: s(&name), pid: s(format!("PID {pid}")), holds: s(holds), explorer, explorer_enabled, can_copy: true, ..ProcDetail::default() };
        self.facts_lines(&mut d, pid, start, alive);
        if d.badge.is_empty() {
            d.badge = s(if service.is_empty() { kind.word().to_string() } else { format!("service {service}") });
        }
        match self.end_check(&(pid, start, name)) {
            Ok(()) => {
                d.end_enabled = true;
                d.end_tip = s("End this process (Del)");
            }
            Err(e) => d.end_tip = s(e),
        }
        d
    }

    // ---------- for the tests ----------

    pub fn row_keys(&self) -> Vec<Key> {
        self.st.borrow().frame.clone()
    }

    pub fn checking(&self) -> bool {
        self.st.borrow().checking
    }
}

/// The processes with an open endpoint of the row's protocol and of a family the row lists whose
/// local port is in its range: (pid, name), by name (a total order: pid and start end it).
fn in_use(r: &crate::reserved::RangeRow, open: &[&Line]) -> Vec<(u32, String)> {
    let mut v: Vec<(u32, u64, String)> = Vec::new();
    for l in open.iter().filter(|l| l.ep.proto == r.proto && r.range.contains(l.ep.local.port()) && if l.ep.v6() { r.v6 } else { r.v4 }) {
        if !v.iter().any(|x| x.0 == l.key.pid && x.1 == l.key.start) {
            v.push((l.key.pid, l.key.start, crate::procs::clean(&l.name)));
        }
    }
    v.sort_by(|a, b| a.2.to_lowercase().cmp(&b.2.to_lowercase()).then_with(|| a.2.cmp(&b.2)).then(a.0.cmp(&b.0)).then(a.1.cmp(&b.1)));
    v.into_iter().map(|(p, _, n)| (p, n)).collect()
}

/// "System", "node.exe, System", "node.exe, System +3"
fn users_text(users: &[(u32, String)]) -> String {
    let mut names: Vec<&str> = users.iter().map(|u| u.1.as_str()).collect();
    names.dedup();
    let more = if names.len() > 2 { format!(" +{}", names.len() - 2) } else { String::new() };
    format!("{}{more}", names.iter().take(2).copied().collect::<Vec<_>>().join(", "))
}

/// Does a range pass the bar's filter? A port: the range holds it; `pid:`: that process has a
/// port in it; words: the row's words.
fn range_passes(f: &Filter, r: &crate::reserved::RangeRow, pids: &[u32], hay: &str) -> bool {
    use crate::filter::Term;
    f.error.is_none()
        && f.terms.iter().all(|t| match t {
            Term::Port(p) => r.range.contains(*p),
            Term::Pid(p) => pids.contains(p),
            Term::Text(w) => hay.contains(w.as_str()),
        })
}

/// A RESERVED tile: ("5 ranges", "163 ports"), or unknown when its lists could not be read.
fn range_tile(snap: &Snapshot, proto: Proto, all: &[crate::reserved::RangeRow]) -> (String, String) {
    use crate::reserved::slot;
    let failed: Vec<bool> = [false, true].iter().map(|v6| snap.excluded[slot(proto, *v6)].is_err()).collect();
    if failed.iter().all(|f| *f) {
        return ("unknown".into(), "not read".into());
    }
    let mine: Vec<&crate::reserved::RangeRow> = all.iter().filter(|r| r.proto == proto).collect();
    let ports: usize = mine.iter().map(|r| r.range.ports() as usize).sum();
    let sub = view::plural(ports, "port", "ports");
    let sub = match (failed[0], failed[1]) {
        (true, _) => format!("{sub} · IPv4 unknown"),
        (_, true) => format!("{sub} · IPv6 unknown"),
        _ => sub,
    };
    (view::plural(mine.len(), "range", "ranges"), sub)
}

/// A DYNAMIC tile: ("49152-65535", "16384 ports", starts below the default?).
fn dynamic_tile(snap: &Snapshot, proto: Proto) -> (String, String, bool) {
    use crate::reserved::slot;
    let span = |d: &crate::reserved::Dynamic| format!("{}-{}", d.start, d.end());
    let low = |d: &crate::reserved::Dynamic| d.start < 49152;
    match (&snap.dynamic[slot(proto, false)], &snap.dynamic[slot(proto, true)]) {
        (Ok(a), Ok(b)) if a == b => (span(a), view::plural(a.count as usize, "port", "ports"), low(a)),
        (Ok(a), Ok(b)) => (span(a), format!("IPv6 {}", span(b)), low(a) || low(b)),
        (Ok(a), Err(_)) => (span(a), "IPv6 unknown".into(), low(a)),
        (Err(_), Ok(b)) => (span(b), "IPv6 · IPv4 unknown".into(), low(b)),
        (Err(_), Err(_)) => ("unknown".into(), "not read".into(), false),
    }
}

/// Under the Reserved table: what the kinds mean, and a dynamic range moved below the default.
fn reserved_note(snap: &Snapshot) -> String {
    use crate::reserved::slot;
    let mut note = vec!["Binding a reserved port fails with WinError 10013 (access forbidden). Administered: set with netsh or by an installer. Runtime: held by a running program or service, most often Hyper-V's NAT (WSL, Docker, Windows Sandbox); Windows does not say which.".to_string()];
    // Per protocol: the families whose dynamic range starts below the default, and where.
    let low = |proto: Proto| -> Vec<(&'static str, u16)> {
        [(false, "ipv4"), (true, "ipv6")].iter().filter_map(|(v6, fam)| snap.dynamic[slot(proto, *v6)].as_ref().ok().filter(|d| d.start < 49152).map(|d| (*fam, d.start))).collect()
    };
    let (tcp, udp) = (low(Proto::Tcp), low(Proto::Udp));
    let sentence = |what: &str, start: u16, cmd_proto: &str, also: &str| {
        format!("{what} at {start}, not 49152, so reservations land among development ports. An administrator can move it back: netsh int ipv4 set dynamic {cmd_proto} start=49152 num=16384{also}")
    };
    if !tcp.is_empty() && tcp == udp {
        // One sentence for both (the usual case: the same update moved both).
        let also = if tcp.len() > 1 { " (and the same for udp, and with ipv6)" } else { " (and the same for udp)" };
        note.push(sentence("The TCP and UDP dynamic ranges start", tcp[0].1, "tcp", also).replace("int ipv4", &format!("int {}", tcp[0].0)));
    } else {
        for (proto, l) in [("TCP", &tcp), ("UDP", &udp)] {
            if let Some((fam, start)) = l.first() {
                let also = if l.len() > 1 { " (and the same with ipv6)" } else { "" };
                note.push(sentence(&format!("The {proto} dynamic range starts"), *start, &proto.to_lowercase(), also).replace("int ipv4", &format!("int {fam}")));
            }
        }
    }
    note.join("\n")
}

/// What a holder holds, for its row.
fn holds_text(h: &Held, rep: &Report) -> String {
    let rel = |f: &PathBuf| f.strip_prefix(&rep.target).ok().filter(|r| !r.as_os_str().is_empty()).map(view::shown).unwrap_or_else(|| f.file_name().map(|n| crate::procs::clean(&n.to_string_lossy())).unwrap_or_default());
    match (h.files.as_slice(), h.among) {
        ([one], 0) => rel(one),
        (fs, 0) => view::plural(fs.len(), "file", "files"),
        ([], n) => format!("one or more of {n} files"),
        (fs, n) => format!("{}, maybe more among {n}", view::plural(fs.len(), "file", "files")),
    }
}
