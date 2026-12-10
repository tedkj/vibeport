//! A small JSON file the app remembers things in (theme, window choices, recent entries).
//! Missing or garbled means defaults, but a garbled file is never written over: it is kept aside
//! as `prefs.json.broken` (replacing an older copy, as in VibeBackup), at start (and told) or by
//! the next write (told once that write is done). A file that is there but cannot be read right
//! now is never overwritten. The window's changes are kept as changes, not as a merged value:
//! every write reads the file afresh and puts the unwritten changes onto what it read, so another
//! instance's prefs stay, even when this window started on defaults because the file could not
//! be read then (the family's fix). Writes happen off the UI thread, whole or not at
//! all.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

thread_local! {
    /// prefs.json reads made on this thread (the tests check the window's thread makes none
    /// after start).
    static READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many times this thread has read a prefs file.
pub fn reads_here() -> usize {
    READS.with(|r| r.get())
}

fn counted_read(path: &Path) -> std::io::Result<Vec<u8>> {
    READS.with(|r| r.set(r.get() + 1));
    std::fs::read(path)
}

/// One change of this window's to the prefs (set a field, remember an entry), applied onto the
/// newest prefs right before each write. An absolute setter, never a toggle: it is applied again
/// onto each fresh read until it is written.
pub type Change<T> = Arc<dyn Fn(&mut T) + Send + Sync>;

pub struct Store<T> {
    path: PathBuf,
    /// This window's changes that are not in the file yet, oldest first.
    changes: Arc<Mutex<Vec<Change<T>>>>,
    /// This window's prefs as last loaded or written: what the changes go onto when the file is
    /// missing, empty or garbled.
    own: Arc<Mutex<T>>,
    write: Arc<Mutex<()>>,
    /// A write found the file garbled and kept it aside; the good one is not written yet.
    aside: Arc<AtomicBool>,
    /// A garbled file was kept aside and this window's prefs written in its place, and nobody
    /// has told the user yet.
    garbled_new: Arc<AtomicBool>,
    /// Never written (a portable copy whose folder cannot be written): the saved file is read,
    /// the changes live in memory and are lost at exit.
    memory_only: bool,
    /// A memory-only store has read its file once: from then on its prefs are the ones in memory.
    loaded: Arc<AtomicBool>,
}

impl<T> Clone for Store<T> {
    fn clone(&self) -> Self {
        Store {
            path: self.path.clone(),
            changes: self.changes.clone(),
            own: self.own.clone(),
            write: self.write.clone(),
            aside: self.aside.clone(),
            garbled_new: self.garbled_new.clone(),
            memory_only: self.memory_only,
            loaded: self.loaded.clone(),
        }
    }
}

/// A lock that a panic elsewhere does not turn into a second one (the test rigs flush in Drop).
fn lock<X>(m: &Mutex<X>) -> MutexGuard<'_, X> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Defaults when the file is missing or garbled; an error when it is there but unreadable now.
pub fn read<T: DeserializeOwned + Default>(path: &Path) -> std::io::Result<T> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(serde_json::from_str(&t).unwrap_or_default()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::InvalidData => Ok(T::default()),
        Err(e) => Err(e),
    }
}

/// An empty (or blank) file is just empty: defaults, written over like a missing one.
fn blank(b: &[u8]) -> bool {
    b.iter().all(|c| c.is_ascii_whitespace())
}

/// Whole or not at all: a crash or a power cut mid-write leaves the old file. The temp file sits
/// beside the target and is this process's own (named by its id, and made create-new), so
/// neither a second instance writing at the same moment nor a file of the user's that happens to
/// have its name is ever written into or removed: a name already taken moves on to the next.
/// It is on the disk (`sync_all`, FlushFileBuffers) before it takes the name, so a power cut
/// right after cannot leave the name on zeros, and it is removed on every error. std's
/// rename replaces with POSIX semantics on NTFS: a reader holding the file open (another
/// instance, a scanner) does not block it, where MoveFileExW is refused. The new file takes the
/// folder's attributes and ACL, as before.
pub fn write_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let pid = std::process::id();
    let mut n = 0;
    let (tmp, mut file) = loop {
        let tmp = path.with_extension(if n == 0 { format!("{pid}.tmp") } else { format!("{pid}-{n}.tmp") });
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 20 => n += 1,
            Err(e) => return Err(e),
        }
    };
    let r = file.write_all(body).and_then(|_| file.sync_all());
    drop(file);
    let r = r.and_then(|_| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

impl<T: Serialize + DeserializeOwned + Default + Clone + Send + 'static> Store<T> {
    pub fn new(path: PathBuf) -> Store<T> {
        Store { path, changes: Default::default(), own: Default::default(), write: Default::default(), aside: Default::default(), garbled_new: Default::default(), memory_only: false, loaded: Default::default() }
    }

    /// A store that reads `path` but never writes anything, nor moves a garbled file aside (a
    /// portable copy on a write-protected stick): the window's changes live in memory and are
    /// lost at exit.
    pub fn memory_only(path: PathBuf) -> Store<T> {
        Store { memory_only: true, ..Store::new(path) }
    }

    pub fn is_memory_only(&self) -> bool {
        self.memory_only
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn broken_path(&self) -> PathBuf {
        self.path.with_extension("json.broken")
    }

    /// The prefs; defaults when missing, garbled or unreadable now. Reads only.
    pub fn load(&self) -> T {
        if self.memory_only && self.loaded.swap(true, Ordering::SeqCst) {
            return lock(&self.own).clone();
        }
        let v: T = read(&self.path).unwrap_or_default();
        *lock(&self.own) = v.clone();
        v
    }

    /// As `load`, at start: a file that is there but cannot be parsed is moved aside to
    /// `prefs.json.broken` (never silently saved over), and its new name is returned to tell.
    pub fn load_at_start(&self) -> (T, Option<PathBuf>) {
        if self.memory_only {
            return (self.load(), None);
        }
        let Ok(text) = std::fs::read_to_string(&self.path) else { return (self.load(), None) };
        if text.trim().is_empty() || serde_json::from_str::<T>(&text).is_ok() {
            return (self.load(), None);
        }
        let aside = self.broken_path();
        *lock(&self.own) = T::default();
        match std::fs::rename(&self.path, &aside) {
            Ok(()) => (T::default(), Some(aside)),
            Err(_) => (T::default(), None),
        }
    }

    /// Whether a garbled file was kept aside and this window's prefs written in its place since
    /// this was last asked: the window says so once, and only then (both are true by then).
    pub fn take_garbled(&self) -> bool {
        self.garbled_new.swap(false, Ordering::AcqRel)
    }

    /// One change of this window's: kept until it is in the file, and written now (`flush`).
    /// Call it off the UI thread (it reads the file).
    pub fn change(&self, f: Change<T>) {
        lock(&self.changes).push(f);
        self.flush();
    }

    /// Write the unwritten changes: read the file afresh, put every change onto it in order,
    /// write the result, and only then forget the changes. While the file cannot be read nothing
    /// is written and the changes wait for the next write (one still waiting at exit is lost:
    /// never this window's defaults over a file it could not read). A garbled file is kept aside
    /// first (never written over), and a garbled, empty or missing one is replaced by this
    /// window's own prefs with the changes.
    pub fn flush(&self) {
        let _w = lock(&self.write);
        let n = lock(&self.changes).len();
        if n == 0 {
            return;
        }
        if self.memory_only {
            let todo: Vec<Change<T>> = lock(&self.changes).drain(..n).collect();
            let mut own = lock(&self.own);
            for f in &todo {
                f(&mut own);
            }
            return;
        }
        let base = match counted_read(&self.path) {
            Ok(b) if blank(&b) => Some(lock(&self.own).clone()),
            Ok(b) => match serde_json::from_slice::<T>(&b) {
                Ok(v) => Some(v),
                // Garbled since the start: kept aside (replacing an older copy), never written over.
                Err(_) if std::fs::rename(&self.path, self.broken_path()).is_ok() => {
                    self.aside.store(true, Ordering::SeqCst);
                    Some(lock(&self.own).clone())
                }
                Err(_) => None,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(lock(&self.own).clone()),
            Err(_) => None,
        };
        let Some(mut v) = base else { return };
        let todo: Vec<Change<T>> = lock(&self.changes)[..n].to_vec();
        for f in &todo {
            f(&mut v);
        }
        let ok = serde_json::to_vec_pretty(&v).map(|b| write_atomic(&self.path, &b).is_ok()).unwrap_or(false);
        if ok {
            lock(&self.changes).drain(..n);
            *lock(&self.own) = v;
            // Kept aside and replaced: now it is true to say so.
            if self.aside.swap(false, Ordering::SeqCst) {
                self.garbled_new.store(true, Ordering::Release);
            }
        }
    }
}
