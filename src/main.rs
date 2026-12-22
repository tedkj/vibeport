// VibePort: one process, no browser engine, the software renderer.
#![windows_subsystem = "windows"]

use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
use slint::{ComponentHandle, Timer};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use vibeport::controller::{App, Services};

/// The real release-list fetcher (WinHTTP), the exe's alone: it is in no test build, not the
/// lib's, not the integration tests', not this exe's own unit tests', so no test can go online
/// (tests/pe.rs checks this line).
#[cfg(not(test))]
mod net;

thread_local! {
    /// The controller, for the wake-ups posted from other threads.
    static APP: RefCell<Option<Rc<App>>> = const { RefCell::new(None) };
}

/// The window's Win32 handle, for `host::fit_to_work_area`.
fn hwnd_of(w: &slint::winit_030::winit::window::Window) -> Option<isize> {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match w.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
        _ => None,
    }
}

fn main() -> Result<(), slint::PlatformError> {
    // DLL hardening, first of all: every DLL loaded from here on comes from
    // System32, never from the exe's own folder (the per-user install folder, which VibePort
    // runs elevated from too). The static imports are covered by the link flag
    // /DEPENDENTLOADFLAG:0x800 (build.rs).
    // SAFETY: a process-wide setting with a valid flag; nothing has been loaded by name yet.
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    // No Windows "No Disk" box: a file call on an empty card reader or drive gets its error back
    // instead of a modal box. tests/pe.rs checks this block comes next.
    // SAFETY: a process-wide setting with a valid flag, the bits already set kept.
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_FAILCRITICALERRORS, SetErrorMode};
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS);
    }
    // The command line: `VibePort.exe <path>...` (who holds them). VibePort takes no option: one
    // (`--...`) ends the process before any window or file (exit code 2).
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.iter().any(|a| a.as_encoded_bytes().starts_with(b"--")) {
        std::process::exit(2);
    }
    // Portable (a `portable` file beside the exe, or a removable disk) is decided before any
    // prefs are read, from the exe's final path.
    let exe = vibeport::portable::final_path(&std::env::current_exe().unwrap_or_default());
    #[allow(unused_mut)]
    let mut mode = vibeport::portable::detect(&exe);
    #[allow(unused_mut)]
    let mut paths = match &mode {
        vibeport::portable::Mode::Installed => vibeport::host::paths(),
        vibeport::portable::Mode::Portable { dir } | vibeport::portable::Mode::ReadOnly { dir, .. } => vibeport::portable::paths(dir),
    };
    // Live checks and measurements only: the app's folders in a place of the developer's choosing,
    // so nothing touches the real profile. It wins over portable. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBEPORT_DEV_HOME").map(std::path::PathBuf::from) {
        paths = vibeport::host::Paths { config: home.join("config"), local_data: home.join("local") };
        mode = vibeport::portable::Mode::Installed;
    }
    // The probe hands back the value it was asked about, and `main` goes on with that one only: the
    // old binding is gone (`dev_probe`).
    #[cfg(feature = "dev-hooks")]
    let paths = dev_probe(paths);
    // A write-protected stick: the saved settings are read, and changes live in memory (never
    // the profile).
    let file = paths.config.join("prefs.json");
    let prefs = if matches!(mode, vibeport::portable::Mode::ReadOnly { .. }) { vibeport::prefs::Store::memory_only(file) } else { vibeport::prefs::Store::new(file) };
    let ui = vibeport::window(&prefs)?;
    // The one place that names the real release-list fetcher (tests/pe.rs checks it): every test
    // hands the controller a fake, so no test goes online. This exe's unit-test build has no
    // `net` and never runs `main`: it gets a stand-in that fetches nothing.
    #[cfg(not(test))]
    let fetch = std::sync::Arc::new(net::fetch_release_list);
    #[cfg(test)]
    let fetch = std::sync::Arc::new(|_: &str| vibeport::check::Fetched::Failed("a test build has no fetcher".into()));
    let svc = Services::system(Arc::new(|| {
        let _ = slint::invoke_from_event_loop(|| {
            APP.with(|a| {
                let app = a.borrow().clone();
                if let Some(app) = app {
                    app.pump();
                }
            })
        });
    }), fetch, mode);
    let app = App::attach(&ui, prefs.clone(), svc);
    APP.with(|a| *a.borrow_mut() = Some(app.clone()));

    // `VibePort.exe <path>`: who holds it.
    let args: Vec<PathBuf> = args.into_iter().map(PathBuf::from).collect();
    if !args.is_empty() {
        app.open_paths(args);
    }

    // Files dragged in from Explorer: a frame while they hover, a check on drop.
    let dropped: Rc<RefCell<Vec<PathBuf>>> = Rc::default();
    // The window opens at its preferred size; on a small or highly scaled screen that runs past
    // the taskbar, so the first window event once it is on screen fits it into the monitor's work
    // area, once (a minimized start waits for the restore).
    let fitted = std::cell::Cell::new(false);
    {
        let (app, weak, dropped) = (app.clone(), ui.as_weak(), dropped.clone());
        ui.window().on_winit_window_event(move |window, event| {
            if !fitted.get() && window.with_winit_window(hwnd_of).flatten().and_then(vibeport::host::fit_to_work_area).is_some() {
                fitted.set(true);
            }
            match event {
                WindowEvent::HoveredFile(_) => {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_drop_hover(true);
                    }
                }
                WindowEvent::HoveredFileCancelled => {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_drop_hover(false);
                    }
                }
                WindowEvent::DroppedFile(path) => {
                    // One event per file: collect them, act once the batch is in.
                    let first = dropped.borrow().is_empty();
                    dropped.borrow_mut().push(path.clone());
                    if first {
                        let (app, weak, dropped) = (app.clone(), weak.clone(), dropped.clone());
                        Timer::single_shot(Duration::from_millis(0), move || {
                            if let Some(ui) = weak.upgrade() {
                                ui.set_drop_hover(false);
                            }
                            let files = std::mem::take(&mut *dropped.borrow_mut());
                            app.open_paths(files);
                        });
                    }
                }
                _ => {}
            }
            EventResult::Propagate
        });
    }

    #[cfg(feature = "dev-hooks")]
    if let Ok(secs) = std::env::var("VIBEPORT_DEV_QUIT_AFTER").map(|s| s.parse::<u64>().unwrap_or(10)) {
        Timer::single_shot(Duration::from_secs(secs), || {
            let _ = slint::quit_event_loop();
        });
    }

    let ran = ui.run();
    app.close_prefs(); // the changes of the last moments, still on their way to disk (bounded)
    app.finish_restart(); // a Restart Explorer under way: never leave without the desktop back
    APP.with(|a| *a.borrow_mut() = None);
    ran
}

/// Live checks only: with VIBEPORT_DEV_PROBE set, `main` writes the
/// app's data folders, one a line on stdout, and ends (exit 0) right after the dev home, before
/// any of them is used and before any window. Else it hands back the value it was given,
/// unchanged, and `main` goes on with it (`let paths = dev_probe(paths);`), so the folders the
/// probe names are the ones `main` uses. tests/pe.rs asks this before it starts the exe for real
/// (`run_exe`): every folder must be inside the scratch dev home it gave, so an override that is
/// gone, compiled out or too late fails there, by what the exe does.
#[cfg(feature = "dev-hooks")]
fn dev_probe(paths: vibeport::host::Paths) -> vibeport::host::Paths {
    use std::io::Write;
    if std::env::var_os("VIBEPORT_DEV_PROBE").is_some() {
        let mut out = std::io::stdout().lock();
        for f in [&paths.config, &paths.local_data] {
            let _ = writeln!(out, "{}", f.display());
        }
        let _ = out.flush();
        std::process::exit(0);
    }
    paths
}
