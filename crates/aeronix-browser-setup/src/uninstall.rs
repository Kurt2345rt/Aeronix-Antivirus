//! "Uninstall Aeronix Browser.exe": the wizard behind the Uninstall button in Windows Settings, Apps.
//! `--quiet` removes the program without a window and keeps the user's data.

#![windows_subsystem = "windows"]

mod common;

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};

use common::*;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

slint::include_modules!();

const STEPS: &[&str] = &["Closing Aeronix Browser", "Removing shortcuts", "Handling your data", "Removing program files", "Removing the Windows Apps entry"];

fn data_dir() -> PathBuf {
    local_app_data().join("AeronixAntivirus").join("Browser")
}

/// Bookmarks, pages in history and quick access sites, for the first page.
fn counts() -> (usize, usize, usize) {
    let settings: serde_json::Value = std::fs::read_to_string(data_dir().join("browser.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let list = |k: &str| settings[k].as_array().map(Vec::len).unwrap_or(0);
    let history = std::fs::read_to_string(data_dir().join("history.log")).map(|t| t.lines().count()).unwrap_or(0);
    // Settings saved before quick access existed show the first 12 bookmarks there.
    let sites = if settings["shortcuts"].is_array() { list("shortcuts") } else { list("bookmarks").min(12) };
    (list("bookmarks"), history, sites)
}

/// Removes everything setup added. Returns notes about anything that could not be removed.
fn uninstall(dir: &Path, keep_data: bool, progress: &dyn Fn(usize)) -> Vec<String> {
    let mut notes = Vec::new();
    let root = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);

    progress(0);
    close_browser_in(dir);

    progress(1);
    let shortcuts: String = root.open_subkey(SELF_KEY).and_then(|k| k.get_value("Shortcuts")).unwrap_or_default();
    for l in shortcuts.lines().map(str::trim).filter(|l| l.to_ascii_lowercase().ends_with(".lnk")) {
        if std::fs::remove_file(l).is_err() && Path::new(l).exists() {
            notes.push(format!("Could not remove the shortcut {l}."));
        }
    }

    progress(2);
    if !keep_data && data_dir().exists() {
        // The page engine can hold files for a moment after the browser closes.
        let gone = (0..8).any(|i| {
            if i > 0 {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            std::fs::remove_dir_all(data_dir()).is_ok() || !data_dir().exists()
        });
        if !gone {
            notes.push(format!("Some browser data is still in use. Delete {} by hand.", data_dir().display()));
        }
    }

    progress(3);
    let exe = dir.join(EXE);
    if std::fs::remove_file(&exe).is_err() && exe.exists() {
        notes.push(format!("Close Aeronix Browser, then delete {}.", exe.display()));
    }

    progress(4);
    for key in [PAGE_KEY, CLIENT_KEY] {
        let _ = root.delete_subkey_all(key);
    }
    if let Ok(apps) = root.open_subkey_with_flags(APPS_KEY, winreg::enums::KEY_SET_VALUE) {
        let _ = apps.delete_value(APPS_VALUE);
    }
    if root.delete_subkey_all(SELF_KEY).is_err() && root.open_subkey(SELF_KEY).is_ok() {
        notes.push("The entry in Windows Settings, Apps could not be removed.".into());
    }
    notes
}

/// The uninstaller cannot delete itself while it runs, so a short command does it afterwards.
fn remove_self(dir: &Path) {
    let me = dir.join(UNINSTALLER);
    let ok = |s: &str| !s.contains(['"', '%', '^', '!', '<', '>', '|', '&']);
    let (e, d) = (me.display().to_string(), dir.display().to_string());
    if ok(&e) && ok(&d) && me.is_file() {
        let _ = std::process::Command::new("cmd.exe")
            .raw_arg(format!("/d /c ping 127.0.0.1 -n 3 > nul & del /f /q \"{e}\" & rmdir \"{d}\""))
            .current_dir(std::env::temp_dir())
            .creation_flags(NO_WINDOW)
            .spawn();
    }
}

fn message(text: &str) {
    rfd::MessageDialog::new().set_title("Uninstall Aeronix Browser").set_description(text).show();
}

fn run_wizard(dir: PathBuf) -> Result<(), slint::PlatformError> {
    let w = BrowserUninstallWindow::new()?;
    let ws = w.global::<WizardState>();
    ws.set_version(env!("CARGO_PKG_VERSION").into());
    let (bookmarks, history, sites) = counts();
    ws.set_fig_quarantine(bookmarks.to_string().into());
    ws.set_fig_scans(history.to_string().into());
    ws.set_fig_blocked(sites.to_string().into());
    // Deleting bookmarks cannot be undone, so keeping them is the choice already made.
    ws.set_keep_data(true);
    ws.set_steps(ModelRc::from(steps_model(STEPS)));

    let removed = std::rc::Rc::new(std::cell::Cell::new(false));
    let weak = w.as_weak();
    let (target, started) = (dir.clone(), removed.clone());
    ws.on_uninstall(move || {
        let Some(w) = weak.upgrade() else { return };
        let ws = w.global::<WizardState>();
        let keep = ws.get_keep_data();
        ws.set_step(2);
        started.set(true);
        let (weak, dir) = (weak.clone(), target.clone());
        std::thread::spawn(move || {
            let w2 = weak.clone();
            let progress = move |i: usize| {
                let _ = w2.upgrade_in_event_loop(move |w| {
                    let ws = w.global::<WizardState>();
                    ws.set_progress(i as f32 / STEPS.len() as f32);
                    if let Some(m) = slint::Model::as_any(&ws.get_steps()).downcast_ref::<VecModel<WizStep>>() {
                        mark(m, i, false);
                    }
                });
            };
            let notes = uninstall(&dir, keep, &progress);
            let _ = weak.upgrade_in_event_loop(move |w| {
                let ws = w.global::<WizardState>();
                ws.set_progress(1.0);
                if let Some(m) = slint::Model::as_any(&ws.get_steps()).downcast_ref::<VecModel<WizStep>>() {
                    mark(m, STEPS.len() - 1, true);
                }
                ws.set_notes(ModelRc::new(VecModel::from(notes.into_iter().map(SharedString::from).collect::<Vec<_>>())));
                ws.set_step(3);
            });
        });
    });
    let close = |weak: slint::Weak<BrowserUninstallWindow>| {
        move || {
            if let Some(w) = weak.upgrade() {
                let _ = w.hide();
            }
            let _ = slint::quit_event_loop();
        }
    };
    ws.on_finish(close(w.as_weak()));
    ws.on_cancel(close(w.as_weak()));

    // Closing the window while removal runs would leave Windows half cleaned: keep it open.
    let weak = w.as_weak();
    w.window().on_close_requested(move || {
        let busy = weak.upgrade().map(|w| w.global::<WizardState>().get_step() == 2).unwrap_or(false);
        if busy { slint::CloseRequestResponse::KeepWindowShown } else { slint::CloseRequestResponse::HideWindow }
    });

    // Development only: open on a given page, for screenshots.
    if cfg!(debug_assertions) {
        if let Some(n) = std::env::var("AERONIX_STEP").ok().and_then(|v| v.parse().ok()) {
            ws.set_step(n);
        }
    }
    w.run()?;
    if removed.get() {
        remove_self(&dir);
    }
    Ok(())
}

fn main() {
    let quiet = std::env::args().any(|a| a == "--quiet");
    // Development builds open the wizard even without an install, to look at it.
    let dir = installed_dir().or_else(|| if cfg!(debug_assertions) { Some(std::env::temp_dir().join("AeronixNothingInstalled")) } else { None });
    let Some(dir) = dir else {
        if !quiet {
            message("Aeronix Browser is not installed for this Windows account.\n\nIf it came with Aeronix Antivirus, remove it with Aeronix Antivirus.");
        }
        return;
    };
    if quiet {
        uninstall(&dir, true, &|_| {});
        remove_self(&dir);
        return;
    }
    if let Err(e) = run_wizard(dir) {
        message(&format!("The uninstall window could not open: {e}"));
    }
}
