//! Setup and uninstall wizards.

use std::path::PathBuf;
use std::rc::Rc;

use aeronix_core::{history, installer, paths, quarantine, settings};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::{SetupWindow, UninstallWindow, WizStep, WizardState};

const INSTALL_STEPS: &[(u32, &str)] = &[
    (8, "Preparing secure folders"),
    (24, "Stopping older versions"),
    (40, "Copying program files"),
    (56, "Creating shortcuts"),
    (70, "Registering with Windows"),
    (84, "Configuring start with Windows"),
    (92, "Setting up the protection service"),
];

fn steps_model(texts: &[&str]) -> Rc<VecModel<WizStep>> {
    Rc::new(VecModel::from(texts.iter().map(|t| WizStep { text: (*t).into(), state: 0 }).collect::<Vec<_>>()))
}

/// Marks steps before `current` done, `current` running (or done when `finished`), the rest waiting.
fn mark(model: &VecModel<WizStep>, current: usize, finished: bool) {
    for i in 0..model.row_count() {
        let mut s = model.row_data(i).unwrap();
        let state = if i < current || (finished && i == current) { 2 } else if i == current { 1 } else { 0 };
        if s.state != state {
            s.state = state;
            model.set_row_data(i, s);
        }
    }
}

fn default_target(picked: PathBuf) -> PathBuf {
    let name = picked.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if name.contains("aeronix") { picked } else { picked.join(aeronix_core::APP_NAME) }
}

pub fn run_setup() -> anyhow::Result<()> {
    if !aeronix_core::hardening::is_elevated() && !cfg!(debug_assertions) {
        anyhow::bail!("Setup needs administrator rights. Right-click AeronixSetup.exe and choose 'Run as administrator'.");
    }
    let w = SetupWindow::new()?;
    let ws = w.global::<WizardState>();
    ws.set_version(aeronix_core::VERSION.into());
    ws.set_upgrade(installer::is_installed());
    let dir = paths::install_dir().display().to_string();
    ws.set_dir_error(installer::validate_install_dir(&dir).unwrap_or_default().into());
    ws.set_install_dir(dir.into());
    let steps = steps_model(&INSTALL_STEPS.iter().map(|s| s.1).collect::<Vec<_>>());
    ws.set_steps(ModelRc::from(steps.clone()));

    let weak = w.as_weak();
    ws.on_validate(move |t| {
        if let Some(w) = weak.upgrade() {
            w.global::<WizardState>().set_dir_error(installer::validate_install_dir(&t).unwrap_or_default().into());
        }
    });

    let weak = w.as_weak();
    ws.on_browse(move || {
        if let Some(p) = rfd::FileDialog::new().set_title("Choose where to install Aeronix").pick_folder() {
            if let Some(w) = weak.upgrade() {
                let target = default_target(aeronix_core::settings::strip_verbatim(p)).display().to_string();
                let ws = w.global::<WizardState>();
                ws.set_dir_error(installer::validate_install_dir(&target).unwrap_or_default().into());
                ws.set_install_dir(target.into());
            }
        }
    });

    let weak = w.as_weak();
    ws.on_install(move || {
        let Some(w) = weak.upgrade() else { return };
        let ws = w.global::<WizardState>();
        let opts = installer::InstallOptions { dir: ws.get_install_dir().to_string(), desktop_shortcut: ws.get_desktop(), auto_start: ws.get_autostart() };
        if let Some(e) = installer::validate_install_dir(&opts.dir) {
            ws.set_dir_error(e.into());
            return;
        }
        ws.set_step(3);
        ws.set_progress(0.0);
        ws.set_progress_text("Starting...".into());
        let weak = weak.clone();
        std::thread::spawn(move || {
            let w2 = weak.clone();
            let progress = move |pct: u32, text: &str| {
                let text = text.to_string();
                let _ = w2.upgrade_in_event_loop(move |w| {
                    let ws = w.global::<WizardState>();
                    ws.set_progress(pct as f32 / 100.0);
                    ws.set_progress_text(text.into());
                    let current = INSTALL_STEPS.iter().rposition(|(t, _)| *t <= pct).unwrap_or(0);
                    if let Some(m) = ws.get_steps().as_any().downcast_ref::<VecModel<WizStep>>() {
                        mark(m, current, pct >= 100);
                    }
                });
            };
            let r = installer::install(&opts, &progress);
            let _ = weak.upgrade_in_event_loop(move |w| {
                let ws = w.global::<WizardState>();
                match r {
                    Ok(()) => {
                        ws.set_error(SharedString::default());
                        ws.set_install_path(paths::install_dir().display().to_string().into());
                    }
                    Err(e) => ws.set_error(e.into()),
                }
                ws.set_step(4);
            });
        });
    });

    let weak = w.as_weak();
    ws.on_finish(move || {
        if let Some(w) = weak.upgrade() {
            let ws = w.global::<WizardState>();
            if ws.get_launch() && ws.get_error().is_empty() {
                let _ = std::process::Command::new(paths::installed_exe()).current_dir(paths::install_dir()).spawn();
            }
            let _ = w.hide();
        }
        let _ = slint::quit_event_loop();
    });
    let weak = w.as_weak();
    ws.on_cancel(move || {
        if let Some(w) = weak.upgrade() {
            let _ = w.hide();
        }
        let _ = slint::quit_event_loop();
    });

    // Closing mid-install would leave a half-installed copy behind: keep the window open.
    let weak = w.as_weak();
    w.window().on_close_requested(move || {
        let busy = weak.upgrade().map(|w| w.global::<WizardState>().get_step() == 3).unwrap_or(false);
        if busy { slint::CloseRequestResponse::KeepWindowShown } else { slint::CloseRequestResponse::HideWindow }
    });

    w.run()?;
    Ok(())
}

pub fn run_uninstall(quiet: bool) -> anyhow::Result<()> {
    if !aeronix_core::hardening::is_elevated() && !cfg!(debug_assertions) {
        anyhow::bail!("Uninstalling needs administrator rights.");
    }
    paths::set_role(paths::Role::Ui);
    settings::load();

    if quiet {
        installer::uninstall(false, &|_, _| {});
        installer::finish_removal();
        return Ok(());
    }

    let w = UninstallWindow::new()?;
    let ws = w.global::<WizardState>();
    ws.set_version(aeronix_core::VERSION.into());
    ws.set_fig_quarantine(quarantine::count().to_string().into());
    ws.set_fig_scans(history::recent_scans(1_000_000).len().to_string().into());
    ws.set_fig_blocked((settings::blocked_ips().len() + settings::blocked_apps().len() + settings::blocked_sites().len()).to_string().into());
    let texts: Vec<&str> = installer::UNINSTALL_STEPS.iter().map(|s| s.text).collect();
    let steps = steps_model(&texts);
    ws.set_steps(ModelRc::from(steps.clone()));

    let weak = w.as_weak();
    ws.on_uninstall(move || {
        let Some(w) = weak.upgrade() else { return };
        let ws = w.global::<WizardState>();
        let keep = ws.get_keep_data();
        ws.set_step(2);
        let weak = weak.clone();
        std::thread::spawn(move || {
            let w2 = weak.clone();
            let progress = move |i: usize, pct: u32| {
                let _ = w2.upgrade_in_event_loop(move |w| {
                    let ws = w.global::<WizardState>();
                    ws.set_progress(pct as f32 / 100.0);
                    if let Some(m) = ws.get_steps().as_any().downcast_ref::<VecModel<WizStep>>() {
                        mark(m, i, false);
                    }
                });
            };
            let notes = installer::uninstall(keep, &progress);
            let _ = weak.upgrade_in_event_loop(move |w| {
                let ws = w.global::<WizardState>();
                ws.set_progress(1.0);
                if let Some(m) = ws.get_steps().as_any().downcast_ref::<VecModel<WizStep>>() {
                    mark(m, m.row_count().saturating_sub(1), true);
                }
                ws.set_notes(ModelRc::new(VecModel::from(notes.into_iter().map(SharedString::from).collect::<Vec<_>>())));
                ws.set_step(3);
            });
        });
    });
    let weak = w.as_weak();
    ws.on_finish(move || {
        if let Some(w) = weak.upgrade() {
            let _ = w.hide();
        }
        let _ = slint::quit_event_loop();
    });
    let weak = w.as_weak();
    ws.on_cancel(move || {
        if let Some(w) = weak.upgrade() {
            let _ = w.hide();
        }
        let _ = slint::quit_event_loop();
    });

    // Closing the window while removal runs would leave Windows half cleaned: keep it open.
    let weak = w.as_weak();
    w.window().on_close_requested(move || {
        let busy = weak.upgrade().map(|w| w.global::<WizardState>().get_step() == 2).unwrap_or(false);
        if busy { slint::CloseRequestResponse::KeepWindowShown } else { slint::CloseRequestResponse::HideWindow }
    });

    w.run()?;
    installer::finish_removal();
    Ok(())
}
