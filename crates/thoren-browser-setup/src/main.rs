//! ThorenBrowserSetup.exe: installs Thoren Browser on its own (for the current user, no administrator
//! rights) and can also run the Thoren Antivirus setup, which installs the browser with it.
//!
//! `--quiet [--dir=<folder>]` installs without a window.

#![windows_subsystem = "windows"]

mod common;
mod previous;

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};

use common::*;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

slint::include_modules!();

#[cfg(has_browser)]
static BROWSER: &[u8] = include_bytes!(env!("THOREN_BROWSER_BIN"));
#[cfg(not(has_browser))]
static BROWSER: &[u8] = &[];

#[cfg(has_uninstaller)]
static UNINSTALL: &[u8] = include_bytes!(env!("THOREN_UNINSTALL_BIN"));
#[cfg(not(has_uninstaller))]
static UNINSTALL: &[u8] = &[];

#[cfg(has_av)]
static ANTIVIRUS: &[u8] = include_bytes!(env!("THOREN_AV_BIN"));
#[cfg(not(has_av))]
static ANTIVIRUS: &[u8] = &[];

const AV_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ThorenAntivirus";

const STEPS: &[(u32, &str)] = &[
    (8, "Preparing"),
    (30, "Closing older versions"),
    (42, "Copying Thoren Browser"),
    (68, "Creating shortcuts"),
    (86, "Registering with Windows"),
];

fn default_dir() -> PathBuf {
    local_app_data().join("Programs").join("Thoren Browser")
}

fn check_dir(dir: &str) -> Option<String> {
    let d = dir.trim();
    if d.is_empty() {
        return Some("Choose an installation folder.".into());
    }
    if !Path::new(d).is_absolute() || d.trim_end_matches(['\\', '/']).len() <= 3 {
        return Some("Enter a full folder path. A drive root cannot be used.".into());
    }
    if d.contains(['"', '%', '^', '!', '<', '>', '|', '&']) {
        return Some("The folder name cannot contain any of these characters: \" % ^ ! < > | &".into());
    }
    None
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Runs `exe` with the "Run as administrator" prompt and waits for it to finish.
fn run_elevated(exe: &Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    let file = wide(&exe.display().to_string());
    let verb = wide("runas");
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.nShow = 1;
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            return Err("Windows did not start the Thoren Antivirus setup (administrator approval was declined).".into());
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        CloseHandle(info.hProcess);
    }
    Ok(())
}

/// The browser that Thoren Antivirus installed, when its setup finished.
fn av_browser() -> Option<PathBuf> {
    let k = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).open_subkey(AV_KEY).ok()?;
    let loc: String = k.get_value("InstallLocation").ok()?;
    Some(PathBuf::from(loc).join(EXE)).filter(|p| p.is_file())
}

/// Makes the shortcuts and returns their paths (one per line).
fn make_shortcuts(exe: &Path, dir: &Path, desktop: bool) -> Result<String, String> {
    let q = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "''"));
    let script = format!(
        "$ErrorActionPreference='Stop';$w=New-Object -ComObject WScript.Shell;$t={exe};\
         function Mk($f){{$l=Join-Path $w.SpecialFolders($f) 'Thoren Browser.lnk';$s=$w.CreateShortcut($l);$s.TargetPath=$t;$s.WorkingDirectory={dir};$s.Description='Thoren Browser: private, secure browsing';$s.IconLocation=\"$t,0\";$s.Save();$l}};\
         Mk 'Programs';{desk}",
        exe = q(exe),
        dir = q(dir),
        desk = if desktop { "Mk 'Desktop'" } else { "" }
    );
    let o = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|e| format!("Could not create shortcuts: {e}"))?;
    if !o.status.success() {
        return Err(format!("Could not create shortcuts: {}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n"))
}

/// Registers the browser for web addresses. It does not make itself the default: that is the
/// user's choice in Windows Settings.
fn register_browser(exe: &Path) -> std::io::Result<()> {
    let root = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let set = |key: String, name: &str, value: &str| -> std::io::Result<()> { root.create_subkey(key)?.0.set_value(name, &value) };
    let exe = exe.display().to_string();
    let icon = format!("{exe},0");
    set(PAGE_KEY.into(), "", "Thoren Browser page")?;
    set(PAGE_KEY.into(), "URL Protocol", "")?;
    set(format!(r"{PAGE_KEY}\DefaultIcon"), "", &icon)?;
    // After "--" the browser reads nothing as a switch, whatever the link contains.
    set(format!(r"{PAGE_KEY}\shell\open\command"), "", &format!("\"{exe}\" -- \"%1\""))?;
    set(CLIENT_KEY.into(), "", "Thoren Browser")?;
    set(format!(r"{CLIENT_KEY}\DefaultIcon"), "", &icon)?;
    set(format!(r"{CLIENT_KEY}\shell\open\command"), "", &format!("\"{exe}\""))?;
    let about = format!(r"{CLIENT_KEY}\Capabilities");
    set(about.clone(), "ApplicationName", "Thoren Browser")?;
    set(about.clone(), "ApplicationDescription", "Private, secure browsing")?;
    set(about.clone(), "ApplicationIcon", &icon)?;
    for scheme in ["http", "https"] {
        set(format!(r"{about}\URLAssociations"), scheme, "ThorenBrowserHTML")?;
    }
    set(format!(r"{about}\StartMenu"), "StartMenuInternet", APPS_VALUE)?;
    set(APPS_KEY.into(), APPS_VALUE, &about)
}

/// The entry in Windows Settings, Apps. Its Uninstall button opens the uninstall wizard.
fn register(dir: &Path, shortcuts: &str) -> std::io::Result<()> {
    let (k, _) = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).create_subkey(SELF_KEY)?;
    let uninstaller = dir.join(UNINSTALLER);
    k.set_value("DisplayName", &"Thoren Browser")?;
    k.set_value("DisplayVersion", &env!("CARGO_PKG_VERSION"))?;
    k.set_value("Publisher", &"Kurt Eronn Martin (Assisted by AI - Claude)")?;
    k.set_value("DisplayIcon", &dir.join(EXE).display().to_string())?;
    k.set_value("InstallLocation", &dir.display().to_string())?;
    k.set_value("UninstallString", &format!("\"{}\"", uninstaller.display()))?;
    k.set_value("QuietUninstallString", &format!("\"{}\" --quiet", uninstaller.display()))?;
    k.set_value("EstimatedSize", &(((BROWSER.len() + UNINSTALL.len()) / 1024) as u32))?;
    k.set_value("NoModify", &1u32)?;
    k.set_value("NoRepair", &1u32)?;
    k.set_value("Shortcuts", &shortcuts.to_string())?;
    // The browser works without this, so a failure does not fail the install.
    let _ = register_browser(&dir.join(EXE));
    Ok(())
}

struct Options {
    dir: String,
    desktop: bool,
    av: bool,
}

fn copy(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let (target, tmp) = (dir.join(name), dir.join(format!("{name}.new")));
    let mut tries = 0;
    loop {
        match std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, &target)) {
            Ok(()) => return Ok(()),
            Err(e) if tries >= 5 => return Err(format!("Could not copy {name}: {e}")),
            Err(_) => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
    }
}

/// Returns the installed program.
fn install(o: &Options, p: &dyn Fn(u32, &str), note: &dyn Fn(&str)) -> Result<PathBuf, String> {
    if o.av && !ANTIVIRUS.is_empty() {
        p(8, "Waiting for the Thoren Antivirus setup window...");
        let tmp = std::env::temp_dir().join("ThorenBrowserSetup");
        std::fs::create_dir_all(&tmp).map_err(|e| format!("Could not prepare the setup: {e}"))?;
        let setup = tmp.join("ThorenSetup.exe"); // the name tells the program to open its setup wizard
        std::fs::write(&setup, ANTIVIRUS).map_err(|e| format!("Could not prepare the setup: {e}"))?;
        let r = run_elevated(&setup);
        let _ = std::fs::remove_file(&setup);
        match (r, av_browser()) {
            (Err(e), _) => note(&e),
            (Ok(()), Some(exe)) => {
                previous::remove();
                p(100, "Done.");
                return Ok(exe);
            }
            (Ok(()), None) => note("The Thoren Antivirus setup was not completed, so only the browser was installed."),
        }
    }
    if BROWSER.is_empty() || UNINSTALL.is_empty() {
        return Err("This setup program is incomplete. Build it with build.ps1.".into());
    }
    if let Some(e) = check_dir(&o.dir) {
        return Err(e);
    }
    let dir = PathBuf::from(o.dir.trim().trim_end_matches(['\\', '/']));
    p(30, "Closing older versions...");
    close_browser_in(&dir);
    p(42, "Copying Thoren Browser...");
    std::fs::create_dir_all(&dir).map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    copy(&dir, EXE, BROWSER)?;
    copy(&dir, UNINSTALLER, UNINSTALL)?;
    p(68, "Creating shortcuts...");
    let shortcuts = make_shortcuts(&dir.join(EXE), &dir, o.desktop)?;
    p(86, "Registering with Windows...");
    register(&dir, &shortcuts).map_err(|e| format!("Could not register with Windows: {e}"))?;
    previous::remove(); // only now that the new one is in place
    p(100, "Done.");
    Ok(dir.join(EXE))
}

fn run_wizard() -> Result<(), slint::PlatformError> {
    let w = BrowserSetupWindow::new()?;
    let ws = w.global::<WizardState>();
    ws.set_version(env!("CARGO_PKG_VERSION").into());
    let previous = installed_dir();
    ws.set_upgrade(previous.is_some());
    let dir = previous.unwrap_or_else(default_dir).display().to_string();
    ws.set_dir_error(check_dir(&dir).unwrap_or_default().into());
    ws.set_install_dir(dir.into());
    ws.set_antivirus_available(!ANTIVIRUS.is_empty() && av_browser().is_none());
    let steps = steps_model(&STEPS.iter().map(|s| s.1).collect::<Vec<_>>());
    ws.set_steps(ModelRc::from(steps));

    let weak = w.as_weak();
    ws.on_validate(move |t| {
        if let Some(w) = weak.upgrade() {
            w.global::<WizardState>().set_dir_error(check_dir(&t).unwrap_or_default().into());
        }
    });

    let weak = w.as_weak();
    ws.on_browse(move || {
        if let Some(p) = rfd::FileDialog::new().set_title("Choose where to install Thoren Browser").pick_folder() {
            if let Some(w) = weak.upgrade() {
                let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
                let target = if name.contains("thoren") { p } else { p.join("Thoren Browser") }.display().to_string();
                let ws = w.global::<WizardState>();
                ws.set_dir_error(check_dir(&target).unwrap_or_default().into());
                ws.set_install_dir(target.into());
            }
        }
    });

    let installed: std::sync::Arc<std::sync::Mutex<Option<PathBuf>>> = Default::default();
    let weak = w.as_weak();
    let result = installed.clone();
    ws.on_install(move || {
        let Some(w) = weak.upgrade() else { return };
        let ws = w.global::<WizardState>();
        let opts = Options { dir: ws.get_install_dir().to_string(), desktop: ws.get_desktop(), av: ws.get_with_antivirus() };
        if let Some(e) = check_dir(&opts.dir) {
            ws.set_dir_error(e.into());
            return;
        }
        ws.set_step(3);
        ws.set_progress(0.0);
        ws.set_progress_text("Starting...".into());
        let (weak, result) = (weak.clone(), result.clone());
        std::thread::spawn(move || {
            let w2 = weak.clone();
            let progress = move |pct: u32, text: &str| {
                let text = text.to_string();
                let _ = w2.upgrade_in_event_loop(move |w| {
                    let ws = w.global::<WizardState>();
                    ws.set_progress(pct as f32 / 100.0);
                    ws.set_progress_text(text.into());
                    let current = STEPS.iter().rposition(|(t, _)| *t <= pct).unwrap_or(0);
                    if let Some(m) = slint::Model::as_any(&ws.get_steps()).downcast_ref::<VecModel<WizStep>>() {
                        mark(m, current, pct >= 100);
                    }
                });
            };
            let notes = std::cell::RefCell::new(Vec::<SharedString>::new());
            let r = install(&opts, &progress, &|n| notes.borrow_mut().push(n.into()));
            let notes = notes.into_inner();
            let _ = weak.upgrade_in_event_loop(move |w| {
                let ws = w.global::<WizardState>();
                ws.set_notes(ModelRc::new(VecModel::from(notes)));
                match r {
                    Ok(exe) => {
                        ws.set_error(SharedString::default());
                        ws.set_install_path(exe.parent().map(|d| d.display().to_string()).unwrap_or_default().into());
                        *result.lock().unwrap() = Some(exe);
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
            if w.global::<WizardState>().get_launch() {
                if let Some(exe) = installed.lock().unwrap().as_ref() {
                    let _ = std::process::Command::new(exe).spawn();
                }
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

    // Development only: open on a given page, for screenshots.
    if cfg!(debug_assertions) {
        if let Some(n) = std::env::var("THOREN_STEP").ok().and_then(|v| v.parse().ok()) {
            ws.set_step(n);
        }
    }
    w.run()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--quiet") {
        let dir = args.iter().find_map(|a| a.strip_prefix("--dir=")).map(str::to_string);
        let dir = dir.unwrap_or_else(|| installed_dir().unwrap_or_else(default_dir).display().to_string());
        let ok = install(&Options { dir, desktop: false, av: false }, &|_, _| {}, &|_| {}).is_ok();
        std::process::exit(if ok { 0 } else { 1 });
    }
    if let Err(e) = run_wizard() {
        rfd::MessageDialog::new().set_title("Thoren Browser Setup").set_description(format!("Setup could not open its window: {e}")).show();
    }
}
