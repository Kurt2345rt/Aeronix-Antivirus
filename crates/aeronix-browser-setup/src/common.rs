//! Shared by the browser's setup and uninstall programs.

use std::path::PathBuf;
use std::rc::Rc;

use slint::{Model, VecModel};

use crate::WizStep;

pub const SELF_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\AeronixBrowser";
pub const EXE: &str = "AeronixBrowser.exe";
pub const UNINSTALLER: &str = "Uninstall Aeronix Browser.exe";
pub const NO_WINDOW: u32 = 0x0800_0000;

// What tells Windows this is a web browser: it can then be picked as the default, and Windows
// Recall honours its "do not save pictures of me".
pub const PAGE_KEY: &str = r"Software\Classes\AeronixBrowserHTML";
pub const CLIENT_KEY: &str = r"Software\Clients\StartMenuInternet\AeronixBrowser";
pub const APPS_KEY: &str = r"Software\RegisteredApplications";
pub const APPS_VALUE: &str = "AeronixBrowser";

pub fn local_app_data() -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

/// Where a stand-alone install of this user lives, if there is one.
pub fn installed_dir() -> Option<PathBuf> {
    let k = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).open_subkey(SELF_KEY).ok()?;
    let loc: String = k.get_value("InstallLocation").ok()?;
    Some(PathBuf::from(loc)).filter(|p| p.is_absolute())
}

/// Closes only the browser windows started from `dir`, not a copy installed somewhere else.
pub fn close_browser_in(dir: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    let exe = dir.join(EXE).display().to_string().replace('\'', "''");
    let script = format!("Get-Process AeronixBrowser -ErrorAction SilentlyContinue | Where-Object {{ $_.Path -eq '{exe}' }} | Stop-Process -Force");
    let _ = std::process::Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &script]).creation_flags(NO_WINDOW).output();
}

pub fn steps_model(texts: &[&str]) -> Rc<VecModel<WizStep>> {
    Rc::new(VecModel::from(texts.iter().map(|t| WizStep { text: (*t).into(), state: 0 }).collect::<Vec<_>>()))
}

/// Marks steps before `current` done, `current` running (or done when `finished`), the rest waiting.
pub fn mark(model: &VecModel<WizStep>, current: usize, finished: bool) {
    for i in 0..model.row_count() {
        let mut s = model.row_data(i).unwrap();
        let state = if i < current || (finished && i == current) { 2 } else if i == current { 1 } else { 0 };
        if s.state != state {
            s.state = state;
            model.set_row_data(i, s);
        }
    }
}
