//! Removes a browser installed under its earlier name, so you are not left with two. Your bookmarks
//! and passwords are not touched here: the new browser moves them when it first starts. Delete this
//! file once nobody upgrades from that name (see thoren-core/src/previous.rs).

use std::os::windows::process::CommandExt;
use std::path::PathBuf;

use winreg::enums::{HKEY_CURRENT_USER, KEY_ALL_ACCESS};
use winreg::RegKey;

use crate::common::{local_app_data, APPS_KEY, NO_WINDOW};

const EXE: &str = "AeronixBrowser.exe";
const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

pub fn remove() {
    let user = RegKey::predef(HKEY_CURRENT_USER);
    let listed: Option<String> = user.open_subkey(format!(r"{UNINSTALL}\AeronixBrowser")).ok().and_then(|k| k.get_value("InstallLocation").ok());
    let dir = listed.map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| local_app_data().join("Programs").join("Aeronix Browser"));
    if !dir.join(EXE).is_file() {
        return;
    }
    let exe = dir.join(EXE).display().to_string().replace('\'', "''");
    let script = format!(
        "Get-Process AeronixBrowser -ErrorAction SilentlyContinue | Where-Object {{ $_.Path -eq '{exe}' }} | Stop-Process -Force; Start-Sleep -Milliseconds 700; \
         $w=New-Object -ComObject WScript.Shell; foreach($f in 'Programs','Desktop'){{ $l=Join-Path $w.SpecialFolders($f) 'Aeronix Browser.lnk'; \
         if((Test-Path $l) -and $w.CreateShortcut($l).TargetPath -eq '{exe}'){{ Remove-Item $l }} }}"
    );
    let _ = std::process::Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &script]).creation_flags(NO_WINDOW).output();
    for file in [EXE, "Uninstall Aeronix Browser.exe"] {
        let _ = std::fs::remove_file(dir.join(file));
    }
    let _ = std::fs::remove_dir(&dir); // only when nothing else is in it
    for key in [r"Software\Classes\AeronixBrowserHTML", r"Software\Clients\StartMenuInternet\AeronixBrowser"] {
        let _ = user.delete_subkey_all(key);
    }
    if let Ok(k) = user.open_subkey_with_flags(APPS_KEY, KEY_ALL_ACCESS) {
        let _ = k.delete_value("AeronixBrowser");
    }
    if let Ok(k) = user.open_subkey_with_flags(UNINSTALL, KEY_ALL_ACCESS) {
        let _ = k.delete_subkey_all("AeronixBrowser");
    }
}
