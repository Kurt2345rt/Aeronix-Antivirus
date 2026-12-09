//! Carries over what was saved under this product's earlier name, so an upgrade keeps your
//! bookmarks, passwords, quarantine and blocks. This file, its twin in the browser's setup program and
//! the one in the Linux browser are the only places that name is still written. All of it can be
//! deleted once nobody upgrades from it.

use std::path::Path;
use std::time::Duration;

use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS};
use winreg::RegKey;

use crate::{hosts, installer, log, monitors, paths, shell};

/// Extra entropy the saved passwords and the quarantine key were sealed with.
pub const BROWSER_PASSWORDS: &[u8] = b"Aeronix Browser passwords";
pub const QUARANTINE_KEY: &[u8] = b"Aeronix.vault.key.v1";

const FOLDER: &str = "AeronixAntivirus";
const SERVICE: &str = "AeronixAntivirusSvc";
const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

/// Moves the browser's profile to its new folder. false when it cannot be moved because the old
/// browser is still open.
pub fn move_browser_profile() -> bool {
    let local = paths::local_app_data();
    move_profile(&local.join(FOLDER).join("Browser"), &local.join("ThorenAntivirus").join("Browser"))
}

fn move_profile(from: &Path, to: &Path) -> bool {
    if to.exists() || !from.is_dir() || paths::is_reparse_point(from) {
        return true;
    }
    if let Some(parent) = to.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::rename(from, to).is_err() {
        return false;
    }
    // Open tabs on the browser's own pages, and the theme that carried the name.
    for name in ["browser.json", "session.json", "recent.json"] {
        let file = to.join(name);
        let Ok(text) = std::fs::read_to_string(&file) else { continue };
        let new = text
            .replace("https://aeronix.", "https://thoren.")
            .replace("\"theme\": \"aeronix\"", "\"theme\": \"thoren\"")
            .replace("\"theme\":\"aeronix\"", "\"theme\":\"thoren\"");
        if new != text {
            let _ = std::fs::write(&file, new);
        }
    }
    true
}

fn run(program: &str, args: &[&str]) {
    shell::run(program, args, Duration::from_secs(30));
}

/// Takes over from an installed antivirus of the earlier name: stops it, keeps its settings, history,
/// quarantine and blocks, and removes the rest. Needs administrator rights.
pub fn take_over_antivirus() {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let entry = machine.open_subkey(format!(r"{UNINSTALL}\{FOLDER}")).ok();
    let old_data = paths::program_data().join(FOLDER);
    if entry.is_none() && !old_data.is_dir() {
        return;
    }
    let program_dir: Option<String> = entry.and_then(|k| k.get_value("InstallLocation").ok());

    // Nothing of it may run while its files and rules move.
    run("sc.exe", &["stop", SERVICE]);
    run("sc.exe", &["delete", SERVICE]);
    for image in ["Aeronix Antivirus.exe", "AeronixBrowser.exe"] {
        run("taskkill.exe", &["/F", "/IM", image]);
    }
    for task in [FOLDER, "AeronixAntivirus_247"] {
        run("schtasks.exe", &["/Delete", "/TN", task, "/F"]);
    }
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        if let Ok(k) = RegKey::predef(hive).open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Run", KEY_ALL_ACCESS) {
            let _ = k.delete_value("Aeronix Antivirus");
        }
    }

    // Only a folder that is still locked: anything else could have been planted.
    let new_data = paths::data_dir();
    if old_data.is_dir() && !new_data.exists() && !paths::is_reparse_point(&old_data) && crate::hardening::folder_is_locked(&old_data) {
        if let Err(e) = std::fs::rename(&old_data, &new_data) {
            log::write(format!("Could not move the earlier settings: {e}"));
        }
    }

    // Blocked websites and firewall rules keep working under the new name.
    let file = paths::system32().join(r"drivers\etc\hosts");
    if hosts::link_problem(&file).is_none() {
        if let Ok(text) = std::fs::read_to_string(&file) {
            let new = text.replace("# >>> AERONIX BLOCK >>>", hosts::BEGIN).replace("# <<< AERONIX BLOCK <<<", hosts::END);
            if new != text {
                let _ = std::fs::write(&file, new);
            }
        }
    }
    shell::ps(
        "Get-NetFirewallRule -DisplayName 'Aeronix_*' -ErrorAction SilentlyContinue | ForEach-Object { Set-NetFirewallRule -Name $_.Name -NewDisplayName ($_.DisplayName -replace '^Aeronix_','Thoren_') }",
        Duration::from_secs(120),
    );
    monitors::remove_canaries_in(".aeronix_canary");

    for link in ["Aeronix Antivirus.lnk", "Aeronix Browser.lnk"] {
        let _ = std::fs::remove_file(paths::common_programs().join(link));
        let _ = std::fs::remove_file(paths::common_desktop().join(link));
    }
    if let Some(dir) = program_dir.filter(|d| installer::validate_install_dir(d).is_none()) {
        let dir = Path::new(&dir);
        for file in ["Aeronix Antivirus.exe", "AeronixBrowser.exe"] {
            let _ = std::fs::remove_file(dir.join(file));
        }
        let _ = std::fs::remove_dir(dir); // only when nothing else is in it
    }
    if let Ok(k) = machine.open_subkey_with_flags(UNINSTALL, KEY_ALL_ACCESS) {
        let _ = k.delete_subkey_all(FOLDER);
    }
    let user = RegKey::predef(HKEY_CURRENT_USER);
    for key in [r"Software\Classes\aeronix", r"Software\Classes\AppUserModelId\Aeronix.Antivirus"] {
        let _ = user.delete_subkey_all(key);
    }
    let old_user = paths::local_app_data().join(FOLDER);
    let feed = old_user.join("BrowserFeed");
    if feed.is_dir() && !paths::is_reparse_point(&feed) {
        let _ = std::fs::remove_dir_all(&feed);
    }
    let _ = std::fs::remove_file(old_user.join("logo.png"));
    log::write("Took over from the earlier version");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_moves_with_its_pages_and_theme() {
        let root = std::env::temp_dir().join(format!("thoren-move-test-{}", std::process::id()));
        let (from, to) = (root.join("old").join("Browser"), root.join("new").join("Browser"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::write(from.join("browser.json"), "{\n  \"theme\": \"aeronix\",\n  \"note\": \"aeronix\"\n}").unwrap();
        std::fs::write(from.join("session.json"), "[{\"u\":\"https://aeronix.settings/\"}]").unwrap();
        std::fs::write(from.join("history.log"), "kept").unwrap();

        assert!(move_profile(&from, &to));
        assert!(!from.exists());
        assert_eq!(std::fs::read_to_string(to.join("history.log")).unwrap(), "kept");
        // Only the theme: other text you saved is left as it is.
        assert_eq!(std::fs::read_to_string(to.join("browser.json")).unwrap(), "{\n  \"theme\": \"thoren\",\n  \"note\": \"aeronix\"\n}");
        assert_eq!(std::fs::read_to_string(to.join("session.json")).unwrap(), "[{\"u\":\"https://thoren.settings/\"}]");

        // A second start changes nothing, even if an old folder appears again.
        std::fs::create_dir_all(&from).unwrap();
        assert!(move_profile(&from, &to));
        assert!(from.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
