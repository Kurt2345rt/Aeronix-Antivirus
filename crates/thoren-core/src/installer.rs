//! Installing into Program Files and removing everything Thoren added to Windows.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS};
use winreg::RegKey;

use crate::{guard, hardening, hosts, log, monitors, network, paths, processes, services, settings, shell, startup};

pub const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ThorenAntivirus";
pub const PUBLISHER: &str = "Kurt Eronn Martin (Assisted by AI - Claude)";

fn start_menu_link() -> PathBuf {
    paths::common_programs().join(format!("{}.lnk", crate::APP_NAME))
}
fn desktop_link() -> PathBuf {
    paths::common_desktop().join(format!("{}.lnk", crate::APP_NAME))
}
fn browser_links() -> [PathBuf; 2] {
    [paths::common_programs().join("Thoren Browser.lnk"), paths::common_desktop().join("Thoren Browser.lnk")]
}

/// Thoren Browser, built into the setup program (set by the app at start).
static BROWSER_PAYLOAD: std::sync::OnceLock<&'static [u8]> = std::sync::OnceLock::new();

pub fn set_browser_payload(bytes: &'static [u8]) {
    let _ = BROWSER_PAYLOAD.set(bytes);
}

pub fn browser_exe() -> PathBuf {
    paths::install_dir().join(crate::BROWSER_EXE)
}

fn close_browsers() {
    let name = crate::BROWSER_EXE.trim_end_matches(".exe");
    for (pid, n) in processes::names() {
        if n.eq_ignore_ascii_case(name) {
            let _ = force_kill(pid);
        }
    }
}

/// Copies Thoren Browser into the install folder. Ok(false) when this setup does not carry it.
fn install_browser(desktop: bool) -> Result<bool, String> {
    let Some(bytes) = BROWSER_PAYLOAD.get().filter(|b| !b.is_empty()) else { return Ok(false) };
    close_browsers();
    let target = browser_exe();
    let tmp = target.with_extension("new");
    std::fs::write(&tmp, bytes).map_err(|e| format!("Could not copy Thoren Browser: {e}"))?;
    std::fs::rename(&tmp, &target).map_err(|e| format!("Could not copy Thoren Browser: {e}"))?;
    let [start, desk] = browser_links();
    shortcut_to(&start, &target, "Thoren Browser: private, secure browsing")?;
    if desktop {
        shortcut_to(&desk, &target, "Thoren Browser: private, secure browsing")?;
    } else {
        let _ = std::fs::remove_file(&desk);
    }
    Ok(true)
}

pub fn is_installed() -> bool {
    paths::installed_exe().is_file()
}

pub fn running_installed_copy() -> bool {
    std::env::current_exe().map(|e| paths::same_path(&e, &paths::installed_exe())).unwrap_or(false)
}

/// Explains why `dir` cannot be used as the install folder, or None when it can.
pub fn validate_install_dir(dir: &str) -> Option<String> {
    let d = dir.trim();
    if d.is_empty() {
        return Some("Choose an installation folder.".into());
    }
    if !hardening::is_rooted_local_path(d) {
        return Some("Enter a full folder path on this PC, like C:\\Program Files\\Thoren Antivirus.".into());
    }
    let full = Path::new(d);
    if full.parent().is_none() || d.trim_end_matches(['\\', '/']).len() <= 2 {
        return Some("Thoren cannot be installed directly into a drive root (like C:\\). Choose a subfolder.".into());
    }
    if paths::is_under(full, &paths::windows()) || paths::same_path(full, &paths::windows()) || paths::is_under(full, &paths::data_dir()) || paths::same_path(full, &paths::data_dir()) {
        return Some("Choose a folder outside Windows and ProgramData.".into());
    }
    if paths::is_under(full, &paths::users_root()) {
        return Some("Choose a folder outside user profiles. Normal programs can change files there, which would let them replace Thoren.".into());
    }
    if paths::is_reparse_point(full) {
        return Some("Symbolic links or junctions cannot be used as the install location.".into());
    }
    if !hardening::safe_for_cmd(d) {
        return Some("The folder name cannot contain any of these characters: \" % ^ ! < > | &".into());
    }
    None
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn shortcut(link: &Path) -> Result<(), String> {
    shortcut_to(link, &paths::installed_exe(), crate::APP_NAME)
}

fn shortcut_to(link: &Path, exe: &Path, description: &str) -> Result<(), String> {
    let script = format!(
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut({});$s.TargetPath={};$s.WorkingDirectory={};$s.Description={};$s.IconLocation={};$s.Save()",
        ps_quote(&link.display().to_string()),
        ps_quote(&exe.display().to_string()),
        ps_quote(&paths::install_dir().display().to_string()),
        ps_quote(description),
        ps_quote(&format!("{},0", exe.display())),
    );
    let o = shell::ps(&script, Duration::from_secs(60));
    if o.ok() { Ok(()) } else { Err(format!("Could not create the shortcut {}: {}", link.display(), o.text.trim())) }
}

fn close_other_copies() {
    let me = std::process::id();
    let name = crate::EXE_NAME.trim_end_matches(".exe");
    for (pid, n) in processes::names() {
        if pid != me && n.eq_ignore_ascii_case(name) {
            if let Err(e) = force_kill(pid) {
                log::write(format!("Could not close running copy: {e}"));
            }
        }
    }
}

fn force_kill(pid: u32) -> Result<(), String> {
    use windows_sys::Win32::System::Threading::*;
    unsafe {
        let h = crate::win::Handle(OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid));
        if !h.valid() {
            return Err("access denied".into());
        }
        TerminateProcess(h.0, 0);
        WaitForSingleObject(h.0, 5000);
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct InstallOptions {
    pub dir: String,
    pub desktop_shortcut: bool,
    /// Logon task + protection service.
    pub auto_start: bool,
}

/// Copies this program into the install folder and registers it with Windows.
/// `progress(percent, text)` is called as it goes.
pub fn install(opts: &InstallOptions, progress: &dyn Fn(u32, &str)) -> Result<(), String> {
    if let Some(e) = validate_install_dir(&opts.dir) {
        return Err(e);
    }
    progress(8, "Preparing secure folders...");
    crate::previous::take_over_antivirus(); // before the new data folder is made
    paths::secure_data_dir().map_err(|e| e.to_string())?;
    let clean = PathBuf::from(opts.dir.trim().trim_end_matches(['\\', '/']));
    paths::set_install_dir(&clean).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&clean).map_err(|e| format!("Could not create {}: {e}", clean.display()))?;

    progress(24, "Stopping older versions...");
    services::own_stop(); // the running service holds the program file open
    close_other_copies();
    shell::run("schtasks.exe", &["/Delete", "/TN", "ThorenAntivirus_247", "/F"], Duration::from_secs(20)); // left by 3.x

    progress(40, "Copying program files...");
    let target = paths::installed_exe();
    if !running_installed_copy() {
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        std::fs::copy(&me, &target).map_err(|e| format!("Could not copy the program: {e}"))?;
    }
    guard::record_integrity(&target); // the service warns if this file ever changes

    progress(56, "Creating shortcuts...");
    shortcut(&start_menu_link())?;
    if opts.desktop_shortcut {
        shortcut(&desktop_link())?;
    } else {
        let _ = std::fs::remove_file(desktop_link());
    }

    progress(62, "Installing Thoren Browser...");
    match install_browser(opts.desktop_shortcut) {
        Ok(true) => log::write("Thoren Browser installed"),
        Ok(false) => {}
        Err(e) => log::write(format!("Thoren Browser: {e}")), // Thoren itself still installs
    }

    progress(70, "Registering with Windows...");
    register(&target, &clean).map_err(|e| format!("Could not register with Windows: {e}"))?;

    progress(84, "Configuring start with Windows...");
    startup::set_auto_start(opts.auto_start)?;
    if opts.auto_start {
        progress(92, "Starting the protection service...");
        services::own_install(&target)?;
    } else {
        services::own_remove();
    }
    log::write(format!("Installed to {}", clean.display()));
    progress(100, "Done.");
    Ok(())
}

fn register(exe: &Path, dir: &Path) -> std::io::Result<()> {
    let (k, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(UNINSTALL_KEY)?;
    k.set_value("DisplayName", &crate::APP_NAME)?;
    k.set_value("DisplayVersion", &crate::VERSION)?;
    k.set_value("Publisher", &PUBLISHER)?;
    k.set_value("DisplayIcon", &exe.display().to_string())?;
    k.set_value("InstallLocation", &dir.display().to_string())?;
    k.set_value("InstallDate", &chrono::Local::now().format("%Y%m%d").to_string())?;
    k.set_value("UninstallString", &format!("\"{}\" --uninstall", exe.display()))?;
    k.set_value("QuietUninstallString", &format!("\"{}\" --uninstall --quiet", exe.display()))?;
    let size = std::fs::metadata(exe).map(|m| (m.len() / 1024) as u32).unwrap_or(0);
    k.set_value("EstimatedSize", &size)?;
    k.set_value("NoModify", &1u32)?;
    k.set_value("NoRepair", &1u32)?;
    Ok(())
}

/// One line of the uninstall checklist.
#[derive(Clone, Copy, Debug)]
pub struct Step {
    pub percent: u32,
    pub text: &'static str,
}

pub const UNINSTALL_STEPS: &[Step] = &[
    Step { percent: 8, text: "Stopping the protection service" },
    Step { percent: 20, text: "Closing running copies" },
    Step { percent: 32, text: "Undoing website blocking" },
    Step { percent: 46, text: "Removing firewall rules Thoren created" },
    Step { percent: 58, text: "Removing startup task and tripwire files" },
    Step { percent: 70, text: "Removing shortcuts and Windows registration" },
    Step { percent: 82, text: "Cleaning up program data" },
    Step { percent: 94, text: "Scheduling removal of the program files" },
];

/// Removes everything Thoren added to Windows. Returns notes about anything that could not be removed.
/// `keep_data` leaves settings, the quarantine and its key so a later reinstall can restore them.
/// `progress(step_index, percent)` is called before each step.
pub fn uninstall(keep_data: bool, progress: &dyn Fn(usize, u32)) -> Vec<String> {
    let mut notes = Vec::new();
    let mut note = |what: &str, r: Result<(), String>| {
        if let Err(e) = r {
            notes.push(format!("{what}: {e}"));
        }
    };

    progress(0, 8);
    services::own_remove(); // before closing copies, or the service would restart them
    progress(1, 20);
    close_other_copies();
    close_browsers();
    progress(2, 32);
    note("Website blocking", hosts::apply_at(&paths::system32().join(r"drivers\etc\hosts"), false, &[], &[]));
    crate::web::restore_browser_dns();
    progress(3, 46);
    for ip in settings::blocked_ips() {
        note(&format!("Firewall rule for {ip}"), network::unblock_ip(&ip));
    }
    for app in settings::blocked_apps() {
        note(&format!("Firewall rule for {app}"), network::unblock_program(&app));
    }
    progress(4, 58);
    note("Startup task", startup::set_auto_start(false));
    monitors::remove_canaries();
    progress(5, 70);
    let [b1, b2] = browser_links();
    for link in [start_menu_link(), desktop_link(), b1, b2] {
        if link.exists() {
            note("Shortcut", std::fs::remove_file(&link).map_err(|e| e.to_string()));
        }
    }
    if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", KEY_ALL_ACCESS) {
        let _ = k.delete_subkey_all("ThorenAntivirus");
    }
    progress(6, 82);
    log::write("Thoren is being uninstalled");
    settings::ConfigWatcher::stop();
    // Read before the data folder (which holds installdir.txt) is deleted.
    let dir = paths::install_dir();
    let exe = paths::installed_exe();
    let browser = browser_exe();
    if browser.is_file() && std::fs::remove_file(&browser).is_err() {
        hardening::delete_at_reboot(&browser);
    }
    let user = paths::local_app_data().join("ThorenAntivirus");
    for d in [user.join("BrowserFeed"), user.join("Browser")] {
        if d.is_dir() && !paths::is_reparse_point(&d) && (!keep_data || d.ends_with("BrowserFeed")) {
            let _ = std::fs::remove_dir_all(&d);
        }
    }
    note("Program data", remove_data(keep_data).map_err(|e| e.to_string()));
    progress(7, 94);
    if dir.is_dir() && !paths::is_reparse_point(&dir) {
        let d = dir.display().to_string();
        let e = exe.display().to_string();
        if hardening::safe_for_cmd(&d) && hardening::safe_for_cmd(&e) {
            // The running program file is locked until this process ends: delete it right after exit.
            *PENDING_REMOVAL.lock().unwrap() = Some((exe, dir));
        } else if hardening::delete_at_reboot(&exe) & hardening::delete_at_reboot(&dir) {
            notes.push("Program files: they will be deleted when Windows restarts".into());
        } else {
            notes.push(format!("Program files: delete {d} manually"));
        }
    }
    notes
}

static PENDING_REMOVAL: std::sync::Mutex<Option<(PathBuf, PathBuf)>> = std::sync::Mutex::new(None);

/// Call just before the uninstaller exits: deletes the program file and its folder a moment later,
/// once this process no longer holds them open. Paths were checked with `safe_for_cmd`.
pub fn finish_removal() {
    let Some((exe, dir)) = PENDING_REMOVAL.lock().unwrap().take() else { return };
    let cmd = paths::system32().join("cmd.exe");
    let r = std::process::Command::new(cmd)
        .raw_arg(format!("/d /c ping 127.0.0.1 -n 3 > nul & del /f /q \"{}\" & rmdir \"{}\"", exe.display(), dir.display()))
        .current_dir(paths::system32())
        .creation_flags(0x0800_0000)
        .spawn();
    if r.is_err() {
        hardening::delete_at_reboot(&exe);
        hardening::delete_at_reboot(&dir);
    }
}

/// Deletes the data folder, or everything in it except the settings, the quarantine and its key.
pub fn remove_data(keep_data: bool) -> std::io::Result<()> {
    let dir = paths::data_dir();
    if !dir.is_dir() || paths::is_reparse_point(&dir) {
        return Ok(());
    }
    if !keep_data {
        return std::fs::remove_dir_all(&dir);
    }
    for e in std::fs::read_dir(&dir)?.flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if ["settings.txt", "vault.key", "quarantine", "signatures.txt"].contains(&name.as_str()) {
            continue;
        }
        let p = e.path();
        if p.is_dir() {
            if !paths::is_reparse_point(&p) {
                std::fs::remove_dir_all(&p)?;
            }
        } else {
            std::fs::remove_file(&p)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn install_dir_rules() {
        assert!(validate_install_dir(r"C:\Program Files\Thoren Antivirus").is_none());
        assert!(validate_install_dir(r"C:\").is_some());
        assert!(validate_install_dir(r"C:\Windows\Thoren").is_some());
        assert!(validate_install_dir(r"C:\Apps\A&B").is_some());
        assert!(validate_install_dir(r"relative").is_some());
        assert!(validate_install_dir("").is_some());
    }
}
