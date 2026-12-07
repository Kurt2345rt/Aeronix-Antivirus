//! Programs that start with Windows, and how Aeronix itself starts at sign-in.
//!
//! Aeronix uses two pieces, like Windows Security's tray icon:
//! * a Run-key entry ("Aeronix Antivirus" -> `Aeronix Antivirus.exe --tray`), which is what Task
//!   Manager lists under Startup apps and lets the user switch on or off; and
//! * an on-demand scheduled task that the `--tray` launcher starts, so the window opens elevated
//!   at sign-in without a UAC prompt. The task has no trigger of its own, so turning the entry off
//!   in Task Manager really stops Aeronix from starting.

use std::path::Path;
use std::time::Duration;

use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::RegKey;

use crate::{log, paths, shell};

pub const TASK_NAME: &str = "AeronixAntivirus";
/// Name of Aeronix's own Run-key value (shown in Task Manager > Startup apps).
pub const RUN_VALUE: &str = "Aeronix Antivirus";
const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const APPROVED_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupItem {
    pub location: String,
    pub name: String,
    pub command: String,
}

const RUN_KEYS: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
];

pub fn list() -> Vec<StartupItem> {
    let mut list = Vec::new();
    for (hive, label) in [(HKEY_CURRENT_USER, "This user"), (HKEY_LOCAL_MACHINE, "All users")] {
        let root = RegKey::predef(hive);
        for path in RUN_KEYS {
            let Ok(k) = root.open_subkey(path) else { continue };
            for (name, _) in k.enum_values().flatten() {
                let command: String = k.get_value(&name).unwrap_or_default();
                list.push(StartupItem {
                    location: format!("{label}{}", if path.ends_with("Once") { " (once)" } else { "" }),
                    name,
                    command,
                });
            }
        }
    }
    for dir in [paths::startup(), paths::common_startup()] {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_file() || e.file_name().to_string_lossy().eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            list.push(StartupItem { location: "Startup folder".into(), name: e.file_name().to_string_lossy().into(), command: p.display().to_string() });
        }
    }
    list
}

/// Removes a Run-key entry or a Startup-folder shortcut (the file goes to the vault-free recycle: it is
/// renamed to `.disabled` so the user can bring it back).
pub fn disable(item: &StartupItem) -> Result<(), String> {
    if item.location == "Startup folder" {
        let p = Path::new(&item.command);
        if !(paths::is_under(p, &paths::startup()) || paths::is_under(p, &paths::common_startup())) || paths::is_reparse_point(p) {
            return Err("That file is not in a startup folder.".into());
        }
        let target = format!("{}.disabled", p.display());
        std::fs::rename(p, &target).map_err(|e| e.to_string())?;
    } else {
        let hive = if item.location.starts_with("This user") { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE };
        let root = RegKey::predef(hive);
        let mut done = false;
        for path in RUN_KEYS {
            if item.location.ends_with("(once)") != path.ends_with("Once") {
                continue;
            }
            if let Ok(k) = root.open_subkey_with_flags(path, winreg::enums::KEY_READ | winreg::enums::KEY_SET_VALUE) {
                let v: Result<String, _> = k.get_value(&item.name);
                if v.map(|c| c == item.command).unwrap_or(false) && k.delete_value(&item.name).is_ok() {
                    done = true;
                    break;
                }
            }
        }
        if !done {
            return Err("The startup entry changed or could not be removed. Refresh and try again.".into());
        }
    }
    log::write(format!("Removed startup entry {} ({})", item.name, item.location));
    Ok(())
}

/// True for Aeronix's own Run entry, so the startup watch does not alert on it.
pub fn is_own(item: &StartupItem) -> bool {
    item.name == RUN_VALUE && item.command.to_lowercase().contains(&paths::installed_exe().display().to_string().to_lowercase())
}

/// The elevated on-demand task exists (works from the service too).
pub fn task_installed() -> bool {
    shell::run("schtasks.exe", &["/Query", "/TN", TASK_NAME], Duration::from_secs(20)).ok()
}

/// Task Manager writes 0x03 (or another odd first byte) here when the user disables an entry.
fn disabled_in_task_manager() -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(APPROVED_KEY)
        .ok()
        .and_then(|k| k.get_raw_value(RUN_VALUE).ok())
        .map(|v| v.bytes.first().map(|b| b & 1 == 1).unwrap_or(false))
        .unwrap_or(false)
}

/// Whether Aeronix starts at sign-in: its Run entry exists and is not switched off in Task Manager.
pub fn auto_start_enabled() -> bool {
    let has_entry = RegKey::predef(HKEY_CURRENT_USER).open_subkey(RUN_KEY).ok().and_then(|k| k.get_value::<String, _>(RUN_VALUE).ok()).is_some();
    has_entry && !disabled_in_task_manager() && task_installed()
}

fn remove_run_entry() {
    let root = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(k) = root.open_subkey_with_flags(RUN_KEY, winreg::enums::KEY_SET_VALUE) {
        let _ = k.delete_value(RUN_VALUE);
    }
    if let Ok(k) = root.open_subkey_with_flags(APPROVED_KEY, winreg::enums::KEY_SET_VALUE) {
        let _ = k.delete_value(RUN_VALUE);
    }
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

fn current_user() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    match std::env::var("USERDOMAIN") {
        Ok(d) if !d.is_empty() => format!("{d}\\{user}"),
        _ => user,
    }
}

/// The elevated logon task may only point at the copy in Program Files, which normal programs cannot replace.
pub fn set_auto_start(enable: bool) -> Result<(), String> {
    if !enable {
        remove_run_entry();
        shell::run("schtasks.exe", &["/Delete", "/TN", TASK_NAME, "/F"], Duration::from_secs(20));
        return if task_installed() { Err("Could not remove the startup task.".into()) } else { Ok(()) };
    }
    let exe = paths::installed_exe();
    if !exe.is_file() {
        return Err("Install Aeronix first. Auto-start is only allowed for the installed copy.".into());
    }
    let user = xml(&current_user());
    let task = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
<RegistrationInfo><Description>Opens Aeronix Antivirus with administrator rights when its startup entry runs at sign-in.</Description></RegistrationInfo>\
<Principals><Principal id=\"Author\"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\
<Settings><AllowStartOnDemand>true</AllowStartOnDemand><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>\
<Actions Context=\"Author\"><Exec><Command>{}</Command><Arguments>--background</Arguments></Exec></Actions></Task>",
        xml(&exe.display().to_string())
    );
    let file = paths::data_dir().join("task.xml");
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(task.encode_utf16().flat_map(|u| u.to_le_bytes()));
    std::fs::write(&file, bytes).map_err(|e| e.to_string())?;
    let o = shell::run("schtasks.exe", &["/Create", "/TN", TASK_NAME, "/XML", &file.to_string_lossy(), "/F"], Duration::from_secs(30));
    let _ = std::fs::remove_file(&file);
    if !o.ok() {
        return Err(format!("Could not create the startup task: {}", o.text.trim()));
    }
    // The Run entry is what Task Manager lists. Clearing StartupApproved re-enables it if the user
    // had switched it off there earlier.
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let (run, _) = root.create_subkey(RUN_KEY).map_err(|e| e.to_string())?;
    run.set_value(RUN_VALUE, &format!("\"{}\" --tray", exe.display())).map_err(|e| format!("Could not add the startup entry: {e}"))?;
    if let Ok(k) = root.open_subkey_with_flags(APPROVED_KEY, winreg::enums::KEY_SET_VALUE) {
        let _ = k.delete_value(RUN_VALUE);
    }
    Ok(())
}

/// Starts the window again in the signed-in user's session through the logon task.
pub fn run_task() -> bool {
    shell::run("schtasks.exe", &["/Run", "/TN", TASK_NAME], Duration::from_secs(20)).ok()
}
