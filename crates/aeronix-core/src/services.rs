//! Windows services: listing and safe control, plus installing Aeronix's own protection service.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use windows_sys::Win32::System::Services::*;
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

use crate::{log, paths, shell, trust::TrustInfo};

pub const SERVICE_NAME: &str = "AeronixAntivirusSvc";
pub const SERVICE_DISPLAY: &str = "Aeronix Antivirus Protection";

/// True while Aeronix itself is installing or removing the service, so the window does not "repair" it.
pub static MAINTENANCE: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Default)]
pub struct SvcInfo {
    pub name: String,
    pub display: String,
    pub path: String,
    pub status: String,
    pub startup: String,
    pub start: u32,
    pub from_windows: bool,
    pub suspicious: bool,
    pub trust: Option<TrustInfo>,
}

/// Stopping or disabling these can break Windows or switch off protection, so Aeronix refuses.
const PROTECTED: &[&str] = &[
    "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs", "EventLog", "PlugPlay", "Power", "ProfSvc", "Schedule", "BFE", "mpssvc", "WinDefend",
    "WdNisSvc", "MDCoreSvc", "webthreatdefsvc", "Sense", "SecurityHealthService", "wscsvc", "CryptSvc", "Dhcp", "Dnscache", "nsi", "gpsvc", "UserManager", "SystemEventsBroker",
    "TimeBrokerSvc", "StateRepository", "LanmanWorkstation", "Winmgmt", "KeyIso", "TrustedInstaller", "BrokerInfrastructure",
    "CoreMessagingRegistrar", SERVICE_NAME,
];

static VALID_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.$\-]{1,80}$").unwrap());
static IMAGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^.*?\.(exe|sys|dll)\b").unwrap());

pub fn is_protected(name: &str) -> bool {
    PROTECTED.iter().any(|p| p.eq_ignore_ascii_case(name))
}

fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j) => {
                let name = &after[..j];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[j + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Turns a registry ImagePath into the program's file path.
pub fn parse_image_path(raw: &str, windows_dir: &str) -> String {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return s;
    }
    if let Some(r) = s.strip_prefix(r"\??\") {
        s = r.to_string();
    }
    if s.len() >= 12 && s[..12].eq_ignore_ascii_case(r"\SystemRoot\") {
        s = format!("{}\\{}", windows_dir.trim_end_matches('\\'), &s[12..]);
    } else if s.len() >= 9 && s[..9].eq_ignore_ascii_case(r"system32\") {
        s = format!("{}\\{}", windows_dir.trim_end_matches('\\'), s);
    }
    s = expand_env(&s);
    let path = if let Some(rest) = s.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest).to_string()
    } else if let Some(m) = IMAGE.find(&s) {
        m.as_str().to_string() // paths with spaces are often unquoted
    } else {
        s.split(' ').next().unwrap_or("").to_string()
    };
    path.trim().to_string()
}

fn startup_text(start: u32, delayed: bool) -> &'static str {
    match start {
        2 if delayed => "Automatic (delayed)",
        2 => "Automatic",
        3 => "Manual",
        4 => "Disabled",
        _ => "System",
    }
}

fn state_text(s: u32) -> &'static str {
    match s {
        SERVICE_RUNNING => "Running",
        SERVICE_START_PENDING => "Starting",
        SERVICE_STOP_PENDING => "Stopping",
        SERVICE_PAUSED => "Paused",
        _ => "Stopped",
    }
}

/// Current state of every Win32 service, from the Service Control Manager.
fn states() -> HashMap<String, u32> {
    let mut map = HashMap::new();
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return map;
        }
        let mut needed = 0u32;
        let mut count = 0u32;
        let mut resume = 0u32;
        let mut buf: Vec<u8> = vec![0; 256 * 1024];
        loop {
            let ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut needed,
                &mut count,
                &mut resume,
                std::ptr::null(),
            );
            let items = buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
            for i in 0..count as usize {
                let it = &*items.add(i);
                map.insert(crate::win::from_wide_ptr(it.lpServiceName).to_lowercase(), it.ServiceStatusProcess.dwCurrentState);
            }
            if ok != 0 || needed == 0 {
                break;
            }
            buf = vec![0; needed as usize + 4096];
        }
        CloseServiceHandle(scm);
    }
    map
}

pub fn enumerate() -> Vec<SvcInfo> {
    let mut list = Vec::new();
    let st = states();
    let windows = paths::windows();
    let wdir = windows.display().to_string();
    let users = paths::users_root();
    let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Services") else { return list };
    for name in root.enum_keys().flatten() {
        let Ok(k) = root.open_subkey(&name) else { continue };
        let ty: u32 = k.get_value("Type").unwrap_or(0);
        if ty & 0x30 == 0 {
            continue; // programs, not drivers
        }
        let display: String = k.get_value("DisplayName").unwrap_or_default();
        let image: String = k.get_value("ImagePath").unwrap_or_default();
        let start: u32 = k.get_value("Start").unwrap_or(3);
        let delayed: u32 = k.get_value("DelayedAutostart").unwrap_or(0);
        let path = parse_image_path(&image, &wdir);
        let p = Path::new(&path);
        list.push(SvcInfo {
            display: if display.is_empty() || display.starts_with('@') { name.clone() } else { display },
            status: state_text(*st.get(&name.to_lowercase()).unwrap_or(&SERVICE_STOPPED)).into(),
            startup: startup_text(start, delayed == 1).into(),
            start,
            from_windows: !path.is_empty() && paths::is_under(p, &windows),
            suspicious: !path.is_empty() && (paths::is_under(p, &users) || path.to_lowercase().contains(r"\temp\")),
            path,
            name,
            trust: None,
        });
    }
    list.sort_by_key(|s| s.display.to_lowercase());
    list
}

/// Explains why the service may not be stopped or disabled, or None when it may.
pub fn can_change(name: &str) -> Option<String> {
    if !VALID_NAME.is_match(name) {
        return Some("That is not a valid service name.".into());
    }
    if is_protected(name) {
        return Some(format!("{name} is a core Windows or protection service. Stopping it could crash Windows or switch off protection, so it is blocked."));
    }
    None
}

fn sc(args: &[&str], success: &str) -> Result<(), String> {
    let o = shell::run("sc.exe", args, Duration::from_secs(30));
    if !o.ok() {
        let t = o.text.trim();
        return Err(if t.is_empty() { "Windows refused the change.".into() } else { t.to_string() });
    }
    log::write(success);
    Ok(())
}

pub fn stop(name: &str) -> Result<(), String> {
    if let Some(e) = can_change(name) {
        return Err(e);
    }
    sc(&["stop", name], &format!("Stopped service {name}"))
}

pub fn start(name: &str) -> Result<(), String> {
    if !VALID_NAME.is_match(name) {
        return Err("That is not a valid service name.".into());
    }
    sc(&["start", name], &format!("Started service {name}"))
}

/// `mode` is "auto", "demand" or "disabled".
pub fn set_startup(name: &str, mode: &str) -> Result<(), String> {
    if let Some(e) = can_change(name) {
        return Err(e);
    }
    if !["auto", "demand", "disabled"].contains(&mode) {
        return Err("Unknown startup type.".into());
    }
    sc(&["config", name, "start=", mode], &format!("Service {name} startup set to {mode}"))?;
    if mode == "disabled" {
        let _ = sc(&["stop", name], &format!("Stopped service {name}")); // disabling alone leaves it running until reboot
    }
    Ok(())
}

// ---- Aeronix's own service ----

fn query_state(name: &str) -> Option<u32> {
    let w = crate::win::wide(name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let svc = OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_STATUS);
        let out = if svc.is_null() {
            None
        } else {
            let mut s: SERVICE_STATUS = std::mem::zeroed();
            let r = if QueryServiceStatus(svc, &mut s) != 0 { Some(s.dwCurrentState) } else { None };
            CloseServiceHandle(svc);
            r
        };
        CloseServiceHandle(scm);
        out
    }
}

pub fn own_installed() -> bool {
    query_state(SERVICE_NAME).is_some()
}

pub fn own_running() -> bool {
    matches!(query_state(SERVICE_NAME), Some(SERVICE_RUNNING) | Some(SERVICE_START_PENDING))
}

fn wait_for(state: u32, timeout: Duration) -> bool {
    let t = Instant::now();
    while t.elapsed() < timeout {
        match query_state(SERVICE_NAME) {
            Some(s) if s == state => return true,
            None => return state == SERVICE_STOPPED,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }
    false
}

pub fn own_start() {
    shell::run("sc.exe", &["start", SERVICE_NAME], Duration::from_secs(30));
}

pub fn own_stop() {
    if !own_installed() {
        return;
    }
    shell::run("sc.exe", &["stop", SERVICE_NAME], Duration::from_secs(30));
    wait_for(SERVICE_STOPPED, Duration::from_secs(20));
}

struct Maint;
impl Maint {
    fn begin() -> Self {
        MAINTENANCE.store(true, Ordering::SeqCst);
        Maint
    }
}
impl Drop for Maint {
    fn drop(&mut self) {
        MAINTENANCE.store(false, Ordering::SeqCst);
    }
}

/// Installs (or re-points) the protection service at the installed program and starts it.
pub fn own_install(exe: &Path) -> Result<(), String> {
    if !exe.is_file() {
        return Err("Install Aeronix first. The service may only run the installed copy.".into());
    }
    let exe_s = exe.display().to_string();
    if exe_s.contains('"') {
        return Err("Unsupported install folder.".into());
    }
    let _m = Maint::begin();
    let bin = format!("binPath= \"\\\"{exe_s}\\\" --service\"");
    let run = |cmd: String| shell::run_raw("sc.exe", &cmd, Duration::from_secs(30));
    if own_installed() {
        own_stop();
        let o = run(format!("config {SERVICE_NAME} {bin} start= auto obj= LocalSystem"));
        if !o.ok() {
            return Err(format!("Could not update the service: {}", o.text.trim()));
        }
    } else {
        let o = run(format!("create {SERVICE_NAME} {bin} start= auto obj= LocalSystem DisplayName= \"{SERVICE_DISPLAY}\""));
        if !o.ok() {
            return Err(format!("Could not create the service: {}", o.text.trim()));
        }
    }
    run(format!("description {SERVICE_NAME} \"Real-time malware protection from Aeronix Antivirus.\""));
    run(format!("failure {SERVICE_NAME} reset= 86400 actions= restart/5000/restart/5000/restart/30000")); // come back if it is killed
    run(format!("sidtype {SERVICE_NAME} unrestricted"));
    let o = run(format!("start {SERVICE_NAME}"));
    if !o.ok() && !own_running() {
        return Err(format!("The service was created but did not start: {}", o.text.trim()));
    }
    log::write("Protection service installed");
    Ok(())
}

pub fn own_remove() {
    if !own_installed() {
        return;
    }
    {
        let _m = Maint::begin();
        own_stop();
        shell::run("sc.exe", &["delete", SERVICE_NAME], Duration::from_secs(30));
    }
    log::write("Protection service removed");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn image_paths() {
        assert_eq!(parse_image_path(r#""C:\Program Files\X\a.exe" --run"#, r"C:\Windows"), r"C:\Program Files\X\a.exe");
        assert_eq!(parse_image_path(r"C:\Program Files\Y\svc.exe -k", r"C:\Windows"), r"C:\Program Files\Y\svc.exe");
        assert_eq!(parse_image_path(r"\SystemRoot\System32\svchost.exe -k netsvcs", r"C:\Windows"), r"C:\Windows\System32\svchost.exe");
        assert_eq!(parse_image_path(r"system32\x.sys", r"C:\Windows"), r"C:\Windows\system32\x.sys");
    }
}
