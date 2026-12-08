//! Aeronix signature features: protections built into Aeronix itself.
//!
//! - **Lockdown**: cuts the PC off the network in one click. It adds block rules for all inbound and
//!   outbound traffic (block rules win over every allow rule) and switches the firewall policy to
//!   block-all. Releasing it restores the policy that was there before.
//! - **Chain Breaker**: stops the classic attack chain where a booby-trapped document makes Office
//!   or a PDF reader start a script host or shell. That child process is ended at once.
//! - **Shadow Guard**: ends any attempt to delete shadow copies, the backup catalog or Windows
//!   recovery, which ransomware does right before encrypting files.
//! - **Live Sweep** (driven by the UI): scans the program file of every running process.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::{log, paths, processes, settings, shell, win};

// ---------------------------------------------------------------- Lockdown

const LOCKDOWN_RULE: &str = "Aeronix_Lockdown";
const NORMAL_POLICY: &str = "blockinbound,allowoutbound";
const STRICT_POLICY: &str = "blockinboundalways,allowoutbound";

fn lockdown_file() -> PathBuf {
    paths::data_dir().join("lockdown.txt")
}

fn netsh(cmdline: &str) -> bool {
    shell::run_raw("netsh.exe", cmdline, Duration::from_secs(30)).ok()
}

/// True while Lockdown is on.
pub fn lockdown_active() -> bool {
    lockdown_file().is_file()
}

fn current_policy() -> &'static str {
    let o = shell::run_raw("netsh.exe", "advfirewall show allprofiles firewallpolicy", Duration::from_secs(20));
    if o.ok() && o.text.to_lowercase().contains("blockinboundalways") { STRICT_POLICY } else { NORMAL_POLICY }
}

/// Blocks every inbound and outbound connection until `release_lockdown` is called.
pub fn engage_lockdown() -> Result<(), String> {
    if lockdown_active() {
        return Ok(());
    }
    let before = current_policy();
    std::fs::write(lockdown_file(), format!("policy={before}\n")).map_err(|e| format!("Could not save the current firewall policy: {e}"))?;
    let ok = netsh("advfirewall set allprofiles state on")
        && netsh(&format!("advfirewall firewall add rule name=\"{LOCKDOWN_RULE}\" dir=out action=block"))
        && netsh(&format!("advfirewall firewall add rule name=\"{LOCKDOWN_RULE}\" dir=in action=block"))
        && netsh("advfirewall set allprofiles firewallpolicy blockinboundalways,blockoutbound");
    if !ok {
        let _ = release_lockdown();
        return Err("Windows Firewall refused the Lockdown rules. Aeronix needs administrator rights for this.".into());
    }
    log::warn("Lockdown engaged: all network traffic is blocked");
    Ok(())
}

/// Removes the Lockdown rules and restores the firewall policy from before.
pub fn release_lockdown() -> Result<(), String> {
    let saved = std::fs::read_to_string(lockdown_file()).unwrap_or_default();
    let policy = if saved.contains(STRICT_POLICY) { STRICT_POLICY } else { NORMAL_POLICY };
    netsh(&format!("advfirewall firewall delete rule name=\"{LOCKDOWN_RULE}\""));
    if !netsh(&format!("advfirewall set allprofiles firewallpolicy {policy}")) {
        return Err("Windows Firewall refused to restore the previous policy.".into());
    }
    let _ = std::fs::remove_file(lockdown_file());
    log::write("Lockdown released: network access restored");
    Ok(())
}

// ---------------------------------------------------------------- Chain Breaker

/// Programs that open documents from strangers (mail attachments, downloads).
const DOCUMENT_APPS: &[&str] = &[
    "winword", "excel", "powerpnt", "outlook", "msaccess", "mspub", "onenote", "visio", "eqnedt32", "acrord32", "acrobat", "foxitpdfreader",
    "foxitreader", "foxitphantompdf", "hwp",
];

/// What a malicious document starts to download or run its payload.
const ATTACK_TOOLS: &[&str] = &[
    "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "regsvr32", "certutil", "bitsadmin", "msbuild", "installutil", "regasm", "regsvcs", "wmic",
    "schtasks", "hh", "scriptrunner",
];

static CHAIN_RUNNING: AtomicBool = AtomicBool::new(false);
static CHAIN_BLOCKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static INSTANT_EVENTS: AtomicBool = AtomicBool::new(false);

/// Attack chains and backup-wiping attempts stopped since start.
pub fn chains_broken() -> u64 {
    CHAIN_BLOCKS.load(Ordering::Relaxed)
}

/// True when new processes are reported by Windows the moment they start (needs admin rights);
/// false when Aeronix falls back to checking four times a second.
pub fn instant_events() -> bool {
    INSTANT_EVENTS.load(Ordering::Relaxed)
}

/// True when a document app starting this program is an attack chain.
pub fn is_attack_chain(parent: &str, child: &str) -> bool {
    let p = parent.to_lowercase();
    let c = child.to_lowercase();
    DOCUMENT_APPS.contains(&p.as_str()) && ATTACK_TOOLS.contains(&c.as_str())
}

/// Why a command line is an attempt to destroy backups or recovery (what ransomware does right
/// before encrypting), or None.
pub fn backup_wipe_reason(command_line: &str) -> Option<&'static str> {
    let mut c = command_line.to_lowercase().replace('"', "");
    // PowerShell can hide its script as base64 (-EncodedCommand): look inside it too.
    if let Some(script) = decode_powershell(command_line) {
        c.push(' ');
        c.push_str(&script.to_lowercase());
    }
    let has = |w: &str| c.contains(w);
    if has("vssadmin") && has("delete") && has("shadows") {
        Some("deleting all Volume Shadow Copies (vssadmin delete shadows)")
    } else if has("vssadmin") && has("resize") && has("shadowstorage") {
        Some("shrinking shadow storage to wipe restore points (vssadmin resize shadowstorage)")
    } else if has("shadowcopy") && has("delete") && (has("wmic") || has("powershell") || has("pwsh")) {
        Some("deleting shadow copies through WMI")
    } else if has("win32_shadowcopy") && (has("delete") || has("remove-")) {
        Some("deleting shadow copies through WMI")
    } else if has("wbadmin") && has("delete") && (has("catalog") || has("systemstatebackup") || has("backup")) {
        Some("deleting the Windows backup catalog (wbadmin delete)")
    } else if has("bcdedit") && ((has("recoveryenabled") && has(" no")) || has("ignoreallfailures")) {
        Some("turning off Windows recovery (bcdedit)")
    } else {
        None
    }
}

/// The script hidden in a PowerShell -EncodedCommand (-enc, -e, -ec) argument.
fn decode_powershell(command_line: &str) -> Option<String> {
    use base64::Engine;
    let parts: Vec<&str> = command_line.split_whitespace().collect();
    let i = parts.iter().position(|p| {
        let p = p.trim_matches('"').to_lowercase();
        let p = p.trim_start_matches(['-', '/']);
        p.len() >= 1 && "encodedcommand".starts_with(p) && p.starts_with('e')
    })?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(parts.get(i + 1)?.trim_matches('"')).ok()?;
    let utf16: Vec<u16> = bytes.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
    Some(String::from_utf16_lossy(&utf16))
}

struct Node {
    parent: u32,
    name: String,
}

fn strip_exe(mut name: String) -> String {
    if name.to_lowercase().ends_with(".exe") {
        name.truncate(name.len() - 4);
    }
    name
}

fn tree() -> HashMap<u32, Node> {
    let mut m = HashMap::new();
    unsafe {
        let h = win::Handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        if !h.valid() {
            return m;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(h.0, &mut e) == 0 {
            return m;
        }
        loop {
            m.insert(e.th32ProcessID, Node { parent: e.th32ParentProcessID, name: strip_exe(win::from_wide(&e.szExeFile)) });
            if Process32NextW(h.0, &mut e) == 0 {
                break;
            }
        }
    }
    m
}

fn started_at(pid: u32) -> Option<u64> {
    unsafe {
        let h = win::Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
        if !h.valid() {
            return None;
        }
        let (mut c, mut x, mut k, mut u): (FILETIME, FILETIME, FILETIME, FILETIME) = std::mem::zeroed();
        (GetProcessTimes(h.0, &mut c, &mut x, &mut k, &mut u) != 0).then(|| ((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
    }
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(handle: windows_sys::Win32::Foundation::HANDLE, class: u32, info: *mut std::ffi::c_void, len: u32, ret: *mut u32) -> i32;
}

/// The full command line of a running process (Windows 8.1 and later), if Windows allows reading it.
pub fn command_line(pid: u32) -> Option<String> {
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum: u16,
        buffer: *const u16,
    }
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    unsafe {
        let h = win::Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
        if !h.valid() {
            return None;
        }
        let mut len = 0u32;
        NtQueryInformationProcess(h.0, PROCESS_COMMAND_LINE_INFORMATION, std::ptr::null_mut(), 0, &mut len);
        if len == 0 || len > 1 << 20 {
            return None;
        }
        let mut buf = vec![0u64; len as usize / 8 + 2]; // u64 keeps the structure aligned
        if NtQueryInformationProcess(h.0, PROCESS_COMMAND_LINE_INFORMATION, buf.as_mut_ptr() as *mut _, (buf.len() * 8) as u32, &mut len) < 0 {
            return None;
        }
        let us = &*(buf.as_ptr() as *const UnicodeString);
        if us.buffer.is_null() {
            return None;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(us.buffer, us.length as usize / 2)))
    }
}

/// Checks one newly started process and ends it if it is part of an attack.
fn judge(pid: u32, name: &str, parent_pid: u32, parent_name: Option<&str>) {
    if pid == std::process::id() || pid <= 4 {
        return;
    }
    if settings::get("chainbreaker") {
        if let Some(parent) = parent_name {
            if is_attack_chain(parent, name) {
                // A parent id can be reused: the real parent must have started first.
                if let (Some(p), Some(c)) = (started_at(parent_pid), started_at(pid)) {
                    if p <= c {
                        stop(pid, name, &format!("Chain Breaker stopped an attack chain: {parent} started {name}"));
                        return;
                    }
                }
            }
        }
    }
    if settings::get("shadowguard") {
        let lname = name.to_lowercase();
        if ["vssadmin", "wmic", "wbadmin", "bcdedit", "powershell", "pwsh", "cmd"].contains(&lname.as_str()) {
            if let Some(why) = command_line(pid).as_deref().and_then(backup_wipe_reason) {
                stop(pid, name, &format!("Shadow Guard blocked ransomware behaviour: {name} was {why}"));
            }
        }
    }
}

fn stop(pid: u32, name: &str, what: &str) {
    match processes::kill(pid, name) {
        Ok(()) => {
            CHAIN_BLOCKS.fetch_add(1, Ordering::Relaxed);
            log::warn(format!("{what} (process {pid} ended)"));
        }
        Err(e) => log::warn(format!("{what}, but it could not be ended: {e}")),
    }
}

#[derive(serde::Deserialize)]
#[allow(non_snake_case)]
struct StartTrace {
    ProcessID: u32,
    ParentProcessID: u32,
    ProcessName: String,
}

/// Instant process-start events from Windows (WMI). Returns when they are unavailable.
fn run_with_events() -> Result<(), String> {
    let con = wmi::WMIConnection::new().map_err(|e| e.to_string())?;
    let events = con
        .raw_notification::<StartTrace>("SELECT ProcessID, ParentProcessID, ProcessName FROM Win32_ProcessStartTrace")
        .map_err(|e| e.to_string())?;
    INSTANT_EVENTS.store(true, Ordering::Relaxed);
    log::write("Process guard: using instant process-start events");
    for ev in events {
        let Ok(ev) = ev else { continue };
        let name = strip_exe(ev.ProcessName);
        let parent = tree().remove(&ev.ParentProcessID).map(|n| n.name);
        judge(ev.ProcessID, &name, ev.ParentProcessID, parent.as_deref());
    }
    INSTANT_EVENTS.store(false, Ordering::Relaxed);
    Err("the event stream ended".into())
}

/// Fallback when events are unavailable (no admin rights): looks for new processes 4 times a second.
fn run_with_polling() {
    let mut seen: HashSet<u32> = tree().into_keys().collect(); // only judge processes started from now on
    loop {
        std::thread::sleep(Duration::from_millis(250));
        if !settings::get("chainbreaker") && !settings::get("shadowguard") {
            continue;
        }
        let t = tree();
        for (&pid, node) in &t {
            if !seen.contains(&pid) {
                let parent = t.get(&node.parent).map(|p| p.name.as_str());
                judge(pid, &node.name, node.parent, parent);
            }
        }
        seen = t.into_keys().collect();
    }
}

/// Starts the process guard behind Chain Breaker and Shadow Guard (once per process).
pub fn start_chain_breaker() {
    if CHAIN_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::Builder::new()
        .name("aeronix-procguard".into())
        .spawn(|| {
            if let Err(e) = run_with_events() {
                log::write(format!("Process guard: checking 4 times a second (instant events need administrator rights: {e})"));
            }
            run_with_polling();
        })
        .ok();
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attack_chains() {
        assert!(is_attack_chain("WINWORD", "powershell"));
        assert!(is_attack_chain("excel", "mshta"));
        assert!(is_attack_chain("AcroRd32", "cmd"));
        assert!(!is_attack_chain("explorer", "powershell"));
        assert!(!is_attack_chain("winword", "notepad"));
        assert!(!is_attack_chain("code", "cmd"));
    }
    #[test]
    fn backup_wipes() {
        assert!(backup_wipe_reason("vssadmin.exe Delete Shadows /All /Quiet").is_some());
        assert!(backup_wipe_reason(r#""C:\Windows\System32\wbem\WMIC.exe" shadowcopy delete"#).is_some());
        assert!(backup_wipe_reason("wbadmin delete catalog -quiet").is_some());
        assert!(backup_wipe_reason("bcdedit /set {default} recoveryenabled No").is_some());
        assert!(backup_wipe_reason("powershell Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete()}").is_some());
        assert!(backup_wipe_reason("vssadmin list shadows").is_none());
        // "Get-WmiObject Win32_ShadowCopy | % { $_.Delete() }" hidden with -EncodedCommand
        let script: Vec<u8> = "Get-WmiObject Win32_ShadowCopy | % { $_.Delete() }".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        use base64::Engine;
        let enc = base64::engine::general_purpose::STANDARD.encode(script);
        assert!(backup_wipe_reason(&format!("powershell.exe -NoP -enc {enc}")).is_some());
        assert!(backup_wipe_reason("powershell.exe -ExecutionPolicy Bypass -File x.ps1").is_none());
        assert!(backup_wipe_reason("cmd /c dir").is_none());
    }
}
