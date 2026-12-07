//! Aeronix signature features: protections built into Aeronix itself.
//!
//! - **Lockdown**: cuts the PC off the network in one click. It adds block rules for all inbound and
//!   outbound traffic (block rules win over every allow rule) and switches the firewall policy to
//!   block-all. Releasing it restores the policy that was there before.
//! - **Chain Breaker**: stops the classic attack chain where a booby-trapped document makes Office
//!   or a PDF reader start a script host or shell. That child process is ended at once.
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

/// Attack chains broken since start.
pub fn chains_broken() -> u64 {
    CHAIN_BLOCKS.load(Ordering::Relaxed)
}

/// True when a document app starting this program is an attack chain.
pub fn is_attack_chain(parent: &str, child: &str) -> bool {
    let p = parent.to_lowercase();
    let c = child.to_lowercase();
    DOCUMENT_APPS.contains(&p.as_str()) && ATTACK_TOOLS.contains(&c.as_str())
}

struct Node {
    parent: u32,
    name: String,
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
            let mut name = win::from_wide(&e.szExeFile);
            if name.to_lowercase().ends_with(".exe") {
                name.truncate(name.len() - 4);
            }
            m.insert(e.th32ProcessID, Node { parent: e.th32ParentProcessID, name });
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

/// Starts the Chain Breaker watcher (once per process). It checks new processes twice a second and
/// does nothing while the setting is off.
pub fn start_chain_breaker() {
    if CHAIN_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::Builder::new()
        .name("aeronix-chainbreaker".into())
        .spawn(|| {
            let me = std::process::id();
            let mut seen: HashSet<u32> = tree().into_keys().collect(); // only judge processes started from now on
            loop {
                std::thread::sleep(Duration::from_millis(500));
                if !settings::get("chainbreaker") {
                    continue;
                }
                let t = tree();
                for (&pid, node) in &t {
                    if seen.contains(&pid) || pid == me {
                        continue;
                    }
                    let Some(parent) = t.get(&node.parent) else { continue };
                    if !is_attack_chain(&parent.name, &node.name) {
                        continue;
                    }
                    // A parent id can be reused: the real parent must have started first.
                    match (started_at(node.parent), started_at(pid)) {
                        (Some(p), Some(c)) if p <= c => {}
                        _ => continue,
                    }
                    let what = format!("{} started {}", parent.name, node.name);
                    match processes::kill(pid, &node.name) {
                        Ok(()) => {
                            CHAIN_BLOCKS.fetch_add(1, Ordering::Relaxed);
                            log::warn(format!("Chain Breaker stopped an attack chain: {what} (process {pid} ended)"));
                        }
                        Err(e) => log::warn(format!("Chain Breaker saw an attack chain ({what}) but could not end it: {e}")),
                    }
                }
                seen = t.into_keys().collect();
            }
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
}
