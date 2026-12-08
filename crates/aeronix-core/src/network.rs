//! Live connections and Windows Firewall control (through netsh, rules named `Aeronix_*`).

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use windows_sys::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable;

use crate::{log, paths, processes, settings, shell};

#[derive(Clone, Debug)]
pub struct Connection {
    pub pid: u32,
    pub process: String,
    pub local: String,
    pub remote: String,
    pub remote_port: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Row {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    pid: u32,
}

fn port(v: u32) -> u16 {
    (((v & 0xFF) << 8) | ((v >> 8) & 0xFF)) as u16
}

/// Established IPv4 TCP connections with the owning process.
pub fn connections() -> Vec<Connection> {
    let names: HashMap<u32, String> = processes::names();
    let mut list = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 1, 2, 5, 0); // AF_INET, TCP_TABLE_OWNER_PID_ALL
        size += 4096; // connections may appear between the two calls
        let mut buf = vec![0u32; size as usize / 4 + 1];
        if GetExtendedTcpTable(buf.as_mut_ptr() as *mut c_void, &mut size, 1, 2, 5, 0) != 0 {
            return list;
        }
        let count = buf[0] as usize;
        let rows = buf.as_ptr().add(1) as *const Row;
        let max = (buf.len() - 1) / 6;
        for i in 0..count.min(max) {
            let r = *rows.add(i);
            if r.state != 5 {
                continue; // established only
            }
            // Programs talking to themselves on this PC are not network traffic, and cannot be blocked.
            if Ipv4Addr::from(u32::from_be(r.remote_addr)).is_loopback() {
                continue;
            }
            list.push(Connection {
                pid: r.pid,
                process: names.get(&r.pid).cloned().unwrap_or_else(|| "?".into()),
                local: format!("{}:{}", Ipv4Addr::from(u32::from_be(r.local_addr)), port(r.local_port)),
                remote: Ipv4Addr::from(u32::from_be(r.remote_addr)).to_string(),
                remote_port: port(r.remote_port),
            });
        }
    }
    list
}

/// Normalises an address that may be blocked, or explains why not.
pub fn validate(text: &str) -> Result<String, String> {
    let t = text.trim();
    let t = t.split('%').next().unwrap_or(t); // drop an IPv6 scope id
    let a: IpAddr = t.parse().map_err(|_| "That is not a valid IP address.".to_string())?;
    if a.is_loopback() || a.is_unspecified() || a == IpAddr::V4(Ipv4Addr::BROADCAST) {
        return Err("That address is reserved and cannot be blocked.".into());
    }
    Ok(a.to_string())
}

fn netsh(cmdline: &str) -> bool {
    shell::run_raw("netsh.exe", cmdline, Duration::from_secs(30)).ok()
}

pub fn block_ip(text: &str) -> Result<(), String> {
    let ip = validate(text)?;
    let rule = format!("Aeronix_Block_{ip}");
    let a = netsh(&format!("advfirewall firewall add rule name=\"{rule}\" dir=in action=block remoteip={ip}"));
    let b = netsh(&format!("advfirewall firewall add rule name=\"{rule}\" dir=out action=block remoteip={ip}"));
    if !a || !b {
        netsh(&format!("advfirewall firewall delete rule name=\"{rule}\""));
        return Err("Windows Firewall refused the rule.".into());
    }
    settings::add_blocked_ip(&ip);
    log::write(format!("Blocked IP {ip}"));
    Ok(())
}

pub fn unblock_ip(text: &str) -> Result<(), String> {
    let ip = validate(text).map_err(|_| "Invalid address.".to_string())?;
    if !netsh(&format!("advfirewall firewall delete rule name=\"Aeronix_Block_{ip}\"")) {
        return Err("Could not remove the firewall rule.".into());
    }
    settings::remove_blocked_ip(&ip);
    log::write(format!("Unblocked IP {ip}"));
    Ok(())
}

pub fn app_rule(path: &str) -> String {
    let h = Sha256::digest(path.to_lowercase().as_bytes());
    format!("Aeronix_App_{}", &hex::encode_upper(h)[..16])
}

/// Explains why this program may not be cut off from the network, or None when it may.
pub fn can_block_program(path: &str) -> Option<String> {
    let p = Path::new(path);
    if path.is_empty() || !p.is_file() || path.contains('"') {
        return Some("This program's location is not available.".into());
    }
    if paths::is_under(p, &paths::windows()) {
        return Some("Blocking Windows components can break networking, so it is not allowed.".into());
    }
    if let Ok(me) = std::env::current_exe() {
        if paths::same_path(&me, p) {
            return Some("Aeronix cannot block itself.".into());
        }
    }
    None
}

pub fn block_program(path: &str) -> Result<(), String> {
    if let Some(e) = can_block_program(path) {
        return Err(e);
    }
    let rule = app_rule(path);
    for dir in ["in", "out"] {
        if !netsh(&format!("advfirewall firewall add rule name=\"{rule}\" dir={dir} action=block program=\"{path}\"")) {
            netsh(&format!("advfirewall firewall delete rule name=\"{rule}\""));
            return Err("Windows Firewall refused the rule.".into());
        }
    }
    settings::add_blocked_app(path);
    log::write(format!("Blocked internet access for {path}"));
    Ok(())
}

pub fn unblock_program(path: &str) -> Result<(), String> {
    if !netsh(&format!("advfirewall firewall delete rule name=\"{}\"", app_rule(path))) {
        return Err("Could not remove the firewall rule.".into());
    }
    settings::remove_blocked_app(path);
    log::write(format!("Unblocked {path}"));
    Ok(())
}

/// "Off" restores the Windows default (block unsolicited inbound). It never allows all inbound.
pub fn set_strict_inbound(strict: bool) -> Result<(), String> {
    let policy = if strict { "blockinboundalways,allowoutbound" } else { "blockinbound,allowoutbound" };
    if !netsh(&format!("advfirewall set allprofiles firewallpolicy {policy}")) {
        return Err("Windows Firewall refused the change.".into());
    }
    log::write(if strict { "Firewall: blocking ALL inbound connections" } else { "Firewall: restored Windows default inbound policy" });
    Ok(())
}

/// Deletes every firewall rule Aeronix created (used by the uninstaller).
pub fn remove_all_rules() {
    if crate::signature::lockdown_active() {
        let _ = crate::signature::release_lockdown();
    }
    for ip in settings::blocked_ips() {
        netsh(&format!("advfirewall firewall delete rule name=\"Aeronix_Block_{ip}\""));
    }
    for app in settings::blocked_apps() {
        netsh(&format!("advfirewall firewall delete rule name=\"{}\"", app_rule(&app)));
    }
}

/// True when the Windows Firewall is on for every profile.
pub fn firewall_enabled() -> Option<bool> {
    let o = shell::run_raw("netsh.exe", "advfirewall show allprofiles state", Duration::from_secs(20));
    if !o.ok() {
        return None;
    }
    let states: Vec<bool> = o
        .text
        .lines()
        .filter(|l| l.trim_start().to_lowercase().starts_with("state"))
        .map(|l| l.to_lowercase().contains("on"))
        .collect();
    if states.is_empty() { None } else { Some(states.iter().all(|&s| s)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ip_validation() {
        assert_eq!(validate(" 8.8.8.8 ").unwrap(), "8.8.8.8");
        assert!(validate("127.0.0.1").is_err());
        assert!(validate("0.0.0.0").is_err());
        assert!(validate("1.2.3").is_err());
        assert!(validate("fe80::1%12").is_ok());
    }
}
