//! Windows security checkup: Defender, firewall, device security, accounts and risky settings,
//! with one-click fixes where Windows allows a program to make the change.

use std::collections::HashMap;
use std::time::Duration;

use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::{RegKey, HKEY};

use crate::{log, shell};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fix {
    ControlledFolders,
    Pua,
    NetworkProtection,
    Firewall,
    Smb1,
    RemoteDesktop,
    RemoteAssistance,
    Uac,
    Guest,
    WindowsUpdate,
    FileExtensions,
    AutoRun,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Area {
    Virus,
    Network,
    Device,
    System,
}

impl Area {
    pub fn as_str(self) -> &'static str {
        match self {
            Area::Virus => "Virus & threat protection",
            Area::Network => "Firewall & network",
            Area::Device => "Device security",
            Area::System => "Accounts, apps & updates",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Check {
    pub area: Area,
    pub name: String,
    pub status: String,
    pub advice: String,
    pub ok: bool,
    pub known: bool,
    pub fix: Option<Fix>,
}

/// One PowerShell start answers every question; each start costs about a second.
const PROBE: &str = r#"$ErrorActionPreference='SilentlyContinue'
function T($k,[scriptblock]$b){ try{ $v=& $b; if($v -is [bool]){ "$k=$v" } }catch{} }
T rt { $s=Get-MpComputerStatus; if($s){ $s.RealTimeProtectionEnabled } }
T tamper { $s=Get-MpComputerStatus; if($s){ $s.IsTamperProtected } }
T sigs { $s=Get-MpComputerStatus; if($s){ $s.AntivirusSignatureAge -le 7 } }
T cfa { $p=Get-MpPreference; if($p){ $p.EnableControlledFolderAccess -eq 1 } }
T pua { $p=Get-MpPreference; if($p){ $p.PUAProtection -eq 1 } }
T netprot { $p=Get-MpPreference; if($p){ $p.EnableNetworkProtection -eq 1 } }
T cloud { $p=Get-MpPreference; if($p){ $p.MAPSReporting -ne 0 } }
T fw { $p=@(Get-NetFirewallProfile); if($p.Count){ @($p | Where-Object { -not $_.Enabled }).Count -eq 0 } }
T smb1 { $c=Get-SmbServerConfiguration; if($c){ -not $c.EnableSMB1Protocol } }
T boot { Confirm-SecureBootUEFI }
T tpm { $t=Get-Tpm; if($t){ $t.TpmPresent -and $t.TpmReady } }
T bitl { $v=Get-BitLockerVolume -MountPoint $env:SystemDrive; if($v){ $v.ProtectionStatus -eq 'On' } }
T guest { $u=Get-LocalUser -Name Guest; if($u){ -not $u.Enabled } }"#;

fn probe() -> HashMap<String, bool> {
    let o = shell::ps(PROBE, Duration::from_secs(120));
    o.text
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            match v.trim() {
                "True" => Some((k.trim().to_string(), true)),
                "False" => Some((k.trim().to_string(), false)),
                _ => None,
            }
        })
        .collect()
}

fn reg_u32(hive: HKEY, key: &str, value: &str) -> Option<u32> {
    RegKey::predef(hive).open_subkey(key).ok()?.get_value::<u32, _>(value).ok()
}

fn reg_str(hive: HKEY, key: &str, value: &str) -> Option<String> {
    RegKey::predef(hive).open_subkey(key).ok()?.get_value::<String, _>(value).ok()
}

fn make(area: Area, name: &str, ok: Option<bool>, good: &str, bad: &str, advice: &str, fix: Option<Fix>) -> Check {
    Check {
        area,
        name: name.into(),
        ok: ok == Some(true),
        known: ok.is_some(),
        status: match ok {
            None => "Unknown".into(),
            Some(true) => good.into(),
            Some(false) => bad.into(),
        },
        advice: if ok == Some(true) { String::new() } else { advice.into() },
        fix: if ok == Some(false) { fix } else { None },
    }
}

pub fn run() -> Vec<Check> {
    use Area::*;
    let p = probe();
    let got = |k: &str| p.get(k).copied();
    let hklm = HKEY_LOCAL_MACHINE;
    let mut l = Vec::new();

    l.push(make(Virus, "Microsoft Defender real-time protection", got("rt"), "On", "Off", "Turn it on in Windows Security (unless another antivirus replaces it).", None));
    l.push(make(Virus, "Defender tamper protection", got("tamper"), "On", "Off", "Turn it on in Windows Security > Virus & threat protection settings. Windows does not allow programs to do this.", None));
    l.push(make(Virus, "Defender definitions up to date", got("sigs"), "Within 7 days", "Out of date", "Use Update Defender on the Tools page.", None));
    l.push(make(Virus, "Cloud-delivered protection", got("cloud"), "On", "Off", "Lets Defender check unknown files online. Turn on in Windows Security if you accept that.", None));
    l.push(make(Virus, "Ransomware folder protection", got("cfa"), "On", "Off", "Blocks unknown programs from changing your documents. May need you to allow some apps.", Some(Fix::ControlledFolders)));
    l.push(make(Virus, "Block potentially unwanted apps", got("pua"), "On", "Off", "Blocks adware and bundled junk installers.", Some(Fix::Pua)));
    l.push(make(Virus, "Network protection", got("netprot"), "On", "Off", "Blocks connections to known malicious sites from any program.", Some(Fix::NetworkProtection)));

    l.push(make(Network, "Windows Firewall (all profiles)", got("fw"), "On", "Disabled on a profile", "The firewall should be on.", Some(Fix::Firewall)));
    l.push(make(Network, "Old SMB1 file sharing", got("smb1"), "Off", "On", "Used by worms such as WannaCry.", Some(Fix::Smb1)));
    let rdp = reg_u32(hklm, r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
    l.push(make(Network, "Remote Desktop", Some(rdp.map(|v| v == 1).unwrap_or(true)), "Off", "Accepting connections", "Turn off unless you use it.", Some(Fix::RemoteDesktop)));
    let assist = reg_u32(hklm, r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp");
    l.push(make(Network, "Remote Assistance", Some(assist == Some(0)), "Off", "On", "Lets someone request remote control of this PC.", Some(Fix::RemoteAssistance)));

    l.push(make(Device, "Secure Boot", got("boot"), "On", "Off", "Protects against boot-time malware. Enable in your PC's UEFI settings.", None));
    l.push(make(Device, "TPM security chip", got("tpm"), "Ready", "Missing or not ready", "Needed for BitLocker and Windows Hello.", None));
    l.push(make(Device, "BitLocker on the system drive", got("bitl"), "On", "Off", "Encrypts the drive so a stolen PC cannot be read.", None));
    let hvci = reg_u32(hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled");
    l.push(make(Device, "Memory integrity (core isolation)", Some(hvci == Some(1)), "On", "Off", "Blocks malicious drivers. Turn on in Windows Security > Device security (needs compatible drivers).", None));

    let smart = reg_str(hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
    l.push(make(System, "SmartScreen app reputation", Some(smart.map(|v| v != "Off").unwrap_or(true)), "On", "Off", "Warns before running unrecognised downloads. Turn on in Windows Security > App & browser control.", None));
    let uac = reg_u32(hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
    l.push(make(System, "User Account Control", Some(uac.map(|v| v == 1).unwrap_or(true)), "On", "Off", "Needs a restart after fixing.", Some(Fix::Uac)));
    l.push(make(System, "Guest account", got("guest"), "Disabled", "Enabled", "A shared account with no password is an easy way in.", Some(Fix::Guest)));
    let wu = reg_u32(hklm, r"SYSTEM\CurrentControlSet\Services\wuauserv", "Start");
    l.push(make(System, "Windows Update service", Some(wu.map(|v| v != 4).unwrap_or(true)), "Available", "Disabled", "Security fixes cannot install while it is disabled.", Some(Fix::WindowsUpdate)));
    let hide = reg_u32(HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt");
    l.push(make(System, "File extensions visible", Some(hide == Some(0)), "Shown", "Hidden", "Hidden extensions help fake 'photo.jpg.exe' files.", Some(Fix::FileExtensions)));
    let auto = reg_u32(hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun");
    l.push(make(System, "AutoRun from USB and discs", Some(auto == Some(255)), "Disabled", "Not disabled", "Stops removable drives from launching programs.", Some(Fix::AutoRun)));
    l
}

fn set_reg(hive: HKEY, key: &str, value: &str, data: u32) -> Result<(), String> {
    let (k, _) = RegKey::predef(hive).create_subkey(key).map_err(|e| e.to_string())?;
    k.set_value(value, &data).map_err(|e| e.to_string())?;
    log::write(format!("Checkup fix applied: {value}"));
    Ok(())
}

fn ps(cmd: &str) -> Result<(), String> {
    let o = shell::ps(cmd, Duration::from_secs(90));
    if o.ok() { Ok(()) } else { Err(format!("Windows refused the change: {}", o.text.trim())) }
}

pub fn apply(fix: Fix) -> Result<(), String> {
    let pref = "Set-MpPreference -ErrorAction Stop ";
    let r = match fix {
        Fix::ControlledFolders => ps(&format!("{pref}-EnableControlledFolderAccess Enabled")),
        Fix::Pua => ps(&format!("{pref}-PUAProtection Enabled")),
        Fix::NetworkProtection => ps(&format!("{pref}-EnableNetworkProtection Enabled")),
        Fix::Firewall => {
            if shell::ok("netsh.exe", "advfirewall set allprofiles state on") { Ok(()) } else { Err("Could not enable the firewall.".into()) }
        }
        Fix::Smb1 => ps("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop"),
        Fix::RemoteDesktop => set_reg(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1),
        Fix::RemoteAssistance => set_reg(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp", 0),
        Fix::Uac => set_reg(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1),
        Fix::Guest => ps("Disable-LocalUser -Name Guest -ErrorAction Stop"),
        Fix::WindowsUpdate => {
            if shell::run("sc.exe", &["config", "wuauserv", "start=", "demand"], Duration::from_secs(30)).ok() { Ok(()) } else { Err("Windows refused the change.".into()) }
        }
        Fix::FileExtensions => set_reg(HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 0),
        Fix::AutoRun => set_reg(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255),
    };
    if r.is_ok() {
        log::write(format!("Checkup fix applied: {fix:?}"));
    }
    r
}
