//! Second opinion from the Microsoft Defender engine that is already on the PC.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::{log, paths, shell};

fn exe() -> PathBuf {
    paths::program_files().join(r"Windows Defender\MpCmdRun.exe")
}

pub fn available() -> bool {
    exe().is_file()
}

const NOT_AVAILABLE: &str = "Microsoft Defender is not available on this system.";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScanKind {
    Quick = 1,
    Full = 2,
}

/// Scans one file without letting Defender change it. Returns (threat found, message).
pub fn scan_file(path: &Path) -> (bool, String) {
    if !available() {
        return (false, NOT_AVAILABLE.into());
    }
    let p = path.display().to_string();
    if p.contains('"') {
        return (false, "Unsupported file name.".into());
    }
    let o = shell::run_raw(&exe().to_string_lossy(), &format!("-Scan -ScanType 3 -File \"{p}\" -DisableRemediation"), Duration::from_secs(300));
    match o.code {
        0 => (false, "Microsoft Defender: no threat found.".into()),
        2 if o.text.to_lowercase().contains("threat") => (true, format!("Microsoft Defender: THREAT DETECTED.\n\n{}", o.text.trim())),
        c => (false, format!("Microsoft Defender could not complete the scan (code {c}).")),
    }
}

pub fn scan(kind: ScanKind) -> String {
    if !available() {
        return NOT_AVAILABLE.into();
    }
    let o = shell::run_raw(&exe().to_string_lossy(), &format!("-Scan -ScanType {}", kind as i32), Duration::from_secs(4 * 3600));
    match o.code {
        0 => "Microsoft Defender scan finished: no threats found.".into(),
        2 => "Microsoft Defender scan finished and found threats. See Windows Security > Protection history.".into(),
        c => format!("Microsoft Defender could not complete the scan (code {c})."),
    }
}

/// Restarts the PC straight away into Defender's boot-time scan.
pub fn offline_scan() -> Result<(), String> {
    if !available() {
        return Err(NOT_AVAILABLE.into());
    }
    let o = shell::ps("Start-MpWDOSScan -ErrorAction Stop", Duration::from_secs(60));
    if o.ok() { Ok(()) } else { Err(format!("Windows could not start the offline scan: {}", o.text.trim())) }
}

pub fn update() -> String {
    if !available() {
        return NOT_AVAILABLE.into();
    }
    let o = shell::run_raw(&exe().to_string_lossy(), "-SignatureUpdate", Duration::from_secs(600));
    log::write(format!("Defender definition update, code {}", o.code));
    if o.ok() { "Microsoft Defender definitions are up to date.".into() } else { format!("Update failed (code {}).", o.code) }
}
