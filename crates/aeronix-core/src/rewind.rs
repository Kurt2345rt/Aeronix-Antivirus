//! Aeronix Rewind: point-in-time snapshots of the system drive (Volume Shadow Copies) and
//! restoring any file or folder from them, for recovery after ransomware or a bad change.
//!
//! - A snapshot is taken once a day (service) and right away when ransomware behaviour is seen.
//! - Shadow Guard (signature.rs) stops the usual ransomware trick of deleting these snapshots.
//! - Restores are written next to the current file ("name (Rewind 2026-12-07 0930).docx"), so
//!   nothing is overwritten.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::NaiveDateTime;

use crate::{log, paths, settings, shell};

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub id: String,
    /// \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN
    pub device: String,
    /// Drive the snapshot belongs to, such as "C:\".
    pub drive: String,
    pub created: Option<NaiveDateTime>,
}

fn state_file() -> PathBuf {
    paths::data_dir().join("rewind.txt")
}

/// When Aeronix last took a snapshot.
pub fn last_snapshot() -> Option<NaiveDateTime> {
    let t = std::fs::read_to_string(state_file()).ok()?;
    NaiveDateTime::parse_from_str(t.trim(), "%Y-%m-%d %H:%M:%S").ok()
}

/// Every shadow copy on this PC, newest first.
pub fn list() -> Vec<Snapshot> {
    let script = r#"
$vols = @{}
Get-CimInstance Win32_Volume | ForEach-Object { if ($_.DriveLetter) { $vols[$_.DeviceID] = $_.DriveLetter + '\' } }
Get-CimInstance Win32_ShadowCopy | ForEach-Object {
  $d = ''; if ($vols.ContainsKey($_.VolumeName)) { $d = $vols[$_.VolumeName] }
  $t = ''; if ($_.InstallDate) { $t = $_.InstallDate.ToString('yyyy-MM-dd HH:mm:ss') }
  "SNAP|$($_.ID)|$($_.DeviceObject)|$d|$t"
}"#;
    let o = shell::ps(script, Duration::from_secs(60));
    let mut v: Vec<Snapshot> = o
        .text
        .lines()
        .filter_map(|l| {
            let p: Vec<&str> = l.trim().strip_prefix("SNAP|")?.split('|').collect();
            (p.len() == 4).then(|| Snapshot {
                id: p[0].to_string(),
                device: p[1].to_string(),
                drive: p[2].to_string(),
                created: NaiveDateTime::parse_from_str(p[3], "%Y-%m-%d %H:%M:%S").ok(),
            })
        })
        .filter(|s| s.device.starts_with(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy"))
        .collect();
    v.sort_by(|a, b| b.created.cmp(&a.created));
    v
}

static LAST_TRY: Mutex<Option<Instant>> = Mutex::new(None);

/// Takes a snapshot of the system drive now. Needs administrator rights.
pub fn create(reason: &str) -> Result<(), String> {
    *LAST_TRY.lock().unwrap() = Some(Instant::now());
    let drive = format!("{}\\", paths::windows().display().to_string().chars().take(2).collect::<String>());
    let script = format!(
        "$r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{{Volume='{drive}'; Context='ClientAccessible'}}; \"RESULT|$($r.ReturnValue)|$($r.ShadowID)\""
    );
    let o = shell::ps(&script, Duration::from_secs(180));
    let code = o.text.lines().find_map(|l| l.trim().strip_prefix("RESULT|")).and_then(|r| r.split('|').next()).and_then(|c| c.trim().parse::<i32>().ok());
    match code {
        Some(0) => {
            let _ = std::fs::write(state_file(), chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
            log::write(format!("Rewind snapshot taken of {drive} ({reason})"));
            Ok(())
        }
        Some(c) => Err(format!("Windows could not take a snapshot (error {c}). {}", explain(c))),
        None => Err("Windows could not take a snapshot. Aeronix needs administrator rights, and the Volume Shadow Copy service must be allowed to run.".into()),
    }
}

fn explain(code: i32) -> &'static str {
    match code {
        1 => "Access denied: Aeronix needs administrator rights.",
        5 => "Shadow copies are not supported on this drive.",
        10 => "Not enough free space for the snapshot.",
        11 => "Too many snapshots exist already.",
        12 => "Another snapshot is being taken.",
        _ => "Check that the Volume Shadow Copy service is not disabled.",
    }
}

/// Daily snapshot (called from the background tick).
pub fn tick() {
    if !settings::get("rewind") {
        return;
    }
    if LAST_TRY.lock().unwrap().map(|t| t.elapsed() < Duration::from_secs(3600)).unwrap_or(false) {
        return; // one attempt an hour at most, even when it fails
    }
    let due = last_snapshot().map(|t| chrono::Local::now().naive_local().signed_duration_since(t).num_hours() >= 24).unwrap_or(true);
    if due {
        if let Err(e) = create("daily") {
            log::write(format!("Rewind: {e}"));
        }
    }
}

/// Takes an emergency snapshot when ransomware behaviour is seen (at most once an hour), so files
/// not yet encrypted can be brought back.
pub fn on_ransomware_signal() {
    if !settings::get("rewind") {
        return;
    }
    if LAST_TRY.lock().unwrap().map(|t| t.elapsed() < Duration::from_secs(3600)).unwrap_or(false) {
        return;
    }
    std::thread::spawn(|| {
        if let Err(e) = create("emergency: ransomware behaviour") {
            log::write(format!("Rewind: {e}"));
        }
    });
}

/// The path of `target` inside a snapshot, or why it cannot be found there.
pub fn path_in(snap: &Snapshot, target: &Path) -> Result<PathBuf, String> {
    let t = settings::strip_verbatim(target.to_path_buf()).display().to_string();
    if snap.drive.is_empty() || !t.to_lowercase().starts_with(&snap.drive.to_lowercase()) {
        return Err(format!("That location is not on {} , the drive this snapshot covers.", snap.drive));
    }
    let rel = &t[snap.drive.len()..];
    Ok(PathBuf::from(format!(r"{}\{}", snap.device, rel)))
}

/// Restores a file or folder from a snapshot next to the current one. Returns where it went.
pub fn restore(snap: &Snapshot, target: &Path) -> Result<PathBuf, String> {
    let src = path_in(snap, target)?;
    let meta = std::fs::metadata(&src).map_err(|_| "This file or folder did not exist when the snapshot was taken.".to_string())?;
    let stamp = snap.created.map(|t| t.format("%Y-%m-%d %H%M").to_string()).unwrap_or_else(|| "snapshot".into());
    let parent = target.parent().ok_or("Cannot restore a whole drive.")?;
    let stem = target.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let ext = target.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    let dest = if meta.is_dir() {
        parent.join(format!("{} (Rewind {stamp})", target.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()))
    } else {
        parent.join(format!("{stem} (Rewind {stamp}){ext}"))
    };
    if dest.exists() {
        return Err(format!("{} already exists.", dest.display()));
    }
    let (files, failed) = if meta.is_dir() { copy_tree(&src, &dest) } else { (std::fs::copy(&src, &dest).map(|_| 1).map_err(|e| e.to_string())?, 0) };
    log::write(format!("Rewind restored {} ({files} file(s), {failed} skipped) to {}", target.display(), dest.display()));
    if files == 0 && failed > 0 {
        return Err("Nothing could be copied from the snapshot.".into());
    }
    Ok(dest)
}

fn copy_tree(src: &Path, dest: &Path) -> (usize, usize) {
    let (mut ok, mut failed) = (0, 0);
    let mut stack = vec![(src.to_path_buf(), dest.to_path_buf())];
    while let Some((s, d)) = stack.pop() {
        if std::fs::create_dir_all(&d).is_err() {
            failed += 1;
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&s) else {
            failed += 1;
            continue;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let to = d.join(e.file_name());
            if ft.is_dir() {
                stack.push((e.path(), to));
            } else if std::fs::copy(e.path(), &to).is_ok() {
                ok += 1;
            } else {
                failed += 1;
            }
        }
    }
    (ok, failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_paths() {
        let s = Snapshot { id: "x".into(), device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3".into(), drive: r"C:\".into(), created: None };
        assert_eq!(path_in(&s, Path::new(r"C:\Users\me\a.docx")).unwrap(), PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Users\me\a.docx"));
        assert!(path_in(&s, Path::new(r"D:\a.txt")).is_err());
    }
}
