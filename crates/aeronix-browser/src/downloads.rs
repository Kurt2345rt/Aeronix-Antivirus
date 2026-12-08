//! Checks every finished download with the Aeronix engine.

use std::path::{Path, PathBuf};
use std::sync::Once;

use aeronix_core::scanner::{self, Verdict};
use tao::event_loop::EventLoopProxy;

use crate::Ev;

/// Takes the file out of use: "setup.exe" becomes "setup.exe.dangerous", which Windows will not run.
fn defang(path: &Path) -> std::io::Result<PathBuf> {
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let mut target = path.with_file_name(format!("{name}.dangerous"));
    let mut n = 1;
    while target.exists() && n < 100 {
        target = path.with_file_name(format!("{name} ({n}).dangerous"));
        n += 1;
    }
    std::fs::rename(path, &target)?;
    Ok(target)
}

/// What to do with a file: its new place, the state for the downloads panel and the reason.
fn judge(path: &Path) -> (PathBuf, &'static str, String) {
    let found = scanner::inspect(path);
    match found.verdict {
        Verdict::Clean => (path.to_path_buf(), "done", String::new()),
        Verdict::Suspicious => (path.to_path_buf(), "warning", found.reason),
        Verdict::Malware => match defang(path) {
            Ok(moved) => (moved, "blocked", found.reason),
            Err(_) => (path.to_path_buf(), "warning", format!("{}. It could not be renamed: delete it and do not open it.", found.reason)),
        },
    }
}

/// Files that can run or change things when opened.
const PROGRAMS: &[&str] = &["exe", "msi", "msix", "appx", "bat", "cmd", "ps1", "vbs", "js", "jar", "scr", "com", "lnk", "reg", "hta", "iso", "img"];

/// A program sent over plain http could have been swapped on the way, even by a clean scan's reckoning.
fn unencrypted_program(url: &str, path: &Path) -> bool {
    url.len() > 7 && url.as_bytes()[..7].eq_ignore_ascii_case(b"http://")
        && path.extension().is_some_and(|e| PROGRAMS.iter().any(|p| e.eq_ignore_ascii_case(p)))
}

const SENT_IN_THE_OPEN: &str = "This program came over an unencrypted connection, so it could have been changed on the way. Open it only if you trust where it came from.";

/// Runs in the background; the result arrives as `Ev::Scanned`.
pub fn check(path: PathBuf, url: String, proxy: EventLoopProxy<Ev>) {
    static SIGNATURES: Once = Once::new();
    std::thread::spawn(move || {
        SIGNATURES.call_once(aeronix_core::signatures::load);
        let (now, mut state, mut why) = judge(&path);
        if state == "done" && unencrypted_program(&url, &now) {
            (state, why) = ("warning", SENT_IN_THE_OPEN.to_string());
        }
        if state != "done" {
            aeronix_core::log::write(format!("Aeronix Browser: download {state}: {why}"));
        }
        let _ = proxy.send_event(Ev::Scanned(path, now, state, why));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_over_plain_http_are_pointed_out() {
        assert!(unencrypted_program("http://a.test/setup.exe", Path::new("setup.EXE")));
        assert!(!unencrypted_program("https://a.test/setup.exe", Path::new("setup.exe")));
        assert!(!unencrypted_program("http://a.test/photo.jpg", Path::new("photo.jpg")));
        assert!(!unencrypted_program("blob:x", Path::new("setup.exe")));
    }

    #[test]
    fn known_malware_is_renamed_and_clean_files_are_left_alone() {
        let dir = std::env::temp_dir().join(format!("aeronix-download-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Keeps the made-up signature below out of the real list.
        aeronix_core::paths::set_data_dir_override(Some(dir.join("data")));
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let clean = dir.join("notes.txt");
        std::fs::write(&clean, b"hello").unwrap();
        assert_eq!(judge(&clean), (clean.clone(), "done", String::new()));

        let disguised = dir.join("invoice.pdf.cmd");
        std::fs::write(&disguised, b"@echo off\r\n").unwrap();
        assert_eq!(judge(&disguised).1, "warning");

        // Plain text that only this test calls malware. A real test virus such as EICAR would make
        // Windows Defender raise an alert on every build.
        let bad = dir.join("sample.com");
        std::fs::write(&bad, b"harmless sample for the Aeronix download test").unwrap();
        let hash = scanner::sha256(&bad).unwrap();
        aeronix_core::signatures::import([hash.as_str()]);
        let (now, state, _) = judge(&bad);
        assert_eq!(state, "blocked");
        assert!(now.to_string_lossy().ends_with("sample.com.dangerous"));
        assert!(!bad.exists());

        aeronix_core::paths::set_data_dir_override(None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
