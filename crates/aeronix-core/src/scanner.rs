//! File inspection: known-malware hashes first, then heuristics for runnable files.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::history::{self, ScanRecord};
use crate::signatures::{self, Key128};
use crate::trust::{self, TrustInfo, TrustState};
use crate::{log, paths, pe, quarantine, settings};

/// Clean: nothing found. Suspicious: shown to the user, never auto-removed. Malware: confirmed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Verdict {
    #[default]
    Clean,
    Suspicious,
    Malware,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clean => "Clean",
            Verdict::Suspicious => "Suspicious",
            Verdict::Malware => "Malware",
        }
    }
    pub fn parse(s: &str) -> Option<Verdict> {
        match s {
            "Clean" => Some(Verdict::Clean),
            "Suspicious" => Some(Verdict::Suspicious),
            "Malware" => Some(Verdict::Malware),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Finding {
    pub path: String,
    pub verdict: Verdict,
    pub reason: String,
    pub hash: String,
    pub trust: TrustInfo,
    pub quarantined: bool,
    pub time: Option<chrono::NaiveDateTime>,
}

const RUNNABLE: &[&str] = &[".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".lnk", ".msi", ".dll", ".jar"];
const PROGRAMS: &[&str] = &[".exe", ".scr", ".com", ".pif", ".dll", ".msi"];
const SCRIPTS: &[&str] = &[".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1"];
const SYSTEM_NAMES: &[&str] = &["svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "wininit.exe", "winlogon.exe", "explorer.exe", "taskmgr.exe", "spoolsv.exe", "dwm.exe"];
const LOOKALIKES: &[&str] = &["svch0st.exe", "scvhost.exe", "svhost.exe", "svchosts.exe", "explorar.exe", "exploreer.exe", "lsas.exe", "csrs.exe", "chr0me.exe", "discrod.exe", "steamwebheiper.exe"];
const SCRIPT_MARKERS: &[&str] = &[
    "-encodedcommand", "-enc ", "frombase64string", "downloadstring", "downloadfile", "invoke-expression", "iex(", "iex (", "-windowstyle hidden",
    "-w hidden", "wscript.shell", "adodb.stream", "msxml2.xmlhttp", "vssadmin delete", "disablerealtimemonitoring", "add-mppreference -exclusion",
    "bitsadmin /transfer", "certutil -urlcache",
];

static DOUBLE_EXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|mp3|mp4|txt|zip)\s*\.(exe|scr|com|pif|bat|cmd|vbs|js|hta)$").unwrap()
});

pub const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;

pub fn ext(path: &Path) -> String {
    path.extension().map(|e| format!(".{}", e.to_string_lossy().to_lowercase())).unwrap_or_default()
}

/// SHA-256 of a file, read with sharing so files in use can still be checked.
pub fn hash_file(path: &Path) -> Option<[u8; 32]> {
    use std::os::windows::fs::OpenOptionsExt;
    const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4; // read | write | delete
    let mut f = std::fs::OpenOptions::new().read(true).share_mode(SHARE_ALL).open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(h.finalize().into())
}

pub fn sha256(path: &Path) -> Option<String> {
    hash_file(path).map(hex::encode)
}

pub fn is_runnable(path: &Path) -> bool {
    RUNNABLE.contains(&ext(path).as_str())
}

pub fn inspect(path: &Path) -> Finding {
    inspect_with(path, trust::check)
}

pub fn inspect_with(path: &Path, check_trust: impl Fn(&Path) -> TrustInfo) -> Finding {
    let mut f = Finding { path: path.display().to_string(), ..Default::default() };
    let Ok(meta) = std::fs::metadata(path) else { return f };
    if !meta.is_file() || paths::is_reparse_point(path) || paths::is_under(path, &paths::quarantine_dir()) {
        return f;
    }
    let excluded = settings::is_excluded(path); // excluded folders are still checked against known malware
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let lname = name.to_lowercase();
    let e = ext(path);
    let mut raw = None;

    if meta.len() > 0 && meta.len() <= MAX_HASH_BYTES {
        raw = hash_file(path);
        if let Some(h) = raw {
            let key = Key128::from_bytes(&h);
            if settings::is_trusted_key(&key) {
                return f;
            }
            if signatures::contains(&key) {
                f.hash = hex::encode(h);
                f.verdict = Verdict::Malware;
                f.reason = if f.hash == signatures::EICAR {
                    "EICAR antivirus test file".into()
                } else {
                    format!("Known malware (SHA-256 match){}", if excluded { " inside an excluded folder" } else { "" })
                };
                return f;
            }
        }
    }
    if excluded || !RUNNABLE.contains(&e.as_str()) {
        return f;
    }

    // Everything below is a guess, so a valid signature overrides all of it.
    let is_program = PROGRAMS.contains(&e.as_str());
    if is_program {
        f.trust = check_trust(path);
        if f.trust.state == TrustState::Trusted {
            return f;
        }
    }

    let mut reasons = Vec::new();
    if is_program && e != ".msi" && matches!(f.trust.state, TrustState::Unsigned | TrustState::Untrusted) {
        let r = pe::analyze_file(path);
        if r.score >= pe::THRESHOLD {
            reasons.push(format!("Program structure looks like malware ({})", r.reasons.join(", ")));
        }
    }
    if name.contains('\u{202E}') {
        reasons.push("Name uses a hidden right-to-left trick to disguise its type".to_string());
    }
    if DOUBLE_EXT.is_match(&lname) {
        reasons.push("Double extension: looks like a document but is a program".to_string());
    }
    if is_program {
        if f.trust.state == TrustState::Tampered {
            reasons.push("Signed program was modified after signing".to_string());
        }
        if LOOKALIKES.contains(&lname.as_str()) {
            reasons.push("Name imitates a well-known program".to_string());
        }
        if SYSTEM_NAMES.contains(&lname.as_str()) && !paths::is_under(path, &paths::windows()) && f.trust.state == TrustState::Unsigned {
            reasons.push("Unsigned file using a Windows system name outside the Windows folder".to_string());
        }
    }
    // Scripts shipped in admin-only folders are part of Windows or installed software.
    let protected_folder = !paths::is_under(path, &paths::windows().join("Temp"))
        && (paths::is_under(path, &paths::windows()) || paths::is_under(path, &paths::program_files()) || paths::is_under(path, &paths::program_files_x86()));
    if !protected_folder && SCRIPTS.contains(&e.as_str()) && meta.len() < 2 * 1024 * 1024 {
        let text = std::fs::read(path).map(|b| String::from_utf8_lossy(&b).to_lowercase()).unwrap_or_default();
        let hits: Vec<&str> = SCRIPT_MARKERS.iter().copied().filter(|m| text.contains(m)).collect();
        // One marker is normal in admin scripts; require several.
        if hits.len() >= 3 {
            reasons.push(format!("Script combines downloader/hiding commands: {}", hits.iter().take(4).map(|h| h.trim()).collect::<Vec<_>>().join(", ")));
        }
    }

    if !reasons.is_empty() {
        f.verdict = Verdict::Suspicious;
        f.reason = reasons.join("; ");
        if let Some(h) = raw {
            f.hash = hex::encode(h);
        }
    }
    f
}

/// Only confirmed malware outside the Windows folder is removed without asking.
pub fn respond(f: &mut Finding, auto: bool) {
    if f.verdict == Verdict::Clean {
        return;
    }
    if f.verdict == Verdict::Malware && auto {
        f.quarantined = quarantine::add(Path::new(&f.path), &f.reason).is_ok();
    }
    log::warn(format!("{}{}: {} - {}", f.verdict.as_str(), if f.quarantined { " (quarantined)" } else { " (needs review)" }, f.path, f.reason));
    history::append_detection(f);
}

/// Depth-first walk that skips links, the data folder and (unless asked) excluded folders.
pub fn walk(root: &Path, cancelled: &dyn Fn() -> bool, include_excluded: bool, visit: &mut dyn FnMut(PathBuf)) {
    if root.is_file() {
        visit(root.to_path_buf());
        return;
    }
    let data = paths::data_dir();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        if cancelled() {
            return;
        }
        let probe = dir.join("x");
        if (!include_excluded && settings::is_excluded(&probe)) || paths::is_under(&probe, &data) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut subs = Vec::new();
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let p = e.path();
            if ft.is_dir() {
                if !paths::is_reparse_point(&p) {
                    subs.push(p);
                }
            } else if ft.is_file() {
                visit(p);
                if cancelled() {
                    return;
                }
            }
        }
        dirs.extend(subs);
    }
}

pub type FoundFn = Arc<dyn Fn(&Finding) + Send + Sync>;
pub type DoneFn = Arc<dyn Fn() + Send + Sync>;

/// One scan running on a background thread, with live counters for the UI.
#[derive(Clone, Default)]
pub struct ScanJob {
    inner: Arc<JobInner>,
}

#[derive(Default)]
struct JobInner {
    running: AtomicBool,
    cancel: AtomicBool,
    scanned: AtomicUsize,
    found: AtomicUsize,
    ms: AtomicU64,
    current: Mutex<String>,
    label: Mutex<String>,
    started: Mutex<Option<Instant>>,
    on_found: Mutex<Vec<FoundFn>>,
    on_done: Mutex<Vec<DoneFn>>,
}

impl ScanJob {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
    }
    pub fn cancelled(&self) -> bool {
        self.inner.cancel.load(Ordering::SeqCst)
    }
    pub fn scanned(&self) -> usize {
        self.inner.scanned.load(Ordering::Relaxed)
    }
    pub fn found(&self) -> usize {
        self.inner.found.load(Ordering::Relaxed)
    }
    pub fn current(&self) -> String {
        self.inner.current.lock().unwrap().clone()
    }
    pub fn label(&self) -> String {
        self.inner.label.lock().unwrap().clone()
    }
    pub fn elapsed_ms(&self) -> u64 {
        if self.running() {
            self.inner.started.lock().unwrap().map(|t| t.elapsed().as_millis() as u64).unwrap_or(0)
        } else {
            self.inner.ms.load(Ordering::Relaxed)
        }
    }
    pub fn files_per_second(&self) -> f64 {
        let ms = self.elapsed_ms();
        if ms < 500 { 0.0 } else { self.scanned() as f64 * 1000.0 / ms as f64 }
    }
    pub fn on_found(&self, f: impl Fn(&Finding) + Send + Sync + 'static) {
        self.inner.on_found.lock().unwrap().push(Arc::new(f));
    }
    pub fn on_done(&self, f: impl Fn() + Send + Sync + 'static) {
        self.inner.on_done.lock().unwrap().push(Arc::new(f));
    }
    pub fn stop(&self) {
        self.inner.cancel.store(true, Ordering::SeqCst);
    }

    /// Starts a scan; false when one is already running. `include_excluded` also walks excluded
    /// folders (they are then only checked against known-malware hashes).
    pub fn start(&self, label: &str, roots: Vec<PathBuf>, auto_quarantine: bool, include_excluded: bool) -> bool {
        if self.inner.running.swap(true, Ordering::SeqCst) {
            return false;
        }
        let j = self.inner.clone();
        j.cancel.store(false, Ordering::SeqCst);
        j.scanned.store(0, Ordering::SeqCst);
        j.found.store(0, Ordering::SeqCst);
        *j.current.lock().unwrap() = String::new();
        *j.label.lock().unwrap() = label.to_string();
        let label = label.to_string();
        std::thread::spawn(move || {
            signatures::wait_loaded(Duration::from_secs(60));
            let t = Instant::now();
            *j.started.lock().unwrap() = Some(t);
            log::write(format!("Started {label} scan"));
            let cancelled = || j.cancel.load(Ordering::SeqCst);
            for root in &roots {
                walk(root, &cancelled, include_excluded, &mut |file| {
                    *j.current.lock().unwrap() = file.display().to_string();
                    j.scanned.fetch_add(1, Ordering::Relaxed);
                    let mut f = inspect(&file);
                    if f.verdict == Verdict::Clean {
                        return;
                    }
                    j.found.fetch_add(1, Ordering::Relaxed);
                    respond(&mut f, auto_quarantine);
                    let handlers = j.on_found.lock().unwrap().clone();
                    for h in handlers {
                        h(&f);
                    }
                });
                if cancelled() {
                    break;
                }
            }
            let ms = t.elapsed().as_millis() as u64;
            j.ms.store(ms, Ordering::SeqCst);
            let stopped = cancelled();
            let (files, found) = (j.scanned.load(Ordering::SeqCst), j.found.load(Ordering::SeqCst));
            log::write(format!("Scan {}: {} files, {} finding(s), {:.1}s", if stopped { "stopped" } else { "completed" }, files, found, ms as f64 / 1000.0));
            history::add_scan(&ScanRecord {
                time: chrono::Local::now().naive_local(),
                label: label.clone(),
                files,
                findings: found,
                seconds: ms as f64 / 1000.0,
                stopped,
                role: paths::role().as_str().to_string(),
            });
            j.running.store(false, Ordering::SeqCst);
            let handlers = j.on_done.lock().unwrap().clone();
            for h in handlers {
                h();
            }
        });
        true
    }
}

pub fn quick_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = if paths::role() == paths::Role::Service {
        // SYSTEM has no Downloads folder: check every user's.
        let mut r = Vec::new();
        for p in paths::user_profiles() {
            for sub in ["Downloads", "Desktop", r"AppData\Local\Temp", r"AppData\Roaming"] {
                r.push(p.join(sub));
            }
        }
        r.push(paths::windows().join("Temp"));
        r.push(paths::common_startup());
        r
    } else {
        vec![paths::downloads(), paths::desktop(), paths::temp(), paths::roaming_app_data(), paths::startup(), paths::common_startup()]
    };
    roots.retain(|p| !p.as_os_str().is_empty() && p.is_dir());
    roots.dedup();
    roots
}

pub fn full_roots() -> Vec<PathBuf> {
    crate::monitors::fixed_drives()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn double_extension() {
        assert!(DOUBLE_EXT.is_match("holiday.jpg.exe"));
        assert!(!DOUBLE_EXT.is_match("setup.exe"));
    }
}
