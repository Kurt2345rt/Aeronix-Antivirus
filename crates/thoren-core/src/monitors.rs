//! Real-time protection: watches every fixed drive for new or changed programs, plants ransomware
//! tripwires, detects mass-rename bursts, notices new startup entries and USB drives, and (in the
//! service) runs tamper protection. A periodic tick also drives the daily scan and auto-update.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW};

use crate::guard::{self, GuardAction, Watchdog};
use crate::pe::{PersistenceWatcher, RansomwareDetector};
use crate::scanner::{self, Finding, ScanJob, Verdict};
use crate::startup::{self, StartupItem};
use crate::{log, paths, services, settings, updater, win};

const DRIVE_REMOVABLE: u32 = 2;
const REALTIME_WORKERS: usize = 4;
/// How long a changed file must sit before it is read, so the program writing it can finish.
const SETTLE: Duration = Duration::from_millis(150);
const DRIVE_FIXED: u32 = 3;
const CANARY_DIR: &str = ".thoren_canary";
const CANARY_FILE: &str = "000_important_passwords.docx";

pub type DetectedFn = Arc<dyn Fn(&Finding) + Send + Sync>;

struct State {
    watchers: Vec<RecommendedWatcher>,
    drives: HashSet<String>,
    stop: Arc<AtomicBool>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
static RUNNING: AtomicBool = AtomicBool::new(false);
/// Changed files waiting for a real-time check, with the time they were queued.
static QUEUE: LazyLock<(Sender<(PathBuf, Instant)>, Mutex<Option<Receiver<(PathBuf, Instant)>>>)> = LazyLock::new(|| {
    let (tx, rx) = channel();
    (tx, Mutex::new(Some(rx)))
});
static PENDING: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
/// The most files that wait at once. A big unpack or install stays far below it; the limit only
/// keeps a runaway program from filling the memory.
const MOST_WAITING: usize = 100_000;
/// Set while files are being turned away, so that is said once and not once per file.
static SKIPPING: AtomicBool = AtomicBool::new(false);
static DETECTED: Mutex<Vec<DetectedFn>> = Mutex::new(Vec::new());
static RANSOM: LazyLock<Mutex<RansomwareDetector>> = LazyLock::new(|| Mutex::new(RansomwareDetector::default()));
static LAST_CANARY: Mutex<Option<Instant>> = Mutex::new(None);
static LAST_RENAME_FROM: Mutex<Option<PathBuf>> = Mutex::new(None);
static WATCHED_EVENTS: AtomicU64 = AtomicU64::new(0);

/// The scan job used for USB and daily scans (shown in the UI when it runs).
pub static BACKGROUND_JOB: LazyLock<ScanJob> = LazyLock::new(ScanJob::new);

pub fn running() -> bool {
    RUNNING.load(Ordering::SeqCst)
}

/// File-change events handled since start (shown on the dashboard).
pub fn events_seen() -> u64 {
    WATCHED_EVENTS.load(Ordering::Relaxed)
}

pub fn on_detected(f: impl Fn(&Finding) + Send + Sync + 'static) {
    DETECTED.lock().unwrap().push(Arc::new(f));
}

fn drive_ready(root: &str) -> bool {
    let w = win::wide(root);
    unsafe { GetVolumeInformationW(w.as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), 0) != 0 }
}

/// (root such as "C:\", drive type) of every ready drive.
fn drives() -> Vec<(String, u32)> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!("{}:\\", (b'A' + i as u8) as char);
        let w = win::wide(&root);
        let ty = unsafe { GetDriveTypeW(w.as_ptr()) };
        if (ty == DRIVE_FIXED || ty == DRIVE_REMOVABLE) && drive_ready(&root) {
            out.push((root, ty));
        }
    }
    out
}

pub fn fixed_drives() -> Vec<PathBuf> {
    drives().into_iter().filter(|(_, t)| *t == DRIVE_FIXED).map(|(r, _)| PathBuf::from(r)).collect()
}

pub fn start() {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(rx) = QUEUE.1.lock().unwrap().take() {
        // A small pool, so a burst of new files is checked in parallel.
        let rx = Arc::new(Mutex::new(rx));
        for i in 0..REALTIME_WORKERS {
            let rx = rx.clone();
            std::thread::Builder::new().name(format!("thoren-realtime-{i}")).spawn(move || worker(rx)).ok();
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let mut st = State { watchers: Vec::new(), drives: HashSet::new(), stop: stop.clone() };
    for (root, ty) in drives() {
        st.drives.insert(root.clone());
        if ty == DRIVE_FIXED {
            if let Some(w) = watch(&root) {
                st.watchers.push(w);
            }
        }
    }
    st.watchers.extend(plant_canaries());
    *STATE.lock().unwrap() = Some(st);
    crate::signature::start_chain_breaker();
    std::thread::Builder::new()
        .name("thoren-tick".into())
        .spawn(move || {
            let mut t = Ticker::default();
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(4));
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                t.tick();
            }
        })
        .ok();
    log::write(format!("Real-time protection started ({})", paths::role().as_str()));
}

/// Called when the service takes over, or when the service/window shuts down.
pub fn stop() {
    if !RUNNING.swap(false, Ordering::SeqCst) {
        return;
    }
    if let Some(st) = STATE.lock().unwrap().take() {
        st.stop.store(true, Ordering::SeqCst);
        drop(st.watchers);
    }
    log::write(format!("Real-time protection stopped ({})", paths::role().as_str()));
}

fn watch(root: &str) -> Option<RecommendedWatcher> {
    let r = root.to_string();
    let handler = move |res: notify::Result<Event>| match res {
        Ok(ev) => handle(ev),
        Err(_) => log::write(format!("Real-time guard missed some changes on {r} (too many at once). Run a quick scan.")),
    };
    match notify::recommended_watcher(handler) {
        Ok(mut w) => match w.watch(Path::new(root), RecursiveMode::Recursive) {
            Ok(()) => {
                log::write(format!("Real-time guard watching {root}"));
                Some(w)
            }
            Err(e) => {
                log::write(format!("Cannot watch {root}: {e}"));
                None
            }
        },
        Err(e) => {
            log::write(format!("Cannot watch {root}: {e}"));
            None
        }
    }
}

fn handle(ev: Event) {
    WATCHED_EVENTS.fetch_add(1, Ordering::Relaxed);
    match ev.kind {
        EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
            *LAST_RENAME_FROM.lock().unwrap() = ev.paths.first().cloned();
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
            if let Some(new) = ev.paths.first() {
                let old = LAST_RENAME_FROM.lock().unwrap().take();
                enqueue(new);
                if let Some(old) = old {
                    behavior(&old, new);
                }
            }
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            if ev.paths.len() == 2 {
                enqueue(&ev.paths[1]);
                behavior(&ev.paths[0], &ev.paths[1]);
            }
        }
        EventKind::Create(_) | EventKind::Modify(_) => {
            for p in &ev.paths {
                enqueue(p);
            }
        }
        _ => {}
    }
}

fn behavior(old: &Path, new: &Path) {
    if !settings::get("canary") || !paths::is_under(new, &paths::users_root()) {
        return;
    }
    if let Some(msg) = RANSOM.lock().unwrap().feed(old, new, Instant::now()) {
        log::warn(msg);
        crate::rewind::on_ransomware_signal();
    }
}

fn enqueue(path: &Path) {
    if !running() || !settings::get("realtime") || !scanner::is_runnable(path) {
        return;
    }
    // Windows protects its own folder; scanning its update churn only wastes CPU.
    let w = paths::windows();
    if paths::is_under(path, &w) && !paths::is_under(path, &w.join("Temp")) {
        return;
    }
    let key = path.display().to_string().to_lowercase();
    let mut pending = PENDING.lock().unwrap();
    if pending.len() >= MOST_WAITING && !pending.contains(&key) {
        drop(pending);
        if !SKIPPING.swap(true, Ordering::SeqCst) {
            log::warn("So many files changed at once that real-time protection cannot check them all. Run a quick scan when your PC is calm again.");
        }
        return;
    }
    if pending.insert(key.clone()) && QUEUE.0.send((path.to_path_buf(), Instant::now())).is_err() {
        pending.remove(&key);
    }
}

fn worker(rx: Arc<Mutex<Receiver<(PathBuf, Instant)>>>) {
    loop {
        let next = rx.lock().unwrap().recv();
        let Ok((path, queued)) = next else { break };
        // Wait only for what is left of the settle time: queued files do not add up waits.
        if let Some(rest) = SETTLE.checked_sub(queued.elapsed()) {
            std::thread::sleep(rest);
        }
        {
            let mut pending = PENDING.lock().unwrap();
            pending.remove(&path.display().to_string().to_lowercase());
            if pending.is_empty() {
                SKIPPING.store(false, Ordering::SeqCst);
            }
        }
        if !running() {
            continue;
        }
        let r = std::panic::catch_unwind(|| {
            let mut f = scanner::inspect(&path);
            if f.verdict == Verdict::Clean {
                return;
            }
            scanner::respond(&mut f, settings::get("autoquarantine"));
            let handlers = DETECTED.lock().unwrap().clone();
            for h in handlers {
                h(&f);
            }
        });
        if r.is_err() {
            log::write(format!("Real-time check failed for {}", path.display()));
        }
    }
}

fn canary_roots(everyone: bool) -> Vec<PathBuf> {
    let service = paths::role() == paths::Role::Service;
    let mut roots = Vec::new();
    // The service runs as SYSTEM, so its own special folders are not where users keep files.
    if !service || everyone {
        roots.extend([paths::documents(), paths::desktop(), paths::pictures()]);
    }
    if everyone || service {
        for p in paths::user_profiles() {
            for sub in ["Documents", "Desktop", "Pictures"] {
                roots.push(p.join(sub));
            }
        }
    }
    let mut seen = HashSet::new();
    roots.retain(|r| !r.as_os_str().is_empty() && r.is_dir() && seen.insert(r.display().to_string().to_lowercase()));
    roots
}

/// Decoy documents. Anything that changes or deletes them is probably ransomware.
/// Windows "Controlled folder access" (Defender ransomware protection) blocks unknown apps
/// from creating files in Documents, Pictures and Desktop; the blocked call fails with
/// "not found" or "access denied".
fn controlled_folder_access_on() -> bool {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    [
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
        r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
    ]
    .iter()
    .find_map(|k| hklm.open_subkey(k).ok()?.get_value::<u32, _>("EnableControlledFolderAccess").ok())
    .is_some_and(|v| v == 1)
}

fn plant_canaries() -> Vec<RecommendedWatcher> {
    use anyhow::Context;
    let mut out = Vec::new();
    let mut cfa_blocked = Vec::new();
    for root in canary_roots(false) {
        let dir = root.join(CANARY_DIR);
        let r = (|| -> anyhow::Result<RecommendedWatcher> {
            if paths::is_reparse_point(&dir) {
                anyhow::bail!("tripwire folder is a link");
            }
            std::fs::create_dir_all(&dir).context("creating the tripwire folder")?;
            hide(&dir);
            let file = dir.join(CANARY_FILE);
            if !file.exists() {
                std::fs::write(&file, "Thoren ransomware tripwire. Do not edit.").context("writing the decoy file")?;
            }
            let mut w = notify::recommended_watcher(|res: notify::Result<Event>| {
                if let Ok(ev) = res {
                    if matches!(ev.kind, EventKind::Modify(_) | EventKind::Remove(_)) {
                        let name = ev.paths.first().and_then(|p| p.file_name()).map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                        canary_hit(&name);
                    }
                }
            })?;
            w.watch(&dir, RecursiveMode::NonRecursive).context("watching the tripwire folder")?;
            Ok(w)
        })();
        match r {
            Ok(w) => out.push(w),
            Err(e) => {
                let blocked = e.chain().any(|c| {
                    c.downcast_ref::<std::io::Error>()
                        .is_some_and(|io| matches!(io.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied))
                });
                if blocked && controlled_folder_access_on() {
                    cfa_blocked.push(root.display().to_string());
                } else {
                    log::write(format!("Could not place ransomware tripwire in {}: {e:#}", root.display()));
                }
            }
        }
    }
    if !cfa_blocked.is_empty() {
        log::write(format!(
            "Windows Controlled folder access already guards {} against ransomware. To add Thoren tripwires there too, allow Thoren under Windows Security > Ransomware protection.",
            cfa_blocked.join(", ")
        ));
    }
    out
}

fn hide(p: &Path) {
    use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN};
    let w = win::wide_path(p);
    unsafe { SetFileAttributesW(w.as_ptr(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_DIRECTORY) };
}

pub fn remove_canaries() {
    remove_canaries_in(CANARY_DIR);
}

pub(crate) fn remove_canaries_in(folder: &str) {
    for root in canary_roots(true) {
        let dir = root.join(folder);
        if dir.is_dir() && !paths::is_reparse_point(&dir) {
            let _ = std::fs::remove_file(dir.join(CANARY_FILE));
            if let Err(e) = std::fs::remove_dir(&dir) {
                log::write(format!("Could not remove tripwire {}: {e}", dir.display()));
            }
        }
    }
}

fn canary_hit(name: &str) {
    if !settings::get("canary") {
        return;
    }
    let mut last = LAST_CANARY.lock().unwrap();
    if last.map(|t| t.elapsed() < Duration::from_secs(30)).unwrap_or(false) {
        return;
    }
    *last = Some(Instant::now());
    log::warn(format!("Possible ransomware! A decoy file was changed ({name}). Disconnect from the network and check running processes."));
    crate::rewind::on_ransomware_signal();
}

#[derive(Default)]
struct Ticker {
    ticks: u64,
    persistence: PersistenceWatcher,
    watchdog: Watchdog,
    last_integrity: String,
    last_daily: Option<chrono::NaiveDate>,
    last_update: Option<Instant>,
    last_list: Option<Instant>,
}

impl Ticker {
    fn tick(&mut self) {
        self.ticks += 1;
        if self.ticks % 15 == 1 {
            crate::rewind::tick(); // about once a minute; it only acts when a snapshot is due
        }
        self.usb();
        if self.ticks % 4 == 0 {
            self.check_persistence();
        }
        if paths::role() == paths::Role::Service {
            self.guard();
        }
        let today = chrono::Local::now();
        if settings::get("dailyscan")
            && self.last_daily != Some(today.date_naive())
            && chrono::Timelike::hour(&today) >= 12
            && BACKGROUND_JOB.start("daily quick", scanner::quick_roots(), settings::get("autoquarantine"), false)
        {
            self.last_daily = Some(today.date_naive());
        }
        // Hourly, so a failed download is retried; it only downloads when the list is old.
        if settings::get("autoupdate") && self.last_list.map(|t| t.elapsed() >= Duration::from_secs(3600)).unwrap_or(true) {
            self.last_list = Some(Instant::now());
            std::thread::spawn(crate::blocklist::refresh_if_stale);
        }
        if settings::get("autoupdate")
            && !settings::update_url().is_empty()
            && self.last_update.map(|t| t.elapsed() >= Duration::from_secs(12 * 3600)).unwrap_or(true)
        {
            self.last_update = Some(Instant::now());
            std::thread::spawn(|| {
                let r = updater::update();
                log::write(format!("Signature update: {}", r.message));
            });
        }
    }

    fn usb(&mut self) {
        let now = drives();
        let mut guard = STATE.lock().unwrap();
        let Some(st) = guard.as_mut() else { return };
        let current: HashSet<String> = now.iter().map(|(r, _)| r.clone()).collect();
        for (root, ty) in now {
            if st.drives.insert(root.clone()) && ty == DRIVE_REMOVABLE && settings::get("usb") {
                log::write(format!("New removable drive {root} - scanning"));
                if !BACKGROUND_JOB.start(&format!("USB {root}"), vec![PathBuf::from(&root)], settings::get("autoquarantine"), false) {
                    st.drives.remove(&root); // busy: try again on the next tick
                }
            }
        }
        st.drives.retain(|d| current.contains(d));
    }

    fn check_persistence(&mut self) {
        if !settings::get("realtime") {
            return;
        }
        let mut items = startup::list();
        items.retain(|i| !startup::is_own(i));
        for s in services::enumerate() {
            if !s.path.is_empty() && !s.from_windows {
                items.push(StartupItem { location: "Service".into(), name: s.name, command: s.path });
            }
        }
        if paths::role() == paths::Role::Service {
            items.retain(|i| !i.location.starts_with("This user")); // SYSTEM's own hive is not a user's
        }
        for i in self.persistence.check(&items) {
            log::warn(format!("A program added itself to Windows startup: {} -> {} ({})", i.name, i.command, i.location));
        }
    }

    /// Tamper protection (service only): notice when the window is killed or the program file is replaced.
    fn guard(&mut self) {
        if !settings::get("watchdog") {
            return;
        }
        let action = self.watchdog.decide(guard::window_running(), guard::clean_exit_recent, || startup::task_installed() && guard::user_signed_in(), Instant::now());
        if action != GuardAction::None {
            log::warn(format!(
                "The Thoren window was ended without using its Exit command. If this was not you, a program may be trying to disable protection.{}",
                if self.watchdog.gave_up() { " Automatic restart is paused because it keeps being closed; open Thoren yourself." } else { "" }
            ));
            if action == GuardAction::AlertAndRestart {
                log::write("Reopening the Thoren window");
                guard::restart_window();
            }
        }
        if self.ticks % 150 == 1 {
            let problem = guard::check_installed().unwrap_or_default();
            if !problem.is_empty() && problem != self.last_integrity {
                log::warn(&problem);
            }
            self.last_integrity = problem;
        }
    }
}
