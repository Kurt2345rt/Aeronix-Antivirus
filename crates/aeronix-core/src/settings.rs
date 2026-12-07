//! Settings shared by the window and the service (settings.txt, `key=value` per line, same format as 4.x).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use crate::{fileio, hardening, hosts, log, paths, signatures::Key128};

#[derive(Default)]
struct State {
    flags: BTreeMap<&'static str, bool>,
    exclusions: BTreeSet<String>,
    trusted: BTreeSet<String>,
    trusted_keys: HashSet<Key128>,
    blocked_ips: BTreeSet<String>,
    blocked_apps: BTreeSet<String>,
    blocked_sites: BTreeSet<String>,
    update_url: String,
}

pub const FLAGS: [(&str, bool); 12] = [
    ("realtime", true),
    ("usb", true),
    ("canary", true),
    ("autoquarantine", true),
    ("dailyscan", false),
    ("autoupdate", true),
    ("watchdog", true),
    ("blocktrackers", false),
    ("chainbreaker", true),
    ("shadowguard", true),
    ("webmonitor", true),
    ("rewind", true),
];

static STATE: RwLock<Option<State>> = RwLock::new(None);
static SAVE_LOCK: Mutex<()> = Mutex::new(());

fn file_path() -> PathBuf {
    paths::data_dir().join("settings.txt")
}

fn fresh() -> State {
    let mut s = State::default();
    for (k, v) in FLAGS {
        s.flags.insert(k, v);
    }
    s
}

fn read<R>(f: impl FnOnce(&State) -> R) -> R {
    let g = STATE.read().unwrap();
    match g.as_ref() {
        Some(s) => f(s),
        None => f(&fresh()),
    }
}

fn modify(f: impl FnOnce(&mut State)) {
    let _save = SAVE_LOCK.lock().unwrap();
    let mut g = STATE.write().unwrap();
    let s = g.get_or_insert_with(fresh);
    f(s);
    if let Err(e) = save(s) {
        drop(g);
        log::write(format!("Could not save settings: {e}"));
    }
}

fn snapshot(s: &mut State) {
    s.trusted_keys = s.trusted.iter().filter_map(|h| Key128::parse(h)).collect();
}

fn valid_exclusion(v: &str) -> bool {
    if !hardening::is_rooted_local_path(v) {
        return false;
    }
    let t = v.trim_end_matches('\\');
    t.len() > 3
}

/// Reads settings.txt. Every value is checked again: a damaged or tampered file must not be able to
/// exclude a whole drive, trust a malformed hash, or point updates at a plain-http address.
pub fn load() {
    let path = file_path();
    fileio::recover(&path);
    let mut s = fresh();
    let text = std::fs::read_to_string(&path).or_else(|_| {
        std::thread::sleep(Duration::from_millis(200)); // the other process is replacing the file
        std::fs::read_to_string(&path)
    });
    let mut rejected = 0;
    if let Ok(text) = text {
        for line in text.lines() {
            let line = line.trim_start_matches('\u{feff}');
            let Some(i) = line.find('=') else { continue };
            if i < 1 {
                continue;
            }
            let (k, v) = (&line[..i], line[i + 1..].trim());
            match k {
                "exclude" => {
                    if valid_exclusion(v) { s.exclusions.insert(v.to_string()); } else { rejected += 1 }
                }
                "trust" => {
                    if hardening::is_sha256(v) { s.trusted.insert(v.to_lowercase()); } else { rejected += 1 }
                }
                "blockip" => {
                    if v.parse::<IpAddr>().is_ok() { s.blocked_ips.insert(v.to_string()); } else { rejected += 1 }
                }
                "blockapp" => {
                    if hardening::is_rooted_local_path(v) { s.blocked_apps.insert(v.to_string()); } else { rejected += 1 }
                }
                "updateurl" => {
                    if v.to_lowercase().starts_with("https://") && !v.contains(char::is_whitespace) { s.update_url = v.to_string() } else { rejected += 1 }
                }
                "blocksite" => {
                    if hosts::clean_domain(v).is_ok() { s.blocked_sites.insert(v.to_string()); } else { rejected += 1 }
                }
                _ => {
                    if let Some((key, _)) = FLAGS.iter().find(|(f, _)| *f == k) {
                        s.flags.insert(key, v == "1");
                    }
                }
            }
        }
    }
    snapshot(&mut s);
    *STATE.write().unwrap() = Some(s);
    if rejected > 0 {
        log::write(format!("ALERT: ignored {rejected} invalid entr{} in settings.txt", if rejected == 1 { "y" } else { "ies" }));
    }
}

fn save(s: &State) -> std::io::Result<()> {
    let mut lines: Vec<String> = s.flags.iter().map(|(k, v)| format!("{k}={}", if *v { 1 } else { 0 })).collect();
    lines.extend(s.exclusions.iter().map(|x| format!("exclude={x}")));
    lines.extend(s.trusted.iter().map(|x| format!("trust={x}")));
    lines.extend(s.blocked_ips.iter().map(|x| format!("blockip={x}")));
    lines.extend(s.blocked_apps.iter().map(|x| format!("blockapp={x}")));
    if !s.update_url.is_empty() {
        lines.push(format!("updateurl={}", s.update_url));
    }
    lines.extend(s.blocked_sites.iter().map(|x| format!("blocksite={x}")));
    std::fs::create_dir_all(paths::data_dir())?;
    fileio::write_atomic(&file_path(), (lines.join("\r\n") + "\r\n").as_bytes())
}

pub fn get(key: &str) -> bool {
    read(|s| s.flags.get(key).copied().unwrap_or(false))
}

pub fn set(key: &'static str, value: bool) {
    modify(|s| {
        s.flags.insert(key, value);
    });
    log::write(format!("Setting {key} = {}", if value { "on" } else { "off" }));
}

/// Flag key from a runtime string (UI passes names); unknown keys are ignored.
pub fn set_by_name(key: &str, value: bool) {
    if let Some((k, _)) = FLAGS.iter().find(|(f, _)| *f == key) {
        set(k, value);
    }
}

pub fn exclusions() -> Vec<String> {
    read(|s| s.exclusions.iter().cloned().collect())
}
pub fn trusted() -> Vec<String> {
    read(|s| s.trusted.iter().cloned().collect())
}
pub fn blocked_ips() -> Vec<String> {
    read(|s| s.blocked_ips.iter().cloned().collect())
}
pub fn blocked_apps() -> Vec<String> {
    read(|s| s.blocked_apps.iter().cloned().collect())
}
pub fn blocked_sites() -> Vec<String> {
    read(|s| s.blocked_sites.iter().cloned().collect())
}
pub fn update_url() -> String {
    read(|s| s.update_url.clone())
}

pub fn is_trusted_hash(h: &str) -> bool {
    read(|s| s.trusted.contains(&h.to_lowercase()))
}
pub fn is_trusted_key(k: &Key128) -> bool {
    read(|s| s.trusted_keys.contains(k))
}

pub fn trust(hash: &str) {
    if !hardening::is_sha256(hash) {
        return;
    }
    modify(|s| {
        s.trusted.insert(hash.to_lowercase());
        snapshot(s);
    });
    log::write(format!("Trusted file hash {hash}"));
}

pub fn clear_trusted() {
    modify(|s| {
        s.trusted.clear();
        snapshot(s);
    });
    log::write("Cleared all trusted file hashes");
}

pub fn add_blocked_ip(ip: &str) {
    modify(|s| {
        s.blocked_ips.insert(ip.to_string());
    });
}
pub fn remove_blocked_ip(ip: &str) {
    modify(|s| {
        s.blocked_ips.remove(ip);
    });
}
pub fn add_blocked_app(p: &str) {
    modify(|s| {
        s.blocked_apps.insert(p.to_string());
    });
}
pub fn remove_blocked_app(p: &str) {
    modify(|s| {
        s.blocked_apps.retain(|x| !x.eq_ignore_ascii_case(p));
    });
}
pub fn add_blocked_site(d: &str) {
    modify(|s| {
        s.blocked_sites.insert(d.to_string());
    });
}
pub fn remove_blocked_site(d: &str) {
    modify(|s| {
        s.blocked_sites.remove(d);
    });
}

pub fn set_update_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    if !url.is_empty() && (!url.to_lowercase().starts_with("https://") || url.contains(char::is_whitespace)) {
        return Err("The feed address must start with https://".into());
    }
    modify(|s| s.update_url = url.to_string());
    log::write(format!("Signature feed address {}", if url.is_empty() { "cleared" } else { "set" }));
    Ok(())
}

/// Adds a folder that heuristics skip. Known malware is still detected there.
pub fn add_exclusion(folder: &str) -> Result<(), String> {
    let p = Path::new(folder);
    if folder.is_empty() || !p.is_dir() {
        return Err("That folder does not exist.".into());
    }
    let full = std::fs::canonicalize(p).map(strip_verbatim).unwrap_or_else(|_| p.to_path_buf());
    let full_s = full.to_string_lossy().trim_end_matches('\\').to_string();
    if full_s.len() <= 3 {
        return Err("A whole drive cannot be excluded.".into());
    }
    if paths::same_path(&full, &paths::user_profile()) || paths::same_path(&full, &paths::temp()) {
        return Err("That folder is too broad to exclude safely.".into());
    }
    modify(|s| {
        s.exclusions.insert(full_s.clone());
    });
    log::write(format!("Added exclusion: {full_s}"));
    Ok(())
}

pub fn remove_exclusion(folder: &str) {
    modify(|s| {
        s.exclusions.remove(folder);
    });
    log::write(format!("Removed exclusion: {folder}"));
}

pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    p
}

/// `None` when the folder is an ordinary place; otherwise why excluding it is risky.
pub fn exclusion_risk(folder: &str) -> Option<String> {
    let full = PathBuf::from(folder.trim_end_matches('\\'));
    let mut risky: Vec<(PathBuf, &str)> = vec![
        (paths::downloads(), "Downloads is where most malware first lands."),
        (paths::desktop(), "The Desktop is a common place for dropped files."),
        (paths::temp(), "Temporary folders are used to run dropped malware."),
    ];
    for p in [paths::roaming_app_data(), paths::local_app_data(), paths::program_data(), paths::program_files(), paths::startup(), paths::common_startup()] {
        risky.push((p, "Programs and persistence tricks hide in this location."));
    }
    for (p, why) in risky {
        if p.as_os_str().len() <= 3 {
            continue;
        }
        let same = paths::same_path(&full, &p);
        if same || paths::is_under(&p, &full) {
            return Some(format!(
                "{why} Excluding {} hides everything inside from heuristic scanning.",
                if same { "it" } else { "a folder that contains it" }
            ));
        }
    }
    if full.components().count() <= 3 {
        return Some("This folder is very broad. Anything placed inside it will be skipped by heuristic scanning.".into());
    }
    None
}

pub fn is_excluded(path: &Path) -> bool {
    read(|s| s.exclusions.iter().any(|e| paths::is_under(path, Path::new(e))))
}

/// Watches settings.txt and signatures.txt so the window and the service see each other's changes.
pub struct ConfigWatcher;

static WATCHER: Mutex<Option<notify::RecommendedWatcher>> = Mutex::new(None);
type ReloadFn = Box<dyn Fn() + Send + Sync>;
static RELOADED: RwLock<Vec<ReloadFn>> = RwLock::new(Vec::new());

impl ConfigWatcher {
    pub fn start() {
        use notify::{RecursiveMode, Watcher};
        Self::stop();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let w = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res {
                if ev.paths.iter().any(|p| {
                    let n = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
                    n == "settings.txt" || n == "signatures.txt"
                }) {
                    let _ = tx.send(());
                }
            }
        });
        let Ok(mut w) = w else { return };
        if w.watch(&paths::data_dir(), RecursiveMode::NonRecursive).is_err() {
            return;
        }
        *WATCHER.lock().unwrap() = Some(w);
        std::thread::spawn(move || {
            while rx.recv().is_ok() {
                // debounce: many events arrive for one save
                std::thread::sleep(Duration::from_millis(400));
                while rx.try_recv().is_ok() {}
                Self::reload();
            }
        });
    }

    pub fn stop() {
        WATCHER.lock().unwrap().take();
    }

    pub fn reload() {
        load();
        crate::signatures::load();
        for f in RELOADED.read().unwrap().iter() {
            f();
        }
    }

    pub fn on_reloaded(f: impl Fn() + Send + Sync + 'static) {
        RELOADED.write().unwrap().push(Box::new(f));
    }
}
