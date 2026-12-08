//! Browsing history, kept only on this PC. One line per visit is appended to `history.log`, so
//! several browser windows can record at the same time without overwriting each other.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::store;

const MAX: usize = 5000;

#[derive(Clone, Debug, PartialEq)]
pub struct Visit {
    /// Milliseconds since 1970.
    pub time: u64,
    pub url: String,
    pub title: String,
}

fn file() -> PathBuf {
    store::browser_dir().join("history.log")
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn line(v: &Visit) -> String {
    json!({"t": v.time, "u": v.url, "n": v.title}).to_string() + "\n"
}

/// Reads the log, newest last. A page noted twice within a minute (its title often arrives after
/// the page) counts as one visit.
fn read(path: &Path) -> Vec<Visit> {
    let mut list: Vec<Visit> = Vec::new();
    for l in std::fs::read_to_string(path).unwrap_or_default().lines() {
        let Ok(v) = serde_json::from_str::<Value>(l) else { continue };
        let (Some(time), Some(url)) = (v["t"].as_u64(), v["u"].as_str()) else { continue };
        let title = v["n"].as_str().unwrap_or("").to_string();
        if let Some(i) = list.iter().rev().take(8).position(|x| x.url == url && time.saturating_sub(x.time) < 60_000) {
            let at = list.len() - 1 - i;
            if !title.is_empty() {
                list[at].title = title;
            }
            continue;
        }
        list.push(Visit { time, url: url.to_string(), title });
    }
    list
}

fn write(path: &Path, list: &[Visit]) {
    if list.is_empty() {
        let _ = std::fs::remove_file(path);
        return;
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, list.iter().map(line).collect::<String>()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn append(path: &Path, v: &Visit) {
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(line(v).as_bytes());
    }
}

pub fn add(url: &str, title: &str) {
    let _ = std::fs::create_dir_all(store::browser_dir());
    let title: String = title.chars().filter(|c| !c.is_control()).take(200).collect();
    append(&file(), &Visit { time: now(), url: url.chars().take(2000).collect(), title });
}

pub fn remove(url: &str, time: u64) {
    let path = file();
    let mut list = read(&path);
    list.retain(|v| !(v.url == url && v.time == time));
    write(&path, &list);
}

/// Removes every visit to `site` and its sub-domains.
pub fn forget(site: &str) {
    let path = file();
    let mut list = read(&path);
    list.retain(|v| !aeronix_core::web::is_within(&crate::shields::host_of(&v.url), site));
    write(&path, &list);
}

pub fn clear() {
    let _ = std::fs::remove_file(file());
}

/// Keeps the log from growing without end. Run once at start.
pub fn trim() {
    let path = file();
    if std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) < 400_000 {
        return;
    }
    let list = read(&path);
    write(&path, &list[list.len().saturating_sub(MAX)..]);
}

/// "Keep history for": drops older visits. Run once at start.
pub fn forget_older(keep: &str) {
    let days = match keep {
        "day" => 1,
        "week" => 7,
        "month" => 31,
        "3months" => 92,
        _ => return,
    };
    let oldest = now().saturating_sub(days * 86_400_000);
    let path = file();
    let mut list = read(&path);
    let before = list.len();
    list.retain(|v| v.time >= oldest);
    if list.len() != before {
        write(&path, &list);
    }
}

/// Every visit, oldest first.
pub fn all() -> Vec<Visit> {
    read(&file())
}

/// For the history page: newest first.
pub fn json_newest_first() -> String {
    let list = read(&file());
    Value::Array(list.iter().rev().take(MAX).map(|v| json!({"t": v.time, "u": v.url, "n": v.title})).collect()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_merges_late_titles_and_removes() {
        let path = std::env::temp_dir().join(format!("aeronix-history-test-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let v = |time, url: &str, title: &str| Visit { time, url: url.into(), title: title.into() };
        append(&path, &v(1_000, "https://a.com/", ""));
        append(&path, &v(2_000, "https://b.com/", "B"));
        append(&path, &v(3_000, "https://a.com/", "A"));
        append(&path, &v(900_000, "https://a.com/", "A again"));
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"not json\n").unwrap();
        let list = read(&path);
        assert_eq!(list, vec![v(1_000, "https://a.com/", "A"), v(2_000, "https://b.com/", "B"), v(900_000, "https://a.com/", "A again")]);
        write(&path, &list[1..]);
        assert_eq!(read(&path).len(), 2);
        write(&path, &[]);
        assert!(!path.exists());
    }
}
