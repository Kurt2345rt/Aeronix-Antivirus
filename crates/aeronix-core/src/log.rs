//! The activity log: written by both the window and the service, read by the window.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Mutex, RwLock};

use crate::{fileio, paths};

/// Lines written by the background service carry this tag so the window can tell them apart.
pub const SERVICE_TAG: &str = "[svc] ";

type Listener = Box<dyn Fn(&str) + Send + Sync>;

static RECENT: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static ADDED: RwLock<Vec<Listener>> = RwLock::new(Vec::new());
static ALERT: RwLock<Vec<Listener>> = RwLock::new(Vec::new());

pub fn file_path() -> PathBuf {
    paths::data_dir().join("activity.log")
}

fn remember(line: String) {
    let mut r = RECENT.lock().unwrap();
    r.push_back(line);
    while r.len() > 500 {
        r.pop_front();
    }
}

/// Records one event. Line breaks are flattened so every entry is one line.
pub fn write(message: impl AsRef<str>) {
    let tag = if paths::role() == paths::Role::Service { SERVICE_TAG } else { "" };
    let line = format!("{}  {}{}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"), tag, message.as_ref().replace(['\r', '\n'], " "));
    {
        // hold the lock across the file write so lines from different threads never interleave
        let _g = RECENT.lock().unwrap();
        fileio::append_line(&file_path(), &line, 2 * 1024 * 1024);
    }
    remember(line.clone());
    for l in ADDED.read().unwrap().iter() {
        l(&line);
    }
}

/// A security alert: logged with an `ALERT:` prefix and shown as a notification.
pub fn warn(message: impl AsRef<str>) {
    write(format!("ALERT: {}", message.as_ref()));
    for l in ALERT.read().unwrap().iter() {
        l(message.as_ref());
    }
}

/// A line written by the other process: show it without writing it again.
pub fn inject(line: &str) {
    remember(line.to_string());
    for l in ADDED.read().unwrap().iter() {
        l(line);
    }
}

pub fn on_added(f: impl Fn(&str) + Send + Sync + 'static) {
    ADDED.write().unwrap().push(Box::new(f));
}

pub fn on_alert(f: impl Fn(&str) + Send + Sync + 'static) {
    ALERT.write().unwrap().push(Box::new(f));
}

pub fn load_history() {
    for l in fileio::tail(&file_path(), 120) {
        remember(l);
    }
}

pub fn recent() -> Vec<String> {
    RECENT.lock().unwrap().iter().cloned().collect()
}

pub fn file_len() -> u64 {
    fileio::len(&file_path())
}

pub fn read_new(offset: &mut u64) -> Vec<String> {
    fileio::read_new(&file_path(), offset)
}
