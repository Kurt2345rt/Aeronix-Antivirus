//! Known-malware SHA-256 list. Millions of hashes fit in memory because each is kept as its first
//! 128 bits (collisions are practically impossible).

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::{Condvar, LazyLock, Mutex, RwLock};
use std::time::Duration;

use regex::Regex;

use crate::{log, paths};

/// SHA-256 of the harmless EICAR antivirus test file.
pub const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
/// SHA-256 of an empty file; accepting it would flag every empty file.
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Key128(pub u128);

impl Key128 {
    pub fn from_bytes(h: &[u8]) -> Key128 {
        let mut b = [0u8; 16];
        b.copy_from_slice(&h[..16]);
        Key128(u128::from_be_bytes(b))
    }

    /// Reads the first 32 hex digits of `hex`.
    pub fn parse(hex: &str) -> Option<Key128> {
        let b = hex.as_bytes();
        if b.len() < 32 {
            return None;
        }
        let mut v: u128 = 0;
        for &c in &b[..32] {
            let d = (c as char).to_digit(16)?;
            v = (v << 4) | d as u128;
        }
        Some(Key128(v))
    }
}

static SET: LazyLock<RwLock<HashSet<Key128>>> = LazyLock::new(|| RwLock::new(fresh()));
static LOADING: Mutex<bool> = Mutex::new(false);
static LOADED: Condvar = Condvar::new();
// Runs of hex digits; only runs of exactly 64 are SHA-256 values (longer runs are other data).
static SHA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[0-9a-fA-F]+").unwrap());
static WRITE: Mutex<()> = Mutex::new(());

fn fresh() -> HashSet<Key128> {
    let mut s = HashSet::new();
    s.insert(Key128::parse(EICAR).unwrap());
    s
}

fn file_path() -> PathBuf {
    paths::data_dir().join("signatures.txt")
}

pub fn count() -> usize {
    SET.read().unwrap().len()
}

pub fn loading() -> bool {
    *LOADING.lock().unwrap()
}

pub fn contains(k: &Key128) -> bool {
    SET.read().unwrap().contains(k)
}

pub fn contains_hex(h: &str) -> bool {
    Key128::parse(h).map(|k| contains(&k)).unwrap_or(false)
}

/// Reading a multi-million line list can take seconds, so the program starts first and loads in the background.
pub fn load_async(done: Option<Box<dyn FnOnce() + Send>>) {
    *LOADING.lock().unwrap() = true;
    std::thread::spawn(move || {
        load();
        *LOADING.lock().unwrap() = false;
        LOADED.notify_all();
        log::write(format!("Loaded {} malware signature{}", count(), if count() == 1 { "" } else { "s" }));
        if let Some(d) = done {
            d();
        }
    });
}

/// Scans wait here so they never run against a half-loaded list.
pub fn wait_loaded(timeout: Duration) {
    let g = LOADING.lock().unwrap();
    let _ = LOADED.wait_timeout_while(g, timeout, |l| *l);
}

pub fn load() {
    let mut fresh = fresh();
    match std::fs::File::open(file_path()) {
        Ok(f) => {
            for line in BufReader::new(f).lines() {
                let Ok(line) = line else { return }; // being rewritten by the other process; keep what we have
                if let Some(k) = Key128::parse(line.trim_start()) {
                    fresh.insert(k);
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return,
    }
    *SET.write().unwrap() = fresh;
}

/// Accepts any text or CSV containing SHA-256 values. Returns how many were new.
pub fn import<'a>(lines: impl IntoIterator<Item = &'a str>) -> usize {
    let empty = Key128::parse(EMPTY).unwrap();
    let _w = WRITE.lock().unwrap();
    let mut added = Vec::new();
    {
        let mut set = SET.write().unwrap();
        for line in lines {
            for m in SHA.find_iter(line) {
                if m.as_str().len() != 64 {
                    continue;
                }
                let h = m.as_str().to_lowercase();
                let Some(k) = Key128::parse(&h) else { continue };
                if k == empty {
                    continue;
                }
                if set.insert(k) {
                    added.push(h);
                }
            }
        }
    }
    if !added.is_empty() {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(file_path()) {
            let _ = f.write_all((added.join("\r\n") + "\r\n").as_bytes());
        }
    }
    log::write(format!("Imported {} new malware signature(s)", added.len()));
    added.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse() {
        assert!(Key128::parse(EICAR).is_some());
        assert!(Key128::parse("zz").is_none());
        assert_eq!(Key128::parse(EICAR), Key128::parse(&EICAR.to_uppercase()));
    }
}
