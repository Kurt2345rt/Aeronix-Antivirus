//! scans.log (one line per finished scan) and detections.log (threats found by the window or the service).

use std::path::PathBuf;

use chrono::NaiveDateTime;

use crate::scanner::{Finding, Verdict};
use crate::{fileio, paths};

#[derive(Clone, Debug)]
pub struct ScanRecord {
    pub time: NaiveDateTime,
    pub label: String,
    pub files: usize,
    pub findings: usize,
    pub seconds: f64,
    pub stopped: bool,
    pub role: String,
}

fn scans_file() -> PathBuf {
    paths::data_dir().join("scans.log")
}
fn detections_file() -> PathBuf {
    paths::data_dir().join("detections.log")
}

fn clean(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ")
}

pub fn parse_time(s: &str) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M"))
        .ok()
}

pub fn add_scan(r: &ScanRecord) {
    let line = [
        r.time.format("%Y-%m-%d %H:%M:%S").to_string(),
        clean(&r.label),
        r.files.to_string(),
        r.findings.to_string(),
        format!("{:.1}", r.seconds),
        if r.stopped { "1" } else { "0" }.to_string(),
        r.role.clone(),
    ]
    .join("\t");
    fileio::append_line(&scans_file(), &line, 512 * 1024);
}

/// Newest first.
pub fn recent_scans(count: usize) -> Vec<ScanRecord> {
    let mut off = 0;
    let mut all: Vec<ScanRecord> = fileio::read_new(&scans_file(), &mut off)
        .into_iter()
        .filter_map(|l| {
            let p: Vec<&str> = l.split('\t').collect();
            if p.len() < 6 {
                return None;
            }
            Some(ScanRecord {
                time: parse_time(p[0])?,
                label: p[1].to_string(),
                files: p[2].parse().ok()?,
                findings: p[3].parse().ok()?,
                seconds: p[4].parse().ok()?,
                stopped: p[5] == "1",
                role: p.get(6).unwrap_or(&"ui").to_string(),
            })
        })
        .collect();
    all.reverse();
    all.truncate(count);
    all
}

pub fn clear_scans() {
    let _ = std::fs::remove_file(scans_file());
    let _ = std::fs::remove_file(format!("{}.old", scans_file().display()));
}

pub fn append_detection(f: &Finding) {
    let line = [
        paths::role().as_str().to_string(),
        f.verdict.as_str().to_string(),
        if f.quarantined { "1" } else { "0" }.to_string(),
        f.hash.clone(),
        clean(&f.path),
        clean(&f.reason),
        chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
    ]
    .join("\t");
    fileio::append_line(&detections_file(), &line, 1024 * 1024);
}

pub fn all_detections() -> Vec<Finding> {
    let mut o = 0;
    read_new_detections(&mut o, "")
}

/// Detections added since `offset`, skipping those written by `ignore_role` (our own).
pub fn read_new_detections(offset: &mut u64, ignore_role: &str) -> Vec<Finding> {
    fileio::read_new(&detections_file(), offset)
        .into_iter()
        .filter_map(|l| {
            let p: Vec<&str> = l.split('\t').collect();
            if p.len() < 6 || p[0] == ignore_role {
                return None;
            }
            Some(Finding {
                verdict: Verdict::parse(p[1])?,
                quarantined: p[2] == "1",
                hash: p[3].to_string(),
                path: p[4].to_string(),
                reason: p[5].to_string(),
                time: p.get(6).and_then(|t| parse_time(t)),
                ..Default::default()
            })
        })
        .collect()
}

pub fn clear_detections() {
    let _ = std::fs::remove_file(detections_file());
    let _ = std::fs::remove_file(format!("{}.old", detections_file().display()));
}
