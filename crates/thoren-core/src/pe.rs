//! Static analysis of Windows programs, plus behaviour detectors.
//!
//! The PE reader scores traits common in packed or injecting malware. No single trait is enough:
//! legitimate tools use packers, debuggers inject threads, and so on. Only a combination reaches the
//! threshold. All reads are bounds-checked: a corrupt or hostile file just stops the analysis.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};

pub const THRESHOLD: i32 = 5;
pub const MAX_SIZE: u64 = 32 * 1024 * 1024;

const PACKER_SECTIONS: &[&str] = &[
    "upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".petite", ".mpress1", ".mpress2", ".nsp0", ".nsp1", ".enigma1",
];
const SKIP_ENTROPY: &[&str] = &[".rsrc", ".reloc"];

#[derive(Default, Debug)]
pub struct PeReport {
    pub valid: bool,
    pub is_dotnet: bool,
    pub score: i32,
    pub import_count: usize,
    pub reasons: Vec<String>,
    pub imports: HashSet<String>,
}

struct Sec {
    name: String,
    va: u64,
    vsize: u64,
    raw_ptr: u64,
    raw_size: u64,
    flags: u64,
}

pub fn analyze_file(path: &Path) -> PeReport {
    match std::fs::metadata(path) {
        Ok(m) if m.len() >= 512 && m.len() <= MAX_SIZE => match std::fs::read(path) {
            Ok(d) => analyze(&d),
            Err(_) => PeReport::default(),
        },
        _ => PeReport::default(),
    }
}

pub fn analyze(d: &[u8]) -> PeReport {
    let mut r = PeReport::default();
    let _ = parse(d, &mut r); // None = truncated or corrupt: keep what was read
    r
}

fn u16_at(d: &[u8], o: u64) -> Option<u64> {
    let o = usize::try_from(o).ok()?;
    let b = d.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]) as u64)
}

fn u32_at(d: &[u8], o: u64) -> Option<u64> {
    let o = usize::try_from(o).ok()?;
    let b = d.get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
}

fn ascii(d: &[u8], o: u64, max: usize) -> String {
    let Ok(o) = usize::try_from(o) else { return String::new() };
    d.iter().skip(o).take(max).take_while(|&&b| b != 0).map(|&b| b as char).collect()
}

fn to_offset(secs: &[Sec], rva: u64) -> Option<u64> {
    for s in secs {
        if rva >= s.va && rva < s.va + s.vsize.max(s.raw_size) {
            return Some(s.raw_ptr + (rva - s.va));
        }
    }
    let min = secs.iter().map(|s| s.va).min()?;
    (rva < min).then_some(rva)
}

pub fn entropy(d: &[u8]) -> f64 {
    if d.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in d {
        counts[b as usize] += 1;
    }
    let len = d.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / len;
        -p * p.log2()
    }).sum()
}

fn add(r: &mut PeReport, points: i32, reason: &str) {
    r.score += points;
    r.reasons.push(reason.to_string());
}

fn has(r: &PeReport, name: &str) -> bool {
    r.imports.contains(name) || r.imports.contains(&format!("{name}a")) || r.imports.contains(&format!("{name}w"))
}

fn parse(d: &[u8], r: &mut PeReport) -> Option<()> {
    if d.len() < 0x100 || d[0] != b'M' || d[1] != b'Z' {
        return None;
    }
    let pe = u32_at(d, 0x3C)?;
    if u32_at(d, pe)? != 0x0000_4550 {
        return None;
    }
    let count = u16_at(d, pe + 6)?;
    let opt_size = u16_at(d, pe + 20)?;
    let opt = pe + 24;
    let magic = u16_at(d, opt)?;
    let pe64 = magic == 0x20B;
    if magic != 0x10B && !pe64 {
        return None;
    }
    let entry = u32_at(d, opt + 16)?;
    let dd = opt + if pe64 { 112 } else { 96 };
    let dirs = u32_at(d, dd - 4)?;
    let import_rva = if dirs > 1 { u32_at(d, dd + 8)? } else { 0 };
    r.is_dotnet = dirs > 14 && u32_at(d, dd + 14 * 8).unwrap_or(0) != 0;
    if !(1..=96).contains(&count) {
        return None;
    }

    let mut secs = Vec::new();
    for i in 0..count {
        let o = opt + opt_size + i * 40;
        secs.push(Sec {
            name: ascii(d, o, 8),
            vsize: u32_at(d, o + 8)?,
            va: u32_at(d, o + 12)?,
            raw_size: u32_at(d, o + 16)?,
            raw_ptr: u32_at(d, o + 20)?,
            flags: u32_at(d, o + 36)?,
        });
    }
    r.valid = true;

    if import_rva != 0 {
        if let Some(table) = to_offset(&secs, import_rva) {
            'dlls: for n in 0..512u64 {
                let o = table + n * 20;
                let (Some(name_rva), Some(first), Some(orig)) = (u32_at(d, o + 12), u32_at(d, o), u32_at(d, o + 16)) else { break };
                let thunk_rva = if first != 0 { first } else { orig };
                if name_rva == 0 && thunk_rva == 0 {
                    break;
                }
                let Some(thunk) = to_offset(&secs, thunk_rva) else { continue };
                let size = if pe64 { 8 } else { 4 };
                for k in 0..4096u64 {
                    let Some(v) = u32_at(d, thunk + k * size) else { continue 'dlls };
                    if v == 0 {
                        break;
                    }
                    if pe64 && u32_at(d, thunk + k * size + 4).unwrap_or(0) != 0 {
                        r.import_count += 1; // by ordinal (64-bit high bit)
                        continue;
                    }
                    if v & 0x8000_0000 != 0 {
                        r.import_count += 1; // by ordinal
                        continue;
                    }
                    let Some(name_off) = to_offset(&secs, v) else { continue };
                    r.imports.insert(ascii(d, name_off + 2, 128).to_lowercase());
                    r.import_count += 1;
                }
            }
        }
    }

    if secs.iter().any(|s| s.flags & 0x2000_0000 != 0 && s.flags & 0x8000_0000 != 0) {
        add(r, 1, "memory section both writable and executable");
    }
    let packed = secs.iter().any(|s| {
        !SKIP_ENTROPY.contains(&s.name.to_lowercase().as_str())
            && s.raw_size >= 4096
            && s.raw_ptr + s.raw_size <= d.len() as u64
            && entropy(&d[s.raw_ptr as usize..(s.raw_ptr + s.raw_size.min(8 * 1024 * 1024)) as usize]) > 7.2
    });
    if packed && !r.is_dotnet {
        add(r, 1, "compressed or encrypted code");
        if r.import_count <= 8 {
            add(r, 1, "almost no imports");
        }
    }
    if secs.iter().any(|s| PACKER_SECTIONS.contains(&s.name.to_lowercase().as_str())) {
        add(r, 1, "packer section name");
    }
    if !r.is_dotnet && secs.len() >= 2 && entry != 0 {
        let last = secs.last().unwrap();
        if entry >= last.va && entry < last.va + last.vsize.max(last.raw_size) {
            add(r, 1, "starts running in the last section");
        }
    }
    if has(r, "virtualallocex") && has(r, "writeprocessmemory") && has(r, "createremotethread") {
        add(r, 3, "injects code into other programs");
    }
    if has(r, "ntunmapviewofsection") && has(r, "writeprocessmemory") && has(r, "setthreadcontext") {
        add(r, 3, "process hollowing APIs");
    }
    if r.imports.iter().any(|i| i.starts_with("setwindowshookex")) && has(r, "getasynckeystate") {
        add(r, 2, "keystroke capture APIs");
    }
    Some(())
}

/// Watches rename events. Ransomware renames many documents to one new extension in seconds.
pub struct RansomwareDetector {
    events: VecDeque<(Instant, String)>,
    last_alert: Option<Instant>,
    pub window: Duration,
    pub threshold: usize,
    pub same_extension_threshold: usize,
}

const BENIGN: &[&str] = &[".tmp", ".temp", ".crdownload", ".part", ".partial", ".download", ".opdownload", ".bak", ".old", ".lnk", ".swp", ".log", ".!ut"];

impl Default for RansomwareDetector {
    fn default() -> Self {
        Self { events: VecDeque::new(), last_alert: None, window: Duration::from_secs(10), threshold: 25, same_extension_threshold: 15 }
    }
}

fn ext_of(p: &Path) -> String {
    p.extension().map(|e| format!(".{}", e.to_string_lossy().to_lowercase())).unwrap_or_default()
}

impl RansomwareDetector {
    pub fn feed(&mut self, old: &Path, new: &Path, now: Instant) -> Option<String> {
        let (oe, ne) = (ext_of(old), ext_of(new));
        if ne.is_empty() || oe == ne || BENIGN.contains(&oe.as_str()) || BENIGN.contains(&ne.as_str()) {
            return None;
        }
        self.events.push_back((now, ne));
        while let Some((t, _)) = self.events.front() {
            if now.duration_since(*t) > self.window { self.events.pop_front(); } else { break; }
        }
        if let Some(t) = self.last_alert {
            if now.duration_since(t) < Duration::from_secs(60) {
                return None;
            }
        }
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for (_, e) in &self.events {
            *counts.entry(e.as_str()).or_default() += 1;
        }
        let (top, top_n) = counts.into_iter().max_by_key(|(_, n)| *n)?;
        if self.events.len() < self.threshold && top_n < self.same_extension_threshold {
            return None;
        }
        let msg = format!(
            "Possible ransomware: {} files were renamed in {} seconds (most to {}). Disconnect from the network and end suspicious programs in the Processes page.",
            self.events.len(), self.window.as_secs(), top
        );
        self.last_alert = Some(now);
        Some(msg)
    }
}

/// Flags programs that add themselves to Windows startup after the baseline was taken.
#[derive(Default)]
pub struct PersistenceWatcher {
    known: HashSet<String>,
    baseline: bool,
}

impl PersistenceWatcher {
    pub fn check(&mut self, items: &[crate::startup::StartupItem]) -> Vec<crate::startup::StartupItem> {
        let mut fresh = Vec::new();
        for i in items {
            let k = format!("{}|{}|{}", i.location, i.name, i.command).to_lowercase();
            if self.known.insert(k) && self.baseline {
                fresh.push(i.clone());
            }
        }
        self.baseline = true;
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn garbage_is_safe() {
        assert!(!analyze(b"MZ").valid);
        let mut d = vec![0u8; 4096];
        d[0] = b'M';
        d[1] = b'Z';
        d[0x3C] = 0xFF;
        d[0x3D] = 0xFF;
        d[0x3E] = 0xFF;
        d[0x3F] = 0x7F;
        assert!(!analyze(&d).valid);
    }
    #[test]
    fn ransomware_burst() {
        let mut r = RansomwareDetector::default();
        let t = Instant::now();
        let mut hit = None;
        for i in 0..20 {
            hit = hit.or(r.feed(Path::new(&format!("C:\\u\\{i}.docx")), Path::new(&format!("C:\\u\\{i}.docx.locked")), t));
        }
        assert!(hit.is_some());
    }
}
