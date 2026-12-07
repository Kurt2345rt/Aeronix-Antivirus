//! Crash-safe file replacement and append-only logs shared between the window and the service.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

fn with_ext(p: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{}", p.display(), suffix))
}

/// Writes `data` to `dest` without ever leaving a half-written file: write a temporary file, then swap.
/// The old file is kept until the new one is in place, so an interrupted swap is recovered by [`recover`].
pub fn write_atomic(dest: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = with_ext(dest, ".tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    replace(&tmp, dest)
}

/// Moves `tmp` over `dest`. Uses MoveFileEx(REPLACE_EXISTING | WRITE_THROUGH), falling back to a rename swap
/// (FAT, exFAT and some network shares).
pub fn replace(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    if !dest.exists() {
        return fs::rename(tmp, dest);
    }
    if fs::rename(tmp, dest).is_ok() {
        return Ok(());
    }
    let old = with_ext(dest, ".old");
    let _ = fs::remove_file(&old);
    fs::rename(dest, &old)?;
    if let Err(e) = fs::rename(tmp, dest) {
        if !dest.exists() {
            let _ = fs::rename(&old, dest); // roll back: the original is untouched
        }
        return Err(e);
    }
    let _ = fs::remove_file(&old);
    Ok(())
}

/// If the program died between the two renames, bring the previous version back.
pub fn recover(dest: &Path) {
    let old = with_ext(dest, ".old");
    if !dest.exists() && old.exists() {
        let _ = fs::rename(old, dest);
    }
}

/// Appends one line, rotating the file to `.old` once it grows past `max_bytes`.
pub fn append_line(file: &Path, line: &str, max_bytes: u64) {
    if let Ok(m) = fs::metadata(file) {
        if m.len() > max_bytes {
            let old = with_ext(file, ".old");
            let _ = fs::remove_file(&old);
            let _ = fs::rename(file, &old);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(file) {
        let _ = f.write_all(format!("{line}\r\n").as_bytes());
    }
}

pub fn len(file: &Path) -> u64 {
    fs::metadata(file).map(|m| m.len()).unwrap_or(0)
}

/// Complete lines added since `offset` (the other process may be writing the file).
pub fn read_new(file: &Path, offset: &mut u64) -> Vec<String> {
    let mut lines = Vec::new();
    let Ok(mut f) = fs::File::open(file) else { return lines };
    let Ok(total) = f.metadata().map(|m| m.len()) else { return lines };
    if total < *offset {
        *offset = 0; // rotated
    }
    if f.seek(SeekFrom::Start(*offset)).is_err() {
        return lines;
    }
    let mut buf = Vec::with_capacity((total - *offset) as usize);
    if f.take(total - *offset).read_to_end(&mut buf).is_err() || buf.is_empty() {
        return lines;
    }
    let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else { return lines };
    let end = last_nl + 1;
    *offset += end as u64;
    for l in String::from_utf8_lossy(&buf[..end]).split('\n') {
        let l = l.trim_end_matches('\r');
        if !l.is_empty() {
            lines.push(l.trim_start_matches('\u{feff}').to_string());
        }
    }
    lines
}

/// The last `count` lines of a log file (reads at most the final 64 KB).
pub fn tail(file: &Path, count: usize) -> Vec<String> {
    let mut offset = len(file).saturating_sub(65536);
    let start = offset;
    let mut lines = read_new(file, &mut offset);
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // the first line may be cut in half
    }
    let skip = lines.len().saturating_sub(count);
    lines.split_off(skip)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn append_and_read() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a.log");
        append_line(&f, "one", 1 << 20);
        append_line(&f, "two", 1 << 20);
        let mut off = 0;
        assert_eq!(read_new(&f, &mut off), vec!["one", "two"]);
        append_line(&f, "three", 1 << 20);
        assert_eq!(read_new(&f, &mut off), vec!["three"]);
        write_atomic(&d.path().join("s.txt"), b"x").unwrap();
        write_atomic(&d.path().join("s.txt"), b"y").unwrap();
        assert_eq!(fs::read(d.path().join("s.txt")).unwrap(), b"y");
    }
}
