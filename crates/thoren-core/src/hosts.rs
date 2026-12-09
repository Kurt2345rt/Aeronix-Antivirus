//! Website blocking through the Windows hosts file. Thoren only ever edits its own marked block.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;

use crate::web::{SITE_PREFIXES, TRACKERS};
use crate::{fileio, log, paths, settings, shell, web};

pub(crate) const BEGIN: &str = "# >>> THOREN BLOCK >>>";
pub(crate) const END: &str = "# <<< THOREN BLOCK <<<";

/// Blocking these would break Windows Update or sign-in.
const NEVER: &[&str] = &["microsoft.com", "windowsupdate.com", "windows.com", "windows.net", "live.com", "localhost"];

static DOMAIN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$").unwrap());

fn file_path() -> PathBuf {
    paths::system32().join(r"drivers\etc\hosts")
}

/// Turns "https://www.Example.com/page" into "example.com", or explains why it cannot be blocked.
pub fn clean_domain(text: &str) -> Result<String, String> {
    let mut d = text.trim().to_lowercase();
    for scheme in ["http://", "https://"] {
        if let Some(rest) = d.strip_prefix(scheme) {
            d = rest.to_string();
        }
    }
    if let Some(i) = d.find(['/', '?', '#']) {
        d.truncate(i);
    }
    if let Some(rest) = d.strip_prefix("www.") {
        d = rest.to_string();
    }
    if d.len() < 4 || d.len() > 253 || !DOMAIN.is_match(&d) {
        return Err("Enter a website name like example.com".into());
    }
    if NEVER.iter().any(|n| d == *n || d.ends_with(&format!(".{n}"))) {
        return Err(format!("Blocking {d} could break Windows Update or sign-in, so it is not allowed."));
    }
    Ok(d)
}

/// Removes the previous Thoren block and appends the new one. Everything else is kept unchanged.
/// `found` holds subdomains of blocked sites and tracker networks that Thoren discovered.
pub fn rewrite(content: &str, trackers: bool, sites: &[String], found: &[String]) -> String {
    let mut content = content.to_string();
    if let (Some(s), Some(e)) = (content.find(BEGIN), content.find(END)) {
        if e > s {
            let tail = content[e + END.len()..].trim_start_matches(['\r', '\n']).to_string();
            content = format!("{}{}", &content[..s], tail);
        }
    }
    let mut content = format!("{}\r\n", content.trim_end_matches(['\r', '\n']));
    let mut names: Vec<String> = Vec::new();
    if trackers {
        names.extend(TRACKERS.iter().map(|s| s.to_string()));
    }
    for d in sites {
        names.push(d.clone());
        names.extend(SITE_PREFIXES.iter().map(|p| format!("{p}.{d}")));
    }
    names.extend(found.iter().cloned());
    let mut seen = std::collections::HashSet::new();
    names.retain(|n| seen.insert(n.clone()));
    if !names.is_empty() {
        content.push_str(BEGIN);
        content.push_str("\r\n");
        for n in &names {
            content.push_str(&format!("0.0.0.0 {n}\r\n"));
        }
        content.push_str(END);
        content.push_str("\r\n");
    }
    content
}

/// A link in place of the hosts file (or a folder above it) would make the write land on another file.
pub fn link_problem(file: &Path) -> Option<String> {
    for p in file.ancestors() {
        if p.as_os_str().len() <= 3 {
            break;
        }
        if paths::is_reparse_point(p) {
            return Some(format!(
                "The hosts file path contains a link ({}). Thoren will not modify it, because the link could point at a different file.",
                p.display()
            ));
        }
    }
    None
}

/// Writes the current settings (tracker blocking + blocked sites) to the hosts file.
pub fn apply() -> Result<(), String> {
    web::prune_auto_subdomains();
    apply_at(&file_path(), settings::get("blocktrackers"), &settings::blocked_sites(), &web::auto_subdomains())
}

pub fn apply_at(file: &Path, trackers: bool, sites: &[String], found: &[String]) -> Result<(), String> {
    if let Some(problem) = link_problem(file) {
        log::warn(&problem);
        return Err(problem);
    }
    let content = std::fs::read_to_string(file).unwrap_or_default();
    let backup = paths::data_dir().join("hosts.backup");
    if !backup.exists() {
        let _ = std::fs::write(&backup, &content);
    }
    fileio::write_atomic(file, rewrite(&content, trackers, sites, found).as_bytes()).map_err(|e| format!("Could not edit the hosts file: {e}"))?;
    shell::run("ipconfig.exe", &["/flushdns"], Duration::from_secs(20));
    log::write("Website blocking updated");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domains() {
        assert_eq!(clean_domain("https://www.Example.com/x?y").unwrap(), "example.com");
        assert!(clean_domain("update.microsoft.com").is_err());
        assert!(clean_domain("not a domain").is_err());
    }
    #[test]
    fn rewrite_is_idempotent() {
        let base = "127.0.0.1 localhost\r\n";
        let found = vec!["cdn.bad.com".to_string()];
        let once = rewrite(base, true, &["bad.com".into()], &found);
        let twice = rewrite(&once, true, &["bad.com".into()], &found);
        assert_eq!(once, twice);
        assert!(once.contains("0.0.0.0 m.bad.com") && once.contains("0.0.0.0 cdn.bad.com") && once.contains("0.0.0.0 stats.g.doubleclick.net"));
        assert_eq!(rewrite(&once, false, &[], &[]), base);
    }
}
