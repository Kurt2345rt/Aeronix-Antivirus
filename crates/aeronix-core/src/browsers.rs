//! Lists the extensions installed in Chrome, Edge and Brave and rates how much access each one asks for.
//! This only reads each extension's manifest; it never changes or removes anything.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::paths;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum Risk {
    High,
    Medium,
    #[default]
    Low,
}

impl Risk {
    pub fn as_str(self) -> &'static str {
        match self {
            Risk::High => "High",
            Risk::Medium => "Medium",
            Risk::Low => "Low",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BrowserExt {
    pub browser: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub folder: PathBuf,
    pub permissions: Vec<String>,
    pub risk: Risk,
    pub why: String,
}

static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""name"\s*:\s*"((?:[^"\\]|\\.)*)""#).unwrap());
static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""version"\s*:\s*"([^"]*)""#).unwrap());
static LOCALE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""default_locale"\s*:\s*"([^"]*)""#).unwrap());
static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""((?:[^"\\]|\\.)*)""#).unwrap());

fn list_of(text: &str, key: &str) -> Vec<String> {
    let re = Regex::new(&format!(r#"(?s)"{}"\s*:\s*\[(.*?)\]"#, regex::escape(key))).unwrap();
    let mut out = Vec::new();
    for m in re.captures_iter(text) {
        for q in QUOTED.captures_iter(&m[1]) {
            out.push(q[1].to_string());
        }
    }
    out
}

fn localized(text: &str, folder: &Path, value: &str) -> String {
    let Some(key) = value.strip_prefix("__MSG_").and_then(|v| v.strip_suffix("__")) else { return value.to_string() };
    let default = LOCALE.captures(text).map(|c| c[1].to_string()).unwrap_or_else(|| "en".into());
    let re = Regex::new(&format!(r#"(?is)"{}"\s*:\s*\{{[^}}]*?"message"\s*:\s*"((?:[^"\\]|\\.)*)""#, regex::escape(key))).unwrap();
    let mut tried = HashSet::new();
    for lang in [default.as_str(), "en", "en_US"] {
        if !tried.insert(lang.to_string()) {
            continue;
        }
        let file = folder.join("_locales").join(lang).join("messages.json");
        if let Ok(t) = std::fs::read_to_string(&file) {
            if let Some(c) = re.captures(&t) {
                return c[1].to_string();
            }
        }
    }
    value.to_string()
}

pub fn rate(e: &mut BrowserExt) {
    let perms: HashSet<String> = e.permissions.iter().map(|p| p.to_lowercase()).collect();
    let has = |p: &str| perms.contains(p);
    let all_sites = has("<all_urls>") || has("*://*/*") || has("http://*/*") || has("https://*/*");
    let spy = has("cookies") || has("webrequest") || has("webrequestblocking") || has("history") || has("clipboardread");
    let control = has("nativemessaging") || has("debugger") || has("proxy") || has("management");
    let mut why = Vec::new();
    if all_sites {
        why.push("can read and change every website");
    }
    if has("cookies") {
        why.push("reads cookies");
    }
    if has("webrequest") || has("webrequestblocking") {
        why.push("watches all web traffic");
    }
    if has("history") {
        why.push("reads browsing history");
    }
    if has("nativemessaging") {
        why.push("talks to programs on this PC");
    }
    if has("debugger") {
        why.push("can debug other pages");
    }
    if has("proxy") {
        why.push("controls the connection proxy");
    }
    if has("management") {
        why.push("can manage other extensions");
    }
    if has("clipboardread") {
        why.push("reads the clipboard");
    }
    e.why = why.join(", ");
    e.risk = if (all_sites && (spy || control)) || has("debugger") || (control && spy) {
        Risk::High
    } else if all_sites || spy || control {
        Risk::Medium
    } else {
        Risk::Low
    };
}

/// `manifest` is .../Extensions/<id>/<version>/manifest.json
pub fn read_manifest(browser: &str, manifest: &Path) -> Option<BrowserExt> {
    let text = std::fs::read_to_string(manifest).ok()?;
    let folder = manifest.parent()?.to_path_buf();
    let id = folder.parent().and_then(|p| p.file_name()).map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let mut e = BrowserExt { browser: browser.into(), id: id.clone(), folder: folder.clone(), ..Default::default() };
    e.name = NAME.captures(&text).map(|c| localized(&text, &folder, &c[1])).unwrap_or_else(|| id.clone());
    if e.name.is_empty() {
        e.name = id;
    }
    e.version = VERSION.captures(&text).map(|c| c[1].to_string()).unwrap_or_default();
    e.permissions.extend(list_of(&text, "permissions"));
    e.permissions.extend(list_of(&text, "host_permissions"));
    e.permissions.extend(list_of(&text, "matches"));
    rate(&mut e);
    Some(e)
}

/// `user_data` is the browser's "User Data" folder; each profile has its own Extensions folder.
pub fn scan(browser: &str, user_data: &Path) -> Vec<BrowserExt> {
    let mut list = Vec::new();
    let Ok(profiles) = std::fs::read_dir(user_data) else { return list };
    for profile in profiles.flatten() {
        let ext = profile.path().join("Extensions");
        if !ext.is_dir() || paths::is_reparse_point(&ext) {
            continue;
        }
        let Ok(ids) = std::fs::read_dir(&ext) else { continue };
        for id in ids.flatten() {
            let Ok(versions) = std::fs::read_dir(id.path()) else { continue };
            let mut v: Vec<PathBuf> = versions.flatten().map(|d| d.path()).filter(|p| p.is_dir()).collect();
            v.sort_by_key(|p| p.file_name().map(|s| s.to_string_lossy().to_lowercase()));
            let Some(latest) = v.pop() else { continue };
            let manifest = latest.join("manifest.json");
            if manifest.is_file() {
                if let Some(e) = read_manifest(browser, &manifest) {
                    list.push(e);
                }
            }
        }
    }
    list
}

pub fn installed_extensions() -> Vec<BrowserExt> {
    let mut homes = paths::user_profiles();
    let me = paths::user_profile();
    if !me.as_os_str().is_empty() && !homes.iter().any(|h| paths::same_path(h, &me)) {
        homes.push(me);
    }
    let mut list = Vec::new();
    for home in homes {
        let local = home.join("AppData").join("Local");
        list.extend(scan("Chrome", &local.join(r"Google\Chrome\User Data")));
        list.extend(scan("Edge", &local.join(r"Microsoft\Edge\User Data")));
        list.extend(scan("Brave", &local.join(r"BraveSoftware\Brave-Browser\User Data")));
    }
    list.sort_by(|a, b| a.risk.cmp(&b.risk).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rating() {
        let mut e = BrowserExt { permissions: vec!["<all_urls>".into(), "cookies".into()], ..Default::default() };
        rate(&mut e);
        assert_eq!(e.risk, Risk::High);
        let mut e = BrowserExt { permissions: vec!["storage".into()], ..Default::default() };
        rate(&mut e);
        assert_eq!(e.risk, Risk::Low);
    }
}
