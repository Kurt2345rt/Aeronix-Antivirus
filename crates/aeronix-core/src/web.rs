//! Web protection data and checks: tracker lists, the dangerous-site list, look-alike and phishing
//! checks with a plain explanation, subdomains found on blocked sites, and a reader for the Windows
//! DNS cache (what website monitoring watches).
//!
//! Blocking itself is done through the hosts file (see `hosts.rs`).

use std::collections::BTreeSet;
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::sync::{LazyLock, RwLock};

use crate::{fileio, hosts, log, paths, settings};

pub use crate::webcheck::{clean_host, is_within, registrable, Threat, TRACKERS, TRACKER_ROOTS};

/// Addresses added in front of a blocked site, so the mobile and app versions are blocked too.
pub const SITE_PREFIXES: &[&str] = &["www", "m", "mobile", "app", "web"];

#[derive(Default)]
struct Lists {
    loaded: bool,
    /// Known dangerous domains (from the signed feed or an imported list) with their category.
    threats: std::collections::HashMap<String, String>,
    /// The public phishing-site list (see `blocklist.rs`) and when its file was written.
    public: std::collections::HashSet<String>,
    public_time: Option<std::time::SystemTime>,
    /// Subdomains of blocked sites and tracker networks that Aeronix found and blocked.
    auto_subs: BTreeSet<String>,
    /// Hosts the user chose to allow after a warning.
    allowed: BTreeSet<String>,
}

static LISTS: LazyLock<RwLock<Lists>> = LazyLock::new(|| RwLock::new(Lists::default()));

fn threats_file() -> PathBuf {
    paths::data_dir().join("webthreats.txt")
}
fn subs_file() -> PathBuf {
    paths::data_dir().join("websubs.txt")
}
fn allowed_file() -> PathBuf {
    paths::data_dir().join("weballowed.txt")
}

fn ensure_loaded() {
    if LISTS.read().unwrap().loaded {
        return;
    }
    let mut l = LISTS.write().unwrap();
    if l.loaded {
        return;
    }
    l.loaded = true;
    for line in std::fs::read_to_string(threats_file()).unwrap_or_default().lines() {
        let mut it = line.splitn(2, '|');
        if let Some(d) = it.next().and_then(clean_host) {
            l.threats.insert(d, it.next().unwrap_or("dangerous site").trim().to_string());
        }
    }
    read_public(&mut l);
    l.auto_subs = std::fs::read_to_string(subs_file()).unwrap_or_default().lines().filter_map(clean_host).collect();
    l.allowed = std::fs::read_to_string(allowed_file()).unwrap_or_default().lines().filter_map(clean_host).collect();
}

fn read_public(l: &mut Lists) {
    let file = crate::blocklist::file();
    let time = std::fs::metadata(&file).and_then(|m| m.modified()).ok();
    if time.is_none() || time == l.public_time {
        return;
    }
    if let Ok(text) = std::fs::read_to_string(&file) {
        l.public = text.lines().filter_map(clean_host).collect();
        l.public_time = time;
    }
}

/// Reads the public list again if its file changed. Cheap when it did not.
pub fn reload_public() {
    ensure_loaded();
    let time = std::fs::metadata(crate::blocklist::file()).and_then(|m| m.modified()).ok();
    if time.is_some() && time != LISTS.read().unwrap().public_time {
        read_public(&mut LISTS.write().unwrap());
    }
}

fn save_threats(l: &Lists) {
    let mut out = String::new();
    for (d, c) in &l.threats {
        out.push_str(&format!("{d}|{c}\n"));
    }
    let _ = fileio::write_atomic(&threats_file(), out.as_bytes());
}

// ---------------------------------------------------------------- dangerous-site list

/// Number of known dangerous domains.
pub fn threat_count() -> usize {
    ensure_loaded();
    let l = LISTS.read().unwrap();
    l.threats.len() + l.public.len()
}

/// Imports a list of dangerous domains. Accepts hosts-file format ("0.0.0.0 evil.example"),
/// plain domains, "domain|category" and signed-feed lines ("site evil.example phishing").
/// Returns how many were new.
pub fn import_threats(text: &str, default_category: &str) -> usize {
    ensure_loaded();
    let mut l = LISTS.write().unwrap();
    let mut added = 0;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (host, cat) = if let Some(rest) = line.strip_prefix("site ") {
            let mut it = rest.split_whitespace();
            (it.next().unwrap_or(""), it.collect::<Vec<_>>().join(" "))
        } else if let Some((h, c)) = line.split_once('|') {
            (h, c.trim().to_string())
        } else {
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                [ip, h, ..] if ip.parse::<std::net::IpAddr>().is_ok() => (*h, String::new()),
                [h] => (*h, String::new()),
                _ => continue,
            }
        };
        let Some(h) = clean_host(host) else { continue };
        if hosts::clean_domain(&h).is_err() || h == "localhost" {
            continue; // never list Windows Update or sign-in hosts
        }
        let cat = if cat.is_empty() { default_category.to_string() } else { cat };
        if l.threats.insert(h, cat).is_none() {
            added += 1;
        }
    }
    if added > 0 {
        save_threats(&l);
        log::write(format!("Web protection: {added} dangerous site(s) added to the threat list"));
    }
    added
}

// ---------------------------------------------------------------- explaining a host

/// Why visiting `host` is dangerous, or None. Checks the dangerous-site list first, then
/// look-alike and phishing patterns. Hosts the user allowed and blocked hosts are not reported.
pub fn classify(host: &str) -> Option<Threat> {
    let host = clean_host(host)?;
    ensure_loaded();
    let l = LISTS.read().unwrap();
    if l.allowed.iter().any(|a| is_within(&host, a)) {
        return None;
    }
    // 1. Known dangerous (exact or a parent domain).
    let mut d = host.as_str();
    loop {
        if let Some(cat) = l.threats.get(d) {
            return Some(Threat { host: host.clone(), level: 2, reason: format!("{d} is on the dangerous-site list ({cat}).") });
        }
        if l.public.contains(d) {
            return Some(Threat { host: host.clone(), level: 2, reason: format!("{d} is on the Phishing.Database list of phishing sites.") });
        }
        match d.split_once('.') {
            Some((_, rest)) if rest.contains('.') => d = rest,
            _ => break,
        }
    }
    drop(l);
    // 2. Look-alike and phishing patterns.
    crate::webcheck::patterns(&host)
}

/// Hosting services where every customer gets a subdomain: block only the one address there.
const SHARED_HOSTS: &[&str] = &[
    "blogspot.com", "github.io", "web.app", "firebaseapp.com", "netlify.app", "vercel.app", "pages.dev", "herokuapp.com", "azurewebsites.net",
    "wixsite.com", "weebly.com", "glitch.me", "ngrok.io", "ngrok-free.app", "duckdns.org", "000webhostapp.com", "appspot.com", "workers.dev",
    "repl.co", "square.site", "godaddysites.com", "webflow.io", "framer.app", "r2.dev", "s3.amazonaws.com", "cloudfront.net", "trycloudflare.com",
];

/// What to block when the user blocks a warned host: the whole site, or only the exact address on
/// shared hosting.
pub fn block_target(host: &str) -> String {
    let h = clean_host(host).unwrap_or_else(|| host.to_string());
    if SHARED_HOSTS.iter().any(|s| is_within(&h, s)) {
        h.strip_prefix("www.").unwrap_or(&h).to_string()
    } else {
        registrable(&h)
    }
}

/// Remembers that the user allowed this host after a warning.
pub fn allow(host: &str) {
    let Some(h) = clean_host(host) else { return };
    ensure_loaded();
    let mut l = LISTS.write().unwrap();
    if l.allowed.insert(h.clone()) {
        let text: String = l.allowed.iter().map(|a| format!("{a}\n")).collect();
        let _ = fileio::write_atomic(&allowed_file(), text.as_bytes());
        log::write(format!("Web protection: {h} allowed by the user"));
    }
}

// ---------------------------------------------------------------- subdomains of blocked sites

/// Subdomains Aeronix found and added to the block.
pub fn auto_subdomains() -> Vec<String> {
    ensure_loaded();
    LISTS.read().unwrap().auto_subs.iter().cloned().collect()
}

/// True when `host` is a subdomain of a blocked site or tracker network that is not blocked yet.
pub fn needs_blocking(host: &str) -> bool {
    let Some(h) = clean_host(host) else { return false };
    ensure_loaded();
    if LISTS.read().unwrap().auto_subs.contains(&h) || TRACKERS.contains(&h.as_str()) {
        return false;
    }
    let sites = settings::blocked_sites();
    if sites.iter().any(|s| h == *s || SITE_PREFIXES.iter().any(|p| h == format!("{p}.{s}"))) {
        return false; // already written by hosts.rs
    }
    let under_site = sites.iter().any(|s| is_within(&h, s));
    let under_tracker = settings::get("blocktrackers") && TRACKER_ROOTS.iter().any(|r| is_within(&h, r));
    under_site || under_tracker
}

/// Adds found subdomains to the block. Returns how many were new.
pub fn add_auto_subdomains(hosts: &[String]) -> usize {
    ensure_loaded();
    let mut l = LISTS.write().unwrap();
    let before = l.auto_subs.len();
    for h in hosts {
        if let Some(h) = clean_host(h) {
            l.auto_subs.insert(h);
        }
    }
    let added = l.auto_subs.len() - before;
    if added > 0 {
        let text: String = l.auto_subs.iter().map(|a| format!("{a}\n")).collect();
        let _ = fileio::write_atomic(&subs_file(), text.as_bytes());
    }
    added
}

/// Drops found subdomains that no longer belong to a blocked site (after unblocking one).
pub fn prune_auto_subdomains() {
    ensure_loaded();
    let sites = settings::blocked_sites();
    let trackers = settings::get("blocktrackers");
    let mut l = LISTS.write().unwrap();
    let before = l.auto_subs.len();
    l.auto_subs.retain(|h| sites.iter().any(|s| is_within(h, s)) || (trackers && TRACKER_ROOTS.iter().any(|r| is_within(h, r))));
    if l.auto_subs.len() != before {
        let text: String = l.auto_subs.iter().map(|a| format!("{a}\n")).collect();
        let _ = fileio::write_atomic(&subs_file(), text.as_bytes());
    }
}

// ---------------------------------------------------------------- DNS cache (what was looked up)

/// Host names currently in the Windows DNS cache. Every program that uses Windows to look up a
/// name (most browsers and apps) leaves an entry here.
pub fn dns_cache_names() -> Vec<String> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    #[repr(C)]
    struct Entry {
        next: *mut Entry,
        name: *const u16,
        kind: u16,
        data_len: u16,
        flags: u32,
    }
    type GetTable = unsafe extern "system" fn(*mut *mut Entry) -> i32;
    type Free = unsafe extern "system" fn(*mut c_void, u32);
    let mut out = Vec::new();
    unsafe {
        let lib = LoadLibraryExW(crate::win::wide("dnsapi.dll").as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if lib.is_null() {
            return out;
        }
        let (Some(get), Some(free)) = (GetProcAddress(lib, c"DnsGetCacheDataTable".as_ptr() as _), GetProcAddress(lib, c"DnsFree".as_ptr() as _)) else {
            return out;
        };
        let get: GetTable = std::mem::transmute(get);
        let free: Free = std::mem::transmute(free);
        let mut head: *mut Entry = std::ptr::null_mut();
        if get(&mut head) == 0 {
            return out;
        }
        let mut e = head;
        while !e.is_null() {
            let next = (*e).next;
            if !(*e).name.is_null() {
                let mut n = 0;
                while *(*e).name.add(n) != 0 && n < 512 {
                    n += 1;
                }
                out.push(String::from_utf16_lossy(std::slice::from_raw_parts((*e).name, n)).to_lowercase());
                free((*e).name as *mut c_void, 0);
            }
            free(e as *mut c_void, 0);
            e = next;
        }
    }
    out.sort();
    out.dedup();
    out
}

// ---------------------------------------------------------------- self-test and browsers

/// Looks up blocked names the way programs do and reports which still reach the internet.
/// Returns (blocked, checked, names that were not blocked).
pub fn test_blocking() -> (usize, usize, Vec<String>) {
    let mut names: Vec<String> = Vec::new();
    for s in settings::blocked_sites() {
        names.push(s.clone());
        names.push(format!("www.{s}"));
    }
    if settings::get("blocktrackers") {
        names.extend(["stats.g.doubleclick.net", "www.google-analytics.com", "pagead2.googlesyndication.com", "bat.bing.com"].iter().map(|s| s.to_string()));
    }
    let mut failed = Vec::new();
    for n in &names {
        let reaches = (n.as_str(), 443)
            .to_socket_addrs()
            .map(|addrs| addrs.into_iter().any(|a| !a.ip().is_unspecified() && !a.ip().is_loopback()))
            .unwrap_or(false);
        if reaches {
            failed.push(n.clone());
        }
    }
    (names.len() - failed.len(), names.len(), failed)
}

/// Browsers whose own encrypted DNS ("Secure DNS") may be on. Their lookups skip the Windows DNS
/// cache, so website monitoring cannot see them (the hosts-file block still applies in Chrome and
/// Edge).
pub fn browsers_with_own_dns() -> Vec<&'static str> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let policy_off = |key: &str, value: &str| {
        winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(key)
            .ok()
            .and_then(|k| k.get_value::<String, _>(value).ok())
            .map(|v| v.eq_ignore_ascii_case("off"))
            .unwrap_or(false)
    };
    let installed = |exe: &str| {
        [paths::program_files(), paths::program_files_x86(), paths::local_app_data()].iter().any(|root| root.join(exe).is_file())
    };
    let mut out = Vec::new();
    if installed(r"Google\Chrome\Application\chrome.exe") && !policy_off(r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode") {
        out.push("Chrome");
    }
    if installed(r"Microsoft\Edge\Application\msedge.exe") && !policy_off(r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode") {
        out.push("Edge");
    }
    if installed(r"BraveSoftware\Brave-Browser\Application\brave.exe") && !policy_off(r"SOFTWARE\Policies\BraveSoftware\Brave", "DnsOverHttpsMode") {
        out.push("Brave");
    }
    out
}

/// Makes Chrome, Edge and Brave use Windows for name lookups (browser policy DnsOverHttpsMode =
/// off), so website monitoring sees every site. Windows' own encrypted DNS keeps working.
pub fn route_browsers_through_windows() -> Result<(), String> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let root = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    for key in [r"SOFTWARE\Policies\Google\Chrome", r"SOFTWARE\Policies\Microsoft\Edge", r"SOFTWARE\Policies\BraveSoftware\Brave"] {
        let (k, _) = root.create_subkey(key).map_err(|e| format!("Could not change browser settings: {e}"))?;
        k.set_value("DnsOverHttpsMode", &"off").map_err(|e| format!("Could not change browser settings: {e}"))?;
    }
    log::write("Web protection: browsers now look up sites through Windows (their own Secure DNS is off)");
    Ok(())
}

/// Undoes `route_browsers_through_windows` (used by the uninstaller).
pub fn restore_browser_dns() {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let root = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    for key in [r"SOFTWARE\Policies\Google\Chrome", r"SOFTWARE\Policies\Microsoft\Edge", r"SOFTWARE\Policies\BraveSoftware\Brave"] {
        if let Ok(k) = root.open_subkey_with_flags(key, winreg::enums::KEY_ALL_ACCESS) {
            let _ = k.delete_value("DnsOverHttpsMode");
        }
    }
}

// ---------------------------------------------------------------- Aeronix Browser feed

/// Per-user folder where Aeronix leaves the dangerous-site list for Aeronix Browser, which runs
/// with normal rights and cannot read the protected data folder.
pub fn browser_feed_dir() -> PathBuf {
    paths::local_app_data().join("AeronixAntivirus").join("BrowserFeed")
}

/// Writes `data` to `dest` in a folder normal programs can change. Aeronix runs as administrator,
/// so it must never follow a link planted there: links are removed first and the file is created
/// fresh (CREATE_NEW fails on anything that already exists, including a link).
fn write_user_file(dest: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if std::fs::read(dest).map(|old| old == data).unwrap_or(false) && !paths::is_reparse_point(dest) {
        return Ok(());
    }
    let tmp = dest.with_extension("new");
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
    }
    if paths::is_reparse_point(dest) {
        std::fs::remove_file(dest)?;
    }
    std::fs::rename(&tmp, dest)
}

/// Copies the dangerous-site list, the sites the user allowed and the blocked sites to
/// `browser_feed_dir()`. Called by the Aeronix window (as the signed-in user), never by the service.
pub fn export_browser_feed() {
    let dir = browser_feed_dir();
    let parent = dir.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    if paths::is_reparse_point(&parent) || paths::is_reparse_point(&dir) || std::fs::create_dir_all(&dir).is_err() || paths::is_reparse_point(&dir) {
        return;
    }
    ensure_loaded();
    let (threats, allowed) = {
        let l = LISTS.read().unwrap();
        let mut t: Vec<String> = l.threats.iter().map(|(d, c)| format!("{d}|{c}\n")).collect();
        t.sort();
        (t.concat(), l.allowed.iter().map(|a| format!("{a}\n")).collect::<String>())
    };
    let blocked: String = settings::blocked_sites().iter().map(|s| format!("{s}\n")).collect();
    for (name, text) in [("webthreats.txt", threats), ("weballowed.txt", allowed), ("blockedsites.txt", blocked)] {
        if let Err(e) = write_user_file(&dir.join(name), text.as_bytes()) {
            log::write(format!("Could not update the Aeronix Browser site list ({name}): {e}"));
        }
    }
    // Malware signatures, so the browser can check downloads. Real-time protection keeps using
    // the protected original, so changing this copy gains an attacker nothing there.
    if let Ok(list) = std::fs::read(paths::data_dir().join("signatures.txt")) {
        if let Err(e) = write_user_file(&dir.join("signatures.txt"), &list) {
            log::write(format!("Could not update the Aeronix Browser signature list: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_parts() {
        assert_eq!(registrable("login.paypal.co.uk"), "paypal.co.uk");
        assert_eq!(registrable("a.b.example.com"), "example.com");
        assert_eq!(registrable("example.com"), "example.com");
    }

    #[test]
    fn within() {
        assert!(is_within("stats.g.doubleclick.net", "doubleclick.net"));
        assert!(is_within("doubleclick.net", "doubleclick.net"));
        assert!(!is_within("notdoubleclick.net", "doubleclick.net"));
    }

    #[test]
    fn misspelled_copies_of_well_known_sites() {
        for host in ["paypa1.com", "g00gle.com", "faceb00k.com", "netf1ix.com", "disc0rd-gift.com", "micros0ft.com"] {
            assert_eq!(classify(host).map(|t| t.level), Some(2), "{host}");
        }
        for host in ["arnazon.com", "rnicrosoft.com"] {
            assert!(classify(host).is_some(), "{host}");
        }
        for host in ["paypal.com", "google.com", "amazon.co.uk", "modern.com", "route53.com", "web3.org", "mp3juices.example"] {
            assert!(classify(host).is_none(), "{host}");
        }
    }

    #[test]
    fn phishing_patterns() {
        assert!(classify("www.paypal.com").is_none());
        assert!(classify("accounts.google.com").is_none());
        assert!(classify("steamcommunity.com").is_none());
        assert!(classify("applebees.com").is_none());
        assert_eq!(classify("paypal.com.secure-login.xyz").map(|t| t.level), Some(2));
        assert_eq!(classify("paypal-verify-account.com").map(|t| t.level), Some(2));
        assert_eq!(classify("free-robux-claim.top").map(|t| t.level), Some(2));
        assert_eq!(classify("discord-nitro-gift.com").map(|t| t.level), Some(2));
        assert!(classify("xn--pple-43d.com").is_some());
        assert!(classify("my-wallet-update.xyz").is_some());
        assert!(classify("github.com").is_none());
        assert!(classify("news.ycombinator.com").is_none());
        assert!(classify("www.google.com.ph").is_none());
        assert!(classify("purchase-support.com").is_none());
        assert!(classify("paypal.xyz").is_some());
    }

    #[test]
    #[ignore] // reads this PC's DNS cache
    fn dns_cache_live() {
        let n = dns_cache_names();
        println!("{} names; example.org present: {}", n.len(), n.iter().any(|x| x == "example.org"));
        println!("{:?}", n.iter().take(5).collect::<Vec<_>>());
    }

    #[test]
    fn block_targets() {
        assert_eq!(block_target("paypal.com.secure-login.xyz"), "secure-login.xyz");
        assert_eq!(block_target("evil-login.blogspot.com"), "evil-login.blogspot.com");
    }

    #[test]
    fn host_cleaning() {
        assert_eq!(clean_host("Example.COM."), Some("example.com".into()));
        assert!(clean_host("not a host").is_none());
        assert!(clean_host("-bad.com").is_none());
    }
}
