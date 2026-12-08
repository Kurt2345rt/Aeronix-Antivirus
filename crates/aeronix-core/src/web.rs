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

/// Tracker and ad hosts, blocked by name. Includes the subdomains that actually carry the traffic.
pub const TRACKERS: &[&str] = &[
    "doubleclick.net", "ad.doubleclick.net", "stats.g.doubleclick.net", "googleads.g.doubleclick.net", "securepubads.g.doubleclick.net",
    "pubads.g.doubleclick.net", "static.doubleclick.net", "cm.g.doubleclick.net", "google-analytics.com", "www.google-analytics.com",
    "ssl.google-analytics.com", "region1.google-analytics.com", "googlesyndication.com", "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com", "googleadservices.com", "www.googleadservices.com", "adservice.google.com", "googletagservices.com",
    "www.googletagservices.com", "www.googletagmanager.com", "app-measurement.com", "pixel.facebook.com", "an.facebook.com",
    "analytics.tiktok.com", "analytics-sg.tiktok.com", "scorecardresearch.com", "sb.scorecardresearch.com", "b.scorecardresearch.com",
    "ads.yahoo.com", "analytics.yahoo.com", "sp.analytics.yahoo.com", "adnxs.com", "ib.adnxs.com", "secure.adnxs.com", "criteo.net",
    "static.criteo.net", "bidder.criteo.com", "dis.criteo.com", "sslwidget.criteo.com", "cdn.taboola.com", "trc.taboola.com",
    "nr-events.taboola.com", "widgets.outbrain.com", "log.outbrain.com", "amplify.outbrain.com", "quantserve.com", "pixel.quantserve.com",
    "secure.quantserve.com", "static.hotjar.com", "script.hotjar.com", "vars.hotjar.com", "in.hotjar.com", "moatads.com", "z.moatads.com",
    "adsrvr.org", "insight.adsrvr.org", "match.adsrvr.org", "fastlane.rubiconproject.com", "pixel.rubiconproject.com", "ads.pubmatic.com",
    "image6.pubmatic.com", "us-u.openx.net", "ssum-sec.casalemedia.com", "amazon-adsystem.com", "aax.amazon-adsystem.com",
    "c.amazon-adsystem.com", "bat.bing.com", "px.ads.linkedin.com", "snap.licdn.com", "ct.pinterest.com", "analytics.twitter.com",
    "ads-twitter.com", "static.ads-twitter.com", "tr.snapchat.com", "mc.yandex.ru", "an.yandex.ru", "api.segment.io", "cdn.segment.com",
    "api-js.mixpanel.com", "bam.nr-data.net", "c.clarity.ms", "www.clarity.ms", "track.adform.net", "adform.net", "smartadserver.com",
    "contextual.media.net",
];

/// Tracker networks whose every subdomain is a tracker: new subdomains are blocked when seen.
pub const TRACKER_ROOTS: &[&str] = &[
    "doubleclick.net", "google-analytics.com", "googlesyndication.com", "googleadservices.com", "googletagservices.com", "app-measurement.com",
    "scorecardresearch.com", "adnxs.com", "criteo.net", "quantserve.com", "moatads.com", "adsrvr.org", "rubiconproject.com", "pubmatic.com",
    "openx.net", "casalemedia.com", "amazon-adsystem.com", "ads-twitter.com", "adform.net", "smartadserver.com", "clarity.ms", "nr-data.net",
];

/// Addresses added in front of a blocked site, so the mobile and app versions are blocked too.
pub const SITE_PREFIXES: &[&str] = &["www", "m", "mobile", "app", "web"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Threat {
    /// The host name that was looked up.
    pub host: String,
    /// 2: dangerous (known bad), 1: suspicious (looks like phishing).
    pub level: u8,
    /// Plain explanation shown to the user.
    pub reason: String,
}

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

/// A lower-case host name, or None when the text is not one.
pub fn clean_host(text: &str) -> Option<String> {
    let h = text.trim().trim_end_matches('.').to_lowercase();
    let ok = h.len() >= 4
        && h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !l.starts_with('-'));
    ok.then_some(h)
}

/// True when `host` is `domain` or one of its subdomains.
pub fn is_within(host: &str, domain: &str) -> bool {
    host == domain || (host.len() > domain.len() && host.ends_with(domain) && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// The registrable part of a host ("login.paypal.co.uk" -> "paypal.co.uk"), using a simple rule:
/// two labels, or three when the last two are short (co.uk, com.au, ...).
pub fn registrable(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host.to_string();
    }
    let short_suffix = labels[n - 1].len() == 2 && labels[n - 2].len() <= 3 && ["co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go"].contains(&labels[n - 2]);
    let take = if short_suffix { 3 } else { 2 };
    labels[n - take..].join(".")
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

const BRANDS: &[(&str, &[&str])] = &[
    ("paypal", &["paypal.com", "paypalobjects.com", "paypal.me"]),
    ("apple", &["apple.com", "icloud.com", "apple-cloudkit.com", "mzstatic.com", "cdn-apple.com"]),
    ("icloud", &["icloud.com", "apple.com"]),
    ("microsoft", &["microsoft.com", "microsoftonline.com", "live.com", "windows.net", "azure.com", "msftauth.net", "msauth.net", "office.net", "microsoft365.com", "azureedge.net", "msn.com", "bing.com", "sharepoint.com"]),
    ("office365", &["office.com", "office365.com", "microsoft.com"]),
    ("outlook", &["outlook.com", "live.com", "office.com", "office365.com", "microsoft.com"]),
    ("netflix", &["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net", "netflix.net"]),
    ("amazon", &["amazon.com", "amazonaws.com", "media-amazon.com", "ssl-images-amazon.com", "amazon.co.uk", "amazon.de", "amazon.co.jp", "a2z.com", "amazontrust.com", "amazonvideo.com", "primevideo.com"]),
    ("facebook", &["facebook.com", "fbcdn.net", "facebook.net", "fb.com", "fbsbx.com"]),
    ("instagram", &["instagram.com", "cdninstagram.com"]),
    ("whatsapp", &["whatsapp.com", "whatsapp.net"]),
    ("google", &["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com", "gmail.com", "youtube.com", "ggpht.com", "google.co.uk", "googlesyndication.com", "googleadservices.com", "googletagmanager.com", "google-analytics.com"]),
    ("gmail", &["gmail.com", "google.com"]),
    ("binance", &["binance.com", "bnbstatic.com"]),
    ("coinbase", &["coinbase.com", "cbhq.net"]),
    ("metamask", &["metamask.io"]),
    ("steam", &["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamserver.net", "steamgames.com"]),
    ("discord", &["discord.com", "discordapp.com", "discord.gg", "discordapp.net", "discord.media", "discordcdn.com"]),
    ("roblox", &["roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"]),
    ("robux", &["roblox.com"]),
    ("vbucks", &["epicgames.com", "fortnite.com"]),
    ("epicgames", &["epicgames.com", "unrealengine.com", "epicgames.dev"]),
    ("spotify", &["spotify.com", "scdn.co", "spotifycdn.com"]),
    ("dhl", &["dhl.com", "dhl.de"]),
    ("fedex", &["fedex.com"]),
    ("usps", &["usps.com"]),
    ("gcash", &["gcash.com"]),
    ("bdo", &["bdo.com.ph"]),
    ("chase", &["chase.com"]),
    ("wellsfargo", &["wellsfargo.com"]),
];

const LURES: &[&str] = &[
    "login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "account", "update", "support", "wallet", "gift", "free",
    "bonus", "unlock", "auth", "recovery", "recover", "billing", "confirm", "reward", "claim", "airdrop", "suspended", "refund", "payment",
];

const RISKY_TLDS: &[&str] = &["zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "cam", "rest", "work", "icu", "cyou", "buzz", "sbs"];

/// True when `word` appears in `text` with a separator (start, end, '.', '-') on both sides.
fn has_word(text: &str, word: &str) -> bool {
    let b = text.as_bytes();
    let mut from = 0;
    while let Some(i) = text[from..].find(word) {
        let s = from + i;
        let e = s + word.len();
        let left = s == 0 || matches!(b[s - 1], b'.' | b'-');
        let right = e == b.len() || matches!(b[e], b'.' | b'-');
        if left && right {
            return true;
        }
        from = s + 1;
    }
    false
}

/// What a word might be pretending to be: digits that look like letters, "rn" for "m", "vv" for "w".
fn respelled(word: &str) -> Vec<String> {
    let base = word.replace("rn", "m").replace("vv", "w");
    ['l', 'i']
        .iter()
        .map(|one| base.chars().map(|c| match c { '0' => 'o', '1' => *one, '3' => 'e', '5' => 's', c => c }).collect())
        .collect()
}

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
    let reg = registrable(&host);
    let tld = host.rsplit('.').next().unwrap_or("");
    let lure = LURES.iter().copied().find(|w| host.contains(w));

    // 2. A brand name spelled with look-alike characters: paypa1.com, g00gle.com, arnazon.com.
    for (brand, own) in BRANDS {
        if brand.len() < 5 || own.iter().any(|o| is_within(&host, o)) {
            continue;
        }
        let reg_name = reg.split('.').next().unwrap_or("");
        let copy = reg_name.split('-').find(|word| word != brand && respelled(word).iter().any(|r| r == brand));
        if let Some(word) = copy {
            return Some(Threat {
                host: host.clone(),
                // Digits in place of letters are no accident; "rn" can be part of a real name.
                level: if word.chars().any(|c| c.is_ascii_digit()) { 2 } else { 1 },
                reason: format!("{reg} is spelled to look like \"{brand}\", but it is a different address. Fake sign-in pages use this trick."),
            });
        }
    }

    // 3. A brand name on a domain the brand does not own.
    for (brand, own) in BRANDS {
        let reg_name = reg.split('.').next().unwrap_or("");
        if !has_word(&host, brand) && !(reg_name.starts_with(brand) && brand.len() >= 5) {
            continue;
        }
        if own.iter().any(|o| is_within(&host, o)) {
            return None; // the real site
        }
        if reg_name == *brand && !RISKY_TLDS.contains(&tld) {
            return None; // the brand's own country site, such as google.com.ph or amazon.co.jp
        }
        let in_subdomain = has_word(host.strip_suffix(&reg).unwrap_or(""), brand);
        if in_subdomain {
            return Some(Threat {
                host: host.clone(),
                level: 2,
                reason: format!("The address starts with \"{brand}\" but the site is really {reg}. Phishing pages use this trick to look like {brand}."),
            });
        }
        if let Some(w) = lure {
            return Some(Threat {
                host: host.clone(),
                level: 2,
                reason: format!("{reg} uses the name \"{brand}\" with \"{w}\" but does not belong to {brand}. This is how fake sign-in and gift pages look."),
            });
        }
        if has_word(&host, brand) && (reg != format!("{brand}.{tld}") || RISKY_TLDS.contains(&tld)) {
            return Some(Threat { host: host.clone(), level: 1, reason: format!("{reg} uses the name \"{brand}\" but is not an official {brand} site.") });
        }
    }

    // 4. International look-alike letters.
    if host.split('.').any(|l| l.starts_with("xn--")) {
        return Some(Threat {
            host: host.clone(),
            level: 1,
            reason: "The address uses international look-alike letters (punycode). Scam sites use them to copy well-known names letter by letter.".into(),
        });
    }

    // 5. Cheap, abused top-level domain combined with a lure word.
    if let Some(w) = lure {
        if RISKY_TLDS.contains(&tld) {
            return Some(Threat {
                host: host.clone(),
                level: 1,
                reason: format!("A \".{tld}\" address containing \"{w}\". That ending is cheap and often used for short-lived scam and phishing sites."),
            });
        }
    }
    None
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
