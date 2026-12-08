//! The big block lists: EasyList (ads) and EasyPrivacy (trackers), matched with Brave's ad-block
//! engine. The lists are downloaded from easylist.to, kept in the browser's folder and refreshed
//! daily. Until they arrive, Shields still works from its small built-in list.
//!
//! The engine does not act on the lists' `$popup` rules, so those are read here.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::Engine;
use aeronix_core::{fileio, log, updater};

use crate::store;

const LISTS: [(&str, &str); 2] = [
    ("easylist.txt", "https://easylist.to/easylist/easylist.txt"),
    ("easyprivacy.txt", "https://easylist.to/easylist/easyprivacy.txt"),
];
const MAX_AGE: Duration = Duration::from_secs(24 * 3600);

struct Loaded {
    engine: Engine,
    /// Hosts the lists name as pop-up advertising.
    popup_hosts: HashSet<String>,
    rules: usize,
}

static LOADED: LazyLock<RwLock<Option<Loaded>>> = LazyLock::new(Default::default);
/// When the files behind `LOADED` were written, so a window notices another window's update.
static STAMP: Mutex<Option<SystemTime>> = Mutex::new(None);

fn dir() -> PathBuf {
    store::browser_dir().join("lists")
}

/// A downloaded list is only used if it looks like one, so a captive portal's page cannot replace it.
fn looks_like_list(text: &str) -> bool {
    text.len() > 100_000 && text.starts_with("[Adblock")
}

/// The host of a `||host^$popup` rule. Rules limited to some sites or paths are left out.
fn popup_host(line: &str) -> Option<&str> {
    let (host, options) = line.strip_prefix("||")?.split_once("^$")?;
    let mut popup = false;
    for option in options.split(',') {
        match option {
            "popup" => popup = true,
            "third-party" | "3p" | "document" => {}
            _ => return None,
        }
    }
    let plain = host.contains('.') && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    (popup && plain).then_some(host)
}

fn build(texts: Vec<String>) -> Loaded {
    let mut set = FilterSet::new(false);
    let mut popup_hosts = HashSet::new();
    let mut rules = 0;
    for text in texts {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
                continue;
            }
            rules += 1;
            if let Some(h) = popup_host(line) {
                popup_hosts.insert(h.to_ascii_lowercase());
            }
        }
        set.add_filter_list(text, ParseOptions::default());
    }
    Loaded { engine: Engine::new_with_filter_set(set), popup_hosts, rules }
}

/// Loads the saved lists if they changed since the last time. Takes a second or two, so it is
/// never called from the window's thread.
pub fn load() {
    let dir = dir();
    let paths: Vec<PathBuf> = LISTS.iter().map(|(name, _)| dir.join(name)).collect();
    let stamp = paths.iter().filter_map(|p| modified(p)).max();
    let mut last = STAMP.lock().unwrap();
    if stamp.is_none() || *last == stamp {
        return;
    }
    let texts: Vec<String> = paths.iter().filter_map(|p| std::fs::read_to_string(p).ok()).filter(|t| looks_like_list(t)).collect();
    if texts.is_empty() {
        return;
    }
    let loaded = build(texts);
    log::write(format!("Aeronix Browser: {} ad-block rules loaded", loaded.rules));
    *LOADED.write().unwrap() = Some(loaded);
    *last = stamp;
}

fn modified(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Downloads any list that is missing or more than a day old.
pub fn refresh_if_stale() {
    let dir = dir();
    for (name, url) in LISTS {
        let path = dir.join(name);
        if modified(&path).and_then(|t| t.elapsed().ok()).is_some_and(|age| age < MAX_AGE) {
            continue;
        }
        let saved = updater::download(url).and_then(|bytes| {
            if !std::str::from_utf8(&bytes).is_ok_and(looks_like_list) {
                return Err("The answer was not a block list.".to_string());
            }
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            fileio::write_atomic(&path, &bytes).map_err(|e| e.to_string())
        });
        if let Err(e) = saved {
            log::write(format!("Aeronix Browser: could not update {name}: {e}"));
        }
    }
}

/// How many rules are loaded (0 until the lists are there).
pub fn rule_count() -> usize {
    LOADED.read().unwrap().as_ref().map(|l| l.rules).unwrap_or(0)
}

/// Do the lists block this request? `kind` is "script", "image", "sub_frame" and so on.
pub fn blocks(url: &str, page: &str, kind: &str) -> bool {
    let loaded = LOADED.read().unwrap();
    let Some(loaded) = loaded.as_ref() else { return false };
    let Ok(request) = Request::new(url, page, kind, "get") else { return false };
    loaded.engine.check_network_request(&request).should_block()
}

/// Is this host listed as pop-up advertising?
pub fn is_popup_host(host: &str) -> bool {
    let loaded = LOADED.read().unwrap();
    let Some(loaded) = loaded.as_ref() else { return false };
    let mut d = host;
    loop {
        if loaded.popup_hosts.contains(d) {
            return true;
        }
        match d.split_once('.') {
            Some((_, rest)) if rest.contains('.') => d = rest,
            _ => return false,
        }
    }
}

/// What to hide on a page: the CSS selectors for it, and what the generic rules must skip there.
/// The last value is false when the lists say to leave generic hiding off for this site.
pub fn hidden_on(page: &str) -> (Vec<String>, HashSet<String>, bool) {
    let loaded = LOADED.read().unwrap();
    let Some(loaded) = loaded.as_ref() else { return Default::default() };
    let r = loaded.engine.url_cosmetic_resources(page);
    (r.hide_selectors.into_iter().collect(), r.exceptions, !r.generichide)
}

/// The generic rules that apply to these class names and ids.
pub fn hidden_for(classes: &[&str], ids: &[&str], exceptions: &HashSet<String>) -> Vec<String> {
    let loaded = LOADED.read().unwrap();
    let Some(loaded) = loaded.as_ref() else { return Vec::new() };
    loaded.engine.hidden_class_id_selectors(classes, ids, exceptions)
}

/// One CSS rule per selector, so a selector the browser cannot read only loses itself.
pub fn css(selectors: &[String]) -> String {
    selectors.iter().filter(|s| !s.contains(['{', '}'])).map(|s| format!("{s}{{display:none!important}}\n")).collect()
}

#[cfg(test)]
pub fn load_for_test(list: &str) {
    *LOADED.write().unwrap() = Some(build(vec![list.to_string()]));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popup_rules_are_read() {
        assert_eq!(popup_host("||popunder.test^$popup"), Some("popunder.test"));
        assert_eq!(popup_host("||ads.test^$popup,third-party"), Some("ads.test"));
        assert_eq!(popup_host("||ads.test^$popup,domain=one.test"), None);
        assert_eq!(popup_host("||ads.test^$script"), None);
        assert_eq!(popup_host("||ads.test/path^$popup"), None);
        assert_eq!(popup_host("@@||ads.test^$popup"), None);
    }

    // One test for everything that needs loaded lists, because they are shared.
    #[test]
    fn the_lists_block_and_hide() {
        load_for_test("[Adblock Plus 2.0]\n! comment\n||tracker.test^\n/banner-ad/*\n@@||tracker.test/allowed.js\n||popunder.test^$popup\n##.ad-box\n##.promo\nnews.test###sponsor\nshop.test#@#.promo\n");
        assert_eq!(rule_count(), 8);
        assert!(blocks("https://tracker.test/t.js", "https://news.test/", "script"));
        assert!(!blocks("https://tracker.test/allowed.js", "https://news.test/", "script"));
        assert!(blocks("https://cdn.news.test/banner-ad/1.png", "https://news.test/", "image"));
        assert!(!blocks("https://cdn.news.test/photo.png", "https://news.test/", "image"));
        assert!(is_popup_host("go.popunder.test"));
        assert!(!is_popup_host("news.test"));

        let (selectors, exceptions, generic) = hidden_on("https://news.test/a");
        assert!(selectors.contains(&"#sponsor".to_string()) && generic);
        assert_eq!(hidden_for(&["ad-box", "story"], &[], &exceptions), vec![".ad-box".to_string()]);
        let (_, shop, _) = hidden_on("https://shop.test/");
        assert!(hidden_for(&["promo"], &[], &shop).is_empty());
        assert_eq!(css(&[".a".into(), "x{}".into()]), ".a{display:none!important}\n");
    }
}
