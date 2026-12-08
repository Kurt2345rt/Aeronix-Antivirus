//! Four privacy switches: skip the tracking stop inside many links, open the publisher's own page
//! instead of Google's AMP copy, tell sites only your main language, and ask Windows Recall not
//! to keep pictures of the browser.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;

use url::Url;
use windows::core::PWSTR;
use windows::Win32::Globalization::{GetUserPreferredUILanguages, MUI_LANGUAGE_NAME};

use crate::store::Settings;

/// Read by the page filters, which run away from the window.
#[derive(Default)]
pub struct Switches {
    pub redirects: AtomicBool,
    pub amp: AtomicBool,
    pub language: AtomicBool,
}

impl Switches {
    pub fn set(&self, s: &Settings) {
        self.redirects.store(s.b("skip_redirects"), Ordering::Relaxed);
        self.amp.store(s.b("amp_redirect"), Ordering::Relaxed);
        self.language.store(s.b("language_privacy"), Ordering::Relaxed);
    }

    /// Where a link really leads, when it takes a detour that a switch removes.
    pub fn straight(&self, address: &str) -> Option<String> {
        let (redirects, amp) = (self.redirects.load(Ordering::Relaxed), self.amp.load(Ordering::Relaxed));
        let mut found: Option<String> = None;
        // One detour can hide inside another. Each step gives a shorter address.
        for _ in 0..3 {
            let here = found.as_deref().unwrap_or(address);
            let next = redirects.then(|| unwrapped(here)).flatten().or_else(|| amp.then(|| without_amp(here)).flatten());
            match next.filter(|n| n.len() < here.len()) {
                Some(n) => found = Some(n),
                None => break,
            }
        }
        found
    }
}

fn is_google(host: &str) -> bool {
    let host = host.strip_prefix("www.").unwrap_or(host);
    // google.com, google.de, google.co.uk, google.com.ph
    host.strip_prefix("google.").is_some_and(|end| end.len() <= 6 && end.split('.').all(|p| (2..=3).contains(&p.len())))
}

/// Where a link really leads, whatever the switches say: for saving it.
pub fn real(address: &str) -> String {
    let mut here = address.to_string();
    for _ in 0..3 {
        match unwrapped(&here).filter(|next| next.len() < here.len()) {
            Some(next) => here = next,
            None => break,
        }
    }
    here
}

fn web(address: &str) -> Option<String> {
    let u = Url::parse(address).ok()?;
    (matches!(u.scheme(), "http" | "https") && u.host_str().is_some() && !crate::pages::is_internal(u.as_str())).then(|| u.to_string())
}

/// The address inside a "you are leaving" link, which is there to record the click.
fn unwrapped(address: &str) -> Option<String> {
    let u = Url::parse(address).ok().filter(|u| matches!(u.scheme(), "http" | "https"))?;
    let (host, path) = (u.host_str()?, u.path());
    let keys: &[&str] = match (host, path) {
        (h, "/url") if is_google(h) => &["q", "url"],
        ("l.facebook.com" | "lm.facebook.com" | "l.messenger.com", "/l.php") => &["u"],
        ("l.instagram.com", "/") => &["u"],
        ("youtube.com" | "www.youtube.com" | "m.youtube.com", "/redirect") => &["q"],
        ("out.reddit.com", _) => &["url"],
        ("steamcommunity.com", "/linkfilter" | "/linkfilter/") => &["url", "u"],
        ("duckduckgo.com", "/l/") => &["uddg"],
        ("vk.com", "/away.php") => &["to"],
        ("t.umblr.com", "/redirect") => &["z"],
        ("slack-redir.net", "/link") => &["url"],
        ("href.li", "/") => return web(u.query()?),
        _ => return None,
    };
    keys.iter().find_map(|key| u.query_pairs().find(|(k, _)| k == key).and_then(|(_, v)| web(&v)))
}

/// The publisher's own address for a page Google serves from its AMP cache.
fn without_amp(address: &str) -> Option<String> {
    let u = Url::parse(address).ok()?;
    let (host, path) = (u.host_str()?, u.path());
    let (secure, rest) = if is_google(host) {
        match path.strip_prefix("/amp/s/") {
            Some(rest) => (true, rest),
            None => (false, path.strip_prefix("/amp/")?),
        }
    } else if host.ends_with(".cdn.ampproject.org") {
        let after = path.strip_prefix("/c/").or_else(|| path.strip_prefix("/v/"))?;
        match after.strip_prefix("s/") {
            Some(rest) => (true, rest),
            None => (false, after),
        }
    } else {
        return None;
    };
    // What follows has to start with a host name.
    rest.split('/').next().filter(|h| h.contains('.'))?;
    let mut to = Url::parse(&format!("{}://{rest}", if secure { "https" } else { "http" })).ok()?;
    let kept: Vec<(String, String)> = u.query_pairs().filter(|(k, _)| !k.starts_with("amp") && k != "usqp" && k != "aoh").map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    if !kept.is_empty() {
        to.query_pairs_mut().extend_pairs(kept);
    }
    web(to.as_str())
}

/// Added to new pages when the AMP switch is on: an AMP page opens the publisher's own page.
pub const AMP_SCRIPT: &str = r#"
(() => {
  if (window !== window.top) return;
  const go = () => {
    const html = document.documentElement;
    if (!html || !(html.hasAttribute('amp') || html.hasAttribute('\u26a1'))) return;
    const link = document.querySelector('link[rel=canonical]');
    const bare = (u) => u.split('#')[0].replace(/\/+$/, '');
    if (!link || !/^https?:/.test(link.href) || bare(link.href) === bare(location.href)) return;
    // Once for each page, so a site that sends you back is left alone.
    try { const key = '__axAmp:' + link.href; if (sessionStorage.getItem(key)) return; sessionStorage.setItem(key, '1'); } catch (e) {}
    location.replace(link.href);
  };
  if (document.readyState === 'loading') addEventListener('DOMContentLoaded', go, { once: true });
  else go();
})();
"#;

/// Added to new pages when the language switch is on: scripts see only the main language.
pub const LANGUAGE_SCRIPT: &str = r#"
(() => {
  const main = navigator.language;
  if (!main) return;
  const list = Object.freeze(main.includes('-') ? [main, main.split('-')[0]] : [main]);
  try { Object.defineProperty(Navigator.prototype, 'languages', { get: () => list, configurable: true, enumerable: true }); } catch (e) {}
})();
"#;

/// What a browser with only this language would send.
fn accept_language(main: &str) -> String {
    match main.split_once('-') {
        Some((short, _)) => format!("{main},{short};q=0.9"),
        None => main.to_string(),
    }
}

/// The Accept-Language header for the language Windows is shown in.
pub static ACCEPT_LANGUAGE: LazyLock<String> = LazyLock::new(|| {
    let mut names = [0u16; 256];
    let (mut count, mut length) = (0u32, names.len() as u32);
    let found = unsafe { GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, Some(PWSTR(names.as_mut_ptr())), &mut length).is_ok() };
    let first = String::from_utf16_lossy(&names[..names.iter().position(|c| *c == 0).unwrap_or(0)]);
    let usable = found && !first.is_empty() && first.len() <= 20 && first.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    accept_language(if usable { &first } else { "en-US" })
});

// Not in the `windows` crate.
windows_core::link!("msctf.dll" "system" fn SetInputScope(window: *mut core::ffi::c_void, scope: i32) -> windows_core::HRESULT);

/// Windows Recall leaves a window marked private (IS_PRIVATE) out of its pictures. Windows only
/// listens to programs registered as a web browser, which the installer does.
pub fn block_recall(window: isize, on: bool) {
    const IS_DEFAULT: i32 = 0;
    const IS_PRIVATE: i32 = 61;
    unsafe {
        let _ = SetInputScope(window as *mut _, if on { IS_PRIVATE } else { IS_DEFAULT });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> Switches {
        let s = Switches::default();
        s.set(&Settings::default());
        s
    }

    #[test]
    fn tracking_stops_are_skipped() {
        let s = on();
        for (link, real) in [
            ("https://www.google.com/url?sa=t&url=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1", "https://example.com/a?b=1"),
            ("https://google.com.ph/url?q=https://example.com/", "https://example.com/"),
            ("https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com%2F&h=AT0", "https://example.com/"),
            ("https://www.youtube.com/redirect?event=video_description&q=https%3A%2F%2Fexample.com", "https://example.com/"),
            ("https://out.reddit.com/t3_x?url=https%3A%2F%2Fexample.com%2F&token=abc", "https://example.com/"),
            ("https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2F&rut=1", "https://example.com/"),
            ("https://href.li/?https://example.com/x", "https://example.com/x"),
            // One inside another.
            ("https://l.facebook.com/l.php?u=https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%253A%252F%252Fexample.com%252F", "https://example.com/"),
        ] {
            assert_eq!(s.straight(link).as_deref(), Some(real), "{link}");
        }
    }

    #[test]
    fn ordinary_links_are_left_alone() {
        let s = on();
        for link in [
            "https://www.google.com/search?q=https%3A%2F%2Fexample.com",
            "https://google.evil.test/url?q=https://example.com/",
            "https://example.com/url?q=https://other.test/",
            "https://l.facebook.com/l.php?u=javascript:alert(1)",
            "https://www.google.com/url?q=file:///c:/windows",
            "https://www.google.com/url?q=https://aeronix.settings/",
            "https://example.com/amp/s/other.test/page",
        ] {
            assert_eq!(s.straight(link), None, "{link}");
        }
        let off = Switches::default();
        assert_eq!(off.straight("https://href.li/?https://example.com/"), None);
    }

    #[test]
    fn amp_copies_open_the_real_page() {
        let s = on();
        assert_eq!(s.straight("https://www.google.com/amp/s/news.example.com/story/amp?usqp=mq331").as_deref(), Some("https://news.example.com/story/amp"));
        assert_eq!(s.straight("https://news-example-com.cdn.ampproject.org/c/s/news.example.com/story?amp_js_v=0.1&id=7").as_deref(), Some("https://news.example.com/story?id=7"));
        assert_eq!(s.straight("https://www.google.com/amp/s/"), None);
    }

    #[test]
    fn only_the_main_language_is_sent() {
        assert_eq!(accept_language("en-US"), "en-US,en;q=0.9");
        assert_eq!(accept_language("ja"), "ja");
        assert!(!ACCEPT_LANGUAGE.is_empty() && ACCEPT_LANGUAGE.matches(',').count() <= 1);
    }
}
