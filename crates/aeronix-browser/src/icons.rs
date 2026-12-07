//! Icons for the websites the user adds to the sidebar. A page that is open gives its icon straight
//! from the engine; otherwise it is fetched from the site itself, never through an icon service.
//! Each is kept on this PC, so a site is only asked once.

use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use tao::event_loop::EventLoopProxy;
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::{take_pwstr, FaviconChangedEventHandler, GetFaviconCompletedHandler};
use windows::core::{Interface, PWSTR};
use windows::Win32::System::Com::IStream;
use wry::{WebView, WebViewExtWindows};

use crate::{shields, store, App, Ev};

const MAX_BYTES: usize = 300 * 1024;
/// How much of a page is searched for its icon, and how many of the icons it names are tried.
const MAX_PAGE: usize = 600 * 1024;
const MAX_TRIES: usize = 5;

fn folder() -> PathBuf {
    store::browser_dir().join("icons")
}

/// The file name for a site's icon (FNV-1a of its address, the same in every version).
pub fn key(url: &str) -> String {
    let hash = url.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3));
    format!("{hash:016x}")
}

/// The picture type, judged by the bytes rather than by what the server calls them.
pub fn kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0, 0, 1, 0]) {
        Some("image/x-icon")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF8") {
        Some("image/gif")
    } else if bytes.len() > 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        let start = String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).trim_start_matches('\u{feff}').trim_start().to_ascii_lowercase();
        (start.starts_with("<svg") || ((start.starts_with("<?xml") || start.starts_with("<!--")) && start.contains("<svg"))).then_some("image/svg+xml")
    }
}

fn usable(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.len() <= MAX_BYTES && kind(bytes).is_some()
}

pub fn save(url: &str, bytes: &[u8]) -> bool {
    usable(bytes) && std::fs::create_dir_all(folder()).is_ok() && std::fs::write(folder().join(key(url)), bytes).is_ok()
}

pub fn remove(url: &str) {
    let _ = std::fs::remove_file(folder().join(key(url)));
}

/// Where the sidebar page finds a site's icon, or "" when there is none. The number changes with
/// the file, so a new icon is not hidden by an old one.
pub fn address(url: &str) -> String {
    let Ok(meta) = std::fs::metadata(folder().join(key(url))) else { return String::new() };
    let changed = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis());
    format!("/site-icon/{}?v={changed}", key(url))
}

/// A saved icon by its file name, for the sidebar page.
pub fn read(name: &str) -> Option<(&'static str, Vec<u8>)> {
    if name.len() != 16 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = std::fs::read(folder().join(name)).ok()?;
    Some((kind(&bytes)?, bytes))
}

/// The value of one attribute inside a tag.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = lower[from..].find(name).map(|i| i + from) {
        from = at + name.len();
        // A whole word: not "data-href" when looking for "href".
        if !lower[..at].ends_with(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '/') {
            continue;
        }
        let Some(rest) = tag[from..].trim_start().strip_prefix('=') else { continue };
        let rest = rest.trim_start();
        let value = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => rest[1..].split(q).next(),
            _ => rest.split(|c: char| c.is_whitespace() || c == '>').next(),
        };
        return value.map(|v| v.replace("&amp;", "&").trim().to_string());
    }
    None
}

/// The icons a page names, best first, then the usual place. Only secure addresses.
pub fn candidates(page: &str, html: &str) -> Vec<String> {
    let Ok(base) = url::Url::parse(page) else { return Vec::new() };
    let lower = html.to_ascii_lowercase();
    let mut found: Vec<(u8, String)> = Vec::new();
    for (at, _) in lower.match_indices("<link") {
        let tag = &html[at..];
        let tag = &tag[..tag.find('>').unwrap_or(tag.len())];
        let rel = attribute(tag, "rel").unwrap_or_default().to_ascii_lowercase();
        let words: Vec<&str> = rel.split_whitespace().collect();
        let touch = words.iter().any(|w| w.starts_with("apple-touch-icon"));
        if !touch && !words.contains(&"icon") {
            continue;
        }
        let Some(link) = attribute(tag, "href").filter(|h| !h.is_empty()).and_then(|h| base.join(&h).ok()) else { continue };
        let size = attribute(tag, "sizes").and_then(|s| s.split(['x', 'X']).next().and_then(|n| n.parse::<u32>().ok()));
        // Sharp at the sidebar's size and small to keep comes first.
        let rank = match size {
            _ if touch => 3,
            Some(32..=192) => 0,
            None => 1,
            _ => 2,
        };
        if link.scheme() == "https" {
            found.push((rank, link.to_string()));
        }
    }
    found.sort_by_key(|(rank, _)| *rank);
    let mut list: Vec<String> = found.into_iter().map(|(_, u)| u).collect();
    list.truncate(MAX_TRIES - 1);
    if let Ok(usual) = base.join("/favicon.ico") {
        list.push(usual.to_string());
    }
    list.dedup();
    list
}

/// Asks the site: its front page names the icon. Slow, so never on the window's own thread.
fn fetch(url: &str) -> Option<Vec<u8>> {
    let page = aeronix_core::updater::download(url).unwrap_or_default();
    let html = String::from_utf8_lossy(&page[..page.len().min(MAX_PAGE)]);
    candidates(url, &html).iter().find_map(|u| aeronix_core::updater::download(u).ok().filter(|b| usable(b)))
}

/// The icon of the page a view shows. The file the page names is sharper than the engine's small
/// copy, which is only used when that file cannot be had and nothing better is saved.
fn from_engine(core: &ICoreWebView2, site: String, proxy: EventLoopProxy<Ev>) {
    let Ok(core) = core.cast::<ICoreWebView2_15>() else { return };
    let named = {
        let mut uri = PWSTR::null();
        unsafe { if core.FaviconUri(&mut uri).is_ok() { take_pwstr(uri) } else { String::new() } }
    };
    let done = GetFaviconCompletedHandler::create(Box::new(move |result, stream: Option<IStream>| {
        let (Ok(()), Some(stream)) = (result, stream) else { return Ok(()) };
        let (mut bytes, mut part) = (Vec::new(), [0u8; 16 * 1024]);
        loop {
            let mut n = 0u32;
            let read = unsafe { stream.Read(part.as_mut_ptr().cast(), part.len() as u32, Some(&mut n)) };
            if read.is_err() || n == 0 || bytes.len() > MAX_BYTES {
                break;
            }
            bytes.extend_from_slice(&part[..n as usize]);
        }
        let (site, proxy, named) = (site.clone(), proxy.clone(), named.clone());
        std::thread::spawn(move || {
            let original = named.starts_with("https://").then(|| aeronix_core::updater::download(&named).ok()).flatten().filter(|b| usable(b));
            if let Some(best) = original.or_else(|| Some(bytes).filter(|b| usable(b) && address(&site).is_empty())) {
                let _ = proxy.send_event(Ev::SiteIcon(site, best));
            }
        });
        Ok(())
    }));
    unsafe {
        let _ = core.GetFavicon(COREWEBVIEW2_FAVICON_IMAGE_FORMAT_PNG, &done);
    }
}

/// True when both addresses are on the same host: a sign-in page elsewhere must not lend its icon.
fn same_host(a: &str, b: &str) -> bool {
    let host = |u: &str| shields::host_of(u).trim_start_matches("www.").to_string();
    !host(a).is_empty() && host(a) == host(b)
}

/// True when the engine has found an icon for the page a view shows.
fn has_icon(view: &WebView) -> bool {
    let Ok(core) = view.webview().cast::<ICoreWebView2_15>() else { return false };
    let mut uri = PWSTR::null();
    unsafe { core.FaviconUri(&mut uri).is_ok() && !take_pwstr(uri).is_empty() }
}

impl App {
    /// Gets the icon for a site just added to the sidebar: from the tab in front when that is the
    /// page, which asks the site nothing more, otherwise by fetching it.
    pub(crate) fn icon_for_new_site(&mut self, site: &str) {
        self.icons_asked.remove(site);
        match self.active_tab().filter(|t| same_host(&t.url, site) && has_icon(&t.view)) {
            Some(t) => from_engine(&t.view.webview(), site.to_string(), self.proxy.clone()),
            None => self.grab_icon(site),
        }
    }

    pub(crate) fn forget_icon(&mut self, site: &str) {
        self.icons_asked.remove(site);
        remove(site);
    }

    /// Keeps a site's icon up to date while its app runs in the sidebar.
    pub(crate) fn watch_app_icon(&self, view: &WebView, site: &str) {
        let Ok(core) = view.webview().cast::<ICoreWebView2_15>() else { return };
        let (site, proxy) = (site.to_string(), self.proxy.clone());
        let changed = FaviconChangedEventHandler::create(Box::new(move |sender: Option<ICoreWebView2>, _| {
            let Some(sender) = sender else { return Ok(()) };
            let mut uri = PWSTR::null();
            unsafe { sender.Source(&mut uri)? };
            if same_host(&take_pwstr(uri), &site) {
                from_engine(&sender, site.clone(), proxy.clone());
            }
            Ok(())
        }));
        let mut token = 0i64;
        unsafe {
            let _ = core.add_FaviconChanged(&changed, &mut token);
        }
    }

    /// Fetches the icon of a site that has none yet, once each time the browser runs.
    pub(crate) fn grab_icon(&mut self, url: &str) {
        if !address(url).is_empty() || !self.icons_asked.insert(url.to_string()) || crate::flagged(url, &self.nav) {
            return;
        }
        let (url, proxy) = (url.to_string(), self.proxy.clone());
        std::thread::spawn(move || {
            if let Some(bytes) = fetch(&url) {
                let _ = proxy.send_event(Ev::SiteIcon(url, bytes));
            }
        });
    }

    pub(crate) fn grab_missing_icons(&mut self) {
        let sites: Vec<String> = self.settings.side_sites.iter().map(|s| s.url.clone()).collect();
        for url in sites {
            self.grab_icon(&url);
        }
    }

    pub(crate) fn icon_arrived(&mut self, url: &str, bytes: &[u8]) {
        // The site may have been removed while its icon was on the way.
        if self.settings.side_sites.iter().any(|s| s.url == url) && save(url, bytes) {
            self.push_side();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pages_icons_are_found_best_first() {
        let html = r#"<head><LINK REL="apple-touch-icon" href="/touch.png">
            <link href='icons/a.png?x=1&amp;y=2' sizes='64x64' rel='shortcut icon'>
            <link rel=icon href=https://cdn.test/b.ico>
            <link rel="icon" href="http://insecure.test/c.png">
            <link rel="stylesheet" href="/style.css"><link data-href="/no.png" rel="icon">"#;
        assert_eq!(candidates("https://site.test/app/", html), [
            "https://site.test/app/icons/a.png?x=1&y=2",
            "https://cdn.test/b.ico",
            "https://site.test/touch.png",
            "https://site.test/favicon.ico",
        ]);
        assert_eq!(candidates("https://site.test/app/", ""), ["https://site.test/favicon.ico"]);
    }

    #[test]
    fn only_pictures_are_kept() {
        assert_eq!(kind(b"\x89PNG\r\n\x1a\nxx"), Some("image/png"));
        assert_eq!(kind(&[0, 0, 1, 0, 1]), Some("image/x-icon"));
        assert_eq!(kind(b"  <svg xmlns='x'/>"), Some("image/svg+xml"));
        assert_eq!(kind(b"<!DOCTYPE html><svg>"), None);
        assert_eq!(kind(b""), None);
        assert!(!usable(&[0u8; 10]));
        assert!(read("../browser.json").is_none());
    }

    #[test]
    fn a_sign_in_page_does_not_lend_its_icon() {
        assert!(same_host("https://www.site.test/chat", "https://site.test"));
        assert!(!same_host("https://accounts.other.test/login", "https://mail.site.test"));
        assert_eq!(key("https://a.test"), key("https://a.test"));
        assert_ne!(key("https://a.test"), key("https://a.test/b"));
    }
}
