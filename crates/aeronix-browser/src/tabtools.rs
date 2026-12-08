//! The Aeronix part of the tab menu: a safety check, Shields for one site, a link without
//! tracking tags, and forgetting a site.

use std::sync::atomic::Ordering;

use aeronix_core::web;
use serde_json::{json, Value};
use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2CookieList, ICoreWebView2_2};
use webview2_com::{take_pwstr, CallDevToolsProtocolMethodCompletedHandler, GetCookiesCompletedHandler};
use windows::core::{Interface, HSTRING, PWSTR};
use wry::WebViewExtWindows;

use crate::{history, item, item_x, pages, sep, shields, store, App, Tab, NEWTAB, NEWTAB_PRIVATE};

/// Parts of an address that only tell the other site where you clicked.
const TRACKING: &[&str] = &[
    "fbclid", "gclid", "gclsrc", "dclid", "gbraid", "wbraid", "msclkid", "yclid", "twclid", "ttclid", "li_fat_id", "igshid", "mc_cid", "mc_eid", "mkt_tok", "_ga", "_gl",
    "_hsenc", "_hsmi", "vero_id", "oly_anon_id", "oly_enc_id", "ref_src", "ref_url",
];

/// The same address without tracking tags. Everything else is left exactly as it was.
pub fn clean_link(url: &str) -> String {
    let (rest, fragment) = match url.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (url, None),
    };
    let Some((base, query)) = rest.split_once('?') else { return url.to_string() };
    let host = shields::host_of(url);
    let youtube = host == "youtu.be" || web::is_within(&host, "youtube.com");
    let kept: Vec<&str> = query
        .split('&')
        .filter(|part| {
            let key = part.split('=').next().unwrap_or("").to_ascii_lowercase();
            !(part.is_empty() || key.starts_with("utm_") || TRACKING.contains(&key.as_str()) || (youtube && key == "si"))
        })
        .collect();
    let mut out = base.to_string();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// "www.example.com" and "example.com" are one site.
pub fn site_of(host: &str) -> &str {
    host.strip_prefix("www.").unwrap_or(host)
}

/// Whether a cookie is the site's: its own, one of its sub-domains', or a shared one that is sent
/// to it from a parent domain.
fn cookie_belongs(domain: &str, host: &str) -> bool {
    let bare = domain.trim_start_matches('.');
    web::is_within(bare, site_of(host)) || (domain.starts_with('.') && web::is_within(host, bare))
}

fn status(tone: &str, text: impl Into<String>) -> Value {
    json!({"line": text.into(), "tone": tone})
}

impl App {
    fn safety_report(&self, t: &Tab, host: &str) -> Vec<Value> {
        let mut out = vec![json!({"note": host})];
        out.push(if t.url.starts_with("https://") {
            status("good", "Encrypted connection (HTTPS)")
        } else {
            status("bad", "Not encrypted (HTTP). Others on your network can read it.")
        });
        out.push(if !self.settings.b("site_watch") {
            status("warn", "Site Watch is turned off")
        } else if self.nav.blocked.iter().any(|b| web::is_within(host, b)) {
            status("bad", "You blocked this site in Aeronix Antivirus")
        } else {
            match web::classify(host) {
                Some(threat) => status(if threat.level >= 2 { "bad" } else { "warn" }, threat.reason),
                None => status("good", "Not on the dangerous-site list"),
            }
        });
        out.push(if !self.settings.b("block_ads") {
            status("warn", "Shields are turned off")
        } else if !self.shields_up(host) {
            status("warn", "Shields are off for this site")
        } else {
            status("good", format!("Ads and trackers blocked on this page: {}", t.stats.blocked.load(Ordering::Relaxed)))
        });
        if self.shared.guard.guards(&crate::guard::site(&t.url)) {
            out.push(status("warn", "Redirects off this site are being blocked"));
        }
        out.push(json!({"note": "A site with no warnings can still be unsafe."}));
        out.push(sep());
        out.push(item("tab-shieldsview", &t.id.to_string(), "Open Shields panel", ""));
        out
    }

    /// The "Aeronix" section of a tab's menu. Greyed out on pages that are not websites.
    pub(crate) fn aeronix_items(&self, t: &Tab) -> Vec<Value> {
        let page = store::is_web_url(&t.url) && !pages::is_internal(&t.url);
        let host = shields::host_of(&t.url);
        let id = t.id.to_string();
        let shields_label = if !self.settings.b("block_ads") {
            "Shields are off in Settings"
        } else if page && !self.shields_up(&host) {
            "Turn Shields on for this site"
        } else {
            "Turn Shields off for this site"
        };
        let redirects = if page && self.shared.guard.guards(&crate::guard::site(&t.url)) { "Allow redirects on this site" } else { "Block redirects on this site" };
        let safety = if page { self.safety_report(t, &host) } else { Vec::new() };
        let forget = vec![
            json!({"note": format!("Deletes the cookies, stored data and history of {}. You will be signed out there, and sometimes on related sites. Tabs showing it go to a new tab. Bookmarks and saved passwords stay.", site_of(&host))}),
            item_x("tab-forget", &id, "Forget it now", "", true, false),
        ];
        vec![
            json!({"head": "Aeronix"}),
            json!({"label": "Site safety check", "sub": safety, "disabled": !page}),
            item_x("tab-shields", &id, shields_label, "", false, !page || !self.settings.b("block_ads")),
            item_x("tab-redirects", &id, redirects, "", false, !page || !self.settings.b("redirect_guard")),
            json!({"act": "tab-copyclean", "arg": id, "label": "Copy link without trackers", "copy": clean_link(&t.url), "disabled": !page}),
            json!({"label": "Forget this site", "sub": forget, "disabled": !page}),
        ]
    }

    /// Shields block on this site: it is not trusted, always or just for now.
    pub(crate) fn shields_up(&self, host: &str) -> bool {
        self.settings.shields_on(host) && !self.trusted_once.contains(host)
    }

    /// "always", "once" or "" (not trusted), for the Shields panel.
    pub(crate) fn trust_of(&self, host: &str) -> &'static str {
        if !self.settings.shields_on(host) {
            "always"
        } else if self.trusted_once.contains(host) {
            "once"
        } else {
            ""
        }
    }

    /// Every site Shields leave alone right now.
    pub(crate) fn off_sites(&self) -> Vec<String> {
        self.settings.shields_off.iter().chain(self.trusted_once.iter()).cloned().collect()
    }

    /// Leaving a site that was trusted once (no tab on it any more) puts its Shields back.
    pub(crate) fn end_visits(&mut self) {
        if self.trusted_once.is_empty() {
            return;
        }
        let open: std::collections::HashSet<String> = self.tabs.iter().chain(self.side_apps()).map(|t| web::registrable(&shields::host_of(&t.url))).collect();
        let before = self.trusted_once.len();
        self.trusted_once.retain(|h| open.contains(&web::registrable(h)));
        if self.trusted_once.len() != before {
            self.apply_settings();
            self.last_state.clear();
            self.push_state();
        }
    }

    pub(crate) fn toggle_site_shields(&mut self, id: u32) {
        let Some(i) = self.tab_index(id) else { return };
        let up = self.shields_up(&shields::host_of(&self.tabs[i].url));
        self.trust_site(id, if up { "always" } else { "no" });
    }

    /// `how`: "once", "always", or anything else to stop trusting the site of this tab.
    pub(crate) fn trust_site(&mut self, id: u32, how: &str) {
        let Some(i) = self.tab_index(id) else { return };
        let host = shields::host_of(&self.tabs[i].url);
        if host.is_empty() {
            return;
        }
        self.settings.shields_off.retain(|h| *h != host);
        self.trusted_once.remove(&host);
        match how {
            "once" => {
                self.trusted_once.insert(host);
            }
            "always" => self.settings.shields_off.push(host),
            _ => {}
        }
        self.apply_settings();
        if let Some(i) = self.tab_index(id) {
            let t = &self.tabs[i];
            t.stats.blocked.store(0, Ordering::Relaxed);
            t.stats.blocked_hosts.write().unwrap().clear();
            let _ = t.view.reload();
        }
        self.push_state();
    }

    /// Removes what a site left on this PC.
    pub(crate) fn forget_site(&mut self, id: u32) {
        let Some(i) = self.tab_index(id) else { return };
        let url = self.tabs[i].url.clone();
        let private = self.tabs[i].private;
        let host = shields::host_of(&url);
        if host.is_empty() || !store::is_web_url(&url) {
            return;
        }
        let site = site_of(&host).to_string();
        let of_site = |u: &str| web::is_within(&shields::host_of(u), &site);

        // Leave the site first, so its pages do not write their data back.
        for t in self.tabs.iter().filter(|t| t.private == private && of_site(&t.url)) {
            let _ = t.view.load_url(if private { NEWTAB_PRIVATE } else { NEWTAB });
        }
        history::forget(&site);
        self.recent.retain(|b| !of_site(&b.url));
        store::save_recent(&self.recent);
        self.closed.retain(|(u, _)| !of_site(u));

        let Some(i) = self.tab_index(id) else { return };
        let core = self.tabs[i].view.webview();
        let scheme = if url.starts_with("http://") { "http" } else { "https" };
        for origin in [format!("{scheme}://{site}"), format!("{scheme}://www.{site}")] {
            let params = json!({"origin": origin, "storageTypes": "all"}).to_string();
            let done = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
            unsafe {
                let _ = core.CallDevToolsProtocolMethod(&HSTRING::from("Storage.clearDataForOrigin"), &HSTRING::from(params), &done);
            }
        }
        let Ok(manager) = core.cast::<ICoreWebView2_2>().and_then(|c| unsafe { c.CookieManager() }) else { return };
        let owner = manager.clone();
        let found = GetCookiesCompletedHandler::create(Box::new(move |_, list: Option<ICoreWebView2CookieList>| {
            let Some(list) = list else { return Ok(()) };
            unsafe {
                let mut count = 0u32;
                list.Count(&mut count)?;
                for n in 0..count {
                    let cookie = list.GetValueAtIndex(n)?;
                    let mut domain = PWSTR::null();
                    cookie.Domain(&mut domain)?;
                    if cookie_belongs(&take_pwstr(domain), &host) {
                        owner.DeleteCookie(&cookie)?;
                    }
                }
            }
            Ok(())
        }));
        // An empty address asks for every cookie; only this site's are deleted.
        unsafe {
            let _ = manager.GetCookies(&HSTRING::new(), &found);
        }
        self.push_state();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracking_tags_are_removed_and_the_rest_is_kept() {
        assert_eq!(clean_link("https://shop.test/p?id=7&utm_source=mail&fbclid=abc#top"), "https://shop.test/p?id=7#top");
        assert_eq!(clean_link("https://shop.test/p?UTM_Campaign=x&gclid=1"), "https://shop.test/p");
        assert_eq!(clean_link("https://youtu.be/abc?si=XyZ&t=30"), "https://youtu.be/abc?t=30");
        assert_eq!(clean_link("https://other.test/?si=1&q=a%20b"), "https://other.test/?si=1&q=a%20b");
        assert_eq!(clean_link("https://shop.test/#/route?utm_source=x"), "https://shop.test/#/route?utm_source=x");
    }

    #[test]
    fn forgetting_takes_only_that_sites_cookies() {
        assert!(cookie_belongs("example.com", "www.example.com"));
        assert!(cookie_belongs("app.example.com", "example.com"));
        assert!(cookie_belongs(".google.com", "mail.google.com"));
        assert!(!cookie_belongs("accounts.google.com", "mail.google.com"));
        assert!(!cookie_belongs("badexample.com", "example.com"));
        assert!(!cookie_belongs(".other.com", "example.com"));
    }
}
