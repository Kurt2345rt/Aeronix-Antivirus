//! Checks a link before you open it: when you point at it, highlight it, or ask from the
//! right-click menu. Everything is worked out on this PC; no address is sent anywhere.
//!
//! First Aeronix Antivirus's own site check (dangerous-site lists and look-alike names), then
//! signs a list cannot know about: the text naming one site while the link goes to another,
//! hidden addresses, look-alike letters and programs dressed up as documents.

use std::sync::atomic::Ordering;

use aeronix_core::web;
use serde_json::{json, Value};

use crate::{pages, App, Mode};

/// Added to the top frame of every page: which link is under the pointer, and a web address you
/// highlighted. Only real mouse and keyboard use counts.
pub const SCRIPT: &str = r#"
(() => {
  if (window !== window.top) return;
  let timer = 0, over = null, picked = '';
  const send = (m) => { try { window.ipc.postMessage(JSON.stringify(m)); } catch (error) {} };
  addEventListener('mouseover', (e) => {
    if (!e.isTrusted) return;
    const a = e.composedPath().find((n) => n.tagName === 'A' && typeof n.href === 'string' && n.href) || null;
    if (a === over) return;
    if (over) send({ cmd: 'link-leave' });
    over = a;
    clearTimeout(timer);
    if (a) timer = setTimeout(() => send({ cmd: 'link-check', url: a.href.slice(0, 2000), text: (a.innerText || a.textContent || '').trim().slice(0, 200) }), 250);
  }, true);
  const highlighted = () => {
    const t = String(getSelection()).trim();
    if (t === picked) return;
    picked = t;
    if (t.length < 4 || t.length > 2000 || !/^(https?:\/\/\S+|([a-z0-9-]+\.)+[a-z]{2,}(\/\S*)?)$/i.test(t)) return;
    send({ cmd: 'link-check', url: /^https?:/i.test(t) ? t : 'https://' + t, text: '', asked: true });
  };
  addEventListener('mouseup', (e) => { if (e.isTrusted) setTimeout(highlighted, 30); }, true);
  addEventListener('keyup', (e) => { if (e.isTrusted && e.shiftKey) highlighted(); }, true);
})();
"#;

#[derive(Debug, PartialEq)]
pub struct Verdict {
    /// 0: nothing found, 1: be careful, 2: dangerous.
    pub level: u8,
    pub reasons: Vec<String>,
    pub host: String,
    /// What each reason is about, in the same order (for the safety card).
    pub topics: Vec<Topic>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Topic {
    /// The dangerous-site lists and look-alike names.
    Name(u8),
    /// Where the link really goes.
    Goes(u8),
    /// What opens.
    File(u8),
    /// How it travels.
    Wire(u8),
}

const SHORTENERS: &[&str] = &["bit.ly", "tinyurl.com", "t.ly", "cutt.ly", "is.gd", "rb.gy", "shorturl.at", "rebrand.ly", "ow.ly", "buff.ly", "tiny.cc", "s.id"];
const PROGRAMS: &[&str] = &["exe", "scr", "bat", "cmd", "com", "msi", "ps1", "vbs", "js", "jar", "lnk", "apk", "hta", "reg", "iso"];
const SAFETY_WIDTH: f64 = 372.0;

/// How many things follow the "?" of an address.
fn query_parts(address: &str) -> usize {
    url::Url::parse(address).ok().and_then(|u| u.query().map(|q| q.split('&').filter(|p| !p.is_empty()).count())).unwrap_or(0)
}

const DOCUMENTS: &[&str] = &["pdf", "jpg", "jpeg", "png", "gif", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "mp3", "mp4", "zip"];

/// The site a piece of link text claims to be, such as "paypal.com" or "https://paypal.com/x".
fn named_in(text: &str) -> Option<String> {
    let t = text.trim().to_lowercase();
    if t.contains(char::is_whitespace) {
        return None;
    }
    let t = t.strip_prefix("https://").or_else(|| t.strip_prefix("http://")).unwrap_or(&t);
    let host = t.split(['/', '?', '#']).next()?;
    let (_, end) = host.rsplit_once('.')?;
    // "report.pdf" and "v2.0" are not sites.
    if end.len() < 2 || !end.chars().all(|c| c.is_ascii_alphabetic()) || DOCUMENTS.contains(&end) || PROGRAMS.iter().any(|p| *p == end && *p != "com") {
        return None;
    }
    web::clean_host(host)
}

/// Names that belong to one owner: a link written as one of them may well go to another.
const SAME_OWNER: &[&[&str]] = &[
    &["youtube.com", "youtu.be", "youtube-nocookie.com"],
    &["facebook.com", "fb.com", "fb.me", "fb.watch", "messenger.com", "m.me"],
    &["instagram.com", "instagr.am"],
    &["twitter.com", "x.com", "t.co"],
    &["whatsapp.com", "wa.me"],
    &["telegram.org", "t.me"],
    &["amazon.com", "amzn.to", "amzn.eu", "a.co"],
    &["reddit.com", "redd.it"],
    &["linkedin.com", "lnkd.in"],
    &["discord.com", "discord.gg", "discordapp.com"],
    &["spotify.com", "spoti.fi"],
    &["microsoft.com", "aka.ms"],
];
/// Sites that wrap every posted link in a short one of their own, and show where it really leads.
const WRAPPERS: &[&str] = &["t.co", "lnkd.in"];

/// True when a link written as `claimed` may honestly go to `site` (both registrable names).
fn same_place(claimed: &str, site: &str) -> bool {
    if claimed == site || WRAPPERS.contains(&site) || SAME_OWNER.iter().any(|g| g.contains(&claimed) && g.contains(&site)) {
        return true;
    }
    let name = |h: &str| h.split('.').next().unwrap_or("").to_string();
    // A site icon's letter, or its name, read together with the address: "Y" + "youtube.com".
    if claimed.strip_suffix(site).is_some_and(|extra| extra == name(site) || (extra.len() == 1 && name(site).starts_with(extra))) {
        return true;
    }
    // Google's and Amazon's country sites.
    let country = |h: &str| h.ends_with(".com") || h.rsplit('.').next().is_some_and(|end| end.len() == 2);
    name(claimed) == name(site) && ["google", "amazon"].contains(&name(site).as_str()) && country(claimed) && country(site)
}

/// The signs that need no list.
fn signs(address: &str, text: &str) -> Verdict {
    let mut out = Verdict { level: 0, reasons: Vec::new(), host: String::new(), topics: Vec::new() };
    let mut add = |topic: Topic, reason: String, top: &mut u8| {
        let (Topic::Name(level) | Topic::Goes(level) | Topic::File(level) | Topic::Wire(level)) = topic;
        *top = (*top).max(level);
        out.reasons.push(reason);
        out.topics.push(topic);
    };
    let mut level = 0;
    // A link through Google, YouTube or Facebook is judged by where it really leads.
    let address = &crate::privacy::real(address);
    let Ok(u) = url::Url::parse(address) else { return out };
    if matches!(u.scheme(), "javascript" | "data" | "vbscript") {
        add(Topic::Goes(1), "It runs code or carries its own page instead of going to a website.".into(), &mut level);
        return Verdict { level, ..out };
    }
    let Some(host) = u.host_str().map(str::to_lowercase) else { return out };
    let site = web::registrable(&host);
    if let Some(named) = named_in(text) {
        if !same_place(&web::registrable(&named), &site) {
            add(Topic::Goes(2), format!("The text says {named}, but the link goes to {host}."), &mut level);
        }
    }
    if !u.username().is_empty() || u.password().is_some() {
        add(Topic::Goes(2), "It puts a name before an @ to hide where it really goes.".into(), &mut level);
    }
    let local = aeronix_core::webcheck::is_local_host(&host);
    if !local && host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok() {
        add(Topic::Goes(1), "It goes to a bare number address, not a named website.".into(), &mut level);
    }
    if host.split('.').any(|part| part.starts_with("xn--")) {
        add(Topic::Goes(1), "Its name uses special letters that can imitate another site.".into(), &mut level);
    }
    if SHORTENERS.iter().any(|s| web::is_within(&host, s)) {
        add(Topic::Goes(1), "A short link: you cannot see where it ends up.".into(), &mut level);
    }
    let file = u.path_segments().and_then(|mut s| s.next_back()).unwrap_or("").to_lowercase();
    let file = file.replace("%20", " ");
    if let Some((stem, ext)) = file.rsplit_once('.') {
        if PROGRAMS.contains(&ext) && ext != "js" {
            if stem.trim_end_matches([' ', '.', '_', '-']).rsplit_once('.').is_some_and(|(_, e)| DOCUMENTS.contains(&e)) {
                add(Topic::File(2), format!("It is a program (.{ext}) pretending to be a document."), &mut level);
            } else {
                add(Topic::File(1), format!("It downloads a program (.{ext}). Only run ones you trust."), &mut level);
            }
        }
    }
    if u.scheme() == "http" && !local {
        add(Topic::Wire(0), "Not encrypted (http).".into(), &mut level);
    }
    Verdict { level, host, ..out }
}

/// The whole check: Aeronix's site lists first, then the signs above.
pub fn judge(address: &str, text: &str, blocked_in_antivirus: &[String]) -> Verdict {
    let mut v = signs(address, text);
    if !v.host.is_empty() {
        if blocked_in_antivirus.iter().any(|b| web::is_within(&v.host, b)) {
            v.level = 2;
            v.reasons.insert(0, "You blocked this site in Aeronix Antivirus.".into());
            v.topics.insert(0, Topic::Name(2));
        } else if let Some(threat) = web::classify(&v.host) {
            v.level = v.level.max(threat.level);
            v.reasons.insert(0, threat.reason);
            v.topics.insert(0, Topic::Name(threat.level));
        }
    }
    v
}

/// One line of the safety card: 0 fine, 1 careful, 2 bad, 3 just so you know.
fn line(state: u8, title: &str, text: impl Into<String>) -> Value {
    json!({"state": state, "title": title, "text": text.into()})
}

/// The full explanation of a verdict, in plain words. Written by the checks themselves, on this
/// PC: `visits` is how often the history here has this site, `tags` how many tracking tags it has.
fn explain(v: &Verdict, address: &str, visits: usize, tags: usize) -> Value {
    let found = |want: fn(&Topic) -> Option<u8>| -> Option<(u8, String)> {
        let hits: Vec<(u8, &String)> = v.topics.iter().zip(&v.reasons).filter_map(|(t, r)| want(t).map(|l| (l, r))).collect();
        let level = hits.iter().map(|h| h.0).max()?;
        Some((level, hits.iter().map(|h| h.1.as_str()).collect::<Vec<_>>().join(" ")))
    };
    let site = web::registrable(&v.host);
    let web_page = !v.host.is_empty();
    let mut checks = Vec::new();
    if web_page {
        checks.push(match found(|t| if let Topic::Name(l) = t { Some(*l) } else { None }) {
            Some((level, text)) => line(level, "Danger lists and look-alikes", text),
            None => line(0, "Danger lists and look-alikes", "Not on our dangerous-site lists, and the name does not copy a well-known brand."),
        });
    }
    checks.push(match found(|t| if let Topic::Goes(l) = t { Some(*l) } else { None }) {
        Some((level, text)) => line(level, "Where it goes", text),
        None => line(0, "Where it goes", format!("Straight to {site}, with nothing hiding the address.")),
    });
    if web_page {
        checks.push(match found(|t| if let Topic::File(l) = t { Some(*l) } else { None }) {
            Some((level, text)) => line(level, "What opens", text),
            None => line(0, "What opens", "A web page, not a program to run."),
        });
        checks.push(if address.starts_with("https:") {
            line(0, "Connection", "Encrypted. That keeps others from reading it, but does not prove the site is honest.")
        } else {
            line(1, "Connection", "Not encrypted: others on the network can read what you send.")
        });
        checks.push(match visits {
            0 => line(3, "Your history", "You have not been to this site on this PC before."),
            1 => line(0, "Your history", "You have been here once before."),
            n => line(0, "Your history", format!("You have been here {n} times before.")),
        });
    }
    if tags > 0 {
        checks.push(line(3, "Tracking", format!("It carries {tags} tracking {} that tell the site where you clicked.", if tags == 1 { "tag" } else { "tags" })));
    }
    let first = |level: u8| v.topics.iter().zip(&v.reasons).find(|(Topic::Name(l) | Topic::Goes(l) | Topic::File(l) | Topic::Wire(l), _)| *l == level).map(|(_, r)| r.as_str()).unwrap_or("");
    let (title, summary) = match v.level {
        2 => ("Dangerous: do not open", format!("{} Close this link. If you already typed a password there, change it on the real site.", first(2))),
        1 => ("Be careful", format!("{} Continue only if you were expecting this link and trust who sent it.", first(1))),
        _ if visits > 0 => ("Looks safe", format!("Nothing suspicious found, and you have used {site} before.")),
        _ => ("No danger found", "Nothing suspicious found. No check is perfect: a brand new scam site may not be listed yet, so be careful before typing a password.".to_string()),
    };
    json!({"level": v.level, "host": v.host, "title": title, "summary": summary, "checks": checks, "url": address, "canOpen": web_page})
}

impl App {
    /// `asked`: you highlighted the address or chose "Check link", so the full safety card opens,
    /// whatever the answer. Pointing at a link only speaks up, briefly, when something is wrong.
    pub(crate) fn check_link(&mut self, tab: u32, v: &Value) {
        let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let asked = v.get("asked").and_then(Value::as_bool).unwrap_or(false);
        let address: String = text("url").chars().take(2000).collect();
        if tab != self.active || (!asked && !self.settings.b("link_check")) || !(matches!(self.mode, Mode::None | Mode::LinkTip) || (asked && matches!(self.mode, Mode::Safety | Mode::Menu | Mode::Notice))) || pages::is_internal(&address) {
            return;
        }
        let verdict = judge(&address, text("text"), &self.nav.blocked);
        if verdict.level == 0 && !asked {
            return;
        }
        if !self.nav.site_watch.load(Ordering::Relaxed) && !asked {
            return;
        }
        let (_, h) = self.size();
        if asked {
            let site = web::registrable(&verdict.host);
            let visits = if site.is_empty() { 0 } else { crate::history::all().iter().filter(|v| web::registrable(&crate::shields::host_of(&v.url)) == site).count() };
            let tags = query_parts(&address).saturating_sub(query_parts(&crate::tabtools::clean_link(&address)));
            let mut o = explain(&verdict, &address, visits, tags);
            // The code behind a web page can be read too, if you ask for it.
            if !verdict.host.is_empty() && !aeronix_core::webcheck::is_local_host(&verdict.host) {
                o["deep"] = "ready".into();
            }
            self.safety_url = address;
            self.search_at = std::time::Instant::now();
            let (x, y) = self.safety_corner();
            self.show_overlay(Mode::Safety, x, y, SAFETY_WIDTH, (h - y - 12.0).min(480.0), format!("showSafety({o})"));
            self.safety_card = o;
            return;
        }
        let o = json!({"level": verdict.level, "host": verdict.host, "reasons": verdict.reasons});
        let x = self.edge() + self.left_w() + 8.0;
        self.show_overlay(Mode::LinkTip, x, h - self.edge() - 108.0, 380.0, 100.0, format!("showLink({o})"));
    }

    fn safety_corner(&self) -> (f64, f64) {
        let (w, _) = self.size();
        let drawer = if self.drawer_shown() { self.drawer_w() } else { 0.0 };
        (w - self.edge() - drawer - SAFETY_WIDTH - 12.0, self.edge() + self.page_top() + 8.0)
    }

    /// The safety card says how tall its words made it.
    pub(crate) fn fit_safety(&mut self, wanted: f64) {
        if self.mode != Mode::Safety {
            return;
        }
        let (x, y) = self.safety_corner();
        let tall = wanted.clamp(160.0, (self.size().1 - y - 12.0).max(160.0));
        if let Some(o) = &self.overlay {
            let _ = o.set_bounds(crate::rect(x.max(0.0), y, SAFETY_WIDTH, tall));
            crate::round_corners(o, SAFETY_WIDTH, tall, crate::CORNER, self.window.scale_factor());
        }
    }

    /// "Open" on the safety card. Site Watch still checks the page as it loads.
    pub(crate) fn open_checked(&mut self, private: bool) {
        if self.mode != Mode::Safety {
            return;
        }
        let url = std::mem::take(&mut self.safety_url);
        self.hide_overlay(false);
        if crate::store::is_web_url(&url) && !pages::is_internal(&url) {
            self.open_tab(&url, private);
        }
    }

    pub(crate) fn end_link_tip(&mut self) {
        if self.mode == Mode::LinkTip {
            self.hide_overlay(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{explain, signs};

    fn level(url: &str, text: &str) -> u8 {
        signs(url, text).level
    }

    #[test]
    fn honest_links_are_left_alone() {
        for (url, text) in [
            ("https://www.paypal.com/signin", "paypal.com"),
            ("https://example.com/report.pdf", "report.pdf"),
            ("https://docs.example.com/v2.0/guide", "Read the guide"),
            ("https://github.com/a/b/blob/main/app.js", "app.js"),
            ("http://localhost:8080/", ""),
            ("https://en.wikipedia.org/wiki/Rust", "https://wikipedia.org"),
        ] {
            assert_eq!(level(url, text), 0, "{url}");
        }
    }

    #[test]
    fn the_card_explains_the_answer() {
        let bad = "https://evil.example.net/login";
        let o = explain(&signs(bad, "paypal.com"), bad, 0, 2);
        assert_eq!(o["title"], "Dangerous: do not open");
        assert!(o["summary"].as_str().unwrap().contains("paypal.com"));
        assert!(o["checks"].as_array().unwrap().iter().any(|c| c["title"] == "Where it goes" && c["state"] == 2));
        assert!(o["checks"].as_array().unwrap().iter().any(|c| c["title"] == "Tracking"));
        let good = "https://example.com/";
        let o = explain(&signs(good, ""), good, 3, 0);
        assert_eq!((o["title"].as_str(), o["level"].as_u64()), (Some("Looks safe"), Some(0)));
        let code = "javascript:alert(1)";
        assert_eq!(explain(&signs(code, ""), code, 0, 0)["canOpen"], false);
    }

    #[test]
    fn one_owner_and_glued_icon_letters_are_not_tricks() {
        for (url, text) in [
            ("https://www.youtube.com/watch?v=1", "Yyoutube.com"),
            ("https://www.youtube.com/watch?v=1", "YouTubeyoutube.com"),
            ("https://www.youtube.com/watch?v=1", "youtu.be/1"),
            ("https://youtu.be/1", "youtube.com"),
            ("https://t.co/abc", "youtube.com"),
            ("https://www.google.com.ph/", "google.com"),
            ("https://www.google.com/url?q=https%3A%2F%2Fwww.youtube.com%2F", "youtube.com"),
            ("https://www.youtube.com/redirect?q=https%3A%2F%2Fgithub.com%2F", "github.com"),
        ] {
            assert_eq!(level(url, text), 0, "{url} {text}");
        }
        // Still tricks.
        for (url, text) in [
            ("https://evil.example.net/", "youtube.com"),
            ("https://yyoutube.example/", "youtube.com"),
            ("https://pal.com/", "paypal.com"),
            ("https://www.youtube.com/", "paypal.com"),
            ("https://www.google.com/url?q=https%3A%2F%2Fevil.example.net%2F", "paypal.com"),
        ] {
            assert_eq!(level(url, text), 2, "{url} {text}");
        }
    }

    #[test]
    fn tricks_are_caught() {
        assert_eq!(level("https://evil.example.net/login", "paypal.com"), 2);
        assert_eq!(level("https://paypal.com@evil.example.net/", ""), 2);
        assert_eq!(level("https://files.example.com/invoice.pdf.exe", ""), 2);
        assert_eq!(level("https://files.example.com/setup.exe", ""), 1);
        assert_eq!(level("http://93.184.216.34/login", ""), 1);
        assert_eq!(level("https://xn--pypal-4ve.com/", ""), 1);
        assert_eq!(level("https://bit.ly/3abc", ""), 1);
        assert_eq!(level("javascript:alert(1)", "Click"), 1);
    }
}
