//! The list under the address bar. It comes only from this PC (history, bookmarks, quick access
//! sites and a short built-in list of well-known sites): nothing typed is sent anywhere before the
//! user opens something.
//!
//! The list is drawn by the overlay view, but the keyboard stays in the address bar. What is
//! highlighted is always what Enter opens.

use serde_json::{json, Value};
use windows::Win32::Foundation::POINT;
use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;

use crate::history::{self, Visit};
use crate::shields::host_of;
use crate::store::{self, Bookmark};
use crate::{bring_to_front, rect, App, Mode};

const MAX_ROWS: usize = 8;
const ROW_H: f64 = 34.0;
const HEAD_H: f64 = 26.0;

/// (what people type for it, host, name)
const KNOWN: &[(&str, &str, &str)] = &[
    ("yt youtube", "youtube.com", "YouTube"),
    ("fb facebook", "facebook.com", "Facebook"),
    ("msg messenger", "messenger.com", "Messenger"),
    ("ig insta instagram", "instagram.com", "Instagram"),
    ("wa whatsapp", "web.whatsapp.com", "WhatsApp"),
    ("dc discord", "discord.com", "Discord"),
    ("tg telegram", "web.telegram.org", "Telegram"),
    ("tt tiktok", "tiktok.com", "TikTok"),
    ("twitter", "x.com", "X"),
    ("reddit", "reddit.com", "Reddit"),
    ("ttv twitch", "twitch.tv", "Twitch"),
    ("nf netflix", "netflix.com", "Netflix"),
    ("spotify", "open.spotify.com", "Spotify"),
    ("steam", "store.steampowered.com", "Steam"),
    ("roblox", "roblox.com", "Roblox"),
    ("google", "google.com", "Google"),
    ("gm gmail", "mail.google.com", "Gmail"),
    ("drive", "drive.google.com", "Google Drive"),
    ("docs", "docs.google.com", "Google Docs"),
    ("maps", "maps.google.com", "Google Maps"),
    ("translate", "translate.google.com", "Google Translate"),
    ("outlook hotmail", "outlook.live.com", "Outlook"),
    ("yahoo", "yahoo.com", "Yahoo"),
    ("gh github", "github.com", "GitHub"),
    ("wiki wikipedia", "wikipedia.org", "Wikipedia"),
    ("amazon", "amazon.com", "Amazon"),
    ("linkedin", "linkedin.com", "LinkedIn"),
    ("pinterest", "pinterest.com", "Pinterest"),
    ("canva", "canva.com", "Canva"),
    ("gpt chatgpt", "chatgpt.com", "ChatGPT"),
    ("claude", "claude.ai", "Claude"),
];

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// "go", "search", "site", "bookmark" or "history".
    pub kind: &'static str,
    pub title: String,
    /// What opening the row loads.
    pub url: String,
    /// The text shown for it, and put in the box when the row is arrowed to.
    pub show: String,
}

struct Page {
    url: String,
    title: String,
    visits: u32,
    last: u64,
    saved: bool,
}

/// Everything known about where the user goes, gathered once per use of the address bar.
pub struct Sources {
    pages: Vec<Page>,
}

/// The address without what makes no difference to the reader.
fn plain(url: &str) -> &str {
    let u = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).unwrap_or(url);
    u.strip_prefix("www.").unwrap_or(u).trim_end_matches('/')
}

fn bare_host(url: &str) -> String {
    let h = host_of(url);
    h.strip_prefix("www.").or_else(|| h.strip_prefix("m.")).map(str::to_string).unwrap_or(h)
}

/// True when `word` starts a word somewhere in `text`.
fn starts_a_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(i, _)| !text[..i].chars().next_back().is_some_and(char::is_alphanumeric))
}

impl Sources {
    pub fn new(visits: &[Visit], saved: &[Bookmark]) -> Sources {
        let mut pages: Vec<Page> = Vec::new();
        let mut at = std::collections::HashMap::<String, usize>::new();
        let mut add = |url: &str, title: &str, time: u64, saved: bool| {
            if !store::is_web_url(url) {
                return;
            }
            let i = *at.entry(plain(url).to_string()).or_insert_with(|| {
                pages.push(Page { url: url.to_string(), title: String::new(), visits: 0, last: 0, saved: false });
                pages.len() - 1
            });
            let p = &mut pages[i];
            if !title.is_empty() {
                p.title = title.to_string();
            }
            if saved {
                p.saved = true;
            } else {
                p.visits += 1;
                p.last = p.last.max(time);
                p.url = url.to_string();
            }
        };
        for v in visits {
            add(&v.url, &v.title, v.time, false);
        }
        for b in saved {
            add(&b.url, &b.title, 0, true);
        }
        Sources { pages }
    }

    /// Often and lately counts for more; saving a page counts too.
    fn weight(p: &Page, now: u64) -> f64 {
        let days = if p.last == 0 { 30.0 } else { now.saturating_sub(p.last) as f64 / 86_400_000.0 };
        (p.visits as f64 + if p.saved { 2.0 } else { 0.0 }) / (1.0 + days / 14.0)
    }

    fn recent(&self) -> Vec<Row> {
        let mut seen: Vec<&Page> = self.pages.iter().filter(|p| p.last > 0).collect();
        seen.sort_by(|a, b| b.last.cmp(&a.last));
        let mut hosts = std::collections::HashSet::new();
        seen.into_iter().filter(|p| hosts.insert(bare_host(&p.url))).take(MAX_ROWS).map(page_row).collect()
    }

    /// Sites whose address (or usual short name) begins with `typed`, best first, and whether the
    /// first is sure enough to be what Enter opens.
    fn sites(&self, typed: &str, now: u64) -> (Vec<Row>, bool) {
        struct Site {
            host: String,
            origin: String,
            name: String,
            weight: f64,
            used: u64,
            own: bool,
            exact: bool,
        }
        let mut list: Vec<Site> = Vec::new();
        for p in &self.pages {
            let host = bare_host(&p.url);
            if !host.starts_with(typed) {
                continue;
            }
            let origin = url::Url::parse(&p.url).map(|u| format!("{}/", u.origin().ascii_serialization())).unwrap_or_else(|_| p.url.clone());
            let weight = Self::weight(p, now);
            let root = url::Url::parse(&p.url).is_ok_and(|u| u.path() == "/" && u.query().is_none());
            let name = if root { p.title.clone() } else { String::new() };
            match list.iter_mut().find(|s| s.host == host) {
                Some(s) => {
                    s.weight += weight;
                    if p.last > s.used {
                        (s.used, s.origin) = (p.last, origin);
                    }
                    if !name.is_empty() {
                        s.name = name;
                    }
                }
                None => list.push(Site { host, origin, name, weight, used: p.last, own: true, exact: false }),
            }
        }
        list.sort_by(|a, b| b.weight.total_cmp(&a.weight));
        for (short, host, name) in KNOWN {
            let exact = typed.len() >= 2 && short.split(' ').any(|s| s == typed);
            let begins = host.starts_with(typed) || (typed.len() >= 2 && short.split(' ').any(|s| s.starts_with(typed)));
            if !exact && !begins {
                continue;
            }
            match list.iter_mut().find(|s| s.host == *host) {
                Some(s) => {
                    s.exact = exact;
                    s.name = name.to_string();
                }
                // Visited, but listed here under a short name rather than its address.
                None => {
                    let visited = self.pages.iter().find(|p| bare_host(&p.url) == *host);
                    let origin = visited.and_then(|p| url::Url::parse(&p.url).ok()).map(|u| format!("{}/", u.origin().ascii_serialization()));
                    list.push(Site { host: host.to_string(), own: origin.is_some(), origin: origin.unwrap_or_else(|| format!("https://{host}/")), name: name.to_string(), weight: 0.0, used: 0, exact });
                }
            }
        }
        // A short name typed in full ("yt") comes first, then the user's own sites.
        list.sort_by_key(|s| (!s.exact, !s.own));
        // A guess takes more letters for a site never visited than for one that was.
        let sure = list.first().is_some_and(|s| s.exact || typed.len() >= if s.own { 2 } else { 3 });
        let rows = list.into_iter().take(3).map(|s| Row { kind: "site", title: s.name, url: s.origin, show: s.host }).collect();
        (rows, sure)
    }

    /// Pages whose address or title has every word typed.
    fn matches(&self, typed: &str, now: u64) -> Vec<Row> {
        let words: Vec<&str> = typed.split_whitespace().collect();
        let mut found: Vec<&Page> = self
            .pages
            .iter()
            .filter(|p| {
                let text = format!("{} {}", plain(&p.url), p.title).to_lowercase();
                words.iter().all(|w| starts_a_word(&text, w))
            })
            .collect();
        found.sort_by(|a, b| Self::weight(b, now).total_cmp(&Self::weight(a, now)).then(b.last.cmp(&a.last)));
        found.into_iter().take(MAX_ROWS).map(page_row).collect()
    }
}

fn page_row(p: &Page) -> Row {
    let title = if p.title.is_empty() { plain(&p.url).to_string() } else { p.title.clone() };
    Row { kind: if p.saved { "bookmark" } else { "history" }, title, url: p.url.clone(), show: plain(&p.url).to_string() }
}

/// The rows for what is in the box. `address` is set when the text is itself a web address;
/// `search` is where searching for it goes. With nothing typed, the pages visited last.
pub fn rows(typed: &str, from: &Sources, address: Option<&str>, search: &str, now: u64) -> Vec<Row> {
    let text = typed.trim();
    if text.is_empty() {
        return from.recent();
    }
    let lower = text.to_lowercase();
    let short = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://")).unwrap_or(&lower);
    let short = short.strip_prefix("www.").unwrap_or(short);
    let (sites, sure) = if short.is_empty() || short.contains([' ', '/']) { (Vec::new(), false) } else { from.sites(short, now) };
    let mut sites = sites.into_iter();
    let mut list = Vec::new();
    let searching = Row { kind: "search", title: String::new(), url: search.to_string(), show: text.to_string() };
    match address {
        Some(a) => list.push(Row { kind: "go", title: String::new(), url: a.to_string(), show: text.to_string() }),
        None => {
            if sure {
                list.extend(sites.next());
            }
            list.push(searching);
        }
    }
    for row in sites.chain(from.matches(short, now)) {
        if list.len() < MAX_ROWS && !list.iter().any(|r| r.kind != "search" && plain(&r.url) == plain(&row.url)) {
            list.push(row);
        }
    }
    list
}

#[derive(Default)]
pub struct State {
    from: Option<Sources>,
    typed: String,
    rows: Vec<Row>,
    /// The highlighted row. None in the list of recent pages until an arrow key is used.
    picked: Option<usize>,
    /// Where the list is on screen: x, y, width, height.
    at: (f64, f64, f64, f64),
}

impl App {
    /// The text in the address bar changed, or the user asked for the list. `x`, `y` and `w` are
    /// the box under which it opens, measured in the toolbar.
    pub(crate) fn suggest(&mut self, typed: &str, x: f64, y: f64, w: f64) {
        if self.mode == Mode::Splash || self.fullscreen {
            return;
        }
        if self.sugg.from.is_none() {
            let saved: Vec<Bookmark> = self.settings.bookmarks.iter().chain(&self.settings.shortcuts).cloned().collect();
            self.sugg.from = Some(Sources::new(&history::all(), &saved));
        }
        let text = typed.trim();
        let search = self.settings.search_url(text);
        let address = Some(store::resolve_input(text, &self.settings)).filter(|a| !text.is_empty() && *a != search);
        let Some(from) = &self.sugg.from else { return };
        let list = rows(typed, from, address.as_deref(), &search, history::now());
        if list.is_empty() {
            self.hide_suggestions();
            return;
        }
        self.sugg.picked = (!text.is_empty()).then_some(0);
        self.sugg.typed = typed.to_string();
        let head = if text.is_empty() { "Recent" } else { "" };
        let engine = self.settings.engine_name();
        let shown: Vec<Value> = list.iter().map(|r| json!({"kind": r.kind, "title": if r.kind == "search" { format!("{engine} search") } else if r.kind == "go" { "Open this address".to_string() } else { r.title.clone() }, "show": r.show})).collect();
        let js = format!("showSuggest({})", json!({"rows": shown, "picked": self.sugg.picked, "head": head}));
        let height = list.len() as f64 * ROW_H + if head.is_empty() { 0.0 } else { HEAD_H } + 10.0;
        self.sugg.rows = list;

        self.ensure_overlay();
        let e = self.edge();
        let (_, wh) = self.size();
        self.sugg.at = (e + x, e + y, w, height.min(wh - e - y - 4.0));
        self.mode = Mode::Suggest;
        self.app_menu_open = false;
        let Some(o) = &self.overlay else { return };
        let (x, y, w, h) = self.sugg.at;
        let _ = o.set_bounds(rect(x, y, w, h));
        crate::round_corners(o, w, h, crate::CORNER, self.window.scale_factor());
        // Shown without being given the keyboard: the typing goes on in the address bar.
        let _ = o.set_visible(true);
        bring_to_front(o);
        if self.overlay_ready {
            let _ = o.evaluate_script(&js);
        } else {
            self.overlay_pending = Some(js);
        }
        let _ = self.chrome.evaluate_script("window.suggestOpen && suggestOpen(true)");
    }

    /// Up and Down.
    pub(crate) fn suggest_move(&mut self, by: i64) {
        if self.mode != Mode::Suggest {
            return;
        }
        let n = self.sugg.rows.len() as i64;
        // The recent list has one more stop: nothing highlighted.
        let none = i64::from(self.sugg.typed.trim().is_empty());
        let now = self.sugg.picked.map(|i| i as i64).unwrap_or(n);
        let next = (now + by).rem_euclid(n + none);
        self.sugg.picked = (next < n).then_some(next as usize);
        // The first row of a typed list stands for the typed text itself.
        let fill = self.sugg.picked.filter(|i| *i > 0 || none == 1).and_then(|i| self.sugg.rows.get(i)).map(|r| r.show.clone());
        if let Some(o) = &self.overlay {
            let _ = o.evaluate_script(&format!("window.suggestPick && suggestPick({})", json!(self.sugg.picked)));
        }
        let _ = self.chrome.evaluate_script(&format!("window.suggestFill && suggestFill({})", json!(fill)));
    }

    /// Enter was pressed in the address bar: what it should open.
    pub(crate) fn suggestion_for(&mut self, text: &str) -> String {
        let stale = |i: usize| i == 0 && !self.sugg.typed.trim().is_empty() && text != self.sugg.typed;
        let hit = self.sugg.picked.filter(|i| self.mode == Mode::Suggest && !stale(*i)).and_then(|i| self.sugg.rows.get(i)).map(|r| r.url.clone());
        self.end_suggestions();
        hit.unwrap_or_else(|| text.to_string())
    }

    /// A row was clicked; the middle button opens it in a new tab.
    pub(crate) fn suggestion_clicked(&mut self, i: usize, new_tab: bool) {
        if self.mode != Mode::Suggest {
            return;
        }
        let Some(url) = self.sugg.rows.get(i).map(|r| r.url.clone()) else { return };
        self.end_suggestions();
        if new_tab {
            let private = self.active_tab().is_some_and(|t| t.private);
            self.open_tab(&url, private);
        } else {
            self.navigate_active(&url);
        }
    }

    /// The address bar lost the keyboard. A click on the list does that too, and must not close it
    /// before the click is heard.
    pub(crate) fn address_left(&mut self) {
        if self.mode != Mode::Suggest || !self.pointer_on_suggestions() {
            self.end_suggestions();
        }
    }

    fn pointer_on_suggestions(&self) -> bool {
        let mut p = POINT::default();
        let (Ok(()), Ok(origin)) = (unsafe { GetCursorPos(&mut p) }, self.window.inner_position()) else { return false };
        let scale = self.window.scale_factor();
        let (px, py) = ((p.x - origin.x) as f64 / scale, (p.y - origin.y) as f64 / scale);
        let (x, y, w, h) = self.sugg.at;
        px >= x && px < x + w && py >= y && py < y + h
    }

    /// Takes the list off the screen.
    pub(crate) fn hide_suggestions(&mut self) {
        if self.mode == Mode::Suggest {
            self.hide_overlay(false);
        }
    }

    /// Done with the address bar: the next use reads the history afresh.
    pub(crate) fn end_suggestions(&mut self) {
        self.hide_suggestions();
        self.sugg.from = None;
    }

    /// The overlay is about to show something else, or nothing.
    pub(crate) fn forget_suggestions(&mut self) {
        if self.mode == Mode::Suggest {
            self.sugg.rows.clear();
            self.sugg.picked = None;
            let _ = self.chrome.evaluate_script("window.suggestOpen && suggestOpen(false)");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400_000;

    fn visit(url: &str, title: &str, day: u64) -> Visit {
        Visit { time: day * DAY, url: url.into(), title: title.into() }
    }

    fn list(typed: &str, from: &Sources) -> Vec<Row> {
        rows(typed, from, None, "https://search.test/?q=x", 100 * DAY)
    }

    #[test]
    fn short_names_find_their_site_with_no_history() {
        let empty = Sources::new(&[], &[]);
        let yt = list("yt", &empty);
        assert_eq!((yt[0].url.as_str(), yt[0].show.as_str()), ("https://youtube.com/", "youtube.com"));
        assert_eq!(yt[1].kind, "search");
        assert_eq!(list("YT ", &empty)[0].show, "youtube.com");
        assert_eq!(list("fb", &empty)[0].show, "facebook.com");
        assert_eq!(list("face", &empty)[0].show, "facebook.com");
        // Two letters of a site never visited are only offered, not taken for what Enter means.
        let re = list("re", &empty);
        assert_eq!(re[0].kind, "search");
        assert!(re.iter().any(|r| r.show == "reddit.com"));
        assert_eq!(list("how to cook rice", &empty).len(), 1);
        assert!(list("", &empty).is_empty());
    }

    #[test]
    fn own_history_comes_first() {
        let from = Sources::new(
            &[
                visit("https://www.youtube.com/", "YouTube", 90),
                visit("https://www.youtube.com/watch?v=abc", "Cat video - YouTube", 99),
                visit("https://yarnshop.example/", "Yarn", 10),
                visit("https://news.example/today", "Morning news", 98),
            ],
            &[Bookmark { title: "My bank".into(), url: "https://bank.example/".into() }],
        );
        let y = list("y", &from);
        assert_eq!(y[0].kind, "search"); // one letter is not enough to leave the search
        assert_eq!(y[1].show, "youtube.com");
        let yo = list("yo", &from);
        assert_eq!(yo[0].url, "https://www.youtube.com/"); // the address as visited
        assert_eq!(yo.iter().filter(|r| plain(&r.url) == "youtube.com").count(), 1);
        assert_eq!(list("yt", &from)[0].url, "https://www.youtube.com/");
        assert_eq!(list("cat vid", &from)[1].url, "https://www.youtube.com/watch?v=abc");
        assert_eq!(list("news", &from)[0].show, "news.example");
        assert!(list("ews", &from).iter().all(|r| r.kind == "search")); // only starts of words
        assert!(list("bank", &from).iter().any(|r| r.kind == "bookmark" || r.show == "bank.example"));
        let recent = list("", &from);
        assert_eq!(recent.iter().map(|r| r.url.as_str()).collect::<Vec<_>>(), ["https://www.youtube.com/watch?v=abc", "https://news.example/today", "https://yarnshop.example/"]);
    }

    #[test]
    fn a_typed_address_stays_what_enter_opens() {
        let from = Sources::new(&[visit("https://youtube.com/", "YouTube", 99)], &[]);
        let l = rows("youtube.co", &from, Some("https://youtube.co"), "https://search.test/", 100 * DAY);
        assert_eq!((l[0].kind, l[0].url.as_str()), ("go", "https://youtube.co"));
        assert_eq!(l[1].url, "https://youtube.com/");
        let same = rows("youtube.com", &from, Some("https://youtube.com"), "https://search.test/", 100 * DAY);
        assert_eq!(same.len(), 1);
    }
}
