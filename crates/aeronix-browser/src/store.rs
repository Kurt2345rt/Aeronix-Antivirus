//! Browser settings, bookmarks and the saved session, as JSON in the user's own profile folder.
//! Browsing history has its own file (history.rs).

use std::path::PathBuf;

use serde_json::{json, Map, Value};

pub fn browser_dir() -> PathBuf {
    // Development builds only: test with a throwaway profile instead of your own.
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("AERONIX_BROWSER_DIR") {
        return dir.into();
    }
    aeronix_core::paths::local_app_data().join("AeronixAntivirus").join("Browser")
}

fn file() -> PathBuf {
    browser_dir().join("browser.json")
}

fn session_file() -> PathBuf {
    browser_dir().join("session.json")
}

#[derive(Clone, Debug, PartialEq)]
pub struct Bookmark {
    pub title: String,
    pub url: String,
}

pub enum Kind {
    Bool,
    Choice(&'static [&'static str]),
    /// Any number of these, separated by commas.
    List(&'static [&'static str]),
    Text(usize),
    Num(i64, i64),
    Color,
}

/// New tab backgrounds. The "live-" ones move.
pub const BACKGROUNDS: &[&str] = &["aurora", "mountains", "space", "sunset", "image", "grid", "plain", "live-lights", "live-stars", "live-waves", "live-snow", "live-flies", "live-petals", "live-bubbles", "live-rain"];
/// Apps the gaming sidebar can show, in the order they appear.
pub const GAMING_APPS: &[&str] = &["messenger", "whatsapp", "discord", "telegram", "facebook", "instagram", "x", "twitch", "youtube", "spotify", "tiktok", "reddit", "steam"];
/// New tab backgrounds for gaming mode; "image" is your own picture.
pub const GAMING_BACKGROUNDS: &[&str] = &["gx-grid", "gx-city", "gx-rain", "gx-warp", "gx-hex", "gx-embers", "gx-rgb", "gx-arcade", "gx-vortex", "gx-aliens", "gx-circuit", "gx-meteor", "image"];
/// News sites the new tab page can show (their feeds are in widgets.rs), and its widgets.
pub const NEWS: &[&str] = &["bbc", "aljazeera", "npr", "guardian", "verge", "ars", "bleeping", "ign", "pcgamer", "gamespot", "bbcsport", "espn"];
pub const WIDGETS: &[&str] = &["weather", "calendar", "news"];
pub const THEMES: &[&str] = &["aeronix", "midnight", "graphite", "light"];
pub const STARTUP: &[&str] = &["newtab", "continue", "page"];

/// key, kind, default (as text). The only settings the pages can change.
pub const SCHEMA: &[(&str, Kind, &str)] = &[
    // appearance
    ("theme", Kind::Choice(THEMES), "graphite"),
    ("accent", Kind::Color, "#3d7bff"),
    ("animations", Kind::Bool, "true"),
    ("tab_width", Kind::Num(120, 320), "232"),
    ("show_bookmarks_bar", Kind::Bool, "true"),
    ("show_home", Kind::Bool, "true"),
    // tabs in a column on the left, and that column narrowed to icons
    ("vertical_tabs", Kind::Bool, "false"),
    ("vertical_small", Kind::Bool, "false"),
    ("newtab_sites", Kind::Choice(&["shortcuts", "bookmarks", "recent", "off"]), "shortcuts"),
    ("newtab_stats", Kind::Bool, "true"),
    ("drawer_width", Kind::Num(300, 640), "372"),
    ("tab_style", Kind::Choice(&["rounded", "square"]), "rounded"),
    ("close_button", Kind::Choice(&["hover", "always"]), "hover"),
    ("show_shields_btn", Kind::Bool, "true"),
    ("show_bookmarks_btn", Kind::Bool, "true"),
    ("show_downloads_btn", Kind::Bool, "true"),
    ("url_display", Kind::Choice(&["full", "domain"]), "full"),
    ("newtab_clock", Kind::Bool, "true"),
    // widgets under the search box; the place is "latitude,longitude,name"
    ("newtab_widgets", Kind::Bool, "true"),
    ("widgets", Kind::List(WIDGETS), "weather,calendar,news"),
    ("weather_place", Kind::Text(90), ""),
    ("weather_unit", Kind::Choice(&["c", "f"]), "c"),
    ("news_sources", Kind::List(NEWS), ""),
    // two letters such as "PH"; the holiday one may also be "off"
    ("weather_country", Kind::Text(2), ""),
    ("holiday_country", Kind::Text(3), ""),
    // the city's region as "DE-BY|Bavaria", and days of your own as "06-24 Manila Day;..."
    ("weather_region", Kind::Text(60), ""),
    ("my_days", Kind::Text(1200), ""),
    ("newtab_background", Kind::Choice(BACKGROUNDS), "aurora"),
    ("newtab_dim", Kind::Num(0, 80), "20"),
    // start and search
    ("startup", Kind::Choice(STARTUP), "newtab"),
    ("home_page", Kind::Text(300), ""),
    ("search", Kind::Choice(&["google", "duckduckgo", "brave", "startpage", "bing", "custom"]), "google"),
    ("custom_search", Kind::Text(300), ""),
    // shields and privacy
    ("block_ads", Kind::Bool, "true"),
    ("redirect_guard", Kind::Bool, "true"),
    ("overlay_guard", Kind::Bool, "true"),
    ("https_only", Kind::Bool, "true"),
    ("fingerprint", Kind::Bool, "true"),
    ("site_watch", Kind::Bool, "true"),
    ("send_gpc", Kind::Bool, "true"),
    ("send_dnt", Kind::Bool, "false"),
    ("webrtc_protect", Kind::Bool, "true"),
    // privacy.rs
    ("skip_redirects", Kind::Bool, "true"),
    ("amp_redirect", Kind::Bool, "true"),
    ("language_privacy", Kind::Bool, "true"),
    ("block_recall", Kind::Bool, "true"),
    ("clear_on_exit", Kind::Bool, "false"),
    ("save_history", Kind::Bool, "true"),
    ("update_lists", Kind::Bool, "true"),
    // Our own vault (vault.rs), which asks every time.
    ("save_passwords", Kind::Bool, "true"),
    // ask for Windows Hello before filling or showing one (hello.rs)
    ("password_lock", Kind::Bool, "false"),
    // warn about risky links under the pointer (linkcheck.rs)
    ("link_check", Kind::Bool, "true"),
    ("devtools_warning", Kind::Bool, "true"),
    ("ask_before_close", Kind::Bool, "true"),
    // translating (pagemenu.rs); "always" is a list of languages such as "fr,ja"
    ("translate_offer", Kind::Bool, "true"),
    ("translate_to", Kind::Choice(crate::pagemenu::LANGUAGE_CODES), "en"),
    ("translate_always", Kind::Text(120), ""),
    // takes effect after a restart (extensions.rs)
    ("extensions_on", Kind::Bool, "false"),
    ("history_keep", Kind::Choice(&["forever", "3months", "month", "week", "day"]), "forever"),
    ("swipe_nav", Kind::Bool, "true"),
    ("block_camera", Kind::Bool, "false"),
    ("block_location", Kind::Bool, "false"),
    ("block_notifications", Kind::Bool, "true"),
    // downloads
    ("download_dir", Kind::Text(300), ""),
    // performance and accessibility
    ("hardware_accel", Kind::Bool, "true"),
    ("memory_saver", Kind::Bool, "false"),
    ("smooth_scroll", Kind::Bool, "true"),
    ("force_dark_sites", Kind::Bool, "false"),
    ("autoplay_block", Kind::Bool, "false"),
    ("block_popups", Kind::Bool, "false"),
    ("popup_guard", Kind::Bool, "true"),
    ("disable_webgl", Kind::Bool, "false"),
    ("default_zoom", Kind::Num(50, 250), "100"),
    // gaming mode: CPU in percent of the processor, memory in MB, network in KB per second
    ("gaming_mode", Kind::Bool, "false"),
    ("gx_apps", Kind::List(GAMING_APPS), "messenger,whatsapp,discord"),
    // an open panel makes the page narrower (multitask) or floats over it (overlay)
    ("gx_mode", Kind::Choice(&["multitask", "overlay"]), "multitask"),
    ("gx_apps_place", Kind::Choice(&["top", "middle", "bottom"]), "top"),
    ("gx_icon_size", Kind::Choice(&["small", "medium", "large"]), "medium"),
    ("gx_panel", Kind::Choice(&["", "control", "tabs", "cleaner", "themes", "notes"]), ""),
    ("gx_panel_width", Kind::Num(300, 700), "400"),
    // eases the limits while a video plays or a page struggles (gaming/tune.rs)
    ("gx_auto_tune", Kind::Bool, "true"),
    ("gx_perf", Kind::Bool, "false"),
    ("gx_perf_fps", Kind::Choice(&["15", "24", "30", "60"]), "30"),
    ("gx_perf_res", Kind::Choice(&["auto", "1080", "720", "480", "360"]), "auto"),
    ("gx_cpu_on", Kind::Bool, "true"),
    ("gx_cpu", Kind::Num(5, 100), "50"),
    ("gx_ram_on", Kind::Bool, "true"),
    ("gx_ram", Kind::Num(512, 131072), "4096"),
    ("gx_net_on", Kind::Bool, "false"),
    ("gx_net_down", Kind::Num(64, 102400), "5120"),
    ("gx_net_up", Kind::Num(0, 102400), "0"),
    ("gx_only_away", Kind::Bool, "false"),
    ("gx_auto", Kind::Bool, "false"),
    ("gx_mute", Kind::Bool, "false"),
    ("gx_tab_cap", Kind::Bool, "true"),
    // the sidebar shrinks to a thin edge until the pointer is on it
    ("gx_autohide", Kind::Bool, "false"),
    // typing sounds (gaming/keys.rs)
    ("gx_keys", Kind::Bool, "true"),
    ("gx_keys_sound", Kind::Choice(&["soft", "clicky", "thock", "blue", "typewriter", "bubble", "wood", "arcade"]), "soft"),
    ("gx_clicks", Kind::Bool, "true"),
    ("gx_keys_volume", Kind::Num(5, 100), "60"),
    ("gx_background", Kind::List(GAMING_BACKGROUNDS), "gx-grid"),
];

/// Settings that only take effect after the browser restarts (they are Chromium start-up switches).

fn default_for(kind: &Kind, text: &str) -> Value {
    match kind {
        Kind::Bool => json!(text == "true"),
        Kind::Num(..) => json!(text.parse::<i64>().unwrap_or(0)),
        _ => json!(text),
    }
}

fn valid(kind: &Kind, v: &Value) -> Option<Value> {
    match kind {
        Kind::Bool => v.as_bool().map(|b| json!(b)),
        Kind::Choice(list) => v.as_str().filter(|s| list.contains(s)).map(|s| json!(s)),
        Kind::List(list) => v.as_str().map(|s| {
            let mut chosen: Vec<&str> = Vec::new();
            for part in s.split(',') {
                if list.contains(&part) && !chosen.contains(&part) {
                    chosen.push(part);
                }
            }
            json!(chosen.join(","))
        }),
        Kind::Text(max) => v.as_str().filter(|s| s.chars().count() <= *max && !s.chars().any(|c| c.is_control())).map(|s| json!(s.trim())),
        Kind::Num(lo, hi) => v.as_f64().map(|n| json!((n.round() as i64).clamp(*lo, *hi))),
        Kind::Color => v.as_str().filter(|s| s.len() == 7 && s.starts_with('#') && s[1..].chars().all(|c| c.is_ascii_hexdigit())).map(|s| json!(s.to_lowercase())),
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    map: Map<String, Value>,
    /// Sites where the user turned Shields off.
    pub shields_off: Vec<String>,
    /// Sites where redirects are always blocked, and sites where they are allowed.
    pub redirect_block: Vec<String>,
    pub redirect_allow: Vec<String>,
    pub bookmarks: Vec<Bookmark>,
    /// The user's own quick access sites on the new tab page.
    pub shortcuts: Vec<Bookmark>,
    /// Websites the user added to the gaming sidebar.
    pub side_sites: Vec<Bookmark>,
    /// Pages saved to read later: not read yet, and already read. Newest first.
    pub reading: Vec<Bookmark>,
    pub read: Vec<Bookmark>,
}

pub const MAX_SHORTCUTS: usize = 48;
pub const MAX_SIDE_SITES: usize = 8;
const MAX_RECENT: usize = 24;
const MAX_READING: usize = 300;

fn read_list(v: &Value) -> Option<Vec<Bookmark>> {
    Some(
        v.as_array()?
            .iter()
            .filter_map(|b| {
                let url = b.get("url")?.as_str()?.to_string();
                let title = b.get("title").and_then(Value::as_str).unwrap_or(&url).to_string();
                is_web_url(&url).then_some(Bookmark { title, url })
            })
            .collect(),
    )
}

pub fn list_json(list: &[Bookmark]) -> Value {
    json!(list.iter().map(|b| json!({"title": b.title, "url": b.url})).collect::<Vec<_>>())
}

/// The sites the browser used to come with. It starts with none now.
const OLD_BUILT_IN: &[(&str, &str)] = &[
    ("YouTube", "https://www.youtube.com/"),
    ("Wikipedia", "https://www.wikipedia.org/"),
    ("GitHub", "https://github.com/"),
    ("Reddit", "https://www.reddit.com/"),
    ("Gmail", "https://mail.google.com/"),
    ("Outlook", "https://outlook.live.com/"),
];

impl Default for Settings {
    fn default() -> Self {
        Settings { map: SCHEMA.iter().map(|(k, kind, d)| (k.to_string(), default_for(kind, d))).collect(), shields_off: Vec::new(), redirect_block: Vec::new(), redirect_allow: Vec::new(), bookmarks: Vec::new(), shortcuts: Vec::new(), side_sites: Vec::new(), reading: Vec::new(), read: Vec::new() }
    }
}

impl Settings {
    pub fn load() -> Settings {
        let mut s = Settings::default();
        let Ok(text) = std::fs::read_to_string(file()) else { return s };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { return s };
        for (k, kind, _) in SCHEMA {
            if let Some(x) = v.get(*k).and_then(|x| valid(kind, x)) {
                s.map.insert(k.to_string(), x);
            }
        }
        s.upgrade(&v);
        let names = |key: &str| -> Vec<String> { v.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default() };
        s.shields_off = names("shields_off");
        s.redirect_block = names("redirect_block");
        s.redirect_allow = names("redirect_allow");
        if let Some(list) = v.get("bookmarks").and_then(read_list) {
            s.bookmarks = list;
        }
        // Settings from before quick access existed start with the bookmarks that were shown then.
        s.shortcuts = v.get("shortcuts").and_then(read_list).unwrap_or_else(|| s.bookmarks.iter().take(12).cloned().collect());
        s.drop_built_in(&v);
        s.side_sites = v.get("side_sites").and_then(read_list).unwrap_or_default();
        s.side_sites.truncate(MAX_SIDE_SITES);
        s.reading = v.get("reading").and_then(read_list).unwrap_or_default();
        s.read = v.get("read").and_then(read_list).unwrap_or_default();
        if v.get("newtab_sites").is_none() && v.get("newtab_tiles") == Some(&json!(false)) {
            s.map.insert("newtab_sites".into(), json!("off"));
        }
        s
    }

    /// An earlier version saved its own defaults along with your choices. Move those on once; a
    /// choice made after that is kept.
    fn upgrade(&mut self, saved: &Value) {
        let version = saved.get("settings_version").and_then(Value::as_u64).unwrap_or(1);
        // Memory Saver used to be on by default.
        if version < 2 {
            self.map.insert("memory_saver".into(), json!(false));
        }
        // The gaming sidebar used to start with ten apps.
        if version < 3 && self.s("gx_apps") == "messenger,whatsapp,discord,telegram,facebook,instagram,x,twitch,youtube,spotify" {
            self.map.insert("gx_apps".into(), Settings::default().map["gx_apps"].clone());
        }
        // The search engine used to be DuckDuckGo by default.
        if version < 5 && self.s("search") == "duckduckgo" {
            self.map.insert("search".into(), json!("google"));
        }
    }

    /// Takes out once the built-in bookmarks and new tab sites an earlier version saved. Anything
    /// renamed, changed or added by you stays.
    fn drop_built_in(&mut self, saved: &Value) {
        if saved.get("settings_version").and_then(Value::as_u64).unwrap_or(1) < 4 {
            let built_in = |b: &Bookmark| OLD_BUILT_IN.contains(&(b.title.as_str(), b.url.as_str()));
            self.bookmarks.retain(|b| !built_in(b));
            self.shortcuts.retain(|b| !built_in(b));
        }
    }

    /// Adds a quick access site, or changes the one at `orig`. False when the address is not usable.
    pub fn save_shortcut(&mut self, orig: &str, title: &str, url: &str) -> bool {
        let Some(url) = typed_address(url) else { return false };
        let title = title.trim();
        let title: String = if title.is_empty() {
            url.split("//").nth(1).unwrap_or(&url).split('/').next().unwrap_or("").trim_start_matches("www.").to_string()
        } else {
            title.chars().take(80).collect()
        };
        let item = Bookmark { title, url };
        if let Some(i) = self.shortcuts.iter().position(|b| !orig.is_empty() && b.url == orig) {
            self.shortcuts[i] = item;
        } else if !self.is_shortcut(&item.url) && self.shortcuts.len() < MAX_SHORTCUTS {
            self.shortcuts.push(item);
        }
        true
    }

    pub fn is_shortcut(&self, url: &str) -> bool {
        self.shortcuts.iter().any(|b| same_page(&b.url, url))
    }

    pub fn remove_shortcut(&mut self, url: &str) {
        self.shortcuts.retain(|b| !same_page(&b.url, url));
    }

    pub fn move_shortcut(&mut self, from: usize, to: usize) {
        if from < self.shortcuts.len() {
            let b = self.shortcuts.remove(from);
            self.shortcuts.insert(to.min(self.shortcuts.len()), b);
        }
    }

    /// Adds a website to the sidebar; the error says why not, in words for the user. With no title
    /// it is named after its address.
    pub fn add_side_site(&mut self, title: &str, address: &str) -> Result<(), &'static str> {
        const NOT_ONE: &str = "That does not look like a web address.";
        let url = typed_address(address).filter(|u| !crate::pages::is_internal(u)).ok_or(NOT_ONE)?;
        let host = crate::shields::host_of(&url);
        if host.is_empty() {
            return Err(NOT_ONE);
        }
        if self.side_sites.iter().any(|b| same_page(&b.url, &url)) {
            return Err("That site is already on the sidebar.");
        }
        if self.side_sites.len() >= MAX_SIDE_SITES {
            return Err("The sidebar holds up to 8 websites of your own. Remove one first.");
        }
        let title: String = title.trim().chars().filter(|c| !c.is_control()).take(40).collect();
        let title = if title.is_empty() { host.trim_start_matches("www.").to_string() } else { title };
        self.side_sites.push(Bookmark { title, url });
        Ok(())
    }

    pub fn remove_side_site(&mut self, url: &str) {
        self.side_sites.retain(|b| b.url != url);
    }

    pub fn save(&self) {
        let _ = std::fs::create_dir_all(browser_dir());
        let text = serde_json::to_string_pretty(&self.to_json()).unwrap_or_default();
        let tmp = file().with_extension("tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, file());
        }
    }

    pub fn to_json(&self) -> Value {
        let mut m = self.map.clone();
        m.insert("settings_version".into(), json!(5));
        m.insert("shields_off".into(), json!(self.shields_off));
        m.insert("redirect_block".into(), json!(self.redirect_block));
        m.insert("redirect_allow".into(), json!(self.redirect_allow));
        m.insert("bookmarks".into(), list_json(&self.bookmarks));
        m.insert("shortcuts".into(), list_json(&self.shortcuts));
        m.insert("side_sites".into(), list_json(&self.side_sites));
        m.insert("reading".into(), list_json(&self.reading));
        m.insert("read".into(), list_json(&self.read));
        Value::Object(m)
    }

    pub fn b(&self, key: &str) -> bool {
        self.map.get(key).and_then(Value::as_bool).unwrap_or(false)
    }
    pub fn s(&self, key: &str) -> &str {
        self.map.get(key).and_then(Value::as_str).unwrap_or("")
    }
    pub fn n(&self, key: &str) -> i64 {
        self.map.get(key).and_then(Value::as_i64).unwrap_or(0)
    }

    /// Changes one setting by name; false when the name or the value is not allowed.
    pub fn set_any(&mut self, key: &str, value: &Value) -> bool {
        let Some((_, kind, _)) = SCHEMA.iter().find(|(k, _, _)| *k == key) else { return false };
        let Some(v) = valid(kind, value) else { return false };
        self.map.insert(key.to_string(), v);
        true
    }

    /// Puts every setting back to its default (bookmarks are kept, and so is the password lock,
    /// which only Windows Hello may remove).
    pub fn reset(&mut self) {
        let d = Settings::default();
        let lock = self.b("password_lock");
        self.map = d.map;
        self.map.insert("password_lock".into(), json!(lock));
        self.shields_off.clear();
        self.redirect_block.clear();
        self.redirect_allow.clear();
    }

    /// Puts a page first on the reading list; one already read goes back to unread.
    pub fn read_later(&mut self, title: &str, url: &str) -> bool {
        if !is_web_url(url) || crate::pages::is_internal(url) {
            return false;
        }
        self.forget_reading(url);
        let title: String = title.trim().chars().filter(|c| !c.is_control()).take(120).collect();
        let title = if title.is_empty() { crate::shields::host_of(url).trim_start_matches("www.").to_string() } else { title };
        self.reading.insert(0, Bookmark { title, url: url.to_string() });
        self.reading.truncate(MAX_READING);
        true
    }

    pub fn in_reading(&self, url: &str) -> bool {
        self.reading.iter().any(|b| same_page(&b.url, url))
    }

    pub fn forget_reading(&mut self, url: &str) {
        self.reading.retain(|b| !same_page(&b.url, url));
        self.read.retain(|b| !same_page(&b.url, url));
    }

    /// Moves a page between "unread" and "read".
    pub fn set_read(&mut self, url: &str, read: bool) {
        let (from, to) = if read { (&mut self.reading, &mut self.read) } else { (&mut self.read, &mut self.reading) };
        if let Some(i) = from.iter().position(|b| same_page(&b.url, url)) {
            let page = from.remove(i);
            to.insert(0, page);
            to.truncate(MAX_READING);
        }
    }

    pub fn is_bookmarked(&self, url: &str) -> bool {
        self.bookmarks.iter().any(|b| same_page(&b.url, url))
    }

    pub fn shields_on(&self, host: &str) -> bool {
        !self.shields_off.iter().any(|h| h == host)
    }

    pub fn search_url(&self, query: &str) -> String {
        let q: String = url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
        if self.s("search") == "custom" {
            let t = self.s("custom_search");
            if is_web_url(t) && t.contains("%s") {
                return t.replace("%s", &q);
            }
        }
        let base = ENGINES.iter().find(|(n, _, _)| *n == self.s("search")).map(|(_, _, u)| *u).unwrap_or(ENGINES[0].2);
        format!("{base}{q}")
    }

    pub fn engine_name(&self) -> String {
        if self.s("search") == "custom" {
            return "your search engine".into();
        }
        ENGINES.iter().find(|(n, _, _)| *n == self.s("search")).map(|(_, name, _)| name.to_string()).unwrap_or_else(|| "Google".into())
    }

    pub fn home_url(&self) -> String {
        let h = self.s("home_page");
        if is_web_url(h) { h.to_string() } else { crate::NEWTAB.to_string() }
    }
}

/// (id, name, query URL prefix)
pub const ENGINES: &[(&str, &str, &str)] = &[
    ("google", "Google", "https://www.google.com/search?q="),
    ("duckduckgo", "DuckDuckGo", "https://duckduckgo.com/?q="),
    ("brave", "Brave Search", "https://search.brave.com/search?q="),
    ("startpage", "Startpage", "https://www.startpage.com/do/search?q="),
    ("bing", "Bing", "https://www.bing.com/search?q="),
];

pub fn is_web_url(u: &str) -> bool {
    u.starts_with("https://") || u.starts_with("http://")
}

fn same_page(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// Turns what the user typed in the address bar into a URL: a web address, or a search.
pub fn resolve_input(text: &str, settings: &Settings) -> String {
    let t = text.trim();
    if t.is_empty() {
        return crate::NEWTAB.to_string();
    }
    if is_web_url(t) {
        return t.to_string();
    }
    let lower = t.to_lowercase();
    if let Some(page) = lower.strip_prefix("aeronix://") {
        let (name, frag) = match page.split_once('#') {
            Some((n, f)) => (n, Some(f)),
            None => (page, None),
        };
        return match name.trim_end_matches('/') {
            "settings" => match frag {
                Some(f) if f.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') => format!("{}#{f}", crate::SETTINGS),
                _ => crate::SETTINGS.to_string(),
            },
            "history" => crate::HISTORY.to_string(),
            "arcade" | "games" => crate::ARCADE.to_string(),
            _ => crate::NEWTAB.to_string(),
        };
    }
    // Looks like a host name (with optional port and path) and has no spaces.
    let host_part = t.split(['/', '?', '#']).next().unwrap_or("");
    let host_only = host_part.split(':').next().unwrap_or("");
    let looks_like_host = !t.contains(' ')
        && (host_only.eq_ignore_ascii_case("localhost")
            || host_only.parse::<std::net::Ipv4Addr>().is_ok()
            || (host_only.contains('.')
                && !host_only.starts_with('.')
                && !host_only.ends_with('.')
                && host_only.rsplit('.').next().map(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())).unwrap_or(false)));
    if looks_like_host {
        let local = host_only.eq_ignore_ascii_case("localhost") || host_only.parse::<std::net::Ipv4Addr>().map(|ip| ip.is_private() || ip.is_loopback()).unwrap_or(false);
        return format!("{}://{t}", if local { "http" } else { "https" });
    }
    settings.search_url(t)
}

/// An address typed into a form ("youtube.com" becomes https://youtube.com), or None.
pub fn typed_address(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() || t.chars().count() > 2000 || t.contains(char::is_whitespace) {
        None
    } else if is_web_url(t) {
        Some(t.to_string())
    } else if t.contains("://") || !t.contains('.') {
        None
    } else {
        Some(format!("https://{t}"))
    }
}

// ---------------------------------------------------------------- recently visited
// Kept only while the user has chosen "Recently visited" for the new tab page.

fn recent_file() -> PathBuf {
    browser_dir().join("recent.json")
}

pub fn load_recent() -> Vec<Bookmark> {
    std::fs::read_to_string(recent_file()).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).and_then(|v| read_list(&v)).unwrap_or_default()
}

pub fn save_recent(list: &[Bookmark]) {
    if list.is_empty() {
        let _ = std::fs::remove_file(recent_file());
    } else {
        let _ = std::fs::create_dir_all(browser_dir());
        let _ = std::fs::write(recent_file(), list_json(list).to_string());
    }
}

/// Puts a visited page first; one entry per site.
pub fn add_recent(list: &mut Vec<Bookmark>, title: &str, url: &str) {
    let host = crate::shields::host_of(url);
    if host.is_empty() {
        return;
    }
    list.retain(|b| crate::shields::host_of(&b.url) != host);
    let title = if title.trim().is_empty() { host.trim_start_matches("www.").to_string() } else { title.trim().chars().take(80).collect() };
    list.insert(0, Bookmark { title, url: url.to_string() });
    list.truncate(MAX_RECENT);
}

// ---------------------------------------------------------------- session

/// `groups` are (name, colour, collapsed); a tab's number is which of them it is in, from 1, or 0.
pub fn save_session(tabs: &[(String, bool, usize)], active: usize, groups: &[(String, &str, bool)]) {
    let _ = std::fs::create_dir_all(browser_dir());
    let v = json!({
        "active": active,
        "tabs": tabs.iter().map(|(u, p, g)| json!({"u": u, "p": p, "g": g})).collect::<Vec<_>>(),
        "groups": groups.iter().map(|(n, c, f)| json!({"n": n, "c": c, "f": f})).collect::<Vec<_>>(),
    });
    let _ = std::fs::write(session_file(), v.to_string());
}

/// Tabs open when the browser was last closed: (url, pinned, group), which one was active, and the
/// groups (name, colour, collapsed).
#[allow(clippy::type_complexity)]
pub fn load_session() -> (Vec<(String, bool, usize)>, usize, Vec<(String, String, bool)>) {
    let Ok(text) = std::fs::read_to_string(session_file()) else { return Default::default() };
    let Ok(v) = serde_json::from_str::<Value>(&text) else { return Default::default() };
    let tabs: Vec<(String, bool, usize)> = v
        .get("tabs")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|t| {
                    let u = t.get("u")?.as_str()?.to_string();
                    (is_web_url(&u) || u.starts_with("https://aeronix.")).then(|| (u, t.get("p").and_then(Value::as_bool).unwrap_or(false), t.get("g").and_then(Value::as_u64).unwrap_or(0) as usize))
                })
                .take(60)
                .collect()
        })
        .unwrap_or_default();
    let groups = v
        .get("groups")
        .and_then(Value::as_array)
        .map(|a| {
            let text = |g: &Value, k: &str| g.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            a.iter().take(60).map(|g| (text(g, "n"), text(g, "c"), g.get("f").and_then(Value::as_bool).unwrap_or(false))).collect()
        })
        .unwrap_or_default();
    (tabs, v.get("active").and_then(Value::as_u64).unwrap_or(0) as usize, groups)
}

// ---------------------------------------------------------------- bookmark import

fn collect(node: &Value, out: &mut Vec<Bookmark>) {
    match node.get("type").and_then(Value::as_str) {
        Some("url") => {
            if let Some(url) = node.get("url").and_then(Value::as_str).filter(|u| is_web_url(u)) {
                let title = node.get("name").and_then(Value::as_str).filter(|t| !t.is_empty()).unwrap_or(url).to_string();
                out.push(Bookmark { title, url: url.to_string() });
            }
        }
        _ => {
            if let Some(kids) = node.get("children").and_then(Value::as_array) {
                for k in kids {
                    collect(k, out);
                }
            }
        }
    }
}

/// Reads the bookmarks of Brave, Chrome or Edge on this PC (only when the user asks for it).
pub fn read_bookmarks_of(browser: &str) -> Result<Vec<Bookmark>, String> {
    let local = aeronix_core::paths::local_app_data();
    let (name, path) = match browser {
        "brave" => ("Brave", local.join(r"BraveSoftware\Brave-Browser\User Data\Default\Bookmarks")),
        "chrome" => ("Chrome", local.join(r"Google\Chrome\User Data\Default\Bookmarks")),
        "edge" => ("Edge", local.join(r"Microsoft\Edge\User Data\Default\Bookmarks")),
        _ => return Err("Unknown browser.".into()),
    };
    let text = std::fs::read_to_string(&path).map_err(|_| format!("No {name} bookmarks were found on this PC."))?;
    let v: Value = serde_json::from_str(&text).map_err(|_| format!("The {name} bookmarks file could not be read."))?;
    let mut out = Vec::new();
    if let Some(roots) = v.get("roots").and_then(Value::as_object) {
        for key in ["bookmark_bar", "other", "synced"] {
            if let Some(r) = roots.get(key) {
                collect(r, &mut out);
            }
        }
    }
    Ok(out)
}

impl Settings {
    /// Adds bookmarks that are not saved yet. Returns how many were new.
    pub fn merge_bookmarks(&mut self, list: Vec<Bookmark>) -> usize {
        let mut added = 0;
        for b in list {
            if self.bookmarks.len() >= 500 {
                break;
            }
            if !self.is_bookmarked(&b.url) {
                self.bookmarks.push(b);
                added += 1;
            }
        }
        added
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_bar() {
        let s = Settings::default();
        assert_eq!(resolve_input("example.com", &s), "https://example.com");
        assert_eq!(resolve_input("example.com/a b", &s), s.search_url("example.com/a b"));
        assert_eq!(resolve_input("localhost:8080", &s), "http://localhost:8080");
        assert_eq!(resolve_input("192.168.1.1", &s), "http://192.168.1.1");
        assert!(resolve_input("rust language", &s).starts_with("https://www.google.com/search?q=rust+language"));
        assert_eq!(resolve_input("http://x.org", &s), "http://x.org");
        assert_eq!(resolve_input("aeronix://settings", &s), crate::SETTINGS);
        assert_eq!(resolve_input("aeronix://history", &s), crate::HISTORY);
        assert_eq!(resolve_input("aeronix://arcade", &s), crate::ARCADE);
        assert_eq!(resolve_input("aeronix://settings#shields", &s), format!("{}#shields", crate::SETTINGS));
    }
    #[test]
    fn quick_access_and_recent() {
        let mut s = Settings::default();
        s.shortcuts.clear();
        assert!(s.save_shortcut("", "", "youtube.com"));
        assert_eq!(s.shortcuts[0], Bookmark { title: "youtube.com".into(), url: "https://youtube.com".into() });
        assert!(s.save_shortcut("", "again", "https://youtube.com/"));
        assert_eq!(s.shortcuts.len(), 1);
        assert!(s.save_shortcut("https://youtube.com", "Tube", "youtube.com"));
        assert_eq!(s.shortcuts[0].title, "Tube");
        assert!(!s.save_shortcut("", "x", "javascript:alert(1)"));
        assert!(!s.save_shortcut("", "x", "file://c/x.txt"));
        let mut r = Vec::new();
        add_recent(&mut r, "A", "https://a.com/1");
        add_recent(&mut r, "B", "https://b.com/");
        add_recent(&mut r, "A2", "https://a.com/2");
        assert_eq!(r.iter().map(|b| b.title.as_str()).collect::<Vec<_>>(), ["A2", "B"]);
    }
    #[test]
    fn reading_list() {
        let mut s = Settings::default();
        assert!(s.read_later("One", "https://a.test/1"));
        assert!(s.read_later("", "https://www.b.test/"));
        assert!(!s.read_later("x", "javascript:alert(1)"));
        assert!(!s.read_later("x", "https://aeronix.settings/"));
        assert_eq!(s.reading.iter().map(|b| b.title.as_str()).collect::<Vec<_>>(), ["b.test", "One"]);
        s.set_read("https://a.test/1", true);
        assert!(!s.in_reading("https://a.test/1"));
        assert_eq!(s.read[0].title, "One");
        // Saving it again makes it unread, once.
        assert!(s.read_later("One again", "https://a.test/1"));
        assert!(s.read.is_empty());
        assert_eq!(s.reading.len(), 2);
        s.forget_reading("https://www.b.test");
        assert_eq!(s.to_json()["reading"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn settings_validation() {
        let mut s = Settings::default();
        assert!(s.set_any("accent", &json!("#ff00aa")));
        assert!(!s.set_any("accent", &json!("red")));
        assert!(!s.set_any("theme", &json!("neon")));
        assert!(s.set_any("tab_width", &json!(9999)));
        assert_eq!(s.n("tab_width"), 320);
        assert!(!s.set_any("not_a_setting", &json!(true)));
        assert!(!s.b("memory_saver"));
        assert!(s.set_any("newtab_background", &json!("live-snow")));
        assert!(s.set_any("search", &json!("custom")));
        s.set_any("custom_search", &json!("https://example.com/?q=%s"));
        assert_eq!(s.search_url("a b"), "https://example.com/?q=a+b");
    }

    #[test]
    fn own_sidebar_sites_are_checked_and_limited() {
        let mut s = Settings::default();
        assert!(s.add_side_site("", "www.example.com").is_ok());
        assert_eq!(s.side_sites[0], Bookmark { title: "example.com".into(), url: "https://www.example.com".into() });
        assert!(s.add_side_site("Again", "https://www.example.com/").is_err());
        for bad in ["", "two words", "nodot", "file:///c:/x.txt", "https://aeronix.settings/"] {
            assert!(s.add_side_site("", bad).is_err(), "{bad}");
        }
        for i in 1..MAX_SIDE_SITES {
            assert!(s.add_side_site("x", &format!("site{i}.test")).is_ok());
        }
        assert!(s.add_side_site("", "onemore.test").is_err());
        s.remove_side_site("https://www.example.com");
        assert_eq!(s.side_sites.len(), MAX_SIDE_SITES - 1);
        assert_eq!(s.to_json()["side_sites"].as_array().unwrap().len(), MAX_SIDE_SITES - 1);
    }

    #[test]
    fn built_in_bookmarks_are_gone() {
        let fresh = Settings::default();
        assert!(fresh.bookmarks.is_empty() && fresh.shortcuts.is_empty());
        let mark = |t: &str, u: &str| Bookmark { title: t.into(), url: u.into() };
        let saved = vec![mark("YouTube", "https://www.youtube.com/"), mark("My videos", "https://www.youtube.com/"), mark("Gmail", "https://mail.google.com/"), mark("News", "https://news.test/")];
        let kept = |version: u64| {
            let mut s = Settings::default();
            s.bookmarks = saved.clone();
            s.shortcuts = saved.clone();
            s.drop_built_in(&json!({"settings_version": version}));
            assert_eq!(s.bookmarks, s.shortcuts);
            s.bookmarks.iter().map(|b| b.title.clone()).collect::<Vec<_>>()
        };
        assert_eq!(kept(3), ["My videos", "News"]);
        assert_eq!(kept(4), ["YouTube", "My videos", "Gmail", "News"], "added again afterwards, so they stay");
    }

    #[test]
    fn google_replaces_the_old_default_search_once() {
        let upgraded = |engine: &str, version: u64| {
            let mut s = Settings::default();
            s.set_any("search", &json!(engine));
            s.upgrade(&json!({"settings_version": version}));
            s.s("search").to_string()
        };
        assert_eq!(Settings::default().s("search"), "google");
        assert_eq!(upgraded("duckduckgo", 4), "google");
        assert_eq!(upgraded("duckduckgo", 5), "duckduckgo", "chosen afterwards, so it stays");
        assert_eq!(upgraded("brave", 4), "brave", "an engine you picked stays");
    }

    #[test]
    fn old_default_apps_are_replaced_once() {
        let old = "messenger,whatsapp,discord,telegram,facebook,instagram,x,twitch,youtube,spotify";
        let upgraded = |apps: &str, version: u64| {
            let mut s = Settings::default();
            s.set_any("gx_apps", &json!(apps));
            s.upgrade(&json!({"settings_version": version}));
            s.s("gx_apps").to_string()
        };
        assert_eq!(upgraded(old, 2), "messenger,whatsapp,discord");
        assert_eq!(upgraded(old, 3), old, "chosen again afterwards, so it stays");
        assert_eq!(upgraded("steam,x", 2), "steam,x", "a list you picked stays");
    }
}
