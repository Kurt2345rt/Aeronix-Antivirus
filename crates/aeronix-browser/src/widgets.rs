//! Weather, news and holidays for the new tab page.
//!
//! Nothing is asked for until you choose a place, a news source or a holiday country. The browser
//! itself makes the requests, without cookies or anything about you: weather from open-meteo.com,
//! headlines from the news sites' own feeds and holidays from date.nager.at. The page loads the
//! pictures that go with the headlines.

#[cfg(windows)]
use std::io::Read;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

// The phone browser builds this file too: it downloads with Android and has no Windows window.
#[cfg(windows)]
use crate::{App, Ev};
#[cfg(target_os = "android")]
use crate::java::get;

/// id, name, group, feed. The ids are also listed in store.rs (NEWS), which the settings check.
pub const SOURCES: &[(&str, &str, &str, &str)] = &[
    ("bbc", "BBC News", "World", "https://feeds.bbci.co.uk/news/world/rss.xml"),
    ("aljazeera", "Al Jazeera", "World", "https://www.aljazeera.com/xml/rss/all.xml"),
    ("npr", "NPR", "World", "https://feeds.npr.org/1001/rss.xml"),
    ("guardian", "The Guardian", "World", "https://www.theguardian.com/world/rss"),
    ("verge", "The Verge", "Tech", "https://www.theverge.com/rss/index.xml"),
    ("ars", "Ars Technica", "Tech", "https://feeds.arstechnica.com/arstechnica/index"),
    ("bleeping", "BleepingComputer", "Security", "https://www.bleepingcomputer.com/feed/"),
    ("ign", "IGN", "Games", "https://feeds.feedburner.com/ign/all"),
    ("pcgamer", "PC Gamer", "Games", "https://www.pcgamer.com/rss/"),
    ("gamespot", "GameSpot", "Games", "https://www.gamespot.com/feeds/mashup/"),
    ("bbcsport", "BBC Sport", "Sports", "https://feeds.bbci.co.uk/sport/rss.xml"),
    ("espn", "ESPN", "Sports", "https://www.espn.com/espn/rss/news"),
];

/// How long an answer is used before asking again, and how soon a failed one is retried.
const FRESH: Duration = Duration::from_secs(15 * 60);
const RETRY: Duration = Duration::from_secs(45);
/// Holidays hardly ever change.
const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// Headlines kept from each source, and in total.
const PER_SOURCE: usize = 8;
const IN_ALL: usize = 36;

/// One kind of answer: what was asked, when, and what came back.
#[derive(Default)]
pub struct Cached {
    key: String,
    at: Option<Instant>,
    busy: String,
    value: Value,
}

impl Cached {
    /// Should `key` be asked for now?
    fn wanted(&self, key: &str, fresh: Duration) -> bool {
        if key.is_empty() || self.busy == key {
            return false;
        }
        let keep = if self.value.get("error").is_some() { RETRY } else { fresh };
        self.key != key || self.at.is_none_or(|t| t.elapsed() > keep)
    }

    fn answered(&mut self, key: String, value: Value) {
        if self.busy == key {
            self.busy.clear();
        }
        // A refresh that failed keeps what was there.
        if !(value.get("error").is_some() && self.key == key && self.value.get("error").is_none() && !self.value.is_null()) {
            self.value = value;
        }
        self.key = key;
        self.at = Some(Instant::now());
    }
}

#[derive(Default)]
pub struct Widgets {
    pub weather: Cached,
    pub news: Cached,
    pub holidays: Cached,
}

#[cfg(windows)]
fn get(url: &str) -> Option<String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(12)).user_agent("AeronixBrowser").build();
    let mut body = Vec::new();
    agent.get(url).call().ok()?.into_reader().take(3 << 20).read_to_end(&mut body).ok()?;
    Some(String::from_utf8_lossy(&body).into_owned())
}

// ---------------------------------------------------------------- weather

/// "latitude,longitude,name" as saved in the settings.
fn place(text: &str) -> Option<(f64, f64, &str)> {
    let mut parts = text.splitn(3, ',');
    let lat: f64 = parts.next()?.trim().parse().ok()?;
    let lon: f64 = parts.next()?.trim().parse().ok()?;
    ((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)).then(|| (lat, lon, parts.next().unwrap_or("My location").trim()))
}

fn read_weather(body: &str, name: &str, unit: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(body).ok()?;
    let now = v.get("current")?;
    let round = |x: &Value| x.as_f64().map(|n| n.round() as i64);
    let daily = v.get("daily")?;
    let days: Vec<Value> = daily["time"].as_array()?.iter().enumerate().map(|(i, date)| {
        json!({"date": date, "code": daily["weather_code"][i], "max": round(&daily["temperature_2m_max"][i]), "min": round(&daily["temperature_2m_min"][i])})
    }).collect();
    Some(json!({
        "place": name, "unit": unit,
        "temp": round(&now["temperature_2m"])?, "feels": round(&now["apparent_temperature"]), "code": now["weather_code"],
        "humidity": round(&now["relative_humidity_2m"]), "wind": round(&now["wind_speed_10m"]), "day": now["is_day"], "days": days,
    }))
}

fn weather(saved: &str, unit: &str) -> Value {
    let failed = json!({"error": "Weather is not available right now."});
    let Some((lat, lon, name)) = place(saved) else { return failed };
    let scale = if unit == "f" { "fahrenheit" } else { "celsius" };
    let url = format!(
        "https://api.open-meteo.com/v1/forecast?latitude={lat:.2}&longitude={lon:.2}&current=temperature_2m,apparent_temperature,relative_humidity_2m,weather_code,wind_speed_10m,is_day\
         &daily=weather_code,temperature_2m_max,temperature_2m_min&forecast_days=4&timezone=auto&temperature_unit={scale}"
    );
    get(&url).and_then(|body| read_weather(&body, name, unit)).unwrap_or(failed)
}

/// Cities matching what was typed.
fn places(text: &str) -> Value {
    let q: String = url::form_urlencoded::byte_serialize(text.as_bytes()).collect();
    let Some(v) = get(&format!("https://geocoding-api.open-meteo.com/v1/search?name={q}&count=5&language=en&format=json")).and_then(|b| serde_json::from_str::<Value>(&b).ok()) else {
        return json!({"error": "Could not search. Check your internet connection."});
    };
    let found: Vec<Value> = v["results"].as_array().into_iter().flatten().filter_map(|r| {
        let name: String = r["name"].as_str()?.chars().filter(|c| !c.is_control() && *c != ',').take(40).collect();
        let more: Vec<&str> = [r["admin1"].as_str(), r["country"].as_str()].into_iter().flatten().collect();
        let code = r["country_code"].as_str().filter(|c| country(c)).unwrap_or("");
        // "DE-BY|Bavaria": the city's own holidays.
        let region = region_of(code, r["admin1"].as_str().unwrap_or("")).map(|(id, name)| format!("{id}|{name}")).unwrap_or_default();
        Some(json!({"name": name, "more": more.join(", "), "country": code, "region": region, "value": format!("{:.2},{:.2},{name}", r["latitude"].as_f64()?, r["longitude"].as_f64()?)}))
    }).collect();
    json!({"found": found})
}

// ---------------------------------------------------------------- news

/// Feeds often write "&amp;#8217;" inside text; this turns what is left into the real letters.
fn plain(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest.find(';').filter(|e| *e <= 9);
        let letter = end.and_then(|e| match &rest[1..e] {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            n => n.strip_prefix("#x").and_then(|h| u32::from_str_radix(h, 16).ok()).or_else(|| n.strip_prefix('#').and_then(|d| d.parse().ok())).and_then(char::from_u32),
        });
        match (letter, end) {
            (Some(c), Some(e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn seconds(date: &str) -> i64 {
    let date = date.trim();
    chrono::DateTime::parse_from_rfc2822(date).or_else(|_| chrono::DateTime::parse_from_rfc3339(date)).map(|d| d.timestamp()).unwrap_or(0)
}

/// Only https pictures are shown; the page would not load others.
fn secure(url: &str) -> Option<String> {
    let url = url.trim();
    let url = url.strip_prefix("http://").map_or_else(|| url.to_string(), |rest| format!("https://{rest}"));
    (url.starts_with("https://") && url.len() <= 600 && !url.chars().any(|c| c.is_whitespace() || c.is_control())).then_some(url)
}

/// The first photo written into a story's own text.
fn first_img(html: &str) -> Option<String> {
    let mut rest = html;
    while let Some(i) = rest.find("<img") {
        rest = &rest[i + 4..];
        let tag = &rest[..rest.find('>').unwrap_or(rest.len())];
        // One dot pictures are counters, not photos.
        if tag.contains("width=\"1\"") || tag.contains("height=\"1\"") {
            continue;
        }
        let found = tag.split_once("src=").and_then(|(_, after)| {
            let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            secure(&plain(after[1..].split(quote).next()?))
        });
        if found.is_some() {
            return found;
        }
    }
    None
}

/// The picture that belongs to a headline, when the feed has one.
fn picture(item: roxmltree::Node) -> Option<String> {
    let is_photo = |n: &roxmltree::Node, url: &str| {
        let path = url.split('?').next().unwrap_or("").to_ascii_lowercase();
        n.attribute("medium") == Some("image") || n.attribute("type").is_some_and(|t| t.starts_with("image/")) || [".jpg", ".jpeg", ".png", ".webp"].iter().any(|e| path.ends_with(e))
    };
    // <media:thumbnail>, <media:content> and <enclosure>: the smallest that is still sharp enough.
    let mut named: Vec<(u32, &str)> = item
        .descendants()
        .filter_map(|n| {
            let (name, url) = (n.tag_name().name(), n.attribute("url")?);
            (name == "thumbnail" || (matches!(name, "content" | "enclosure") && is_photo(&n, url))).then(|| (n.attribute("width").and_then(|w| w.parse().ok()).unwrap_or(0), url))
        })
        .collect();
    named.sort_by_key(|&(width, _)| match width {
        0 => (1, 0),
        w if w >= 140 => (0, w),
        w => (2, u32::MAX - w),
    });
    named.iter().find_map(|(_, url)| secure(url)).or_else(|| {
        item.children()
            .filter(|c| matches!(c.tag_name().name(), "description" | "encoded" | "content" | "summary"))
            .find_map(|c| first_img(&c.descendants().filter(|d| d.is_text()).filter_map(|d| d.text()).collect::<String>()))
    })
}

/// Headlines from an RSS or Atom feed.
fn read_feed(xml: &str, source: &str) -> Vec<Value> {
    // roxmltree refuses documents with a DTD, so a feed cannot pull in anything else.
    let Ok(doc) = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}').trim_start()) else { return Vec::new() };
    let all_text = |n: roxmltree::Node| n.descendants().filter(|d| d.is_text()).filter_map(|d| d.text()).collect::<String>();
    doc.descendants()
        .filter(|n| matches!(n.tag_name().name(), "item" | "entry"))
        .filter_map(|item| {
            let child = |name: &str| item.children().find(|c| c.tag_name().name() == name);
            let title: String = plain(&all_text(child("title")?)).chars().take(180).collect();
            let link = item.children().filter(|c| c.tag_name().name() == "link").find_map(|c| {
                let text = all_text(c).trim().to_string();
                if !text.is_empty() {
                    return Some(text);
                }
                matches!(c.attribute("rel"), None | Some("alternate")).then(|| c.attribute("href").map(str::to_string)).flatten()
            })?;
            let time = ["pubDate", "published", "updated", "date"].iter().find_map(|n| child(n)).map(|n| seconds(&all_text(n))).unwrap_or(0);
            (!title.is_empty() && crate::store::is_web_url(&link)).then(|| json!({"title": title, "url": link, "source": source, "time": time, "image": picture(item)}))
        })
        .take(PER_SOURCE)
        .collect()
}

/// The newest of every source first, then the second newest of each, and so on, so a site that
/// posts all day does not push the others out.
fn take_turns(sources: Vec<Vec<Value>>) -> Vec<Value> {
    let newest = |i: &Value| -i["time"].as_i64().unwrap_or(0);
    let mut ranked: Vec<(usize, Value)> = Vec::new();
    for mut one in sources {
        one.sort_by_key(newest);
        ranked.extend(one.into_iter().enumerate());
    }
    ranked.sort_by_key(|(turn, item)| (*turn, newest(item)));
    ranked.into_iter().map(|(_, item)| item).take(IN_ALL).collect()
}

fn news(chosen: &str) -> Value {
    let threads: Vec<_> = SOURCES
        .iter()
        .filter(|(id, ..)| chosen.split(',').any(|c| c == *id))
        .map(|&(_, name, _, feed)| std::thread::spawn(move || get(feed).map(|xml| read_feed(&xml, name)).unwrap_or_default()))
        .collect();
    let items = take_turns(threads.into_iter().map(|t| t.join().unwrap_or_default()).collect());
    if items.is_empty() {
        return json!({"error": "The news could not be loaded right now."});
    }
    json!({"items": items})
}

// ---------------------------------------------------------------- holidays

/// The parts of a country that date.nager.at gives holidays of their own, with the names the city
/// search uses for them.
const REGIONS: &str = "US-AL Alabama|US-AK Alaska|US-AZ Arizona|US-AR Arkansas|US-CA California|US-CO Colorado|US-CT Connecticut|US-DE Delaware|US-DC District of Columbia|US-FL Florida|US-GA Georgia|US-HI Hawaii|US-ID Idaho|US-IL Illinois|US-IN Indiana|US-IA Iowa|US-KS Kansas|US-KY Kentucky|US-LA Louisiana|US-ME Maine|US-MD Maryland|US-MA Massachusetts|US-MI Michigan|US-MN Minnesota|US-MS Mississippi|US-MO Missouri|US-MT Montana|US-NE Nebraska|US-NV Nevada|US-NH New Hampshire|US-NJ New Jersey|US-NM New Mexico|US-NY New York|US-NC North Carolina|US-ND North Dakota|US-OH Ohio|US-OK Oklahoma|US-OR Oregon|US-PA Pennsylvania|US-RI Rhode Island|US-SC South Carolina|US-SD South Dakota|US-TN Tennessee|US-TX Texas|US-UT Utah|US-VT Vermont|US-VA Virginia|US-WA Washington|US-WV West Virginia|US-WI Wisconsin|US-WY Wyoming\
|DE-BW Baden Wurttemberg|DE-BY Bavaria|DE-BE Berlin/Land Berlin|DE-BB Brandenburg|DE-HB Bremen|DE-HH Hamburg|DE-HE Hesse|DE-MV Mecklenburg Vorpommern/Mecklenburg Western Pomerania|DE-NI Lower Saxony|DE-NW North Rhine Westphalia|DE-RP Rhineland Palatinate|DE-SL Saarland|DE-SN Saxony|DE-ST Saxony Anhalt|DE-SH Schleswig Holstein|DE-TH Thuringia\
|GB-ENG England|GB-SCT Scotland|GB-WLS Wales|GB-NIR Northern Ireland\
|AU-ACT Australian Capital Territory|AU-NSW New South Wales|AU-NT Northern Territory|AU-QLD Queensland|AU-SA South Australia|AU-TAS Tasmania|AU-VIC Victoria|AU-WA Western Australia\
|CA-AB Alberta|CA-BC British Columbia|CA-MB Manitoba|CA-NB New Brunswick|CA-NL Newfoundland and Labrador|CA-NS Nova Scotia|CA-NT Northwest Territories|CA-NU Nunavut|CA-ON Ontario|CA-PE Prince Edward Island|CA-QC Quebec|CA-SK Saskatchewan|CA-YT Yukon\
|CH-AG Aargau|CH-AI Appenzell Innerrhoden|CH-AR Appenzell Ausserrhoden|CH-BE Bern|CH-BL Basel Landschaft/Basel Country|CH-BS Basel City/Basel Stadt|CH-FR Fribourg|CH-GE Geneva|CH-GL Glarus|CH-GR Grisons/Graubunden|CH-JU Jura|CH-LU Lucerne|CH-NE Neuchatel|CH-NW Nidwalden|CH-OW Obwalden|CH-SG Saint Gallen/St. Gallen|CH-SH Schaffhausen|CH-SO Solothurn|CH-SZ Schwyz|CH-TG Thurgau|CH-TI Ticino|CH-UR Uri|CH-VD Vaud|CH-VS Valais|CH-ZG Zug|CH-ZH Zurich\
|ES-AN Andalusia|ES-AR Aragon|ES-AS Asturias|ES-CB Cantabria|ES-CL Castille and Leon|ES-CM Castille La Mancha|ES-CN Canary Islands|ES-CT Catalonia|ES-EX Extremadura|ES-GA Galicia|ES-IB Balearic Islands|ES-MC Murcia|ES-MD Madrid|ES-NC Navarre|ES-PV Basque Country|ES-RI La Rioja|ES-VC Valencia/Valencian Community\
|AT-1 Burgenland|AT-2 Carinthia|AT-3 Lower Austria|AT-4 Upper Austria|AT-5 Salzburg|AT-6 Styria|AT-7 Tyrol|AT-8 Vorarlberg|AT-9 Vienna\
|NZ-AUK Auckland|NZ-BOP Bay of Plenty|NZ-CAN Canterbury|NZ-CIT Chatham Islands|NZ-GIS Gisborne|NZ-HKB Hawke's Bay|NZ-MBH Marlborough|NZ-MWT Manawatu Wanganui/Manawatu Whanganui|NZ-NSN Nelson|NZ-NTL Northland|NZ-OTA Otago|NZ-STL Southland|NZ-TKI Taranaki|NZ-WGN Wellington|NZ-WKO Waikato|NZ-WTC West Coast";

/// A region name without accents, hyphens or words such as "State of".
fn simple(name: &str) -> String {
    let mut out: String = name
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            '\u{e4}' | '\u{e2}' | '\u{e1}' | '\u{101}' => Some('a'),
            '\u{f6}' | '\u{f4}' | '\u{f3}' => Some('o'),
            '\u{fc}' | '\u{fa}' | '\u{16b}' => Some('u'),
            '\u{e9}' | '\u{e8}' => Some('e'),
            '\u{ed}' => Some('i'),
            '\'' | '\u{2019}' | '.' => None,
            '-' => Some(' '),
            c => Some(c),
        })
        .collect();
    for words in ["state of ", "canton of ", "canton ", "free hanseatic city of ", "free and hanseatic city of ", "free state of ", "autonomous community of ", "principality of ", "region of "] {
        out = out.strip_prefix(words).map(str::to_string).unwrap_or(out);
    }
    out.trim_end_matches(" region").trim_end_matches(" canton").trim().to_string()
}

/// The region code and name for a city search result, when that region has holidays of its own.
fn region_of(code: &str, admin: &str) -> Option<(&'static str, &'static str)> {
    let wanted = simple(admin);
    REGIONS.split('|').find_map(|entry| {
        let (region, names) = entry.split_once(' ')?;
        let fits = region.strip_prefix(code).is_some_and(|r| r.starts_with('-')) && names.split('/').any(|n| simple(n) == wanted);
        fits.then(|| (region, names.split('/').next().unwrap_or(names)))
    })
}
/// Two capital letters, such as "PH".
fn country(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())
}

/// The country Windows is set to. It stays on this PC unless holidays are asked for.
#[cfg(windows)]
fn windows_region() -> String {
    let mut name = [0u16; 8];
    // The count includes the closing zero.
    let length = unsafe { windows::Win32::Globalization::GetUserDefaultGeoName(&mut name) };
    let code = String::from_utf16_lossy(&name[..(length.clamp(1, 8) - 1) as usize]);
    if country(&code) { code } else { String::new() }
}

fn read_holidays(body: &str) -> Option<Vec<Value>> {
    let list: Vec<Value> = serde_json::from_str(body).ok()?;
    let text = |v: &Value| v.as_str().unwrap_or("").chars().filter(|c| !c.is_control()).take(80).collect::<String>();
    let mut out: Vec<Value> = Vec::new();
    for h in &list {
        let (date, name, local) = (text(&h["date"]), text(&h["name"]), text(&h["localName"]));
        if date.len() != 10 || name.is_empty() || out.iter().any(|o| o["date"] == date.as_str() && o["name"] == name.as_str()) {
            continue;
        }
        // "all" is false for a holiday that only some regions of the country have.
        let regions: Vec<String> = h["counties"].as_array().into_iter().flatten().take(60).map(text).filter(|r| !r.is_empty()).collect();
        out.push(json!({"date": date, "name": name, "local": local, "all": h["global"].as_bool().unwrap_or(true), "regions": regions}));
    }
    Some(out)
}

/// This year's and next year's public holidays, from date.nager.at.
fn holidays(code: &str, year: i32) -> Value {
    let failed = json!({"error": "Holidays are not available right now."});
    let one = |year: i32| get(&format!("https://date.nager.at/api/v3/PublicHolidays/{year}/{code}")).and_then(|body| read_holidays(&body));
    let Some(mut days) = one(year) else { return failed };
    days.extend(one(year + 1).unwrap_or_default());
    json!({"days": days})
}

// ---------------------------------------------------------------- the phone's side

/// One question from the phone browser, which runs the new tab page itself.
#[cfg(target_os = "android")]
pub fn ask(kind: &str, a: &str, b: &str) -> Value {
    match kind {
        "weather" => weather(a, b),
        "places" => places(a),
        "news" => news(a),
        "holidays" if country(a) => b.parse().map_or(Value::Null, |year| holidays(a, year)),
        "sources" => SOURCES.iter().map(|(id, name, group, _)| json!({"id": id, "name": name, "group": group})).collect(),
        _ => Value::Null,
    }
}

// ---------------------------------------------------------------- the browser side

#[cfg(windows)]
impl App {
    /// Asks for whatever the new tab page shows and does not have yet.
    pub(crate) fn refresh_widgets(&mut self) {
        if !self.settings.b("newtab_widgets") {
            return;
        }
        let shown = |name: &str| self.settings.s("widgets").split(',').any(|w| w == name);
        let (saved, unit) = (self.settings.s("weather_place").to_string(), self.settings.s("weather_unit").to_string());
        let weather_key = if shown("weather") && !saved.is_empty() { format!("{saved}|{unit}") } else { String::new() };
        let news_key = if shown("news") { self.settings.s("news_sources").to_string() } else { String::new() };
        let year = chrono::Datelike::year(&chrono::Local::now());
        let code = self.settings.s("holiday_country").to_string();
        let holiday_key = if shown("calendar") && country(&code) { format!("{code}|{year}") } else { String::new() };
        if self.widgets.holidays.wanted(&holiday_key, A_DAY) {
            self.widgets.holidays.busy = holiday_key.clone();
            let proxy = self.proxy.clone();
            std::thread::spawn(move || {
                let _ = proxy.send_event(Ev::Holidays(holiday_key, holidays(&code, year)));
            });
        }
        if self.widgets.weather.wanted(&weather_key, FRESH) {
            self.widgets.weather.busy = weather_key.clone();
            let proxy = self.proxy.clone();
            std::thread::spawn(move || {
                let _ = proxy.send_event(Ev::Weather(weather_key, weather(&saved, &unit)));
            });
        }
        if self.widgets.news.wanted(&news_key, FRESH) {
            self.widgets.news.busy = news_key.clone();
            let proxy = self.proxy.clone();
            std::thread::spawn(move || {
                let _ = proxy.send_event(Ev::News(news_key.clone(), news(&news_key)));
            });
        }
        self.publish_widgets();
    }

    pub(crate) fn weather_arrived(&mut self, key: String, value: Value) {
        self.widgets.weather.answered(key, value);
        self.publish_widgets();
    }

    pub(crate) fn news_arrived(&mut self, key: String, value: Value) {
        self.widgets.news.answered(key, value);
        self.publish_widgets();
    }

    pub(crate) fn holidays_arrived(&mut self, key: String, value: Value) {
        self.widgets.holidays.answered(key, value);
        self.publish_widgets();
    }

    pub(crate) fn search_places(&self, text: &str) {
        let text: String = text.trim().chars().take(60).collect();
        if text.chars().count() < 2 {
            return;
        }
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            let _ = proxy.send_event(Ev::Places(places(&text)));
        });
    }

    pub(crate) fn places_arrived(&self, found: Value) {
        self.tell_new_tabs(&format!("window.__places && __places({found})"));
    }

    fn publish_widgets(&mut self) {
        let one = |c: &Cached| if c.value.is_null() { Value::Null } else { json!({"key": c.key, "data": c.value}) };
        let sources: Vec<Value> = SOURCES.iter().map(|(id, name, group, _)| json!({"id": id, "name": name, "group": group})).collect();
        let all = json!({"weather": one(&self.widgets.weather), "news": one(&self.widgets.news), "holidays": one(&self.widgets.holidays), "region": windows_region(), "sources": sources}).to_string();
        if *self.assets.widgets.read().unwrap() != all {
            *self.assets.widgets.write().unwrap() = all;
            self.tell_new_tabs("window.__widgets && __widgets()");
        }
    }

    fn tell_new_tabs(&self, js: &str) {
        for t in self.tabs.iter().filter(|t| !t.private && t.url.starts_with("https://aeronix.newtab/")) {
            let _ = t.view.evaluate_script(js);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_source_list_matches_the_settings() {
        let ids: Vec<&str> = SOURCES.iter().map(|s| s.0).collect();
        assert_eq!(ids, crate::store::NEWS);
    }

    #[test]
    fn reads_both_kinds_of_feed_and_drops_bad_links() {
        let rss = r#"<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>
            <item><title><![CDATA[Cats &amp; dogs &#8217;agree&#8217;]]></title><link>https://a.test/1</link><pubDate>Tue, 08 Dec 2026 10:00:00 GMT</pubDate></item>
            <item><title>Trick</title><link>javascript:alert(1)</link></item></channel></rss>"#;
        let items = read_feed(rss, "A");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["title"], "Cats & dogs \u{2019}agree\u{2019}");
        assert!(items[0]["time"].as_i64().unwrap() > 1_700_000_000);

        let atom = r#"<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Hello</title>
            <link rel="alternate" href="https://b.test/2"/><published>2026-12-08T09:00:00+00:00</published></entry></feed>"#;
        let items = read_feed(atom, "B");
        assert_eq!(items[0]["url"], "https://b.test/2");
        assert!(read_feed("<!DOCTYPE x [<!ENTITY y 'z'>]><rss/>", "C").is_empty());
    }

    #[test]
    fn every_source_gets_a_turn() {
        let item = |s: &str, t: i64| json!({"source": s, "time": t});
        let mixed = take_turns(vec![vec![item("busy", 90), item("busy", 99), item("busy", 95)], vec![item("slow", 5)]]);
        let order: Vec<(&str, i64)> = mixed.iter().map(|i| (i["source"].as_str().unwrap(), i["time"].as_i64().unwrap())).collect();
        assert_eq!(order, [("busy", 99), ("slow", 5), ("busy", 95), ("busy", 90)]);
    }

    #[test]
    fn finds_the_picture_of_a_headline() {
        let rss = r#"<rss xmlns:media="http://search.yahoo.com/mrss/" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
            <item><title>a</title><link>https://a.test/1</link><media:content url="https://a.test/700.jpg" width="700" medium="image"/><media:content url="https://a.test/140.jpg" width="140" medium="image"/></item>
            <item><title>b</title><link>https://a.test/2</link><content:encoded><![CDATA[<img src="https://a.test/dot.gif" width="1"><img alt="x" src="http://a.test/p.png?w=1&amp;h=2">]]></content:encoded></item>
            <item><title>c</title><link>https://a.test/3</link><enclosure url="https://a.test/talk.mp3" type="audio/mpeg"/><description><![CDATA[<img src="data:image/gif;base64,AA">]]></description></item>
            </channel></rss>"#;
        let images: Vec<Value> = read_feed(rss, "A").iter().map(|i| i["image"].clone()).collect();
        assert_eq!(images, [json!("https://a.test/140.jpg"), json!("https://a.test/p.png?w=1&h=2"), Value::Null]);
    }

    #[test]
    fn knows_a_citys_region() {
        assert_eq!(region_of("DE", "Bavaria"), Some(("DE-BY", "Bavaria")));
        assert_eq!(region_of("CH", "Canton of Zurich").map(|r| r.0), Some("CH-ZH"));
        assert_eq!(region_of("AT", "State of Vienna").map(|r| r.0), Some("AT-9"));
        assert_eq!(region_of("CH", "Canton Ticino").map(|r| r.0), Some("CH-TI"));
        assert_eq!(region_of("US", "West Virginia").map(|r| r.0), Some("US-WV"));
        assert_eq!(region_of("PH", "Central Visayas"), None);
        assert_eq!(region_of("GB", "Bavaria"), None);
    }

    /// Needs the internet: cargo test -p aeronix-browser cities_find_their_region -- --ignored --nocapture
    #[test]
    #[ignore]
    fn cities_find_their_region() {
        let cities = "US:Montgomery US-AL,US:Anchorage US-AK,US:Phoenix US-AZ,US:Los Angeles US-CA,US:Denver US-CO,US:Miami US-FL,US:Chicago US-IL,US:Boston US-MA,US:Houston US-TX,US:Seattle US-WA,US:Washington US-DC,US:New York US-NY,\
            DE:Stuttgart DE-BW,DE:Munich DE-BY,DE:Berlin DE-BE,DE:Potsdam DE-BB,DE:Bremen DE-HB,DE:Hamburg DE-HH,DE:Frankfurt am Main DE-HE,DE:Rostock DE-MV,DE:Hannover DE-NI,DE:Cologne DE-NW,DE:Mainz DE-RP,DE:Saarbrucken DE-SL,DE:Dresden DE-SN,DE:Magdeburg DE-ST,DE:Kiel DE-SH,DE:Erfurt DE-TH,\
            GB:London GB-ENG,GB:Edinburgh GB-SCT,GB:Cardiff GB-WLS,GB:Belfast GB-NIR,AU:Canberra AU-ACT,AU:Sydney AU-NSW,AU:Darwin AU-NT,AU:Brisbane AU-QLD,AU:Adelaide AU-SA,AU:Hobart AU-TAS,AU:Melbourne AU-VIC,AU:Perth AU-WA,\
            CA:Calgary CA-AB,CA:Vancouver CA-BC,CA:Winnipeg CA-MB,CA:Moncton CA-NB,CA:Halifax CA-NS,CA:Yellowknife CA-NT,CA:Iqaluit CA-NU,CA:Toronto CA-ON,CA:Charlottetown CA-PE,CA:Montreal CA-QC,CA:Regina CA-SK,CA:Whitehorse CA-YT,\
            CH:Aarau CH-AG,CH:Appenzell CH-AI,CH:Herisau CH-AR,CH:Bern CH-BE,CH:Liestal CH-BL,CH:Basel CH-BS,CH:Fribourg CH-FR,CH:Geneva CH-GE,CH:Glarus CH-GL,CH:Chur CH-GR,CH:Delemont CH-JU,CH:Lucerne CH-LU,CH:Neuchatel CH-NE,CH:Stans CH-NW,CH:Sarnen CH-OW,CH:Sankt Gallen CH-SG,CH:Schaffhausen CH-SH,CH:Solothurn CH-SO,CH:Schwyz CH-SZ,CH:Frauenfeld CH-TG,CH:Lugano CH-TI,CH:Altdorf CH-UR,CH:Lausanne CH-VD,CH:Sion CH-VS,CH:Zug CH-ZG,CH:Zurich CH-ZH,\
            ES:Seville ES-AN,ES:Zaragoza ES-AR,ES:Oviedo ES-AS,ES:Santander ES-CB,ES:Valladolid ES-CL,ES:Toledo ES-CM,ES:Las Palmas ES-CN,ES:Barcelona ES-CT,ES:Merida ES-EX,ES:Santiago de Compostela ES-GA,ES:Palma ES-IB,ES:Murcia ES-MC,ES:Madrid ES-MD,ES:Pamplona ES-NC,ES:Bilbao ES-PV,ES:Logrono ES-RI,ES:Valencia ES-VC,\
            AT:Eisenstadt AT-1,AT:Klagenfurt AT-2,AT:Sankt Polten AT-3,AT:Linz AT-4,AT:Salzburg AT-5,AT:Graz AT-6,AT:Innsbruck AT-7,AT:Bregenz AT-8,AT:Vienna AT-9,\
            NZ:Auckland NZ-AUK,NZ:Tauranga NZ-BOP,NZ:Christchurch NZ-CAN,NZ:Gisborne NZ-GIS,NZ:Napier NZ-HKB,NZ:Blenheim NZ-MBH,NZ:Palmerston North NZ-MWT,NZ:Nelson NZ-NSN,NZ:Whangarei NZ-NTL,NZ:Dunedin NZ-OTA,NZ:Invercargill NZ-STL,NZ:New Plymouth NZ-TKI,NZ:Wellington NZ-WGN,NZ:Hamilton NZ-WKO,NZ:Greymouth NZ-WTC";
        let (mut right, mut wrong) = (0, 0);
        for entry in cities.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let (city, expected) = entry.rsplit_once(' ').unwrap();
            let (code, name) = city.split_once(':').unwrap();
            let found = places(name);
            let first = found["found"].as_array().into_iter().flatten().find(|p| p["country"] == code).cloned().unwrap_or_default();
            if first["region"].as_str().unwrap_or("").starts_with(&format!("{expected}|")) {
                right += 1;
            } else {
                wrong += 1;
                println!("{name}: wanted {expected}, got {:?} ({})", first["region"], first["more"]);
            }
        }
        println!("{right} right, {wrong} not");
    }

    #[test]
    fn reads_holidays() {
        let body = r#"[{"date":"2026-12-25","name":"Christmas Day","localName":"Araw ng Pasko","global":true},
            {"date":"2026-12-25","name":"Christmas Day","global":true},{"date":"2027-01-02","name":"Local day","global":false}]"#;
        let days = read_holidays(body).unwrap();
        assert_eq!(days.len(), 2);
        assert_eq!((days[0]["local"].as_str(), days[1]["all"].as_bool()), (Some("Araw ng Pasko"), Some(false)));
        assert!(country("PH") && !country("off") && !country("p1"));
    }

    /// Needs the internet: cargo test -p aeronix-browser feeds_answer -- --ignored --nocapture
    #[test]
    #[ignore]
    fn feeds_answer() {
        for (_, name, _, feed) in SOURCES {
            let items = get(feed).map(|xml| read_feed(&xml, name)).unwrap_or_default();
            println!("{name}: {} headlines, {} with a picture", items.len(), items.iter().filter(|i| i["image"].is_string()).count());
        }
        println!("region {}, holidays {}", windows_region(), holidays("PH", 2026)["days"].as_array().map_or(0, Vec::len));
    }

    #[test]
    fn reads_a_saved_place_and_a_forecast() {
        assert_eq!(place("51.51,-0.13,London, UK").unwrap().2, "London, UK");
        assert!(place("200,0,x").is_none() && place("London").is_none());
        let body = r#"{"current":{"temperature_2m":11.6,"apparent_temperature":9.2,"relative_humidity_2m":80,"weather_code":3,"wind_speed_10m":14.4,"is_day":1},
            "daily":{"time":["2026-12-08"],"weather_code":[61],"temperature_2m_max":[12.4],"temperature_2m_min":[6.5]}}"#;
        let w = read_weather(body, "London", "c").unwrap();
        assert_eq!((w["temp"].as_i64(), w["days"][0]["max"].as_i64()), (Some(12), Some(12)));
    }

    #[test]
    fn asks_again_only_when_needed() {
        let mut c = Cached::default();
        assert!(c.wanted("a", FRESH) && !c.wanted("", FRESH));
        c.busy = "a".into();
        assert!(!c.wanted("a", FRESH), "already on its way");
        c.answered("a".into(), json!({"items": [1]}));
        assert!(!c.wanted("a", FRESH) && c.wanted("b", FRESH));
        c.answered("a".into(), json!({"error": "no"}));
        assert_eq!(c.value["items"][0], 1, "a failed refresh keeps the last answer");
    }
}
