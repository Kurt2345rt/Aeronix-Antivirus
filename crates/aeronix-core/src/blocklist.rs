//! The public phishing-site list from the Phishing.Database project (MIT licence,
//! https://github.com/Phishing-Database/Phishing.Database). Each PC downloads it directly over HTTPS,
//! so it needs no Aeronix server. It is kept apart from the user's own list and replaced as a whole,
//! so a site the project removes stops being reported.
//!
//! A listed site only ever causes a warning the user can overrule; nothing is blocked or deleted
//! because of this list.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use crate::{fileio, hosts, log, paths, updater, web};

/// The project's two published copies, tried in order. GitHub carries the bandwidth; the project
/// pays for its own server, which also refuses frequent repeat downloads.
const URLS: &[&str] = &[
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
    "https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
];
/// How old the list may get before it is downloaded again.
pub const MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// Fewer sites than this means the download was cut short or is not the list at all.
const MIN_SITES: usize = 1000;

/// Shared services and big names. A list entry for exactly one of these would warn about every page
/// on it, so it is ignored; entries for single sites below them (evil.github.io) still count.
const SHARED: &[&str] = &[
    "amazon.com", "amazonaws.com", "apple.com", "appspot.com", "azurewebsites.net", "bit.ly", "blogspot.com", "cloudflare.com", "cloudfront.net",
    "discord.com", "docs.google.com", "drive.google.com", "dropbox.com", "facebook.com", "firebaseapp.com", "forms.gle", "github.com", "github.io",
    "githubusercontent.com", "gitlab.io", "glitch.me", "google.com", "googleusercontent.com", "herokuapp.com", "instagram.com", "ipfs.io",
    "linkedin.com", "live.com", "microsoft.com", "netlify.app", "notion.site", "office.com", "onedrive.live.com", "outlook.com", "pages.dev",
    "paypal.com", "r2.dev", "repl.co", "roblox.com", "sharepoint.com", "sites.google.com", "steamcommunity.com", "t.co", "tinyurl.com",
    "translate.goog", "twitter.com", "vercel.app", "web.app", "webflow.io", "weebly.com", "wikipedia.org", "windows.net", "wixsite.com",
    "wordpress.com", "workers.dev", "x.com", "youtube.com",
];

pub fn file() -> PathBuf {
    paths::data_dir().join("phishlist.txt")
}

/// The usable sites in the downloaded text (one host name per line).
pub fn parse(text: &str) -> HashSet<String> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(web::clean_host)
        .map(|h| h.strip_prefix("www.").map(str::to_string).unwrap_or(h))
        .filter(|h| {
            let labels: Vec<&str> = h.split('.').collect();
            let numeric = labels.iter().all(|l| l.chars().all(|c| c.is_ascii_digit()));
            // "co.uk" or "com.ph" on their own would cover a whole country's sites.
            let suffix = labels.len() == 2 && labels[1].len() == 2 && ["co", "com", "net", "org", "gov", "ac", "edu"].contains(&labels[0]);
            labels.len() >= 2 && !numeric && !suffix && !SHARED.contains(&h.as_str()) && hosts::clean_domain(h).is_ok()
        })
        .collect()
}

/// Downloads the list now. Returns how many sites it holds.
pub fn refresh() -> Result<usize, String> {
    static BUSY: Mutex<()> = Mutex::new(());
    let _one_at_a_time = BUSY.lock().unwrap_or_else(|e| e.into_inner());
    let bytes = updater::download(URLS[0])
        .or_else(|_| updater::download(URLS[1]))
        .map_err(|e| format!("Could not download the phishing-site list: {e}"))?;
    let sites = parse(&String::from_utf8_lossy(&bytes));
    if sites.len() < MIN_SITES {
        return Err(format!("The downloaded phishing-site list looks wrong ({} sites), so the old one was kept.", sites.len()));
    }
    let mut sorted: Vec<&str> = sites.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let _ = std::fs::create_dir_all(paths::data_dir());
    fileio::write_atomic(&file(), sorted.join("\n").as_bytes()).map_err(|e| format!("Could not save the phishing-site list: {e}"))?;
    web::reload_public();
    log::write(format!("Phishing-site list updated: {} sites", sites.len()));
    Ok(sites.len())
}

/// Downloads the list if it is missing or old; otherwise picks up a copy another process saved.
pub fn refresh_if_stale() {
    let fresh = std::fs::metadata(file()).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|age| age < MAX_AGE);
    if fresh {
        web::reload_public();
    } else if let Err(e) = refresh() {
        log::write(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_services_are_never_listed_whole() {
        let got = parse("# comment\nevil-login.example\nwww.Bad-Bank.example\ngithub.io\nevil.github.io\ngoogle.com\ncom.ph\n10.0.0.1\nnot a host\n");
        let mut got: Vec<&str> = got.iter().map(String::as_str).collect();
        got.sort_unstable();
        assert_eq!(got, ["bad-bank.example", "evil-login.example", "evil.github.io"]);
    }

    /// Downloads the real list. Run by hand: cargo test -p aeronix-core live_list -- --ignored --nocapture
    #[test]
    #[ignore]
    fn live_list() {
        let _l = paths::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        paths::set_data_dir_override(Some(dir.path().to_path_buf()));
        let n = refresh().expect("download");
        let first = std::fs::read_to_string(file()).unwrap().lines().last().unwrap().to_string();
        println!("{n} sites, {} bytes; {first} -> {:?}", std::fs::metadata(file()).unwrap().len(), web::classify(&first));
        assert_eq!(web::classify(&first).map(|t| t.level), Some(2));
        assert!(web::classify("www.google.com").is_none());
        assert!(web::classify("github.com").is_none());
        let text = std::fs::read_to_string(file()).unwrap();
        let start = std::time::Instant::now();
        let loaded: HashSet<String> = text.lines().filter_map(web::clean_host).collect();
        println!("loading {} sites took {:?}", loaded.len(), start.elapsed());
        let popular = "google.com youtube.com facebook.com instagram.com x.com wikipedia.org reddit.com amazon.com netflix.com tiktok.com \
            linkedin.com whatsapp.com twitch.tv discord.com roblox.com steampowered.com store.steampowered.com microsoft.com login.microsoftonline.com \
            live.com outlook.live.com office.com apple.com icloud.com paypal.com ebay.com yahoo.com mail.google.com accounts.google.com github.com \
            gitlab.com stackoverflow.com bing.com duckduckgo.com brave.com openai.com chatgpt.com claude.ai spotify.com pinterest.com quora.com \
            imdb.com bbc.com cnn.com nytimes.com adobe.com dropbox.com zoom.us slack.com telegram.org web.telegram.org shopee.ph lazada.com.ph \
            gcash.com maya.ph bdo.com.ph bpi.com.ph metrobank.com.ph google.com.ph gov.ph deped.gov.ph valorantesports.com riotgames.com epicgames.com \
            minecraft.net nvidia.com intel.com amd.com mozilla.org cloudflare.com wordpress.com blogger.com medium.com canva.com figma.com notion.so";
        let flagged: Vec<String> = popular.split_whitespace().filter(|h| loaded.iter().any(|l| web::is_within(h, l))).map(str::to_string).collect();
        println!("popular sites flagged by the list: {flagged:?}");
        paths::set_data_dir_override(None);
    }
}
