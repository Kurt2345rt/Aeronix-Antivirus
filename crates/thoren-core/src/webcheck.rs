//! The website safety rules that need nothing from Windows: ad and tracker networks, look-alike
//! and phishing patterns. The Android browser compiles this file too, so keep it to `std`.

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Threat {
    /// The host name that was looked up.
    pub host: String,
    /// 2: dangerous (known bad), 1: suspicious (looks like phishing).
    pub level: u8,
    /// Plain explanation shown to the user.
    pub reason: String,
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

/// Names that scams copy, each with the addresses that really belong to it.
pub const BRANDS: &[(&str, &[&str])] = &[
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

/// Look-alike and phishing patterns in a clean host name. Needs no lists.
pub fn patterns(host: &str) -> Option<Threat> {
    let host = host.to_string();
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

/// Ad, tracker, analytics and fingerprinting networks (blocked when loaded by another site).
pub const AD_NETWORKS: &[&str] = &[
    // ads
    "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "pagead2.googlesyndication.com",
    "adnxs.com", "adsrvr.org", "advertising.com", "adform.net", "adroll.com", "amazon-adsystem.com", "appnexus.com", "bidswitch.net",
    "casalemedia.com", "criteo.com", "criteo.net", "contextweb.com", "openx.net", "pubmatic.com", "rubiconproject.com", "smartadserver.com",
    "taboola.com", "outbrain.com", "revcontent.com", "mgid.com", "media.net", "zedo.com", "yieldmo.com", "sharethrough.com", "teads.tv",
    "33across.com", "indexww.com", "lijit.com", "sovrn.com", "gumgum.com", "triplelift.com", "spotxchange.com", "springserve.com",
    "adcolony.com", "applovin.com", "unityads.unity3d.com", "inmobi.com", "propellerads.com", "popads.net", "popcash.net", "adsterra.com",
    "exoclick.com", "juicyads.com", "trafficjunky.net", "trafficstars.com", "hilltopads.net", "adcash.com", "clickadu.com", "admaven.com",
    "onclickads.net", "adskeeper.co.uk", "yandexadexchange.net", "ads.yahoo.com", "adtech.de", "serving-sys.com", "flashtalking.com",
    "moatads.com", "doubleverify.com", "adsafeprotected.com", "ads-twitter.com", "ads.linkedin.com", "ads.tiktok.com", "ad.doubleclick.net",
    "googletagservices.com", "imasdk.googleapis.com", "fwmrm.net", "freewheel.tv", "innovid.com", "tremorhub.com", "telaria.com", "imrworldwide.com", "adlightning.com", "confiant-integrations.net", "permutive.com", "permutive.app", "id5-sync.com", "prebid.org", "seedtag.com", "nativo.com", "zemanta.com", "undertone.com", "vidoomy.com", "connatix.com", "primis.tech", "ex.co", "aniview.com", "unrulymedia.com", "smaato.net", "mopub.com", "chartboost.com", "vungle.com", "ironsrc.com", "liftoff.io", "moloco.com", "bidr.io", "dotomi.com", "mathtag.com", "turn.com", "simpli.fi", "eyeota.net", "lotame.com", "audrte.com", "intentiq.com", "cootlogix.com", "3lift.com", "adsymptotic.com", "carbonads.net", "buysellads.com", "infolinks.com",
    // analytics and tracking
    "google-analytics.com", "googletagmanager.com", "analytics.google.com", "stats.g.doubleclick.net", "scorecardresearch.com",
    "quantserve.com", "quantcount.com", "chartbeat.com", "chartbeat.net", "hotjar.com", "hotjar.io", "mouseflow.com", "fullstory.com",
    "crazyegg.com", "luckyorange.com", "clarity.ms", "mixpanel.com", "segment.com", "segment.io", "amplitude.com", "heap.io", "heapanalytics.com",
    "kissmetrics.com", "optimizely.com", "newrelic.com", "nr-data.net", "bugsnag.com", "branch.io", "app-measurement.com", "adjust.com",
    "appsflyer.com", "kochava.com", "omtrdc.net", "demdex.net", "everesttech.net", "krxd.net", "bluekai.com", "exelator.com", "agkn.com",
    "rlcdn.com", "tapad.com", "liadm.com", "crwdcntrl.net", "addthis.com", "sharethis.com", "pixel.facebook.com", "connect.facebook.net",
    "analytics.tiktok.com", "bat.bing.com", "snap.licdn.com", "px.ads.linkedin.com", "analytics.twitter.com", "static.ads-twitter.com",
    "pinimg-analytics.com", "ct.pinterest.com", "sc-static.net", "tr.snapchat.com", "yandex-metrica.com", "mc.yandex.ru", "hm.baidu.com",
    "cnzz.com", "statcounter.com", "histats.com", "clicky.com", "woopra.com", "gaug.es", "matomo.cloud", "piwik.pro", "onesignal.com",
    "pushwoosh.com", "pushcrew.com", "intercom-analytics.com", "cdn.mxpnl.com", "browser-intake-datadoghq.com", "sentry-cdn.com",
    // fingerprinting and cryptojacking
    "fingerprintjs.com", "fpjs.io", "fpcdn.io", "iovation.com", "threatmetrix.com", "coinhive.com", "coin-hive.com", "cryptoloot.pro",
    "jsecoin.com", "minero.cc", "webminepool.com", "crypto-loot.org",
];

/// True for hosts that are only on this PC or the local network (no HTTPS upgrade there).
pub fn is_local_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']);
    if h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h.ends_with(".lan") || h.ends_with(".home") || h.ends_with(".internal") || !h.contains('.') {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
            std::net::IpAddr::V6(v) => v.is_loopback(),
        };
    }
    false
}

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

/// True for a public phishing-list entry that is narrow enough to act on.
pub fn listable(h: &str) -> bool {
    let labels: Vec<&str> = h.split('.').collect();
    let numeric = labels.iter().all(|l| l.chars().all(|c| c.is_ascii_digit()));
    // "co.uk" or "com.ph" on their own would cover a whole country's sites.
    let suffix = labels.len() == 2 && labels[1].len() == 2 && ["co", "com", "net", "org", "gov", "ac", "edu"].contains(&labels[0]);
    labels.len() >= 2 && !numeric && !suffix && !SHARED.contains(&h)
}
