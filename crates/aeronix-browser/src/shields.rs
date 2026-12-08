//! Aeronix Shields: blocks ads and trackers at the network level, upgrades connections to HTTPS,
//! sends Global Privacy Control and makes the browser harder to fingerprint.
//!
//! Requests are checked in WebView2's WebResourceRequested event, before they leave the PC: a
//! blocked request gets an empty 403 answer and is never sent.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

use aeronix_core::web;
use aeronix_core::webcheck::AD_NETWORKS;
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::{take_pwstr, NavigationStartingEventHandler, WebResourceRequestedEventHandler};
use windows::core::{Interface, HSTRING, PWSTR};

static BLOCKLIST: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut s: HashSet<&'static str> = AD_NETWORKS.iter().copied().collect();
    s.extend(web::TRACKERS.iter().copied());
    s.extend(web::TRACKER_ROOTS.iter().copied());
    s.extend(crate::guard::REDIRECT_NETWORKS.iter().copied());
    s
});

/// Number of entries in the blocklist.
pub fn list_size() -> usize {
    BLOCKLIST.len()
}

/// True when `host` or one of its parent domains is on the blocklist.
pub fn is_listed(host: &str) -> bool {
    let mut d = host;
    loop {
        if BLOCKLIST.contains(d) {
            return true;
        }
        match d.split_once('.') {
            Some((_, rest)) if rest.contains('.') => d = rest,
            _ => return false,
        }
    }
}

/// Should a request for `req_host`, made by a page on `page_host`, be blocked?
/// Only third-party requests are blocked, so visiting an ad company's own site still works.
pub fn should_block(req_host: &str, page_host: &str) -> bool {
    if req_host.is_empty() || page_host.is_empty() {
        return false;
    }
    let first_party = web::registrable(req_host) == web::registrable(page_host);
    !first_party && is_listed(req_host)
}

pub fn host_of(u: &str) -> String {
    url::Url::parse(u).ok().and_then(|u| u.host_str().map(|h| h.to_lowercase())).unwrap_or_default()
}

/// Shared between the request filter and the window.
pub struct Shared {
    pub enabled: AtomicBool,
    pub gpc: AtomicBool,
    pub dnt: AtomicBool,
    pub site_off: RwLock<HashSet<String>>,
    pub total_blocked: AtomicU64,
    pub guard: crate::guard::Guard,
    pub privacy: crate::privacy::Switches,
}

impl Shared {
    pub fn new(enabled: bool, off: &[String]) -> Arc<Shared> {
        Arc::new(Shared { enabled: AtomicBool::new(enabled), gpc: AtomicBool::new(true), dnt: AtomicBool::new(false), site_off: RwLock::new(off.iter().cloned().collect()), total_blocked: AtomicU64::new(0), guard: Default::default(), privacy: Default::default() })
    }

    /// Copies the Redirect Guard switch and site lists from the settings.
    pub fn set_guard(&self, s: &crate::store::Settings) {
        self.guard.enabled.store(s.b("redirect_guard"), Ordering::Relaxed);
        self.guard.popups.store(s.b("popup_guard"), Ordering::Relaxed);
        *self.guard.always.write().unwrap() = s.redirect_block.iter().cloned().collect();
        *self.guard.never.write().unwrap() = s.redirect_allow.iter().cloned().collect();
    }

    /// The pop-up and redirect blocker, unless Shields are down for the page that is asking.
    pub fn stops(&self, from: &str, to: &str, how: crate::guard::Move) -> bool {
        !self.site_off.read().unwrap().contains(&host_of(from)) && self.guard.stops(from, to, how)
    }

    /// Should something the page at `page` loads be blocked? `kind` is what it is.
    fn blocks(&self, uri: &str, page: &str, kind: &str) -> bool {
        let (req_host, page_host) = (host_of(uri), host_of(page));
        self.enabled.load(Ordering::Relaxed)
            && !page_host.is_empty()
            && !crate::pages::is_internal(page)
            && !self.site_off.read().unwrap().contains(&page_host)
            && (should_block(&req_host, &page_host) || crate::filters::blocks(uri, page, kind))
    }

    fn count(&self, stats: &TabStats, uri: &str) {
        stats.blocked.fetch_add(1, Ordering::Relaxed);
        self.total_blocked.fetch_add(1, Ordering::Relaxed);
        let host = host_of(uri);
        let mut hosts = stats.blocked_hosts.write().unwrap();
        if !hosts.contains(&host) && hosts.len() < 200 {
            hosts.push(host);
        }
    }
}

/// The block lists' name for what WebView2 is loading.
fn kind_of(ctx: COREWEBVIEW2_WEB_RESOURCE_CONTEXT) -> &'static str {
    match ctx {
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET => "stylesheet",
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE => "image",
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA => "media",
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT => "font",
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT => "script",
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH => "xmlhttprequest",
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET => "websocket",
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING => "ping",
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_CSP_VIOLATION_REPORT => "csp_report",
        _ => "other",
    }
}

/// Per-tab counters the window reads.
#[derive(Default)]
pub struct TabStats {
    pub blocked: AtomicU64,
    pub blocked_hosts: RwLock<Vec<String>>,
}

/// Installs the request filter on one tab's webview, sets strict tracking prevention and turns
/// off password saving when the user wants that.
pub fn attach(webview: &ICoreWebView2, shared: Arc<Shared>, stats: Arc<TabStats>, save_passwords: bool) -> windows::core::Result<()> {
    unsafe {
        // Balanced tracking prevention (Edge's built-in list) underneath our own list. Strict would stop
        // requests before our filter sees them, so the Shields counter could not show what was blocked.
        if let Ok(w13) = webview.cast::<ICoreWebView2_13>() {
            if let Ok(p3) = w13.Profile().and_then(|p| p.cast::<ICoreWebView2Profile3>()) {
                let _ = p3.SetPreferredTrackingPreventionLevel(COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_BALANCED);
            }
        }
        if let Ok(s4) = webview.Settings().and_then(|s| s.cast::<ICoreWebView2Settings4>()) {
            let _ = s4.SetIsPasswordAutosaveEnabled(save_passwords);
        }
        if let Ok(s) = webview.Settings() {
            let _ = s.SetIsStatusBarEnabled(true);
        }

        // The newer filter also sees requests from frames (where most ads load) and service workers.
        match webview.cast::<ICoreWebView2_22>() {
            Ok(w22) => w22.AddWebResourceRequestedFilterWithRequestSourceKinds(&HSTRING::from("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL, COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL)?,
            Err(_) => webview.AddWebResourceRequestedFilter(&HSTRING::from("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)?,
        }
        let env = webview.cast::<ICoreWebView2_2>()?.Environment()?;
        let (shared_frames, stats_frames) = (shared.clone(), stats.clone());
        let handler = WebResourceRequestedEventHandler::create(Box::new(move |sender: Option<ICoreWebView2>, args: Option<ICoreWebView2WebResourceRequestedEventArgs>| {
            let (Some(sender), Some(args)) = (sender, args) else { return Ok(()) };
            let request = args.Request()?;
            let mut uri = PWSTR::null();
            request.Uri(&mut uri)?;
            let uri = take_pwstr(uri);
            if crate::pages::is_internal(&uri) || !(uri.starts_with("http://") || uri.starts_with("https://")) {
                return Ok(());
            }
            let mut ctx = COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL;
            args.ResourceContext(&mut ctx)?;
            // Global Privacy Control (and Do Not Track): tell sites not to sell or share your data.
            if let Ok(h) = request.Headers() {
                if shared.gpc.load(Ordering::Relaxed) {
                    let _ = h.SetHeader(&HSTRING::from("Sec-GPC"), &HSTRING::from("1"));
                }
                if shared.dnt.load(Ordering::Relaxed) {
                    let _ = h.SetHeader(&HSTRING::from("DNT"), &HSTRING::from("1"));
                }
                if shared.privacy.language.load(Ordering::Relaxed) {
                    let _ = h.SetHeader(&HSTRING::from("Accept-Language"), &HSTRING::from(crate::privacy::ACCEPT_LANGUAGE.as_str()));
                }
            }
            // Pages and frames are judged where they navigate (here and in guard.rs).
            if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT {
                return Ok(());
            }
            let mut src = PWSTR::null();
            sender.Source(&mut src)?;
            let page = take_pwstr(src);
            if shared.blocks(&uri, &page, kind_of(ctx)) {
                let resp = env.CreateWebResourceResponse(None, 403, &HSTRING::from("Blocked by Aeronix Shields"), &HSTRING::from(""))?;
                args.SetResponse(&resp)?;
                shared.count(&stats, &uri);
                // A page that loads a redirect network's script is a site to guard.
                if crate::guard::is_redirect_network(&host_of(&uri)) && shared.guard.found.write().unwrap().insert(crate::guard::site_of_host(&host_of(&page))) {
                    let _ = sender.ExecuteScript(&HSTRING::from("window.__aeronixStrict && __aeronixStrict()"), None);
                }
            }
            Ok(())
        }));

        // Ad frames are stopped before they load.
        let (frame_shared, frame_stats) = (shared_frames, stats_frames);
        let frames = NavigationStartingEventHandler::create(Box::new(move |sender: Option<ICoreWebView2>, args: Option<ICoreWebView2NavigationStartingEventArgs>| {
            let (Some(sender), Some(args)) = (sender, args) else { return Ok(()) };
            let mut uri = PWSTR::null();
            args.Uri(&mut uri)?;
            let uri = take_pwstr(uri);
            if !(uri.starts_with("http://") || uri.starts_with("https://")) {
                return Ok(());
            }
            let mut src = PWSTR::null();
            sender.Source(&mut src)?;
            if frame_shared.blocks(&uri, &take_pwstr(src), "sub_frame") {
                args.SetCancel(true)?;
                frame_shared.count(&frame_stats, &uri);
            }
            Ok(())
        }));
        let mut frame_token = 0i64;
        webview.add_FrameNavigationStarting(&frames, &mut frame_token)?;        let mut token = 0i64;
        webview.add_WebResourceRequested(&handler, &mut token)?;
    }
    Ok(())
}

/// Chromium switches for every webview. Unlike wry's defaults, SmartScreen stays ON so Microsoft's
/// malicious-site and download reputation checks keep working. All webviews must use the same text.
pub fn browser_args(s: &crate::store::Settings) -> String {
    let mut args = vec!["--disable-features=msWebOOUI,msPdfOOUI".to_string(), "--no-pings".into(), "--disable-domain-reliability".into()];
    if s.b("webrtc_protect") {
        args.push("--force-webrtc-ip-handling-policy=default_public_interface_only".into());
    }
    // With acceleration on, the engine makes its own graphics choices, as Edge does: forcing extra
    // ones can upset video playback.
    if !s.b("hardware_accel") {
        args.push("--disable-gpu".into());
    }
    if !s.b("smooth_scroll") {
        args.push("--disable-smooth-scrolling".into());
    }
    if s.b("force_dark_sites") {
        args.push("--enable-features=WebContentsForceDark".into());
    }
    if s.b("autoplay_block") {
        args.push("--autoplay-policy=document-user-activation-required".into());
    }
    if s.b("disable_webgl") {
        args.push("--disable-3d-apis".into());
    }
    args.join(" ")
}
/// Runs at the start of every page: Global Privacy Control, fingerprinting
/// protection and hiding of empty ad slots. `__AERONIX_FP__` is replaced with true/false.
pub const CONTENT_JS: &str = r#"
(() => {
  if (window.__aeronix) return; window.__aeronix = true;
  const fp = __AERONIX_FP__, cosmetic = __AERONIX_ADS__, gpc = __AERONIX_GPC__;
  if (gpc) try { Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', { get: () => true, configurable: true }); } catch (e) {}
  if (fp) {
    // Per-site, per-session noise, so trackers cannot build a stable fingerprint.
    // Sandboxed frames refuse sessionStorage; without the try the protection below would stop there.
    let salt; try { salt = sessionStorage.__ax || (sessionStorage.__ax = Math.random()); } catch (e) { salt = Math.random(); }
    const seed = (() => { let h = 2166136261; const s = location.host + salt; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; })();
    const noise = (data) => { let x = seed; for (let i = 0; i < data.length; i += 97) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; data[i] = data[i] ^ (x & 1); } };
    const gid = CanvasRenderingContext2D.prototype.getImageData;
    CanvasRenderingContext2D.prototype.getImageData = function (...a) { const d = gid.apply(this, a); try { noise(d.data); } catch (e) {} return d; };
    const farble = (canvas) => { try { const ctx = canvas.getContext('2d'); if (ctx && canvas.width && canvas.height) { const d = gid.call(ctx, 0, 0, canvas.width, canvas.height); noise(d.data); ctx.putImageData(d, 0, 0); } } catch (e) {} };
    const tdu = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function (...a) { farble(this); return tdu.apply(this, a); };
    const tb = HTMLCanvasElement.prototype.toBlob;
    HTMLCanvasElement.prototype.toBlob = function (...a) { farble(this); return tb.apply(this, a); };
    for (const P of [window.WebGLRenderingContext, window.WebGL2RenderingContext]) {
      if (!P) continue;
      const gp = P.prototype.getParameter;
      P.prototype.getParameter = function (p) { if (p === 37445) return 'Aeronix'; if (p === 37446) return 'Aeronix Graphics'; return gp.call(this, p); };
    }
    try { Object.defineProperty(Navigator.prototype, 'hardwareConcurrency', { get: () => 4, configurable: true }); } catch (e) {}
    try { Object.defineProperty(Navigator.prototype, 'deviceMemory', { get: () => 8, configurable: true }); } catch (e) {}
    try { delete Navigator.prototype.getBattery; } catch (e) {}
    const ab = window.AudioBuffer && AudioBuffer.prototype.getChannelData;
    if (ab) AudioBuffer.prototype.getChannelData = function (...a) { const d = ab.apply(this, a); for (let i = 0; i < d.length; i += 199) d[i] += ((seed >> (i % 31)) & 1 ? 1e-7 : -1e-7); return d; };
  }
  if (cosmetic && window.top === window) {
    const css = `ins.adsbygoogle,[id^="google_ads_iframe"],[id^="div-gpt-ad"],iframe[src*="doubleclick.net"],iframe[src*="googlesyndication"],.ad-slot,.adslot,.ad-banner,.advertisement,.sponsored-ad,amp-ad,[data-ad-slot],[data-google-query-id]{display:none!important}`;
    const add = () => { const s = document.createElement('style'); s.textContent = css; (document.head || document.documentElement).appendChild(s); };
    if (document.documentElement) add(); else addEventListener('DOMContentLoaded', add);
  }
})();
"#;

pub fn content_script(fingerprint: bool, ads: bool, gpc: bool) -> String {
    let b = |v: bool| if v { "true" } else { "false" };
    CONTENT_JS.replace("__AERONIX_FP__", b(fingerprint)).replace("__AERONIX_ADS__", b(ads)).replace("__AERONIX_GPC__", b(gpc))
}

pub use aeronix_core::webcheck::is_local_host;

/// The HTTPS version of an http:// address, when it should be upgraded.
pub fn https_upgrade(u: &str) -> Option<String> {
    let parsed = url::Url::parse(u).ok()?;
    if parsed.scheme() != "http" || is_local_host(parsed.host_str()?) {
        return None;
    }
    let mut up = parsed.clone();
    up.set_scheme("https").ok()?;
    if up.port() == Some(80) {
        let _ = up.set_port(None);
    }
    Some(up.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocking_rules() {
        assert!(should_block("securepubads.doubleclick.net", "news.example.com"));
        assert!(should_block("www.google-analytics.com", "shop.example.com"));
        assert!(!should_block("doubleclick.net", "doubleclick.net")); // first party
        assert!(!should_block("cdn.example.com", "example.com"));
        assert!(!should_block("fonts.gstatic.com", "example.com"));
    }
    #[test]
    fn https_rules() {
        assert_eq!(https_upgrade("http://example.com/a?b=1").as_deref(), Some("https://example.com/a?b=1"));
        assert_eq!(https_upgrade("http://localhost:3000/"), None);
        assert_eq!(https_upgrade("http://192.168.1.1/"), None);
        assert_eq!(https_upgrade("https://example.com/"), None);
        assert_eq!(https_upgrade("http://router/"), None);
    }
}
