//! Pop-up blocking, Redirect Guard, the click-trap remover and the other helpers that run in pages.
//!
//! On every site, a page may open another site's window only for a link you clicked, or to sign in
//! or pay. Redirect Guard also stops pages from sending the tab you are on to advertising: to the
//! networks and addresses the block lists name, to addresses that look like ad tracking, or right
//! after opening a window. On a "guarded" site (one seen using a redirect network, or one you
//! chose) it holds anything that leaves the site until you say so.
//!
//! The click-trap remover deletes invisible layers laid over a page to turn any click into an ad.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

use aeronix_core::web;
use serde_json::{json, Value};
use tao::event_loop::EventLoopProxy;
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::{take_pwstr, AddScriptToExecuteOnDocumentCreatedCompletedHandler, FrameCreatedEventHandler, FrameWebMessageReceivedEventHandler, NavigationStartingEventHandler, SourceChangedEventHandler};
use windows::core::{Interface, BOOL, HSTRING, PWSTR};

use crate::shields::{self, Shared};
use crate::{filters, item, pages, sep, store, App, Ev, NavShared};

/// Networks that make their money from pop-unders and forced redirects.
pub const REDIRECT_NETWORKS: &[&str] = &[
    "popads.net", "popcash.net", "popmyads.com", "propellerads.com", "propellerclick.com", "monetag.com", "onclickads.net",
    "onclickalgo.com", "adsterra.com", "hilltopads.net", "clickadu.com", "admaven.com", "ad-maven.com", "adcash.com",
    "exoclick.com", "exosrv.com", "juicyads.com", "trafficstars.com", "trafficjunky.net",
];

pub fn is_redirect_network(host: &str) -> bool {
    REDIRECT_NETWORKS.iter().any(|n| web::is_within(host, n))
}

/// The site a host name belongs to. A numeric address is a site of its own.
pub fn site_of_host(host: &str) -> String {
    if host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok() {
        host.to_string()
    } else {
        web::registrable(host)
    }
}

/// The site an address belongs to ("a.news.example.com" belongs to "example.com").
pub fn site(url: &str) -> String {
    site_of_host(&shields::host_of(url))
}

/// Where people are sent to sign in, pay or share. A page may open these without a link.
const SIGN_IN: &[&str] = &[
    "accounts.google.com", "appleid.apple.com", "login.microsoftonline.com", "login.live.com", "login.windows.net", "facebook.com",
    "github.com", "gitlab.com", "paypal.com", "stripe.com", "okta.com", "auth0.com", "discord.com", "twitter.com", "x.com",
    "linkedin.com", "id.twitch.tv", "steamcommunity.com", "login.yahoo.com", "slack.com", "adyen.com", "braintreegateway.com",
    "razorpay.com", "klarna.com", "reddit.com", "pinterest.com", "wa.me", "whatsapp.com", "t.me", "telegram.me",
];

fn is_sign_in(to: &str, host: &str) -> bool {
    let path = url::Url::parse(to).map(|u| u.path().to_ascii_lowercase()).unwrap_or_default();
    SIGN_IN.iter().any(|s| web::is_within(host, s))
        || ["accounts.", "login.", "auth.", "sso.", "pay.", "checkout."].iter().any(|p| host.starts_with(p))
        || ["/oauth", "/authorize", "/__/auth/"].iter().any(|p| path.contains(p))
}

/// Is the address one that is there to advertise?
fn is_ad_destination(from: &str, to: &str, host: &str) -> bool {
    is_redirect_network(host) || filters::is_popup_host(host) || filters::blocks(to, from, "document")
}

/// Marks of ad tracking in an address, and endings that advertisers buy by the thousand.
fn looks_like_ad(to: &str) -> bool {
    let Ok(u) = url::Url::parse(to) else { return false };
    let rest = format!("{}?{}", u.path(), u.query().unwrap_or("")).to_ascii_lowercase();
    let ending = u.host_str().and_then(|h| h.rsplit('.').next()).unwrap_or("");
    ["zoneid=", "zone_id=", "clickid=", "popunder", "/afu.php", "/apu.php", "smartlink"].iter().any(|m| rest.contains(m))
        || ["xyz", "top", "click", "icu", "buzz", "monster", "cfd", "sbs", "quest", "rest"].contains(&ending)
}

/// How a page is trying to go somewhere.
#[derive(Clone, Copy, Default)]
pub struct Move {
    /// In a new window or tab, rather than the one it is in.
    pub new_window: bool,
    /// A window with a size of its own (sign-in pages use these).
    pub sized: bool,
    /// The user clicked a link, or sent a form, that leads to that site.
    pub clicked: bool,
    /// The page opened a window a moment ago.
    pub just_opened: bool,
}

#[derive(Default)]
pub struct Guard {
    /// Redirect Guard.
    pub enabled: AtomicBool,
    /// Pop-up ad blocking.
    pub popups: AtomicBool,
    /// Sites the user chose to always guard.
    pub always: RwLock<HashSet<String>>,
    /// Sites where the user allowed redirects and pop-ups.
    pub never: RwLock<HashSet<String>>,
    /// Sites seen using a redirect network since the browser started.
    pub found: RwLock<HashSet<String>>,
}

impl Guard {
    /// True when nothing may leave this site without the user's word.
    pub fn guards(&self, site: &str) -> bool {
        self.enabled.load(Ordering::Relaxed)
            && !self.never.read().unwrap().contains(site)
            && (self.always.read().unwrap().contains(site) || self.found.read().unwrap().contains(site))
    }

    /// Should the page at `from` be stopped from going to `to`?
    pub fn stops(&self, from: &str, to: &str, how: Move) -> bool {
        let redirects = self.enabled.load(Ordering::Relaxed);
        let popups = how.new_window && self.popups.load(Ordering::Relaxed);
        if !(redirects || popups) || !store::is_web_url(from) || pages::is_internal(from) || pages::is_internal(to) {
            return false;
        }
        let here = site(from);
        if self.never.read().unwrap().contains(&here) {
            return false;
        }
        let there = shields::host_of(to);
        if there.is_empty() {
            // Pop-unders often open an empty window first and send it somewhere afterwards.
            let blank = to.is_empty() || to.starts_with("about:blank");
            return blank && how.new_window && (self.guards(&here) || (popups && !how.clicked && !how.sized));
        }
        if site_of_host(&there) == here {
            return false;
        }
        if is_ad_destination(from, to, &there) {
            if redirects {
                self.found.write().unwrap().insert(here);
            }
            return true;
        }
        let sign_in = is_sign_in(to, &there);
        if self.guards(&here) {
            // A site the user chose lets nothing out; one we noticed may still sign you in.
            return !sign_in || self.always.read().unwrap().contains(&here);
        }
        if sign_in || how.clicked {
            return false;
        }
        popups || (redirects && !how.new_window && (how.just_opened || looks_like_ad(to)))
    }
}

// ---------------------------------------------------------------- where each tab is

/// What the navigation handlers need to know about the tabs.
#[derive(Default)]
pub struct Paths {
    /// The address the browser itself is about to load (address bar, bookmark, button).
    asked: Mutex<HashMap<u32, String>>,
    /// The navigation that came from such a request; its server redirects are followed too.
    trusted: Mutex<HashMap<u32, u64>>,
    /// The page each tab shows now.
    shown: Mutex<HashMap<u32, String>>,
    /// Tabs a page opened that have not shown anything yet.
    openers: Mutex<HashMap<u32, Opener>>,
    /// Links the user just clicked in each tab: (the site, until when it counts).
    clicks: Mutex<HashMap<u32, Vec<(String, Instant)>>>,
    /// The navigation that came from such a click; its server redirects count too.
    followed: Mutex<HashMap<u32, u64>>,
    /// When each tab's page last opened a window.
    opened: Mutex<HashMap<u32, Instant>>,
}

#[derive(Clone)]
struct Opener {
    tab: u32,
    page: String,
    clicked: bool,
}

/// How long a click counts, and how long a choice from the right-click menu does.
const CLICK: Duration = Duration::from_secs(5);
const MENU_CLICK: Duration = Duration::from_secs(60);
const JUST_OPENED: Duration = Duration::from_secs(3);

fn normal(u: &str) -> String {
    url::Url::parse(u).map(|u| u.to_string()).unwrap_or_else(|_| u.to_string())
}

impl Paths {
    pub fn ask(&self, id: u32, url: &str) {
        self.asked.lock().unwrap().insert(id, normal(url));
    }

    pub fn opened_by(&self, id: u32, opener: u32, url: &str) {
        let from = Opener { tab: opener, page: self.source(opener), clicked: self.was_clicked(opener, url) };
        self.openers.lock().unwrap().insert(id, from);
    }

    pub fn opener(&self, id: u32) -> Option<u32> {
        self.openers.lock().unwrap().get(&id).map(|o| o.tab)
    }

    /// The user clicked a link to `url` in this tab (`menu`: opened its right-click menu).
    pub fn click(&self, id: u32, url: &str, menu: bool) {
        let there = site(url);
        if there.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut clicks = self.clicks.lock().unwrap();
        let list = clicks.entry(id).or_default();
        list.retain(|(_, until)| *until > now);
        if list.len() >= 8 {
            list.remove(0);
        }
        list.push((there, now + if menu { MENU_CLICK } else { CLICK }));
    }

    pub fn was_clicked(&self, id: u32, to: &str) -> bool {
        let there = site(to);
        let now = Instant::now();
        self.clicks.lock().unwrap().get(&id).is_some_and(|l| l.iter().any(|(s, until)| *s == there && *until > now))
    }

    /// A page asked for a window.
    pub fn opening(&self, id: u32) {
        self.opened.lock().unwrap().insert(id, Instant::now());
    }

    /// How a navigation of this tab came about.
    fn how(&self, id: u32, to: &str, navigation: u64, redirected: bool) -> Move {
        // The first page of a tab another page opened is still that page's pop-up.
        if let Some(o) = self.openers.lock().unwrap().get(&id) {
            return Move { new_window: true, clicked: o.clicked, ..Default::default() };
        }
        let direct = !redirected && self.was_clicked(id, to);
        let mut followed = self.followed.lock().unwrap();
        if direct {
            followed.insert(id, navigation);
        }
        let clicked = direct || followed.get(&id) == Some(&navigation);
        let just_opened = self.opened.lock().unwrap().get(&id).is_some_and(|t| t.elapsed() < JUST_OPENED);
        Move { clicked, just_opened, ..Default::default() }
    }

    /// The page that is asking: the tab's own, or for a tab a page just opened, that page.
    pub fn source(&self, id: u32) -> String {
        let shown = self.shown.lock().unwrap().get(&id).cloned().filter(|u| store::is_web_url(u));
        shown.or_else(|| self.openers.lock().unwrap().get(&id).map(|o| o.page.clone())).unwrap_or_default()
    }

    pub fn forget(&self, id: u32) {
        self.asked.lock().unwrap().remove(&id);
        self.trusted.lock().unwrap().remove(&id);
        self.shown.lock().unwrap().remove(&id);
        self.openers.lock().unwrap().remove(&id);
        self.clicks.lock().unwrap().remove(&id);
        self.followed.lock().unwrap().remove(&id);
        self.opened.lock().unwrap().remove(&id);
    }

    /// Did the browser itself start this navigation?
    fn ours(&self, id: u32, to: &str, navigation: u64, redirected: bool) -> bool {
        if !redirected {
            let mut asked = self.asked.lock().unwrap();
            if asked.get(&id).is_some_and(|u| *u == normal(to)) {
                asked.remove(&id);
                self.trusted.lock().unwrap().insert(id, navigation);
                return true;
            }
        }
        self.trusted.lock().unwrap().get(&id) == Some(&navigation)
    }
}

/// The http:// addresses being tried as https://, one for each tab, so that a failure can offer the
/// insecure version. Kept by navigation, because the page before can finish loading after the new
/// one has started.
#[derive(Default)]
pub struct Upgrades(Mutex<HashMap<u32, Upgrade>>);

struct Upgrade {
    http: String,
    https: String,
    navigation: Option<u64>,
}

impl Upgrades {
    /// An http:// address is about to be tried as https://. False when that very address is being
    /// tried already and the site sent the tab back to it: trying again would go round for ever.
    pub fn start(&self, id: u32, http: &str, https: &str) -> bool {
        let mut all = self.0.lock().unwrap();
        if all.get(&id).is_some_and(|u| u.navigation.is_some() && normal(&u.http) == normal(http)) {
            all.remove(&id);
            return false;
        }
        all.insert(id, Upgrade { http: http.to_string(), https: https.to_string(), navigation: None });
        true
    }

    /// A navigation has started: remember its number if it is the one we asked for.
    pub fn began(&self, id: u32, to: &str, navigation: u64) {
        if let Some(u) = self.0.lock().unwrap().get_mut(&id) {
            if u.navigation.is_none() && normal(&u.https) == normal(to) {
                u.navigation = Some(navigation);
            }
        }
    }

    /// A navigation has ended. The http:// address to offer, when it was our try and it failed.
    pub fn finished(&self, id: u32, navigation: u64, failed: bool) -> Option<String> {
        let mut all = self.0.lock().unwrap();
        if all.get(&id).is_none_or(|u| u.navigation != Some(navigation)) {
            return None;
        }
        all.remove(&id).filter(|_| failed).map(|u| u.http)
    }
}

/// Checks every top-level navigation of a tab: Redirect Guard first, then Site Watch and HTTPS.
/// Must be attached before the tab loads its first page.
pub fn watch_navigation(core: &ICoreWebView2, id: u32, shared: Arc<Shared>, nav: Arc<NavShared>, proxy: EventLoopProxy<Ev>) {
    let (n1, n2) = (nav.clone(), nav);
    let starting = NavigationStartingEventHandler::create(Box::new(move |_, args: Option<ICoreWebView2NavigationStartingEventArgs>| {
        let Some(args) = args else { return Ok(()) };
        unsafe {
            let mut uri = PWSTR::null();
            args.Uri(&mut uri)?;
            let to = take_pwstr(uri);
            let mut redirected = BOOL::default();
            args.IsRedirected(&mut redirected)?;
            let mut navigation = 0u64;
            args.NavigationId(&mut navigation)?;
            n1.upgrades.began(id, &to, navigation);
            // Back, forward and reload only return to pages already visited.
            let mut kind = COREWEBVIEW2_NAVIGATION_KIND_NEW_DOCUMENT;
            if let Ok(a3) = args.cast::<ICoreWebView2NavigationStartingEventArgs3>() {
                a3.NavigationKind(&mut kind)?;
            }
            let ours = n1.tabs.ours(id, &to, navigation, redirected.as_bool()) || kind != COREWEBVIEW2_NAVIGATION_KIND_NEW_DOCUMENT;
            // A link with a detour in it (privacy.rs). Where it really leads is what gets judged.
            let straight = if kind == COREWEBVIEW2_NAVIGATION_KIND_NEW_DOCUMENT { shared.privacy.straight(&to) } else { None };
            let stopped = !ours && {
                let (from, how) = (n1.tabs.source(id), n1.tabs.how(id, &to, navigation, redirected.as_bool()));
                shared.stops(&from, &to, how) || straight.as_ref().is_some_and(|real| shared.stops(&from, real, how))
            };
            if stopped {
                args.SetCancel(true)?;
                let _ = proxy.send_event(Ev::RedirectBlocked(id, straight.unwrap_or(to)));
            } else if !crate::nav_decide(id, straight.as_deref().unwrap_or(&to), &n1, &proxy) {
                args.SetCancel(true)?;
            } else if let Some(real) = straight {
                args.SetCancel(true)?;
                let _ = proxy.send_event(Ev::Load(id, real));
            }
        }
        Ok(())
    }));
    let changed = SourceChangedEventHandler::create(Box::new(move |sender: Option<ICoreWebView2>, _| {
        let Some(sender) = sender else { return Ok(()) };
        let mut uri = PWSTR::null();
        unsafe { sender.Source(&mut uri)? };
        let page = take_pwstr(uri);
        if store::is_web_url(&page) {
            n2.tabs.openers.lock().unwrap().remove(&id);
        }
        n2.tabs.shown.lock().unwrap().insert(id, page);
        Ok(())
    }));
    let mut token = 0i64;
    unsafe {
        let _ = core.add_NavigationStarting(&starting, &mut token);
        let _ = core.add_SourceChanged(&changed, &mut token);
    }
}

// ---------------------------------------------------------------- clicked links

/// Known only to our own page script, so a page cannot claim that you clicked something.
static TOKEN: LazyLock<String> = LazyLock::new(|| {
    use std::hash::{BuildHasher, Hasher};
    let part = || std::collections::hash_map::RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}", part(), part())
});

/// If a message from a page reports a clicked link, notes it.
pub fn link_message(nav: &NavShared, id: u32, message: &str) -> bool {
    if !message.contains("\"link\"") {
        return false;
    }
    let Ok(v) = serde_json::from_str::<Value>(message) else { return false };
    if v.get("cmd").and_then(Value::as_str) != Some("link") {
        return false;
    }
    if v.get("t").and_then(Value::as_str) == Some(TOKEN.as_str()) {
        if let Some(u) = v.get("u").and_then(Value::as_str).filter(|u| store::is_web_url(u)) {
            nav.tabs.click(id, u, v.get("menu").and_then(Value::as_bool).unwrap_or(false));
        }
    }
    true
}

/// What frames of other sites tell the browser: links you clicked, and typing for the key sounds.
pub fn watch_frames(core: &ICoreWebView2, id: u32, nav: Arc<NavShared>, proxy: EventLoopProxy<Ev>) {
    let Ok(core) = core.cast::<ICoreWebView2_4>() else { return };
    let created = FrameCreatedEventHandler::create(Box::new(move |_, args: Option<ICoreWebView2FrameCreatedEventArgs>| {
        let Some(args) = args else { return Ok(()) };
        let (nav, proxy) = (nav.clone(), proxy.clone());
        let heard = FrameWebMessageReceivedEventHandler::create(Box::new(move |_, args: Option<ICoreWebView2WebMessageReceivedEventArgs>| {
            let Some(args) = args else { return Ok(()) };
            let mut message = PWSTR::null();
            if unsafe { args.TryGetWebMessageAsString(&mut message) }.is_ok() {
                let message = take_pwstr(message);
                match crate::gaming::keys::message(&message) {
                    Some(kind) => { let _ = proxy.send_event(Ev::Typed(kind)); }
                    None => { link_message(&nav, id, &message); }
                }
            }
            Ok(())
        }));
        let mut token = 0i64;
        unsafe {
            if let Ok(frame) = args.Frame()?.cast::<ICoreWebView2Frame2>() {
                let _ = frame.add_WebMessageReceived(&heard, &mut token);
            }
        }
        Ok(())
    }));
    let mut token = 0i64;
    unsafe {
        let _ = core.add_FrameCreated(&created, &mut token);
    }
}

// ---------------------------------------------------------------- what runs in pages

const PAGE_JS: &str = r#"
(() => {
  if (window.__aeronixGuard) return; window.__aeronixGuard = true;
  const up = location.ancestorOrigins;
  let top = location.hostname;
  try { if (up && up.length) top = new URL(up[up.length - 1]).hostname; } catch (e) {}
  if (__AERONIX_OFF__.includes(top) || /^aeronix\.(newtab|settings|history|warning|insecure)$/.test(top)) return;
  const traps = __AERONIX_TRAPS__, ads = __AERONIX_ADS__, token = '__AERONIX_TOKEN__';
  // Taken before the page runs, so the page can neither read nor replace them.
  const post = (() => {
    const w = window.chrome && window.chrome.webview, text = JSON.stringify, send = w && w.postMessage.bind(w);
    return (m) => { try { send(text(m)); } catch (e) {} };
  })();
  const clickTraps = () => {
  let strict = false;
  window.__aeronixStrict = () => { strict = true; };   // pages can only make it stricter

  const siteOf = (h) => /^[\d.]+$|:/.test(h) ? h : h.split('.').slice(-2).join('.');
  const away = (u) => { try { const x = new URL(u, location.href); return /^https?:$/.test(x.protocol) && siteOf(x.hostname) !== siteOf(location.hostname); } catch (e) { return false; } };
  const clear = (c) => c === 'transparent' || /^rgba\(.*,\s*0(\.0[0-4]\d*)?\)$/.test(c);
  const covers = (el) => {
    const r = el.getBoundingClientRect(), w = innerWidth, h = innerHeight;
    return w >= 200 && h >= 150 && Math.min(r.right, w) - Math.max(r.left, 0) >= w * 0.85 && Math.min(r.bottom, h) - Math.max(r.top, 0) >= h * 0.85;
  };
  // A reason to think it is advertising. Ordinary menus and dialogs also lay clear layers over a
  // page, so being invisible is not enough by itself.
  const suspicious = (el, style) => {
    let z = 0;
    for (let e = el; e && e !== document.documentElement; e = e.parentElement) z = Math.max(z, parseInt(getComputedStyle(e).zIndex, 10) || 0);
    const link = el.closest('a[href]');
    return z >= 100000 || (!!link && away(link.href)) || (el.tagName === 'IFRAME' && !!el.src && away(el.src)) || (strict && (style.position === 'fixed' || z >= 100));
  };
  const unseen = (el, style) => {
    if (el.matches('input,textarea,select,video,canvas') || el.querySelector('input,textarea,select,video,canvas')) return false;
    let opacity = 1;
    for (let e = el; e && opacity > 0.05; e = e.parentElement) opacity *= parseFloat(getComputedStyle(e).opacity);
    if (opacity <= 0.05) return true;
    const kids = el.getElementsByTagName('*');
    if (kids.length > 12 || el.textContent.trim()) return false;
    return [el, ...kids].every((e) => {
      const s = e === el ? style : getComputedStyle(e);
      return !/^(img|iframe|svg|button)$/i.test(e.tagName) && clear(s.backgroundColor) && s.backgroundImage === 'none' && s.borderStyle === 'none' &&
        s.boxShadow === 'none' && (!s.backdropFilter || s.backdropFilter === 'none') && getComputedStyle(e, '::before').content === 'none';
    });
  };
  const trap = (el) => {
    if (el === document.body || el === document.documentElement || !covers(el)) return false;
    const s = getComputedStyle(el);
    return s.pointerEvents !== 'none' && s.visibility !== 'hidden' && suspicious(el, s) && unseen(el, s);
  };
  // The outermost trap around what was hit.
  const find = (el) => {
    let found = null;
    for (let i = 0; el instanceof Element && i < 4; i++, el = el.parentElement) if (trap(el)) found = el;
    return found;
  };
  const remove = (el) => {
    el.style.setProperty('display', 'none', 'important');
    if (window.top === window) post({ cmd: 'trap-removed' });
  };

  // A click that lands on a trap is swallowed whole, so the page cannot act on it.
  let eating = 0;
  const first = (e) => {
    if (!e.isTrusted) return;
    const stop = () => { e.preventDefault(); e.stopImmediatePropagation(); };
    if (Date.now() < eating) { stop(); if (e.type === 'click' || e.type === 'auxclick') eating = 0; return; }
    const t = find(e.target);
    if (t) { stop(); remove(t); eating = Date.now() + 700; }
  };
  for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click', 'auxclick', 'touchstart', 'touchend']) addEventListener(type, first, { capture: true, passive: false });

  // Most traps are removed before they are ever clicked. Two sightings in a row are needed, so a
  // dialog that is still fading in is left alone.
  let last = new Set();
  setInterval(() => {
    if (document.hidden) return;
    const now = new Set();
    for (const [x, y] of [[0.5, 0.5], [0.15, 0.2], [0.85, 0.8]]) {
      const t = find(document.elementFromPoint(innerWidth * x, innerHeight * y));
      if (t) now.add(t);
    }
    now.forEach((t) => { if (last.has(t)) remove(t); });
    last = now;
  }, 600);
  };
  if (traps) clickTraps();   // first, so a trapped click never counts as a clicked link

  // Tell the browser which links you click: those may open their site, scripts may not.
  const report = (url, menu) => { if (/^https?:/i.test(url)) post({ cmd: 'link', t: token, u: url, menu }); };
  let pressed = null;
  const note = (e, menu) => {
    if (!e.isTrusted) return;
    const path = e.composedPath();
    pressed = path[0];
    const a = path.find((n) => n instanceof Element && n.matches('a[href], area[href]'));
    if (!a) return;
    const r = a.getBoundingClientRect();
    if (r.width >= innerWidth * 0.85 && r.height >= innerHeight * 0.85) return;   // a link over the whole page
    report(String(a.href.baseVal === undefined ? a.href : new URL(a.href.baseVal, location.href)), menu);
  };
  addEventListener('pointerdown', (e) => note(e, false), true);
  addEventListener('contextmenu', (e) => note(e, true), true);
  addEventListener('keydown', (e) => { if (e.key === 'Enter') note(e, false); }, true);
  addEventListener('submit', (e) => {
    const form = e.target;
    if (!e.isTrusted || !pressed || !form.contains(pressed)) return;
    try { report(new URL((e.submitter && e.submitter.getAttribute('formaction')) || form.getAttribute('action') || '', location.href).href, false); } catch (x) {}
  }, true);

  if (!ads) return;
  const hide = (css) => {
    const s = document.createElement('style');
    s.textContent = css;
    (document.head || document.documentElement).appendChild(s);
  };

  // YouTube's video ads come from the same place as its videos, so no list can block them: skip them.
  if (/(^|\.)youtube(-nocookie)?\.com$/.test(location.hostname)) {
    const css = 'ytd-ad-slot-renderer,ytd-display-ad-renderer,ytd-in-feed-ad-layout-renderer,ytd-promoted-sparkles-web-renderer,ytd-banner-promo-renderer,#masthead-ad,.ytp-ad-overlay-container{display:none!important}';
    if (document.documentElement) hide(css); else addEventListener('DOMContentLoaded', () => hide(css));
    setInterval(() => {
      const player = document.querySelector('.html5-video-player.ad-showing');
      if (!player) return;
      const video = player.querySelector('video');
      if (video && video.duration > 0 && video.duration < 600 && video.currentTime < video.duration - 0.2) video.currentTime = video.duration;
      const skip = player.querySelector('.ytp-skip-ad-button, .ytp-ad-skip-button, .ytp-ad-skip-button-modern');
      if (skip) skip.click();
    }, 250);
  }

  // Hide what the block lists say: report the class names and ids in use, get the rules back.
  if (window.top !== window) return;
  window.__aeronixHide = hide;
  const seen = new Set(), classes = [], ids = [];
  let first = true, timer = 0;
  const add = (list, key, name) => { if (seen.size < 20000 && !seen.has(key)) { seen.add(key); list.push(name); } };
  const take = (el) => {
    const id = el.getAttribute('id');
    if (id) add(ids, '#' + id, id);
    for (const c of el.classList) add(classes, '.' + c, c);
  };
  const flush = () => {
    timer = 0;
    if (!first && !classes.length && !ids.length) return;
    post({ cmd: 'cosmetic', first, c: classes.splice(0, 2000), i: ids.splice(0, 2000) });
    first = false;
    if (classes.length || ids.length) later();
  };
  const later = () => { if (!timer) timer = setTimeout(flush, 300); };
  new MutationObserver((changes) => {
    for (const m of changes) {
      if (m.type === 'attributes') take(m.target);
      else for (const n of m.addedNodes) if (n.nodeType === 1) { take(n); n.querySelectorAll('[class], [id]').forEach(take); }
    }
    later();
  }).observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['class', 'id'] });
  later();
})();
"#;

/// The script for every page. `traps` and `ads` switch those parts; `off` are the sites with
/// Shields down.
pub fn page_script(traps: bool, ads: bool, off: &[String]) -> String {
    PAGE_JS
        .replace("__AERONIX_TRAPS__", if traps { "true" } else { "false" })
        .replace("__AERONIX_ADS__", if ads { "true" } else { "false" })
        .replace("__AERONIX_TOKEN__", &TOKEN)
        .replace("__AERONIX_OFF__", &json!(off).to_string())
}

/// A tab's copy of the script: (its text, the id WebView2 gave it).
pub type ScriptSlot = Rc<RefCell<(String, String)>>;

/// Puts the script into every page the tab loads from now on, replacing the one from before.
pub fn set_script(core: &ICoreWebView2, slot: &ScriptSlot, text: String) {
    if slot.borrow().0 == text {
        return;
    }
    let old = std::mem::replace(&mut *slot.borrow_mut(), (text.clone(), String::new())).1;
    unsafe {
        if !old.is_empty() {
            let _ = core.RemoveScriptToExecuteOnDocumentCreated(&HSTRING::from(old));
        }
        if !text.is_empty() {
            let slot = slot.clone();
            let done = AddScriptToExecuteOnDocumentCreatedCompletedHandler::create(Box::new(move |_, id: String| {
                slot.borrow_mut().1 = id;
                Ok(())
            }));
            let _ = core.AddScriptToExecuteOnDocumentCreated(&HSTRING::from(text), &done);
        }
    }
}

// ---------------------------------------------------------------- what the user sees

impl App {
    /// A redirect or pop-up was stopped. The notice goes to the page that tried it.
    pub(crate) fn redirect_blocked(&mut self, id: u32, url: String) {
        let opener = self.nav.tabs.opener(id);
        if let Some(i) = self.tab_index(opener.unwrap_or(id)) {
            self.tabs[i].redirects += 1;
            self.tabs[i].redirect = url;
        }
        // A tab opened only to be redirected has nothing to show.
        if opener.is_some() && self.tabs.len() > 1 {
            self.close_tab(id);
        }
        self.push_state();
    }

    pub(crate) fn redirect_menu(&mut self, x: f64, y: f64) {
        let Some(t) = self.active_tab() else { return };
        if t.redirect.is_empty() {
            return;
        }
        let host = shields::host_of(&t.redirect);
        let target = if host.is_empty() { "an empty pop-up window".to_string() } else { host };
        let mut items: Vec<Value> = vec![
            json!({"head": "Pop-up and redirect blocker"}),
            json!({"line": format!("Stopped this page from opening {target}"), "tone": "warn"}),
        ];
        if store::is_web_url(&t.redirect) {
            items.push(item("redir-open", "", "Open it anyway in a new tab", ""));
        }
        items.push(item("redir-allow", "", "Allow pop-ups and redirects here", ""));
        items.push(sep());
        items.push(item("redir-dismiss", "", "Keep blocking", ""));
        self.show_menu(items, x, y);
    }

    pub(crate) fn redirect_action(&mut self, act: &str) {
        let Some(i) = self.tab_index(self.active) else { return };
        let (url, private) = (std::mem::take(&mut self.tabs[i].redirect), self.tabs[i].private);
        self.tabs[i].redirects = 0;
        match act {
            "redir-open" if store::is_web_url(&url) => self.open_tab(&url, private),
            "redir-allow" => self.set_site_redirects(false),
            _ => {}
        }
        self.push_state();
    }

    /// Turns "nothing leaves this site" on or off for the site in front.
    pub(crate) fn set_site_redirects(&mut self, block: bool) {
        let Some(t) = self.active_tab() else { return };
        let here = site(&t.url);
        if here.is_empty() {
            return;
        }
        self.settings.redirect_block.retain(|s| *s != here);
        self.settings.redirect_allow.retain(|s| *s != here);
        if block {
            self.settings.redirect_block.push(here);
        } else {
            self.settings.redirect_allow.push(here);
        }
        self.apply_settings();
    }

    /// Hides what the block lists say to hide on a page, given the class names and ids it uses.
    pub(crate) fn hide_ads(&self, id: u32, page: &str, message: &Value) {
        let Some(i) = self.tab_index(id) else { return };
        if !self.settings.b("block_ads") || !store::is_web_url(page) || pages::is_internal(page) || !self.shields_up(&shields::host_of(page)) {
            return;
        }
        let names = |key: &str| -> Vec<&str> { message.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).take(2000).collect()).unwrap_or_default() };
        let (mut selectors, exceptions, generic) = filters::hidden_on(page);
        // The site's own rules were sent with the first message.
        if !message.get("first").and_then(Value::as_bool).unwrap_or(false) {
            selectors.clear();
        }
        if generic {
            selectors.extend(filters::hidden_for(&names("c"), &names("i"), &exceptions));
        }
        let css = filters::css(&selectors);
        if !css.is_empty() {
            let _ = self.tabs[i].view.evaluate_script(&format!("window.__aeronixHide && __aeronixHide({})", json!(css)));
        }
    }

    /// Once a guarded site has loaded, its click-trap remover gets stricter.
    pub(crate) fn tighten(&self, i: usize) {
        let t = &self.tabs[i];
        if self.shared.guard.guards(&site(&t.url)) {
            let _ = t.view.evaluate_script("window.__aeronixStrict && __aeronixStrict()");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_https_try_offers_the_http_page() {
        let u = Upgrades::default();
        assert!(u.start(1, "http://a.example/", "https://a.example/"));
        // The page before finishes after the try has started: that says nothing about the try.
        assert_eq!(u.finished(1, 4, false), None);
        u.began(1, "https://a.example/", 5);
        assert_eq!(u.finished(1, 5, true).as_deref(), Some("http://a.example/"));
        // A try that works is forgotten.
        assert!(u.start(1, "http://b.example/", "https://b.example/"));
        u.began(1, "https://b.example/", 6);
        assert_eq!(u.finished(1, 6, false), None);
        // A site that sends the tab straight back to http is not tried for ever.
        assert!(u.start(1, "http://c.example/", "https://c.example/"));
        u.began(1, "https://c.example/", 7);
        assert!(!u.start(1, "http://c.example/", "https://c.example/"));
    }

    fn guard() -> Guard {
        let g = Guard::default();
        g.enabled.store(true, Ordering::Relaxed);
        g
    }

    const HERE: Move = Move { new_window: false, sized: false, clicked: false, just_opened: false };
    const WINDOW: Move = Move { new_window: true, ..HERE };
    const CLICKED: Move = Move { clicked: true, ..WINDOW };

    #[test]
    fn redirect_networks_are_stopped_and_mark_the_site() {
        let g = guard();
        // An ordinary site may link and redirect elsewhere.
        assert!(!g.stops("https://news.test/a", "https://other.test/", HERE));
        assert!(!g.stops("https://news.test/a", "https://other.test/", WINDOW));
        // But never to a redirect network, and doing so makes it guarded.
        assert!(g.stops("https://news.test/a", "https://go.popads.net/x", CLICKED));
        assert!(g.guards("news.test"));
        assert!(g.stops("https://news.test/a", "https://other.test/", HERE));
        assert!(g.stops("https://news.test/a", "about:blank", WINDOW));
        assert!(!g.stops("https://news.test/a", "https://cdn.news.test/b", HERE));
        assert!(!g.stops("https://news.test/a", "https://accounts.google.com/o/oauth2", WINDOW));
        // Two numeric addresses are two sites, even when they end alike.
        assert_eq!(site("http://10.0.0.1/"), "10.0.0.1");
        assert_ne!(site("http://10.0.0.1/"), site("http://192.168.0.1/"));
    }

    #[test]
    fn pop_ups_open_only_for_clicks_and_sign_in() {
        let g = guard();
        g.popups.store(true, Ordering::Relaxed);
        let from = "https://news.test/a";
        assert!(g.stops(from, "https://other.test/", WINDOW));
        assert!(g.stops(from, "about:blank", WINDOW));
        assert!(!g.stops(from, "about:blank", Move { sized: true, ..WINDOW }));
        assert!(!g.stops(from, "blob:https://news.test/1234", WINDOW));
        assert!(!g.stops(from, "https://other.test/", CLICKED));
        assert!(!g.stops(from, "https://news.test/b", WINDOW));
        for ok in ["https://accounts.google.com/x", "https://www.paypal.com/pay", "https://id.shop.test/oauth/start", "https://twitter.com/intent/tweet"] {
            assert!(!g.stops(from, ok, WINDOW), "{ok}");
        }
        // Redirect Guard off: pop-ups are still blocked, ordinary redirects are not.
        g.enabled.store(false, Ordering::Relaxed);
        assert!(g.stops(from, "https://other.test/", WINDOW));
        assert!(!g.stops(from, "https://offer.test/?zoneid=1", HERE));
        // The user's exception covers pop-ups too.
        g.never.write().unwrap().insert("news.test".into());
        assert!(!g.stops(from, "https://other.test/", WINDOW));
    }

    #[test]
    fn redirects_that_look_like_ads_are_stopped() {
        let g = guard();
        let from = "https://news.test/a";
        assert!(g.stops(from, "https://offers.test/lp?zoneid=77", HERE));
        assert!(g.stops(from, "https://win-a-prize.xyz/", HERE));
        // A page that opens a window and sends itself elsewhere at once.
        assert!(g.stops(from, "https://other.test/", Move { just_opened: true, ..HERE }));
        // The same addresses are fine when you clicked them.
        let clicked = Move { clicked: true, just_opened: true, ..HERE };
        assert!(!g.stops(from, "https://win-a-prize.xyz/", clicked));
        assert!(!g.stops(from, "https://offers.test/lp?zoneid=77", clicked));
    }

    #[test]
    fn a_click_counts_for_its_own_site_and_tab() {
        let p = Paths::default();
        p.click(1, "https://shop.test/item", false);
        assert!(p.was_clicked(1, "https://www.shop.test/other"));
        assert!(!p.was_clicked(1, "https://ads.test/"));
        assert!(!p.was_clicked(2, "https://shop.test/item"));
        // A server redirect of the clicked link keeps counting; another navigation does not.
        assert!(p.how(1, "https://shop.test/item", 5, false).clicked);
        assert!(p.how(1, "https://cdn.test/final", 5, true).clicked);
        assert!(!p.how(1, "https://cdn.test/final", 6, false).clicked);
        // A tab opened by a click keeps that until it shows a page.
        p.opened_by(3, 1, "https://shop.test/item");
        let how = p.how(3, "https://elsewhere.test/", 7, true);
        assert!(how.new_window && how.clicked);
        p.forget(1);
        assert!(!p.was_clicked(1, "https://shop.test/item"));
    }

    #[test]
    fn the_users_choice_wins() {
        let g = guard();
        g.always.write().unwrap().insert("films.test".into());
        assert!(g.stops("https://films.test/", "https://anywhere.test/", HERE));
        assert!(g.stops("https://films.test/", "https://accounts.google.com/", WINDOW));
        g.never.write().unwrap().insert("films.test".into());
        assert!(!g.stops("https://films.test/", "https://popads.net/", WINDOW));
        // Aeronix's own pages and switching the guard off.
        assert!(!g.stops("https://aeronix.newtab/", "https://popads.net/", HERE));
        g.enabled.store(false, Ordering::Relaxed);
        assert!(!g.stops("https://news.test/", "https://popads.net/", WINDOW));
    }

    #[test]
    fn a_page_cannot_pass_itself_off_as_the_browser() {
        let p = Paths::default();
        p.ask(1, "https://example.com");
        assert!(!p.ours(1, "https://ads.test/", 10, false));
        assert!(p.ours(1, "https://example.com/", 11, false)); // what we asked for
        assert!(p.ours(1, "https://elsewhere.test/", 11, true)); // its server redirect
        assert!(!p.ours(1, "https://example.com/", 12, false)); // asked once, trusted once
    }

    #[test]
    fn the_page_script_carries_the_switches_and_exceptions() {
        let js = page_script(false, true, &["bank.test".into()]);
        assert!(js.contains(r#"["bank.test"].includes(top)"#));
        assert!(js.contains("const traps = false, ads = true"));
        assert!(!js.contains("__AERONIX_"));
    }
}
