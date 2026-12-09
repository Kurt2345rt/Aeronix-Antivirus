//! Thoren Browser: a private, secure browser that comes with Thoren Antivirus.
//!
//! The interface, tabs, Shields (ad, tracker and fingerprint blocking), HTTPS upgrades and the
//! Thoren Site Watch checks are our own code. Pages are drawn by Microsoft's WebView2 engine
//! (Chromium, kept up to date by Windows), the same approach Brave takes with Chromium: building a
//! web engine from scratch would leave users less safe, not more.
//!
//! Window layout (no system title bar): a "chrome" webview on top (tabs, window buttons, address
//! bar, bookmarks), one webview per tab below it, a side drawer on the right (Shields, downloads,
//! bookmarks, menu), a sidebar on the left in gaming mode, and a small overlay webview for pop-up
//! menus, the find bar and dialogs.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod appmenu;
mod extensions;
mod extras;
mod linkcheck;
mod deepscan;
mod pagemenu;
mod qr;
mod vault;
mod tabtools;
mod downloads;
mod filters;
mod gaming;
mod ghost;
mod groups;
mod guard;
mod history;
mod icons;
mod limits;
mod pages;
mod popout;
mod shields;
mod store;
mod suggest;
mod tearoff;
mod wallpaper;
mod widgets;
mod windows_host;
mod winmodes;
mod reading;
mod hello;
mod privacy;
mod cast;
mod closeask;
mod snap;
mod perf;
mod devwarn;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use thoren_core::web;
use serde_json::{json, Value};
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::{IconExtWindows, WindowExtWindows};
use tao::window::{Icon, Window, WindowBuilder};
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::NavigationCompletedEventHandler;
use windows::core::{Interface, BOOL};
use wry::dpi::{LogicalPosition, LogicalSize};
use wry::{NewWindowResponse, PageLoadEvent, PermissionKind, PermissionResponse, Rect, WebContext, WebView, WebViewBuilder, WebViewBuilderExtWindows, WebViewExtWindows};

use pages::Assets;
use shields::TabStats;
use store::Settings;

/// Set from the "block pop-up windows" setting; read by every tab's new-window handler.
static BLOCK_POPUPS: AtomicBool = AtomicBool::new(false);

pub const NEWTAB: &str = "https://thoren.newtab/";
pub const SETTINGS: &str = "https://thoren.settings/";
pub const HISTORY: &str = "https://thoren.history/";
pub const ARCADE: &str = "https://thoren.arcade/";
const NEWTAB_PRIVATE: &str = "https://thoren.newtab/?private=1";
const STRIP_H: f64 = 40.0;
const TOOLBAR_H: f64 = 44.0;
const BOOKMARKS_H: f64 = 32.0;
/// Space left around the window so Windows can show its resize cursor on the edges.
const EDGE: f64 = 4.0;

pub enum Ev {
    /// Windows Hello answered.
    Hello(hello::Unlock, hello::Answer),
    /// Messages from the cast window and the recording view, and news about devices.
    Cast(String),
    CastEngine(String),
    CastNews(cast::News),
    /// The pointer is on the maximize button, or clicked it (see snap.rs).
    MaxHover(bool),
    MaxClick,
    /// A dragged tab was let go on a new tab page: whether it took it as a site.
    SiteDrop(u32, (i32, i32), bool),
    Chrome(String),
    Drawer(String),
    Overlay(String),
    /// A message from the column of tabs.
    Column(String),
    /// A message from the gaming sidebar.
    Side(String),
    /// Which process draws which page: (process, the page's top frame).
    Frames(Vec<(u32, u32)>),
    /// tab id, page URL, message
    Content(u32, String, String),
    Title(u32, String),
    Loading(u32, bool),
    Load(u32, String),
    /// tab id, URL, reason, level
    Warn(u32, String, String, u8),
    /// tab id, the http:// address whose secure version failed
    Insecure(u32, String),
    /// A page asked for a new tab: the tab that asked, the address, whether to stay where we are.
    PageOpened(u32, String, bool),
    /// tab id, zoom factor (Ctrl+scroll and pinch change it inside the page)
    Zoomed(u32, f64),
    /// tab id, whether something on the page wants the whole screen
    PageFullscreen(u32, bool),
    /// tab id, the address a page tried to send the browser to
    RedirectBlocked(u32, String),
    /// The page called window.close().
    PageClose(u32),
    /// One of the browser's own views or a page was given the keyboard (usually by a click).
    ClickedAway,
    /// A tab or a sidebar app was given the keyboard.
    PageFocused(u32),
    /// The sidebar's cleaner finished.
    Cleaned(bool),
    /// How much the web cache takes on disk.
    CacheSize(u64),
    DownloadStarted(String, PathBuf),
    /// file as downloaded, file now, state, why
    Scanned(PathBuf, PathBuf, &'static str, String),
    FindCount(i64),
    /// A keyboard shortcut reported by WebView2 itself.
    Shortcut(&'static str),
    /// file, whether it was written
    Screenshot(PathBuf, bool),
    /// The icon of a website on the sidebar: (the site's address, the picture).
    SiteIcon(String, Vec<u8>),
    /// tab id moved to a new window, and whether that window got it
    Torn(u32, Option<usize>),
    /// A tab answered the request to pop its video out.
    PopOut(u32, String),
    /// A row we added to a page's right-click menu: tab id, action, what with.
    PageMenu(u32, &'static str, String),
    /// A deep scan finished: the address it was for, and what the code showed.
    DeepScan(String, Vec<deepscan::Found>),
    /// The code of a page as it stands on screen, for a deep scan of it: tab id, address, code.
    PageCode(u32, String, String),
    /// The installed extensions, for the settings tab that asked.
    Extensions(u32, Value),
    /// Weather, headlines and city search results for the new tab page.
    Weather(String, Value),
    News(String, Value),
    Places(Value),
    Holidays(String, Value),
    /// A key typed into a text box: 0 letter, 1 space, 2 Enter, 3 delete.
    Typed(u8),
    /// a tab from another window let go on our top bar, and how far from the left
    Dropped(String, i32),
    /// the same tab, with the tab it goes before and the group it joins
    Adopt(String, u32, u32),
    /// A tab from another window is held over our top bar (pixels from the left, its name), or has
    /// moved away.
    Hover(Option<(i32, String)>),
}

/// Read by the navigation, permission and download handlers, which run outside the event loop.
pub struct NavShared {
    https_only: AtomicBool,
    site_watch: AtomicBool,
    block_camera: AtomicBool,
    block_location: AtomicBool,
    block_notifications: AtomicBool,
    download_dir: RwLock<String>,
    /// Where each tab is, for Redirect Guard.
    tabs: guard::Paths,
    /// Files still being downloaded, so a second one of the same name gets its own.
    claimed: Mutex<HashSet<PathBuf>>,
    /// Sites the user chose to open after a warning (this session only).
    allowed: RwLock<HashSet<String>>,
    /// Sites the user chose to open without HTTPS (this session only).
    http_ok: RwLock<HashSet<String>>,
    /// tab id -> the http:// address being upgraded
    upgrades: guard::Upgrades,
    /// Sites blocked in Thoren Antivirus.
    blocked: Vec<String>,
}

struct Tab {
    id: u32,
    view: WebView,
    title: String,
    url: String,
    private: bool,
    loading: bool,
    pinned: bool,
    /// The tab group it is in, 0 for none.
    group: u32,
    muted: bool,
    /// Frozen by gaming mode until it is selected again.
    asleep: bool,
    /// When it was last in front.
    used: Instant,
    net: std::rc::Rc<limits::TabNet>,
    stats: Arc<TabStats>,
    /// Redirects stopped on this page, the last address, and click traps removed.
    redirects: u32,
    redirect: String,
    traps: u32,
    trap_script: guard::ScriptSlot,
    /// The performance mode script, while gaming's performance mode is on.
    calm_script: guard::ScriptSlot,
    zoom: f64,
    can_back: bool,
    can_fwd: bool,
    /// The visit last written to history: address, title and when.
    noted: (String, String, Instant),
}

struct Download {
    url: String,
    path: PathBuf,
    state: &'static str,
    /// Why Thoren warned about or stopped the file.
    note: String,
    progress: Progress,
}

/// How far a download is, for its progress bar.
#[derive(Default)]
struct Progress {
    got: u64,
    /// 0 when the site does not say how big the file is.
    total: u64,
    /// Bytes a second.
    speed: f64,
    paused: bool,
    measured: Option<Instant>,
}

/// The list entry a finished download belongs to: the same file, or else the same address. Two
/// downloads of one address can run at once, so the file decides first.
fn finished_entry(list: &[Download], url: &str, path: Option<&Path>) -> Option<usize> {
    let running = |d: &Download| d.state == "downloading";
    path.and_then(|p| list.iter().position(|d| running(d) && d.path == p))
        .or_else(|| list.iter().rposition(|d| running(d) && d.url == url))
}

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    None,
    Menu,
    Prompt,
    Find,
    /// The gaming mode animation, over the whole window.
    Splash,
    /// The list under the address bar.
    Suggest,
    /// The card of the tab under the pointer. It never takes the keyboard.
    Tip,
    /// A question in the corner (save a password, translate). It never takes the keyboard.
    Notice,
    /// What the link scanner found. It never takes the keyboard.
    LinkTip,
    /// The full answer about a link you asked about.
    Safety,
    /// The list of tabs with its search box.
    TabSearch,
    /// The warning before developer tools open.
    DevTools,
    /// "Close the browser?"
    CloseAsk,
}

struct App {
    window: Window,
    ctx: WebContext,
    proxy: EventLoopProxy<Ev>,
    chrome: WebView,
    drawer: Option<WebView>,
    overlay: Option<WebView>,
    overlay_ready: bool,
    overlay_pending: Option<String>,
    mode: Mode,
    tabs: Vec<Tab>,
    active: u32,
    next_id: u32,
    settings: Settings,
    shared: Arc<shields::Shared>,
    nav: Arc<NavShared>,
    assets: Arc<Assets>,
    args: String,
    restart_needed: bool,
    drawer_open: Option<String>,
    drawer_frac: f64,
    drawer_anim: Option<(Instant, f64, f64)>,
    downloads: Vec<Download>,
    /// Closed pages kept alive until their download is over.
    parting: Vec<Tab>,
    closed: Vec<(String, bool)>,
    /// Recently visited sites; stays empty unless the new tab page is set to show them.
    recent: Vec<store::Bookmark>,
    last_state: String,
    last_session: String,
    last_title: String,
    started: Instant,
    prewarmed: bool,
    find_count: i64,
    mark: windows_host::WindowMark,
    private_window: bool,
    fullscreen: bool,
    /// The tab whose page (a video) put the window in full screen.
    page_full: Option<u32>,
    app_menu_open: bool,
    awake: bool,
    /// Where the main menu is, and when a click outside last closed it.
    menu_at: (f64, f64, f64),
    menu_dismissed: Option<(&'static str, Instant)>,
    /// The address the safety card is about.
    safety_url: String,
    /// What the safety card is showing, so a deep scan can add to it.
    safety_card: Value,
    /// The toolbar button whose menu or panel is open ("" for none).
    popup: &'static str,
    cast: cast::Cast,
    /// Gaming mode.
    gx: gaming::Gaming,
    /// The list under the address bar.
    sugg: suggest::State,
    /// Opening the tabs the browser starts with.
    restoring: bool,
    /// Sidebar sites whose icon has been asked for since the browser started.
    icons_asked: std::collections::HashSet<String>,
    /// Tabs on their way to a new window.
    tearing: HashSet<u32>,
    /// A link waiting for "you already have this site, save it too?".
    site_offer: Option<(String, String)>,
    /// The settings tab that Windows Hello let see the passwords, and since when.
    pw_view: Option<(u32, Instant)>,
    /// A user name typed on its own screen: (tab, origin, name, when).
    pw_user: Option<(u32, String, String, Instant)>,
    /// What lies over the maximize button so Windows can offer its layouts.
    snap: snap::Snap,
    /// Sites trusted "just this once": Shields stay down for them until you leave. Never saved.
    trusted_once: HashSet<String>,
    /// The tab being dragged, while the new tab page is shown for it to be dropped on.
    dragged_from: Option<u32>,
    /// A tab that moved to another window is being closed: leave the keyboard where it is.
    handing_off: bool,
    /// The tab whose video is in its own small window, or 0.
    popped: u32,
    /// The tab whose card shows, and where that tab starts.
    card: Option<(u32, f64)>,
    widgets: widgets::Widgets,
    /// The card floating with the tab being dragged.
    ghost: Option<(u32, ghost::Ghost)>,
    groups: Vec<groups::Group>,
    next_group: u32,
    /// The sign-in waiting for an answer to "Save password?".
    pw_offer: Option<vault::Login>,
    lock: hello::Lock,
    /// The page waiting for an answer to "Translate?": tab, address, language.
    translate_offer: Option<(u32, String, String)>,
    /// Sites you said not to translate, until the browser closes.
    translate_no: HashSet<String>,
    /// The tab where you are choosing an element to block.
    picking: Option<u32>,
    /// When tab search was last drawn: opening it, or closing a tab from it, moves the keyboard
    /// around, which must not count as clicking away.
    search_at: Instant,
    /// Whether the engine was started with extensions allowed.
    extensions_on: bool,
    /// Tabs down the side, focus mode, split view and the window's name.
    modes: winmodes::Modes,
}

fn rect(x: f64, y: f64, w: f64, h: f64) -> Rect {
    Rect { position: LogicalPosition::new(x, y).into(), size: LogicalSize::new(w.max(1.0), h.max(1.0)).into() }
}

fn message_box(text: &str) {
    use windows::core::HSTRING;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};
    unsafe {
        MessageBoxW(None, &HSTRING::from(text), &HSTRING::from("Thoren Browser"), MB_OK | MB_ICONINFORMATION);
    }
}

/// A yes/no question; true for Yes.
fn ask(text: &str) -> bool {
    use windows::core::HSTRING;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO};
    unsafe { MessageBoxW(None, &HSTRING::from(text), &HSTRING::from("Thoren Browser"), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES }
}

/// `ThorenBrowser.exe --uninstall`: opens the uninstall wizard that setup put next to the browser.
/// Whether the browser was started with this switch. What follows "--" is a link Windows passed
/// on from another program, and is never read as a switch.
fn switch(name: &str) -> bool {
    std::env::args().skip(1).take_while(|a| a != "--").any(|a| a == name)
}

fn uninstall_self() {
    let wizard = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("Uninstall Thoren Browser.exe"))).filter(|p| p.is_file());
    match wizard {
        Some(w) => {
            limits::spawn_outside(&mut std::process::Command::new(w));
        }
        None => message_box("This copy of Thoren Browser was not installed by its setup program, so there is nothing to uninstall.\n\nIf it came with Thoren Antivirus, remove it with Thoren Antivirus."),
    }
}
fn hwnd_of(window: &Window) -> windows::Win32::Foundation::HWND {
    windows::Win32::Foundation::HWND(window.hwnd() as _)
}

/// Dark window frame colours (Windows 11) that match the theme.
fn style_window(window: &Window, theme: &str) {
    use windows::Win32::Foundation::COLORREF;
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE};
    use windows::Win32::Graphics::Gdi::CreateSolidBrush;
    use windows::Win32::UI::WindowsAndMessaging::{SetClassLongPtrW, GCLP_HBRBACKGROUND};
    let (r, g, b) = pages::theme_bg(theme);
    let color = r as u32 | (g as u32) << 8 | (b as u32) << 16;
    let hwnd = hwnd_of(window);
    let dark: i32 = if theme == "light" { 0 } else { 1 };
    unsafe {
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark as *const _ as _, 4);
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &color as *const _ as _, 4);
        // The thin margin around the pages is painted with the window background.
        let brush = CreateSolidBrush(COLORREF(color));
        SetClassLongPtrW(hwnd, GCLP_HBRBACKGROUND, brush.0 as isize);
    }
}

fn bring_to_front(view: &WebView) {
    use windows::Win32::UI::WindowsAndMessaging::{SetWindowPos, HWND_TOP, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE};
    unsafe {
        let mut h = windows::Win32::Foundation::HWND::default();
        if view.controller().ParentWindow(&mut h).is_ok() && !h.is_invalid() {
            let _ = SetWindowPos(h, Some(HWND_TOP), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        }
    }
}

/// Soft corners for a popup. A web view is a plain rectangle, so Windows is told which part of it
/// to show. `radius` 0 gives the whole rectangle back.
fn round_corners(view: &WebView, width: f64, height: f64, radius: f64, scale: f64) {
    use windows::Win32::Graphics::Gdi::{CreateRoundRectRgn, SetWindowRgn};
    let px = |v: f64| (v * scale).round() as i32;
    unsafe {
        let mut h = windows::Win32::Foundation::HWND::default();
        if view.controller().ParentWindow(&mut h).is_err() || h.is_invalid() {
            return;
        }
        let round = px(radius * 2.0);
        let region = (radius > 0.0).then(|| CreateRoundRectRgn(0, 0, px(width) + 1, px(height) + 1, round, round));
        // The window owns the region from now on.
        SetWindowRgn(h, region, true);
    }
}

/// How round the popups are; the same number as in overlay.html.
const CORNER: f64 = 12.0;

/// True when Site Watch or the user's block list has something to say about `u`.
fn flagged(u: &str, nav: &NavShared) -> bool {
    let host = shields::host_of(u);
    !host.is_empty()
        && nav.site_watch.load(Ordering::Relaxed)
        && !nav.allowed.read().unwrap().iter().any(|a| web::is_within(&host, a))
        && (nav.blocked.iter().any(|b| web::is_within(&host, b)) || web::classify(&host).is_some())
}

/// Decides whether a page may open. Runs for every top-level navigation.
fn nav_decide(id: u32, u: &str, nav: &NavShared, proxy: &EventLoopProxy<Ev>) -> bool {
    if pages::is_internal(u) {
        return true;
    }
    let lower = u.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        // No silent launching of other programs through links (mailto:, ms-settings:, custom app links).
        return ["about:", "data:", "blob:", "file:", "view-source:http", "chrome-extension://"].iter().any(|s| lower.starts_with(s));
    }
    let host = shields::host_of(u);
    if nav.https_only.load(Ordering::Relaxed) && lower.starts_with("http://") && !nav.http_ok.read().unwrap().contains(&host) {
        if let Some(up) = shields::https_upgrade(u) {
            let first_try = nav.upgrades.start(id, u, &up);
            let _ = proxy.send_event(if first_try { Ev::Load(id, up) } else { Ev::Insecure(id, u.to_string()) });
            return false;
        }
    }
    if nav.site_watch.load(Ordering::Relaxed) && !nav.allowed.read().unwrap().iter().any(|a| web::is_within(&host, a)) {
        if let Some(b) = nav.blocked.iter().find(|b| web::is_within(&host, b)) {
            let _ = proxy.send_event(Ev::Warn(id, u.to_string(), format!("You blocked {b} in Thoren Antivirus."), 2));
            return false;
        }
        if let Some(t) = web::classify(&host) {
            let _ = proxy.send_event(Ev::Warn(id, u.to_string(), t.reason, t.level));
            return false;
        }
    }
    true
}

/// Notices when a page fails to load. An upgraded (https://) address that fails offers the insecure
/// version; a new tab whose very first connection broke off is tried once more by itself.
fn watch_failures(core: &ICoreWebView2, id: u32, nav: Arc<NavShared>, proxy: EventLoopProxy<Ev>) {
    let mut fresh = true;
    let handler = NavigationCompletedEventHandler::create(Box::new(move |sender: Option<ICoreWebView2>, args: Option<ICoreWebView2NavigationCompletedEventArgs>| {
        let Some(args) = args else { return Ok(()) };
        let mut ok = BOOL::default();
        let mut status = COREWEBVIEW2_WEB_ERROR_STATUS::default();
        let mut navigation = 0u64;
        unsafe {
            args.IsSuccess(&mut ok)?;
            args.WebErrorStatus(&mut status)?;
            args.NavigationId(&mut navigation)?;
        }
        let ok = ok.as_bool();
        // Our own checks cancel loads to replace them; those are not failures.
        let cancelled = !ok && status == COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED;
        if let Some(http) = nav.upgrades.finished(id, navigation, !ok && !cancelled) {
            fresh = false;
            let _ = proxy.send_event(Ev::Insecure(id, http));
            return Ok(());
        }
        if cancelled {
            return Ok(());
        }
        let broke_off = [COREWEBVIEW2_WEB_ERROR_STATUS_CONNECTION_ABORTED, COREWEBVIEW2_WEB_ERROR_STATUS_CONNECTION_RESET, COREWEBVIEW2_WEB_ERROR_STATUS_DISCONNECTED].contains(&status);
        if std::mem::replace(&mut fresh, false) && !ok && broke_off {
            if let Some(sender) = sender {
                let _ = unsafe { sender.Reload() };
            }
        }
        Ok(())
    }));
    let mut token = 0i64;
    unsafe {
        let _ = core.add_NavigationCompleted(&handler, &mut token);
    }
}
fn warning_target(page: &str) -> String {
    url::Url::parse(page).ok().and_then(|u| u.query_pairs().find(|(k, _)| k == "u").map(|(_, v)| v.to_string())).unwrap_or_default()
}

fn item(act: &str, arg: &str, label: &str, kbd: &str) -> Value {
    json!({"act": act, "arg": arg, "label": label, "kbd": kbd})
}
fn item_x(act: &str, arg: &str, label: &str, kbd: &str, danger: bool, disabled: bool) -> Value {
    json!({"act": act, "arg": arg, "label": label, "kbd": kbd, "danger": danger, "disabled": disabled})
}
fn sep() -> Value {
    json!({"sep": true})
}
/// Settings, History and the games: the browser's own pages, which the gaming tab limit leaves alone.
fn own_page(url: &str) -> bool {
    url.starts_with(SETTINGS) || url.starts_with(HISTORY) || url.starts_with(ARCADE)
}

impl App {
    fn edge(&self) -> f64 {
        if self.window.is_maximized() || self.fullscreen { 0.0 } else { EDGE }
    }

    /// How tall the browser's own top part is right now. Menus and questions open under it.
    fn top_h(&self) -> f64 {
        if self.modes.focus && !self.modes.peek {
            return self.page_top();
        }
        if self.fullscreen { 0.0 } else { self.bar_h() }
    }

    fn size(&self) -> (f64, f64) {
        let s = self.window.inner_size().to_logical::<f64>(self.window.scale_factor());
        (s.width, s.height)
    }

    fn drawer_w(&self) -> f64 {
        let (w, _) = self.size();
        (self.settings.n("drawer_width") as f64).min(w * 0.8).max(260.0)
    }

    fn drawer_shown(&self) -> bool {
        self.drawer_open.is_some() || self.drawer_frac > 0.001
    }

    /// Where pages go: x, y, width and height.
    fn content_area(&self) -> (f64, f64, f64, f64) {
        let (w, h) = self.size();
        let (e, top) = (self.edge(), self.page_top());
        // The page narrows in step with the panel, so its content glides instead of jumping.
        let dw = if self.drawer_shown() { self.drawer_w() * self.drawer_frac } else { 0.0 };
        let left = self.left_w() + self.column_w();
        (e + left, e + top, (w - 2.0 * e - dw - left).max(1.0), (h - 2.0 * e - top).max(1.0))
    }

    fn content_rect(&self) -> Rect {
        let (x, y, w, h) = self.content_area();
        rect(x, y, w, h)
    }

    fn layout(&self) {
        let (w, h) = self.size();
        if w < 2.0 || h < 2.0 {
            return; // minimised
        }
        // Tabs from other windows can be dropped this far down.
        tearoff::set_top(((self.edge() + self.top_h()) * self.window.scale_factor()) as i32);
        let (e, top) = (self.edge(), self.top_h());
        let _ = self.chrome.set_bounds(rect(e, e, w - 2.0 * e, top));
        for t in &self.tabs {
            let _ = t.view.set_bounds(self.page_rect(t.id));
            let _ = t.view.set_visible(self.page_visible(t.id));
        }
        self.layout_column();
        self.layout_drawer();
        self.layout_side();
        self.raise_peek();
        self.layout_cast();
        self.snap.raise();
        if self.drawer_shown() {
            if let Some(d) = &self.drawer {
                bring_to_front(d);
            }
        }
        if self.mode != Mode::None {
            if let Some(o) = &self.overlay {
                bring_to_front(o);
            }
        }
    }

    fn layout_drawer(&self) {
        let Some(d) = &self.drawer else { return };
        let (w, h) = self.size();
        let (e, top, dw) = (self.edge(), self.page_top(), self.drawer_w());
        let shown = self.drawer_shown();
        if shown {
            let _ = d.set_bounds(rect(w - e - dw * self.drawer_frac, e + top, dw, h - 2.0 * e - top));
        }
        let _ = d.set_visible(shown);
    }

    fn step_anim(&mut self) {
        let Some((start, from, to)) = self.drawer_anim else { return };
        let secs = if to > from { 0.30 } else { 0.22 };
        let p = (start.elapsed().as_secs_f64() / secs).min(1.0);
        let ease = 1.0 - (1.0 - p).powi(4);
        self.drawer_frac = from + (to - from) * ease;
        if p >= 1.0 {
            self.drawer_anim = None;
            self.drawer_frac = to;
            self.layout();
        } else {
            // Only the visible pages move each frame; hidden tabs are sized when the slide ends.
            self.move_pages();
            self.layout_drawer();
        }
    }

    fn tab_index(&self, id: u32) -> Option<usize> {
        self.tabs.iter().position(|t| t.id == id)
    }

    fn active_tab(&self) -> Option<&Tab> {
        self.tabs.iter().find(|t| t.id == self.active)
    }

    fn tab_script(&self, id: u32, js: &str) {
        if let Some(i) = self.tab_index(id) {
            let _ = self.tabs[i].view.evaluate_script(js);
        }
    }

    // ------------------------------------------------------------------ side webviews

    fn ui_view(&mut self, url: &str, bounds: Rect, wrap: fn(String) -> Ev, background: (u8, u8, u8, u8)) -> wry::Result<WebView> {
        let (a1, a2) = (self.assets.clone(), self.proxy.clone());
        WebViewBuilder::new_with_web_context(&mut self.ctx)
            .with_url(url)
            .with_bounds(bounds)
            .with_custom_protocol("thoren".into(), move |_, req| pages::serve(&req, &a1))
            .with_ipc_handler(move |req: wry::http::Request<String>| {
                let _ = a2.send_event(gaming::keys::message(req.body()).map_or_else(|| wrap(req.into_body()), Ev::Typed));
            })
            .with_initialization_script(gaming::keys::SCRIPT)
            .with_navigation_handler(|u| pages::is_internal(&u))
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_background_color(background)
            .with_https_scheme(true)
            .with_additional_browser_args(self.args.clone())
            .with_browser_extensions_enabled(self.extensions_on)
            .with_browser_accelerator_keys(false)
            .with_hotkeys_zoom(false)
            .with_devtools(cfg!(debug_assertions))
            // Made in the background, often while someone is typing: it must not take the keyboard.
            .with_focused(false)
            .build_as_child(&self.window)
    }

    fn bg(&self) -> (u8, u8, u8, u8) {
        let (r, g, b) = pages::theme_bg(self.settings.s("theme"));
        (r, g, b, 255)
    }

    fn ensure_drawer(&mut self) {
        if self.drawer.is_some() {
            return;
        }
        let (w, h) = self.size();
        let bg = self.bg();
        if let Ok(v) = self.ui_view("https://thoren.drawer/", rect(w, h, 10.0, 10.0), Ev::Drawer, bg) {
            let _ = v.set_visible(false);
            windows_host::watch_focus(&v.controller(), self.proxy.clone());
            self.drawer = Some(v);
        }
    }

    fn ensure_overlay(&mut self) {
        if self.overlay.is_some() {
            return;
        }
        let bg = self.bg();
        if let Ok(v) = self.ui_view("https://thoren.overlay/", rect(0.0, 0.0, 10.0, 10.0), Ev::Overlay, bg) {
            let _ = v.set_visible(false);
            self.overlay = Some(v);
        }
    }

    // ------------------------------------------------------------------ tabs

    fn open_tab(&mut self, url: &str, private: bool) {
        self.open_tab_ex(url, private, false, true);
    }

    fn open_tab_ex(&mut self, url: &str, private: bool, pinned: bool, select: bool) {
        self.open_tab_from(url, private, pinned, select, None);
    }

    /// `opener` is the tab whose page asked for this one.
    fn open_tab_from(&mut self, url: &str, private: bool, pinned: bool, select: bool, opener: Option<u32>) {
        // Gaming mode's tab limit. Tabs coming back at startup are never dropped.
        if !self.restoring && !self.tabs.is_empty() && !own_page(url) && !self.room_for_tab() {
            self.tab_limit_notice();
            return;
        }
        // Everything opened in a private window stays private.
        let private = private || self.private_window;
        let url = if private && url == NEWTAB { NEWTAB_PRIVATE } else { url };
        let id = self.next_id;
        self.next_id += 1;
        let zoom = self.page_zoom(url);
        let bounds = self.content_rect();
        let Some(mut tab) = self.build_page(id, url, private, bounds, zoom, opener) else { return };
        tab.pinned = pinned;
        let at = if pinned { self.tabs.iter().filter(|t| t.pinned).count() } else { self.tabs.len() };
        self.tabs.insert(at, tab);
        if select || self.tabs.len() == 1 {
            self.select(id);
        } else {
            self.apply_memory();
            self.apply_gaming();
            self.push_state();
        }
    }

    /// A web page with every protection attached: used for tabs and for the sidebar's apps.
    fn build_page(&mut self, id: u32, url: &str, private: bool, bounds: Rect, zoom: f64, opener: Option<u32>) -> Option<Tab> {
        let stats = Arc::new(TabStats::default());
        let (p1, p3, p4, p5, p6) = (self.proxy.clone(), self.proxy.clone(), self.proxy.clone(), self.proxy.clone(), self.proxy.clone());
        let (nav_d, nav_p, nav_w) = (self.nav.clone(), self.nav.clone(), self.nav.clone());
        let nav_m = self.nav.clone();
        let shared_w = self.shared.clone();
        let assets = self.assets.clone();
        let script = shields::content_script(self.settings.b("fingerprint"), self.settings.b("block_ads"), self.settings.b("send_gpc"));
        let amp = if self.settings.b("amp_redirect") { privacy::AMP_SCRIPT } else { "" };
        let language = if self.settings.b("language_privacy") { privacy::LANGUAGE_SCRIPT } else { "" };
        let builder = WebViewBuilder::new_with_web_context(&mut self.ctx)
            .with_bounds(bounds)
            .with_initialization_script_for_main_only(amp, true)
            .with_initialization_script_for_main_only(language, false)
            .with_initialization_script_for_main_only(script, false)
            .with_initialization_script_for_main_only(gaming::keys::SCRIPT, false)
            .with_initialization_script_for_main_only(vault::SCRIPT, true)
            .with_initialization_script_for_main_only(linkcheck::SCRIPT, true)
            .with_initialization_script_for_main_only(pagemenu::SCRIPT, true)
            .with_custom_protocol("thoren".into(), move |_, req| pages::serve(&req, &assets))
            .with_ipc_handler(move |req: wry::http::Request<String>| {
                if let Some(kind) = gaming::keys::message(req.body()) {
                    let _ = p1.send_event(Ev::Typed(kind));
                    return;
                }
                // A clicked link is noted at once: the window it opens may be asked for next.
                if guard::link_message(&nav_m, id, req.body()) {
                    return;
                }
                let uri = req.uri().to_string();
                let _ = p1.send_event(Ev::Content(id, uri, req.into_body()));
            })
            .with_new_window_req_handler(move |u, features| {
                let how = guard::Move { new_window: true, sized: features.size.is_some(), clicked: nav_w.tabs.was_clicked(id, &u), just_opened: false };
                nav_w.tabs.opening(id);
                if shared_w.stops(&nav_w.tabs.source(id), &u, how) {
                    let _ = p3.send_event(Ev::RedirectBlocked(id, u));
                    return NewWindowResponse::Deny;
                }
                // A dangerous pop-up opens as a tab instead, where it gets the warning page.
                if features.size.is_some() && !flagged(&u, &nav_w) {
                    if BLOCK_POPUPS.load(Ordering::Relaxed) {
                        return NewWindowResponse::Deny;
                    }
                    NewWindowResponse::Allow // sign-in pop-ups need their opener
                } else {
                    let _ = p3.send_event(Ev::PageOpened(id, u, windows_host::wants_background()));
                    NewWindowResponse::Deny
                }
            })
            .with_document_title_changed_handler(move |t| {
                let _ = p4.send_event(Ev::Title(id, t));
            })
            .with_on_page_load_handler(move |e, _| {
                let _ = p5.send_event(Ev::Loading(id, matches!(e, PageLoadEvent::Started)));
            })
            .with_download_started_handler(move |u, path| {
                let dir = nav_d.download_dir.read().unwrap().clone();
                if !dir.is_empty() {
                    let d = PathBuf::from(&dir);
                    if d.is_dir() {
                        if let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_string()) {
                            let (stem, ext) = match name.rsplit_once('.') {
                                Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
                                _ => (name.clone(), String::new()),
                            };
                            let mut p = d.join(&name);
                            let mut n = 1;
                            let claimed = nav_d.claimed.lock().unwrap();
                            while (p.exists() || claimed.contains(&p)) && n < 500 {
                                p = d.join(format!("{stem} ({n}){ext}"));
                                n += 1;
                            }
                            *path = p;
                        }
                    }
                }
                nav_d.claimed.lock().unwrap().insert(path.clone());
                let _ = p6.send_event(Ev::DownloadStarted(u, path.clone()));
                true
            })
            .with_permission_handler(move |kind| {
                let block = match kind {
                    PermissionKind::Camera | PermissionKind::Microphone => nav_p.block_camera.load(Ordering::Relaxed),
                    PermissionKind::Geolocation => nav_p.block_location.load(Ordering::Relaxed),
                    PermissionKind::Notifications => nav_p.block_notifications.load(Ordering::Relaxed),
                    _ => false,
                };
                if block { PermissionResponse::Deny } else { PermissionResponse::Default }
            })
            .with_incognito(private)
            .with_devtools(true)
            .with_background_color((255, 255, 255, 255))
            .with_https_scheme(true)
            .with_additional_browser_args(self.args.clone())
            .with_browser_extensions_enabled(self.extensions_on)
            .with_browser_accelerator_keys(true)
            .with_hotkeys_zoom(true); // Ctrl+scroll and pinch zoom
        let view = match builder.build_as_child(&self.window) {
            Ok(v) => v,
            Err(e) => {
                message_box(&format!("The page could not be opened: {e}"));
                return None;
            }
        };
        let core = view.webview();
        // Passwords are kept by our own vault, never by the engine.
        let _ = shields::attach(&core, self.shared.clone(), stats.clone(), false);
        let language = pagemenu::LANGUAGES.iter().find(|(c, _)| *c == self.settings.s("translate_to")).map_or("English", |(_, n)| *n);
        pagemenu::watch(&core, id, language.to_string(), self.proxy.clone());
        watch_failures(&core, id, self.nav.clone(), self.proxy.clone());
        windows_host::watch_keys(&view.controller(), self.proxy.clone());
        windows_host::watch_focus(&view.controller(), self.proxy.clone());
        windows_host::watch_page_focus(&view.controller(), id, self.proxy.clone());
        windows_host::watch_page(&view.controller(), &core, id, self.proxy.clone());
        guard::watch_navigation(&core, id, self.shared.clone(), self.nav.clone(), self.proxy.clone());
        guard::watch_frames(&core, id, self.nav.clone(), self.proxy.clone());
        let net = limits::TabNet::watch(&core, self.gx.received.clone());
        self.gx.downloads.watch(&core, id);
        let calm_script = guard::ScriptSlot::default();
        perf::apply(&view, &core, &calm_script, self.perf_wanted());
        let trap_script = guard::ScriptSlot::default();
        guard::set_script(&core, &trap_script, guard::page_script(self.settings.b("overlay_guard"), self.settings.b("block_ads"), &self.off_sites()));
        // A page's own request is checked like any other; ours is marked as ours.
        match opener {
            Some(from) => self.nav.tabs.opened_by(id, from, url),
            None => self.nav.tabs.ask(id, url),
        }
        let _ = view.load_url(url);
        if (zoom - 1.0).abs() > 0.001 {
            let _ = view.zoom(zoom);
        }
        let _ = view.set_visible(false);
        Some(Tab { id, view, title: String::new(), url: url.into(), private, loading: true, pinned: false, group: 0, muted: false, asleep: false, used: Instant::now(), net, stats, redirects: 0, redirect: String::new(), traps: 0, trap_script, calm_script, zoom, can_back: false, can_fwd: false, noted: (String::new(), String::new(), Instant::now()) })
    }

    fn select(&mut self, id: u32) {
        self.end_card();
        if self.tab_index(id).is_none() {
            return;
        }
        if self.page_full.is_some_and(|t| t != id) {
            self.leave_page_fullscreen();
        }
        self.end_suggestions();
        // The page about to be given the keyboard was not clicked on: the sidebar stays as it is.
        self.keep_side_panel();
        let before = self.active;
        self.active = id;
        // "Translate this page?" was about the tab you just left.
        if self.mode == Mode::Notice && self.pw_offer.is_none() && self.translate_offer.as_ref().is_some_and(|(tab, ..)| *tab != id) {
            self.translate_offer = None;
            self.hide_overlay(false);
        }
        // Going to a tab opens the group it is collapsed in.
        if let Some(g) = self.tab_index(id).map(|i| self.tabs[i].group) {
            if let Some(g) = self.groups.iter_mut().find(|x| x.id == g) {
                g.folded = false;
            }
        }
        for i in 0..self.tabs.len() {
            if self.tabs[i].id == id || self.tabs[i].id == before {
                self.tabs[i].used = Instant::now();
            }
            if self.tabs[i].id == id {
                self.wake_tab(i);
            }
        }
        for t in &self.tabs {
            let _ = t.view.set_visible(self.page_visible(t.id));
        }
        // A newly made page lands on top of everything; a floating sidebar goes back above it.
        self.layout();
        self.apply_memory();
        self.apply_gaming();
        if let Some(t) = self.active_tab().filter(|_| !self.handing_off) {
            let internal = t.url.starts_with(NEWTAB);
            let _ = t.view.focus();
            if internal {
                self.focus_address();
            }
        }
        self.push_state();
    }

    /// Memory Saver: tabs in the background get a low memory target, so Chromium trims them.
    fn apply_memory(&self) {
        let saver = self.settings.b("memory_saver");
        for t in &self.tabs {
            let level = if t.asleep || (saver && !self.page_visible(t.id)) { COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW } else { COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL };
            unsafe {
                if let Ok(w19) = t.view.webview().cast::<ICoreWebView2_19>() {
                    let _ = w19.SetMemoryUsageTargetLevel(level);
                }
            }
        }
    }

    /// Lets a page go. One with a download still running is emptied, hidden and kept until the file
    /// has arrived: once its page is gone, the engine no longer says how the download went.
    pub(crate) fn retire(&mut self, t: Tab) {
        if !self.gx.downloads.busy(t.id) {
            return;
        }
        let _ = t.view.set_visible(false);
        let core = t.view.webview();
        unsafe {
            if let Ok(w) = core.cast::<ICoreWebView2_8>() {
                let _ = w.SetIsMuted(true);
            }
            let _ = core.Navigate(&windows::core::HSTRING::from("about:blank"));
        }
        self.parting.push(t);
    }

    /// Entries left behind by a download the engine started over.
    fn drop_replaced(&mut self, url: &str, just_started: bool) {
        let gone = self.gx.downloads.drop_replaced(url, just_started);
        for path in &gone {
            self.nav.claimed.lock().unwrap().remove(path);
        }
        self.downloads.retain(|d| d.state != "downloading" || !gone.contains(&d.path));
        self.parting.retain(|t| self.gx.downloads.busy(t.id));
    }

    pub(crate) fn download_finished(&mut self, done: limits::Finished) {
        let limits::Finished { url, path, ok } = done;
        self.nav.claimed.lock().unwrap().remove(&path);
        let mut found = finished_entry(&self.downloads, &url, Some(&path));
        // A finished file is checked even if the list was cleared while it downloaded.
        if found.is_none() && ok {
            self.downloads.insert(0, Download { url: url.clone(), path: PathBuf::new(), state: "downloading", note: String::new(), progress: Progress::default() });
            found = Some(0);
        }
        if let Some(d) = found.map(|i| &mut self.downloads[i]) {
            d.progress.got = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(d.progress.got);
            d.progress.paused = false;
            d.path = path;
            if ok {
                d.state = "scanning";
                downloads::check(d.path.clone(), d.url.clone(), self.proxy.clone());
            } else {
                d.state = "failed";
            }
        }
        self.drop_replaced(&url, false);
        self.push_state();
    }

    fn close_tab(&mut self, id: u32) {
        let Some(i) = self.tab_index(id) else { return };
        // Closing one half of split view leaves the other in front.
        let partner = self.partner_of(id);
        if partner.is_some() {
            self.modes.split = None;
        }
        let t = self.tabs.remove(i);
        self.nav.tabs.forget(id);
        if !t.private && store::is_web_url(&t.url) {
            self.closed.push((t.url.clone(), t.pinned));
            if self.closed.len() > 25 {
                self.closed.remove(0);
            }
        }
        self.retire(t);
        if self.tabs.is_empty() {
            self.quit();
            return;
        }
        if self.active == id {
            let next = partner.filter(|p| self.tab_index(*p).is_some()).unwrap_or_else(|| self.tabs[i.min(self.tabs.len() - 1)].id);
            self.select(next);
        } else {
            if partner.is_some() {
                self.layout();
            }
            self.push_state();
        }
    }

    fn quit(&mut self) {
        // Gives the speakers back, and leaves a moment to tell the TV to stop.
        if self.casting() {
            self.stop_cast();
            std::thread::sleep(Duration::from_millis(500));
        }
        self.save_session(true);
        // Closing one of several windows must not sign the others out.
        let others = self.mark.release();
        if self.settings.b("clear_on_exit") && !others {
            self.clear_recent();
            history::clear();
            if let Some(t) = self.tabs.first() {
                let _ = t.view.clear_all_browsing_data();
            }
        }
        std::process::exit(0);
    }

    fn clear_recent(&mut self) {
        self.recent.clear();
        store::save_recent(&[]);
    }

    /// Records a loaded page in the history and, when it is turned on, in "Recently visited".
    /// Private tabs and Thoren's own pages are never recorded.
    fn note_visit(&mut self, i: usize) {
        let t = &mut self.tabs[i];
        if t.private || t.loading || !store::is_web_url(&t.url) || pages::is_internal(&t.url) {
            return;
        }
        let new_page = t.noted.0 != t.url;
        // A title that arrives just after the page belongs to the same visit; later changes
        // (like unread counters) are not new visits.
        let late_title = !new_page && t.noted.1 != t.title && t.noted.2.elapsed() < Duration::from_secs(10);
        if !new_page && !late_title {
            return;
        }
        t.noted = (t.url.clone(), t.title.clone(), if new_page { Instant::now() } else { t.noted.2 });
        if self.settings.b("save_history") {
            history::add(&t.url, &t.title);
        }
        if self.settings.s("newtab_sites") == "recent" {
            store::add_recent(&mut self.recent, &t.title, &t.url);
            store::save_recent(&self.recent);
        }
    }

    /// The retro mini games.
    fn open_arcade(&mut self) {
        if let Some(id) = self.tabs.iter().find(|t| t.url.starts_with(ARCADE)).map(|t| t.id) {
            self.select(id);
        } else {
            self.open_tab_ex(ARCADE, false, false, true);
        }
    }

    fn open_history(&mut self) {
        if let Some(id) = self.tabs.iter().find(|t| t.url.starts_with(HISTORY)).map(|t| t.id) {
            self.select(id);
        } else {
            self.open_tab_ex(HISTORY, false, false, true);
        }
    }
    /// Saves a change to the bookmarks or quick access sites and shows it everywhere.
    fn lists_changed(&mut self) {
        self.settings.save();
        self.layout();
        self.last_state.clear();
        self.push_state();
    }

    /// "Add to quick access": also switches the new tab page to show them.
    fn toggle_shortcut(&mut self, url: &str, title: &str) {
        if self.settings.is_shortcut(url) {
            self.settings.remove_shortcut(url);
        } else if self.settings.save_shortcut("", title, url) && self.settings.s("newtab_sites") != "shortcuts" {
            self.change_setting("newtab_sites", &json!("shortcuts"));
        }
        self.lists_changed();
    }

    fn star_menu(&mut self, x: f64, y: f64) {
        let Some(t) = self.active_tab() else { return };
        if !store::is_web_url(&t.url) {
            return;
        }
        let (marked, quick) = (self.settings.is_bookmarked(&t.url), self.settings.is_shortcut(&t.url));
        let mut items = vec![
            item("bar-bookmark", "", if marked { "Remove from bookmarks" } else { "Add to bookmarks" }, "Ctrl+D"),
            item("star-quick", "", if quick { "Remove from new tab page" } else { "Add to new tab page" }, ""),
            item("tab-later", &self.active.to_string(), if self.settings.in_reading(&t.url) { "Remove from reading list" } else { "Read later (reading list)" }, ""),
        ];
        if !marked && !quick {
            items.push(item("star-both", "", "Add to both", ""));
        }
        items.push(sep());
        items.push(item("bar-manage", "", "Manage bookmarks", ""));
        self.show_menu(items, x, y);
    }

    fn restart(&mut self) {
        self.stop_cast();
        self.save_session(true);
        self.mark.release(); // so the new copy restores the session
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe).spawn();
        }
        std::process::exit(0);
    }

    fn save_session(&mut self, force: bool) {
        if !self.mark.first {
            return;
        }
        let kept: Vec<&Tab> = self.tabs.iter().filter(|t| !t.private && (store::is_web_url(&t.url) || t.url.starts_with(NEWTAB) || t.url.starts_with(SETTINGS) || t.url.starts_with(HISTORY) || t.url.starts_with(ARCADE))).collect();
        let groups: Vec<&groups::Group> = self.groups.iter().filter(|g| kept.iter().any(|t| t.group == g.id)).collect();
        // (address, pinned, which of the groups counted from 1, or 0)
        let tabs: Vec<(String, bool, usize)> = kept.iter().map(|t| (t.url.clone(), t.pinned, groups.iter().position(|g| g.id == t.group).map_or(0, |p| p + 1))).collect();
        let groups: Vec<(String, &str, bool)> = groups.iter().map(|g| (g.name.clone(), g.color, g.folded)).collect();
        let active = kept.iter().position(|t| t.id == self.active).unwrap_or(0);
        let key = format!("{tabs:?}{groups:?}{active}");
        if force || key != self.last_session {
            store::save_session(&tabs, active, &groups);
            self.last_session = key;
        }
    }

    fn focus_address(&mut self) {
        self.set_peek(true);
        let _ = self.chrome.focus();
        let _ = self.chrome.evaluate_script("window.focusAddress && focusAddress()");
    }

    fn focus_content(&self) {
        if let Some(t) = self.active_tab() {
            let _ = t.view.focus();
        }
    }

    fn set_drawer(&mut self, name: Option<String>) {
        let was_open = self.drawer_open.is_some();
        self.drawer_open = if name.is_some() && name == self.drawer_open { None } else { name };
        let now_open = self.drawer_open.is_some();
        self.ensure_drawer();
        if was_open != now_open {
            let to = if now_open { 1.0 } else { 0.0 };
            if self.settings.b("animations") {
                self.drawer_anim = Some((Instant::now(), self.drawer_frac, to));
            } else {
                self.drawer_anim = None;
                self.drawer_frac = to;
            }
        } else if now_open && self.drawer_anim.is_none() {
            self.drawer_frac = 1.0;
        }
        self.layout();
        self.last_state.clear();
        self.push_state();
    }

    fn open_settings(&mut self, section: &str) {
        if let Some(t) = self.tabs.iter().find(|t| t.url.starts_with(SETTINGS)) {
            let id = t.id;
            self.select(id);
            if !section.is_empty() {
                self.tab_script(id, &format!("location.hash = {}", json!(section)));
            }
        } else {
            let u = if section.is_empty() { SETTINGS.to_string() } else { format!("{SETTINGS}#{section}") };
            self.open_tab_ex(&u, false, false, true);
        }
    }

    fn navigate_active(&mut self, text: &str) {
        let target = store::resolve_input(text, &self.settings);
        if let Some(t) = self.active_tab() {
            self.load_in(t.id, &target);
            let _ = t.view.focus();
        }
    }

    fn load_in(&self, id: u32, url: &str) {
        let page = self.tab_index(id).map(|i| &self.tabs[i]).or_else(|| self.side_app(id));
        if let Some(t) = page {
            self.nav.tabs.ask(id, url);
            let _ = t.view.load_url(url);
        }
    }

    fn toggle_bookmark(&mut self) {
        let Some(t) = self.active_tab() else { return };
        if !store::is_web_url(&t.url) {
            return;
        }
        let (url, title) = (t.url.clone(), if t.title.is_empty() { shields::host_of(&t.url) } else { t.title.clone() });
        if self.settings.is_bookmarked(&url) {
            self.settings.bookmarks.retain(|b| b.url.trim_end_matches('/') != url.trim_end_matches('/'));
        } else {
            self.settings.bookmarks.push(store::Bookmark { title, url });
        }
        self.settings.save();
        self.layout(); // the bookmarks bar may appear or disappear
        self.push_state();
    }

    fn toggle_pin(&mut self, id: u32) {
        let Some(i) = self.tab_index(id) else { return };
        let mut tab = self.tabs.remove(i);
        tab.pinned = !tab.pinned;
        let pinned_left = self.tabs.iter().filter(|t| t.pinned).count();
        self.tabs.insert(pinned_left.min(self.tabs.len()), tab);
        self.tidy_groups(); // a pinned tab leaves its group
        self.push_state();
    }

    fn toggle_mute(&mut self, id: u32) {
        let Some(i) = self.tab_index(id) else { return };
        let t = &mut self.tabs[i];
        t.muted = !t.muted;
        unsafe {
            if let Ok(w8) = t.view.webview().cast::<ICoreWebView2_8>() {
                let _ = w8.SetIsMuted(t.muted);
            }
        }
        self.apply_gaming();
        self.push_state();
    }

    fn close_many(&mut self, keep: u32, right_only: bool) {
        let Some(ki) = self.tab_index(keep) else { return };
        let ids: Vec<u32> = self.tabs.iter().enumerate().filter(|(i, t)| t.id != keep && !t.pinned && (!right_only || *i > ki)).map(|(_, t)| t.id).collect();
        for id in ids {
            if let Some(i) = self.tab_index(id) {
                let t = self.tabs.remove(i);
                self.nav.tabs.forget(id);
                if !t.private && store::is_web_url(&t.url) {
                    self.closed.push((t.url.clone(), t.pinned));
                }
                self.retire(t);
            }
        }
        self.closed.drain(..self.closed.len().saturating_sub(25));
        if self.tab_index(self.active).is_none() {
            self.select(keep);
        } else {
            self.push_state();
        }
    }

    fn reopen_closed(&mut self) {
        // Asked before the tab leaves the closed list, so a full limit does not lose it.
        if self.closed.last().is_some_and(|(u, _)| !own_page(u)) && !self.room_for_tab() {
            self.tab_limit_notice();
            return;
        }
        if let Some((u, p)) = self.closed.pop() {
            self.open_tab_ex(&u, false, p, true);
        }
    }

    fn handle_key(&mut self, key: &str) {
        match key {
            "devtools" => self.ask_devtools(),
            "newtab" => self.open_tab(NEWTAB, false),
            "newprivate" => self.open_window(true),
            "newwindow" => self.open_window(false),
            "fullscreen" => self.toggle_fullscreen(),
            "zoomin" => self.set_zoom(0.1),
            "zoomout" => self.set_zoom(-0.1),
            "zoomreset" => self.set_zoom(0.0),
            "cleardata" => self.app_menu("clear"),
            "print" => {
                if let Some(t) = self.active_tab() {
                    let _ = t.view.print();
                }
            }
            "closetab" if self.close_focused_panel() => {}
            "closetab" => self.close_tab(self.active),
            "reopen" => self.reopen_closed(),
            "focusaddress" => self.focus_address(),
            "nexttab" | "prevtab" => {
                if let Some(i) = self.tab_index(self.active) {
                    let n = self.tabs.len();
                    let j = if key == "nexttab" { (i + 1) % n } else { (i + n - 1) % n };
                    let id = self.tabs[j].id;
                    self.select(id);
                }
            }
            "bookmark" => self.toggle_bookmark(),
            "tabsearch" => {
                if self.button_opens("tabsearch") {
                    self.tab_search();
                }
            }
            "downloads" => self.set_drawer(Some("downloads".into())),
            "find" => self.open_find(),
            "settings" => self.open_settings(""),
            "history" => self.open_history(),
            "gaming" => self.toggle_gaming(),
            "focusmode" => self.set_focus_mode(!self.modes.focus),
            k if k.starts_with("tab") => {
                if let Ok(n) = k[3..].parse::<usize>() {
                    let idx = if n == 9 { self.tabs.len().saturating_sub(1) } else { n.saturating_sub(1) };
                    if let Some(t) = self.tabs.get(idx) {
                        let id = t.id;
                        self.select(id);
                    }
                }
            }
            _ => {}
        }
    }

    /// The default page zoom for the page at this address. Settings and History stay at 100%, so
    /// the zoom slider does not move out from under the pointer while it is dragged.
    fn page_zoom(&self, url: &str) -> f64 {
        if own_page(url) { 1.0 } else { self.settings.n("default_zoom") as f64 / 100.0 }
    }

    fn zoom_tab(&mut self, i: usize, zoom: f64) {
        self.tabs[i].zoom = zoom;
        let _ = self.tabs[i].view.zoom(zoom);
    }

    /// A new default zoom takes hold of the pages already open, not only of new tabs.
    fn zoom_pages(&mut self) {
        for i in 0..self.tabs.len() {
            let zoom = self.page_zoom(&self.tabs[i].url);
            self.zoom_tab(i, zoom);
        }
        self.push_state();
    }

    fn set_zoom(&mut self, delta: f64) {
        let Some(i) = self.tab_index(self.active) else { return };
        let default = self.page_zoom(&self.tabs[i].url);
        let t = &mut self.tabs[i];
        t.zoom = if delta == 0.0 { default } else { (t.zoom + delta).clamp(0.25, 5.0) };
        let _ = t.view.zoom(t.zoom);
        self.push_state();
    }

    // ------------------------------------------------------------------ settings

    /// Another window may have changed settings, bookmarks or the recent list.
    fn sync_from_disk(&mut self) {
        let fresh = Settings::load();
        if fresh.to_json() != self.settings.to_json() {
            let zoom = self.settings.n("default_zoom");
            self.settings = fresh;
            self.apply_settings();
            if self.settings.n("default_zoom") != zoom {
                self.zoom_pages();
            }
        }
        if self.settings.s("newtab_sites") == "recent" && !self.settings.b("clear_on_exit") {
            let recent = store::load_recent();
            if recent != self.recent {
                self.recent = recent;
                self.push_state();
            }
        }
    }

    fn apply_settings(&mut self) {
        self.drop_hidden_apps();
        self.ensure_column();
        let s = &self.settings;
        BLOCK_POPUPS.store(s.b("block_popups"), Ordering::Relaxed);
        devwarn::set_warning(s.b("devtools_warning"));
        if s.s("newtab_sites") != "recent" && !self.recent.is_empty() {
            self.recent.clear();
            store::save_recent(&[]);
        }
        self.shared.enabled.store(s.b("block_ads"), Ordering::Relaxed);
        self.shared.gpc.store(s.b("send_gpc"), Ordering::Relaxed);
        self.shared.dnt.store(s.b("send_dnt"), Ordering::Relaxed);
        self.shared.privacy.set(s);
        privacy::block_recall(self.window.hwnd() as isize, s.b("block_recall"));
        self.nav.https_only.store(s.b("https_only"), Ordering::Relaxed);
        self.nav.site_watch.store(s.b("site_watch"), Ordering::Relaxed);
        self.nav.block_camera.store(s.b("block_camera"), Ordering::Relaxed);
        self.nav.block_location.store(s.b("block_location"), Ordering::Relaxed);
        self.nav.block_notifications.store(s.b("block_notifications"), Ordering::Relaxed);
        *self.nav.download_dir.write().unwrap() = s.s("download_dir").to_string();
        *self.shared.site_off.write().unwrap() = self.off_sites().into_iter().collect();
        self.shared.set_guard(s);
        for t in self.tabs.iter().chain(self.side_apps()) {
            guard::set_script(&t.view.webview(), &t.trap_script, guard::page_script(s.b("overlay_guard"), s.b("block_ads"), &self.off_sites()));
        }
        let swipe = s.b("swipe_nav");
        for t in self.tabs.iter().chain(self.side_apps()) {
            unsafe {
                if let Ok(s6) = t.view.webview().Settings().and_then(|x| x.cast::<ICoreWebView2Settings6>()) {
                    let _ = s6.SetIsSwipeNavigationEnabled(swipe);
                }
            }
        }
        self.settings.save();
        self.restart_needed = shields::browser_args(&self.settings) != self.args || self.settings.b("extensions_on") != self.extensions_on;
        self.apply_memory();
        self.apply_gaming();
        self.update_theme();
        self.layout();
        self.last_state.clear();
        self.push_state();
    }

    fn update_theme(&mut self) {
        let s = &self.settings;
        *self.assets.theme.write().unwrap() = pages::theme_css(s.s("theme"), s.s("accent"), s.b("animations"), s.n("tab_width"));
        style_window(&self.window, s.s("theme"));
        let js = "window.__theme && __theme()";
        self.strip_script(js);
        self.side_theme(js);
        if let Some(d) = &self.drawer {
            let _ = d.evaluate_script(js);
        }
        if let Some(o) = &self.overlay {
            let _ = o.evaluate_script(js);
        }
        for t in &self.tabs {
            if pages::is_internal(&t.url) {
                let _ = t.view.evaluate_script(js);
            }
        }
    }

    fn change_setting(&mut self, key: &str, value: &Value) {
        // Only Windows Hello changes the password lock.
        if key == "password_lock" {
            if let Some(on) = value.as_bool().filter(|on| *on != self.settings.b(key)) {
                self.unlock_then(hello::Unlock::SetLock(on));
            }
            return;
        }
        if key == "drawer_width" {
            if self.settings.set_any(key, value) {
                self.layout(); // live while dragging; saved when the drag ends
            }
            return;
        }
        if self.settings.set_any(key, value) {
            self.apply_settings();
            if key == "default_zoom" {
                self.zoom_pages();
            }
            if matches!(key, "gx_apps" | "gx_mode" | "gx_apps_place" | "gx_icon_size" | "gx_tab_cap" | "gx_background" | "gx_auto_tune") {
                self.refresh_pages(); // an open Gaming settings page shows the same choice
            }
            if key == "gx_background" {
                self.push_side(); // so does the sidebar's Themes panel
            }
        }
    }

    /// Picks a picture for the new tab page and switches the background to it. In gaming mode that
    /// is the gaming background, so what you pick is what you see.
    fn choose_wallpaper(&mut self) {
        match wallpaper::choose() {
            Ok(true) => {
                let key = if self.gaming_on() { "gx_background" } else { "newtab_background" };
                self.change_setting(key, &json!("image"));
                self.refresh_pages();
            }
            Ok(false) => {}
            Err(e) => {
                rfd::MessageDialog::new().set_title("Thoren Browser").set_description(e).show();
            }
        }
    }

    fn settings_command(&mut self, tab: u32, cmd: &str, v: &Value) {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let say = |app: &App, msg: &str| app.tab_script(tab, &format!("window.toast && toast({})", json!(msg)));
        match cmd {
            "set" => {
                let key = s("key");
                // Gaming settings are locked while gaming mode is off.
                if let Some(val) = v.get("value").filter(|_| !key.starts_with("gx_") || self.gaming_on()) {
                    self.change_setting(&key, val);
                }
            }
            "gx-app" => self.toggle_side_app(&s("id")),
            // The answer to "Turn on gaming mode?" on the locked Gaming section.
            "gaming-on" if !self.gaming_on() => self.toggle_gaming(),
            "settings-saved" => self.settings.save(),
            "reset" => {
                self.settings.reset();
                self.apply_settings();
                self.zoom_pages();
                say(self, "Settings were reset to their defaults.");
            }
            "clear-data" => {
                self.clear_browsing_data();
                say(self, "History, cookies, cache and site data were cleared.");
            }
            "open-history" => self.open_history(),
            c if c.starts_with("pw-") => self.password_settings(tab, c, v),
            c if c.starts_with("ext-") => self.extension_command(tab, c, v),
            "clear-history" => {
                history::clear();
                say(self, "Your browsing history was deleted.");
            }
            "import-bookmarks" => match store::read_bookmarks_of(&s("browser")) {
                Ok(list) => {
                    let n = self.settings.merge_bookmarks(list);
                    self.settings.save();
                    self.layout();
                    self.last_state.clear();
                    self.push_state();
                    say(self, &format!("{n} new bookmark(s) imported."));
                }
                Err(e) => say(self, &e),
            },
            "bg-choose" => self.choose_wallpaper(),
            "clear-recent" => {
                self.clear_recent();
                self.lists_changed();
                say(self, "The recently visited list was cleared.");
            }
            "remove-redirect-site" => {
                let h = s("host");
                self.settings.redirect_block.retain(|x| *x != h);
                self.settings.redirect_allow.retain(|x| *x != h);
                self.apply_settings();
            }
            "remove-shield-site" => {
                let h = s("host");
                self.settings.shields_off.retain(|x| *x != h);
                self.apply_settings();
            }
            "remove-bookmark" => {
                let u = s("url");
                self.settings.bookmarks.retain(|b| b.url != u);
                self.settings.save();
                self.layout();
                self.last_state.clear();
                self.push_state();
            }
            "restart" => self.restart(),
            "open" => {
                let u = s("url");
                if store::is_web_url(&u) {
                    self.open_tab(&u, false);
                }
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------ menus, find, dialogs

    fn show_overlay(&mut self, mode: Mode, x: f64, y: f64, w: f64, h: f64, js: String) {
        self.ensure_overlay();
        let (ww, wh) = self.size();
        let x = x.min(ww - w - 4.0).max(0.0);
        let y = y.min(wh - h - 4.0).max(0.0);
        self.forget_suggestions();
        self.mode = mode;
        self.popup = "";
        let Some(o) = &self.overlay else { return };
        let _ = o.set_bounds(rect(x, y, w, h));
        round_corners(o, w, h, if mode == Mode::Splash { 0.0 } else { CORNER }, self.window.scale_factor());
        let _ = o.set_visible(true);
        bring_to_front(o);
        if self.overlay_ready {
            let _ = o.evaluate_script(&js);
            if !matches!(mode, Mode::Tip | Mode::Notice | Mode::LinkTip) {
                let _ = o.focus();
            }
        } else {
            self.overlay_pending = Some(js);
        }
    }

    fn hide_overlay(&mut self, refocus: bool) {
        self.forget_suggestions();
        self.mode = Mode::None;
        self.popup = "";
        self.app_menu_open = false;
        if let Some(o) = &self.overlay {
            let _ = o.set_visible(false);
            let _ = o.evaluate_script("window.reset && reset()");
        }
        if refocus {
            self.focus_content();
        }
    }

    fn show_menu(&mut self, items: Vec<Value>, x: f64, y: f64) {
        let rows: f64 = items.iter().map(|i| {
            // A long note wraps onto more lines.
            let note = i.get("note").and_then(Value::as_str).map(|n| (10.0 + 17.0 * (n.len() as f64 / 34.0).ceil()).max(32.0));
            if i.get("sep").is_some() { 9.0 } else if i.get("head").is_some() { 26.0 } else { note.unwrap_or(32.0) }
        }).sum();
        let js = format!("showMenu({})", Value::Array(items));
        self.app_menu_open = false;
        // A menu taller than the window scrolls instead of being cut off.
        let (ww, wh) = self.size();
        let (w, h) = (244.0, (rows + 14.0).min(wh - 8.0));
        self.menu_at = (x.min(ww - w - 4.0).max(0.0), y.min(wh - h - 4.0).max(0.0), w);
        self.show_overlay(Mode::Menu, x, y, w, h, js);
    }

    /// Closes an open menu because the user clicked or went somewhere else.
    fn dismiss_menu(&mut self) {
        self.left_app();
        self.end_card();
        self.dismiss_cast();
        // Showing tab search moves the keyboard, which must not count as leaving it.
        let search = matches!(self.mode, Mode::TabSearch | Mode::Safety) && self.search_at.elapsed().as_millis() > 400;
        if !search && self.mode != Mode::Menu {
            return;
        }
        let opener = if self.app_menu_open { "appmenu" } else { self.popup };
        if !opener.is_empty() {
            self.menu_dismissed = Some((opener, Instant::now()));
        }
        self.hide_overlay(false);
    }

    /// A button that opens a menu or panel was pressed. False when this press closes it instead:
    /// pressing has usually closed it already, and the click must not bring it straight back.
    fn button_opens(&mut self, name: &str) -> bool {
        let just_closed = self.menu_dismissed.take().is_some_and(|(n, t)| n == name && t.elapsed() < Duration::from_millis(600));
        if self.popup == name {
            self.hide_overlay(true);
            return false;
        }
        !just_closed
    }

    /// Remembers which button the menu now open belongs to.
    fn opened(&mut self, name: &'static str) {
        if self.mode != Mode::None {
            self.popup = name;
        }
    }

    fn open_find(&mut self) {
        let (w, _) = self.size();
        let (e, top) = (self.edge(), self.top_h());
        let dw = if self.drawer_shown() { self.drawer_w() } else { 0.0 };
        self.show_overlay(Mode::Find, w - e - dw - 410.0, e + top + 8.0, 392.0, 52.0, "showFind()".into());
    }

    fn run_find(&mut self, text: &str, back: bool, fresh: bool, case: bool) {
        let Some(t) = self.active_tab() else { return };
        let q = json!(text);
        let js = format!(
            "(()=>{{const q={q},cs={case},b={back};const s=window.getSelection();if(!q){{s.removeAllRanges();return 0}}\
             if({fresh}&&s.rangeCount){{s.collapseToStart()}}window.find(q,cs,b,true,false,false,false);let n=0;\
             try{{const re=new RegExp(q.replace(/[.*+?^${{}}()|[\\]\\\\]/g,'\\\\$&'),cs?'g':'gi');n=(document.body.innerText.match(re)||[]).length}}catch(e){{}}return n}})()"
        );
        let p = self.proxy.clone();
        let _ = t.view.evaluate_script_with_callback(&js, move |r| {
            let _ = p.send_event(Ev::FindCount(r.trim().parse::<i64>().unwrap_or(0)));
        });
    }

    fn tab_menu(&mut self, id: u32, x: f64, y: f64) {
        let Some(t) = self.tabs.iter().find(|t| t.id == id) else { return };
        let ids = id.to_string();
        let page = store::is_web_url(&t.url) && !pages::is_internal(&t.url);
        let mut items = vec![
            item("tab-new", "", "New tab", "Ctrl+T"),
            item("tab-newright", &ids, "New tab to the right", ""),
            item("tab-reload", &ids, "Reload", "F5"),
            item("tab-dup", &ids, "Duplicate tab", ""),
            item_x("tab-window", &ids, "Move to new window", "", false, self.tabs.len() < 2 || !store::is_web_url(&t.url)),
            item_x("tab-private", &ids, "Open in private tab", "", false, !page || t.private),
            item_x("tab-quick", &ids, if self.settings.is_shortcut(&t.url) { "Remove from new tab page" } else { "Add to new tab page" }, "", false, !store::is_web_url(&t.url) || pages::is_internal(&t.url)),
            item_x("tab-later", &ids, if self.settings.in_reading(&t.url) { "Remove from reading list" } else { "Read later" }, "", false, !App::can_read_later(&t.url)),
            sep(),
            if self.partner_of(id).is_some() {
                item("split-end", "", "Close split view", "")
            } else if id == self.active {
                item("split-new", "", "Split view with a new tab", "")
            } else {
                item("split-tab", &ids, "Show side by side with this page", "")
            },
            item("tab-pin", &ids, if t.pinned { "Unpin tab" } else { "Pin tab" }, ""),
            item("tab-mute", &ids, if t.muted { "Unmute site" } else { "Mute site" }, ""),
            sep(),
        ];
        items.extend(self.group_items(t));
        items.push(sep());
        items.extend(self.thoren_items(t));
        items.extend([
            sep(),
            item("tab-close", &ids, "Close tab", "Ctrl+W"),
            item("tab-closeothers", &ids, "Close other tabs", ""),
            item("tab-closeright", &ids, "Close tabs to the right", ""),
            item_x("tab-closedupes", "", "Close duplicate tabs", "", false, self.duplicate_tabs().is_empty()),
            item("tab-bookmarkall", "", "Bookmark all tabs", ""),
            sep(),
            item_x("tab-reopen", "", "Reopen closed tab", "Ctrl+Shift+T", false, self.closed.is_empty()),
        ]);
        let e = self.edge();
        self.show_menu(items, e + x, e + y);
    }

    fn bookmark_menu(&mut self, url: &str, x: f64, y: f64) {
        let mut items = vec![
            item("bm-open", url, "Open", ""),
            item("bm-newtab", url, "Open in new tab", ""),
            item("bm-private", url, "Open in new private tab", ""),
            sep(),
            item("bm-edit", url, "Edit bookmark...", ""),
            json!({"act": "bm-copy", "arg": url, "label": "Copy link address", "kbd": "", "copy": url}),
            item("bm-quick", url, if self.settings.is_shortcut(url) { "Remove from new tab page" } else { "Add to new tab page" }, ""),
            sep(),
            item_x("bm-remove", url, "Remove bookmark", "", true, false),
        ];
        items.push(sep());
        items.push(item("bar-toggle", "", if self.settings.b("show_bookmarks_bar") { "Hide bookmarks bar" } else { "Show bookmarks bar" }, ""));
        self.show_menu(items, x, y);
    }

    fn bar_menu(&mut self, x: f64, y: f64) {
        let page = self.active_tab().map(|t| store::is_web_url(&t.url)).unwrap_or(false);
        let marked = self.active_tab().map(|t| self.settings.is_bookmarked(&t.url)).unwrap_or(false);
        let items = vec![
            item_x("bar-bookmark", "", if marked { "Remove this page from bookmarks" } else { "Bookmark this page" }, "Ctrl+D", false, !page),
            item("bar-manage", "", "Manage bookmarks", ""),
            sep(),
            item("bar-toggle", "", if self.settings.b("show_bookmarks_bar") { "Hide bookmarks bar" } else { "Show bookmarks bar" }, ""),
        ];
        self.show_menu(items, x, y);
    }

    fn strip_menu(&mut self, x: f64, y: f64) {
        let items = vec![
            item("tab-new", "", "New tab", "Ctrl+T"),
            item("tab-newprivate", "", "New private tab", ""),
            item("win-private", "", "New private window", "Ctrl+Shift+N"),
            sep(),
            item_x("tab-reopen", "", "Reopen closed tab", "Ctrl+Shift+T", false, self.closed.is_empty()),
            item("tab-search", "", "Search tabs", "Ctrl+Shift+A"),
            item("tab-bookmarkall", "", "Bookmark all tabs", ""),
            sep(),
            item("win-vertical", "", if self.vertical() { "Show tabs at the top" } else { "Show tabs vertically" }, ""),
            item("win-focus", "", if self.modes.focus { "Leave focus mode" } else { "Focus mode" }, "Ctrl+Shift+F"),
            item("win-name", "", "Name window...", ""),
            sep(),
            item("win-cast", "", "Cast to a TV or phone...", ""),
            item("win-tasks", "", "Task manager", ""),
            item("win-min", "", "Minimize", ""),
            item("win-max", "", if self.window.is_maximized() { "Restore window" } else { "Maximize" }, ""),
            item("win-quit", "", "Close window", "Alt+F4"),
        ];
        let e = self.edge();
        self.show_menu(items, e + x, e + y);
    }

    fn menu_action(&mut self, act: &str, arg: &str) {
        self.hide_overlay(false);
        if act.starts_with("grp-") {
            self.group_action(act, arg);
            return;
        }
        if act.starts_with("gx-") {
            self.side_menu_action(act, arg);
            return;
        }
        let id = arg.parse::<u32>().unwrap_or(0);
        match act {
            "tab-new" => self.open_tab(NEWTAB, false),
            "tab-newright" => self.tab_to_the_right(id),
            "tab-closedupes" => self.close_duplicates(),
            "tab-bookmarkall" => self.bookmark_all(),
            "tab-later" => self.toggle_reading(id),
            "bar-reading" => {
                if self.drawer_open.as_deref() != Some("reading") {
                    self.set_drawer(Some("reading".into()));
                }
            }
            "tab-search" => {
                self.tab_search();
                return;
            }
            "split-tab" => self.split_with(Some(id)),
            "split-new" => self.split_with(None),
            "split-end" => self.end_split(),
            "win-vertical" => {
                let on = !self.vertical();
                self.change_setting("vertical_tabs", &json!(on));
            }
            "win-focus" => self.set_focus_mode(!self.modes.focus),
            "win-name" => {
                self.ask_window_name();
                return;
            }
            "win-cast" => self.open_cast(),
            "win-tasks" => self.task_manager(),
            "win-min" => self.window.set_minimized(true),
            "win-max" => {
                let max = !self.window.is_maximized();
                self.window.set_maximized(max);
            }
            "win-quit" => self.quit(),
            "pw-fill" => self.password_fill(arg),
            "pw-manage" => self.open_settings("passwords"),
            "tab-newprivate" => self.open_tab(NEWTAB_PRIVATE, true),
            "tab-reload" => {
                if let Some(i) = self.tab_index(id) {
                    let _ = self.tabs[i].view.reload();
                }
            }
            "tab-dup" => {
                if let Some(i) = self.tab_index(id) {
                    let (u, p) = (self.tabs[i].url.clone(), self.tabs[i].private);
                    self.open_tab(&u, p);
                }
            }
            "tab-pin" => self.toggle_pin(id),
            "tab-window" => self.tear_off(id),
            "tab-private" => {
                if let Some(url) = self.tabs.iter().find(|t| t.id == id).map(|t| t.url.clone()) {
                    self.open_tab(&url, true);
                }
            }
            "tab-shields" => self.toggle_site_shields(id),
            "tab-redirects" => {
                self.select(id);
                let on = self.active_tab().is_some_and(|t| self.shared.guard.guards(&guard::site(&t.url)));
                self.set_site_redirects(!on);
            }
            "redir-open" | "redir-allow" | "redir-dismiss" => self.redirect_action(act),
            "tab-shieldsview" => {
                self.select(id);
                self.app_menu_action("shields", "");
            }
            "tab-forget" => self.forget_site(id),
            "tab-copyclean" => {} // the menu itself copies it
            "tab-mute" => self.toggle_mute(id),
            "tab-close" => self.close_tab(id),
            "tab-closeothers" => self.close_many(id, false),
            "tab-closeright" => self.close_many(id, true),
            "tab-reopen" => self.reopen_closed(),
            "bm-open" => {
                self.navigate_active(arg);
            }
            "bm-newtab" => self.open_tab(arg, false),
            "bm-private" => self.open_tab(arg, true),
            "bm-remove" => {
                self.settings.bookmarks.retain(|b| b.url != arg);
                self.settings.save();
                self.layout();
                self.last_state.clear();
                self.push_state();
            }
            "bm-edit" => {
                if let Some(b) = self.settings.bookmarks.iter().find(|b| b.url == arg) {
                    let js = format!("showPrompt({})", json!({"title": b.title, "url": b.url}));
                    let (w, _) = self.size();
                    let (e, top) = (self.edge(), self.top_h());
                    self.show_overlay(Mode::Prompt, (w / 2.0 - 190.0).max(e), e + top + 12.0, 380.0, 210.0, js);
                }
            }
            "bar-toggle" => {
                let on = !self.settings.b("show_bookmarks_bar");
                self.change_setting("show_bookmarks_bar", &json!(on));
            }
            "bar-bookmark" => self.toggle_bookmark(),
            "bm-quick" => {
                let title = self.settings.bookmarks.iter().find(|b| b.url == arg).map(|b| b.title.clone()).unwrap_or_default();
                self.toggle_shortcut(arg, &title);
            }
            "tab-quick" | "star-quick" | "star-both" => {
                let wanted = if act == "tab-quick" { id } else { self.active };
                if let Some((url, title)) = self.tabs.iter().find(|t| t.id == wanted).map(|t| (t.url.clone(), t.title.clone())) {
                    if act == "star-both" && !self.settings.is_bookmarked(&url) {
                        self.toggle_bookmark();
                    }
                    self.toggle_shortcut(&url, &title);
                }
            }
            "bar-manage" => self.set_drawer(Some("bookmarks".into())),
            _ => {
                self.app_menu_action(act, arg);
            }
        }
        if self.mode == Mode::None && !matches!(act, "bm-edit" | "bar-manage" | "bar-reading" | "find" | "win-new" | "win-private") {
            if self.active_tab().is_some_and(|t| t.url.starts_with(NEWTAB)) {
                self.focus_address();
            } else {
                self.focus_content();
            }
        }
    }

    // ------------------------------------------------------------------ messages from the pages

    fn on_chrome(&mut self, msg: &str, from_drawer: bool) {
        let Ok(v) = serde_json::from_str::<Value>(msg) else { return };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let f = |k: &str| v.get(k).and_then(Value::as_f64).unwrap_or(0.0);
        let id = v.get("id").and_then(Value::as_u64).unwrap_or(0) as u32;
        match s("cmd").as_str() {
            "ready" => {
                self.last_state.clear();
                self.push_state();
            }
            "press" => self.dismiss_menu(),
            "tab-card" if !from_drawer => self.tab_card(id, f("x")),
            "tab-card-end" if !from_drawer => self.end_card(),
            "newtab" => self.open_tab(NEWTAB, false),
            "newprivate" => self.open_tab(NEWTAB_PRIVATE, true),
            "select" => self.select(id),
            "close" if !from_drawer => self.close_tab(id),
            "close" => self.set_drawer(None),
            "navigate" => {
                let target = self.suggestion_for(&s("text"));
                self.navigate_active(&target);
            }
            "suggest" if !from_drawer => self.suggest(&s("text"), f("x"), f("y"), f("w")),
            "suggest-move" if !from_drawer => self.suggest_move(if f("by") < 0.0 { -1 } else { 1 }),
            "suggest-close" if !from_drawer => self.hide_suggestions(),
            "suggest-blur" if !from_drawer => self.address_left(),
            "openurl" => {
                let u = s("url");
                if store::is_web_url(&u) {
                    if v.get("newtab").and_then(Value::as_bool).unwrap_or(false) {
                        self.open_tab(&u, false);
                    } else {
                        self.navigate_active(&u);
                    }
                }
            }
            "back" => {
                if let Some(t) = self.active_tab() {
                    let _ = t.view.go_back();
                }
            }
            "forward" => {
                if let Some(t) = self.active_tab() {
                    let _ = t.view.go_forward();
                }
            }
            "reload" => {
                if let Some(t) = self.active_tab() {
                    let _ = t.view.reload();
                }
            }
            "stop" => {
                if let Some(t) = self.active_tab() {
                    let _ = t.view.evaluate_script("window.stop()");
                }
            }
            "home" => {
                let home = self.settings.home_url();
                if let Some(t) = self.active_tab() {
                    self.load_in(t.id, if t.private && home == NEWTAB { NEWTAB_PRIVATE } else { &home });
                }
            }
            "bookmark" => self.toggle_bookmark(),
            "drawer" => {
                let n = s("name");
                if n == "settings" {
                    self.open_settings("");
                } else {
                    self.set_drawer(if n.is_empty() { None } else { Some(n) });
                }
            }
            "settings" => self.open_settings(&s("section")),
            "key" => self.handle_key(&s("key")),
            "gaming" => self.toggle_gaming(),
            "gaming-side" => self.toggle_side_panel(),
            "cast" if !from_drawer => self.toggle_cast(),
            // window controls (the browser has no system title bar)
            "drag" => {
                let _ = self.window.drag_window();
            }
            "minimize" => self.window.set_minimized(true),
            "maximize" => {
                let m = self.window.is_maximized();
                self.window.set_maximized(!m);
            }
            "winclose" => self.ask_close(),
            // Where the toolbar drew the maximize button.
            "maxrect" if !from_drawer => {
                let (scale, e) = (self.window.scale_factor(), self.edge());
                let px = |v: f64| (v * scale).round() as i32;
                let at = (f("w") > 0.0 && !self.fullscreen).then(|| (px(e + f("x")), px(e + f("y")), px(f("w")), px(f("h"))));
                self.snap.place(at);
            }
            "move" => self.drop_tab(id, f("before") as u32, f("group") as u32),
            "group-fold" => self.fold_group(id),
            "tear" => self.tear_off(id),
            "ghost" if !from_drawer => {
                let news = s("on");
                self.drag_ghost(id, &news);
                if news == "out" {
                    self.offer_add_site(id, f("was") as u32);
                } else {
                    self.end_add_site(id);
                }
            }
            "bm-move" => {
                let (from, to) = (f("from") as usize, f("to") as usize);
                if from < self.settings.bookmarks.len() && to < self.settings.bookmarks.len() && from != to {
                    let b = self.settings.bookmarks.remove(from);
                    self.settings.bookmarks.insert(to, b);
                    self.settings.save();
                    self.last_state.clear();
                    self.push_state();
                }
            }
            "ctx" => {
                let (x, y) = (f("x"), f("y"));
                let (w, _) = self.size();
                let e = self.edge();
                // The drawer sits on the right; its coordinates are relative to its own corner.
                let (ox, oy) = if from_drawer { (w - e - self.drawer_w() * self.drawer_frac + x, e + self.top_h() + y) } else { (e + x, e + y) };
                match s("kind").as_str() {
                    "tab" if !from_drawer => self.tab_menu(id, x, y),
                    "group" if !from_drawer => self.group_menu(id, x, y),
                    "strip" if !from_drawer => self.strip_menu(x, y),
                    "bookmark" => self.bookmark_menu(&s("url"), ox, oy),
                    "bookmarkbar" => self.bar_menu(ox, oy),
                    "star" if !from_drawer => {
                        if self.button_opens("star") {
                            self.star_menu(ox, oy);
                            self.opened("star");
                        }
                    }
                    "redirect" if !from_drawer => {
                        if self.button_opens("redirect") {
                            self.redirect_menu(ox, oy);
                            self.opened("redirect");
                        }
                    }
                    // A press on the button while the menu is open closes it instead of reopening it.
                    "appmenu" if !from_drawer => {
                        if self.app_menu_open {
                            self.hide_overlay(true);
                        } else if self.button_opens("appmenu") {
                            self.app_menu("");
                        }
                    }
                    _ => {}
                }
            }
            // drawer-only commands
            c if from_drawer && c.starts_with("reading-") => self.reading_command(c, &s("url")),
            "set" if from_drawer => {
                if let Some(val) = v.get("value") {
                    self.change_setting(&s("key"), val);
                }
            }
            "drawer-width" if from_drawer => self.change_setting("drawer_width", &json!(f("w"))),
            "drawer-width-done" if from_drawer => self.settings.save(),
            "site-shields" if from_drawer => {
                let on = v.get("value").and_then(Value::as_bool).unwrap_or(true);
                self.trust_site(self.active, if on { "no" } else { "always" });
            }
            "site-trust" if from_drawer => self.trust_site(self.active, &s("value")),
            "site-redirects" if from_drawer => self.set_site_redirects(v.get("value").and_then(Value::as_bool).unwrap_or(true)),
            "clear-data" if from_drawer => {
                self.clear_browsing_data();
                if let Some(d) = &self.drawer {
                    let _ = d.evaluate_script("window.toast && toast('History, cookies, cache and site data were cleared.')");
                }
            }
            "engine" if from_drawer => {
                self.change_setting("search", &json!(s("engine")));
            }
            "remove-bookmark" if from_drawer => {
                let u = s("url");
                self.settings.bookmarks.retain(|b| b.url != u);
                self.settings.save();
                self.layout();
                self.last_state.clear();
                self.push_state();
            }
            "open-file" | "show-file" if from_drawer => {
                let p = PathBuf::from(s("path"));
                let Some(d) = self.downloads.iter().find(|d| d.path == p) else { return };
                if s("cmd") == "show-file" && matches!(d.state, "done" | "warning" | "blocked") {
                    limits::spawn_outside(std::process::Command::new("explorer.exe").arg(format!("/select,{}", p.display())));
                } else if s("cmd") == "open-file" && (d.state == "done" || (d.state == "warning" && ask(&format!("Thoren thinks this file may be harmful:\n\n{}\n\nOpen it anyway?", d.note)))) {
                    limits::spawn_outside(std::process::Command::new("explorer.exe").arg(&p));
                }
            }
            "delete-file" if from_drawer => {
                let p = PathBuf::from(s("path"));
                // Only files Thoren stopped or warned about, from this session's own list.
                if self.downloads.iter().any(|d| d.path == p && matches!(d.state, "blocked" | "warning")) && (std::fs::remove_file(&p).is_ok() || !p.exists()) {
                    self.downloads.retain(|d| d.path != p);
                    self.push_state();
                }
            }
            "pause-download" | "resume-download" if from_drawer => {
                let (p, hold) = (PathBuf::from(s("path")), s("cmd") == "pause-download");
                self.gx.downloads.hold(&p, hold);
                if let Some(d) = self.downloads.iter_mut().find(|d| d.path == p && d.state == "downloading") {
                    d.progress.paused = hold;
                    d.progress.speed = 0.0;
                }
                self.push_state();
            }
            "cancel-download" if from_drawer => {
                let p = PathBuf::from(s("path"));
                if self.gx.downloads.cancel(&p) {
                    self.nav.claimed.lock().unwrap().remove(&p);
                    self.downloads.retain(|d| d.path != p || d.state != "downloading");
                    self.parting.retain(|t| self.gx.downloads.busy(t.id));
                    self.push_state();
                }
            }
            // Takes it off the list. The file stays.
            "remove-download" if from_drawer => {
                let p = PathBuf::from(s("path"));
                self.downloads.retain(|d| d.path != p || matches!(d.state, "downloading" | "scanning"));
                self.push_state();
            }
            "clear-downloads" if from_drawer => {
                self.downloads.retain(|d| matches!(d.state, "downloading" | "scanning"));
                self.push_state();
            }
            "zoom" => self.set_zoom(f("delta")),
            "peek" if !from_drawer => self.set_peek(v.get("on").and_then(Value::as_bool).unwrap_or(false)),
            "focus-leave" if !from_drawer => self.set_focus_mode(false),
            "win-name" if !from_drawer => self.ask_window_name(),
            "passwords" => {
                if self.button_opens("passwords") {
                    self.password_menu(self.edge() + f("x"), self.edge() + f("y"));
                    self.opened("passwords");
                }
            }
            "tabsearch" => {
                if self.button_opens("tabsearch") {
                    self.tab_search();
                }
            }
            _ => {}
        }
    }

    fn on_overlay(&mut self, msg: &str) {
        let Ok(v) = serde_json::from_str::<Value>(msg) else { return };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let b = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
        if cfg!(debug_assertions) {
            eprintln!("overlay: {msg}");
        }
        match s("cmd").as_str() {
            "ready" => {
                self.overlay_ready = true;
                if let Some(js) = self.overlay_pending.take() {
                    if let Some(o) = &self.overlay {
                        let _ = o.evaluate_script(&js);
                        if !matches!(self.mode, Mode::Suggest | Mode::Tip | Mode::Notice | Mode::LinkTip) {
                            let _ = o.focus();
                        }
                    }
                }
            }
            "suggest-pick" => self.suggestion_clicked(v.get("i").and_then(Value::as_u64).unwrap_or(u64::MAX) as usize, b("newtab")),
            "menu" => self.menu_action(&s("act"), &s("arg")),
            "menu-size" => self.resize_menu(v.get("h").and_then(Value::as_f64).unwrap_or(0.0)),
            "menu-zoom" => {
                self.set_zoom(v.get("delta").and_then(Value::as_f64).unwrap_or(0.0));
                let zoom = self.active_tab().map(|t| (t.zoom * 100.0).round()).unwrap_or(100.0);
                if let Some(o) = &self.overlay {
                    let _ = o.evaluate_script(&format!("window.setZoom && setZoom({zoom})"));
                }
            }
            "close" if v.get("splash").is_none_or(|n| n.as_u64() == Some(self.gx.splash)) => {
                if self.mode == Mode::Find {
                    if let Some(t) = self.active_tab() {
                        let _ = t.view.evaluate_script("window.getSelection().removeAllRanges()");
                    }
                }
                self.pw_offer = None;
                self.translate_offer = None;
                self.hide_overlay(true);
            }
            "find" => self.run_find(&s("text"), b("back"), b("fresh"), b("case")),
            "pw-save" | "pw-never" if self.mode == Mode::Notice => self.password_answer(&s("cmd")),
            "tr-yes" | "tr-always" | "tr-no" if self.mode == Mode::Notice => self.translate_answer(&s("cmd")),
            "site-yes" | "site-no" if self.mode == Mode::Notice => self.site_answer(&s("cmd")),
            "link-done" => self.end_link_tip(),
            "safety-height" => self.fit_safety(v.get("h").and_then(Value::as_f64).unwrap_or(0.0)),
            "devtools-ok" => self.accept_devtools(v.get("never").and_then(Value::as_bool).unwrap_or(false)),
            "close-ok" => self.close_confirmed(v.get("never").and_then(Value::as_bool).unwrap_or(false)),
            "safety-deep" => self.deep_scan(None),
            "safety-open" => self.open_checked(v.get("private").and_then(Value::as_bool).unwrap_or(false)),
            "tab-pick" if self.mode == Mode::TabSearch => self.tab_search_pick(&v),
            "prompt-ok" => {
                let (orig, title, url) = (s("orig"), s("title"), s("url"));
                if orig == "window:" {
                    self.hide_overlay(true);
                    self.set_window_name(&title);
                    return;
                }
                if let Some(group) = orig.strip_prefix("group:").and_then(|g| g.parse().ok()) {
                    self.hide_overlay(true);
                    self.rename_group(group, &title);
                    return;
                }
                let url = if store::is_web_url(&url) { url } else if url.contains('.') && !url.contains(' ') { format!("https://{url}") } else { orig.clone() };
                if let Some(bm) = self.settings.bookmarks.iter_mut().find(|x| x.url == orig) {
                    bm.title = if title.trim().is_empty() { url.clone() } else { title.trim().chars().take(120).collect() };
                    bm.url = url;
                }
                self.settings.save();
                self.last_state.clear();
                self.push_state();
                self.hide_overlay(true);
            }
            _ => {}
        }
    }

    /// Messages from web pages. Ordinary sites may only ask for keyboard shortcuts; our own
    /// pages (new tab, settings, warnings) may do more.
    fn on_content(&mut self, id: u32, page: &str, msg: &str) {
        let Ok(v) = serde_json::from_str::<Value>(msg) else { return };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let cmd = s("cmd");
        let internal = |name: &str| page.starts_with(&format!("https://thoren.{name}/")) || page.starts_with(&format!("thoren://{name}/"));
        if internal("settings") {
            self.settings_command(id, &cmd, &v);
            return;
        }
        match cmd.as_str() {
            // These may come from any page. Each is checked where it is handled.
            "pw-offer" => self.password_typed(id, page, &v),
            "pw-user" => self.password_name(id, page, &v),
            "link-check" => self.check_link(id, &v),
            "link-leave" => self.end_link_tip(),
            "page-ready" => self.page_ready(id, page, &v),
            "block-element" => self.element_blocked(id, page, &v),
            // Class names and ids on the page, to be answered with what to hide.
            "cosmetic" => self.hide_ads(id, page, &v),
            // Sent by the click-trap remover; it only moves a counter.
            "trap-removed" => {
                if let Some(i) = self.tab_index(id) {
                    self.tabs[i].traps = self.tabs[i].traps.saturating_add(1);
                    self.push_state();
                }
            }
            "history-open" if internal("history") => {
                let u = s("url");
                if store::is_web_url(&u) {
                    if v.get("newtab").and_then(Value::as_bool).unwrap_or(false) {
                        self.open_tab_ex(&u, false, false, false);
                    } else {
                        self.navigate_active(&u);
                    }
                }
            }
            "history-remove" if internal("history") => history::remove(&s("url"), v.get("time").and_then(Value::as_u64).unwrap_or(0)),
            "history-clear" if internal("history") => history::clear(),
            "proceed" if internal("warning") || internal("insecure") => {
                let u = s("url");
                if !store::is_web_url(&u) {
                    return;
                }
                let host = shields::host_of(&u);
                if internal("warning") {
                    self.nav.allowed.write().unwrap().insert(host.clone());
                    thoren_core::log::write(format!("Thoren Browser: opened {host} after a warning"));
                } else {
                    self.nav.http_ok.write().unwrap().insert(host);
                }
                self.load_in(id, &u);
            }
            "goback" if internal("warning") || internal("insecure") => {
                if let Some(i) = self.tab_index(id) {
                    let t = &self.tabs[i];
                    let fresh = v.get("fresh").and_then(Value::as_bool).unwrap_or(false);
                    if !fresh && t.view.can_go_back().unwrap_or(false) {
                        let _ = t.view.go_back();
                    } else {
                        self.load_in(id, if t.private { NEWTAB_PRIVATE } else { NEWTAB });
                    }
                }
            }
            "navigate" if internal("newtab") => self.navigate_active(&s("text")),
            "open" if internal("newtab") => {
                let u = s("url");
                if store::is_web_url(&u) {
                    self.open_tab(&u, false);
                }
            }
            "sc-save" if internal("newtab") => {
                if self.settings.save_shortcut(&s("orig"), &s("title"), &s("url")) {
                    self.lists_changed();
                }
            }
            "sc-remove" if internal("newtab") => {
                self.settings.remove_shortcut(&s("url"));
                self.lists_changed();
            }
            "sc-move" if internal("newtab") => {
                let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0) as usize;
                self.settings.move_shortcut(n("from"), n("to"));
                self.lists_changed();
            }
            "recent-remove" if internal("newtab") => {
                let u = s("url");
                self.recent.retain(|b| b.url != u);
                store::save_recent(&self.recent);
                self.lists_changed();
            }
            // The "Customize" panel on the new tab page may only change how that page looks.
            "nt-set" if internal("newtab") => {
                let key = s("key");
                let gaming = key == "gx_background" && self.gaming_on();
                let widget = matches!(key.as_str(), "newtab_widgets" | "widgets" | "weather_place" | "weather_unit" | "news_sources" | "weather_country" | "holiday_country" | "weather_region" | "my_days");
                if gaming || widget || matches!(key.as_str(), "newtab_sites" | "newtab_clock" | "newtab_stats" | "newtab_background" | "newtab_dim") {
                    if let Some(val) = v.get("value") {
                        self.change_setting(&key, val);
                        self.lists_changed();
                        if widget {
                            self.refresh_widgets();
                        }
                    }
                }
            }
            "bg-choose" if internal("newtab") => self.choose_wallpaper(),
            "widgets" if internal("newtab") => self.refresh_widgets(),
            "place-search" if internal("newtab") => self.search_places(&s("text")),
            "drawer" if internal("newtab") => {
                let n = s("name");
                if n == "settings" {
                    self.open_settings("");
                } else if n == "arcade" {
                    self.open_arcade();
                } else {
                    self.set_drawer(Some(n));
                }
            }
            _ => {}
        }
    }

    fn on_event(&mut self, ev: Ev) {
        match ev {
            Ev::Chrome(m) => self.on_chrome(&m, false),
            Ev::Drawer(m) => self.on_chrome(&m, true),
            Ev::Overlay(m) => self.on_overlay(&m),
            Ev::Side(m) => self.on_side(&m),
            Ev::Column(m) => self.on_column(&m),
            Ev::Frames(list) => {
                self.gx.frames = list;
                self.card_memory();
                self.push_side();
            }
            Ev::Cast(msg) => self.on_cast(&msg),
            Ev::CastEngine(msg) => self.on_cast_engine(&msg),
            Ev::CastNews(news) => self.cast_news(news),
            Ev::ClickedAway => self.dismiss_menu(),
            Ev::PageFocused(id) => {
                self.split_focused(id);
                if id == self.active {
                    self.hide_suggestions();
                }
                self.page_focused(id);
            }
            Ev::Cleaned(ok) => self.cleaned(ok),
            Ev::CacheSize(bytes) => self.cache_size(bytes),
            Ev::Content(id, page, m) => self.on_content(id, &page, &m),
            Ev::Title(id, title) => {
                if let Some(i) = self.tab_index(id) {
                    self.tabs[i].title = title;
                    // The title often arrives after the page was noted as visited.
                    self.note_visit(i);
                    self.push_state();
                } else {
                    self.side_app_titled(id, title);
                }
            }
            Ev::Loading(id, loading) => {
                self.side_app_changed(id);
                if let Some(i) = self.tab_index(id) {
                    let t = &mut self.tabs[i];
                    t.loading = loading;
                    if loading {
                        if self.picking == Some(id) {
                            self.picking = None;
                        }
                        t.stats.blocked.store(0, Ordering::Relaxed);
                        t.stats.blocked_hosts.write().unwrap().clear();
                        (t.redirects, t.traps) = (0, 0);
                        t.redirect.clear();
                    }
                    self.refresh_tab(i);
                    if !loading {
                        self.tighten(i);
                        self.note_visit(i);
                    }
                    self.push_state();
                }
            }
            Ev::Load(id, url) => self.load_in(id, &url),
            Ev::Warn(id, url, reason, level) => {
                thoren_core::log::write(format!("Thoren Browser: warned before opening {}", shields::host_of(&url)));
                self.load_in(id, &pages::warning_url(&url, &reason, level));
            }
            Ev::Insecure(id, http) => self.load_in(id, &pages::insecure_url(&http)),
            Ev::PageOpened(from, u, background) => {
                // As private as the tab that asked for it, which is not always the one in front.
                let private = self.tab_index(from).map(|i| self.tabs[i].private).unwrap_or_else(|| self.side_app(from).is_none());
                self.open_tab_from(&u, private, false, !background, Some(from));
            }
            Ev::Zoomed(id, factor) => {
                if let Some(i) = self.tab_index(id) {
                    self.tabs[i].zoom = factor;
                    self.push_state();
                }
            }
            Ev::PageFullscreen(id, on) => self.page_fullscreen(id, on),
            Ev::RedirectBlocked(id, url) => self.redirect_blocked(id, url),
            // A page may close its own tab, never the whole browser.
            Ev::PageClose(id) => {
                if self.side_app(id).is_some() {
                    self.unload_app(id);
                } else if self.tabs.len() > 1 {
                    self.close_tab(id);
                }
            }
            Ev::DownloadStarted(url, path) => {
                self.downloads.retain(|d| d.path != path || d.state == "scanning");
                self.downloads.insert(0, Download { url: url.clone(), path, state: "downloading", note: String::new(), progress: Progress::default() });
                self.drop_replaced(&url, true);
                self.downloads.truncate(50);
                if self.drawer_open.is_none() && !self.fullscreen {
                    self.set_drawer(Some("downloads".into()));
                }
                self.push_state();
            }
            Ev::Scanned(was, now, state, why) => {
                if let Some(d) = self.downloads.iter_mut().find(|d| d.path == was && d.state == "scanning") {
                    d.path = now;
                    d.state = state;
                    d.note = why;
                }
                if state != "done" && self.drawer_open.as_deref() != Some("downloads") && !self.fullscreen {
                    self.set_drawer(Some("downloads".into()));
                }
                self.push_state();
            }            Ev::Shortcut(name) => self.handle_key(name),
            Ev::SiteIcon(url, bytes) => self.icon_arrived(&url, &bytes),
            Ev::Torn(id, to) => self.torn_off(id, to),
            Ev::PopOut(id, what) => self.popped_out(id, &what),
            Ev::PageMenu(id, action, arg) => self.page_menu(id, action, &arg),
            Ev::DeepScan(address, results) => self.deep_scanned(&address, &results),
            Ev::PageCode(id, url, html) => self.page_code(id, &url, html),
            Ev::SiteDrop(id, at, taken) => self.site_dropped(id, at, taken),
            Ev::MaxHover(on) => self.strip_script(&format!("window.maxHover && maxHover({on})")),
            Ev::MaxClick => self.on_chrome(r#"{"cmd":"maximize"}"#, false),
            Ev::Extensions(tab, list) => self.tab_script(tab, &format!("window.extList && extList({list})")),
            Ev::Weather(key, value) => self.weather_arrived(key, value),
            Ev::News(key, value) => self.news_arrived(key, value),
            Ev::Places(found) => self.places_arrived(found),
            Ev::Hello(what, heard) => self.hello_answered(what, heard),
            Ev::Holidays(key, value) => self.holidays_arrived(key, value),
            Ev::Typed(kind) => self.typed(kind),
            Ev::Dropped(tab, x) => self.tab_dropped(tab, x),
            Ev::Adopt(tab, before, group) => self.adopt(&tab, before, group),
            Ev::Hover(over) => self.tab_hover(over),
            Ev::Screenshot(path, ok) => {
                let state = if ok { "done" } else { "failed" };
                self.downloads.insert(0, Download { url: String::new(), path, state, note: String::new(), progress: Progress::default() });
                if self.drawer_open.is_none() && !self.fullscreen {
                    self.set_drawer(Some("downloads".into()));
                }
                self.push_state();
            }
            Ev::FindCount(n) => {
                self.find_count = n;
                if let Some(o) = &self.overlay {
                    let _ = o.evaluate_script(&format!("window.setCount && setCount({n})"));
                }
            }
        }
    }

    fn refresh_tab(&mut self, i: usize) {
        let t = &mut self.tabs[i];
        let was_own = own_page(&t.url);
        if let Ok(u) = t.view.url() {
            t.url = u;
        }
        t.can_back = t.view.can_go_back().unwrap_or(false);
        t.can_fwd = t.view.can_go_forward().unwrap_or(false);
        // The tab went from Settings or History to a website, or back: the zoom follows.
        if own_page(&t.url) != was_own {
            let zoom = self.page_zoom(&self.tabs[i].url);
            self.zoom_tab(i, zoom);
        }
    }

    /// Animated backgrounds stop while another program is in front (Alt+Tab) or the window is
    /// minimised. Asked of Windows, because focus events also fire when focus moves inside us.
    fn watch_foreground(&mut self) {
        let awake = unsafe { windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow() } == hwnd_of(&self.window);
        if awake == self.awake {
            return;
        }
        self.awake = awake;
        if !awake {
            self.dismiss_menu();
            self.end_suggestions();
        }
        for t in self.tabs.iter().filter(|t| t.url.starts_with("https://thoren.newtab/")) {
            let _ = t.view.evaluate_script(&format!("window.__awake && __awake({awake})"));
        }
        self.push_state();
    }

    fn tick(&mut self) {
        self.watch_foreground();
        if let Some(i) = self.tab_index(self.active) {
            self.refresh_tab(i);
            // Sites like YouTube change the address without loading a new page.
            self.note_visit(i);
        }
        self.save_session(false);
        self.gaming_tick();
        // Create the side panels in the background shortly after start, so they open instantly.
        if !self.prewarmed && self.started.elapsed() > Duration::from_millis(1200) {
            self.prewarmed = true;
            self.ensure_drawer();
            self.ensure_overlay();
        }
        let title = match self.active_tab() {
            _ if !self.modes.name.is_empty() => format!("{} - Thoren Browser", self.modes.name),
            Some(t) if !t.title.is_empty() && !pages::is_internal(&t.url) => format!("{} - Thoren Browser", t.title),
            _ => "Thoren Browser".to_string(),
        };
        if title != self.last_title {
            self.window.set_title(&title);
            self.last_title = title;
        }
        self.push_state();
    }

    // ------------------------------------------------------------------ state for the pages

    fn state_json(&self) -> Value {
        let tabs: Vec<Value> = self
            .tabs
            .iter()
            .map(|t| {
                let internal = pages::is_internal(&t.url);
                let secure = if internal { "thoren" } else if t.url.starts_with("https://") { "https" } else { "http" };
                let fallback = if t.url.starts_with(SETTINGS) { "Settings" } else if t.url.starts_with(HISTORY) { "History" } else if t.url.starts_with(ARCADE) { "Arcade" } else if internal { "New tab" } else { "" };
                let title = if t.title.is_empty() || t.title.starts_with("https://thoren.") { if internal { fallback.to_string() } else { shields::host_of(&t.url) } } else { t.title.clone() };
                let display = if t.url.starts_with("https://thoren.warning/") {
                    warning_target(&t.url)
                } else if t.url.starts_with(SETTINGS) {
                    "thoren://settings".to_string()
                } else if t.url.starts_with(HISTORY) {
                    "thoren://history".to_string()
                } else if t.url.starts_with(ARCADE) {
                    "thoren://arcade".to_string()
                } else if internal {
                    String::new()
                } else {
                    t.url.clone()
                };
                json!({
                    "id": t.id, "title": title, "url": t.url, "host": shields::host_of(&t.url), "display": display,
                    "private": t.private, "loading": t.loading, "secure": secure, "pinned": t.pinned, "group": t.group, "muted": t.muted, "internal": internal, "asleep": t.asleep, "split": self.partner_of(t.id).is_some(),
                    "warning": t.url.starts_with("https://thoren.warning/"),
                })
            })
            .collect();
        let active = self.active_tab();
        let host = active.map(|t| shields::host_of(&t.url)).unwrap_or_default();
        let web_page = active.map(|t| store::is_web_url(&t.url) && !pages::is_internal(&t.url)).unwrap_or(false);
        let blocked_hosts = active.map(|t| t.stats.blocked_hosts.read().unwrap().clone()).unwrap_or_default();
        json!({
            "tabs": tabs,
            "groups": self.groups_json(),
            "active": self.active,
            "canBack": active.map(|t| t.can_back).unwrap_or(false),
            "canFwd": active.map(|t| t.can_fwd).unwrap_or(false),
            "bookmarked": active.map(|t| self.settings.is_bookmarked(&t.url)).unwrap_or(false),
            "zoom": active.map(|t| (t.zoom * 100.0).round()).unwrap_or(100.0),
            "drawer": self.drawer_open,
            "maximized": self.window.is_maximized(),
            "settings": self.settings.to_json(),
            "recent": store::list_json(&self.recent),
            "engineName": self.settings.engine_name(),
            "wallpaper": wallpaper::version(),
            "awake": self.awake,
            "restartNeeded": self.restart_needed,
            "downloads": self.downloads.iter().map(|d| json!({
                "name": d.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| shields::host_of(&d.url)),
                "path": d.path.display().to_string(), "state": d.state, "note": d.note, "host": shields::host_of(&d.url),
                "got": d.progress.got, "total": d.progress.total, "speed": d.progress.speed.round(), "paused": d.progress.paused,
            })).collect::<Vec<_>>(),
            "shields": {
                "host": host, "webPage": web_page, "on": self.shields_up(&host) && self.settings.b("block_ads"), "trust": self.trust_of(&host),
                "blocked": active.map(|t| t.stats.blocked.load(Ordering::Relaxed)).unwrap_or(0),
                "hosts": blocked_hosts,
                "total": self.shared.total_blocked.load(Ordering::Relaxed),
                "listSize": shields::list_size() + filters::rule_count(),
            },
            "engines": store::ENGINES.iter().map(|(id, name, _)| json!({"id": id, "name": name})).collect::<Vec<_>>(),
            "threats": web::threat_count(),
            "privateTab": active.map(|t| t.private).unwrap_or(false),
            "redirects": active.map(|t| t.redirects).unwrap_or(0),
            "traps": active.map(|t| t.traps).unwrap_or(0),
            "logins": active.map(|t| vault::count_for(&t.url)).unwrap_or(0),
            "redirectGuard": active.map(|t| self.shared.guard.guards(&guard::site(&t.url))).unwrap_or(false),
            "version": env!("CARGO_PKG_VERSION"),
            // The shared screens show Windows-only options only when this is set.
            "win": true,
            "vertical": self.vertical(), "focusMode": self.modes.focus, "windowName": self.modes.name, "casting": self.casting(),
            "gaming": self.gaming_on(), "gxPanel": self.side_panel_open(),
            "tabCap": self.tab_cap().map(|(cap, _)| cap), "tabFull": !self.room_for_tab(),
        })
    }

    fn push_state(&mut self) {
        let state = self.state_json().to_string();
        if state == self.last_state {
            return;
        }
        // For the new tab page and settings (fetched from /api/state).
        *self.assets.api.write().unwrap() = state.clone();
        let script = format!("window.__state && __state({state})");
        self.strip_script(&script);
        if self.drawer_open.is_some() {
            if let Some(d) = &self.drawer {
                let _ = d.evaluate_script(&script);
            }
        }
        self.last_state = state;
    }
}

fn main() {
    // 1 ms timer resolution so animations step every few milliseconds instead of every 15.
    unsafe {
        windows::Win32::Media::timeBeginPeriod(1);
    }
    if switch("--uninstall") {
        uninstall_self();
        return;
    }
    if !store::carry_over() {
        message_box("Your old browser is still open.\n\nClose it, then open Thoren Browser again, so your bookmarks and passwords can move over.");
        return;
    }
    // The browser runs with normal rights and cannot read Thoren's protected data folder, so
    // Thoren exports the dangerous-site list to this per-user folder.
    let feed = web::browser_feed_dir();
    thoren_core::paths::set_data_dir_override(Some(feed.clone()));
    let blocked: Vec<String> = std::fs::read_to_string(feed.join("blockedsites.txt")).unwrap_or_default().lines().filter_map(web::clean_host).collect();

    // Before the engine starts, so its processes are born inside the job the CPU limiter caps.
    limits::join_job();

    let mark = windows_host::WindowMark::new();
    // Started for a tab dragged out of another window.
    let torn = tearoff::receive();
    let private_window = switch("--private-window") || torn.as_ref().is_some_and(|t| t.private);
    let settings = Settings::load();
    let profile = store::browser_dir().join("Profile");
    if mark.first && settings.b("clear_on_exit") && profile.is_dir() && !thoren_core::paths::is_reparse_point(&profile) {
        let _ = std::fs::remove_dir_all(&profile); // in case clearing at exit did not finish
    }

    // Loads the ad-block lists, and in the first window keeps them and the phishing-site list
    // current (with or without the antivirus). The setting is read each time, so turning it off
    // stops the downloads.
    let first = mark.first;
    std::thread::spawn(move || loop {
        filters::load();
        let update = first && Settings::load().b("update_lists");
        if update {
            filters::refresh_if_stale();
            filters::load();
            thoren_core::blocklist::refresh_if_stale();
        }
        // Try again soon while there are no lists yet (no connection at the first start).
        let wait = if filters::rule_count() == 0 { 60 } else { 3600 };
        std::thread::sleep(std::time::Duration::from_secs(wait));
    });

    BLOCK_POPUPS.store(settings.b("block_popups"), Ordering::Relaxed);
    let event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let window = WindowBuilder::new()
        .with_title("Thoren Browser")
        .with_decorations(false)
        .with_inner_size(tao::dpi::LogicalSize::new(1320.0, 860.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(560.0, 420.0))
        .with_window_icon(Icon::from_resource(1, None).ok())
        .build(&event_loop)
        .expect("window");
    style_window(&window, settings.s("theme"));
    if let Some(t) = &torn {
        tearoff::move_to(&window, t.at, Some(t.size));
    }
    tearoff::listen(hwnd_of(&window), private_window, proxy.clone());

    let assets = Arc::new(Assets::new());
    *assets.theme.write().unwrap() = pages::theme_css(settings.s("theme"), settings.s("accent"), settings.b("animations"), settings.n("tab_width"));
    let args = shields::browser_args(&settings);
    let mut ctx = WebContext::new(Some(profile));
    let (br, bg, bb) = pages::theme_bg(settings.s("theme"));
    let top = STRIP_H + TOOLBAR_H + BOOKMARKS_H;
    let chrome = {
        let (a1, a2) = (assets.clone(), proxy.clone());
        let built = WebViewBuilder::new_with_web_context(&mut ctx)
            .with_url("https://thoren.chrome/")
            .with_bounds(rect(EDGE, EDGE, 1320.0 - 2.0 * EDGE, top))
            .with_custom_protocol("thoren".into(), move |_, req| pages::serve(&req, &a1))
            .with_ipc_handler(move |req: wry::http::Request<String>| {
                let _ = a2.send_event(gaming::keys::message(req.body()).map_or_else(|| Ev::Chrome(req.into_body()), Ev::Typed));
            })
            .with_initialization_script(gaming::keys::SCRIPT)
            .with_navigation_handler(|u| pages::is_internal(&u))
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_background_color((br, bg, bb, 255))
            .with_https_scheme(true)
            .with_additional_browser_args(args.clone())
            .with_browser_extensions_enabled(settings.b("extensions_on"))
            .with_browser_accelerator_keys(false)
            .with_hotkeys_zoom(false)
            .with_devtools(cfg!(debug_assertions))
            .build_as_child(&window);
        match built {
            Ok(v) => v,
            Err(e) => {
                message_box(&format!(
                    "Thoren Browser needs the Microsoft Edge WebView2 Runtime, which comes with Windows 11 and most Windows 10 PCs.\n\nGet it from Microsoft: https://go.microsoft.com/fwlink/p/?LinkId=2124703\n\n({e})"
                ));
                return;
            }
        }
    };

    windows_host::watch_focus(&chrome.controller(), proxy.clone());

    let shared = shields::Shared::new(settings.b("block_ads"), &settings.shields_off);
    shared.gpc.store(settings.b("send_gpc"), Ordering::Relaxed);
    shared.dnt.store(settings.b("send_dnt"), Ordering::Relaxed);
    shared.privacy.set(&settings);
    shared.set_guard(&settings);
    let nav = Arc::new(NavShared {
        https_only: AtomicBool::new(settings.b("https_only")),
        site_watch: AtomicBool::new(settings.b("site_watch")),
        block_camera: AtomicBool::new(settings.b("block_camera")),
        block_location: AtomicBool::new(settings.b("block_location")),
        block_notifications: AtomicBool::new(settings.b("block_notifications")),
        download_dir: RwLock::new(settings.s("download_dir").to_string()),
        claimed: Mutex::new(HashSet::new()),
        tabs: guard::Paths::default(),
        allowed: RwLock::new(HashSet::new()),
        http_ok: RwLock::new(HashSet::new()),
        upgrades: guard::Upgrades::default(),
        blocked,
    });
    let startup = settings.s("startup").to_string();
    let home = settings.home_url();
    let extensions_on = settings.b("extensions_on");
    history::forget_older(settings.s("history_keep"));
    let snap = snap::Snap::new(hwnd_of(&window), proxy.clone());
    let mut app = App {
        window,
        ctx,
        proxy,
        chrome,
        drawer: None,
        overlay: None,
        overlay_ready: false,
        overlay_pending: None,
        mode: Mode::None,
        tabs: Vec::new(),
        active: 0,
        next_id: 1,
        settings,
        shared,
        nav,
        assets,
        args,
        restart_needed: false,
        drawer_open: None,
        drawer_frac: 0.0,
        drawer_anim: None,
        downloads: Vec::new(),
        parting: Vec::new(),
        closed: Vec::new(),
        recent: Vec::new(),
        last_state: String::new(),
        last_session: String::new(),
        last_title: String::new(),
        started: Instant::now(),
        prewarmed: false,
        find_count: 0,
        mark,
        private_window,
        fullscreen: false,
        page_full: None,
        app_menu_open: false,
        awake: true,
        menu_at: (0.0, 0.0, 0.0),
        menu_dismissed: None,
        popup: "",
        safety_url: String::new(),
        safety_card: Value::Null,
        cast: Default::default(),
        gx: Default::default(),
        sugg: Default::default(),
        restoring: false,
        icons_asked: Default::default(),
        tearing: HashSet::new(),
        site_offer: None,
        pw_view: None,
        pw_user: None,
        snap,
        trusted_once: HashSet::new(),
        dragged_from: None,
        handing_off: false,
        popped: 0,
        card: None,
        widgets: Default::default(),
        ghost: None,
        groups: Vec::new(),
        next_group: 1,
        pw_offer: None,
        lock: Default::default(),
        translate_offer: None,
        translate_no: HashSet::new(),
        picking: None,
        search_at: Instant::now(),
        extensions_on,
        modes: Default::default(),
    };
    app.ensure_column();
    if app.settings.s("newtab_sites") == "recent" && !app.settings.b("clear_on_exit") {
        app.recent = store::load_recent();
    } else if app.mark.first {
        store::save_recent(&[]);
    }
    if app.mark.first {
        if app.settings.b("clear_on_exit") {
            history::clear(); // in case clearing at exit did not finish
        } else {
            history::trim();
        }
    }
    app.layout();

    let start: Vec<String> = std::env::args().skip(1).filter(|a| store::is_web_url(a) && !pages::is_internal(a)).collect();
    app.restoring = true;
    if let Some(t) = torn {
        app.open_tab_ex(&t.url, t.private, t.pinned, true);
        if !app.tabs.is_empty() {
            if t.muted {
                app.toggle_mute(app.active);
            }
            app.zoom_tab(0, t.zoom);
            tearoff::raise(hwnd_of(&app.window)); // in front of the window it came from
            tearoff::confirm(hwnd_of(&app.window));
        }
    } else if !start.is_empty() {
        for u in start {
            app.open_tab(&u, false);
        }
    } else if !app.mark.first {
        app.open_tab(NEWTAB, false);
    } else if startup == "continue" {
        let (tabs, active, saved) = store::load_session();
        if tabs.is_empty() {
            app.open_tab(NEWTAB, false);
        } else {
            let groups: Vec<u32> = saved.iter().map(|(name, colour, folded)| app.add_group(name, groups::color(colour), *folded)).collect();
            for (i, (u, pinned, group)) in tabs.iter().enumerate() {
                let before = app.next_id;
                app.open_tab_ex(u, false, *pinned, i == active.min(tabs.len() - 1));
                if let (Some(&g), Some(t)) = (group.checked_sub(1).and_then(|n| groups.get(n)), app.tab_index(before)) {
                    app.tabs[t].group = g;
                }
            }
            app.tidy_groups();
            app.select(app.active); // opens the group of the tab in front
        }
    } else if startup == "page" && home != NEWTAB {
        app.open_tab(&home, false);
    } else {
        app.open_tab(NEWTAB, false);
    }
    app.restoring = false;
    app.layout();
    // Development only: open a side panel at start, for screenshots.
    let mut debug_drawer = if cfg!(debug_assertions) { std::env::var("THOREN_DRAWER").ok() } else { None };

    let started = Instant::now();
    let mut last_frame = Instant::now();
    let mut last_pace = Instant::now();
    let mut next_tick = Instant::now() + Duration::from_millis(250);
    event_loop.run(move |event, _, control_flow| {
        match event {
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) => {
                if Instant::now() >= next_tick {
                    app.tick();
                    if debug_drawer.is_some() && (started.elapsed() > Duration::from_secs(4) || debug_drawer.as_deref() == Some("settings")) { let d = debug_drawer.take().unwrap();
                        if d == "settings" {
                            app.open_settings("");
                        } else if let Some(sec) = d.strip_prefix("settings:") {
                            app.open_settings(sec);
                        } else if d == "tabmenu" {
                            let id = app.tabs.first().map(|t| t.id).unwrap_or(0);
                            app.tab_menu(id, 80.0, 40.0);
                        } else if d == "bmmenu" {
                            let u = app.settings.bookmarks.first().map(|b| b.url.clone()).unwrap_or_default();
                            app.bookmark_menu(&u, 60.0, 100.0);
                        } else if let Some(page) = d.strip_prefix("appmenu") {
                            app.app_menu(page.trim_start_matches(':'));
                        } else if d == "find" {
                            app.open_find();
                        } else {
                            app.set_drawer(Some(d));
                        }
                    }
                    app.end_visits();
                    next_tick = Instant::now() + Duration::from_millis(250);
                }
            }
            Event::WindowEvent { event: WindowEvent::Focused(true), .. } => app.sync_from_disk(),
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => app.ask_close(),
            Event::WindowEvent { event: WindowEvent::CursorMoved { position, .. }, .. } => app.pointer_moved(position),
            Event::WindowEvent { event: WindowEvent::MouseInput { state, button, .. }, .. } => app.pointer_button(state, button),
            Event::WindowEvent { event: WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. }, .. } => {
                app.hide_suggestions();
                app.layout();
                app.push_state();
            }
            Event::UserEvent(ev) => app.on_event(ev),
            _ => {}
        }
        // Stepped on every loop turn: mouse and page events keep arriving while the panel slides,
        // and a timer that restarts on each of them would stall the animation.
        let mut wake = next_tick;
        let tucking = app.tuck();
        if app.drawer_anim.is_some() || app.gx.side_anim.is_some() || tucking {
            if last_frame.elapsed() >= Duration::from_millis(7) {
                app.step_anim();
                app.step_side();
                app.step_tuck();
                last_frame = Instant::now();
            }
            wake = wake.min(last_frame + Duration::from_millis(8));
        }
        if app.gx.downloads.running() {
            let every = app.pace_every();
            if last_pace.elapsed() >= every {
                app.pace();
                last_pace = Instant::now();
            }
            wake = wake.min(last_pace + every);
        }
        *control_flow = ControlFlow::WaitUntil(wake);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_finished_download_finds_its_own_entry() {
        let entry = |path: &str| Download { url: "https://x.test/f".into(), path: path.into(), state: "downloading", note: String::new(), progress: Progress::default() };
        // Newest first, both from the same address.
        let list = vec![entry("b (1).exe"), entry("b.exe")];
        assert_eq!(finished_entry(&list, "https://x.test/f", Some(Path::new("b.exe"))), Some(1));
        assert_eq!(finished_entry(&list, "https://x.test/f", Some(Path::new("b (1).exe"))), Some(0));
        assert_eq!(finished_entry(&list, "https://x.test/f", None), Some(1)); // the oldest one
        assert_eq!(finished_entry(&list, "https://other.test/", None), None);
    }
}
