//! Casting to the Google Cast TVs and speakers on the home network, built into Aeronix.
//!
//! Three sources: this tab (the page area of this window), the whole screen, or only the
//! computer's sound. A speaker always gets the sound only. Casting is live (see `live`), and while
//! the TV or speaker plays, this computer's speakers are muted.
//!
//! For a device that will not do it live there is the older way: it is told where to fetch the
//! stream, from a small server on this computer that answers only the home network, only at an
//! address with a one-time secret, and only while casting.
//!
//! Picture is recorded and sound packed up by a view of its own (an engine apart from the
//! browser's, so its capture switches reach no website); the sound itself is recorded by Windows.

mod device;
mod live;
mod mute;
mod sound;

use std::borrow::Cow;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tao::event_loop::EventLoopProxy;
use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
use windows::core::HSTRING;
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use wry::{WebContext, WebView, WebViewBuilder, WebViewBuilderExtWindows, WebViewExtWindows};

pub use device::Device;

use crate::{bring_to_front, pages, rect, round_corners, store, windows_host, App, Ev, CORNER};

const WIDTH: f64 = 318.0;
/// Most sound kept waiting for the engine: a quarter of a second, so it never falls far behind.
const PCM_MOST: usize = sound::RATE as usize * sound::FRAME / 4;

#[derive(Clone, Copy, PartialEq, Default)]
pub enum Source {
    #[default]
    Tab,
    Screen,
    Sound,
}

impl Source {
    fn id(self) -> &'static str {
        match self {
            Source::Tab => "tab",
            Source::Screen => "screen",
            Source::Sound => "sound",
        }
    }
}

/// News for the window from the threads that search, serve and talk to devices.
pub enum News {
    Found(Vec<Device>),
    /// Device id, then "playing" or why it ended ("" when asked to stop).
    Device(String, String),
    /// The first device asked for the picture: the recording starts again from its beginning.
    Restart,
}

/// One stream, sent to every device that asks for it.
#[derive(Default)]
struct Feed {
    head: Vec<u8>,
    /// Bytes of the picture stream not yet making up a whole box.
    rest: Vec<u8>,
    piece: Vec<u8>,
    listeners: Vec<SyncSender<Arc<Vec<u8>>>>,
}

impl Feed {
    fn send(&mut self, piece: Vec<u8>) {
        let piece = Arc::new(piece);
        // A device that falls behind misses pieces rather than holding up the others.
        self.listeners.retain(|l| !matches!(l.try_send(piece.clone()), Err(std::sync::mpsc::TrySendError::Disconnected(_))));
    }

    /// Takes recorded MP4 bytes and passes on whole fragments; what comes before the first one is
    /// kept for devices that join later.
    fn mp4(&mut self, bytes: &[u8]) {
        self.rest.extend_from_slice(bytes);
        loop {
            let Some(head) = self.rest.get(..8) else { return };
            let size = u32::from_be_bytes(head[..4].try_into().unwrap()) as usize;
            let kind: [u8; 4] = head[4..8].try_into().unwrap();
            if !(8..=16 * 1024 * 1024).contains(&size) {
                self.rest.clear();
                return;
            }
            if self.rest.len() < size {
                return;
            }
            let part: Vec<u8> = self.rest.drain(..size).collect();
            match &kind {
                b"ftyp" | b"moov" => self.head.extend(part),
                b"mdat" => {
                    self.piece.extend(part);
                    let whole = std::mem::take(&mut self.piece);
                    self.send(whole);
                }
                _ => self.piece.extend(part),
            }
        }
    }

    fn restart(&mut self) {
        self.head.clear();
        self.rest.clear();
        self.piece.clear();
    }
}

struct Shared {
    secret: String,
    picture: Mutex<Feed>,
    sound: Mutex<Feed>,
    stop: AtomicBool,
    busy: AtomicUsize,
    /// The devices being sent to live.
    live: Mutex<Vec<Arc<live::Mirror>>>,
}

struct Server {
    at: SocketAddr,
    shared: Arc<Shared>,
}

impl Server {
    fn address(&self, picture: bool) -> String {
        format!("http://{}/{}/{}", self.at, self.shared.secret, if picture { "live.mp4" } else { "live.wav" })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for feed in [&self.shared.picture, &self.shared.sound] {
            feed.lock().unwrap().listeners.clear();
        }
        for mirror in self.shared.live.lock().unwrap().drain(..) {
            mirror.stop();
        }
        // Wakes the thread that waits for visitors, so it can end.
        let _ = TcpStream::connect_timeout(&self.at, Duration::from_millis(300));
    }
}

struct Playing {
    id: String,
    stop: Arc<AtomicBool>,
    picture: bool,
    live: bool,
    /// It would not mirror live, so it plays the stream a few seconds behind.
    slow: bool,
}

#[derive(Default)]
pub struct Cast {
    card: Option<WebView>,
    shown: bool,
    height: f64,
    opened: Option<Instant>,
    source: Source,
    found: Vec<Device>,
    searching: bool,
    /// Why the last cast ended, shown under the device.
    note: Option<(String, String)>,
    playing: Vec<Playing>,
    server: Option<Server>,
    sound: Option<sound::Sound>,
    /// Sound waiting to be mixed into the picture.
    pcm: Arc<Mutex<Vec<u8>>>,
    engine: Option<(WebView, WebContext)>,
    /// The engine records a picture, not only the sound.
    engine_picture: bool,
    /// "Low delay" is unticked: cast the older way, steadier but seconds behind.
    steady: bool,
    /// This computer's speakers, while they are muted for casting.
    quiet: Option<mute::Quiet>,
    /// The window's own title, while it carries the name the capture looks for.
    title: Option<(String, String)>,
    /// The part of the window last given to the recording.
    crop: std::cell::RefCell<String>,
}

/// Only addresses of a home or office network.
fn local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || (cfg!(debug_assertions) && v4.is_loopback()),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| local(IpAddr::V4(v4))),
    }
}

/// For testing without a device: nothing outside the computer can connect.
fn testing() -> bool {
    cfg!(debug_assertions) && std::env::var_os("AERONIX_CAST_LOOPBACK").is_some()
}

/// This computer's address on the home network.
fn own_address() -> Option<IpAddr> {
    let probe = UdpSocket::bind("0.0.0.0:0").ok()?;
    // Chooses the route; nothing is sent.
    probe.connect("192.0.2.1:9").ok()?;
    probe.local_addr().ok().map(|a| a.ip()).filter(|ip| local(*ip))
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }.ok().ok()?;
    Some(bytes)
}

fn secret() -> Option<String> {
    Some(random::<16>()?.iter().map(|b| format!("{b:02x}")).collect())
}

fn serve(proxy: EventLoopProxy<Ev>) -> Option<Server> {
    let own = if testing() { IpAddr::V4(Ipv4Addr::LOCALHOST) } else { own_address()? };
    let listener = TcpListener::bind((own, 0)).ok()?;
    let at = listener.local_addr().ok()?;
    let shared = Arc::new(Shared { secret: secret()?, picture: Mutex::default(), sound: Mutex::default(), stop: AtomicBool::new(false), busy: AtomicUsize::new(0), live: Mutex::default() });
    let theirs = shared.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if theirs.stop.load(Ordering::Relaxed) {
                break;
            }
            let Ok(stream) = stream else { continue };
            if !stream.peer_addr().is_ok_and(|a| local(a.ip())) || theirs.busy.load(Ordering::Relaxed) >= 16 {
                continue;
            }
            theirs.busy.fetch_add(1, Ordering::Relaxed);
            let (shared, proxy) = (theirs.clone(), proxy.clone());
            std::thread::spawn(move || {
                let _ = visit(stream, &shared, at, &|| {
                    let _ = proxy.send_event(Ev::CastNews(News::Restart));
                });
                shared.busy.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    Some(Server { at, shared })
}

/// Answers one device: the stream, for as long as it keeps listening.
fn visit(stream: TcpStream, shared: &Shared, at: SocketAddr, first_viewer: &dyn Fn()) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(8)))?;
    let mut input = BufReader::new((&stream).take(8 * 1024));
    let mut first = String::new();
    input.read_line(&mut first)?;
    let mut host = String::new();
    for _ in 0..60 {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                host = value.trim().to_string();
            }
        }
    }
    let mut words = first.split_whitespace();
    let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    // The name the visitor used must be this address, so no website can be pointed at it.
    let asked = path.strip_prefix('/').and_then(|p| p.strip_prefix(shared.secret.as_str())).filter(|_| host == at.to_string() && matches!(method, "GET" | "HEAD"));
    let (feed, kind) = match asked {
        Some("/live.mp4") => (&shared.picture, "video/mp4"),
        Some("/live.wav") => (&shared.sound, "audio/wav"),
        _ => return (&stream).write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    };
    let mut out = &stream;
    write!(out, "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n")?;
    if method == "HEAD" {
        return Ok(());
    }
    let (hear, heard): (SyncSender<Arc<Vec<u8>>>, Receiver<Arc<Vec<u8>>>) = sync_channel(200);
    let (mut head, alone) = {
        let mut f = feed.lock().unwrap();
        let alone = kind == "video/mp4" && f.listeners.is_empty();
        if alone {
            // Whoever comes first gets the recording from its very start.
            f.restart();
        }
        f.listeners.push(hear);
        (if kind == "audio/wav" { sound::wav_header() } else { f.head.clone() }, alone)
    };
    if alone {
        first_viewer();
    }
    while let Ok(piece) = heard.recv_timeout(Duration::from_secs(10)) {
        // The picture's opening arrives with the first pieces when we joined before it was made.
        if head.is_empty() && kind == "video/mp4" {
            head = feed.lock().unwrap().head.clone();
        }
        if !head.is_empty() {
            out.write_all(&head)?;
            head = vec![0; 0];
            if kind == "video/mp4" {
                out.write_all(&piece)?;
                while let Ok(more) = heard.recv_timeout(Duration::from_secs(10)) {
                    out.write_all(&more)?;
                }
                break;
            }
        }
        out.write_all(&piece)?;
    }
    Ok(())
}

impl App {
    pub(crate) fn casting(&self) -> bool {
        !self.cast.playing.is_empty()
    }

    /// Opens the little cast window and looks for devices.
    pub(crate) fn open_cast(&mut self) {
        self.cast.shown = true;
        self.cast.opened = Some(Instant::now());
        self.cast.note = None;
        if self.cast.height < 1.0 {
            self.cast.height = 190.0;
        }
        if self.cast.card.is_none() {
            let (w, h) = self.size();
            let bg = self.bg();
            if let Ok(v) = self.ui_view("https://aeronix.cast/", rect(w, h, WIDTH, 190.0), Ev::Cast, bg) {
                windows_host::watch_focus(&v.controller(), self.proxy.clone());
                self.cast.card = Some(v);
            }
        }
        self.cast_search();
        self.layout();
        if let Some(v) = &self.cast.card {
            let _ = v.focus();
        }
    }

    /// The toolbar button: opens the cast window, or closes it.
    pub(crate) fn toggle_cast(&mut self) {
        if self.cast.shown {
            self.hide_cast();
        } else if self.button_opens("cast") {
            self.open_cast();
        }
    }

    /// Hides the cast window; what is being cast carries on.
    pub(crate) fn hide_cast(&mut self) {
        if std::mem::take(&mut self.cast.shown) {
            if let Some(v) = &self.cast.card {
                let _ = v.set_visible(false);
            }
        }
    }

    /// A click somewhere else closes the cast window.
    pub(crate) fn dismiss_cast(&mut self) {
        if self.cast.shown && self.cast.opened.is_none_or(|t| t.elapsed() > Duration::from_millis(500)) {
            self.menu_dismissed = Some(("cast", Instant::now()));
            self.hide_cast();
        }
    }

    fn cast_search(&mut self) {
        if self.cast.searching {
            return;
        }
        self.cast.searching = true;
        self.push_cast();
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            let mut found = match own_address() {
                Some(IpAddr::V4(own)) => device::find(own),
                _ => Vec::new(),
            };
            let _ = proxy.send_event(Ev::CastNews(News::Found(found.clone())));
            for d in &mut found {
                d.busy = device::busy_with(d.at).unwrap_or_default();
            }
            let _ = proxy.send_event(Ev::CastNews(News::Found(found)));
        });
    }

    fn push_cast(&self) {
        let Some(v) = &self.cast.card else { return };
        let devices: Vec<Value> = self
            .cast
            .found
            .iter()
            .map(|d| {
                let playing = self.cast.playing.iter().find(|p| p.id == d.id);
                let note = match (playing, &self.cast.note) {
                    (Some(p), _) if !p.live => "Connecting...".to_string(),
                    (Some(p), _) => format!(
                        "{}{}{}",
                        if p.picture { "Casting" } else { "Casting sound" },
                        if p.slow { ", a few seconds behind" } else { " live" },
                        if self.cast.quiet.is_some() { ". This PC is muted" } else { "" }
                    ),
                    (None, Some((id, why))) if *id == d.id => why.clone(),
                    _ if !d.busy.is_empty() => d.busy.clone(),
                    _ => "Available".to_string(),
                };
                json!({"id": d.id, "name": d.name, "video": d.video, "note": note, "on": playing.is_some()})
            })
            .collect();
        let o = json!({"fast": !self.cast.steady, "source": self.cast.source.id(), "devices": devices, "searching": self.cast.searching, "network": own_address().is_some()});
        let _ = v.evaluate_script(&format!("window.show && show({o})"));
    }

    pub(crate) fn on_cast(&mut self, msg: &str) {
        let Ok(v) = serde_json::from_str::<Value>(msg) else { return };
        let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        match text("cmd") {
            "ready" => self.push_cast(),
            "close" => self.hide_cast(),
            "search" => self.cast_search(),
            "height" => {
                self.cast.height = v.get("h").and_then(Value::as_f64).unwrap_or(190.0).clamp(120.0, 520.0);
                self.layout_cast();
            }
            "source" => {
                let source = match text("id") {
                    "screen" => Source::Screen,
                    "sound" => Source::Sound,
                    _ => Source::Tab,
                };
                if source != self.cast.source {
                    self.stop_cast();
                    self.cast.source = source;
                    self.push_cast();
                }
            }
            "start" => self.cast_to(text("id")),
            "fast" => {
                self.stop_cast();
                self.cast.steady = !self.cast.steady;
                self.push_cast();
            }
            "stop" => {
                if let Some(p) = self.cast.playing.iter().find(|p| p.id == text("id")) {
                    p.stop.store(true, Ordering::Relaxed);
                }
            }
            _ => {}
        }
    }

    fn cast_to(&mut self, id: &str) {
        let Some(device) = self.cast.found.iter().find(|d| d.id == id).cloned() else { return };
        if self.cast.playing.iter().any(|p| p.id == id) {
            return;
        }
        if self.cast.server.is_none() {
            self.cast.server = serve(self.proxy.clone());
        }
        let picture = self.cast.source != Source::Sound && device.video;
        let Some(url) = self.cast.server.as_ref().map(|s| s.address(picture)) else {
            crate::message_box("Casting needs a home network.\n\nConnect this computer to the same Wi-Fi or cable network as the TV, then try again.");
            return;
        };
        if self.cast.sound.is_none() {
            if let Some(server) = &self.cast.server {
                let (shared, pcm) = (server.shared.clone(), self.cast.pcm.clone());
                self.cast.sound = Some(sound::record(move |bytes| {
                    shared.sound.lock().unwrap().send(bytes.to_vec());
                    let mut waiting = pcm.lock().unwrap();
                    waiting.extend_from_slice(bytes);
                    if waiting.len() > PCM_MOST {
                        let extra = waiting.len() - PCM_MOST;
                        waiting.drain(..extra);
                    }
                }));
            }
        }
        if self.cast.engine.is_none() || (picture && !self.cast.engine_picture) {
            if let Some((view, _context)) = self.cast.engine.take() {
                let _ = view.set_visible(false);
            }
            self.start_engine(picture);
        }
        let (Some(offer), Some(shared)) = (live::Offer::new(picture), self.cast.server.as_ref().map(|s| s.shared.clone())) else { return };
        let steady = self.cast.steady;
        let stop = Arc::new(AtomicBool::new(false));
        self.cast.playing.push(Playing { id: device.id.clone(), stop: stop.clone(), picture, live: false, slow: false });
        self.cast.note = None;
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            let tell = |what: &str| {
                let _ = proxy.send_event(Ev::CastNews(News::Device(device.id.clone(), what.to_string())));
            };
            let join = |mirror| shared.live.lock().unwrap().push(mirror);
            let mirrored = if steady { None } else { device::mirror(device.at, &offer, &stop, &join, &tell) };
            let why = mirrored.unwrap_or_else(|| {
                if stop.load(Ordering::Relaxed) {
                    return "";
                }
                let slow = |what: &str| tell(if what == "playing" { "playing-slow" } else { what });
                device::play(device.at, &url, if picture { "video/mp4" } else { "audio/wav" }, &stop, &slow)
            });
            tell(why);
        });
        self.push_cast();
        self.push_state();
    }

    pub(crate) fn stop_cast(&mut self) {
        for p in self.cast.playing.drain(..) {
            p.stop.store(true, Ordering::Relaxed);
        }
        self.cast_idle();
    }

    /// Nothing is being cast: recording and serving end.
    fn cast_idle(&mut self) {
        if !self.cast.playing.is_empty() {
            return;
        }
        self.restore_title();
        self.cast.quiet = None;
        if let Some((view, _context)) = self.cast.engine.take() {
            let _ = view.set_visible(false);
        }
        self.cast.sound = None;
        self.cast.server = None;
        self.cast.pcm.lock().unwrap().clear();
        self.push_state();
    }

    pub(crate) fn cast_news(&mut self, news: News) {
        match news {
            News::Found(found) => {
                // The second report carries what each device is doing.
                self.cast.searching = false;
                self.cast.found = found;
                self.push_cast();
            }
            News::Device(id, what) => {
                if what == "playing" || what == "playing-slow" {
                    if let Some(p) = self.cast.playing.iter_mut().find(|p| p.id == id) {
                        p.live = true;
                        p.slow = what == "playing-slow";
                        // The sound is on the other device now, so not here too.
                        if self.cast.quiet.is_none() {
                            self.cast.quiet = mute::speakers_off();
                        }
                    }
                } else if self.cast.playing.iter().any(|p| p.id == id) {
                    self.cast.playing.retain(|p| p.id != id);
                    self.cast.note = (!what.is_empty()).then_some((id, what));
                    self.cast_idle();
                }
                self.push_cast();
            }
            News::Restart => {
                if let Some((v, _)) = &self.cast.engine {
                    let _ = v.evaluate_script("window.restart && restart()");
                }
            }
        }
    }

    // ------------------------------------------------------------------ the picture

    /// A view that records this window or the screen (or only packs up the sound), out of sight.
    fn start_engine(&mut self, picture: bool) {
        let Some(server) = &self.cast.server else { return };
        let tab = picture && self.cast.source == Source::Tab;
        // The capture chooses by name: part of "Entire screen" or "Screen 1", or a title only
        // this window carries for the moment.
        let wanted = if tab { format!("AeronixCast{}", &server.shared.secret[..12]) } else { "creen".to_string() };
        let args = format!(
            "--auto-select-desktop-capture-source={wanted} --autoplay-policy=no-user-gesture-required --disable-features=msWebOOUI,msPdfOOUI,CalculateNativeWinOcclusion --disable-background-timer-throttling --disable-renderer-backgrounding --no-pings --disable-domain-reliability"
        );
        let mut context = WebContext::new(Some(store::browser_dir().join(if !picture { "CastSound" } else if tab { "CastTab" } else { "CastScreen" })));
        let (assets, shared, pcm, proxy) = (self.assets.clone(), server.shared.clone(), self.cast.pcm.clone(), self.proxy.clone());
        // Which recording the pieces belong to.
        let take = Mutex::new(0u64);
        let handler = move |req: wry::http::Request<Vec<u8>>| {
            let path = req.uri().path().to_string();
            let reply = |body: Vec<u8>| wry::http::Response::builder().header("Content-Type", "application/octet-stream").header("Cache-Control", "no-store").body(Cow::<'static, [u8]>::Owned(body)).unwrap();
            match path.as_str() {
                "/media" => {
                    let n: u64 = req.uri().query().and_then(|q| q.strip_prefix("take=")).and_then(|t| t.parse().ok()).unwrap_or(0);
                    let mut feed = shared.picture.lock().unwrap();
                    let mut take = take.lock().unwrap();
                    // A new recording begins with its own opening.
                    if n > *take {
                        *take = n;
                        feed.restart();
                    }
                    if n == *take {
                        feed.mp4(req.body());
                    }
                    reply(Vec::new())
                }
                "/pcm" => reply(std::mem::take(&mut *pcm.lock().unwrap())),
                // One frame for the devices that mirror live; the answer asks for a whole picture
                // when one of them needs it.
                "/live" => {
                    let query = req.uri().query().unwrap_or("");
                    let (video, key) = (query.contains("v=1"), query.contains("k=1"));
                    let mut mirrors = shared.live.lock().unwrap();
                    mirrors.retain(|m| !m.stopped());
                    let mut whole = false;
                    for m in mirrors.iter() {
                        m.frame(video, key, req.body());
                        whole |= video && m.wants_picture();
                    }
                    reply(if whole { b"k".to_vec() } else { Vec::new() })
                }
                _ => pages::serve(&req, &assets),
            }
        };
        let built = WebViewBuilder::new_with_web_context(&mut context)
            .with_url("https://aeronix.castcam/")
            .with_bounds(rect(-700.0, 0.0, 640.0, 360.0))
            .with_custom_protocol("aeronix".into(), move |_, req| handler(req))
            .with_ipc_handler(move |req: wry::http::Request<String>| {
                let _ = proxy.send_event(Ev::CastEngine(req.into_body()));
            })
            .with_navigation_handler(|u| pages::is_internal(&u))
            .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
            .with_https_scheme(true)
            .with_additional_browser_args(args)
            .with_browser_accelerator_keys(false)
            .with_devtools(cfg!(debug_assertions))
            .with_focused(false)
            .build_as_child(&self.window);
        if let Ok(view) = built {
            if tab {
                self.cast.title = Some((self.window.title(), wanted));
            }
            self.cast.engine = Some((view, context));
            self.cast.engine_picture = picture;
        }
    }

    fn restore_title(&mut self) {
        if let Some((title, _)) = self.cast.title.take() {
            self.window.set_title(&title);
        }
    }

    /// Where the page is within the window, as parts of its width and height.
    fn page_part(&self) -> String {
        let (w, h) = self.size();
        let r = self.page_rect(self.active);
        let scale = self.window.scale_factor();
        let p = r.position.to_logical::<f64>(scale);
        let s = r.size.to_logical::<f64>(scale);
        json!({"x": p.x / w, "y": p.y / h, "w": s.width / w, "h": s.height / h}).to_string()
    }

    pub(crate) fn on_cast_engine(&mut self, msg: &str) {
        let Ok(v) = serde_json::from_str::<Value>(msg) else { return };
        match v.get("cmd").and_then(Value::as_str).unwrap_or("") {
            "ready" => {
                if let Some((_, wanted)) = &self.cast.title {
                    self.window.set_title(wanted);
                }
                let part = if self.cast.source == Source::Tab { self.page_part() } else { "null".into() };
                *self.cast.crop.borrow_mut() = part.clone();
                let source = if self.cast.engine_picture { self.cast.source.id() } else { "sound" };
                let Some((view, _)) = &self.cast.engine else { return };
                // Capturing may only start from a click; this counts as the one just made.
                let run = json!({"expression": format!("go({}, {part})", json!(source)), "userGesture": true}).to_string();
                unsafe {
                    let done = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
                    let _ = view.webview().CallDevToolsProtocolMethod(&HSTRING::from("Runtime.evaluate"), &HSTRING::from(run), &done);
                }
            }
            "captured" => self.restore_title(),
            "failed" => {
                if let Some(id) = self.cast.playing.iter().find(|p| p.picture).map(|p| p.id.clone()) {
                    self.cast.note = Some((id, "The picture could not be captured".into()));
                }
                for p in self.cast.playing.iter().filter(|p| p.picture) {
                    p.stop.store(true, Ordering::Relaxed);
                }
                self.cast.playing.retain(|p| !p.picture);
                self.cast_idle();
                self.push_cast();
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------ on the screen

    /// The cast window sits under the toolbar on the right. The recording follows the page.
    pub(crate) fn layout_cast(&self) {
        if let Some(v) = &self.cast.card {
            let (w, h) = self.size();
            let (e, top) = (self.edge(), self.page_top());
            let drawer = if self.drawer_shown() { self.drawer_w() } else { 0.0 };
            let tall = self.cast.height.min(h - top - 2.0 * e - 12.0).max(100.0);
            let shown = self.cast.shown && !self.fullscreen;
            let _ = v.set_visible(shown);
            if shown {
                let _ = v.set_bounds(rect((w - e - drawer - WIDTH - 10.0).max(0.0), e + top + 4.0, WIDTH, tall));
                round_corners(v, WIDTH, tall, CORNER, self.window.scale_factor());
                bring_to_front(v);
            }
        }
        if self.cast.engine.is_some() && self.cast.source == Source::Tab {
            let part = self.page_part();
            if part != *self.cast.crop.borrow() {
                if let Some((v, _)) = &self.cast.engine {
                    let _ = v.evaluate_script(&format!("window.crop && crop({part})"));
                }
                *self.cast.crop.borrow_mut() = part;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boxed(kind: &str, size: usize) -> Vec<u8> {
        let mut b = (size as u32).to_be_bytes().to_vec();
        b.extend_from_slice(kind.as_bytes());
        b.resize(size, 7);
        b
    }

    #[test]
    fn the_recording_is_cut_into_whole_pieces() {
        let mut feed = Feed::default();
        let (hear, heard) = sync_channel(10);
        feed.listeners.push(hear);
        let all: Vec<u8> = [boxed("ftyp", 16), boxed("moov", 40), boxed("moof", 24), boxed("mdat", 100), boxed("moof", 24), boxed("mdat", 9)].concat();
        for part in all.chunks(11) {
            feed.mp4(part);
        }
        assert_eq!(feed.head.len(), 56);
        assert_eq!(heard.try_iter().map(|p| p.len()).collect::<Vec<_>>(), [124, 33]);
    }

    #[test]
    fn only_the_secret_address_is_answered() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let shared = Shared { secret: secret().unwrap(), picture: Mutex::default(), sound: Mutex::default(), stop: AtomicBool::new(false), busy: AtomicUsize::new(0), live: Mutex::default() };
        let ask = |path: String, host: String| {
            let client = std::thread::spawn(move || {
                let mut s = TcpStream::connect(at).unwrap();
                write!(s, "HEAD {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
                let mut reply = String::new();
                let _ = s.read_to_string(&mut reply);
                reply
            });
            visit(listener.accept().unwrap().0, &shared, at, &|| ()).unwrap();
            client.join().unwrap()
        };
        let secret = shared.secret.clone();
        assert!(ask(format!("/{secret}/live.wav"), at.to_string()).starts_with("HTTP/1.1 200"));
        for (path, host) in [("/live.wav".to_string(), at.to_string()), (format!("/{secret}/other"), at.to_string()), (format!("/{secret}/live.wav"), "evil.example".to_string())] {
            assert!(ask(path.clone(), host).starts_with("HTTP/1.1 404"), "{path}");
        }
    }

    #[test]
    fn only_home_networks_count() {
        for yes in ["192.168.1.5", "10.0.0.2", "172.20.1.1", "169.254.3.4"] {
            assert!(local(yes.parse().unwrap()), "{yes}");
        }
        for no in ["8.8.8.8", "203.0.113.9", "172.32.0.1", "0.0.0.0"] {
            assert!(!local(no.parse().unwrap()), "{no}");
        }
        assert_eq!(secret().unwrap().len(), 32);
        assert_eq!(sound::wav_header().len(), 44);
    }
}
