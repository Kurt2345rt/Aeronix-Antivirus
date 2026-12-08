//! A tab dragged out of the tab strip (or "Move to new window") gets a window of its own.
//!
//! A new window is a second copy of the program, so the page is loaded again there. The address is
//! handed over through a pipe, not on the command line where other programs could read it, and the
//! tab is closed here only once the new window says it has it.
//!
//! Let go on another browser window's top bar, the tab moves into that window instead: it is sent
//! as a window message, and the other window takes it only if the point really is on its bar. While
//! the tab is still held over that bar, the window is told, so it can open a space for it.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use serde_json::{json, Value};
use tao::dpi::{LogicalSize, PhysicalPosition, PhysicalSize};
use tao::event_loop::EventLoopProxy;
use tao::window::Window;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromPoint, ScreenToClient, MONITORINFO, MONITOR_DEFAULTTONEAREST};
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, GetAncestor, GetClientRect, GetCursorPos, GetPropW, SendMessageTimeoutW, SetForegroundWindow, SetPropW, SetWindowPos, WindowFromPoint, GA_ROOT, HWND_NOTOPMOST, HWND_TOPMOST, SMTO_ABORTIFHUNG, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, WM_COPYDATA};

use crate::{hwnd_of, message_box, store, App, Ev, NEWTAB};

/// Marks our windows, and the messages that carry a tab from one to another.
const PROP: PCWSTR = w!("AeronixBrowserWindow");
const CARRIES_A_TAB: usize = 0x4158_5442;
const HOLDS_A_TAB_HERE: usize = 0x4158_5448;
const TOOK_IT_AWAY: usize = 0x4158_544C;
/// A space is open in our tab strip for a tab held over it.
static HOVERED: AtomicBool = AtomicBool::new(false);
/// How far down this window's top bar reaches, in pixels, and whether it is a private window.
static TOP: AtomicI32 = AtomicI32::new(0);
static PRIVATE: AtomicBool = AtomicBool::new(false);

/// Where the pointer ends up on the new window: over its first tab.
const GRAB: (f64, f64) = (130.0, 22.0);

/// The tab a new window is started for.
pub struct Torn {
    pub url: String,
    pub private: bool,
    pub pinned: bool,
    pub muted: bool,
    pub zoom: f64,
    /// Where it was let go, on the screen.
    pub at: (i32, i32),
    /// How big the window it came from is.
    pub size: (f64, f64),
    /// It was the last tab of the window that saves the session, so the receiver takes that on.
    pub saver: bool,
}

impl Torn {
    fn to_line(&self) -> String {
        json!({"url": self.url, "private": self.private, "pinned": self.pinned, "muted": self.muted, "zoom": self.zoom,
               "x": self.at.0, "y": self.at.1, "w": self.size.0, "h": self.size.1, "saver": self.saver})
        .to_string()
    }

    fn from_line(line: &str) -> Option<Torn> {
        let v: Value = serde_json::from_str(line.trim()).ok()?;
        let url = v.get("url")?.as_str()?.to_string();
        let flag = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
        let num = |k: &str, or: f64| v.get(k).and_then(Value::as_f64).unwrap_or(or);
        store::is_web_url(&url).then(|| Torn {
            url,
            private: flag("private"),
            pinned: flag("pinned"),
            muted: flag("muted"),
            zoom: num("zoom", 1.0).clamp(0.25, 5.0),
            at: (num("x", 0.0) as i32, num("y", 0.0) as i32),
            size: (num("w", 1320.0).clamp(560.0, 8000.0), num("h", 860.0).clamp(420.0, 8000.0)),
            saver: flag("saver"),
        })
    }
}

/// In the new window: the tab it was started for, if that is why it was started.
pub fn receive() -> Option<Torn> {
    if !crate::switch("--tear") {
        return None;
    }
    let mut line = String::new();
    std::io::stdin().lock().take(64 * 1024).read_line(&mut line).ok()?;
    Torn::from_line(&line)
}

/// In the new window: tells the old one the tab has arrived, and which window has it.
pub fn confirm(window: HWND) {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "ready {}", window.0 as usize);
    let _ = out.flush();
}

/// The window in a "ready" line.
fn arrived_in(line: &str) -> Option<usize> {
    line.trim().strip_prefix("ready ")?.parse().ok().filter(|&w| w != 0)
}

/// Puts a window in front of the others, with the keyboard if Windows allows that.
pub fn raise(window: HWND) {
    unsafe {
        // "Always on top" for an instant moves it above the rest even when it may not take the keyboard.
        for place in [HWND_TOPMOST, HWND_NOTOPMOST] {
            let _ = SetWindowPos(window, Some(place), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        }
        let _ = SetForegroundWindow(window);
    }
}

/// Lets other browser windows find this one and hand it a tab.
pub fn listen(window: HWND, private: bool, proxy: EventLoopProxy<Ev>) {
    PRIVATE.store(private, Ordering::Relaxed);
    unsafe {
        let _ = SetPropW(window, PROP, Some(HANDLE(std::ptr::without_provenance_mut(1))));
        let data = Box::into_raw(Box::new(proxy)) as usize; // lives as long as the window
        let _ = SetWindowSubclass(window, Some(incoming), 1, data);
    }
}

/// How far down the tab strip and toolbar reach; 0 while they are hidden.
pub fn set_top(pixels: i32) {
    TOP.store(pixels, Ordering::Relaxed);
}

/// How far along our top bar a point on the screen is, if a tab may be dropped there.
fn along_bar(window: HWND, at: (i32, i32), private: bool) -> Option<i32> {
    let mut at = POINT { x: at.0, y: at.1 };
    let mut area = RECT::default();
    unsafe {
        if !ScreenToClient(window, &mut at).as_bool() || GetClientRect(window, &mut area).is_err() {
            return None;
        }
    }
    let on_bar = at.x >= 0 && at.x < area.right && at.y >= 0 && at.y < TOP.load(Ordering::Relaxed);
    // A private window takes private tabs only.
    (on_bar && (private || !PRIVATE.load(Ordering::Relaxed))).then_some(at.x)
}

/// Answers 1 to a tab let go on our top bar, which tells the sender to close its own, and to one
/// held over it that we would take.
unsafe extern "system" fn incoming(window: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM, _id: usize, data: usize) -> LRESULT {
    unsafe {
        if msg != WM_COPYDATA {
            return DefSubclassProc(window, msg, wparam, lparam);
        }
        let sent = &*(lparam.0 as *const COPYDATASTRUCT);
        if sent.cbData > 64 * 1024 || sent.lpData.is_null() {
            return LRESULT(0);
        }
        let line = String::from_utf8_lossy(std::slice::from_raw_parts(sent.lpData as *const u8, sent.cbData as usize)).into_owned();
        let proxy = &*(data as *const EventLoopProxy<Ev>);
        let close_space = || {
            if HOVERED.swap(false, Ordering::Relaxed) {
                let _ = proxy.send_event(Ev::Hover(None));
            }
        };
        match sent.dwData {
            CARRIES_A_TAB => {
                let Some(torn) = Torn::from_line(&line) else { return LRESULT(0) };
                let Some(x) = along_bar(window, torn.at, torn.private) else { return LRESULT(0) };
                HOVERED.store(false, Ordering::Relaxed);
                LRESULT(proxy.send_event(Ev::Dropped(line, x)).is_ok() as isize)
            }
            HOLDS_A_TAB_HERE => {
                let v: Value = serde_json::from_str(&line).unwrap_or_default();
                let n = |k: &str| v.get(k).and_then(Value::as_i64).unwrap_or(-1) as i32;
                let private = v.get("private").and_then(Value::as_bool).unwrap_or(false);
                let Some(x) = along_bar(window, (n("x"), n("y")), private) else {
                    close_space();
                    return LRESULT(0);
                };
                let title: String = v.get("title").and_then(Value::as_str).unwrap_or("").chars().take(80).collect();
                HOVERED.store(true, Ordering::Relaxed);
                LRESULT(proxy.send_event(Ev::Hover(Some((x, title)))).is_ok() as isize)
            }
            TOOK_IT_AWAY => {
                close_space();
                LRESULT(1)
            }
            _ => LRESULT(0),
        }
    }
}

/// Another browser window whose surface is under a point.
pub fn window_under(at: (i32, i32), own: HWND) -> Option<HWND> {
    unsafe {
        let top = GetAncestor(WindowFromPoint(POINT { x: at.0, y: at.1 }), GA_ROOT);
        (!top.is_invalid() && top != own && !GetPropW(top, PROP).is_invalid()).then_some(top)
    }
}

/// A message to another window. True if it answered yes.
fn tell(to: HWND, own: HWND, kind: usize, line: &str, wait_ms: u32) -> bool {
    let data = COPYDATASTRUCT { dwData: kind, cbData: line.len() as u32, lpData: line.as_ptr() as *mut _ };
    let mut answer = 0usize;
    unsafe {
        let sent = SendMessageTimeoutW(to, WM_COPYDATA, WPARAM(own.0 as usize), LPARAM(&data as *const _ as isize), SMTO_ABORTIFHUNG, wait_ms, Some(&mut answer));
        sent.0 != 0 && answer == 1
    }
}

/// Offers a tab to another window. True if it took it.
fn hand_over(to: HWND, own: HWND, line: &str) -> bool {
    tell(to, own, CARRIES_A_TAB, line, 2000)
}

/// A tab is held over another window. True if it is on that window's tab bar and would be taken.
/// Only the name is sent: the address goes when the tab is let go.
pub fn hover(to: HWND, own: HWND, at: (i32, i32), private: bool, title: &str) -> bool {
    tell(to, own, HOLDS_A_TAB_HERE, &json!({"x": at.0, "y": at.1, "private": private, "title": title}).to_string(), 200)
}

/// The held tab has moved on from that window.
pub fn hover_end(to: HWND, own: HWND) {
    tell(to, own, TOOK_IT_AWAY, "{}", 200);
}

/// Puts a window where a tab was let go, all of it on that screen.
pub fn move_to(window: &Window, at: (i32, i32), size: Option<(f64, f64)>) {
    // Onto that screen first, so the size follows its scaling.
    window.set_outer_position(PhysicalPosition::new(at.0, at.1));
    if let Some((w, h)) = size {
        window.set_inner_size(LogicalSize::new(w, h));
    }
    let Some(work) = work_area(at) else { return };
    let scale = window.scale_factor();
    let now = window.outer_size();
    let grab = ((GRAB.0 * scale) as i32, (GRAB.1 * scale) as i32);
    let (x, y, w, h) = place(at, (now.width as i32, now.height as i32), grab, work);
    if (w, h) != (now.width as i32, now.height as i32) {
        window.set_inner_size(PhysicalSize::new(w, h));
    }
    window.set_outer_position(PhysicalPosition::new(x, y));
}

/// Position and size of a window of `size` dropped at `at`, kept inside `work` (left, top, right,
/// bottom).
fn place(at: (i32, i32), size: (i32, i32), grab: (i32, i32), work: (i32, i32, i32, i32)) -> (i32, i32, i32, i32) {
    let (left, top, right, bottom) = work;
    let (w, h) = (size.0.min(right - left), size.1.min(bottom - top));
    ((at.0 - grab.0).clamp(left, right - w), (at.1 - grab.1).clamp(top, bottom - h), w, h)
}

/// The part of the screen under a point that the taskbar leaves free.
fn work_area(at: (i32, i32)) -> Option<(i32, i32, i32, i32)> {
    unsafe {
        let monitor = MonitorFromPoint(POINT { x: at.0, y: at.1 }, MONITOR_DEFAULTTONEAREST);
        let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        let r = GetMonitorInfoW(monitor, &mut info).as_bool().then_some(info.rcWork)?;
        (r.right > r.left && r.bottom > r.top).then_some((r.left, r.top, r.right, r.bottom))
    }
}

pub fn pointer() -> (i32, i32) {
    let mut p = POINT::default();
    unsafe {
        let _ = GetCursorPos(&mut p);
    }
    (p.x, p.y)
}

impl App {
    /// A tab let go away from the strip: into the window under the pointer, or into a new one.
    pub(crate) fn tear_off(&mut self, id: u32) {
        let at = pointer();
        if !self.ask_add_site(id, at) {
            self.dragged_from = None;
            self.tear_off_at(id, at);
        }
    }

    /// Whether a tab may be dropped on "Add site": a web page that is not private.
    fn can_be_a_site(&self, id: u32) -> bool {
        self.tab_index(id).is_some_and(|i| store::is_web_url(&self.tabs[i].url) && !self.tabs[i].private)
    }

    fn is_new_tab(&self, id: u32) -> bool {
        self.tab_index(id).is_some_and(|i| self.tabs[i].url.starts_with(NEWTAB) && !self.tabs[i].private)
    }

    /// Pressing a tab to drag it selects it, which hides the new tab page it was meant for. Pulled
    /// out of the strip, that page (`was`) comes back with "Add site" lit up.
    pub(crate) fn offer_add_site(&mut self, id: u32, was: u32) {
        if !self.can_be_a_site(id) || self.tearing.contains(&id) {
            return;
        }
        if self.active == id && was != id && self.is_new_tab(was) {
            self.dragged_from = Some(id);
            self.select(was);
        }
        if self.is_new_tab(self.active) {
            self.tab_script(self.active, "window.dragSite && dragSite(true)");
        }
    }

    /// Back into the strip, or let go with nothing done: the dragged tab is shown again.
    pub(crate) fn end_add_site(&mut self, id: u32) {
        if self.is_new_tab(self.active) {
            self.tab_script(self.active, "window.dragSite && dragSite(false)");
        }
        if self.dragged_from.take() == Some(id) {
            self.select(id);
        }
    }

    /// Let go over a new tab page: the page says whether that was on its sites.
    pub(crate) fn ask_add_site(&mut self, id: u32, at: (i32, i32)) -> bool {
        if id == self.active || !self.can_be_a_site(id) || !self.is_new_tab(self.active) {
            return false;
        }
        let (Ok(origin), Some(page)) = (self.window.inner_position(), self.active_tab()) else { return false };
        let scale = self.window.scale_factor();
        let (left, top, width, height) = self.content_area();
        let (x, y) = ((at.0 - origin.x) as f64 / scale - left, (at.1 - origin.y) as f64 / scale - top);
        if x < 0.0 || y < 0.0 || x > width || y > height {
            return false;
        }
        let zoom = page.zoom.max(0.1);
        let proxy = self.proxy.clone();
        let ask = format!("!!(window.dropSite && dropSite({}, {}))", x / zoom, y / zoom);
        page.view.evaluate_script_with_callback(&ask, move |answer| {
            let _ = proxy.send_event(Ev::SiteDrop(id, at, answer == "true"));
        }).is_ok()
    }

    pub(crate) fn site_dropped(&mut self, id: u32, at: (i32, i32), taken: bool) {
        self.dragged_from = None;
        if !taken {
            self.tear_off_at(id, at);
            return;
        }
        self.ghost = None;
        self.put_tab_back(id);
        // The page saves it, after asking if it has that site already.
        if let Some(i) = self.tab_index(id) {
            let give = format!("window.takeSite && takeSite({}, {})", json!(self.tabs[i].url), json!(self.tabs[i].title));
            self.tab_script(self.active, &give);
        }
    }

    pub(crate) fn tear_off_at(&mut self, id: u32, at: (i32, i32)) {
        let Some(i) = self.tab_index(id) else { return };
        if self.tearing.contains(&id) {
            return;
        }
        let size = if self.window.is_maximized() || self.fullscreen {
            (1320.0, 860.0)
        } else {
            let s = self.window.inner_size().to_logical::<f64>(self.window.scale_factor());
            (s.width, s.height)
        };
        let last = self.tabs.len() == 1;
        let t = &self.tabs[i];
        let web = store::is_web_url(&t.url);
        let mut torn = Torn { url: t.url.clone(), private: t.private, pinned: t.pinned, muted: t.muted, zoom: t.zoom, at, size, saver: last && self.mark.first };
        let own = hwnd_of(&self.window);
        // The floating card stops where it was let go.
        let card = self.ghost.take().filter(|(t, _)| *t == id);
        if let Some((_, g)) = &card {
            g.hold();
        }
        if let Some(other) = window_under(torn.at, own).filter(|_| web) {
            if hand_over(other, own, &torn.to_line()) {
                raise(other);
                self.handed_over(id, torn.private, other.0 as usize);
                return;
            }
        }
        // The only tab: the window itself goes where the tab was let go.
        if last {
            if !self.fullscreen {
                self.window.set_maximized(false);
                move_to(&self.window, torn.at, None);
            }
            self.put_tab_back(id);
            return;
        }
        if !web {
            self.put_tab_back(id);
            return;
        }
        if self.restart_needed {
            self.put_tab_back(id);
            message_box("Some settings need a restart first. Choose Restart now in Settings, then move the tab.");
            return;
        }
        torn.saver = false;
        let child = std::env::current_exe().and_then(|exe| Command::new(exe).arg("--tear").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn());
        let pipes = child.ok().and_then(|mut c| {
            // This window is in front, so it is the one that may let the new one come forward.
            unsafe {
                let _ = AllowSetForegroundWindow(c.id());
            }
            c.stdin.take().zip(c.stdout.take())
        });
        let Some((mut to, from)) = pipes else {
            self.put_tab_back(id);
            return;
        };
        if writeln!(to, "{}", torn.to_line()).is_err() {
            self.put_tab_back(id);
            return;
        }
        drop(to);
        self.tearing.insert(id);
        self.ghost = card; // stays until the new window is there
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            let read = BufReader::new(from).read_line(&mut line);
            let _ = proxy.send_event(Ev::Torn(id, arrived_in(&line).filter(|_| read.is_ok())));
        });
    }

    /// Another window took the tab.
    fn handed_over(&mut self, id: u32, private: bool, other: usize) {
        if self.tabs.len() == 1 {
            self.mark.first = false; // the other window saves the session from now on
        }
        if !private {
            self.torn_off(id, Some(other));
            return;
        }
        // Closed a moment later, so the other window joins the private session before ours leaves it.
        self.tearing.insert(id);
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            let _ = proxy.send_event(Ev::Torn(id, Some(other)));
        });
    }

    /// A tab from another window was let go on our top bar, `x` pixels from the left. The tab strip
    /// is asked where that is.
    pub(crate) fn tab_dropped(&mut self, line: String, x: i32) {
        let x = x as f64 / self.window.scale_factor() - self.edge();
        let proxy = self.proxy.clone();
        let _ = self.chrome.evaluate_script_with_callback(&format!("window.__dropSpot ? __dropSpot({x}) : [0, 0]"), move |answer| {
            let at: Vec<u32> = serde_json::from_str(&answer).unwrap_or_default();
            let _ = proxy.send_event(Ev::Adopt(line.clone(), at.first().copied().unwrap_or(0), at.get(1).copied().unwrap_or(0)));
        });
    }

    /// A tab from another window is held over our top bar (or no longer is): the strip shows where
    /// it would land.
    pub(crate) fn tab_hover(&mut self, over: Option<(i32, String)>) {
        let js = match over {
            Some((x, title)) => format!("window.__dragOver && __dragOver({}, {})", x as f64 / self.window.scale_factor() - self.edge(), json!(title)),
            None => "window.__dragOver && __dragOver(null)".into(),
        };
        let _ = self.chrome.evaluate_script(&js);
    }

    /// The tab stays in this window after all: it drops back into the strip.
    fn put_tab_back(&self, id: u32) {
        self.strip_script(&format!("window.__tabBack && __tabBack({id})"));
    }

    /// Opens a tab that came from another window.
    pub(crate) fn adopt(&mut self, line: &str, before: u32, group: u32) {
        let Some(torn) = Torn::from_line(line) else { return };
        if torn.saver {
            self.mark.first = true;
        }
        self.hide_overlay(false);
        let id = self.next_id;
        let restoring = std::mem::replace(&mut self.restoring, true); // moving a tab is never refused
        self.open_tab_ex(&torn.url, torn.private, torn.pinned, true);
        self.restoring = restoring;
        let Some(i) = self.tab_index(id) else { return };
        if torn.muted {
            self.toggle_mute(id);
        }
        self.zoom_tab(i, torn.zoom);
        self.drop_tab(id, before, group);
    }

    /// Another window (`to`) has the tab, or the new one could not open and the tab stays here.
    pub(crate) fn torn_off(&mut self, id: u32, to: Option<usize>) {
        self.tearing.remove(&id);
        if self.ghost.as_ref().is_some_and(|(t, _)| *t == id) {
            self.ghost = None;
        }
        let Some(window) = to else {
            self.put_tab_back(id);
            return;
        };
        raise(HWND(window as *mut _));
        let closed = self.closed.clone(); // moved, not closed: nothing to reopen
        // Closing a tab hands the keyboard to its neighbour, which would pull this window back over
        // the one the tab went to.
        self.handing_off = true;
        self.close_tab(id);
        self.handing_off = false;
        self.closed = closed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tab_survives_the_trip_to_its_new_window() {
        let torn = Torn { url: "https://example.com/a?b=\"c\"".into(), private: true, pinned: true, muted: false, zoom: 1.5, at: (-900, 40), size: (1000.0, 700.0), saver: true };
        let line = torn.to_line();
        assert!(!line.contains('\n'));
        let got = Torn::from_line(&line).unwrap();
        assert_eq!((got.url, got.private, got.pinned, got.muted), (torn.url, true, true, false));
        assert_eq!((got.zoom, got.at, got.size, got.saver), (1.5, (-900, 40), (1000.0, 700.0), true));
        // Only web addresses are opened, whatever arrives.
        assert!(Torn::from_line(r#"{"url":"file:///C:/Windows/win.ini"}"#).is_none());
        assert!(Torn::from_line("").is_none());
    }

    #[test]
    fn only_a_ready_line_with_a_window_counts() {
        assert_eq!(arrived_in("ready 6620\r\n"), Some(6620));
        assert_eq!(arrived_in("ready 0"), None);
        assert_eq!(arrived_in("ready"), None);
        assert_eq!(arrived_in(""), None);
    }

    #[test]
    fn the_new_window_stays_on_the_screen() {
        let screen = (0, 0, 1920, 1040);
        // Under the pointer.
        assert_eq!(place((600, 300), (1000, 700), (130, 22), screen), (470, 278, 1000, 700));
        // Let go near a corner: pushed back inside.
        assert_eq!(place((1900, 1030), (1000, 700), (130, 22), screen), (920, 340, 1000, 700));
        assert_eq!(place((5, 2), (1000, 700), (130, 22), screen), (0, 0, 1000, 700));
        // A screen to the left, smaller than the window.
        assert_eq!(place((-500, 100), (1600, 1200), (130, 22), (-1280, 0, 0, 680)), (-1280, 0, 1280, 680));
    }
}
