//! A tab dragged out of the tab strip (or "Move to new window") gets a window of its own.
//!
//! A new window is a second copy of the program, so the page is loaded again there. The address is
//! handed over through a pipe, not on the command line where other programs could read it, and the
//! tab is closed here only once the new window says it has it.
//!
//! Let go on another browser window's top bar, the tab moves into that window instead: it is sent
//! as a window message, and the other window takes it only if the point really is on its bar.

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
use windows::Win32::UI::WindowsAndMessaging::{GetAncestor, GetClientRect, GetCursorPos, GetPropW, SendMessageTimeoutW, SetForegroundWindow, SetPropW, WindowFromPoint, GA_ROOT, SMTO_ABORTIFHUNG, WM_COPYDATA};

use crate::{hwnd_of, message_box, store, App, Ev};

/// Marks our windows, and the messages that carry a tab from one to another.
const PROP: PCWSTR = w!("AeronixBrowserWindow");
const CARRIES_A_TAB: usize = 0x4158_5442;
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
    if !std::env::args().any(|a| a == "--tear") {
        return None;
    }
    let mut line = String::new();
    std::io::stdin().lock().take(64 * 1024).read_line(&mut line).ok()?;
    Torn::from_line(&line)
}

/// In the new window: tells the old one the tab has arrived.
pub fn confirm() {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "ready");
    let _ = out.flush();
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

/// Answers 1 to a tab let go on our top bar, which tells the sender to close its own.
unsafe extern "system" fn incoming(window: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM, _id: usize, data: usize) -> LRESULT {
    unsafe {
        if msg != WM_COPYDATA {
            return DefSubclassProc(window, msg, wparam, lparam);
        }
        let sent = &*(lparam.0 as *const COPYDATASTRUCT);
        if sent.dwData != CARRIES_A_TAB || sent.cbData > 64 * 1024 || sent.lpData.is_null() {
            return LRESULT(0);
        }
        let line = String::from_utf8_lossy(std::slice::from_raw_parts(sent.lpData as *const u8, sent.cbData as usize)).into_owned();
        let Some(torn) = Torn::from_line(&line) else { return LRESULT(0) };
        let mut at = POINT { x: torn.at.0, y: torn.at.1 };
        let mut area = RECT::default();
        if !ScreenToClient(window, &mut at).as_bool() || GetClientRect(window, &mut area).is_err() {
            return LRESULT(0);
        }
        let on_bar = at.x >= 0 && at.x < area.right && at.y >= 0 && at.y < TOP.load(Ordering::Relaxed);
        // A private window takes private tabs only.
        if !on_bar || (PRIVATE.load(Ordering::Relaxed) && !torn.private) {
            return LRESULT(0);
        }
        let proxy = &*(data as *const EventLoopProxy<Ev>);
        LRESULT(proxy.send_event(Ev::Dropped(line, at.x)).is_ok() as isize)
    }
}

/// Another browser window whose surface is under a point.
fn window_under(at: (i32, i32), own: HWND) -> Option<HWND> {
    unsafe {
        let top = GetAncestor(WindowFromPoint(POINT { x: at.0, y: at.1 }), GA_ROOT);
        (!top.is_invalid() && top != own && !GetPropW(top, PROP).is_invalid()).then_some(top)
    }
}

/// Offers a tab to another window. True if it took it.
fn hand_over(to: HWND, own: HWND, line: &str) -> bool {
    let data = COPYDATASTRUCT { dwData: CARRIES_A_TAB, cbData: line.len() as u32, lpData: line.as_ptr() as *mut _ };
    let mut answer = 0usize;
    unsafe {
        let sent = SendMessageTimeoutW(to, WM_COPYDATA, WPARAM(own.0 as usize), LPARAM(&data as *const _ as isize), SMTO_ABORTIFHUNG, 2000, Some(&mut answer));
        sent.0 != 0 && answer == 1
    }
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

fn pointer() -> (i32, i32) {
    let mut p = POINT::default();
    unsafe {
        let _ = GetCursorPos(&mut p);
    }
    (p.x, p.y)
}

impl App {
    /// A tab let go away from the strip: into the window under the pointer, or into a new one.
    pub(crate) fn tear_off(&mut self, id: u32) {
        self.tear_off_at(id, pointer());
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
        if let Some(other) = window_under(torn.at, own).filter(|_| web) {
            if hand_over(other, own, &torn.to_line()) {
                unsafe {
                    let _ = SetForegroundWindow(other);
                }
                self.handed_over(id, torn.private);
                return;
            }
        }
        // The only tab: the window itself goes where the tab was let go.
        if last {
            if !self.fullscreen {
                self.window.set_maximized(false);
                move_to(&self.window, torn.at, None);
            }
            return;
        }
        if !web {
            return;
        }
        if self.restart_needed {
            message_box("Some settings need a restart first. Choose Restart now in Settings, then move the tab.");
            return;
        }
        torn.saver = false;
        let Ok(exe) = std::env::current_exe() else { return };
        let Ok(mut child) = Command::new(exe).arg("--tear").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() else { return };
        let (Some(mut to), Some(from)) = (child.stdin.take(), child.stdout.take()) else { return };
        if writeln!(to, "{}", torn.to_line()).is_err() {
            return;
        }
        drop(to);
        self.tearing.insert(id);
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            let arrived = BufReader::new(from).read_line(&mut line).is_ok() && line.trim() == "ready";
            let _ = proxy.send_event(Ev::Torn(id, arrived));
        });
    }

    /// Another window took the tab.
    fn handed_over(&mut self, id: u32, private: bool) {
        if self.tabs.len() == 1 {
            self.mark.first = false; // the other window saves the session from now on
        }
        if !private {
            self.torn_off(id, true);
            return;
        }
        // Closed a moment later, so the other window joins the private session before ours leaves it.
        self.tearing.insert(id);
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            let _ = proxy.send_event(Ev::Torn(id, true));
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

    /// The new window has the tab, or could not open it and the tab stays here.
    pub(crate) fn torn_off(&mut self, id: u32, arrived: bool) {
        self.tearing.remove(&id);
        if arrived {
            let closed = self.closed.clone(); // moved, not closed: nothing to reopen
            self.close_tab(id);
            self.closed = closed;
        }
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
