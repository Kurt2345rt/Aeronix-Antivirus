//! The tab you drag out of the strip, floating under the pointer: its name over a picture of the
//! page. Over another browser window's tab bar it fades away, because that window opens a space
//! where the tab will land.
//!
//! It is a bare window of its own on its own thread, so it keeps up with the mouse whatever the
//! browser is busy with. Clicks and hit tests pass straight through it.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HWND, POINT, RECT, SIZE};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LBUTTON, VK_RBUTTON};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, DispatchMessageW, GetSystemMetrics, PeekMessageW, ShowWindow, UpdateLayeredWindow, MSG, PM_REMOVE, SM_SWAPBUTTON, SW_SHOWNOACTIVATE, ULW_ALPHA, WS_EX_LAYERED,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
};

use crate::{hwnd_of, pages, shields, tearoff, App};

const FOLLOW: u8 = 0;
/// The tab is back over its own strip for now.
const HIDE: u8 = 1;
/// Let go: stays where it is until the new window has the tab.
const HOLD: u8 = 2;
const CLOSE: u8 = 3;

/// Sizes before screen scaling, and where on the card the pointer holds it.
const WIDTH: f64 = 250.0;
const HEAD: f64 = 36.0;
const BODY: f64 = 156.0;
const GRIP: (f64, f64) = (70.0, 18.0);
const SOLID: f32 = 240.0;

type Rgb = [u8; 3];

pub struct Colours {
    pub head: Rgb,
    pub body: Rgb,
    pub text: Rgb,
    pub accent: Rgb,
}

/// A painted card: premultiplied pixels, top row first.
struct Card {
    pixels: Vec<u32>,
    width: i32,
    height: i32,
    head: i32,
    grip: (i32, i32),
}

pub struct Ghost {
    state: Arc<AtomicU8>,
}

impl Ghost {
    fn start(card: Card, own: HWND, private: bool, title: String, animate: bool) -> Ghost {
        let state = Arc::new(AtomicU8::new(FOLLOW));
        let (shared, own) = (state.clone(), own.0 as usize);
        std::thread::spawn(move || fly(card, own, private, title, animate, shared));
        Ghost { state }
    }

    pub fn hold(&self) {
        self.state.store(HOLD, Ordering::Relaxed);
    }
}

impl Drop for Ghost {
    fn drop(&mut self) {
        self.state.store(CLOSE, Ordering::Relaxed);
    }
}

fn button_down() -> bool {
    unsafe {
        let button = if GetSystemMetrics(SM_SWAPBUTTON) != 0 { VK_RBUTTON } else { VK_LBUTTON };
        GetAsyncKeyState(button.0 as i32) < 0
    }
}

/// A memory picture GDI can draw on, with its pixels. The caller gives it back with `scrap`.
unsafe fn canvas(width: i32, height: i32) -> Option<(HDC, HBITMAP, HGDIOBJ, *mut u32)> {
    unsafe {
        let dc = CreateCompatibleDC(None);
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER { biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: width, biHeight: -height, biPlanes: 1, biBitCount: 32, ..Default::default() },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let Ok(bitmap) = CreateDIBSection(Some(dc), &info, DIB_RGB_COLORS, &mut bits, None, 0) else {
            let _ = DeleteDC(dc);
            return None;
        };
        let old = SelectObject(dc, HGDIOBJ(bitmap.0));
        Some((dc, bitmap, old, bits as *mut u32))
    }
}

unsafe fn scrap(dc: HDC, bitmap: HBITMAP, old: HGDIOBJ) {
    unsafe {
        SelectObject(dc, old);
        let _ = DeleteObject(HGDIOBJ(bitmap.0));
        let _ = DeleteDC(dc);
    }
}

fn colour(c: Rgb) -> COLORREF {
    COLORREF(c[0] as u32 | (c[1] as u32) << 8 | (c[2] as u32) << 16)
}

unsafe fn fill(dc: HDC, area: RECT, c: Rgb) {
    unsafe {
        let brush = CreateSolidBrush(colour(c));
        FillRect(dc, &area, brush);
        let _ = DeleteObject(HGDIOBJ(brush.0));
    }
}

unsafe fn text(dc: HDC, words: &str, mut area: RECT, size: i32, weight: i32, c: Rgb, how: DRAW_TEXT_FORMAT) {
    unsafe {
        let font = CreateFontW(-size, 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, 0, w!("Segoe UI"));
        let old = SelectObject(dc, HGDIOBJ(font.0));
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, colour(c));
        let mut wide: Vec<u16> = words.encode_utf16().collect();
        DrawTextW(dc, &mut wide, &mut area, how | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
        SelectObject(dc, old);
        let _ = DeleteObject(HGDIOBJ(font.0));
    }
}

/// The card for a tab. `page` is where the page is on the screen, if it is the one showing.
fn paint(title: &str, page: Option<RECT>, c: &Colours, scale: f64) -> Option<Card> {
    let px = |v: f64| (v * scale).round() as i32;
    let (width, head) = (px(WIDTH), px(HEAD));
    let page = page.filter(|p| p.right - p.left > 40 && p.bottom - p.top > 40);
    let height = head + if page.is_some() { px(BODY) } else { 0 };
    unsafe {
        let (dc, bitmap, old, bits) = canvas(width, height)?;
        fill(dc, RECT { left: 0, top: 0, right: width, bottom: head }, c.head);
        fill(dc, RECT { left: 0, top: head, right: width, bottom: height }, c.body);
        if let Some(p) = page {
            let pad = px(6.0);
            let (w, h) = (width - 2 * pad, height - head - pad);
            // The top of the page, in the shape of the space for it.
            let from_w = p.right - p.left;
            let from_h = ((from_w as i64 * h as i64 / w as i64) as i32).min(p.bottom - p.top);
            let screen = GetDC(None);
            SetStretchBltMode(dc, HALFTONE);
            let _ = SetBrushOrgEx(dc, 0, 0, None);
            let _ = StretchBlt(dc, pad, head, w, h, Some(screen), p.left, p.top, from_w, from_h, SRCCOPY);
            ReleaseDC(None, screen);
        }
        // A letter in the accent colour stands in for the site's icon.
        let icon = RECT { left: px(11.0), top: px(10.0), right: px(27.0), bottom: px(26.0) };
        fill(dc, icon, c.accent);
        let letter: String = title.chars().find(|ch| ch.is_alphanumeric()).map(|ch| ch.to_uppercase().collect()).unwrap_or_default();
        text(dc, &letter, icon, px(11.0), 700, [255, 255, 255], DT_CENTER);
        text(dc, title, RECT { left: px(35.0), top: 0, right: width - px(12.0), bottom: head }, px(13.0), 600, c.text, DT_END_ELLIPSIS);
        let _ = GdiFlush();
        let mut pixels = std::slice::from_raw_parts(bits, (width * height) as usize).to_vec();
        scrap(dc, bitmap, old);
        round(&mut pixels, width, height, px(11.0) as f32, (1.6 * scale) as f32, c.accent);
        Some(Card { pixels, width, height, head, grip: (px(GRIP.0), px(GRIP.1)) })
    }
}

/// Rounds the corners, draws the outline and prepares the pixels for a see-through window.
fn round(pixels: &mut [u32], width: i32, height: i32, radius: f32, border: f32, accent: Rgb) {
    let (w, h) = (width as f32, height as f32);
    for (i, pixel) in pixels.iter_mut().enumerate() {
        let (x, y) = ((i as i32 % width) as f32 + 0.5, (i as i32 / width) as f32 + 0.5);
        let (cx, cy) = ((radius - x).max(x - (w - radius)), (radius - y).max(y - (h - radius)));
        // How far inside the rounded outline this pixel is.
        let depth = if cx > 0.0 && cy > 0.0 { radius - cx.hypot(cy) } else { x.min(w - x).min(y).min(h - y) };
        let alpha = (depth + 0.5).clamp(0.0, 1.0);
        let line = (border - depth + 0.5).clamp(0.0, 1.0);
        let channel = |shift: u32, over: u8| {
            let v = (*pixel >> shift & 0xff) as f32;
            ((v + (over as f32 - v) * line) * alpha).round() as u32
        };
        let (r, g, b) = (channel(16, accent[0]), channel(8, accent[1]), channel(0, accent[2]));
        *pixel = ((alpha * 255.0).round() as u32) << 24 | r << 16 | g << 8 | b;
    }
}

/// The window's whole life, on its own thread.
fn fly(card: Card, own: usize, private: bool, title: String, animate: bool, state: Arc<AtomicU8>) {
    let own = HWND(own as *mut _);
    unsafe {
        let style = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
        let Ok(window) = CreateWindowExW(style, w!("STATIC"), PCWSTR::null(), WS_POPUP, 0, 0, card.width, card.height, None, None, None, None) else { return };
        let Some((dc, bitmap, old, bits)) = canvas(card.width, card.height) else {
            let _ = DestroyWindow(window);
            return;
        };
        std::ptr::copy_nonoverlapping(card.pixels.as_ptr(), bits, card.pixels.len());
        let born = Instant::now();
        let (mut at, mut alpha) = (tearoff::pointer(), if animate { 0.0 } else { SOLID });
        let (mut over, mut taken, mut asked, mut asked_at): (Option<HWND>, bool, (i32, i32), Instant) = (None, false, (0, 0), born);
        let mut released: Option<Instant> = None;
        let mut held: Option<Instant> = None;
        let mut shown = false;
        loop {
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                DispatchMessageW(&msg);
            }
            let now = state.load(Ordering::Relaxed);
            match now {
                CLOSE => break,
                HOLD => {
                    if held.get_or_insert_with(Instant::now).elapsed() > Duration::from_secs(12) {
                        break;
                    }
                }
                _ => {
                    at = tearoff::pointer();
                    // Never left behind: if the button is up and no word came, it goes.
                    if button_down() {
                        released = None;
                    } else if released.get_or_insert_with(Instant::now).elapsed() > Duration::from_secs(4) {
                        break;
                    }
                }
            }
            // Ask the window below whether its tab bar will take the tab; again now and then, so a
            // space that is no longer wanted can tell.
            if now == FOLLOW && (at != asked || asked_at.elapsed() > Duration::from_millis(400)) {
                let under = tearoff::window_under(at, own);
                if let Some(left) = over.filter(|&o| Some(o) != under) {
                    tearoff::hover_end(left, own);
                }
                over = under;
                taken = over.is_some_and(|o| tearoff::hover(o, own, at, private, &title));
                (asked, asked_at) = (at, Instant::now());
            } else if now == HIDE {
                if let Some(left) = over.take() {
                    tearoff::hover_end(left, own);
                }
                (taken, asked) = (false, (0, 0));
            }
            let wanted = if now == HIDE || taken { 0.0 } else { SOLID };
            alpha = if animate { (alpha + (wanted - alpha).clamp(-48.0, 48.0)).clamp(0.0, SOLID) } else { wanted };
            // The picture unrolls from the tab as it comes away.
            let t = if animate { (born.elapsed().as_secs_f64() / 0.16).min(1.0) } else { 1.0 };
            let grown = 1.0 - (1.0 - t).powi(3);
            let size = SIZE { cx: card.width, cy: card.head + ((card.height - card.head) as f64 * grown) as i32 };
            let place = POINT { x: at.0 - card.grip.0, y: at.1 - card.grip.1 };
            let blend = BLENDFUNCTION { BlendOp: AC_SRC_OVER as u8, BlendFlags: 0, SourceConstantAlpha: alpha as u8, AlphaFormat: AC_SRC_ALPHA as u8 };
            let _ = UpdateLayeredWindow(window, None, Some(&place), Some(&size), Some(dc), Some(&POINT::default()), COLORREF(0), Some(&blend), ULW_ALPHA);
            if !shown {
                shown = true;
                let _ = ShowWindow(window, SW_SHOWNOACTIVATE);
            }
            std::thread::sleep(Duration::from_millis(8));
        }
        if let Some(left) = over {
            tearoff::hover_end(left, own);
        }
        scrap(dc, bitmap, old);
        let _ = DestroyWindow(window);
    }
}

impl App {
    /// The tab strip says a dragged tab has left it ("out"), come back ("in"), or the drag is over.
    pub(crate) fn drag_ghost(&mut self, id: u32, news: &str) {
        let same = self.ghost.as_ref().is_some_and(|(t, _)| *t == id);
        match news {
            "out" if same => self.set_ghost(FOLLOW),
            "out" => {
                self.ghost = None;
                let Some(i) = self.tab_index(id) else { return };
                let t = &self.tabs[i];
                let title = if t.title.is_empty() { shields::host_of(&t.url) } else { t.title.clone() };
                let (private, scale) = (t.private, self.window.scale_factor());
                // Pressing a tab selects it, so the dragged one is the page on the screen.
                let page = self.window.inner_position().ok().filter(|_| id == self.active).map(|origin| {
                    let r = self.content_rect();
                    let (at, size) = (r.position.to_physical::<i32>(scale), r.size.to_physical::<i32>(scale));
                    RECT { left: origin.x + at.x, top: origin.y + at.y, right: origin.x + at.x + size.width, bottom: origin.y + at.y + size.height }
                });
                let colours = pages::card_colours(self.settings.s("theme"), self.settings.s("accent"));
                let Some(card) = paint(&title, page, &colours, scale) else { return };
                let animate = self.settings.b("animations");
                self.ghost = Some((id, Ghost::start(card, hwnd_of(&self.window), private, title, animate)));
            }
            "in" if same => self.set_ghost(HIDE),
            _ => self.ghost = None,
        }
    }

    fn set_ghost(&self, state: u8) {
        if let Some((_, g)) = &self.ghost {
            g.state.store(state, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_card_has_round_corners_and_an_accent_outline() {
        let (w, h) = (40, 30);
        let mut pixels = vec![0x00_102030u32; (w * h) as usize];
        round(&mut pixels, w, h, 8.0, 1.5, [255, 0, 0]);
        let at = |x: i32, y: i32| pixels[(y * w + x) as usize];
        assert_eq!(at(0, 0), 0, "the corner is see-through");
        assert_eq!(at(20, 15), 0xff_102030, "the middle is solid and untouched");
        assert_eq!(at(20, 0), 0xff_ff0000, "the edge is the accent colour");
    }
}
