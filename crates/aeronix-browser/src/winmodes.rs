//! Ways of arranging the window: tabs down the side, focus mode, two pages side by side, and a
//! name for the window.

use serde_json::{json, Value};
use tao::dpi::PhysicalPosition;
use tao::event::{ElementState, MouseButton};
use tao::window::CursorIcon;
use wry::{Rect, WebView, WebViewExtWindows};

use crate::{bring_to_front, rect, windows_host, App, Ev, Mode, NEWTAB, BOOKMARKS_H, STRIP_H, TOOLBAR_H};

/// The strip left at the top in focus mode. Pointing at it brings the toolbar back.
pub const FOCUS_H: f64 = 6.0;
const COLUMN_W: f64 = 220.0;
const COLUMN_SMALL_W: f64 = 52.0;
/// Between the two pages of split view. Dragging it changes their widths.
const GAP: f64 = 6.0;

/// Two tabs shown side by side.
pub struct Split {
    pub left: u32,
    pub right: u32,
    /// How much of the width the left page has.
    pub at: f64,
}

#[derive(Default)]
pub struct Modes {
    /// The tab list down the side, when tabs are vertical.
    column: Option<WebView>,
    pub focus: bool,
    /// The toolbar is showing over the page in focus mode.
    pub peek: bool,
    pub name: String,
    pub split: Option<Split>,
    /// The divider is being dragged, and where the pointer last was.
    dragging: bool,
    pointer: (f64, f64),
    over_divider: bool,
}

/// The widths of the two pages of split view in a space this wide.
fn halves(width: f64, at: f64) -> (f64, f64) {
    let room = (width - GAP).max(2.0);
    let left = (room * at.clamp(0.2, 0.8)).round();
    (left, room - left)
}

impl App {
    pub(crate) fn vertical(&self) -> bool {
        self.settings.b("vertical_tabs")
    }

    /// The width of the tab column, 0 when it is not showing.
    pub(crate) fn column_w(&self) -> f64 {
        if !self.vertical() || self.fullscreen || self.modes.focus {
            0.0
        } else if self.settings.b("vertical_small") {
            COLUMN_SMALL_W
        } else {
            COLUMN_W
        }
    }

    /// The tab strip, toolbar and bookmarks bar when they are all showing.
    pub(crate) fn bar_h(&self) -> f64 {
        let strip = if self.vertical() { 0.0 } else { STRIP_H };
        let marks = if self.settings.b("show_bookmarks_bar") && !self.settings.bookmarks.is_empty() { BOOKMARKS_H } else { 0.0 };
        strip + TOOLBAR_H + marks
    }

    /// Where pages start. The toolbar that appears in focus mode floats over them.
    pub(crate) fn page_top(&self) -> f64 {
        if self.fullscreen {
            0.0
        } else if self.modes.focus {
            FOCUS_H
        } else {
            self.bar_h()
        }
    }

    // ------------------------------------------------------------------ the tab column

    pub(crate) fn ensure_column(&mut self) {
        if self.modes.column.is_some() || !self.vertical() {
            return;
        }
        let (w, h) = self.size();
        let bg = self.bg();
        if let Ok(v) = self.ui_view("https://aeronix.chrome/?column", rect(-w, h, 10.0, 10.0), Ev::Column, bg) {
            let _ = v.set_visible(false);
            windows_host::watch_focus(&v.controller(), self.proxy.clone());
            self.modes.column = Some(v);
        }
    }

    pub(crate) fn layout_column(&self) {
        let Some(v) = &self.modes.column else { return };
        let width = self.column_w();
        if width > 0.0 {
            let (_, h) = self.size();
            let (e, top) = (self.edge(), self.page_top());
            let _ = v.set_bounds(rect(e + self.left_w(), e + top, width, h - 2.0 * e - top));
        }
        let _ = v.set_visible(width > 0.0);
    }

    /// Runs in whatever draws the tabs.
    pub(crate) fn strip_script(&self, js: &str) {
        let _ = self.chrome.evaluate_script(js);
        if let Some(v) = &self.modes.column {
            let _ = v.evaluate_script(js);
        }
    }

    /// A message from the tab column. Its coordinates are from its own corner.
    pub(crate) fn on_column(&mut self, msg: &str) {
        let Ok(mut v) = serde_json::from_str::<Value>(msg) else { return };
        match v.get("cmd").and_then(Value::as_str).unwrap_or("") {
            // The names are in plain view here, so there are no hover cards.
            "tab-card" | "tab-card-end" => return,
            "vsmall" => {
                let small = !self.settings.b("vertical_small");
                self.change_setting("vertical_small", &json!(small));
                return;
            }
            "ctx" => {
                let (dx, dy) = (self.left_w(), self.page_top());
                let x = v.get("x").and_then(Value::as_f64).unwrap_or(0.0);
                let y = v.get("y").and_then(Value::as_f64).unwrap_or(0.0);
                v["x"] = json!(x + dx);
                v["y"] = json!(y + dy);
            }
            _ => {}
        }
        self.on_chrome(&v.to_string(), false);
    }

    // ------------------------------------------------------------------ focus mode

    pub(crate) fn set_focus_mode(&mut self, on: bool) {
        if self.modes.focus == on {
            return;
        }
        self.leave_page_fullscreen();
        self.hide_overlay(false);
        (self.modes.focus, self.modes.peek) = (on, false);
        self.layout();
        self.last_state.clear();
        self.push_state();
        self.focus_content();
        if on {
            self.page_hint("Focus mode. Point at the top edge for the toolbar. Ctrl+Shift+F leaves.");
        }
    }

    pub(crate) fn set_peek(&mut self, on: bool) {
        if !self.modes.focus || self.modes.peek == on {
            return;
        }
        self.modes.peek = on;
        self.layout();
    }

    // ------------------------------------------------------------------ a name for the window

    pub(crate) fn ask_window_name(&mut self) {
        let js = format!("showPrompt({})", json!({"window": true, "title": self.modes.name}));
        let (w, _) = self.size();
        let (e, top) = (self.edge(), self.top_h());
        self.show_overlay(Mode::Prompt, (w / 2.0 - 190.0).max(e), e + top + 12.0, 380.0, 160.0, js);
    }

    pub(crate) fn set_window_name(&mut self, name: &str) {
        self.modes.name = name.trim().chars().filter(|c| !c.is_control()).take(40).collect();
        self.last_state.clear();
        self.push_state();
    }

    // ------------------------------------------------------------------ split view

    /// The two tabs on screen side by side, if the one in front is one of them.
    pub(crate) fn split_shown(&self) -> Option<&Split> {
        self.modes.split.as_ref().filter(|s| !self.fullscreen && (s.left == self.active || s.right == self.active))
    }

    /// The tab shown beside this one.
    pub(crate) fn partner_of(&self, id: u32) -> Option<u32> {
        let s = self.modes.split.as_ref()?;
        if s.left == id {
            Some(s.right)
        } else if s.right == id {
            Some(s.left)
        } else {
            None
        }
    }

    pub(crate) fn page_visible(&self, id: u32) -> bool {
        id == self.active || self.split_shown().is_some_and(|s| s.left == id || s.right == id)
    }

    pub(crate) fn page_rect(&self, id: u32) -> Rect {
        let (x, y, w, h) = self.content_area();
        match self.split_shown() {
            Some(s) if s.left == id => rect(x, y, halves(w, s.at).0, h),
            Some(s) if s.right == id => {
                let (left, right) = halves(w, s.at);
                rect(x + left + GAP, y, right, h)
            }
            _ => rect(x, y, w, h),
        }
    }

    /// Moves the pages on screen, for each step of a sliding panel.
    pub(crate) fn move_pages(&self) {
        for t in self.tabs.iter().filter(|t| self.page_visible(t.id)) {
            let _ = t.view.set_bounds(self.page_rect(t.id));
        }
    }

    /// Shows `other` beside the tab in front, opening a new tab when there is none to use.
    pub(crate) fn split_with(&mut self, other: Option<u32>) {
        let first = self.active;
        let second = match other.filter(|id| *id != first && self.tab_index(*id).is_some()) {
            Some(id) => id,
            None => {
                let new = self.next_id;
                self.open_tab(NEWTAB, false);
                if self.tab_index(new).is_none() {
                    return; // the tab limit said no
                }
                new
            }
        };
        self.modes.split = Some(Split { left: first, right: second, at: 0.5 });
        self.select(second);
        self.last_state.clear();
        self.push_state();
        self.page_hint("Split view. Drag the line between the pages to resize them.");
    }

    pub(crate) fn end_split(&mut self) {
        if self.modes.split.take().is_some() {
            self.set_cursor_over_divider(false);
            self.select(self.active);
        }
    }

    /// A click inside the other half makes it the tab the toolbar works on.
    pub(crate) fn split_focused(&mut self, id: u32) {
        if id != self.active && self.split_shown().is_some_and(|s| s.left == id || s.right == id) {
            self.active = id;
            self.last_state.clear();
            self.push_state();
        }
    }

    fn on_divider(&self, x: f64, y: f64) -> bool {
        let Some(s) = self.split_shown() else { return false };
        let (left_x, top, w, h) = self.content_area();
        let start = left_x + halves(w, s.at).0;
        x >= start - 2.0 && x <= start + GAP + 2.0 && y >= top && y <= top + h
    }

    fn set_cursor_over_divider(&mut self, over: bool) {
        if over != self.modes.over_divider {
            self.modes.over_divider = over;
            self.window.set_cursor_icon(if over { CursorIcon::EwResize } else { CursorIcon::Default });
        }
    }

    pub(crate) fn pointer_moved(&mut self, at: PhysicalPosition<f64>) {
        let at = at.to_logical::<f64>(self.window.scale_factor());
        self.modes.pointer = (at.x, at.y);
        if self.modes.dragging {
            let (x, _, w, _) = self.content_area();
            if let Some(s) = &mut self.modes.split {
                s.at = ((at.x - x - GAP / 2.0) / (w - GAP).max(1.0)).clamp(0.2, 0.8);
            }
            self.move_pages();
        } else {
            let over = self.on_divider(at.x, at.y);
            self.set_cursor_over_divider(over);
        }
    }

    pub(crate) fn pointer_button(&mut self, state: ElementState, button: MouseButton) {
        if button != MouseButton::Left {
            return;
        }
        let (x, y) = self.modes.pointer;
        if state == ElementState::Pressed {
            self.modes.dragging = self.on_divider(x, y);
        } else if std::mem::take(&mut self.modes.dragging) {
            self.layout();
        }
    }

    /// A line of help over the page for a moment.
    pub(crate) fn page_hint(&self, text: &str) {
        if let Some(t) = self.active_tab() {
            let _ = t.view.evaluate_script(&format!(
                "(()=>{{const d=document.createElement('div');d.textContent={};\
                 d.style.cssText='position:fixed;top:16px;left:50%;transform:translateX(-50%);max-width:90%;z-index:2147483647;padding:10px 18px;border-radius:20px;background:#000d;color:#fff;font:600 13px Segoe UI,sans-serif;text-align:center;pointer-events:none';\
                 (document.fullscreenElement||document.documentElement).appendChild(d);setTimeout(()=>d.remove(),3200)}})()",
                json!(text)
            ));
        }
    }

    /// Keeps `bring_to_front` in one place: the floating toolbar stays above the page.
    pub(crate) fn raise_peek(&self) {
        if self.modes.focus && self.modes.peek {
            bring_to_front(&self.chrome);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_view_shares_the_width() {
        assert_eq!(halves(1006.0, 0.5), (500.0, 500.0));
        // Neither page can be squeezed away.
        assert_eq!(halves(1006.0, 0.0), (200.0, 800.0));
        assert_eq!(halves(1006.0, 1.0), (800.0, 200.0));
        let (a, b) = halves(777.0, 0.5);
        assert_eq!(a + b + GAP, 777.0);
    }
}
