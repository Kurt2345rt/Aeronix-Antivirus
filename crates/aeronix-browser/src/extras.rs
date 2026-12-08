//! Tab search and the smaller tab and window commands.

use serde_json::{json, Value};
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use windows::core::Interface;
use wry::WebViewExtWindows;

use crate::{pages, shields, store, App, Mode, NEWTAB};

impl App {
    /// Ctrl+Shift+A: every open tab and the ones just closed, with a box to filter them.
    pub(crate) fn tab_search(&mut self) {
        let open: Vec<Value> = self
            .tabs
            .iter()
            .map(|t| {
                let title = if t.title.is_empty() { shields::host_of(&t.url) } else { t.title.clone() };
                let site = if pages::is_internal(&t.url) { "Aeronix".to_string() } else { shields::host_of(&t.url) };
                json!({"id": t.id, "title": title, "site": site, "active": t.id == self.active})
            })
            .collect();
        // Newest first; private ones are not listed.
        let closed: Vec<Value> = self
            .closed
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, (url, private))| !private && store::is_web_url(url) && !pages::is_internal(url))
            .take(12)
            .map(|(i, (url, _))| json!({"i": i, "title": url.split("://").nth(1).unwrap_or(url), "site": shields::host_of(url)}))
            .collect();
        let (w, h) = self.size();
        let (e, top) = (self.edge(), self.top_h());
        let sites = self.site_groups().len();
        // As tall as the list, up to a limit; more than that scrolls.
        let heading = |rows: usize| if rows == 0 { 0.0 } else { 28.0 + 44.0 * rows as f64 };
        let list = 66.0 + heading(open.len()) + heading(closed.len()) + if sites > 0 { 44.0 } else { 0.0 };
        let tall = list.clamp(190.0, (h - top - 20.0).clamp(190.0, 520.0));
        let o = json!({"open": open, "closed": closed, "sites": sites});
        self.search_at = std::time::Instant::now();
        self.show_overlay(Mode::TabSearch, w - e - 372.0, e + top - 40.0, 360.0, tall, format!("showTabs({o})"));
        self.opened("tabsearch");
    }

    pub(crate) fn tab_search_pick(&mut self, v: &Value) {
        let number = |k: &str| v.get(k).and_then(Value::as_u64);
        if let Some(id) = number("close") {
            self.close_tab(id as u32);
            self.tab_search();
            return;
        }
        self.hide_overlay(true);
        if v.get("organize").and_then(Value::as_bool) == Some(true) {
            self.group_by_site();
        } else if let Some(id) = number("id") {
            self.select(id as u32);
        } else if let Some(i) = number("closed").map(|i| i as usize).filter(|i| *i < self.closed.len()) {
            let (url, private) = self.closed.remove(i);
            self.open_tab(&url, private);
        }
    }

    pub(crate) fn tab_to_the_right(&mut self, of: u32) {
        let group = self.tab_index(of).map(|i| self.tabs[i].group).unwrap_or(0);
        let before = self.next_id;
        self.open_tab(NEWTAB, false);
        let (Some(from), Some(new)) = (self.tab_index(of), self.tab_index(before)) else { return };
        let pinned = self.tabs.iter().filter(|t| t.pinned).count();
        let mut tab = self.tabs.remove(new);
        tab.group = group;
        let at = (if from < new { from + 1 } else { from }).max(pinned);
        self.tabs.insert(at, tab);
        self.last_state.clear();
        self.push_state();
        self.focus_address();
    }

    /// Keeps the first of each address (and the one in front), closes the other copies.
    pub(crate) fn duplicate_tabs(&self) -> Vec<u32> {
        let same = |a: &str, b: &str| a.trim_end_matches('/') == b.trim_end_matches('/');
        let mut kept: Vec<(&str, bool)> = self.active_tab().map(|t| vec![(t.url.as_str(), t.private)]).unwrap_or_default();
        let mut extra = Vec::new();
        for t in &self.tabs {
            if t.id == self.active {
                continue;
            }
            if kept.iter().any(|(url, private)| *private == t.private && same(url, &t.url)) {
                if !t.pinned {
                    extra.push(t.id);
                }
            } else {
                kept.push((&t.url, t.private));
            }
        }
        extra
    }

    pub(crate) fn close_duplicates(&mut self) {
        for id in self.duplicate_tabs() {
            self.close_tab(id);
        }
    }

    pub(crate) fn bookmark_all(&mut self) {
        let list: Vec<store::Bookmark> = self
            .tabs
            .iter()
            .filter(|t| !t.private && store::is_web_url(&t.url) && !pages::is_internal(&t.url))
            .map(|t| store::Bookmark { title: if t.title.is_empty() { shields::host_of(&t.url) } else { t.title.clone() }, url: t.url.clone() })
            .collect();
        let added = self.settings.merge_bookmarks(list);
        self.settings.save();
        self.layout();
        self.last_state.clear();
        self.push_state();
        crate::message_box(&format!("{added} new bookmark(s) added."));
    }

    /// The web engine's own task manager: memory and processor per tab.
    pub(crate) fn task_manager(&self) {
        if let Ok(core) = self.chrome.webview().cast::<ICoreWebView2_6>() {
            unsafe {
                let _ = core.OpenTaskManagerWindow();
            }
        }
    }
}
