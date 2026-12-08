//! The card shown when the pointer rests on a tab: its name, its site and the memory it uses.

use std::collections::HashMap;

use serde_json::json;

use crate::{limits, shields, App, Mode};

const WIDTH: f64 = 270.0;
const HEIGHT: f64 = 88.0;

/// "850 MB", or "1.4 GB" past a thousand megabytes.
fn size_text(bytes: u64) -> String {
    let mb = bytes as f64 / 1_048_576.0;
    match bytes {
        0 => "not known yet".into(),
        _ if mb < 1000.0 => format!("{:.0} MB", mb.max(1.0)),
        _ => format!("{:.1} GB", mb / 1024.0),
    }
}

impl App {
    /// `x` is where the tab starts, as the tab strip sees it.
    pub(crate) fn tab_card(&mut self, id: u32, x: f64) {
        // Never over a menu, the find bar or the address suggestions.
        if !matches!(self.mode, Mode::None | Mode::Tip) || self.fullscreen || self.tab_index(id).is_none() {
            return;
        }
        self.card = Some((id, x));
        self.show_card("");
        // Which process draws which page; the memory is filled in when that arrives.
        self.request_frames();
    }

    fn show_card(&mut self, memory: &str) {
        let Some((id, x)) = self.card else { return };
        let Some(t) = self.tabs.iter().find(|t| t.id == id) else { return };
        let site = if crate::pages::is_internal(&t.url) { "Aeronix Browser".to_string() } else { shields::host_of(&t.url) };
        let title = if t.title.is_empty() || t.title.starts_with("https://aeronix.") { site.clone() } else { t.title.clone() };
        let state = if t.asleep { "Asleep" } else if super::playing_audio(t) { "Playing sound" } else { "" };
        let js = format!("showCard({})", json!({"title": title, "site": site, "state": state, "memory": memory}));
        let (e, top) = (self.edge(), self.edge() + crate::STRIP_H + 1.0);
        self.show_overlay(Mode::Tip, e + x, top, WIDTH, HEIGHT, js);
    }

    pub(crate) fn card_memory(&mut self) {
        let Some((id, _)) = self.card else { return };
        if self.mode != Mode::Tip {
            return;
        }
        let by_process: HashMap<u32, (f64, u64)> = limits::processes().into_iter().filter_map(|pid| limits::inspect(pid).map(|p| (pid, (0.0, p.memory)))).collect();
        let bytes = self.usage_from(&by_process).get(&id).map_or(0, |u| u.1);
        self.show_card(&size_text(bytes));
    }

    pub(crate) fn end_card(&mut self) {
        self.card = None;
        if self.mode == Mode::Tip {
            self.hide_overlay(false);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn memory_reads_like_task_manager() {
        assert_eq!(super::size_text(0), "not known yet");
        assert_eq!(super::size_text(89_128_960), "85 MB");
        assert_eq!(super::size_text(1_503_238_553), "1.4 GB");
    }
}
