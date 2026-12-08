//! Pressing X or Alt+F4 asks first, so the browser is not closed by accident.

use crate::{App, Mode};

const SIZE: (f64, f64) = (390.0, 188.0);

impl App {
    pub(crate) fn ask_close(&mut self) {
        // Asked already and still waiting: pressing again changes nothing.
        if self.mode == Mode::CloseAsk {
            return;
        }
        if !self.settings.b("ask_before_close") {
            self.quit();
            return;
        }
        // Closed from the taskbar while minimised: the question must be seen.
        self.window.set_minimized(false);
        let (w, h) = self.size();
        let ask = format!("showClose({})", self.tabs.len());
        self.show_overlay(Mode::CloseAsk, (w - SIZE.0) / 2.0, (h - SIZE.1) / 2.0, SIZE.0, SIZE.1, ask);
        // Closing must still work if the question cannot be shown.
        if self.overlay.is_none() {
            self.quit();
        }
    }

    /// "Close" on the question.
    pub(crate) fn close_confirmed(&mut self, never: bool) {
        if self.mode != Mode::CloseAsk {
            return;
        }
        self.hide_overlay(false);
        if never {
            self.change_setting("ask_before_close", &serde_json::json!(false));
        }
        self.quit();
    }
}