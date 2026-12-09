//! Scammers talk people into opening developer tools and pasting code that hands over their
//! accounts. Every time, opening them goes through a warning that cannot be clicked past at once,
//! until "never show again" is ticked (Settings brings it back). F12, the shortcuts, the menus and
//! "Inspect" all come here.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::{App, Mode};

/// The setting, kept where the right-click menu can read it.
static WARN: AtomicBool = AtomicBool::new(true);

/// How long the warning stays before it can be accepted (the card counts down the same time).
const READ: Duration = Duration::from_millis(3500);
const SIZE: (f64, f64) = (440.0, 280.0);

/// Printed in the console itself, where the pasting would happen.
const CONSOLE: &str = "console.log('%cSTOP!', 'color:#ff3b4e;font-size:56px;font-weight:900');\
console.log('%cIf someone told you to paste something here, it is a scam. It can steal your accounts and logins. Close this window.', 'font-size:17px;font-weight:700');";

pub fn warning_on() -> bool {
    WARN.load(Ordering::Relaxed)
}

pub fn set_warning(on: bool) {
    WARN.store(on, Ordering::Relaxed);
}

impl App {
    pub(crate) fn ask_devtools(&mut self) {
        if !self.settings.b("devtools_warning") {
            self.open_devtools();
            return;
        }
        let (w, h) = self.size();
        self.search_at = Instant::now();
        self.show_overlay(Mode::DevTools, (w - SIZE.0) / 2.0, (h - SIZE.1) / 2.0, SIZE.0, SIZE.1, "showDevWarn()".into());
    }

    /// "Open anyway" on the warning.
    pub(crate) fn accept_devtools(&mut self, never: bool) {
        if self.mode != Mode::DevTools || self.search_at.elapsed() < READ {
            return;
        }
        self.hide_overlay(true);
        if never {
            self.change_setting("devtools_warning", &serde_json::json!(false));
        }
        self.open_devtools();
    }

    fn open_devtools(&mut self) {
        if let Some(t) = self.active_tab() {
            t.view.open_devtools();
            let _ = t.view.evaluate_script(CONSOLE);
        }
    }
}
