//! The reading list: pages saved to read later, shown in the side panel next to the bookmarks.

use crate::{pages, store, App};

impl App {
    /// Saves a page for later, and says so on the page in front.
    pub(crate) fn read_later(&mut self, url: &str, title: &str) {
        if self.settings.read_later(title, url) {
            self.lists_changed();
            self.page_hint("Added to your reading list.");
        }
    }

    /// The same for the page of a tab. Takes it off again if it is already waiting.
    pub(crate) fn toggle_reading(&mut self, id: u32) {
        let Some((url, title)) = self.tabs.iter().find(|t| t.id == id).map(|t| (t.url.clone(), t.title.clone())) else { return };
        if self.settings.in_reading(&url) {
            self.settings.forget_reading(&url);
            self.lists_changed();
        } else {
            self.read_later(&url, &title);
        }
    }

    /// Whether a page can go on the list.
    pub(crate) fn can_read_later(url: &str) -> bool {
        store::is_web_url(url) && !pages::is_internal(url)
    }

    /// A button in the side panel.
    pub(crate) fn reading_command(&mut self, cmd: &str, url: &str) {
        match cmd {
            "reading-add" => self.toggle_reading(self.active),
            "reading-open" => {
                self.settings.set_read(url, true);
                self.lists_changed();
                if store::is_web_url(url) {
                    self.navigate_active(url);
                }
            }
            "reading-read" | "reading-unread" => {
                self.settings.set_read(url, cmd == "reading-read");
                self.lists_changed();
            }
            "reading-remove" => {
                self.settings.forget_reading(url);
                self.lists_changed();
            }
            _ => {}
        }
    }
}
