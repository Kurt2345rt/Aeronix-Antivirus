//! Pop out video: the video on the page moves into a small window that stays above everything,
//! so it can be watched while you play a game or use another tab. Asking again puts it back.

use serde_json::{json, Value};
use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
use windows::core::HSTRING;
use wry::WebViewExtWindows;

use crate::{item, pages, App, Ev};

/// Takes the video that is playing, and of those the biggest on screen.
const SCRIPT: &str = r#"(async () => {
  if (document.pictureInPictureElement) { await document.exitPictureInPicture(); return 'back'; }
  const area = (v) => { const r = v.getBoundingClientRect(); return r.width * r.height; };
  const videos = [...document.querySelectorAll('video')].filter((v) => v.readyState > 0 && v.videoWidth);
  videos.sort((a, b) => (a.paused - b.paused) || (area(b) - area(a)));
  if (!videos.length) return 'none';
  videos[0].disablePictureInPicture = false;
  try { await videos[0].requestPictureInPicture(); return 'out'; } catch (e) { return 'refused'; }
})()"#;

/// What the script said, from the engine's reply.
fn answer(reply: &str) -> String {
    serde_json::from_str::<Value>(reply).ok().and_then(|v| v["result"]["value"].as_str().map(str::to_string)).unwrap_or_default()
}

impl App {
    pub(crate) fn pop_out_video(&mut self) {
        let Some(t) = self.active_tab() else { return };
        let id = t.id;
        if pages::is_internal(&t.url) {
            self.popped_out(id, "none");
            return;
        }
        let proxy = self.proxy.clone();
        // Browsers only allow this after a click. The click was on our menu, so we say so.
        let args = json!({"expression": SCRIPT, "userGesture": true, "awaitPromise": true, "returnByValue": true}).to_string();
        let done = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |_, reply| {
            let _ = proxy.send_event(Ev::PopOut(id, answer(&reply)));
            Ok(())
        }));
        unsafe {
            let _ = t.view.webview().CallDevToolsProtocolMethod(&HSTRING::from("Runtime.evaluate"), &HSTRING::from(args), &done);
        }
    }

    pub(crate) fn popped_out(&mut self, id: u32, what: &str) {
        let why = match what {
            // That tab is not put to sleep, even if its video has no sound.
            "out" => {
                self.popped = id;
                return;
            }
            "back" => {
                self.popped = 0;
                return;
            }
            "none" => "No video found on this page. Start the video first.",
            _ => "This site does not allow its video to pop out.",
        };
        let items = vec![json!({"head": "Pop out video"}), json!({"note": why}), crate::sep(), item("none", "", "OK", "")];
        let (w, top) = (self.size().0, self.edge() + self.top_h());
        self.show_menu(items, (w - 244.0) / 2.0, top + 8.0);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_what_the_page_answered() {
        assert_eq!(super::answer(r#"{"result":{"type":"string","value":"out"}}"#), "out");
        assert_eq!(super::answer(r#"{"exceptionDetails":{}}"#), "");
    }
}
