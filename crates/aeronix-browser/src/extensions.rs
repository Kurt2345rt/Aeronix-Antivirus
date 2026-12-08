//! Browser extensions, using the engine's own support. Off until you turn it on. An extension is
//! added from an unpacked folder (one with a manifest.json), copied into the browser's own folder
//! so a later change to the original cannot slip in unnoticed.
//!
//! An extension can read and change the pages you visit, so adding one always asks first, and the
//! question is a Windows box that no page can click.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use tao::event_loop::EventLoopProxy;
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::{take_pwstr, BrowserExtensionEnableCompletedHandler, BrowserExtensionRemoveCompletedHandler, ProfileAddBrowserExtensionCompletedHandler, ProfileGetBrowserExtensionsCompletedHandler};
use windows::core::{Interface, BOOL, HSTRING, PWSTR};
use wry::WebViewExtWindows;

use crate::{store, App, Ev};

/// What a folder says about itself.
#[derive(Debug, PartialEq)]
struct Manifest {
    name: String,
    /// The page its button or its settings would open.
    page: String,
    everywhere: bool,
}

fn manifest(folder: &Path) -> Option<Manifest> {
    let text = std::fs::read_to_string(folder.join("manifest.json")).ok()?;
    let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    let name = v.get("name")?.as_str()?.to_string();
    v.get("manifest_version")?.as_u64()?;
    let page = ["/action/default_popup", "/browser_action/default_popup", "/options_ui/page", "/options_page"]
        .iter()
        .find_map(|p| v.pointer(p).and_then(Value::as_str))
        .unwrap_or("")
        .trim_start_matches('/')
        .to_string();
    let wide = |list: Option<&Value>| list.and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).any(|p| p == "<all_urls>" || p.contains("*://*/"));
    let everywhere = wide(v.get("host_permissions")) || wide(v.get("permissions"))
        || v.get("content_scripts").and_then(Value::as_array).into_iter().flatten().any(|s| wide(s.get("matches")));
    Some(Manifest { name, page, everywhere })
}

/// Our copies, one folder each.
fn home() -> PathBuf {
    store::browser_dir().join("extensions")
}

fn copy_tree(from: &Path, to: &Path, left: &mut u64) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &target, left)?;
        } else if kind.is_file() {
            // Extensions are small; this stops a wrong folder (such as Downloads) early.
            *left = left.checked_sub(entry.metadata()?.len()).ok_or_else(|| std::io::Error::other("too big"))?;
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn profile(core: &ICoreWebView2) -> Option<ICoreWebView2Profile7> {
    unsafe { core.cast::<ICoreWebView2_13>().ok()?.Profile().ok()?.cast().ok() }
}

/// Extension ids and the page each one opens, remembered when it was added.
fn pages_file() -> PathBuf {
    home().join("pages.json")
}

fn pages() -> serde_json::Map<String, Value> {
    std::fs::read(pages_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

unsafe fn id_of(e: &ICoreWebView2BrowserExtension) -> String {
    let mut p = PWSTR::null();
    if e.Id(&mut p).is_ok() { take_pwstr(p) } else { String::new() }
}

/// Reads the installed extensions and hands the list to the settings tab. `then` may first act on
/// the one with the given id.
fn list(core: &ICoreWebView2, tab: u32, proxy: EventLoopProxy<Ev>, then: Option<(String, &'static str)>) {
    let Some(profile) = profile(core) else {
        let _ = proxy.send_event(Ev::Extensions(tab, json!({"error": "This PC's web engine is too old for extensions."})));
        return;
    };
    let again = core.clone();
    let handler = ProfileGetBrowserExtensionsCompletedHandler::create(Box::new(move |result, found| {
        result?;
        let Some(found) = found else { return Ok(()) };
        let known = pages();
        let mut out = Vec::new();
        unsafe {
            let mut count = 0u32;
            found.Count(&mut count)?;
            for i in 0..count {
                let e = found.GetValueAtIndex(i)?;
                let id = id_of(&e);
                let mut name = PWSTR::null();
                let mut on = BOOL::default();
                e.Name(&mut name)?;
                e.IsEnabled(&mut on)?;
                let name = take_pwstr(name);
                if let Some((_, what)) = then.as_ref().filter(|(wanted, _)| *wanted == id) {
                    let (core, proxy) = (again.clone(), proxy.clone());
                    if *what == "remove" {
                        let done = BrowserExtensionRemoveCompletedHandler::create(Box::new(move |_| {
                            list(&core, tab, proxy.clone(), None);
                            Ok(())
                        }));
                        e.Remove(&done)?;
                    } else {
                        let done = BrowserExtensionEnableCompletedHandler::create(Box::new(move |_| {
                            list(&core, tab, proxy.clone(), None);
                            Ok(())
                        }));
                        e.Enable(!on.as_bool(), &done)?;
                    }
                    return Ok(());
                }
                // The engine's own built-in ones are not yours to manage.
                if known.contains_key(&id) {
                    out.push(json!({"id": id, "name": name, "on": on.as_bool(), "page": known.get(&id).and_then(Value::as_str).unwrap_or("")}));
                }
            }
        }
        let _ = proxy.send_event(Ev::Extensions(tab, json!({"list": out})));
        Ok(())
    }));
    unsafe {
        let _ = profile.GetBrowserExtensions(&handler);
    }
}

impl App {
    /// Commands from the settings page.
    pub(crate) fn extension_command(&mut self, tab: u32, cmd: &str, v: &Value) {
        if !self.extensions_on {
            self.tab_script(tab, "window.extList && extList({off: true})");
            return;
        }
        let core = self.chrome.webview();
        let id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        match cmd {
            "ext-list" => list(&core, tab, self.proxy.clone(), None),
            "ext-toggle" => list(&core, tab, self.proxy.clone(), Some((id, "toggle"))),
            "ext-remove" => {
                if crate::ask("Remove this extension?") {
                    list(&core, tab, self.proxy.clone(), Some((id, "remove")));
                }
            }
            "ext-open" => {
                if let Some(page) = pages().get(&id).and_then(Value::as_str).filter(|p| !p.is_empty()) {
                    if id.chars().all(|c| c.is_ascii_lowercase()) {
                        let url = format!("chrome-extension://{id}/{page}");
                        self.open_tab(&url, false);
                    }
                }
            }
            "ext-add" => self.add_extension(tab),
            _ => {}
        }
    }

    fn add_extension(&mut self, tab: u32) {
        let Some(folder) = rfd::FileDialog::new().set_title("Choose the extension's folder (it has manifest.json in it)").pick_folder() else { return };
        let Some(m) = manifest(&folder) else {
            crate::message_box("That folder is not an extension: it has no usable manifest.json.\n\nIf you downloaded a .zip, unzip it first.");
            return;
        };
        let reach = if m.everywhere { "It can read and change EVERY website you visit, including what you type there." } else { "It can read and change the websites it asks for." };
        if !crate::ask(&format!("Add \"{}\"?\n\n{reach}\n\nOnly add extensions you got from someone you trust.", m.name)) {
            return;
        }
        self.install_extension(tab, &folder, m.page);
    }

    /// The part after you said yes.
    pub(crate) fn install_extension(&mut self, tab: u32, folder: &Path, page: String) {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        let copy = home().join(stamp.to_string());
        let mut left = 200 * 1024 * 1024;
        if copy_tree(folder, &copy, &mut left).is_err() {
            let _ = std::fs::remove_dir_all(&copy);
            crate::message_box("The extension could not be copied. Is the folder very big?");
            return;
        }
        let core = self.chrome.webview();
        let Some(profile) = profile(&core) else { return };
        let (again, proxy) = (core.clone(), self.proxy.clone());
        let handler = ProfileAddBrowserExtensionCompletedHandler::create(Box::new(move |result, added| {
            match (result, added) {
                (Ok(()), Some(e)) => {
                    let mut known = pages();
                    known.insert(unsafe { id_of(&e) }, json!(page));
                    let _ = std::fs::write(pages_file(), Value::Object(known).to_string());
                    list(&again, tab, proxy.clone(), None);
                }
                _ => {
                    let _ = proxy.send_event(Ev::Extensions(tab, json!({"error": "The engine could not load that extension."})));
                }
            }
            Ok(())
        }));
        unsafe {
            if profile.AddBrowserExtension(&HSTRING::from(copy.as_os_str()), &handler).is_err() {
                crate::message_box("The extension could not be loaded.");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_is_read_and_its_reach_noticed() {
        let dir = std::env::temp_dir().join(format!("aeronix-ext-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(manifest(&dir), None);
        std::fs::write(dir.join("manifest.json"), r#"{"manifest_version":3,"name":"Test","action":{"default_popup":"/p.html"},"content_scripts":[{"matches":["<all_urls>"],"js":["a.js"]}]}"#).unwrap();
        assert_eq!(manifest(&dir), Some(Manifest { name: "Test".into(), page: "p.html".into(), everywhere: true }));
        std::fs::write(dir.join("manifest.json"), r#"{"manifest_version":3,"name":"Small","host_permissions":["https://a.test/*"]}"#).unwrap();
        assert_eq!(manifest(&dir), Some(Manifest { name: "Small".into(), page: String::new(), everywhere: false }));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
