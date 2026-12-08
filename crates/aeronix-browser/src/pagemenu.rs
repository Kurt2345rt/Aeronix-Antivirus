//! What the right-click menu on a page adds to the engine's own (back, reload, save, print,
//! copy, paste, spelling, inspect), and the features behind those rows: translating, QR codes,
//! casting, blocking an element and pasting where a site forbids it.

use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::{json, Value};
use tao::event_loop::EventLoopProxy;
use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::{take_pwstr, ContextMenuRequestedEventHandler, CustomItemSelectedEventHandler};
use windows::core::{Interface, BOOL, HSTRING, PWSTR};
use windows::Win32::Foundation::{HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};

use crate::{pages, shields, store, tabtools, App, Ev, Mode};

/// Added to the top frame of every page: tells the browser the page is there and what language
/// it says it is in.
pub const SCRIPT: &str = r#"
(() => {
  if (window !== window.top) return;
  const tell = () => {
    const m = document.querySelector('meta[http-equiv="content-language" i]');
    const lang = (document.documentElement && document.documentElement.lang) || (m && m.content) || '';
    try { window.ipc.postMessage(JSON.stringify({ cmd: 'page-ready', lang: String(lang).slice(0, 20) })); } catch (error) {}
  };
  if (document.readyState === 'loading') addEventListener('DOMContentLoaded', tell, { once: true });
  else tell();
})();
"#;

/// Languages that can be translated from and into.
pub const LANGUAGES: &[(&str, &str)] = &[
    ("en", "English"), ("tl", "Filipino"), ("es", "Spanish"), ("fr", "French"), ("de", "German"), ("it", "Italian"), ("pt", "Portuguese"),
    ("nl", "Dutch"), ("ru", "Russian"), ("pl", "Polish"), ("tr", "Turkish"), ("ar", "Arabic"), ("hi", "Hindi"), ("id", "Indonesian"),
    ("vi", "Vietnamese"), ("th", "Thai"), ("ja", "Japanese"), ("ko", "Korean"), ("zh", "Chinese"),
];

pub const LANGUAGE_CODES: &[&str] = &["en", "tl", "es", "fr", "de", "it", "pt", "nl", "ru", "pl", "tr", "ar", "hi", "id", "vi", "th", "ja", "ko", "zh"];

fn language_name(code: &str) -> Option<&'static str> {
    LANGUAGES.iter().find(|(c, _)| *c == code).map(|(_, n)| *n)
}

/// "fr-CA" and "FR" are French; "fil" is Filipino.
fn primary(lang: &str) -> String {
    let p = lang.split(['-', '_', ',']).next().unwrap_or("").trim().to_lowercase();
    if p == "fil" { "tl".into() } else { p }
}

fn encoded(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

fn google_code(to: &str) -> &str {
    if to == "zh" { "zh-CN" } else { to }
}

/// Google's translated copy of a web page. Google fetches the page itself, so it does not see
/// anything you are signed in to.
pub fn translate_page_url(page: &str, to: &str) -> String {
    format!("https://translate.google.com/translate?sl=auto&tl={}&u={}", google_code(to), encoded(page))
}

pub fn translate_text_url(text: &str, to: &str) -> String {
    let text: String = text.chars().take(3000).collect();
    format!("https://translate.google.com/?sl=auto&tl={}&op=translate&text={}", google_code(to), encoded(&text))
}

/// Whether highlighted text is a web address worth a "Go to" row.
fn as_address(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() || t.len() > 2000 || t.contains(char::is_whitespace) {
        return None;
    }
    if store::is_web_url(t) {
        return Some(t.to_string());
    }
    let host = t.split(['/', '?', '#']).next()?;
    let (name, end) = host.rsplit_once('.')?;
    (!name.is_empty() && !name.contains('@') && end.len() >= 2 && end.chars().all(|c| c.is_ascii_alphabetic())).then(|| format!("https://{t}"))
}

fn short(text: &str, max: usize) -> String {
    let t: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() > max { format!("{}\u{2026}", t.chars().take(max).collect::<String>()) } else { t }
}

/// Adds our rows just above "Inspect".
pub fn watch(core: &ICoreWebView2, id: u32, language: String, proxy: EventLoopProxy<Ev>) {
    let Ok(core11) = core.cast::<ICoreWebView2_11>() else { return };
    let Ok(env) = core.cast::<ICoreWebView2_2>().and_then(|c| unsafe { c.Environment() }).and_then(|e| e.cast::<ICoreWebView2Environment9>()) else { return };
    let handler = ContextMenuRequestedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else { return Ok(()) };
        unsafe {
            let items = args.MenuItems()?;
            let target = args.ContextMenuTarget()?;
            let flag = |get: &dyn Fn(*mut BOOL) -> windows::core::Result<()>| {
                let mut b = BOOL::default();
                get(&mut b).is_ok() && b.as_bool()
            };
            let text = |get: &dyn Fn(*mut PWSTR) -> windows::core::Result<()>| {
                let mut p = PWSTR::null();
                if get(&mut p).is_ok() { take_pwstr(p) } else { String::new() }
            };
            let link = if flag(&|b| target.HasLinkUri(b)) { text(&|p| target.LinkUri(p)) } else { String::new() };
            let selection = if flag(&|b| target.HasSelection(b)) { text(&|p| target.SelectionText(p)) } else { String::new() };
            let editable = flag(&|b| target.IsEditable(b));
            let words = target.cast::<ICoreWebView2ContextMenuTarget>().ok().filter(|_| !link.is_empty()).map(|t| text(&|p| t.LinkText(p))).unwrap_or_default();
            let page = text(&|p| target.PageUri(p));
            let web_page = store::is_web_url(&page) && !pages::is_internal(&page);

            // (what to do, what with, the label). An empty action is a dividing line.
            let mut rows: Vec<(&'static str, String, String)> = Vec::new();
            if store::is_web_url(&link) && !pages::is_internal(&link) {
                rows.push(("newtab", link.clone(), "Open link in new tab".into()));
                rows.push(("private", link.clone(), "Open link in private tab".into()));
                rows.push(("later", link.clone(), "Save link to reading list".into()));
                rows.push(("clean", link.clone(), "Copy clean link".into()));
            }
            if !selection.trim().is_empty() {
                rows.push(("", String::new(), String::new()));
                match as_address(&selection) {
                    Some(address) => rows.push(("newtab", address.clone(), format!("Go to {}", short(&address, 44)))),
                    None => rows.push(("search", selection.chars().take(500).collect(), format!("Search for \u{201c}{}\u{201d}", short(&selection, 28)))),
                }
                rows.push(("translate-text", selection.clone(), format!("Translate selection to {language}")));
            }
            if editable {
                rows.push(("forcepaste", String::new(), "Paste even if the site blocks it".into()));
            }
            if link.is_empty() && selection.is_empty() && !editable && web_page {
                rows.push(("deep", String::new(), "Deep scan this page with Aeronix".into()));
                rows.push(("", String::new(), String::new()));
                rows.push(("translate", page.clone(), format!("Translate page to {language}")));
                rows.push(("later-page", page.clone(), "Read this page later".into()));
                rows.push(("qr", page.clone(), "Create QR code for this page".into()));
                rows.push(("cast", String::new(), "Cast to a TV or phone\u{2026}".into()));
                rows.push(("", String::new(), String::new()));
                rows.push(("block", String::new(), "Block an element\u{2026}".into()));
                rows.push(("unblock", page.clone(), "Show blocked elements again".into()));
                rows.push(("source", page.clone(), "View page source".into()));
            }
            // Scanning comes first in the whole menu, so it is easy to find: the link under the
            // pointer (highlighted or not), or else a highlighted address.
            let scan = if store::is_web_url(&link) && !pages::is_internal(&link) {
                Some((json!({"url": link, "text": words}), "Scan link with Aeronix"))
            } else {
                as_address(&selection).map(|a| (json!({"url": a}), "Scan this address with Aeronix"))
            };

            let mut count = 0u32;
            items.Count(&mut count)?;
            let mut at = count;
            for i in 0..count {
                let item = items.GetValueAtIndex(i)?;
                if text(&|p| item.Name(p)) == "inspectElement" {
                    // Above the line that comes before "Inspect".
                    at = i.saturating_sub(1);
                }
            }
            if !rows.is_empty() {
                rows.insert(0, ("", String::new(), String::new()));
            }
            let mut placed: Vec<(u32, &'static str, String, String)> = rows.into_iter().map(|(action, arg, label)| {
                at += 1;
                (at - 1, action, arg, label)
            }).collect();
            if let Some((what, label)) = scan {
                // Beside it, saving the same address: a blue link keeps its words as the name.
                let name = short(if words.trim().is_empty() { &selection } else { &words }, 60);
                let keep = json!({"url": what["url"], "title": if as_address(&name).is_some() { String::new() } else { name }});
                placed.push((0, "check", what.to_string(), label.into()));
                placed.push((1, "mysite", keep.to_string(), "Add to my sites".into()));
                placed.push((2, "", String::new(), String::new()));
            }
            for (index, action, arg, label) in placed {
                let kind = if action.is_empty() { COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_SEPARATOR } else { COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_COMMAND };
                let item = env.CreateContextMenuItem(&HSTRING::from(label), None, kind)?;
                if !action.is_empty() {
                    let proxy = proxy.clone();
                    let chosen = CustomItemSelectedEventHandler::create(Box::new(move |_, _| {
                        let _ = proxy.send_event(Ev::PageMenu(id, action, arg.clone()));
                        Ok(())
                    }));
                    let mut token = 0i64;
                    item.add_CustomItemSelected(&chosen, &mut token)?;
                }
                items.InsertValueAtIndex(index, &item)?;
            }
            // "Inspect" opens developer tools, so it goes through the same warning.
            if crate::devwarn::warning_on() {
                let mut now = 0u32;
                items.Count(&mut now)?;
                for i in 0..now {
                    let item = items.GetValueAtIndex(i)?;
                    if text(&|p| item.Name(p)) != "inspectElement" {
                        continue;
                    }
                    let ours = env.CreateContextMenuItem(&HSTRING::from("Inspect"), None, COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_COMMAND)?;
                    let proxy = proxy.clone();
                    let chosen = CustomItemSelectedEventHandler::create(Box::new(move |_, _| {
                        let _ = proxy.send_event(Ev::PageMenu(id, "devtools", String::new()));
                        Ok(())
                    }));
                    let mut token = 0i64;
                    ours.add_CustomItemSelected(&chosen, &mut token)?;
                    items.RemoveValueAtIndex(i)?;
                    items.InsertValueAtIndex(i, &ours)?;
                    break;
                }
            }
        }
        Ok(())
    }));
    let mut token = 0i64;
    unsafe {
        let _ = core11.add_ContextMenuRequested(&handler, &mut token);
    }
}

// ---------------------------------------------------------------- the clipboard

const UNICODE_TEXT: u32 = 13;

pub fn clipboard_text() -> Option<String> {
    unsafe {
        OpenClipboard(None).ok()?;
        let text = GetClipboardData(UNICODE_TEXT).ok().and_then(|h| {
            let memory = HGLOBAL(h.0);
            let units = GlobalSize(memory) / 2;
            let start = GlobalLock(memory) as *const u16;
            if start.is_null() {
                return None;
            }
            let all = std::slice::from_raw_parts(start, units.min(200_000));
            let end = all.iter().position(|c| *c == 0).unwrap_or(all.len());
            let text = String::from_utf16_lossy(&all[..end]);
            let _ = GlobalUnlock(memory);
            Some(text)
        });
        let _ = CloseClipboard();
        text
    }
}

pub fn set_clipboard(text: &str) {
    let units: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let Ok(memory) = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2) else { return };
        let to = GlobalLock(memory) as *mut u16;
        if to.is_null() {
            return;
        }
        std::ptr::copy_nonoverlapping(units.as_ptr(), to, units.len());
        let _ = GlobalUnlock(memory);
        if OpenClipboard(None).is_ok() {
            let _ = EmptyClipboard();
            let _ = SetClipboardData(UNICODE_TEXT, Some(HANDLE(memory.0)));
            let _ = CloseClipboard();
        }
    }
}

// ---------------------------------------------------------------- blocked elements

fn blocked_file() -> PathBuf {
    store::browser_dir().join("blocked-elements.json")
}

fn blocked() -> HashMap<String, Vec<String>> {
    let Ok(bytes) = std::fs::read(blocked_file()) else { return HashMap::new() };
    let Ok(Value::Object(map)) = serde_json::from_slice(&bytes) else { return HashMap::new() };
    map.into_iter().map(|(host, list)| (host, list.as_array().into_iter().flatten().filter_map(|s| s.as_str().filter(|s| safe_selector(s)).map(str::to_string)).collect())).collect()
}

fn save_blocked(map: &HashMap<String, Vec<String>>) {
    let _ = std::fs::create_dir_all(store::browser_dir());
    let _ = std::fs::write(blocked_file(), json!(map).to_string());
}

/// A selector that stays inside its own style rule.
fn safe_selector(s: &str) -> bool {
    !s.is_empty() && s.len() <= 400 && !s.contains(['{', '}', '<', '@', ';']) && !s.chars().any(char::is_control)
}

/// Hover to see what would go, click to hide it, Esc to stop.
const PICKER: &str = r#"
(() => {
  if (window.__axPicking) return;
  window.__axPicking = true;
  const box = document.createElement('div');
  box.style.cssText = 'position:fixed;z-index:2147483647;pointer-events:none;border:2px solid #ff4d6d;background:#ff4d6d33;border-radius:4px;top:0;left:0;width:0;height:0';
  const tip = document.createElement('div');
  tip.style.cssText = 'position:fixed;z-index:2147483647;pointer-events:none;left:50%;bottom:18px;transform:translateX(-50%);background:#151a2c;color:#fff;font:13px Segoe UI,sans-serif;padding:9px 16px;border-radius:20px;white-space:nowrap';
  tip.textContent = 'Click what you want to hide. Esc to cancel.';
  document.documentElement.append(box, tip);
  const selector = (el) => {
    if (el.id) return '#' + CSS.escape(el.id);
    const path = [];
    while (el && el !== document.body && el !== document.documentElement && path.length < 5) {
      let part = el.tagName.toLowerCase() + [...el.classList].slice(0, 2).map((c) => '.' + CSS.escape(c)).join('');
      const parent = el.parentElement;
      if (parent) {
        const same = [...parent.children].filter((c) => c.tagName === el.tagName);
        if (same.length > 1) part += ':nth-of-type(' + (same.indexOf(el) + 1) + ')';
      }
      path.unshift(part);
      if (parent && parent.id) { path.unshift('#' + CSS.escape(parent.id)); break; }
      el = parent;
    }
    return path.join(' > ');
  };
  const done = () => {
    removeEventListener('mousemove', move, true); removeEventListener('click', pick, true); removeEventListener('keydown', key, true);
    box.remove(); tip.remove(); window.__axPicking = false;
  };
  const move = (e) => {
    const r = e.target.getBoundingClientRect();
    Object.assign(box.style, { left: r.left + 'px', top: r.top + 'px', width: r.width + 'px', height: r.height + 'px' });
  };
  const pick = (e) => {
    e.preventDefault(); e.stopImmediatePropagation();
    if (e.isTrusted && e.target !== document.body && e.target !== document.documentElement) {
      const s = selector(e.target);
      e.target.style.setProperty('display', 'none', 'important');
      try { window.ipc.postMessage(JSON.stringify({ cmd: 'block-element', selector: s })); } catch (error) {}
    }
    done();
  };
  const key = (e) => { if (e.key === 'Escape') { e.preventDefault(); done(); } };
  addEventListener('mousemove', move, true); addEventListener('click', pick, true); addEventListener('keydown', key, true);
})();
"#;

fn hide_script(selectors: &[String]) -> String {
    let css: String = selectors.iter().map(|s| format!("{s}{{display:none!important}}\n")).collect();
    format!("(()=>{{let s=document.getElementById('aeronix-blocked');if(!s){{s=document.createElement('style');s.id='aeronix-blocked';(document.head||document.documentElement).append(s)}}s.textContent={}}})()", json!(css))
}

// ---------------------------------------------------------------- the actions

impl App {
    pub(crate) fn page_menu(&mut self, tab: u32, action: &str, arg: &str) {
        let Some(private) = self.tab_index(tab).map(|i| self.tabs[i].private) else { return };
        let to = self.settings.s("translate_to").to_string();
        match action {
            "newtab" => self.open_tab_from(arg, private, false, false, Some(tab)),
            "private" => self.open_tab(arg, true),
            "later" => self.read_later(arg, ""),
            "later-page" => {
                let title = self.tab_index(tab).map(|i| self.tabs[i].title.clone()).unwrap_or_default();
                self.read_later(arg, &title);
            }
            "clean" => set_clipboard(&tabtools::clean_link(arg)),
            "devtools" => self.ask_devtools(),
            "mysite" => {
                if let Ok(what) = serde_json::from_str::<Value>(arg) {
                    self.add_my_site(what["url"].as_str().unwrap_or(""), what["title"].as_str().unwrap_or(""));
                }
            }
            "check" => {
                if let Ok(mut what) = serde_json::from_str::<Value>(arg) {
                    what["asked"] = true.into();
                    self.check_link(tab, &what);
                }
            }
            "search" => {
                let url = self.settings.search_url(arg);
                self.open_tab_from(&url, private, false, true, None);
            }
            "translate-text" => self.open_tab_from(&translate_text_url(arg, &to), private, false, true, None),
            "translate" => self.load_in(tab, &translate_page_url(arg, &to)),
            "deep" => self.deep_scan_page(tab),
            "qr" => self.show_qr(arg),
            "cast" => self.open_cast(),
            "source" => self.open_tab_from(&format!("view-source:{arg}"), private, false, true, None),
            "forcepaste" => {
                if let Some(text) = clipboard_text() {
                    // Typed in by the engine itself, so the page's "no pasting" rule never runs.
                    self.tab_script(tab, &format!("document.execCommand('insertText',false,{})", json!(text)));
                }
            }
            "block" => {
                self.picking = Some(tab);
                self.tab_script(tab, PICKER);
            }
            "unblock" => {
                let mut map = blocked();
                if map.remove(&shields::host_of(arg)).is_some() {
                    save_blocked(&map);
                    if let Some(i) = self.tab_index(tab) {
                        let _ = self.tabs[i].view.reload();
                    }
                }
            }
            _ => {}
        }
    }

    /// "Add to my sites" on a link. Asks first when that site is there already.
    pub(crate) fn add_my_site(&mut self, link: &str, title: &str) {
        // A "you are leaving" link is saved as the page it leads to.
        let url = crate::privacy::real(link);
        if !store::is_web_url(&url) || pages::is_internal(&url) {
            return;
        }
        let name = |u: &str| shields::host_of(u).trim_start_matches("www.").to_string();
        let site = name(&url);
        let plain = |u: &str| u.trim_end_matches('/').to_string();
        if self.settings.shortcuts.iter().any(|s| plain(&s.url) == plain(&url)) {
            self.ask_bar("Already saved", &format!("That page of {site} is already in My sites."), &[("site-no", "OK")]);
        } else if self.settings.shortcuts.iter().any(|s| name(&s.url) == site) {
            self.site_offer = Some((url, title.to_string()));
            self.ask_bar(&format!("You already have {site}"), "Save this link as well?", &[("site-yes", "Save it too"), ("site-no", "Do not save")]);
        } else {
            self.save_my_site(&url, title);
        }
    }

    fn save_my_site(&mut self, url: &str, title: &str) {
        if !self.settings.save_shortcut("", title, url) {
            self.ask_bar("Not added", "My sites is full. Remove one on the new tab page first.", &[("site-no", "OK")]);
            return;
        }
        if self.settings.s("newtab_sites") != "shortcuts" {
            self.change_setting("newtab_sites", &json!("shortcuts"));
        }
        self.lists_changed();
        let site = shields::host_of(url);
        self.ask_bar("Added to My sites", &format!("{site} is now on your new tab page."), &[("site-no", "OK")]);
    }

    pub(crate) fn site_answer(&mut self, answer: &str) {
        self.hide_overlay(true);
        if let Some((url, title)) = self.site_offer.take().filter(|_| answer == "site-yes") {
            self.save_my_site(&url, &title);
        }
    }

    /// The picker's answer. Taken only from the tab you started it on.
    pub(crate) fn element_blocked(&mut self, tab: u32, page: &str, v: &Value) {
        if self.picking != Some(tab) {
            return;
        }
        self.picking = None;
        let selector = v.get("selector").and_then(Value::as_str).unwrap_or("");
        let host = shields::host_of(page);
        if host.is_empty() || !safe_selector(selector) {
            return;
        }
        let mut map = blocked();
        let list = map.entry(host).or_default();
        if !list.iter().any(|s| s == selector) && list.len() < 200 {
            list.push(selector.to_string());
            save_blocked(&map);
        }
    }

    /// A page finished building: hide what you blocked on it, and offer to translate it.
    pub(crate) fn page_ready(&mut self, tab: u32, page: &str, v: &Value) {
        let host = shields::host_of(page);
        if let Some(list) = blocked().get(&host).filter(|l| !l.is_empty()) {
            self.tab_script(tab, &hide_script(list));
        }
        let from = primary(v.get("lang").and_then(Value::as_str).unwrap_or(""));
        let to = self.settings.s("translate_to").to_string();
        let Some(name) = language_name(&from) else { return };
        let Some(private) = self.tab_index(tab).map(|i| self.tabs[i].private) else { return };
        if !self.settings.b("translate_offer") || tab != self.active || from == to || !store::is_web_url(page) || pages::is_internal(page)
            || host.ends_with("translate.goog") || host.starts_with("translate.google.") || self.translate_no.contains(&host)
        {
            return;
        }
        // Addresses with a "?" part can carry sign-in codes: those are only sent if you say so.
        if !private && !page.contains('?') && self.settings.s("translate_always").split(',').any(|l| l == from) {
            self.load_in(tab, &translate_page_url(page, &to));
            return;
        }
        if !matches!(self.mode, Mode::None | Mode::LinkTip | Mode::Notice) || self.pw_offer.is_some() {
            return;
        }
        self.translate_offer = Some((tab, page.to_string(), from));
        let into = language_name(&to).unwrap_or("English");
        self.ask_bar(
            "Translate this page?",
            &format!("It is in {name}. Translating to {into} sends the page's address to Google."),
            &[("tr-yes", "Translate"), ("tr-always", "Always"), ("tr-no", "No")],
        );
    }

    pub(crate) fn translate_answer(&mut self, answer: &str) {
        let Some((tab, page, from)) = self.translate_offer.take() else { return };
        self.hide_overlay(true);
        if answer == "tr-no" {
            self.translate_no.insert(shields::host_of(&page));
            return;
        }
        if answer == "tr-always" {
            let mut list: Vec<&str> = self.settings.s("translate_always").split(',').filter(|l| !l.is_empty() && *l != from).collect();
            list.push(&from);
            let list = list.join(",");
            self.change_setting("translate_always", &json!(list));
        }
        let to = self.settings.s("translate_to").to_string();
        self.load_in(tab, &translate_page_url(&page, &to));
    }

    pub(crate) fn show_qr(&mut self, page: &str) {
        let Some(picture) = crate::qr::svg(page) else {
            crate::message_box("This address is too long for a QR code.");
            return;
        };
        let (w, _) = self.size();
        let (e, top) = (self.edge(), self.top_h());
        let o = json!({"svg": picture, "url": page});
        self.show_overlay(Mode::Prompt, (w / 2.0 - 160.0).max(e), e + top + 12.0, 320.0, 404.0, format!("showQr({o})"));
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translating_quotes_the_address() {
        assert_eq!(translate_page_url("https://a.test/x?q=1&b=2", "zh"), "https://translate.google.com/translate?sl=auto&tl=zh-CN&u=https%3A%2F%2Fa.test%2Fx%3Fq%3D1%26b%3D2");
        assert_eq!(primary("fr-CA"), "fr");
        assert_eq!(primary("fil"), "tl");
        assert_eq!(LANGUAGES.len(), LANGUAGE_CODES.len());
        assert!(LANGUAGES.iter().zip(LANGUAGE_CODES).all(|((a, _), b)| a == b));
    }

    #[test]
    fn highlighted_addresses_are_told_apart_from_words() {
        assert_eq!(as_address("example.com/page").as_deref(), Some("https://example.com/page"));
        assert_eq!(as_address(" https://a.test/ ").as_deref(), Some("https://a.test/"));
        for words in ["hello world", "e.g", "me@example.com", "3.14"] {
            assert_eq!(as_address(words), None, "{words}");
        }
    }

    #[test]
    fn selectors_cannot_leave_their_rule() {
        assert!(safe_selector("div.ad > span:nth-of-type(2)"));
        for bad in ["a{}body", "x;@import", ""] {
            assert!(!safe_selector(bad), "{bad}");
        }
    }
}
