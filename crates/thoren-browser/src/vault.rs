//! Saved passwords.
//!
//! Safety rules, in order of importance:
//! * Nothing is ever filled by itself. You click the key in the toolbar, then pick the account.
//! * A password is only filled on the exact origin (https, host and port) it was saved on.
//! * Pages cannot ask for a password. They can only trigger the "Save password?" question, for
//!   their own origin, which is taken from the browser and never from the page's message.
//! * The file is encrypted by Windows for your account (DPAPI). Another account, or a copy of the
//!   file on another PC, cannot read it. A program already running as you could, as in any browser.
//! * The Passwords page lists sites and names only after Windows Hello says yes, is sent one password
//!   at a time when you press Show, and locks again when you leave it or after five minutes.
//! * Private tabs never offer to save.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};

use crate::hello::Unlock;
use crate::{item, pages, sep, App, Mode, SETTINGS};

/// Added to the top frame of every page. It speaks only when you yourself press Enter or click a
/// button in a form with a filled password box.
pub const SCRIPT: &str = r#"
(() => {
  if (window !== window.top) return;
  const shown = (e) => e.getClientRects().length > 0;
  const isName = (i) => /^(text|email|tel)$/.test(i.type) && i.value && (i.type === 'email' || /username|email/.test(i.autocomplete) || /user|e-?mail|login|identifier/i.test(i.name + ' ' + i.id));
  const offer = (scope) => {
    const filled = [...(scope || document).querySelectorAll('input[type=password]')].filter((p) => p.value && shown(p));
    if (!filled.length) {
      // Sites that ask for the name first and the password on the next screen.
      const name = [...(scope || document).querySelectorAll('input')].find((i) => shown(i) && isName(i));
      if (name && name.value.length <= 200) try { window.ipc.postMessage(JSON.stringify({ cmd: 'pw-user', user: name.value })); } catch (error) {}
      return;
    }
    const pass = filled[filled.length - 1].value;
    const all = [...(filled[0].form || document).querySelectorAll('input')];
    let user = '';
    for (let i = all.indexOf(filled[0]) - 1; i >= 0; i--) {
      if (/^(text|email|tel)$/.test(all[i].type) && all[i].value) { user = all[i].value; break; }
    }
    if (pass.length > 200 || user.length > 200) return;
    try { window.ipc.postMessage(JSON.stringify({ cmd: 'pw-offer', user, pass })); } catch (error) {}
  };
  addEventListener('submit', (e) => { if (e.isTrusted) offer(e.target); }, true);
  addEventListener('keydown', (e) => { if (e.isTrusted && e.key === 'Enter' && e.target && (e.target.type === 'password' || (e.target.tagName === 'INPUT' && isName(e.target)))) offer(e.target.form); }, true);
  addEventListener('click', (e) => {
    const button = e.isTrusted && e.target.closest && e.target.closest('button, input[type=submit], input[type=button], [role=button]');
    if (button) offer(button.form);
  }, true);
})();
"#;

#[derive(Clone, PartialEq, Debug)]
pub struct Login {
    pub origin: String,
    pub user: String,
    pub pass: String,
}

#[derive(Default)]
struct Vault {
    logins: Vec<Login>,
    /// Origins you chose "Never" for.
    never: Vec<String>,
}

/// Where a password may be saved and filled: https, or a server on this PC.
pub fn origin_of(url: &str) -> Option<String> {
    if pages::is_internal(url) {
        return None;
    }
    let u = url::Url::parse(url).ok()?;
    let host = u.host_str()?;
    let safe = u.scheme() == "https" || (u.scheme() == "http" && matches!(host, "localhost" | "127.0.0.1" | "[::1]"));
    safe.then(|| u.origin().ascii_serialization())
}

fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr() as *mut u8 }
}

/// Takes over a buffer Windows allocated.
unsafe fn taken(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
    std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
    LocalFree(Some(HLOCAL(out.pbData.cast())));
    bytes
}

const PURPOSE: &[u8] = b"Thoren Browser passwords";

fn seal(plain: &[u8], purpose: &[u8]) -> Option<Vec<u8>> {
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(&blob(plain), PCWSTR::null(), Some(&blob(purpose)), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).ok()?;
        Some(taken(out))
    }
}

fn open(sealed: &[u8], purpose: &[u8]) -> Option<Vec<u8>> {
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(&blob(sealed), None, Some(&blob(purpose)), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).ok()?;
        Some(taken(out))
    }
}

fn file() -> PathBuf {
    crate::store::browser_dir().join("passwords.dat")
}

fn parse(plain: &[u8]) -> Option<Vault> {
    let v: Value = serde_json::from_slice(plain).ok()?;
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    Some(Vault {
        logins: v.get("logins")?.as_array()?.iter().map(|l| Login { origin: text(l, "origin"), user: text(l, "user"), pass: text(l, "pass") }).collect(),
        never: v.get("never").and_then(Value::as_array).into_iter().flatten().filter_map(|n| n.as_str().map(str::to_string)).collect(),
    })
}

fn pack(v: &Vault) -> Vec<u8> {
    json!({"logins": v.logins.iter().map(|l| json!({"origin": l.origin, "user": l.user, "pass": l.pass})).collect::<Vec<_>>(), "never": v.never}).to_string().into_bytes()
}

/// The file's contents, and whether it was still sealed under the earlier name.
fn unseal(sealed: &[u8]) -> Option<(Vec<u8>, bool)> {
    match open(sealed, PURPOSE) {
        Some(plain) => Some((plain, false)),
        None => open(sealed, thoren_core::previous::BROWSER_PASSWORDS).map(|plain| (plain, true)),
    }
}

/// Read fresh each time, so two windows never overwrite each other. None when the file is there
/// but cannot be read: then nothing is written over it.
fn load() -> Option<Vault> {
    match std::fs::read(file()) {
        Ok(sealed) => {
            let (plain, earlier) = unseal(&sealed)?;
            let v = parse(&plain)?;
            if earlier {
                save(&v); // sealed again under this name
            }
            Some(v)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Vault::default()),
        Err(_) => None,
    }
}

fn save(v: &Vault) -> bool {
    let _ = std::fs::create_dir_all(crate::store::browser_dir());
    let Some(sealed) = seal(&pack(v), PURPOSE) else { return false };
    let tmp = file().with_extension("new");
    std::fs::write(&tmp, sealed).is_ok() && std::fs::rename(&tmp, file()).is_ok()
}

/// How many accounts are saved for each origin, without keeping any password in memory. Re-read
/// only when the file changes.
fn counts() -> Vec<(String, usize)> {
    type Cache = Option<(Option<SystemTime>, Vec<(String, usize)>)>;
    static CACHE: Mutex<Cache> = Mutex::new(None);
    let changed = std::fs::metadata(file()).and_then(|m| m.modified()).ok();
    let mut cache = CACHE.lock().unwrap();
    if let Some((when, list)) = &*cache {
        if *when == changed {
            return list.clone();
        }
    }
    let mut list: Vec<(String, usize)> = Vec::new();
    for l in load().unwrap_or_default().logins {
        match list.iter_mut().find(|(o, _)| *o == l.origin) {
            Some((_, n)) => *n += 1,
            None => list.push((l.origin, 1)),
        }
    }
    *cache = Some((changed, list.clone()));
    list
}

pub fn count_for(url: &str) -> usize {
    let Some(origin) = origin_of(url) else { return 0 };
    counts().into_iter().find(|(o, _)| *o == origin).map_or(0, |(_, n)| n)
}

/// Puts one account into the page. The origin is checked again inside the page, so a page that
/// moved on in the meantime gets nothing.
fn fill_script(l: &Login) -> String {
    format!(
        "(()=>{{if(location.origin!=={origin})return;const shown=(e)=>e.getClientRects().length>0&&!e.disabled&&!e.readOnly;\
         const set=(e,v)=>{{Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,v);e.dispatchEvent(new Event('input',{{bubbles:true}}));e.dispatchEvent(new Event('change',{{bubbles:true}}))}};\
         const pw=[...document.querySelectorAll('input[type=password]')].find(shown);const all=[...(pw&&pw.form||document).querySelectorAll('input')];\
         let name=null;for(let i=(pw?all.indexOf(pw):all.length)-1;i>=0;i--){{if(/^(text|email|tel)$/.test(all[i].type)&&shown(all[i])){{name=all[i];break}}}}\
         if(name&&{user})set(name,{user});if(pw){{set(pw,{pass});pw.focus()}}}})()",
        origin = json!(l.origin),
        user = json!(l.user),
        pass = json!(l.pass),
    )
}

/// How long the Passwords page stays open after Windows Hello said yes.
const VIEW_FOR: Duration = Duration::from_secs(5 * 60);

fn host(origin: &str) -> &str {
    origin.split("://").nth(1).unwrap_or(origin)
}

/// The other sites saved with this same password.
fn elsewhere(logins: &[Login], origin: &str, pass: &str) -> Vec<String> {
    let mut sites: Vec<String> = Vec::new();
    for l in logins.iter().filter(|l| l.pass == pass && l.origin != origin) {
        let site = host(&l.origin).to_string();
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    sites
}

/// "a.com", or "a.com and 2 more".
fn named(sites: &[String]) -> String {
    match sites {
        [] => String::new(),
        [one] => one.clone(),
        [one, rest @ ..] => format!("{one} and {} more", rest.len()),
    }
}

/// Easy to guess: short, one kind of character without being long, or one everybody tries.
fn weak(password: &str) -> bool {
    const COMMON: &[&str] = &["password", "password1", "password123", "12345678", "123456789", "1234567890", "qwerty123", "iloveyou", "11111111", "abc12345", "admin123", "letmein1", "welcome1"];
    let length = password.chars().count();
    length < 8 || COMMON.contains(&password.to_lowercase().as_str()) || (length < 12 && (password.chars().all(|c| c.is_ascii_digit()) || password.chars().all(|c| c.is_ascii_lowercase())))
}

/// For the safety check: how many saved passwords are weak, and how many are also used on another
/// site. Only these two numbers leave this file.
fn health(logins: &[Login]) -> (usize, usize) {
    let reused = logins.iter().filter(|l| logins.iter().any(|o| o.pass == l.pass && o.origin != l.origin)).count();
    (logins.iter().filter(|l| weak(&l.pass)).count(), reused)
}

impl App {
    /// A page says a sign-in form was sent. Ask before keeping anything.
    pub(crate) fn password_typed(&mut self, tab: u32, page: &str, v: &Value) {
        if !self.settings.b("save_passwords") {
            return;
        }
        let Some(private) = self.tab_index(tab).map(|i| self.tabs[i].private) else { return };
        let Some(origin) = origin_of(page) else { return };
        let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let mut login = Login { origin, user: text("user"), pass: text("pass") };
        if private || login.pass.is_empty() {
            return;
        }
        // The name typed on the screen before.
        if login.user.is_empty() {
            if let Some((t, o, user, at)) = &self.pw_user {
                if *t == tab && *o == login.origin && at.elapsed() < VIEW_FOR {
                    login.user = user.clone();
                }
            }
        }
        let Some(vault) = load() else { return };
        // No name at all, as on a "change password" form: with one account here, it is that one.
        if login.user.is_empty() {
            let here: Vec<&Login> = vault.logins.iter().filter(|l| l.origin == login.origin).collect();
            if let [only] = here.as_slice() {
                login.user = only.user.clone();
            }
        }
        if self.pw_offer.as_ref() == Some(&login) || vault.never.contains(&login.origin) || vault.logins.contains(&login) {
            return;
        }
        let old = vault.logins.iter().find(|l| l.origin == login.origin && l.user == login.user);
        let site = host(&login.origin).to_string();
        let who = if login.user.is_empty() { String::new() } else { format!(" for {}", login.user) };
        let (title, text) = match old {
            Some(old) => {
                let others = elsewhere(&vault.logins, &login.origin, &old.pass);
                let also = if others.is_empty() { String::new() } else { format!(" The old one is also saved for {}: change it there too.", named(&others)) };
                ("Update password?", format!("{site}{who} has a new password.{also}"))
            }
            None => {
                let others = elsewhere(&vault.logins, &login.origin, &login.pass);
                let also = if others.is_empty() { " It is encrypted on this PC.".to_string() } else { format!(" You already use this password on {}.", named(&others)) };
                ("Save password?", format!("{site}{who}.{also}"))
            }
        };
        let update = old.is_some();
        self.pw_offer = Some(login);
        let buttons: &[(&str, &str)] = if update { &[("pw-save", "Update"), ("close", "Keep old one")] } else { &[("pw-save", "Save"), ("pw-never", "Never here"), ("close", "Not now")] };
        self.ask_bar(title, &text, buttons);
    }

    /// A user name sent without a password: kept in memory for the password screen that follows.
    pub(crate) fn password_name(&mut self, tab: u32, page: &str, v: &Value) {
        let Some(origin) = origin_of(page) else { return };
        let user = v.get("user").and_then(Value::as_str).unwrap_or("");
        if self.settings.b("save_passwords") && !user.is_empty() && user.len() <= 200 {
            self.pw_user = Some((tab, origin, user.to_string(), Instant::now()));
        }
    }

    /// The answer to "Save password?".
    pub(crate) fn password_answer(&mut self, answer: &str) {
        let Some(login) = self.pw_offer.take() else { return };
        self.hide_overlay(true);
        let Some(mut vault) = load() else { return };
        if answer == "pw-never" {
            vault.never.push(login.origin);
        } else {
            vault.logins.retain(|l| !(l.origin == login.origin && l.user == login.user));
            vault.logins.push(login);
        }
        if !save(&vault) {
            crate::message_box("The password could not be saved.");
        }
        self.last_state.clear();
        self.push_state();
    }

    /// The accounts saved for the page in front.
    pub(crate) fn password_menu(&mut self, x: f64, y: f64) {
        let Some(origin) = self.active_tab().and_then(|t| origin_of(&t.url)) else { return };
        let mut items = vec![json!({"head": "Fill sign-in"})];
        for l in load().unwrap_or_default().logins.iter().filter(|l| l.origin == origin) {
            let name = if l.user.is_empty() { "Password only" } else { &l.user };
            items.push(item("pw-fill", &l.user, name, ""));
        }
        items.push(sep());
        items.push(item("pw-manage", "", "Manage passwords", ""));
        self.show_menu(items, x, y);
    }

    pub(crate) fn password_fill(&mut self, user: &str) {
        let Some((tab, origin)) = self.active_tab().and_then(|t| Some((t.id, origin_of(&t.url)?))) else { return };
        self.unlock_then(Unlock::Fill { tab, origin, user: user.to_string() });
    }

    /// Fills one account, if the tab is still on the site it was chosen for.
    pub(crate) fn password_put(&mut self, tab: u32, origin: &str, user: &str) {
        let still = self.tab_index(tab).and_then(|i| origin_of(&self.tabs[i].url));
        if still.as_deref() != Some(origin) {
            return;
        }
        if let Some(l) = load().unwrap_or_default().logins.iter().find(|l| l.origin == origin && l.user == user) {
            self.tab_script(tab, &fill_script(l));
        }
    }

    fn passwords_open(&self, tab: u32) -> bool {
        self.pw_view.is_some_and(|(t, since)| t == tab && since.elapsed() < VIEW_FOR)
    }

    /// Windows Hello said yes: the Passwords page of that tab may see the list.
    pub(crate) fn password_view(&mut self, tab: u32) {
        self.pw_view = Some((tab, Instant::now()));
        self.password_list(tab);
    }

    /// Hands something to the settings page, and only to it.
    fn to_passwords_page(&self, tab: u32, call: String) {
        if self.tab_index(tab).is_some_and(|i| self.tabs[i].url.starts_with(SETTINGS)) {
            self.tab_script(tab, &format!("if(location.hostname==='thoren.settings'){{{call}}}"));
        }
    }

    fn password_list(&mut self, tab: u32) {
        let Some(vault) = load() else { return };
        let open = self.passwords_open(tab);
        let logins: Vec<Value> = if open {
            vault.logins.iter().map(|l| json!({"origin": l.origin, "user": l.user, "also": elsewhere(&vault.logins, &l.origin, &l.pass)})).collect()
        } else {
            Vec::new()
        };
        let list = json!({"locked": !open, "count": vault.logins.len(), "logins": logins, "never": vault.never});
        self.to_passwords_page(tab, format!("window.pwList && pwList({list})"));
    }

    /// Commands from the settings page.
    pub(crate) fn password_settings(&mut self, tab: u32, cmd: &str, v: &Value) {
        let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (origin, user) = (text("origin"), text("user"));
        if cmd == "pw-unlock" {
            self.unlock_then(Unlock::View { tab });
            return;
        }
        if cmd == "pw-lock" {
            self.pw_view = None;
        }
        let Some(mut vault) = load() else { return };
        if cmd == "pw-health" {
            let (weak, reused) = health(&vault.logins);
            let found = json!({"saved": vault.logins.len(), "weak": weak, "reused": reused});
            self.tab_script(tab, &format!("window.safety && safety({found})"));
            return;
        }
        match cmd {
            "pw-show" if self.passwords_open(tab) => {
                if let Some(l) = vault.logins.iter().find(|l| l.origin == origin && l.user == user) {
                    let shown = json!({"origin": l.origin, "user": l.user, "pass": l.pass});
                    self.to_passwords_page(tab, format!("window.pwShown && pwShown({shown})"));
                }
                return;
            }
            "pw-delete" if self.passwords_open(tab) => vault.logins.retain(|l| !(l.origin == origin && l.user == user)),
            "pw-allow" => vault.never.retain(|n| *n != origin),
            _ => {}
        }
        if matches!(cmd, "pw-delete" | "pw-allow") {
            save(&vault);
            self.last_state.clear();
            self.push_state();
        }
        self.password_list(tab);
    }
    /// A small question in the corner. It never takes the keyboard from the page.
    pub(crate) fn ask_bar(&mut self, title: &str, text: &str, buttons: &[(&str, &str)]) {
        let (w, _) = self.size();
        let (e, top) = (self.edge(), self.top_h());
        let o = json!({"title": title, "text": text, "buttons": buttons.iter().map(|(cmd, label)| json!({"cmd": cmd, "label": label})).collect::<Vec<_>>()});
        self.show_overlay(Mode::Notice, w - e - 376.0, e + top + 8.0, 360.0, 150.0, format!("showAsk({o})"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_safe_origins_keep_passwords() {
        assert_eq!(origin_of("https://Example.com/login?x=1").as_deref(), Some("https://example.com"));
        assert_eq!(origin_of("https://example.com:8443/").as_deref(), Some("https://example.com:8443"));
        assert_eq!(origin_of("http://localhost:3000/").as_deref(), Some("http://localhost:3000"));
        for bad in ["http://example.com/", "file:///c:/a.html", "https://thoren.settings/", "data:text/html,x", "nonsense"] {
            assert_eq!(origin_of(bad), None, "{bad}");
        }
        // A look-alike or a sub domain is a different origin.
        assert_ne!(origin_of("https://login.example.com/"), origin_of("https://example.com/"));
        assert_ne!(origin_of("https://example.com.evil.test/"), origin_of("https://example.com/"));
    }

    #[test]
    fn windows_seals_and_opens_the_file() {
        let v = Vault { logins: vec![Login { origin: "https://a.test".into(), user: "me".into(), pass: "s3cret \"quoted\"".into() }], never: vec!["https://b.test".into()] };
        let sealed = seal(&pack(&v), PURPOSE).expect("sealed");
        assert!(!sealed.windows(6).any(|w| w == b"s3cret"), "the password is readable in the file");
        let back = parse(&open(&sealed, PURPOSE).expect("opened")).expect("parsed");
        assert_eq!(back.logins, v.logins);
        assert_eq!(back.never, v.never);
        let mut broken = sealed;
        let end = broken.len() - 1;
        broken[end] ^= 1;
        assert!(open(&broken, PURPOSE).is_none(), "a changed file must not open");
    }

    #[test]
    fn passwords_saved_under_the_earlier_name_still_open() {
        let old = seal(b"kept", thoren_core::previous::BROWSER_PASSWORDS).expect("sealed");
        assert_eq!(unseal(&old), Some((b"kept".to_vec(), true)));
        let new = seal(b"kept", PURPOSE).expect("sealed");
        assert_eq!(unseal(&new), Some((b"kept".to_vec(), false)));
    }

    #[test]
    fn the_safety_check_counts_weak_and_reused() {
        for p in ["abc", "1234567890", "Password123", "sunshine", "98765432101"] {
            assert!(weak(p), "{p}");
        }
        for p in ["correct horse battery", "Tr0ub4dor&3x", "123456789012x"] {
            assert!(!weak(p), "{p}");
        }
        let l = |origin: &str, pass: &str| Login { origin: origin.into(), user: "me".into(), pass: pass.into() };
        assert_eq!(health(&[l("https://a.test", "Same-long-one-1"), l("https://b.test", "Same-long-one-1"), l("https://c.test", "abc")]), (1, 2));
        assert_eq!(health(&[l("https://a.test", "Same-long-one-1"), l("https://a.test", "Same-long-one-1")]), (0, 0), "twice on one site is not reuse");
    }

    #[test]
    fn filling_checks_the_origin_and_quotes_the_password() {
        let l = |origin: &str, pass: &str| Login { origin: origin.into(), user: "me".into(), pass: pass.into() };
        let all = [l("https://a.test", "same"), l("https://b.test", "same"), l("https://c.test", "same"), l("https://d.test", "other")];
        assert_eq!(elsewhere(&all, "https://a.test", "same"), ["b.test", "c.test"]);
        assert_eq!(named(&elsewhere(&all, "https://a.test", "same")), "b.test and 1 more");
        let js = fill_script(&Login { origin: "https://a.test".into(), user: "</script>".into(), pass: "x');alert(1);//".into() });
        assert!(js.starts_with("(()=>{if(location.origin!==\"https://a.test\")return;"));
        assert!(js.contains(r#""x');alert(1);//""#));
    }
}
