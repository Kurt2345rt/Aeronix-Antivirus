//! Windows notifications (toasts) with Block / Allow buttons.
//!
//! Aeronix runs as administrator, and Windows does not reliably deliver toast button clicks from
//! the (normal-rights) notification centre to an elevated program. So the buttons open an
//! `aeronix:` link instead: Windows starts `Aeronix Antivirus.exe --toast "aeronix:block/<host>"`
//! without elevation, that small process writes the request to a per-user file, and the running
//! window picks it up. The window only acts on requests for sites it actually warned about.

use std::io::Write;
use std::path::PathBuf;

use windows::core::HSTRING;
use windows::Data::Xml::Dom::XmlDocument;
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
use winreg::enums::HKEY_CURRENT_USER;
use winreg::RegKey;

pub const AUMID: &str = "Aeronix.Antivirus";
const LOGO: &[u8] = include_bytes!("../../../assets/logo.png");

fn preview_suffix() -> &'static str {
    if cfg!(debug_assertions) && std::env::args().any(|a| a.starts_with("--data-dir=")) { ".Preview" } else { "" }
}

fn user_dir() -> PathBuf {
    aeronix_core::paths::local_app_data().join("AeronixAntivirus")
}

fn requests_file() -> PathBuf {
    user_dir().join(format!("requests{}.txt", preview_suffix()))
}

/// Registers the notification identity and the `aeronix:` link handler for this user.
pub fn register() {
    let hk = RegKey::predef(HKEY_CURRENT_USER);
    let _ = std::fs::create_dir_all(user_dir());
    let icon = user_dir().join("logo.png");
    let _ = std::fs::write(&icon, LOGO);
    if let Ok((k, _)) = hk.create_subkey(format!(r"Software\Classes\AppUserModelId\{AUMID}")) {
        let _ = k.set_value("DisplayName", &"Aeronix Antivirus");
        let _ = k.set_value("IconUri", &icon.display().to_string());
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut command = format!("\"{}\" --toast \"%1\"", exe.display());
        if let Some(d) = std::env::args().find(|a| a.starts_with("--data-dir=")).filter(|_| cfg!(debug_assertions)) {
            command.push_str(&format!(" \"{d}\""));
        }
        if let Ok((k, _)) = hk.create_subkey(r"Software\Classes\aeronix") {
            let _ = k.set_value("", &"URL:Aeronix Antivirus");
            let _ = k.set_value("URL Protocol", &"");
        }
        if let Ok((k, _)) = hk.create_subkey(r"Software\Classes\aeronix\shell\open\command") {
            let _ = k.set_value("", &command);
        }
    }
    let id = aeronix_core::win::wide(AUMID);
    unsafe {
        windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(id.as_ptr());
    }
}

/// Called in the small `--toast <link>` process: hands the click to the running window.
pub fn submit(link: &str) {
    let link: String = link.chars().filter(|c| !c.is_control()).take(300).collect();
    let _ = std::fs::create_dir_all(user_dir());
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(requests_file()) {
        let _ = writeln!(f, "{link}");
    }
}

/// Requests written since the last call, as (action, host).
pub fn take_requests() -> Vec<(String, String)> {
    let path = requests_file();
    let Ok(text) = std::fs::read_to_string(&path) else { return Vec::new() };
    let _ = std::fs::remove_file(&path);
    text.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("aeronix:")?.trim_start_matches('/');
            let (action, host) = rest.split_once('/')?;
            let host = aeronix_core::web::clean_host(host.trim_end_matches('/'))?;
            Some((action.to_lowercase(), host))
        })
        .collect()
}

fn esc(t: &str) -> String {
    t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

fn show_xml(xml: &str) -> windows::core::Result<()> {
    let doc = XmlDocument::new()?;
    doc.LoadXml(&HSTRING::from(xml))?;
    let toast = ToastNotification::CreateToastNotification(&doc)?;
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))?.Show(&toast)
}

/// "Dangerous website" notification with Block and Allow buttons. False when Windows refused it.
pub fn dangerous_site(host: &str, reason: &str, level: u8, block_target: &str) -> bool {
    let title = if level >= 2 { "Dangerous website detected" } else { "Suspicious website detected" };
    let h = esc(host);
    let xml = format!(
        r#"<toast launch="aeronix:open/{h}" activationType="protocol" duration="long">
  <visual>
    <binding template="ToastGeneric">
      <text>{title}</text>
      <text>{h}</text>
      <text>{reason}</text>
      <text placement="attribution">Aeronix web protection · Block stops {target} on this PC</text>
    </binding>
  </visual>
  <actions>
    <action content="Block site" activationType="protocol" arguments="aeronix:block/{h}"/>
    <action content="Allow" activationType="protocol" arguments="aeronix:allow/{h}"/>
  </actions>
  <audio src="ms-winsoundevent:Notification.Default"/>
</toast>"#,
        reason = esc(reason),
        target = esc(block_target),
    );
    match show_xml(&xml) {
        Ok(()) => true,
        Err(e) => {
            aeronix_core::log::write(format!("Windows notification could not be shown: {e}"));
            false
        }
    }
}

/// A plain notification (no buttons); clicking it opens Aeronix.
pub fn info(title: &str, text: &str) -> bool {
    let xml = format!(
        r#"<toast launch="aeronix:open/aeronix.app" activationType="protocol"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual></toast>"#,
        esc(title),
        esc(text)
    );
    show_xml(&xml).is_ok()
}
