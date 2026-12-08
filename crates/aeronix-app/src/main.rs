//! Aeronix Antivirus.
//!
//!   (no arguments)     main window with tray icon
//!   --background       start minimised to the tray (used by the logon task)
//!   --tray             sign-in launcher from the Run key (Task Manager > Startup apps): starts
//!                      the elevated logon task and exits, without asking for elevation itself
//!   --service          run as the Windows protection service (started by the SCM)
//!   --toast <link>     a click on a notification button (aeronix:block/<site>): passed to the
//!                      running window, without elevation
//!   --setup            setup wizard (also chosen when the file name contains "Setup")
//!   --uninstall        uninstall wizard (`--quiet` removes without asking)
//!   --data-dir=<dir>   debug builds only: use another data folder, for previewing without admin rights

#![windows_subsystem = "windows"]

mod icons;
mod service;
mod toast;
mod tray;
mod ui;
mod wizard;

slint::include_modules!();

use aeronix_core::{hardening, paths};

pub fn message_box(title: &str, text: &str, error: bool) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK};
    let t = aeronix_core::win::wide(title);
    let m = aeronix_core::win::wide(text);
    unsafe { MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), MB_OK | if error { MB_ICONERROR } else { MB_ICONINFORMATION }) };
}

/// Release builds run elevated. The manifest no longer forces that (see build.rs), so ask for it
/// here: relaunch through the UAC prompt with the same arguments. Returns true when this process
/// should simply exit.
fn elevate_if_needed(args: &[String]) -> bool {
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    if cfg!(debug_assertions) || hardening::is_elevated() {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else { return false };
    let params = args
        .iter()
        .map(|a| if a.is_empty() || a.contains([' ', '\t', '"']) { format!("\"{}\"", a.replace('"', "\\\"")) } else { a.clone() })
        .collect::<Vec<_>>()
        .join(" ");
    let verb = aeronix_core::win::wide("runas");
    let file = aeronix_core::win::wide(&exe.display().to_string());
    let par = aeronix_core::win::wide(&params);
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = par.as_ptr();
    info.nShow = SW_SHOWNORMAL;
    // If the user declines the prompt there is nothing to run: exit either way.
    unsafe { ShellExecuteExW(&mut info) };
    true
}

fn main() {
    // Before anything else loads a DLL.
    hardening::apply();
    #[cfg(has_browser)]
    aeronix_core::installer::set_browser_payload(include_bytes!(env!("AERONIX_BROWSER_BIN")));

    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |a: &str| args.iter().any(|x| x.eq_ignore_ascii_case(a));

    if has("--service") {
        service::run();
        return;
    }
    if let Some(i) = args.iter().position(|a| a.eq_ignore_ascii_case("--toast")) {
        if let Some(link) = args.get(i + 1) {
            toast::submit(link);
        }
        return;
    }
    if has("--tray") {
        // Started by Windows at sign-in from the Run key. Hand over to the elevated logon task,
        // which opens Aeronix in the tray without a UAC prompt.
        if !aeronix_core::startup::run_task() {
            let _ = elevate_if_needed(&["--background".to_string()]);
        }
        return;
    }
    if elevate_if_needed(&args) {
        return;
    }

    if cfg!(debug_assertions) {
        if let Some(d) = args.iter().find_map(|a| a.strip_prefix("--data-dir=")) {
            paths::set_data_dir_override(Some(std::path::PathBuf::from(d)));
        }
    }

    let exe_name = std::env::current_exe().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase())).unwrap_or_default();
    let result = if has("--uninstall") {
        wizard::run_uninstall(has("--quiet"))
    } else if has("--setup") || exe_name.contains("setup") {
        wizard::run_setup()
    } else {
        ui::run(has("--background"))
    };
    if let Err(e) = result {
        message_box("Aeronix Antivirus", &format!("Aeronix could not start:\n\n{e:#}"), true);
    }
}
