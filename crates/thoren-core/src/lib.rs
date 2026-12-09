//! Thoren Antivirus engine.
//!
//! Everything that is not user interface lives here: paths and the locked-down data folder, settings,
//! the activity log, malware signatures, the scanner and its heuristics, Authenticode verification,
//! the encrypted quarantine, real-time protection, firewall / hosts-file control, process and service
//! management, the Windows security checkup, signed signature updates and the installer.
//!
//! The on-disk formats are identical to the 4.x C# version, so settings, signatures, history and
//! quarantined files carry over when upgrading.

pub mod blocklist;
pub mod browsers;
pub mod checkup;
pub mod defender;
pub mod fileio;
pub mod guard;
pub mod hardening;
pub mod history;
pub mod hosts;
pub mod installer;
pub mod log;
pub mod monitors;
pub mod network;
pub mod paths;
pub mod pe;
pub mod previous;
pub mod processes;
pub mod quarantine;
pub mod rewind;
pub mod scanner;
pub mod secrets;
pub mod services;
pub mod settings;
pub mod shell;
pub mod signature;
pub mod signatures;
pub mod startup;
pub mod trust;
pub mod updater;
pub mod web;
pub mod webcheck;
pub mod win;

pub use scanner::{Finding, ScanJob, Verdict};

/// Product name shown in windows, shortcuts and the Programs list.
pub const APP_NAME: &str = "Thoren Antivirus";
/// File name of the installed program.
pub const EXE_NAME: &str = "Thoren Antivirus.exe";
/// Thoren Browser, installed next to EXE_NAME.
pub const BROWSER_EXE: &str = "ThorenBrowser.exe";
/// Version shown to the user.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Loads everything the window or the service needs before it starts doing work.
pub fn init(role: paths::Role) -> anyhow::Result<()> {
    paths::set_role(role);
    paths::secure_data_dir()?;
    settings::load();
    signatures::load_async(None);
    settings::ConfigWatcher::start();
    Ok(())
}
