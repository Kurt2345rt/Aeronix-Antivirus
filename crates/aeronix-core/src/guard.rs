//! Tamper protection: the service notices when the window is killed (rather than closed with Exit) and
//! when the installed program file is replaced.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use crate::{paths, processes, scanner, startup};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GuardAction {
    None,
    Alert,
    AlertAndRestart,
}

/// Decides what the service should do when the Aeronix window disappears.
/// A restart is only allowed when (a) the window was seen alive since the last restart, (b) the cooldown
/// has passed, and (c) fewer than `max_attempts` restarts happened without the window staying up for
/// `stable`. Together these make an endless kill/restart loop impossible.
pub struct Watchdog {
    pub stable: Duration,
    pub base_cooldown: Duration,
    pub max_cooldown: Duration,
    pub max_attempts: u32,
    seen: bool,
    alive_since: Option<Instant>,
    next_allowed: Option<Instant>,
    attempts: u32,
}

impl Default for Watchdog {
    fn default() -> Self {
        Self {
            stable: Duration::from_secs(300),
            base_cooldown: Duration::from_secs(30),
            max_cooldown: Duration::from_secs(900),
            max_attempts: 5,
            seen: false,
            alive_since: None,
            next_allowed: None,
            attempts: 0,
        }
    }
}

impl Watchdog {
    pub fn gave_up(&self) -> bool {
        self.attempts >= self.max_attempts
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    pub fn decide(&mut self, window_running: bool, clean_exit: impl FnOnce() -> bool, can_restart: impl FnOnce() -> bool, now: Instant) -> GuardAction {
        if window_running {
            if !self.seen {
                self.seen = true;
                self.alive_since = Some(now);
            } else if self.attempts > 0 && self.alive_since.map(|t| now.duration_since(t) >= self.stable).unwrap_or(false) {
                self.attempts = 0; // healthy again
                self.next_allowed = None;
            }
            return GuardAction::None;
        }
        if !self.seen {
            return GuardAction::None; // already handled this disappearance
        }
        self.seen = false;
        if clean_exit() {
            return GuardAction::None; // the user chose Exit, or Windows is shutting down
        }
        if !can_restart() || self.gave_up() || self.next_allowed.map(|t| now < t).unwrap_or(false) {
            return GuardAction::Alert;
        }
        self.attempts += 1;
        let secs = (self.base_cooldown.as_secs_f64() * 2f64.powi(self.attempts as i32 - 1)).min(self.max_cooldown.as_secs_f64());
        self.next_allowed = Some(now + Duration::from_secs_f64(secs));
        GuardAction::AlertAndRestart
    }
}

fn marker() -> PathBuf {
    paths::data_dir().join("ui.exit")
}
fn beat() -> PathBuf {
    paths::data_dir().join("ui.heartbeat")
}

fn stamp() -> String {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0).to_string()
}

fn age(p: &PathBuf) -> Option<Duration> {
    let m = std::fs::metadata(p).ok()?.modified().ok()?;
    Some(SystemTime::now().duration_since(m).unwrap_or_default())
}

/// The window records a deliberate exit so the service does not treat it as an attack.
pub fn mark_clean_exit() {
    let _ = std::fs::write(marker(), stamp());
}

pub fn clear_marker() {
    let _ = std::fs::remove_file(marker());
}

/// True if the window recorded a deliberate exit in the last minute. Always consumes the marker.
pub fn clean_exit_recent() -> bool {
    let fresh = age(&marker()).map(|a| a < Duration::from_secs(60)).unwrap_or(false);
    clear_marker();
    fresh
}

/// The window touches this file every few seconds; a frozen window stops doing so.
pub fn heartbeat() {
    let _ = std::fs::write(beat(), stamp());
}

pub fn heartbeat_fresh(within: Duration) -> bool {
    age(&beat()).map(|a| a <= within).unwrap_or(false)
}

/// The window runs in a user session; the service runs in session 0. A process without a heartbeat is hung.
pub fn window_running() -> bool {
    heartbeat_fresh(Duration::from_secs(30)) && processes::running_in_user_session(crate::EXE_NAME.trim_end_matches(".exe"))
}

pub fn user_signed_in() -> bool {
    processes::running_in_user_session("explorer")
}

/// Starts the window again in the signed-in user's session through the logon task.
pub fn restart_window() -> bool {
    startup::run_task()
}

// ---- integrity of the installed program ----

fn hash_file() -> PathBuf {
    paths::data_dir().join("selfhash.txt")
}

pub fn record_integrity(exe: &std::path::Path) {
    if let Some(h) = scanner::sha256(exe) {
        let _ = std::fs::write(hash_file(), h);
    }
}

pub fn verify_integrity(exe: &std::path::Path, expected: &str) -> Option<String> {
    match scanner::sha256(exe) {
        None => Some(format!("The Aeronix program file cannot be read: {}", exe.display())),
        Some(a) if a.eq_ignore_ascii_case(expected.trim()) => None,
        Some(_) => Some(format!("The Aeronix program file was changed after installation ({}). Reinstall from a copy you trust.", exe.display())),
    }
}

/// None when the installed copy matches the hash recorded at install time (or nothing was recorded).
pub fn check_installed() -> Option<String> {
    let exe = paths::installed_exe();
    let expected = std::fs::read_to_string(hash_file()).ok()?;
    if !exe.is_file() {
        return None;
    }
    verify_integrity(&exe, &expected)
}

// ---- links ----

/// Only the hash goes into the web address. The file itself is never uploaded.
pub fn virustotal(hash: &str) -> Option<String> {
    crate::hardening::is_sha256(hash).then(|| format!("https://www.virustotal.com/gui/file/{}", hash.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn watchdog_backs_off_and_gives_up() {
        let mut w = Watchdog::default();
        let mut t = Instant::now();
        let mut restarts = 0;
        for _ in 0..20 {
            w.decide(true, || false, || true, t);
            t += Duration::from_secs(1);
            if w.decide(false, || false, || true, t) == GuardAction::AlertAndRestart {
                restarts += 1;
            }
            t += Duration::from_secs(2000);
        }
        assert_eq!(restarts, 5);
        assert!(w.gave_up());
    }
    #[test]
    fn clean_exit_is_ignored() {
        let mut w = Watchdog::default();
        let t = Instant::now();
        w.decide(true, || false, || true, t);
        assert_eq!(w.decide(false, || true, || true, t), GuardAction::None);
    }
}
