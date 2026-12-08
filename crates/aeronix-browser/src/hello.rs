//! The Windows Hello lock for saved passwords: your face, finger or PIN before they are shown, before
//! one is filled (if you turn the lock on), and before the lock itself is changed. Windows draws that question; the browser only
//! hears yes or no. Anything but a clear yes counts as no.

use std::time::{Duration, Instant};

use serde_json::json;
use tao::platform::windows::WindowExtWindows;
use windows::core::HSTRING;
use windows::Security::Credentials::UI::{UserConsentVerificationResult as Result_, UserConsentVerifier, UserConsentVerifierAvailability};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows_future::IAsyncOperation;

use crate::{App, Ev};

/// How long one yes lasts for filling.
const OPEN_FOR: Duration = Duration::from_secs(5 * 60);

/// What is waiting for the answer.
#[derive(Clone, Debug, PartialEq)]
pub enum Unlock {
    Fill { tab: u32, origin: String, user: String },
    /// Seeing the saved sign-ins on the Passwords page of this tab.
    View { tab: u32 },
    SetLock(bool),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Answer {
    Yes,
    No,
    NotSetUp,
}

#[derive(Default)]
pub struct Lock {
    /// Windows is asking right now.
    asking: bool,
    open_until: Option<Instant>,
}

impl Lock {
    /// Whether this may go ahead without asking. Seeing the passwords and changing the lock always ask.
    fn allows(&self, what: &Unlock, locked: bool, now: Instant) -> bool {
        !matches!(what, Unlock::SetLock(_) | Unlock::View { .. }) && (!locked || self.open_until.is_some_and(|until| now < until))
    }
}

fn ask_windows(window: isize, why: &str) -> windows::core::Result<Answer> {
    if UserConsentVerifier::CheckAvailabilityAsync()?.join()? != UserConsentVerifierAvailability::Available {
        return Ok(Answer::NotSetUp);
    }
    let interop = windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
    let asked: IAsyncOperation<Result_> = unsafe { interop.RequestVerificationForWindowAsync(HWND(window as *mut _), &HSTRING::from(why))? };
    Ok(match asked.join()? {
        Result_::Verified => Answer::Yes,
        Result_::DeviceNotPresent | Result_::NotConfiguredForUser | Result_::DisabledByPolicy => Answer::NotSetUp,
        _ => Answer::No,
    })
}

/// Waits for Windows, so it is only called from a thread of its own.
fn answer(window: isize, why: &str) -> Answer {
    // Development builds only: automated tests answer for Windows.
    #[cfg(debug_assertions)]
    if let Ok(test) = std::env::var("AERONIX_HELLO") {
        return match test.as_str() {
            "yes" => Answer::Yes,
            "setup" => Answer::NotSetUp,
            _ => Answer::No,
        };
    }
    unsafe {
        let started = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
        let heard = ask_windows(window, why).unwrap_or(Answer::No);
        if started {
            CoUninitialize();
        }
        heard
    }
}

impl App {
    /// Does it at once when the lock allows, and otherwise asks Windows first.
    pub(crate) fn unlock_then(&mut self, what: Unlock) {
        if self.lock.allows(&what, self.settings.b("password_lock"), Instant::now()) {
            self.unlocked(what);
            return;
        }
        if std::mem::replace(&mut self.lock.asking, true) {
            return;
        }
        let why = match &what {
            Unlock::Fill { .. } => "Fill your saved password",
            Unlock::View { .. } => "Show your saved passwords",
            Unlock::SetLock(true) => "Lock your saved passwords in Aeronix Browser",
            Unlock::SetLock(false) => "Remove the lock on your saved passwords",
        };
        let (window, proxy) = (self.window.hwnd() as isize, self.proxy.clone());
        std::thread::spawn(move || {
            let heard = answer(window, why);
            let _ = proxy.send_event(Ev::Hello(what, heard));
        });
    }

    pub(crate) fn hello_answered(&mut self, what: Unlock, heard: Answer) {
        self.lock.asking = false;
        match heard {
            Answer::Yes => {
                self.lock.open_until = Some(Instant::now() + OPEN_FOR);
                self.unlocked(what);
            }
            Answer::No => self.refresh_pages(),
            Answer::NotSetUp => {
                crate::message_box("Windows Hello is not set up on this PC.\n\nOpen Windows Settings, then Accounts, then Sign-in options, and add a PIN, your face or your fingerprint. Then try again.");
                self.refresh_pages();
            }
        }
    }

    fn unlocked(&mut self, what: Unlock) {
        match what {
            Unlock::Fill { tab, origin, user } => self.password_put(tab, &origin, &user),
            Unlock::View { tab } => self.password_view(tab),
            Unlock::SetLock(on) => {
                if self.settings.set_any("password_lock", &json!(on)) {
                    // Turning it on does not leave the passwords open.
                    if on {
                        self.lock.open_until = None;
                    }
                    self.apply_settings();
                    self.refresh_pages();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "asks the real Windows (it shows nothing on screen)"]
    fn windows_knows_about_hello() {
        println!("Windows Hello here: {:?}", UserConsentVerifier::CheckAvailabilityAsync().unwrap().join().unwrap());
        windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>().unwrap();
    }

    #[test]
    fn the_lock_asks_when_it_should() {
        let now = Instant::now();
        let show = Unlock::Fill { tab: 1, origin: "https://a.test".into(), user: "me".into() };
        let mut lock = Lock::default();
        assert!(lock.allows(&show, false, now), "no lock, no question");
        assert!(!lock.allows(&show, true, now));
        lock.open_until = Some(now + OPEN_FOR);
        assert!(lock.allows(&show, true, now));
        assert!(!lock.allows(&show, true, now + OPEN_FOR), "it closes again");
        for locked in [true, false] {
            assert!(!lock.allows(&Unlock::View { tab: 1 }, locked, now), "seeing them always asks");
        }
        for on in [true, false] {
            assert!(!lock.allows(&Unlock::SetLock(on), true, now), "changing the lock always asks");
            assert!(!lock.allows(&Unlock::SetLock(on), false, now));
        }
    }
}
