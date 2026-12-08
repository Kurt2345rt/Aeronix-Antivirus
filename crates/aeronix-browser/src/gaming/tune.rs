//! Auto tune: keeps the limiters from making video and pages lag. Once a second gaming mode tells
//! it which pages are making sound and how much of the processor the browser used.
//!
//! - While a video or music plays, the processor limit is lifted, and the page playing it gets full
//!   network speed and is not put to sleep.
//! - While you are using the browser and it keeps running into the processor limit, the limit is
//!   raised in steps, and lowered again once things are calm. Never while you are in another program.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

use windows::core::HSTRING;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{CreateEventW, OpenEventW, SYNCHRONIZATION_SYNCHRONIZE};

/// Sound this many looks in a row is a video or music, not the ping of a message.
const STEADY: u32 = 2;
/// How long after the sound stops a page still counts as playing: a pause, buffering, the next one.
const LINGER: Duration = Duration::from_secs(30);
/// A page that played this recently is not put to sleep to save memory.
const REMEMBER: Duration = Duration::from_secs(600);
/// Seconds against the limit before it is raised, seconds of calm before it comes back down, and
/// by how many percentage points.
const HOT: u32 = 3;
const CALM: u32 = 20;
const STEP: u32 = 15;

#[derive(Default)]
struct Heard {
    streak: u32,
    last: Option<Instant>,
}

#[derive(Default)]
pub struct Tune {
    heard: HashMap<u32, Heard>,
    /// Percentage points allowed on top of the user's processor limit.
    extra: u32,
    hot: u32,
    calm: u32,
}

impl Tune {
    /// One look at one page.
    pub fn listen(&mut self, page: u32, audible: bool, now: Instant) {
        let h = self.heard.entry(page).or_default();
        h.streak = if audible { h.streak.saturating_add(1) } else { 0 };
        if h.streak >= STEADY {
            h.last = Some(now);
        }
    }

    /// Drops pages that are no longer open.
    pub fn keep_only(&mut self, open: &[u32]) {
        self.heard.retain(|page, _| open.contains(page));
    }

    fn within(h: &Heard, time: Duration, now: Instant) -> bool {
        h.last.is_some_and(|t| now.saturating_duration_since(t) < time)
    }

    pub fn playing(&self, page: u32, now: Instant) -> bool {
        self.heard.get(&page).is_some_and(|h| Self::within(h, LINGER, now))
    }

    pub fn played_lately(&self, page: u32, now: Instant) -> bool {
        self.heard.get(&page).is_some_and(|h| Self::within(h, REMEMBER, now))
    }

    pub fn any_playing(&self, now: Instant) -> bool {
        self.heard.values().any(|h| Self::within(h, LINGER, now))
    }

    /// One second of the processor: `used` percent of all of it, against the user's `limit`.
    pub fn measure(&mut self, limit: u32, used: f64, in_front: bool) {
        if !in_front {
            // In another program, such as a game, the limit is exactly what the user chose.
            self.rest();
            return;
        }
        let now = self.limit(limit) as f64;
        if now < 100.0 && used >= now * 0.85 {
            (self.hot, self.calm) = (self.hot + 1, 0);
        } else if used < now * 0.5 {
            (self.hot, self.calm) = (0, self.calm + 1);
        } else {
            (self.hot, self.calm) = (0, 0);
        }
        if self.hot >= HOT {
            self.extra = (self.extra + STEP).min(100u32.saturating_sub(limit));
            self.hot = 0;
        }
        if self.calm >= CALM {
            self.extra = self.extra.saturating_sub(STEP);
            self.calm = 0;
        }
    }

    /// Back to the user's own limit.
    pub fn rest(&mut self) {
        (self.extra, self.hot, self.calm) = (0, 0, 0);
    }

    /// The processor limit to use now.
    pub fn limit(&self, user: u32) -> u32 {
        (user + self.extra).min(100)
    }

    pub fn raised(&self) -> bool {
        self.extra > 0
    }
}

fn flag_name() -> HSTRING {
    let mut hasher = DefaultHasher::new();
    crate::store::browser_dir().hash(&mut hasher);
    HSTRING::from(format!("Local\\AeronixBrowserPlaying-{:016x}", hasher.finish()))
}

/// Held while something plays in this window. All the browser's windows share one processor limit,
/// so the others have to know.
pub struct Flag(HANDLE);

impl Flag {
    pub fn raise() -> Option<Flag> {
        unsafe { CreateEventW(None, true, false, &flag_name()).ok().map(Flag) }
    }

    /// Is one held by any window, this one included?
    pub fn is_up() -> bool {
        unsafe {
            match OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, false, &flag_name()) {
                Ok(h) => {
                    let _ = CloseHandle(h);
                    true
                }
                Err(_) => false,
            }
        }
    }
}

impl Drop for Flag {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ping_is_not_a_video_and_a_pause_is_not_the_end() {
        let (mut t, start) = (Tune::default(), Instant::now());
        let at = |s: u64| start + Duration::from_secs(s);
        t.listen(1, true, at(0));
        t.listen(1, false, at(1));
        assert!(!t.any_playing(at(1)), "one short sound");
        t.listen(1, true, at(2));
        t.listen(1, true, at(3));
        assert!(t.playing(1, at(3)) && !t.playing(2, at(3)));
        t.listen(1, false, at(4));
        assert!(t.playing(1, at(20)), "paused for a moment");
        assert!(!t.playing(1, at(40)));
        assert!(t.played_lately(1, at(40)) && !t.played_lately(1, at(700)));
        t.keep_only(&[2]);
        assert!(!t.played_lately(1, at(40)), "its tab was closed");
    }

    #[test]
    fn the_limit_rises_only_under_strain_while_you_watch() {
        let mut t = Tune::default();
        for _ in 0..2 {
            t.measure(20, 19.0, true);
        }
        assert_eq!(t.limit(20), 20, "not for a moment's spike");
        t.measure(20, 19.0, true);
        assert_eq!(t.limit(20), 35);
        for _ in 0..60 {
            t.measure(20, 99.0, true);
        }
        assert_eq!(t.limit(20), 100);
        for _ in 0..CALM {
            t.measure(20, 3.0, true);
        }
        assert_eq!(t.limit(20), 85, "comes back down a step at a time");
        t.measure(20, 85.0, false);
        assert_eq!(t.limit(20), 20, "another program is in front: your own limit");
    }

    #[test]
    fn one_window_can_tell_that_another_is_playing() {
        let held = Flag::raise().unwrap();
        assert!(Flag::is_up());
        drop(held);
    }
}
