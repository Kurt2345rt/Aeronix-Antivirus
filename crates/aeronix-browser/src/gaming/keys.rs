//! Typing sounds for gaming mode. They are worked out here from scratch, with no sound files, and
//! played by the browser itself, so a page cannot hear them and no tab counts as "playing".

use std::time::{Duration, Instant};

use windows::core::PSTR;
use windows::Win32::Media::Audio::{waveOutClose, waveOutOpen, waveOutPrepareHeader, waveOutReset, waveOutUnprepareHeader, waveOutWrite, CALLBACK_NULL, HWAVEOUT, WAVEFORMATEX, WAVEHDR, WAVE_FORMAT_PCM, WAVE_MAPPER};

use crate::App;

/// Added to every page. It says only that something was typed into a text box, and whether it was
/// a letter (0), Space (1), Enter (2) or a delete key (3), never which letter.
pub const SCRIPT: &str = r#"
addEventListener('keydown', (e) => {
  if (!e.isTrusted || e.repeat || e.metaKey || ((e.ctrlKey || e.altKey) && !e.getModifierState('AltGraph'))) return;
  const kind = e.key === 'Enter' ? 2 : e.key === 'Backspace' || e.key === 'Delete' ? 3 : e.key === ' ' ? 1 : e.key.length === 1 || e.key === 'Process' ? 0 : -1;
  const box = e.composedPath()[0];
  if (kind < 0 || !box || !(box.isContentEditable || box.tagName === 'TEXTAREA' || (box.tagName === 'INPUT' && !/^(button|checkbox|radio|range|submit|reset|color|file|image)$/.test(box.type)))) return;
  try { window.top.ipc.postMessage('aeronix-key:' + kind); } catch (error) {}
}, true);
"#;

/// The kind of key in a page's message, if that is what the message is.
pub fn message(body: &str) -> Option<u8> {
    body.strip_prefix("aeronix-key:")?.parse().ok().filter(|k| *k <= 3)
}

const RATE: u32 = 44_100;
/// Letters come in a few slightly different pitches, so typing does not sound like a machine.
const VARIANTS: u32 = 4;
/// Sounds that can overlap when typing fast.
const VOICES: usize = 4;

/// One key sound: 16 bit, one channel.
fn sound(style: &str, kind: u8, variant: u32, volume: i64) -> Vec<i16> {
    let level = 0.6 * volume.clamp(0, 100) as f32 / 100.0;
    let pitch = match kind {
        1 => 0.68,
        2 => 0.84,
        3 => 1.2,
        _ => 1.0 + (variant as f32 - 1.5) * 0.05,
    };
    // Enter rings a little longer.
    let (length, stretch) = match kind {
        2 => (0.09, 2.0),
        1 => (0.06, 1.3),
        _ => (0.045, 1.0),
    };
    let n = (RATE as f32 * length) as usize;
    let mut seed = 0x2545_f491u32 ^ (variant * 7919 + u32::from(kind) * 104_729 + 1);
    let (mut low, mut phase) = (0.0f32, 0.0f32);
    (0..n)
        .map(|i| {
            let t = i as f32 / RATE as f32;
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let hiss = (seed as f32 / u32::MAX as f32) * 2.0 - 1.0;
            low += (hiss - low) * 0.18;
            let fade = |ms: f32| (-t * 1000.0 / (ms * stretch)).exp();
            let tone = |hz: f32| (std::f32::consts::TAU * hz * pitch * t).sin();
            let x = match style {
                // A sharp tick with a small bright ring.
                "clicky" => (hiss - low) * fade(2.5) * 0.8 + tone(2300.0) * fade(6.0) * 0.45 + tone(190.0) * fade(12.0) * 0.3,
                // A short rising note, like an old game.
                "arcade" => {
                    phase += (520.0 + 5200.0 * t) * pitch / RATE as f32;
                    (if phase.fract() < 0.5 { 0.4 } else { -0.4 }) * fade(18.0)
                }
                // A muted thud.
                _ => low * fade(7.0) * 1.5 + tone(160.0) * fade(14.0) * 0.55,
            };
            // Ease in and out, so no sound starts or ends with a crack.
            let edge = (i as f32 / 40.0).min(1.0) * ((n - i) as f32 / 200.0).min(1.0);
            ((x * edge * level).clamp(-1.0, 1.0) * 32_767.0) as i16
        })
        .collect()
}

struct Voice {
    out: HWAVEOUT,
    /// Boxed: Windows keeps its address while the sound plays.
    header: Box<WAVEHDR>,
}

pub struct Player {
    made_for: (String, i64),
    sounds: Vec<Vec<i16>>,
    voices: Vec<Voice>,
    next: usize,
    letter: u32,
    last: Option<Instant>,
}

impl Player {
    fn new(style: &str, volume: i64) -> Option<Player> {
        let format = WAVEFORMATEX { wFormatTag: WAVE_FORMAT_PCM as u16, nChannels: 1, nSamplesPerSec: RATE, nAvgBytesPerSec: RATE * 2, nBlockAlign: 2, wBitsPerSample: 16, cbSize: 0 };
        let voices: Vec<Voice> = (0..VOICES)
            .filter_map(|_| {
                let mut out = HWAVEOUT::default();
                let result = unsafe { waveOutOpen(Some(&mut out), WAVE_MAPPER, &format, None, None, CALLBACK_NULL) };
                (result == 0).then(|| Voice { out, header: Box::default() })
            })
            .collect();
        if voices.is_empty() {
            return None; // no speakers or headphones
        }
        let sounds = (0..VARIANTS).map(|v| sound(style, 0, v, volume)).chain((1..=3).map(|kind| sound(style, kind, 0, volume))).collect();
        Some(Player { made_for: (style.to_string(), volume), sounds, voices, next: 0, letter: 0, last: None })
    }

    fn play(&mut self, kind: u8) {
        // A page cannot turn this into a buzz.
        if self.last.is_some_and(|t| t.elapsed() < Duration::from_millis(18)) {
            return;
        }
        self.last = Some(Instant::now());
        let index = if kind == 0 {
            self.letter = (self.letter + 1) % VARIANTS;
            self.letter as usize
        } else {
            (VARIANTS + u32::from(kind) - 1) as usize
        };
        let samples = &self.sounds[index];
        let (turn, count) = (self.next, self.voices.len());
        self.next = (turn + 1) % count;
        let voice = &mut self.voices[turn];
        let size = std::mem::size_of::<WAVEHDR>() as u32;
        unsafe {
            // Stops what this voice was playing and hands the header back.
            let _ = waveOutReset(voice.out);
            let _ = waveOutUnprepareHeader(voice.out, &mut *voice.header, size);
            *voice.header = WAVEHDR { lpData: PSTR(samples.as_ptr() as *mut u8), dwBufferLength: (samples.len() * 2) as u32, ..Default::default() };
            if waveOutPrepareHeader(voice.out, &mut *voice.header, size) == 0 {
                let _ = waveOutWrite(voice.out, &mut *voice.header, size);
            }
        }
    }
}

impl Drop for Player {
    fn drop(&mut self) {
        // Before the sounds are freed.
        for voice in &mut self.voices {
            unsafe {
                let _ = waveOutReset(voice.out);
                let _ = waveOutUnprepareHeader(voice.out, &mut *voice.header, std::mem::size_of::<WAVEHDR>() as u32);
                let _ = waveOutClose(voice.out);
            }
        }
    }
}

impl App {
    /// Plays the sound for a key, if typing sounds are wanted right now.
    pub(crate) fn typed(&mut self, kind: u8) {
        if !self.gaming_on() || !self.settings.b("gx_keys") || self.gx.side.mute_all {
            self.gx.keys = None;
            return;
        }
        let wanted = (self.settings.s("gx_keys_sound").to_string(), self.settings.n("gx_keys_volume"));
        if self.gx.keys.as_ref().is_none_or(|p| p.made_for != wanted) {
            self.gx.keys = Player::new(&wanted.0, wanted.1);
        }
        if let Some(player) = &mut self.gx.keys {
            player.play(kind);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_sound_is_short_and_audible() {
        for style in ["soft", "clicky", "arcade"] {
            for kind in 0..=3 {
                let samples = sound(style, kind, 0, 60);
                let peak = samples.iter().map(|s| i32::from(*s).abs()).max().unwrap_or(0);
                assert!(samples.len() < RATE as usize / 10, "{style} {kind} is too long");
                assert!(peak > 1500 && peak < 32_000, "{style} {kind} peaks at {peak}");
                assert!(i32::from(samples[0]).abs() < 400 && i32::from(*samples.last().unwrap()).abs() < 400, "{style} {kind} would crack");
            }
        }
        assert!(sound("soft", 0, 0, 0).iter().all(|s| *s == 0));
    }

    #[test]
    fn only_the_key_messages_are_taken() {
        assert_eq!(message("aeronix-key:2"), Some(2));
        for other in ["aeronix-key:9", "aeronix-key:", r#"{"cmd":"x"}"#] {
            assert_eq!(message(other), None);
        }
    }
}
