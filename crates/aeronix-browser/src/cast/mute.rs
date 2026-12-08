//! Silences this computer while its sound plays on a TV or speaker.
//!
//! The speakers are muted when the TV starts playing, and put back when casting ends. Windows
//! records the sound before that mute, so the TV still gets it (checked by the test below). If a
//! sound card does it the other way round, the TV is quiet, and the keyboard's mute key brings
//! everything back.

use windows::Win32::Media::Audio::Endpoints::IAudioEndpointVolume;
use windows::Win32::Media::Audio::{eConsole, eRender, IMMDeviceEnumerator, MMDeviceEnumerator};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};

unsafe fn speakers() -> windows::core::Result<IAudioEndpointVolume> {
    let devices: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
    devices.GetDefaultAudioEndpoint(eRender, eConsole)?.Activate(CLSCTX_ALL, None)
}

/// The speakers stay muted until this is dropped.
pub struct Quiet(IAudioEndpointVolume);

impl Drop for Quiet {
    fn drop(&mut self) {
        unsafe {
            let _ = self.0.SetMute(false, std::ptr::null());
        }
    }
}

/// Mutes the speakers. None when there are none, or you had muted them yourself (then they are
/// left that way).
pub fn speakers_off() -> Option<Quiet> {
    unsafe {
        let volume = speakers().ok()?;
        if volume.GetMute().ok()?.as_bool() {
            return None;
        }
        volume.SetMute(true, std::ptr::null()).ok()?;
        Some(Quiet(volume))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use windows::core::PCWSTR;
    use windows::Win32::Media::Audio::{PlaySoundW, SND_ASYNC, SND_MEMORY};
    use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};

    /// Plays a very faint tone and checks that the recording still hears it while the speakers are
    /// muted: `cargo test -p aeronix-browser muted_speakers -- --ignored --nocapture`.
    #[test]
    #[ignore = "makes a faint sound and mutes the speakers for a second"]
    fn muted_speakers_are_still_recorded() {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        }
        let mut wav = super::super::sound::wav_header();
        let samples = super::super::sound::RATE as usize * 4;
        for i in 0..samples {
            let s = ((i as f32 * 440.0 * std::f32::consts::TAU / super::super::sound::RATE as f32).sin() * 130.0) as i16;
            wav.extend_from_slice(&s.to_le_bytes());
            wav.extend_from_slice(&s.to_le_bytes());
        }
        let size = (wav.len() - 44) as u32;
        wav[4..8].copy_from_slice(&(size + 36).to_le_bytes());
        wav[40..44].copy_from_slice(&size.to_le_bytes());

        let heard = Arc::new(Mutex::new(0i32));
        let into = heard.clone();
        let _recording = super::super::sound::record(move |bytes| {
            let loudest = bytes.chunks_exact(2).map(|b| i32::from(i16::from_le_bytes([b[0], b[1]])).abs()).max().unwrap_or(0);
            let mut most = into.lock().unwrap();
            *most = (*most).max(loudest);
        });
        let listen = || {
            std::thread::sleep(Duration::from_millis(300));
            *heard.lock().unwrap() = 0;
            std::thread::sleep(Duration::from_millis(500));
            *heard.lock().unwrap()
        };
        unsafe {
            assert!(PlaySoundW(PCWSTR(wav.as_ptr().cast()), None, SND_MEMORY | SND_ASYNC).as_bool());
        }
        let open = listen();
        let quiet = speakers_off();
        assert!(quiet.is_some(), "unmute the speakers first");
        let muted = listen();
        drop(quiet);
        let after = listen();
        unsafe {
            let _ = PlaySoundW(PCWSTR::null(), None, SND_ASYNC);
        }
        println!("loudest sample: open {open}, muted {muted}, after {after}");
        assert!(open > 0 && muted > 0, "muting silences the recording on this computer");
    }
}
