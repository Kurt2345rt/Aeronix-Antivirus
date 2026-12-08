//! The computer's own sound, as it goes to the speakers (Windows "loopback" recording): 16-bit
//! stereo at 48 kHz. Quiet moments are filled in, so a stream never stalls.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows::Win32::Media::Audio::{
    eConsole, eRender, IAudioCaptureClient, IAudioClient, IMMDeviceEnumerator, MMDeviceEnumerator, AUDCLNT_BUFFERFLAGS_SILENT, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
    AUDCLNT_STREAMFLAGS_LOOPBACK, AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, WAVEFORMATEX, WAVE_FORMAT_PCM,
};
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED};

pub const RATE: u32 = 48_000;
/// Bytes for one moment of both channels.
pub const FRAME: usize = 4;

/// Recording stops when this is dropped.
pub struct Sound(Arc<AtomicBool>);

impl Drop for Sound {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Starts recording; `hear` gets every piece, on a thread of its own.
pub fn record(hear: impl Fn(&[u8]) + Send + 'static) -> Sound {
    let stop = Arc::new(AtomicBool::new(false));
    let theirs = stop.clone();
    std::thread::spawn(move || unsafe {
        let com = CoInitializeEx(None, COINIT_MULTITHREADED);
        // With no speakers at all there is nothing to record: silence is sent instead.
        let capture = open().ok();
        let (started, mut sent) = (Instant::now(), 0u64);
        while !theirs.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(5));
            if let Some((_, capture)) = &capture {
                while capture.GetNextPacketSize().is_ok_and(|n| n > 0) {
                    let (mut data, mut frames, mut flags) = (std::ptr::null_mut(), 0u32, 0u32);
                    if capture.GetBuffer(&mut data, &mut frames, &mut flags, None, None).is_err() {
                        break;
                    }
                    let length = frames as usize * FRAME;
                    if flags & AUDCLNT_BUFFERFLAGS_SILENT.0 as u32 != 0 || data.is_null() {
                        hear(&vec![0; length]);
                    } else {
                        hear(std::slice::from_raw_parts(data, length));
                    }
                    sent += u64::from(frames);
                    let _ = capture.ReleaseBuffer(frames);
                }
            }
            // Windows hands over nothing while nothing plays.
            let due = (started.elapsed().as_secs_f64() * f64::from(RATE)) as u64;
            if due > sent + u64::from(RATE / 12) {
                let quiet = due - sent - u64::from(RATE / 40);
                hear(&vec![0; quiet.min(u64::from(RATE)) as usize * FRAME]);
                sent = due - u64::from(RATE / 40);
            }
        }
        drop(capture);
        if com.is_ok() {
            CoUninitialize();
        }
    });
    Sound(stop)
}

unsafe fn open() -> windows::core::Result<(IAudioClient, IAudioCaptureClient)> {
    let devices: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
    let speakers = devices.GetDefaultAudioEndpoint(eRender, eConsole)?;
    let client: IAudioClient = speakers.Activate(CLSCTX_ALL, None)?;
    let format = WAVEFORMATEX { wFormatTag: WAVE_FORMAT_PCM as u16, nChannels: 2, nSamplesPerSec: RATE, nAvgBytesPerSec: RATE * FRAME as u32, nBlockAlign: FRAME as u16, wBitsPerSample: 16, cbSize: 0 };
    let flags = AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
    // A fifth of a second of room, in tenths of a microsecond.
    client.Initialize(AUDCLNT_SHAREMODE_SHARED, flags, 2_000_000, 0, &format, None)?;
    let capture: IAudioCaptureClient = client.GetService()?;
    client.Start()?;
    Ok((client, capture))
}

/// The start of a WAV file that never says where it ends.
pub fn wav_header() -> Vec<u8> {
    let mut h = Vec::with_capacity(44);
    h.extend_from_slice(b"RIFF");
    h.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    h.extend_from_slice(b"WAVEfmt ");
    h.extend_from_slice(&16u32.to_le_bytes());
    h.extend_from_slice(&1u16.to_le_bytes());
    h.extend_from_slice(&2u16.to_le_bytes());
    h.extend_from_slice(&RATE.to_le_bytes());
    h.extend_from_slice(&(RATE * FRAME as u32).to_le_bytes());
    h.extend_from_slice(&(FRAME as u16).to_le_bytes());
    h.extend_from_slice(&16u16.to_le_bytes());
    h.extend_from_slice(b"data");
    h.extend_from_slice(&0x7FFF_FFDBu32.to_le_bytes());
    h
}
