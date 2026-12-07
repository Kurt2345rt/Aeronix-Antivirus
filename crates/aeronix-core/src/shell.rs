//! Running Windows tools. Always by full System32 path, so a planted netsh.exe in the current folder or
//! on PATH cannot be picked up, and always without a console window.

use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::paths;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct Output {
    pub code: i32,
    pub text: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
}

fn resolve(tool: &str) -> PathBuf {
    let p = Path::new(tool);
    if p.is_absolute() { p.to_path_buf() } else { paths::system32().join(tool) }
}

pub fn powershell() -> PathBuf {
    paths::system32().join(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// Runs `tool` with an already-quoted command line (passed to the program verbatim).
/// Returns code -2 on timeout (the process is killed) and -1 when it could not start.
pub fn run_raw(tool: &str, cmdline: &str, timeout: Duration) -> Output {
    let mut c = Command::new(resolve(tool));
    c.raw_arg(cmdline);
    exec(c, timeout)
}

/// Runs `tool` with separate arguments (Rust quotes each one as needed).
pub fn run(tool: &str, args: &[&str], timeout: Duration) -> Output {
    let mut c = Command::new(resolve(tool));
    c.args(args);
    exec(c, timeout)
}

/// Shorthand: run with a 60 s timeout and return only whether it succeeded.
pub fn ok(tool: &str, cmdline: &str) -> bool {
    run_raw(tool, cmdline, Duration::from_secs(60)).ok()
}

fn exec(mut c: Command, timeout: Duration) -> Output {
    c.creation_flags(CREATE_NO_WINDOW).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Ok(dir) = std::env::var("SystemRoot") {
        c.current_dir(dir); // never the (possibly user-writable) current folder
    }
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => return Output { code: -1, text: e.to_string() },
    };
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let t1 = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = so.read_to_end(&mut v);
        v
    });
    let t2 = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = se.read_to_end(&mut v);
        v
    });
    let start = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code().unwrap_or(-1),
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break -2;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(40)),
            Err(_) => break -1,
        }
    };
    let mut text = String::from_utf8_lossy(&t1.join().unwrap_or_default()).to_string();
    text.push_str(&String::from_utf8_lossy(&t2.join().unwrap_or_default()));
    Output { code, text }
}

/// Runs a PowerShell script passed as -EncodedCommand (UTF-16LE base64), so nothing in it is re-parsed by cmd.
pub fn ps(script: &str, timeout: Duration) -> Output {
    use base64::Engine;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let enc = base64::engine::general_purpose::STANDARD.encode(bytes);
    run(&powershell().to_string_lossy(), &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &enc], timeout)
}

/// Opens a web page in the user's browser. Uses explorer.exe so the browser never inherits
/// administrator rights from Aeronix. Only http(s) links are accepted.
pub fn open_url(url: &str) -> bool {
    if !(url.starts_with("https://") || url.starts_with("http://")) || url.contains(['"', ' ', '\r', '\n']) {
        return false;
    }
    Command::new(paths::windows().join("explorer.exe")).arg(url).spawn().is_ok()
}

/// Shows a file or folder in File Explorer.
pub fn reveal(path: &Path) -> bool {
    let target = if path.is_dir() { path.to_path_buf() } else { path.to_path_buf() };
    if path.is_dir() {
        Command::new(paths::windows().join("explorer.exe")).arg(&target).spawn().is_ok()
    } else {
        Command::new(paths::windows().join("explorer.exe")).raw_arg(format!("/select,\"{}\"", target.display())).spawn().is_ok()
    }
}

/// Opens a built-in Windows settings page (`windowsdefender:` / `ms-settings:` links only).
pub fn open_settings(uri: &str) -> bool {
    if !(uri.starts_with("windowsdefender:") || uri.starts_with("ms-settings:")) {
        return false;
    }
    Command::new(paths::windows().join("explorer.exe")).arg(uri).spawn().is_ok()
}
