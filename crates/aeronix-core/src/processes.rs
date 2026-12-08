//! Process list (a lightweight Task Manager) and safe process termination.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use windows_sys::Win32::Foundation::{BOOL, FILETIME, HWND, LPARAM};
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindow, GetWindowTextLengthW, GetWindowThreadProcessId, IsWindowVisible, GW_OWNER};

use crate::{log, paths, win};

#[derive(Clone, Debug, Default)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub memory_mb: u64,
    /// Percent of the whole PC since the previous refresh.
    pub cpu: f64,
    pub threads: u32,
    pub has_window: bool,
    /// "App" (has a window), "Windows" (system) or "Background".
    pub category: &'static str,
}

const CRITICAL: &[&str] = &[
    "system", "idle", "registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "dwm", "fontdrvhost", "memory compression",
    "msmpeng", "securityhealthservice",
];

static CPU_PREV: LazyLock<Mutex<HashMap<u32, (Instant, u64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn strip_exe(name: &str) -> String {
    if name.to_lowercase().ends_with(".exe") { name[..name.len() - 4].to_string() } else { name.to_string() }
}

struct Entry {
    pid: u32,
    name: String,
    threads: u32,
}

fn snapshot() -> Vec<Entry> {
    let mut v = Vec::new();
    unsafe {
        let h = win::Handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        if !h.valid() {
            return v;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(h.0, &mut e) == 0 {
            return v;
        }
        loop {
            v.push(Entry { pid: e.th32ProcessID, name: strip_exe(&win::from_wide(&e.szExeFile)), threads: e.cntThreads });
            if Process32NextW(h.0, &mut e) == 0 {
                break;
            }
        }
    }
    v
}

/// Process id → name (without .exe).
pub fn names() -> HashMap<u32, String> {
    snapshot().into_iter().map(|e| (e.pid, e.name)).collect()
}

/// Full path of a running program, or empty when Windows does not allow reading it.
pub fn image_path(pid: u32) -> String {
    unsafe {
        let h = win::Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
        if !h.valid() {
            return String::new();
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        if QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut len) == 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..len as usize])
    }
}

pub fn session_of(pid: u32) -> Option<u32> {
    let mut s = 0u32;
    (unsafe { ProcessIdToSessionId(pid, &mut s) } != 0).then_some(s)
}

/// Processes (by name, without .exe) running in an interactive session (not session 0).
pub fn running_in_user_session(name: &str) -> bool {
    let me = std::process::id();
    snapshot()
        .iter()
        .any(|e| e.pid != me && e.name.eq_ignore_ascii_case(name) && session_of(e.pid).map(|s| s != 0).unwrap_or(false))
}

unsafe extern "system" fn collect(hwnd: HWND, lp: LPARAM) -> BOOL {
    let set = &mut *(lp as *mut HashSet<u32>);
    if IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() && GetWindowTextLengthW(hwnd) > 0 {
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        set.insert(pid);
    }
    1
}

fn windowed_pids() -> HashSet<u32> {
    let mut set: HashSet<u32> = HashSet::new();
    unsafe { EnumWindows(Some(collect), &mut set as *mut _ as LPARAM) };
    set
}

fn ft(f: FILETIME) -> u64 {
    ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64
}

pub fn classify(p: &Proc) -> &'static str {
    if p.has_window {
        "App"
    } else if p.pid <= 4 || CRITICAL.contains(&p.name.to_lowercase().as_str()) || (!p.path.is_empty() && paths::is_under(std::path::Path::new(&p.path), &paths::windows())) {
        "Windows"
    } else {
        "Background"
    }
}

/// All processes, largest memory first.
pub fn list() -> Vec<Proc> {
    let windows = windowed_pids();
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
    let mut prev = CPU_PREV.lock().unwrap();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for e in snapshot() {
        let mut p = Proc { pid: e.pid, name: e.name, threads: e.threads, has_window: windows.contains(&e.pid), ..Default::default() };
        if p.pid == 0 {
            p.name = "Idle".into();
        }
        unsafe {
            let h = win::Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, p.pid));
            if h.valid() {
                let mut buf = [0u16; 1024];
                let mut len = buf.len() as u32;
                if QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut len) != 0 {
                    p.path = String::from_utf16_lossy(&buf[..len as usize]);
                }
                let mut mc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
                mc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                if K32GetProcessMemoryInfo(h.0, &mut mc, mc.cb) != 0 {
                    p.memory_mb = mc.WorkingSetSize as u64 / (1024 * 1024);
                }
                let (mut c, mut x, mut k, mut u): (FILETIME, FILETIME, FILETIME, FILETIME) = std::mem::zeroed();
                if GetProcessTimes(h.0, &mut c, &mut x, &mut k, &mut u) != 0 {
                    let total = ft(k) + ft(u); // 100 ns units
                    let now = Instant::now();
                    if let Some((t, before)) = prev.get(&p.pid) {
                        let wall = now.duration_since(*t).as_secs_f64() * 1e7 * cpus;
                        if wall > 5e5 {
                            p.cpu = ((total.saturating_sub(*before)) as f64 / wall * 100.0).clamp(0.0, 100.0);
                        }
                    }
                    prev.insert(p.pid, (now, total));
                    seen.insert(p.pid);
                }
            }
        }
        p.category = classify(&p);
        out.push(p);
    }
    prev.retain(|k, _| seen.contains(k));
    out.sort_by(|a, b| b.memory_mb.cmp(&a.memory_mb));
    out
}

pub fn is_protected(pid: u32, name: &str) -> bool {
    pid <= 4 || pid == std::process::id() || CRITICAL.contains(&name.to_lowercase().as_str())
}

/// Ends a process after checking it is still the one the user picked.
pub fn kill(pid: u32, expected_name: &str) -> Result<(), String> {
    if pid <= 4 || pid == std::process::id() {
        return Err("That process is protected.".into());
    }
    let current = names().get(&pid).cloned().ok_or_else(|| "That process has already ended.".to_string())?;
    if current != expected_name {
        return Err("The process list is out of date. Refresh and try again.".into());
    }
    if CRITICAL.contains(&current.to_lowercase().as_str()) {
        return Err(format!("Ending {current} could crash Windows, so it is blocked."));
    }
    unsafe {
        let h = win::Handle(OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid));
        if !h.valid() {
            return Err("Windows denied access to that process.".into());
        }
        if TerminateProcess(h.0, 1) == 0 {
            return Err("Windows refused to end that process.".into());
        }
        WaitForSingleObject(h.0, 3000);
    }
    log::write(format!("Ended process {expected_name} ({pid})"));
    Ok(())
}
