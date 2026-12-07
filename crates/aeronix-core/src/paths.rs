//! Where Aeronix keeps its files, and the folder lock-down that stops other programs from editing them.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use windows_sys::core::GUID;
use windows_sys::Win32::UI::Shell::*;

/// Which process this is: the window, or the background Windows service (runs as SYSTEM).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Ui,
    Service,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Ui => "ui",
            Role::Service => "service",
        }
    }
}

static ROLE: RwLock<Role> = RwLock::new(Role::Ui);
static DATA_OVERRIDE: RwLock<Option<PathBuf>> = RwLock::new(None);

pub fn set_role(r: Role) {
    *ROLE.write().unwrap() = r;
}

pub fn role() -> Role {
    *ROLE.read().unwrap()
}

/// Tests point the data folder at a temporary directory.
pub fn set_data_dir_override(p: Option<PathBuf>) {
    *DATA_OVERRIDE.write().unwrap() = p;
}

fn known(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p);
        let out = if hr >= 0 && !p.is_null() { Some(PathBuf::from(crate::win::from_wide_ptr(p))) } else { None };
        if !p.is_null() {
            windows_sys::Win32::System::Com::CoTaskMemFree(p as *const _);
        }
        out.filter(|x| !x.as_os_str().is_empty())
    }
}

fn env_path(name: &str) -> PathBuf {
    std::env::var_os(name).map(PathBuf::from).unwrap_or_default()
}

pub fn program_data() -> PathBuf {
    known(&FOLDERID_ProgramData).unwrap_or_else(|| env_path("ProgramData"))
}
pub fn program_files() -> PathBuf {
    known(&FOLDERID_ProgramFiles).unwrap_or_else(|| env_path("ProgramFiles"))
}
pub fn program_files_x86() -> PathBuf {
    known(&FOLDERID_ProgramFilesX86).unwrap_or_else(|| env_path("ProgramFiles(x86)"))
}
pub fn windows() -> PathBuf {
    known(&FOLDERID_Windows).unwrap_or_else(|| env_path("SystemRoot"))
}
pub fn system32() -> PathBuf {
    known(&FOLDERID_System).unwrap_or_else(|| windows().join("System32"))
}
pub fn user_profile() -> PathBuf {
    known(&FOLDERID_Profile).unwrap_or_else(|| env_path("USERPROFILE"))
}
pub fn downloads() -> PathBuf {
    known(&FOLDERID_Downloads).unwrap_or_else(|| user_profile().join("Downloads"))
}
pub fn desktop() -> PathBuf {
    known(&FOLDERID_Desktop).unwrap_or_else(|| user_profile().join("Desktop"))
}
pub fn documents() -> PathBuf {
    known(&FOLDERID_Documents).unwrap_or_else(|| user_profile().join("Documents"))
}
pub fn pictures() -> PathBuf {
    known(&FOLDERID_Pictures).unwrap_or_else(|| user_profile().join("Pictures"))
}
pub fn roaming_app_data() -> PathBuf {
    known(&FOLDERID_RoamingAppData).unwrap_or_else(|| env_path("APPDATA"))
}
pub fn local_app_data() -> PathBuf {
    known(&FOLDERID_LocalAppData).unwrap_or_else(|| env_path("LOCALAPPDATA"))
}
pub fn startup() -> PathBuf {
    known(&FOLDERID_Startup).unwrap_or_else(|| roaming_app_data().join(r"Microsoft\Windows\Start Menu\Programs\Startup"))
}
pub fn common_startup() -> PathBuf {
    known(&FOLDERID_CommonStartup).unwrap_or_else(|| program_data().join(r"Microsoft\Windows\Start Menu\Programs\StartUp"))
}
pub fn common_programs() -> PathBuf {
    known(&FOLDERID_CommonPrograms).unwrap_or_else(|| program_data().join(r"Microsoft\Windows\Start Menu\Programs"))
}
pub fn common_desktop() -> PathBuf {
    known(&FOLDERID_PublicDesktop).unwrap_or_else(|| env_path("PUBLIC").join("Desktop"))
}
pub fn temp() -> PathBuf {
    std::env::temp_dir()
}

/// C:\ProgramData\AeronixAntivirus, locked so only Administrators and SYSTEM can change it.
pub fn data_dir() -> PathBuf {
    if let Some(p) = DATA_OVERRIDE.read().unwrap().clone() {
        return p;
    }
    program_data().join("AeronixAntivirus")
}

pub fn quarantine_dir() -> PathBuf {
    data_dir().join("quarantine")
}

pub fn default_install_dir() -> PathBuf {
    program_files().join(crate::APP_NAME)
}

fn install_marker() -> PathBuf {
    data_dir().join("installdir.txt")
}

/// The folder Aeronix was installed into. A bad value in the marker file is ignored, because the
/// uninstaller deletes files there: it must never point at Windows, a drive root or a link.
pub fn install_dir() -> PathBuf {
    if let Ok(saved) = std::fs::read_to_string(install_marker()) {
        let saved = saved.trim();
        let p = PathBuf::from(saved);
        if !saved.is_empty()
            && crate::hardening::is_rooted_local_path(saved)
            && !is_reparse_point(&p)
            && crate::installer::validate_install_dir(saved).is_none()
        {
            return p;
        }
    }
    default_install_dir()
}

pub fn set_install_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(data_dir())?;
    std::fs::write(install_marker(), dir.to_string_lossy().trim().as_bytes())
}

pub fn installed_exe() -> PathBuf {
    install_dir().join(crate::EXE_NAME)
}

/// Every real user profile on the PC (the service runs as SYSTEM, whose own folders are not where users keep files).
pub fn user_profiles() -> Vec<PathBuf> {
    let root = users_root();
    let mut list = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            let p = e.path();
            let n = e.file_name().to_string_lossy().to_lowercase();
            if !p.is_dir() || is_reparse_point(&p) || ["public", "default", "default user", "all users"].contains(&n.as_str()) {
                continue;
            }
            list.push(p);
        }
    }
    list
}

pub fn users_root() -> PathBuf {
    let w = windows();
    let root = w.ancestors().last().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(r"C:\"));
    root.join("Users")
}

/// Lower-case, `\`-separated absolute form used for "is this inside that folder" comparisons.
fn norm(p: &Path) -> String {
    let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
    let mut out: Vec<String> = Vec::new();
    for c in abs.components() {
        use std::path::Component::*;
        match c {
            Prefix(x) => out.push(x.as_os_str().to_string_lossy().to_lowercase()),
            RootDir => {}
            CurDir => {}
            ParentDir => {
                if out.len() > 1 {
                    out.pop();
                }
            }
            Normal(s) => out.push(s.to_string_lossy().to_lowercase()),
        }
    }
    out.join("\\")
}

/// True when `path` is strictly inside `root` (case-insensitive, `..` resolved).
pub fn is_under(path: &Path, root: &Path) -> bool {
    if path.as_os_str().is_empty() || root.as_os_str().is_empty() {
        return false;
    }
    let p = norm(path);
    let r = norm(root);
    let r = r.trim_end_matches('\\');
    p.len() > r.len() + 1 && p.starts_with(r) && p.as_bytes()[r.len()] == b'\\'
}

pub fn same_path(a: &Path, b: &Path) -> bool {
    norm(a).trim_end_matches('\\') == norm(b).trim_end_matches('\\')
}

pub fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    std::fs::symlink_metadata(path).map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0).unwrap_or(false)
}

/// Only Administrators and SYSTEM may touch settings, signatures and the quarantine.
/// Without this any normal program could add itself to the trusted list.
pub fn secure_data_dir() -> anyhow::Result<()> {
    let dir = data_dir();
    if DATA_OVERRIDE.read().unwrap().is_some() {
        std::fs::create_dir_all(quarantine_dir())?;
        return Ok(());
    }
    if is_reparse_point(&dir) {
        anyhow::bail!("Data folder is a link; refusing to use it: {}", dir.display());
    }
    // A folder we did not lock may contain planted files. Keep it, but do not use it.
    if dir.exists() && !crate::hardening::folder_is_locked(&dir) {
        let moved = PathBuf::from(format!("{}.old-{}", dir.display(), chrono::Local::now().format("%Y%m%d%H%M%S")));
        std::fs::rename(&dir, &moved)?;
    }
    std::fs::create_dir_all(&dir)?;
    crate::hardening::lock_folder(&dir)?;
    std::fs::create_dir_all(quarantine_dir())?;
    Ok(())
}

/// Tests that redirect the data folder take this lock so they do not run at the same time.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn under() {
        assert!(is_under(Path::new(r"C:\Windows\System32\x.dll"), Path::new(r"c:\windows")));
        assert!(!is_under(Path::new(r"C:\WindowsApps\x"), Path::new(r"C:\Windows")));
        assert!(!is_under(Path::new(r"C:\Windows"), Path::new(r"C:\Windows")));
        assert!(!is_under(Path::new(r"C:\Windows\..\Users\a"), Path::new(r"C:\Windows")));
    }
}
