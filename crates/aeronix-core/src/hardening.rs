//! Process-level defences applied before anything else runs, plus the ACL helpers used to lock the
//! data folder and the single-instance lock.

use std::ffi::c_void;
use std::path::Path;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::Threading::{CreateMutexW, SetProcessMitigationPolicy};

use crate::{log, win};

/// Only Administrators and SYSTEM, inherited by everything inside, nothing inherited from above.
const LOCKED_FOLDER_SDDL: &str = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)";
/// Kernel objects (the single-instance mutex): Administrators and SYSTEM only.
const LOCKED_OBJECT_SDDL: &str = "D:P(A;;GA;;;BA)(A;;GA;;;SY)";

/// Setup usually runs elevated from the Downloads folder. Without this, a DLL planted next to it
/// (a fake uxtheme.dll or dwmapi.dll, say) would be loaded with administrator rights.
pub fn apply() {
    unsafe {
        let empty = [0u16; 1];
        SetDllDirectoryW(empty.as_ptr()); // drop the current folder from the search path
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        // ProcessImageLoadPolicy (10): never load low-integrity DLLs, prefer System32 copies.
        let mut flags: u32 = 0x2 | 0x4;
        SetProcessMitigationPolicy(10, &mut flags as *mut u32 as *mut c_void, 4);
    }
}

/// Characters that change the meaning of a cmd.exe command line even inside quotes.
pub fn safe_for_cmd(s: &str) -> bool {
    !s.is_empty() && !s.contains(['"', '%', '^', '!', '\r', '\n', '<', '>', '|', '&'])
}

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// An absolute local path such as `C:\folder`. UNC paths, device paths and relative paths are refused.
pub fn is_rooted_local_path(p: &str) -> bool {
    if p.trim().is_empty() || p.len() > 1024 || p.contains(['<', '>', '"', '|', '?', '*', '\0']) {
        return false;
    }
    let b = p.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') && !p[2..].contains(':')
}

/// Asks Windows to delete a file (or an empty folder) at the next restart.
pub fn delete_at_reboot(path: &Path) -> bool {
    let w = win::wide_path(path);
    unsafe { MoveFileExW(w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0 }
}

struct Sd(PSECURITY_DESCRIPTOR);
impl Drop for Sd {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0 as _) };
        }
    }
}

fn sd_from_sddl(sddl: &str) -> Option<Sd> {
    let w = win::wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) };
    (ok != 0 && !sd.is_null()).then_some(Sd(sd))
}

fn is_admin_or_system(sid: PSID) -> bool {
    !sid.is_null() && unsafe { IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 || IsWellKnownSid(sid, WinLocalSystemSid) != 0 }
}

/// True when the folder is owned by Administrators/SYSTEM and does not inherit permissions from its parent.
pub fn folder_is_locked(dir: &Path) -> bool {
    let w = win::wide_path(dir);
    unsafe {
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let r = GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if r != 0 || sd.is_null() {
            return false;
        }
        let _free = Sd(sd);
        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        if GetSecurityDescriptorControl(sd, &mut control, &mut rev) == 0 {
            return false;
        }
        control & SE_DACL_PROTECTED != 0 && is_admin_or_system(owner)
    }
}

/// Replaces the folder's permissions: Administrators and SYSTEM only, owner Administrators.
pub fn lock_folder(dir: &Path) -> anyhow::Result<()> {
    let sd = sd_from_sddl(LOCKED_FOLDER_SDDL).ok_or_else(|| anyhow::anyhow!("Could not build the folder permissions."))?;
    let w = win::wide_path(dir);
    unsafe {
        let mut present = 0i32;
        let mut defaulted = 0i32;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut owner: PSID = std::ptr::null_mut();
        GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted);
        GetSecurityDescriptorOwner(sd.0, &mut owner, &mut defaulted);
        let r = SetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        );
        if r != 0 {
            anyhow::bail!("Could not lock {} (error {r}). Run Aeronix as administrator.", dir.display());
        }
    }
    Ok(())
}

/// A single-instance lock that only Administrators and SYSTEM can open. If a normal program created a
/// mutex of the same name first (to stop Aeronix from starting), it is ignored and a protected name is used.
/// Returns the handle (keep it alive) and whether this is the first instance.
pub fn single_instance(name: &str) -> (win::Handle, bool) {
    let sd = sd_from_sddl(LOCKED_OBJECT_SDDL);
    for candidate in [name.to_string(), format!("{name}.Protected")] {
        let w = win::wide(&candidate);
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.as_ref().map(|s| s.0).unwrap_or(std::ptr::null_mut()),
            bInheritHandle: 0,
        };
        unsafe {
            let h: HANDLE = CreateMutexW(&mut sa, 1, w.as_ptr());
            let err = GetLastError();
            if h.is_null() {
                log::warn(format!("the single-instance lock {candidate} is held by a program that denies access; ignoring it"));
                continue;
            }
            let handle = win::Handle(h);
            if err != ERROR_ALREADY_EXISTS {
                return (handle, true);
            }
            let mut owner: PSID = std::ptr::null_mut();
            let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let r = GetSecurityInfo(
                h,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut psd,
            );
            let _free = Sd(psd);
            if r == 0 && is_admin_or_system(owner) {
                return (handle, false); // a genuine copy is running
            }
            log::warn(format!("the single-instance lock {candidate} was created by an untrusted program; ignoring it"));
        }
    }
    (win::Handle(std::ptr::null_mut()), true)
}

/// True when this process runs with administrator rights (elevated token).
pub fn is_elevated() -> bool {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let _t = win::Handle(tok);
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        GetTokenInformation(tok, TokenElevation, &mut e as *mut _ as *mut c_void, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len) != 0
            && e.TokenIsElevated != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_and_cmd() {
        assert!(is_rooted_local_path(r"C:\Program Files\Aeronix"));
        assert!(!is_rooted_local_path(r"\\server\share"));
        assert!(!is_rooted_local_path(r"relative\path"));
        assert!(!is_rooted_local_path(r"C:\a:b"));
        assert!(safe_for_cmd(r"C:\Program Files\Aeronix"));
        assert!(!safe_for_cmd(r"C:\a&b"));
        assert!(is_sha256(&"a".repeat(64)));
        assert!(!is_sha256(&"g".repeat(64)));
    }
}
