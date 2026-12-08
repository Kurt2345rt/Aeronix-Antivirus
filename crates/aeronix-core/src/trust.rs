//! Real Windows signature verification (WinVerifyTrust). It checks the file's contents against the
//! signature, and also checks Windows catalog files, which is how most built-in Windows programs are
//! signed. Reading the certificate alone does neither.

use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use windows_sys::core::GUID;

use crate::{log, win};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TrustState {
    #[default]
    Unknown,
    Trusted,
    Unsigned,
    Untrusted,
    Tampered,
}

#[derive(Clone, Debug, Default)]
pub struct TrustInfo {
    pub state: TrustState,
    pub publisher: String,
    pub catalog: bool,
}

impl TrustInfo {
    pub fn describe(&self) -> String {
        match self.state {
            TrustState::Trusted => format!("Verified: {}", if self.publisher.is_empty() { "Windows catalog" } else { &self.publisher }),
            TrustState::Unsigned => "Not signed".into(),
            TrustState::Untrusted => {
                if self.publisher.is_empty() { "Untrusted signature".into() } else { format!("Untrusted signature: {}", self.publisher) }
            }
            TrustState::Tampered => "MODIFIED after signing".into(),
            TrustState::Unknown => "Could not check".into(),
        }
    }
}

// ---- WinTrust / catalog FFI (declared here so the struct layouts are explicit) ----

const VERIFY_V2: GUID = GUID::from_u128(0x00AAC56B_CD44_11d0_8CC2_00C04FC295EE);
const WTD_UI_NONE: u32 = 2;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_CHOICE_CATALOG: u32 = 2;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x1000;
const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;

const TRUST_E_NOSIGNATURE: u32 = 0x800B0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B0001;
const TRUST_E_BAD_DIGEST: u32 = 0x80096010;

#[repr(C)]
struct WintrustFileInfo {
    cb_struct: u32,
    path: *const u16,
    h_file: *mut c_void,
    known_subject: *const GUID,
}

#[repr(C)]
struct WintrustCatalogInfo {
    cb_struct: u32,
    catalog_version: u32,
    catalog_path: *const u16,
    member_tag: *const u16,
    member_path: *const u16,
    h_member_file: *mut c_void,
    hash: *const u8,
    cb_hash: u32,
    catalog_context: *mut c_void,
    h_cat_admin: *mut c_void,
}

#[repr(C)]
struct WintrustData {
    cb_struct: u32,
    policy: *mut c_void,
    sip: *mut c_void,
    ui_choice: u32,
    revocation: u32,
    union_choice: u32,
    union_ptr: *mut c_void,
    state_action: u32,
    state: *mut c_void,
    url: *const u16,
    prov_flags: u32,
    ui_context: u32,
    signature_settings: *mut c_void,
}

#[repr(C)]
struct CatalogInfo {
    cb_struct: u32,
    file: [u16; 260],
}

/// Leading fields of CRYPT_PROVIDER_CERT; only `p_cert` is read.
#[repr(C)]
struct CryptProviderCertPrefix {
    cb_struct: u32,
    p_cert: *const c_void,
}

#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(hwnd: *mut c_void, action: *mut GUID, data: *mut c_void) -> i32;
    fn WTHelperProvDataFromStateData(state: *mut c_void) -> *mut c_void;
    fn WTHelperGetProvSignerFromChain(prov: *mut c_void, signer: u32, counter: i32, counter_idx: u32) -> *mut c_void;
    fn WTHelperGetProvCertFromChain(signer: *mut c_void, cert: u32) -> *mut CryptProviderCertPrefix;
    fn CryptCATAdminAcquireContext2(admin: *mut *mut c_void, subsystem: *const GUID, algorithm: *const u16, policy: *const c_void, flags: u32) -> i32;
    fn CryptCATAdminCalcHashFromFileHandle2(admin: *mut c_void, file: *mut c_void, cb: *mut u32, hash: *mut u8, flags: u32) -> i32;
    fn CryptCATAdminEnumCatalogFromHash(admin: *mut c_void, hash: *const u8, cb: u32, flags: u32, prev: *mut *mut c_void) -> *mut c_void;
    fn CryptCATCatalogInfoFromContext(catalog: *mut c_void, info: *mut CatalogInfo, flags: u32) -> i32;
    fn CryptCATAdminReleaseCatalogContext(admin: *mut c_void, catalog: *mut c_void, flags: u32) -> i32;
    fn CryptCATAdminReleaseContext(admin: *mut c_void, flags: u32) -> i32;
}

#[link(name = "crypt32")]
extern "system" {
    fn CertGetNameStringW(cert: *const c_void, kind: u32, flags: u32, para: *const c_void, name: *mut u16, cch: u32) -> u32;
}

/// Runs WinVerifyTrust and returns (result, signer display name).
unsafe fn verify(choice: u32, target: *mut c_void) -> (u32, String) {
    let mut d = WintrustData {
        cb_struct: std::mem::size_of::<WintrustData>() as u32,
        policy: std::ptr::null_mut(),
        sip: std::ptr::null_mut(),
        ui_choice: WTD_UI_NONE,
        revocation: 0,
        union_choice: choice,
        union_ptr: target,
        state_action: WTD_STATEACTION_VERIFY,
        state: std::ptr::null_mut(),
        url: std::ptr::null(),
        prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL, // never stall on the network
        ui_context: 0,
        signature_settings: std::ptr::null_mut(),
    };
    let mut action = VERIFY_V2;
    let invalid = -1isize as *mut c_void;
    let r = WinVerifyTrust(invalid, &mut action, &mut d as *mut _ as *mut c_void) as u32;
    let mut signer = String::new();
    if !d.state.is_null() {
        let prov = WTHelperProvDataFromStateData(d.state);
        if !prov.is_null() {
            let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
            if !sgnr.is_null() {
                let cert = WTHelperGetProvCertFromChain(sgnr, 0);
                if !cert.is_null() && !(*cert).p_cert.is_null() {
                    let mut buf = [0u16; 256];
                    let n = CertGetNameStringW((*cert).p_cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, std::ptr::null(), buf.as_mut_ptr(), buf.len() as u32);
                    if n > 1 {
                        signer = win::from_wide(&buf);
                    }
                }
            }
        }
    }
    d.state_action = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(invalid, &mut action, &mut d as *mut _ as *mut c_void);
    (r, signer)
}

fn verify_file(path: &Path) -> (u32, String) {
    let w = win::wide_path(path);
    let mut f = WintrustFileInfo {
        cb_struct: std::mem::size_of::<WintrustFileInfo>() as u32,
        path: w.as_ptr(),
        h_file: std::ptr::null_mut(),
        known_subject: std::ptr::null(),
    };
    unsafe { verify(WTD_CHOICE_FILE, &mut f as *mut _ as *mut c_void) }
}

/// Looks the file's hash up in the Windows catalogs and verifies the catalog that lists it.
fn verify_catalog(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    for alg in ["SHA256", "SHA1"] {
        let walg = win::wide(alg);
        let mut admin: *mut c_void = std::ptr::null_mut();
        unsafe {
            if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), walg.as_ptr(), std::ptr::null(), 0) == 0 {
                continue;
            }
            let result = (|| {
                let mut cb: u32 = 64;
                let mut hash = [0u8; 64];
                if CryptCATAdminCalcHashFromFileHandle2(admin, file.as_raw_handle() as *mut c_void, &mut cb, hash.as_mut_ptr(), 0) == 0 {
                    return None;
                }
                let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), cb, 0, std::ptr::null_mut());
                if cat.is_null() {
                    return None;
                }
                let mut ci = CatalogInfo { cb_struct: std::mem::size_of::<CatalogInfo>() as u32, file: [0; 260] };
                let out = if CryptCATCatalogInfoFromContext(cat, &mut ci, 0) != 0 {
                    let tag = win::wide(hex::encode_upper(&hash[..cb as usize]));
                    let member = win::wide_path(path);
                    let mut w = WintrustCatalogInfo {
                        cb_struct: std::mem::size_of::<WintrustCatalogInfo>() as u32,
                        catalog_version: 0,
                        catalog_path: ci.file.as_ptr(),
                        member_tag: tag.as_ptr(),
                        member_path: member.as_ptr(),
                        h_member_file: std::ptr::null_mut(),
                        hash: hash.as_ptr(),
                        cb_hash: cb,
                        catalog_context: std::ptr::null_mut(),
                        h_cat_admin: admin,
                    };
                    let (r, signer) = verify(WTD_CHOICE_CATALOG, &mut w as *mut _ as *mut c_void);
                    if r == 0 { Some(signer) } else { None }
                } else {
                    None
                };
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                out
            })();
            CryptCATAdminReleaseContext(admin, 0);
            if result.is_some() {
                return result;
            }
        }
    }
    None
}

static CACHE: LazyLock<Mutex<HashMap<String, TrustInfo>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Verifies the Authenticode signature (embedded or catalog). Results are cached per file version.
pub fn check(path: &Path) -> TrustInfo {
    let mut info = TrustInfo::default();
    let Ok(meta) = std::fs::metadata(path) else { return info };
    if !meta.is_file() {
        return info;
    }
    let key = format!("{}|{}|{}|{}", path.display().to_string().to_lowercase(), meta.len(), meta.last_write_time(), meta.creation_time());
    if let Some(hit) = CACHE.lock().unwrap().get(&key) {
        return hit.clone();
    }
    let (r, signer) = verify_file(path);
    match r {
        0 => {
            info.state = TrustState::Trusted;
            info.publisher = signer;
        }
        TRUST_E_BAD_DIGEST => {
            info.state = TrustState::Tampered;
            info.publisher = signer;
        }
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => match verify_catalog(path) {
            Some(cat_signer) => {
                info.state = TrustState::Trusted;
                info.catalog = true;
                info.publisher = cat_signer;
            }
            None => info.state = TrustState::Unsigned,
        },
        other => {
            info.state = TrustState::Untrusted;
            info.publisher = signer;
            if other == 0x800B0109 || other == 0x800B010C || other == 0x800B0101 {
                // untrusted root, revoked, expired: still recorded as untrusted
            } else if signer_is_unexpected(other) {
                log::write(format!("Signature check returned 0x{other:08X} for {}", path.display()));
            }
        }
    }
    let mut c = CACHE.lock().unwrap();
    if c.len() > 5000 {
        c.clear();
    }
    c.insert(key, info.clone());
    info
}

fn signer_is_unexpected(code: u32) -> bool {
    // E_ACCESSDENIED / file locked: worth a log line when diagnosing
    code == 0x80070005 || code == 0x80070020
}
