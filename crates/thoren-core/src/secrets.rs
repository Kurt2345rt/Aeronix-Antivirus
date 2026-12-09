//! The quarantine key, protected with Windows DPAPI (machine scope) so a copied key file is useless on another PC.
//! Byte-compatible with the 4.x C# version: "AXK1" + DPAPI blob, entropy "Thoren.vault.key.v1".

use std::path::PathBuf;
use std::sync::Mutex;

use rand::RngCore;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::*;

use crate::{fileio, log, paths};

const MAGIC: &[u8; 4] = b"AXK1";
const ENTROPY: &[u8] = b"Thoren.vault.key.v1";

static CACHE: Mutex<Option<(PathBuf, [u8; 64])>> = Mutex::new(None);

fn key_file() -> PathBuf {
    paths::data_dir().join("vault.key")
}

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
}

fn dpapi(data: &[u8], protect: bool, entropy: &[u8]) -> anyhow::Result<Vec<u8>> {
    let input = blob(data);
    let entropy = blob(entropy);
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // Machine scope so the service (SYSTEM) and the window (an administrator) can both open it.
    // The folder ACL limits who can read the file at all.
    let flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;
    let ok = unsafe {
        if protect {
            CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), flags, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), flags, &mut out)
        }
    };
    if ok == 0 {
        anyhow::bail!("Windows could not {} the quarantine key", if protect { "protect" } else { "open" });
    }
    let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    unsafe { LocalFree(out.pbData as _) };
    Ok(v)
}

fn store(key: &[u8; 64]) -> anyhow::Result<()> {
    let mut file = MAGIC.to_vec();
    file.extend(dpapi(key, true, ENTROPY)?);
    std::fs::create_dir_all(paths::data_dir())?;
    fileio::write_atomic(&key_file(), &file)?;
    Ok(())
}

/// The 64-byte quarantine key: bytes 0..32 are the AES-256 key, bytes 32..64 the HMAC key.
pub fn vault_key() -> anyhow::Result<[u8; 64]> {
    let mut cache = CACHE.lock().unwrap();
    let dir = paths::data_dir();
    if let Some((d, k)) = cache.as_ref() {
        if *d == dir {
            return Ok(*k);
        }
    }
    let path = key_file();
    fileio::recover(&path);
    let key: [u8; 64] = if path.exists() {
        let file = std::fs::read(&path)?;
        if file.len() == 64 {
            // 4.0 stored it in the clear
            let k: [u8; 64] = file.try_into().unwrap();
            store(&k)?;
            log::write("Quarantine key upgraded to encrypted storage");
            k
        } else if file.len() > 4 && &file[..4] == MAGIC {
            let (plain, earlier) = match dpapi(&file[4..], false, ENTROPY) {
                Ok(plain) => (plain, false),
                Err(e) => (dpapi(&file[4..], false, crate::previous::QUARANTINE_KEY).map_err(|_| e)?, true),
            };
            let k: [u8; 64] = plain.try_into().map_err(|_| anyhow::anyhow!("The quarantine key file is damaged."))?;
            if earlier {
                store(&k)?;
            }
            k
        } else {
            anyhow::bail!("The quarantine key file is damaged.");
        }
    } else {
        let mut k = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut k);
        store(&k)?;
        k
    };
    *cache = Some((dir, key));
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_sealed_under_the_earlier_name_is_kept_and_sealed_again() {
        let _lock = paths::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("thoren-key-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        paths::set_data_dir_override(Some(dir.clone()));
        let key = [7u8; 64];
        let mut file = MAGIC.to_vec();
        file.extend(dpapi(&key, true, crate::previous::QUARANTINE_KEY).unwrap());
        std::fs::write(key_file(), &file).unwrap();

        assert_eq!(vault_key().unwrap(), key);
        let saved = std::fs::read(key_file()).unwrap();
        assert_eq!(dpapi(&saved[4..], false, ENTROPY).unwrap(), key);
        paths::set_data_dir_override(None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
