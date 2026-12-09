//! Quarantined files are AES-256-CBC encrypted so they cannot run, and carry an HMAC-SHA256 seal so a
//! tampered record cannot be used to write an attacker-chosen file during restore.
//!
//! Layout (identical to the 4.x C# version): `<id>.vault` = IV(16) + ciphertext, `<id>.meta` = UTF-8 lines
//! (path, reason, date, sha256, size), `<id>.mac` = HMAC(key[32..], len(meta) as i32 LE || meta || vault).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

use crate::{log, paths, scanner, secrets, settings};

type Enc = cbc::Encryptor<aes::Aes256>;
type Dec = cbc::Decryptor<aes::Aes256>;

static GATE: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
pub struct VaultItem {
    pub id: String,
    pub original_path: String,
    pub reason: String,
    pub date: String,
    pub hash: String,
    pub size: u64,
}

fn file(id: &str, ext: &str) -> PathBuf {
    paths::quarantine_dir().join(format!("{id}.{ext}"))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn mac(key: &[u8; 64], meta: &[u8], data_file: &Path) -> anyhow::Result<Vec<u8>> {
    let mut h = <Hmac<Sha256> as Mac>::new_from_slice(&key[32..])?;
    h.update(&(meta.len() as i32).to_le_bytes());
    h.update(meta);
    let mut f = File::open(data_file)?;
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into_bytes().to_vec())
}

/// Encrypts the file into the vault and deletes the original.
pub fn add(path: &Path, reason: &str) -> Result<(), String> {
    let _g = GATE.lock().unwrap();
    if !path.is_file() {
        return Err("File no longer exists.".into());
    }
    if paths::is_reparse_point(path) {
        return Err("Links cannot be quarantined.".into());
    }
    if paths::is_under(path, &paths::windows()) {
        return Err("Windows system files are never moved automatically. Use Microsoft Defender or 'sfc /scannow'.".into());
    }
    if paths::is_under(path, &paths::install_dir()) || paths::is_under(path, &paths::data_dir()) {
        return Err("Thoren's own files are protected.".into());
    }
    let id = {
        let mut b = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut b);
        hex::encode(b)
    };
    let data = file(&id, "vault");
    let result = (|| -> anyhow::Result<()> {
        fs::create_dir_all(paths::quarantine_dir())?;
        let key = secrets::vault_key()?;
        let hash = scanner::sha256(path).ok_or_else(|| anyhow::anyhow!("The file is locked or unreadable."))?;
        let plain = {
            use std::os::windows::fs::OpenOptionsExt;
            let mut f = OpenOptions::new().read(true).share_mode(0x1 | 0x4).open(path)?;
            let mut v = Vec::new();
            f.read_to_end(&mut v)?;
            v
        };
        let size = plain.len() as u64;
        let mut iv = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        let cipher = Enc::new(key[..32].into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(&plain);
        {
            let mut out = File::create(&data)?;
            out.write_all(&iv)?;
            out.write_all(&cipher)?;
            out.sync_all()?;
        }
        let meta = [
            path.display().to_string(),
            reason.replace('\n', " "),
            chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
            hash,
            size.to_string(),
        ]
        .join("\n");
        fs::write(file(&id, "meta"), meta.as_bytes())?;
        fs::write(file(&id, "mac"), mac(&key, meta.as_bytes(), &data)?)?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&data);
        let _ = fs::remove_file(file(&id, "meta"));
        return Err(e.to_string());
    }
    if let Err(e) = remove_original(path) {
        delete(&id);
        return Err(format!("Could not remove the original (is it running?): {e}"));
    }
    log::write(format!("Quarantined: {} ({reason})", path.display()));
    Ok(())
}

fn remove_original(path: &Path) -> std::io::Result<()> {
    if let Ok(m) = fs::metadata(path) {
        let mut p = m.permissions();
        if p.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            p.set_readonly(false);
            let _ = fs::set_permissions(path, p);
        }
    }
    fs::remove_file(path)
}

pub fn list() -> Vec<VaultItem> {
    let mut v = Vec::new();
    let Ok(rd) = fs::read_dir(paths::quarantine_dir()) else { return v };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().map(|x| x != "meta").unwrap_or(true) {
            continue;
        }
        let id = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if !valid_id(&id) {
            continue;
        }
        let Ok(text) = fs::read_to_string(&p) else { continue };
        let l: Vec<&str> = text.split('\n').map(|x| x.trim_end_matches('\r')).collect();
        if l.len() < 5 {
            continue;
        }
        let Ok(size) = l[4].trim().parse() else { continue };
        v.push(VaultItem { id, original_path: l[0].into(), reason: l[1].into(), date: l[2].into(), hash: l[3].into(), size });
    }
    v.sort_by(|a, b| b.date.cmp(&a.date));
    v
}

pub fn count() -> usize {
    list().len()
}

/// Verifies the seal, decrypts the file back to where it was, and removes it from the vault.
pub fn restore(id: &str, trust: bool) -> Result<(), String> {
    let _g = GATE.lock().unwrap();
    if !valid_id(id) {
        return Err("Invalid item.".into());
    }
    (|| -> anyhow::Result<()> {
        let meta = fs::read(file(id, "meta"))?;
        let key = secrets::vault_key()?;
        let expected = fs::read(file(id, "mac"))?;
        let mut h = <Hmac<Sha256> as Mac>::new_from_slice(&key[32..])?;
        h.update(&(meta.len() as i32).to_le_bytes());
        h.update(&meta);
        h.update(&fs::read(file(id, "vault"))?);
        if h.verify_slice(&expected).is_err() {
            anyhow::bail!("Integrity check failed: the quarantine record was altered. Not restored.");
        }
        let text = String::from_utf8_lossy(&meta).to_string();
        let lines: Vec<&str> = text.split('\n').collect();
        let target = PathBuf::from(lines[0]);
        if target.exists() {
            anyhow::bail!("A file already exists at {}. Move it first.", target.display());
        }
        let dir = target.parent().ok_or_else(|| anyhow::anyhow!("The original location is not valid."))?;
        fs::create_dir_all(dir)?;
        if paths::is_reparse_point(dir) {
            anyhow::bail!("The original folder is now a link. Not restored.");
        }
        let vault = fs::read(file(id, "vault"))?;
        if vault.len() < 16 {
            anyhow::bail!("Quarantine data is damaged.");
        }
        let iv: [u8; 16] = vault[..16].try_into().unwrap();
        let plain = Dec::new(key[..32].into(), &iv.into())
            .decrypt_padded_vec_mut::<Pkcs7>(&vault[16..])
            .map_err(|_| anyhow::anyhow!("Quarantine data is damaged."))?;
        // Trust first so real-time protection does not immediately take the file back.
        if trust {
            if let Some(h) = lines.get(3) {
                settings::trust(h.trim());
            }
        }
        let mut out = OpenOptions::new().write(true).create_new(true).open(&target)?;
        out.write_all(&plain)?;
        drop(out);
        delete_files(id);
        log::write(format!("{}{}", if trust { "Trusted and restored: " } else { "Restored: " }, target.display()));
        Ok(())
    })()
    .map_err(|e| e.to_string())
}

fn delete_files(id: &str) {
    for ext in ["vault", "meta", "mac"] {
        let _ = fs::remove_file(file(id, ext));
    }
}

pub fn delete(id: &str) {
    if valid_id(id) {
        delete_files(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_seal_restore() {
        let _l = paths::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let data = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        paths::set_data_dir_override(Some(data.path().to_path_buf()));
        fs::create_dir_all(paths::quarantine_dir()).unwrap();

        let target = work.path().join("evil.exe");
        let body = b"MZ pretend malware body".repeat(100);
        fs::write(&target, &body).unwrap();
        add(&target, "test").unwrap();
        assert!(!target.exists(), "original must be removed");
        let items = list();
        assert_eq!(items.len(), 1);
        let vault = fs::read(file(&items[0].id, "vault")).unwrap();
        assert!(!vault.windows(8).any(|w| w == b"pretend "), "vault must not hold plaintext");

        // A tampered record must be refused.
        let mut meta = fs::read(file(&items[0].id, "meta")).unwrap();
        meta[0] ^= 1;
        let original_meta = fs::read(file(&items[0].id, "meta")).unwrap();
        fs::write(file(&items[0].id, "meta"), &meta).unwrap();
        assert!(restore(&items[0].id, false).is_err());
        fs::write(file(&items[0].id, "meta"), &original_meta).unwrap();

        restore(&items[0].id, false).unwrap();
        assert_eq!(fs::read(&target).unwrap(), body);
        assert_eq!(count(), 0);
        paths::set_data_dir_override(None);
    }
}
