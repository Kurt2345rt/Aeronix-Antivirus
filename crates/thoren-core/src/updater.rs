//! Signed signature updates. A feed is only accepted with a valid RSA (PKCS#1 v1.5, SHA-256) signature
//! from the key built into this copy, and only when its `#version N` is newer than the installed one.
//! The format matches the 4.x C# version and tools\FeedTool.

use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine;
use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
use sha2::{Digest, Sha256};

use crate::{log, paths, settings, signatures};

/// The public half of YOUR signing key, as written by `FeedTool keygen` (XML with Modulus/Exponent).
/// Replace the file and rebuild. Updates are refused while it is empty.
pub const PUBLIC_KEY: &str = include_str!("../update_public_key.xml");

const MAX_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct UpdateResult {
    pub ok: bool,
    pub message: String,
    pub added: usize,
}

fn version_file() -> PathBuf {
    paths::data_dir().join("feedversion.txt")
}

pub fn last_version() -> i64 {
    std::fs::read_to_string(version_file()).ok().and_then(|t| t.lines().next().and_then(|l| l.trim().parse().ok())).unwrap_or(0)
}

pub fn last_text() -> String {
    match std::fs::read_to_string(version_file()) {
        Err(_) => "No update installed yet.".into(),
        Ok(t) => {
            let l: Vec<&str> = t.lines().collect();
            match (l.first(), l.get(1)) {
                (Some(v), Some(d)) => format!("Feed version {v}, installed {d}."),
                (Some(v), None) => format!("Feed version {v}."),
                _ => "No update installed yet.".into(),
            }
        }
    }
}

fn xml_field(xml: &str, tag: &str) -> Option<Vec<u8>> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)? + s;
    base64::engine::general_purpose::STANDARD.decode(xml[s..e].trim()).ok()
}

/// Parses a .NET `RSAKeyValue` XML public key.
pub fn parse_public_key(xml: &str) -> Option<RsaPublicKey> {
    let n = xml_field(xml, "Modulus")?;
    let e = xml_field(xml, "Exponent")?;
    RsaPublicKey::new(BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e)).ok()
}

/// Returns the feed version when the feed is genuine and newer than the one installed.
pub fn verify(feed: &[u8], signature: &[u8], public_key_xml: &str) -> Result<i64, String> {
    if public_key_xml.trim().is_empty() {
        return Err("Updates are not set up: no signing key is built into this copy. Run FeedTool keygen and rebuild.".into());
    }
    let key = parse_public_key(public_key_xml).ok_or_else(|| "The built-in update key is malformed.".to_string())?;
    let digest = Sha256::digest(feed);
    key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, signature).map_err(|_| "The update's signature is invalid. It was rejected.".to_string())?;
    let text = String::from_utf8_lossy(feed);
    let first = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let version: i64 = first
        .strip_prefix("#version ")
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| "The update has no version number.".to_string())?;
    let last = last_version();
    if version <= last {
        return Err(format!("Already up to date (version {last})."));
    }
    Ok(version)
}

pub fn apply(feed: &[u8], signature: &[u8], public_key_xml: &str) -> UpdateResult {
    let version = match verify(feed, signature, public_key_xml) {
        Ok(v) => v,
        Err(message) => return UpdateResult { message, ..Default::default() },
    };
    let text = String::from_utf8_lossy(feed).to_string();
    let added = signatures::import(text.lines());
    // Feed lines "site <domain> <category>" extend the dangerous-site list.
    let sites: String = text.lines().filter(|l| l.starts_with("site ")).map(|l| format!("{l}\n")).collect();
    if !sites.is_empty() {
        crate::web::import_threats(&sites, "dangerous site");
    }
    let _ = std::fs::write(version_file(), format!("{version}\r\n{}\r\n", chrono::Local::now().format("%Y-%m-%d %H:%M")));
    log::write(format!("Signature feed {version} installed, {added} new"));
    UpdateResult { ok: true, added, message: format!("Installed feed version {version}: {added} new signature(s).") }
}

/// Fetches a file over HTTPS only, up to 32 MB.
pub fn download(url: &str) -> Result<Vec<u8>, String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).redirects(3).https_only(true).user_agent(&format!("Thoren/{}", crate::VERSION)).build();
    let resp = agent.get(url).call().map_err(|e| e.to_string())?;
    if !resp.get_url().starts_with("https://") {
        return Err("The server redirected to an unencrypted address.".into());
    }
    if resp.header("Content-Length").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) > MAX_BYTES {
        return Err("The update is too large.".into());
    }
    let mut v = Vec::new();
    resp.into_reader().take(MAX_BYTES + 1).read_to_end(&mut v).map_err(|e| e.to_string())?;
    if v.len() as u64 > MAX_BYTES {
        return Err("The update is too large.".into());
    }
    Ok(v)
}

/// Downloads `<feed>` and `<feed>.sig` from the configured https address and installs them if genuine.
pub fn update() -> UpdateResult {
    let url = settings::update_url();
    if url.is_empty() {
        return UpdateResult { message: "No feed address is set.".into(), ..Default::default() };
    }
    if !url.to_lowercase().starts_with("https://") {
        return UpdateResult { message: "The feed address must start with https://".into(), ..Default::default() };
    }
    let feed = match download(&url) {
        Ok(f) => f,
        Err(e) => return UpdateResult { message: format!("Could not download the update: {e}"), ..Default::default() },
    };
    let sig = match download(&format!("{url}.sig")) {
        Ok(s) => s,
        Err(e) => return UpdateResult { message: format!("Could not download the update signature: {e}"), ..Default::default() },
    };
    let r = apply(&feed, &sig, PUBLIC_KEY);
    if !r.ok {
        log::write(format!("Signature update not applied: {}", r.message));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::RsaPrivateKey;

    #[test]
    fn signed_feed_round_trip() {
        let _l = paths::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        paths::set_data_dir_override(Some(dir.path().to_path_buf()));
        let mut rng = rand::thread_rng();
        let sk = RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let pk = sk.to_public_key();
        use rsa::traits::PublicKeyParts;
        let b64 = |b: Vec<u8>| base64::engine::general_purpose::STANDARD.encode(b);
        let xml = format!("<RSAKeyValue><Modulus>{}</Modulus><Exponent>{}</Exponent></RSAKeyValue>", b64(pk.n().to_bytes_be()), b64(pk.e().to_bytes_be()));
        let feed = b"#version 7\nabc\n".to_vec();
        let sig = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&feed)).unwrap();
        assert_eq!(verify(&feed, &sig, &xml), Ok(7));
        let mut bad = feed.clone();
        bad[10] = b'x';
        assert!(verify(&bad, &sig, &xml).is_err());
        assert!(verify(&feed, &sig, "").is_err());
        paths::set_data_dir_override(None);
    }
}
