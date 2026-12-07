//! The user's own picture for the new tab page. A copy is kept in the browser's folder and served
//! only to the new tab page; websites cannot ask for it.

use std::path::PathBuf;

const MAX_BYTES: u64 = 20 * 1024 * 1024;

fn file() -> PathBuf {
    crate::store::browser_dir().join("wallpaper")
}

/// The picture type, judged by the file's first bytes rather than its name.
fn kind(bytes: &[u8]) -> Option<&'static str> {
    match bytes {
        [0xFF, 0xD8, 0xFF, ..] => Some("image/jpeg"),
        [0x89, b'P', b'N', b'G', ..] => Some("image/png"),
        [b'G', b'I', b'F', b'8', ..] => Some("image/gif"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => Some("image/webp"),
        [b'B', b'M', ..] => Some("image/bmp"),
        _ => None,
    }
}

/// Asks for a picture and keeps a copy of it. Ok(false) when the user cancels.
pub fn choose() -> Result<bool, String> {
    let Some(from) = rfd::FileDialog::new().set_title("Choose a background picture").add_filter("Pictures", &["jpg", "jpeg", "png", "webp", "gif", "bmp"]).pick_file() else {
        return Ok(false);
    };
    let size = std::fs::metadata(&from).map_err(|e| format!("Could not read that file: {e}"))?.len();
    if size > MAX_BYTES {
        return Err("That picture is larger than 20 MB. Choose a smaller one.".into());
    }
    let bytes = std::fs::read(&from).map_err(|e| format!("Could not read that file: {e}"))?;
    if kind(&bytes).is_none() {
        return Err("That file is not a JPG, PNG, WebP, GIF or BMP picture.".into());
    }
    let _ = std::fs::create_dir_all(crate::store::browser_dir());
    std::fs::write(file(), bytes).map_err(|e| format!("Could not save the picture: {e}"))?;
    Ok(true)
}

/// Changes when the picture does (0 when there is none), so the page knows to load it again.
pub fn version() -> u64 {
    std::fs::metadata(file()).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn read() -> Option<(&'static str, Vec<u8>)> {
    let bytes = std::fs::read(file()).ok()?;
    Some((kind(&bytes)?, bytes))
}

#[cfg(test)]
mod tests {
    use super::kind;

    #[test]
    fn only_real_pictures() {
        assert_eq!(kind(&[0x89, b'P', b'N', b'G', 13, 10]), Some("image/png"));
        assert_eq!(kind(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(kind(b"<svg onload=alert(1)>"), None);
        assert_eq!(kind(b"MZ\x90\0"), None);
    }
}
