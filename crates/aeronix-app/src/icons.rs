//! Program icons for the process list, read from each executable through the Windows shell.
//!
//! Extraction runs on a worker thread (`warm`) and is cached by path; the UI thread only turns
//! cached pixels into `slint::Image`s.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows_sys::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

struct Pixels {
    w: u32,
    h: u32,
    rgba: Vec<u8>,
}

/// Path (lower case) -> icon pixels, or None when the file has no usable icon.
static CACHE: LazyLock<Mutex<HashMap<String, Option<Arc<Pixels>>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

thread_local! {
    static IMAGES: RefCell<HashMap<String, Image>> = RefCell::new(HashMap::new());
}

/// Reads the icons of paths not seen before. Call from a worker thread.
pub fn warm<'a>(paths: impl Iterator<Item = &'a str>) {
    let todo: Vec<String> = {
        let cache = CACHE.lock().unwrap();
        let mut v: Vec<String> = paths.filter(|p| !p.is_empty()).map(|p| p.to_lowercase()).filter(|p| !cache.contains_key(p)).collect();
        v.sort();
        v.dedup();
        v
    };
    if todo.is_empty() {
        return;
    }
    unsafe {
        let _ = windows_sys::Win32::System::Com::CoInitializeEx(std::ptr::null(), windows_sys::Win32::System::Com::COINIT_APARTMENTTHREADED as u32);
    }
    for p in todo {
        let px = extract(&p).map(Arc::new);
        CACHE.lock().unwrap().insert(p, px);
    }
}

/// The icon for a program path, if one was read. UI thread only.
pub fn image(path: &str) -> Option<Image> {
    if path.is_empty() {
        return None;
    }
    let key = path.to_lowercase();
    if let Some(img) = IMAGES.with(|m| m.borrow().get(&key).cloned()) {
        return Some(img);
    }
    let px = CACHE.lock().unwrap().get(&key).cloned().flatten()?;
    let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&px.rgba, px.w, px.h);
    let img = Image::from_rgba8(buf);
    IMAGES.with(|m| m.borrow_mut().insert(key, img.clone()));
    Some(img)
}

fn extract(path: &str) -> Option<Pixels> {
    unsafe {
        let wide = aeronix_core::win::wide(path);
        let mut info: SHFILEINFOW = std::mem::zeroed();
        let ok = SHGetFileInfoW(wide.as_ptr(), FILE_ATTRIBUTE_NORMAL, &mut info, std::mem::size_of::<SHFILEINFOW>() as u32, SHGFI_ICON | SHGFI_LARGEICON);
        if ok == 0 || info.hIcon.is_null() {
            return None;
        }
        let px = icon_pixels(info.hIcon);
        DestroyIcon(info.hIcon);
        px
    }
}

unsafe fn icon_pixels(icon: HICON) -> Option<Pixels> {
    let mut ii: ICONINFO = std::mem::zeroed();
    if GetIconInfo(icon, &mut ii) == 0 {
        return None;
    }
    let result = (|| {
        if ii.hbmColor.is_null() {
            return None; // monochrome icon: not worth showing
        }
        let mut bm: BITMAP = std::mem::zeroed();
        if GetObjectW(ii.hbmColor, std::mem::size_of::<BITMAP>() as i32, &mut bm as *mut _ as *mut _) == 0 {
            return None;
        }
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        if w <= 0 || h <= 0 || w > 256 || h > 256 {
            return None;
        }
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        if dc.is_null() {
            return None;
        }
        let mut bi: BITMAPINFO = std::mem::zeroed();
        bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h; // top-down
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        let got = GetDIBits(dc, ii.hbmColor, 0, h as u32, bgra.as_mut_ptr() as *mut _, &mut bi, DIB_RGB_COLORS);
        let mut mask = vec![0u8; (w * h * 4) as usize];
        let has_mask = !ii.hbmMask.is_null() && GetDIBits(dc, ii.hbmMask, 0, h as u32, mask.as_mut_ptr() as *mut _, &mut bi, DIB_RGB_COLORS) != 0;
        DeleteDC(dc);
        if got == 0 {
            return None;
        }
        // Old icons carry no alpha channel: take transparency from the mask instead.
        let no_alpha = bgra.chunks_exact(4).all(|p| p[3] == 0);
        let mut rgba = Vec::with_capacity(bgra.len());
        for (i, p) in bgra.chunks_exact(4).enumerate() {
            let a = if no_alpha {
                if has_mask && mask[i * 4] != 0 { 0 } else { 255 }
            } else {
                p[3]
            };
            rgba.extend_from_slice(&[p[2], p[1], p[0], a]);
        }
        Some(Pixels { w: w as u32, h: h as u32, rgba })
    })();
    if !ii.hbmColor.is_null() {
        DeleteObject(ii.hbmColor);
    }
    if !ii.hbmMask.is_null() {
        DeleteObject(ii.hbmMask);
    }
    result
}
