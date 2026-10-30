//! Windows clipboard reader.
//!
//! The change counter (`GetClipboardSequenceNumber`) is read on every tick
//! without opening the clipboard, so an idle tick is one syscall. The clipboard
//! is only opened once the counter has actually moved, and the concealed-content
//! check runs before any content is read.

use super::types::{PollState, Snapshot};
use once_cell::sync::Lazy;
use std::ffi::c_void;
use std::path::PathBuf;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, GetClipboardData, GetClipboardSequenceNumber, IsClipboardFormatAvailable,
    OpenClipboard, RegisterClipboardFormatW,
};
use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

const CF_UNICODETEXT: u32 = 13;
const CF_DIB: u32 = 8;
const CF_HDROP: u32 = 15;

/// Set by password managers and anything else that must not be recorded.
/// Registering once is enough -- the atom is process-wide and stable.
static CF_EXCLUDE_FROM_MONITORING: Lazy<u32> = Lazy::new(|| {
    let name: Vec<u16> = "ExcludeClipboardContentFromMonitorProcessing\0"
        .encode_utf16()
        .collect();
    unsafe { RegisterClipboardFormatW(PCWSTR(name.as_ptr())) }
});

/// The formatting browsers, Office and most editors put next to the plain text.
static CF_HTML: Lazy<u32> = Lazy::new(|| {
    let name: Vec<u16> = "HTML Format\0".encode_utf16().collect();
    unsafe { RegisterClipboardFormatW(PCWSTR(name.as_ptr())) }
});

/// Closes the clipboard on every exit path, including early returns and panics.
struct ClipboardGuard;

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

/// Another process can hold the clipboard open briefly; a few short retries are
/// normal and far better than dropping the entry.
fn open_clipboard() -> Option<ClipboardGuard> {
    for attempt in 0..5 {
        let ok = unsafe { OpenClipboard(None) };
        if ok.is_ok() {
            return Some(ClipboardGuard);
        }
        std::thread::sleep(std::time::Duration::from_millis(10 * (attempt + 1)));
    }
    tracing::debug!("clipboard stayed locked by another process; skipping this change");
    None
}

pub fn poll(state: &mut PollState) -> Snapshot {
    let seq = unsafe { GetClipboardSequenceNumber() } as u64;
    if state.primed && seq == state.last_change {
        return Snapshot::Unchanged;
    }
    state.last_change = seq;

    // The first tick after launch establishes the baseline. Recording whatever
    // happened to be on the clipboard before Cliptack started would be surprising.
    if !state.primed {
        state.primed = true;
        return Snapshot::Unchanged;
    }

    let _guard = match open_clipboard() {
        Some(g) => g,
        None => return Snapshot::Unsupported,
    };

    // Hard requirement: check this before touching any content, and return
    // without ever materialising the bytes.
    let excluded = *CF_EXCLUDE_FROM_MONITORING;
    if excluded != 0 && unsafe { IsClipboardFormatAvailable(excluded) }.is_ok() {
        return Snapshot::Concealed;
    }

    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_ok() {
        if let Some(text) = read_text() {
            return Snapshot::Text { text, html: read_html() };
        }
    }

    if unsafe { IsClipboardFormatAvailable(CF_DIB) }.is_ok() {
        if let Some(png) = read_dib_as_png() {
            return Snapshot::Image(png);
        }
    }

    // A file copied in Explorer carries only a path (CF_HDROP), never pixels.
    // Last in the chain, so an app that offers real text or image data is
    // always preferred over the file it happens to be backed by.
    if unsafe { IsClipboardFormatAvailable(CF_HDROP) }.is_ok() {
        if let Some(paths) = read_dropped_files() {
            // Reading a picture off disk can be slow (a network share, a
            // sleeping drive). The clipboard is a shared lock, so let go of it
            // first -- the paths are all that was needed from it.
            drop(_guard);
            // One picture is kept as the picture, as it always has been: it
            // previews, and pastes into anything that takes an image.
            if let [path] = paths.as_slice() {
                if let Some(png) = super::image_file_to_png(path) {
                    return Snapshot::Image(png);
                }
            }
            if paths.len() <= super::types::MAX_FILES {
                return Snapshot::Files(paths);
            }
            tracing::debug!(count = paths.len(), "too many files copied at once; not recorded");
        }
    }

    Snapshot::Unsupported
}

/// Every file and folder on the clipboard. Several make one entry, not one
/// each: they were copied together and are pasted back together.
fn read_dropped_files() -> Option<Vec<PathBuf>> {
    let handle = unsafe { GetClipboardData(CF_HDROP) }.ok()?;
    let files = with_global(handle, |ptr, size| {
        parse_dropfiles(unsafe { std::slice::from_raw_parts(ptr, size) })
    })?;
    (!files.is_empty()).then_some(files)
}

/// Reads the paths out of a DROPFILES block: a 20-byte header (offset of the
/// list, a POINT, and two flags, the last being "paths are UTF-16") followed by
/// NUL-separated paths and an empty string as terminator.
fn parse_dropfiles(bytes: &[u8]) -> Option<Vec<PathBuf>> {
    let u32_at = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(o..o + 4)?.try_into().ok()?))
    };
    let start = u32_at(0)? as usize;
    let wide = u32_at(16)? != 0;
    let list = bytes.get(start..)?;

    let mut paths = Vec::new();
    if wide {
        let units: Vec<u16> = list
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        for part in units.split(|&u| u == 0) {
            if part.is_empty() {
                break;
            }
            paths.push(PathBuf::from(String::from_utf16_lossy(part)));
        }
    } else {
        for part in list.split(|&b| b == 0) {
            if part.is_empty() {
                break;
            }
            paths.push(PathBuf::from(String::from_utf8_lossy(part).into_owned()));
        }
    }
    Some(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dropfiles(paths: &[&str], wide: bool) -> Vec<u8> {
        let mut out = vec![0u8; 20];
        out[0..4].copy_from_slice(&20u32.to_le_bytes());
        out[16..20].copy_from_slice(&(wide as u32).to_le_bytes());
        for p in paths {
            if wide {
                for u in p.encode_utf16() {
                    out.extend_from_slice(&u.to_le_bytes());
                }
                out.extend_from_slice(&[0, 0]);
            } else {
                out.extend_from_slice(p.as_bytes());
                out.push(0);
            }
        }
        out.extend_from_slice(if wide { &[0, 0] } else { &[0] });
        out
    }

    #[test]
    fn parses_one_wide_path() {
        let block = dropfiles(&[r"C:\Users\Me\Pictures\cat.png"], true);
        assert_eq!(
            parse_dropfiles(&block).unwrap(),
            vec![PathBuf::from(r"C:\Users\Me\Pictures\cat.png")]
        );
    }

    #[test]
    fn parses_several_paths_and_non_ascii() {
        let block = dropfiles(&[r"C:\a\é.png", r"C:\b\ü.jpg"], true);
        assert_eq!(parse_dropfiles(&block).unwrap().len(), 2);
    }

    #[test]
    fn parses_ansi_lists() {
        let block = dropfiles(&[r"C:\a\b.png"], false);
        assert_eq!(parse_dropfiles(&block).unwrap(), vec![PathBuf::from(r"C:\a\b.png")]);
    }

    /// A CF_HTML block laid out the way Chrome and arboard write one, with the
    /// offsets computed rather than typed.
    fn cf_html(fragment: &str) -> Vec<u8> {
        let head = |sh: usize, eh: usize, sf: usize, ef: usize| {
            format!(
                "Version:0.9\r\nStartHTML:{sh:010}\r\nEndHTML:{eh:010}\r\nStartFragment:{sf:010}\r\nEndFragment:{ef:010}\r\n"
            )
        };
        let before = "<html><body>\r\n<!--StartFragment-->";
        let after = "<!--EndFragment-->\r\n</body></html>";
        let h = head(0, 0, 0, 0).len();
        let sf = h + before.len();
        let ef = sf + fragment.len();
        let mut out = head(h, ef + after.len(), sf, ef);
        out.push_str(before);
        out.push_str(fragment);
        out.push_str(after);
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&[0, 0, 0]); // NUL plus GlobalSize padding
        bytes
    }

    #[test]
    fn html_fragment_is_cut_by_the_header_offsets() {
        let frag = r#"<b>Bold</b> and <a href="https://x.dev">a link</a> — ü"#;
        assert_eq!(html_fragment(&cf_html(frag)).as_deref(), Some(frag));
    }

    #[test]
    fn html_fragment_falls_back_to_the_marker_comments() {
        let mut block = cf_html("<i>hi</i>");
        // Offsets pointing past the end, as a careless writer might leave them.
        let bad = String::from_utf8(block.clone()).unwrap().replace("StartFragment:0", "StartFragment:9");
        block = bad.into_bytes();
        assert_eq!(html_fragment(&block).as_deref(), Some("<i>hi</i>"));
    }

    #[test]
    fn html_fragment_rejects_malformed_blocks() {
        assert!(html_fragment(&[]).is_none());
        assert!(html_fragment(b"Version:0.9\r\n").is_none());
        assert!(html_fragment(b"<html><body>no header, no markers</body></html>").is_none());
        assert!(html_fragment(&cf_html("   ")).is_none());
        // Truncated mid-document: offsets run off the end and the end marker is gone.
        let full = cf_html("<b>cut</b>");
        assert!(html_fragment(&full[..full.len() / 2 + 40]).is_none());
    }

    /// The real clipboard: what Cliptack writes on paste (arboard's CF_HTML) is
    /// what it reads back on capture. Ignored because it borrows the system
    /// clipboard; every write is marked excluded-from-monitoring so a running
    /// Cliptack does not record it, and the previous text is put back.
    #[test]
    #[ignore]
    fn html_round_trips_through_the_real_clipboard() {
        use arboard::SetExtWindows;
        let mut cb = arboard::Clipboard::new().unwrap();
        let before = cb.get_text().ok();

        let frag = r#"<b>Bold</b> and <a href="https://example.com">a link</a> — ü"#;
        cb.set().exclude_from_monitoring().html(frag, Some("Bold and a link — ü")).unwrap();
        let read = {
            let _guard = open_clipboard().expect("clipboard");
            (read_text(), read_html())
        };

        if let Some(text) = before {
            cb.set().exclude_from_monitoring().text(text).unwrap();
        }
        assert_eq!(read.0.as_deref(), Some("Bold and a link — ü"));
        assert_eq!(read.1.as_deref(), Some(frag));
    }

    /// The real clipboard: files put there the way `write_item_to_clipboard`
    /// pastes them (arboard's file list) are read back by `poll` as one Files
    /// snapshot. Ignored because it borrows the system clipboard. Not marked
    /// excluded -- `poll` would rightly skip it -- so it uses `.txt` files, which
    /// a Cliptack without file support ignores. The previous text is put back.
    #[test]
    #[ignore]
    fn file_list_round_trips_through_the_real_clipboard() {
        use arboard::SetExtWindows;
        let dir = std::env::temp_dir().join(format!("cliptack-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a.txt"), dir.join("b é.txt"));
        std::fs::write(&a, "a").unwrap();
        std::fs::write(&b, "b").unwrap();

        let mut cb = arboard::Clipboard::new().unwrap();
        let before = cb.get_text().ok();
        let mut state = PollState::default();
        let _ = poll(&mut state); // prime, as the watcher does at launch

        // Text first, marked excluded: exactly what a bare `file_list` used to
        // leave behind, so this also proves `put_files` clears it.
        cb.set().exclude_from_monitoring().text("stale").unwrap();
        super::super::put_files(&mut cb, &[a.clone(), b.clone()]).unwrap();
        let read = match poll(&mut state) {
            Snapshot::Files(paths) => Some(paths),
            _ => None,
        };
        // What another app -- Explorer pasting, say -- sees: the files, no text.
        let leftover_text = cb.get_text().ok();

        if let Some(text) = before {
            cb.set().exclude_from_monitoring().text(text).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(read, Some(vec![a, b]));
        assert_eq!(leftover_text, None);
    }

    #[test]
    fn truncated_or_empty_blocks_do_not_panic() {
        assert!(parse_dropfiles(&[]).is_none());
        assert!(parse_dropfiles(&[0u8; 10]).is_none());
        // Header claims the list starts past the end of the buffer.
        let mut bad = vec![0u8; 20];
        bad[0..4].copy_from_slice(&999u32.to_le_bytes());
        assert!(parse_dropfiles(&bad).is_none());
        // Valid header, nothing after it.
        assert_eq!(parse_dropfiles(&dropfiles(&[], true)).unwrap().len(), 0);
    }
}

/// Locks an HGLOBAL and hands the bytes to `f`. Unlock always runs; its error
/// return just means the lock count reached zero, which is the expected result.
fn with_global<T>(handle: HANDLE, f: impl FnOnce(*const u8, usize) -> Option<T>) -> Option<T> {
    let hglobal = HGLOBAL(handle.0 as *mut c_void);
    let ptr = unsafe { GlobalLock(hglobal) } as *const u8;
    if ptr.is_null() {
        return None;
    }
    let size = unsafe { GlobalSize(hglobal) };
    let out = if size == 0 { None } else { f(ptr, size) };
    unsafe {
        let _ = GlobalUnlock(hglobal);
    }
    out
}

fn read_text() -> Option<String> {
    let handle = unsafe { GetClipboardData(CF_UNICODETEXT) }.ok()?;
    with_global(handle, |ptr, size| {
        let units = size / 2;
        let wide = unsafe { std::slice::from_raw_parts(ptr as *const u16, units) };
        // The buffer is NUL-terminated and GlobalSize rounds up, so cut at the
        // first NUL rather than trusting the reported length.
        let end = wide.iter().position(|&c| c == 0).unwrap_or(units);
        let s = String::from_utf16_lossy(&wide[..end]);
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    })
}

/// The HTML fragment, if the clipboard carries one within the size limit.
fn read_html() -> Option<String> {
    let format = *CF_HTML;
    if format == 0 || unsafe { IsClipboardFormatAvailable(format) }.is_err() {
        return None;
    }
    let handle = unsafe { GetClipboardData(format) }.ok()?;
    with_global(handle, |ptr, size| {
        if size > super::types::MAX_HTML_BYTES {
            tracing::debug!(bytes = size, "clipboard HTML over limit; keeping the text only");
            return None;
        }
        html_fragment(unsafe { std::slice::from_raw_parts(ptr, size) })
    })
}

/// Cuts the fragment out of a CF_HTML block: an ASCII header of `Key:value`
/// lines whose `StartFragment`/`EndFragment` are byte offsets into the whole
/// buffer, then the document. Only the fragment is kept -- it is the part that
/// was actually selected, and arboard wraps a fresh header and document around
/// whatever it is given when the clip is pasted back.
///
/// Falls back to the `<!--StartFragment-->` comments for an app that writes
/// the offsets wrong. `None` for anything malformed or empty.
fn html_fragment(bytes: &[u8]) -> Option<String> {
    // NUL-terminated, and GlobalSize rounds up.
    let bytes = &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())];

    let header_end = bytes.iter().position(|&b| b == b'<').unwrap_or(bytes.len());
    let header = std::str::from_utf8(&bytes[..header_end]).ok()?;
    let offset = |key: &str| -> Option<usize> {
        header
            .lines()
            .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix(':'))?
            .trim()
            .parse()
            .ok()
    };

    let by_offsets = match (offset("StartFragment"), offset("EndFragment")) {
        (Some(s), Some(e)) if s <= e && e <= bytes.len() => Some(&bytes[s..e]),
        _ => None,
    };
    let by_markers = || {
        let find = |needle: &[u8]| bytes.windows(needle.len()).position(|w| w == needle);
        let start = find(b"<!--StartFragment-->")? + b"<!--StartFragment-->".len();
        let end = find(b"<!--EndFragment-->")?;
        (start <= end).then(|| &bytes[start..end])
    };

    let fragment = String::from_utf8_lossy(by_offsets.or_else(by_markers)?);
    let fragment = fragment.trim();
    (!fragment.is_empty()).then(|| fragment.to_string())
}

/// CF_DIB is a BMP without its 14-byte file header. We prepend one so the
/// `image` decoder can read it, then re-encode to PNG so every stored image has
/// one format and one stable hash regardless of the source app.
fn read_dib_as_png() -> Option<Vec<u8>> {
    let handle = unsafe { GetClipboardData(CF_DIB) }.ok()?;
    let dib = with_global(handle, |ptr, size| {
        Some(unsafe { std::slice::from_raw_parts(ptr, size) }.to_vec())
    })?;

    if dib.len() > super::types::MAX_IMAGE_BYTES {
        tracing::debug!(bytes = dib.len(), "clipboard image over limit; skipped");
        return None;
    }

    let bmp = dib_to_bmp(&dib)?;
    let decoded = image::load_from_memory_with_format(&bmp, image::ImageFormat::Bmp).ok()?;
    let mut rgba = decoded.to_rgba8();

    // Screenshots arrive as 32bpp BI_RGB where the fourth byte is padding left
    // at zero. Read literally that is a fully transparent image, so treat an
    // all-zero alpha channel as opaque.
    if rgba.pixels().all(|p| p.0[3] == 0) {
        for p in rgba.pixels_mut() {
            p.0[3] = 255;
        }
    }

    let mut png = Vec::new();
    image::DynamicImage::ImageRgba8(rgba)
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .ok()?;
    Some(png)
}

fn dib_to_bmp(dib: &[u8]) -> Option<Vec<u8>> {
    if dib.len() < 40 {
        return None;
    }
    let u32_at = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(dib.get(o..o + 4)?.try_into().ok()?))
    };
    let u16_at = |o: usize| -> Option<u16> {
        Some(u16::from_le_bytes(dib.get(o..o + 2)?.try_into().ok()?))
    };

    let header_size = u32_at(0)? as usize;
    let bit_count = u16_at(14)?;
    let compression = u32_at(16)?;
    let colors_used = u32_at(32)?;

    // BI_BITFIELDS stores three masks after a plain 40-byte header; the V4/V5
    // headers carry them inline instead.
    let mask_bytes = if compression == 3 && header_size == 40 { 12 } else { 0 };

    let palette_entries = if bit_count <= 8 {
        if colors_used != 0 {
            colors_used as usize
        } else {
            1usize << bit_count
        }
    } else {
        colors_used as usize
    };

    let offset = 14 + header_size + mask_bytes + palette_entries * 4;
    if offset > dib.len() + 14 {
        return None;
    }

    let mut out = Vec::with_capacity(14 + dib.len());
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&((14 + dib.len()) as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(offset as u32).to_le_bytes());
    out.extend_from_slice(dib);
    Some(out)
}

/// Executable stem of whatever window had focus when the copy happened.
pub fn foreground_app() -> Option<String> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return None;
        }

        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == 0 {
            return None;
        }

        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;

        let mut buf = [0u16; 260];
        let mut len = buf.len() as u32;
        let res = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        res.ok()?;

        let path = String::from_utf16_lossy(&buf[..len as usize]);
        std::path::Path::new(&path)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
    }
}
