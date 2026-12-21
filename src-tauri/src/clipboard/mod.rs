pub mod types;

#[cfg(windows)]
#[path = "win.rs"]
mod platform;

#[cfg(target_os = "macos")]
#[path = "mac.rs"]
mod platform;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;

use crate::db::model::{ContentType, ItemKind, NewItem};
use crate::db::queries::{self, Upsert};
use crate::db::Db;
use crate::detect;
use crate::state::{CaptureGate, SelfCopyGuard};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use types::{PollState, Snapshot, MAX_IMAGE_BYTES};

pub const POLL_INTERVAL: Duration = Duration::from_millis(400);

/// The part of an HTML clipboard payload worth keeping, for the readers that
/// get one as a string (macOS, Linux): the body of a whole document, or all of
/// a fragment, within the size limit. Apps there often offer a full document,
/// and arboard wraps a fresh one around whatever it is given on paste, so
/// keeping the outer one would nest two. Windows cuts its fragment out of the
/// CF_HTML header instead.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn html_payload(raw: &str) -> Option<String> {
    if raw.len() > types::MAX_HTML_BYTES {
        tracing::debug!(bytes = raw.len(), "clipboard HTML over limit; keeping the text only");
        return None;
    }
    // ASCII lowercasing keeps every byte offset, so indices found in `lower`
    // slice `raw` safely.
    let lower = raw.to_ascii_lowercase();
    let body = match lower.find("<body") {
        Some(open) => {
            let start = open + lower[open..].find('>')? + 1;
            let end = lower[start..].find("</body").map_or(raw.len(), |i| start + i);
            &raw[start..end]
        }
        None => raw,
    };
    let body = body.trim();
    (!body.is_empty()).then(|| body.to_string())
}

#[cfg(test)]
mod html_tests {
    use super::html_payload;

    #[test]
    fn a_whole_document_keeps_only_its_body() {
        let doc = r#"<html><head><meta charset="utf-8"></head><BODY class="x"> <b>Bold</b> ü </BODY></html>"#;
        assert_eq!(html_payload(doc).as_deref(), Some("<b>Bold</b> ü"));
    }

    #[test]
    fn a_fragment_is_kept_whole() {
        let frag = "<meta charset='utf-8'><a href=\"https://x.dev\">link</a>";
        assert_eq!(html_payload(frag).as_deref(), Some(frag));
    }

    #[test]
    fn empty_unterminated_and_oversized_payloads() {
        assert_eq!(html_payload("<body>   </body>"), None);
        assert_eq!(html_payload("<body"), None);
        assert_eq!(html_payload("<body><i>cut off").as_deref(), Some("<i>cut off"));
        assert_eq!(html_payload(&"a".repeat(super::types::MAX_HTML_BYTES + 1)), None);
    }
}

pub fn hash_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// What a copied-files item stores as `content`: the paths, one per line.
/// Searching it finds files by name and by folder.
pub fn files_content(paths: &[std::path::PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.to_string_lossy())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Prefixed so a set of files and a text clip of the very same paths -- copied
/// from a terminal, say -- stay two items rather than bumping each other.
pub fn files_hash(content: &str) -> String {
    hash_bytes(format!("files:\n{content}").as_bytes())
}

/// Puts files on the clipboard as the file manager does, so they paste as
/// files. The clear is load-bearing: arboard's Windows `file_list` (3.6.1)
/// writes CF_HDROP *without emptying the clipboard first*, unlike its text and
/// image writers, so whatever was there before stays alongside -- the previous
/// text would paste into Notepad, and the watcher would read that stale text
/// (it is checked before files) instead of the files.
pub fn put_files(cb: &mut arboard::Clipboard, paths: &[std::path::PathBuf]) -> Result<(), arboard::Error> {
    cb.clear()?;
    cb.set().file_list(paths)
}

/// `report.pdf`, or `report.pdf + 2 more` for several.
fn files_title(paths: &[std::path::PathBuf]) -> String {
    let first = paths
        .first()
        .map(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                // A drive root has no file name; show it whole.
                .unwrap_or_else(|| p.to_string_lossy().into_owned())
        })
        .unwrap_or_default();
    match paths.len() {
        0 | 1 => first,
        n => format!("{first} + {} more", n - 1),
    }
}

/// Windows paths, so Windows only: elsewhere a backslash is not a separator.
#[cfg(all(test, windows))]
mod files_item_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn title_names_the_first_file_and_counts_the_rest() {
        let one = [PathBuf::from(r"C:\docs\report.pdf")];
        assert_eq!(files_title(&one), "report.pdf");
        let three = [
            PathBuf::from(r"C:\docs\report.pdf"),
            PathBuf::from(r"C:\docs\b.docx"),
            PathBuf::from(r"C:\docs\pics"),
        ];
        assert_eq!(files_title(&three), "report.pdf + 2 more");
        assert_eq!(files_title(&[PathBuf::from(r"D:\")]), r"D:\");
    }

    #[test]
    fn content_is_one_path_per_line_and_hash_differs_from_the_text() {
        let paths = [PathBuf::from(r"C:\a\é.txt"), PathBuf::from(r"C:\b")];
        let content = files_content(&paths);
        assert_eq!(content, "C:\\a\\é.txt\nC:\\b");
        assert_ne!(files_hash(&content), hash_bytes(content.as_bytes()));
        assert_eq!(files_hash(&content), files_hash(&files_content(&paths)));
    }
}

/// Re-encodes an arbitrary image buffer to PNG. Used by the macOS TIFF path;
/// compiled out elsewhere so it does not show up as dead code.
#[cfg(target_os = "macos")]
pub fn reencode_to_png(bytes: &[u8]) -> Option<Vec<u8>> {
    let decoded = image::load_from_memory(bytes).ok()?;
    let mut png = Vec::new();
    decoded
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .ok()?;
    Some(png)
}

/// Largest picture, in pixels, that a copied image *file* may decode to.
/// Decoded RGBA is four bytes a pixel, so this caps the transient memory at
/// roughly 160MB; the byte limit on the file alone would not, since a small
/// JPEG can expand enormously.
#[cfg(windows)]
const MAX_FILE_IMAGE_PIXELS: u64 = 40_000_000;

/// Turns an image file copied in the file manager into a PNG, so it is stored
/// exactly like any other captured image. `None` for anything that is not a
/// readable image within the size limits -- the caller then records nothing,
/// which is what happened before files were supported.
#[cfg(windows)]
pub fn image_file_to_png(path: &std::path::Path) -> Option<Vec<u8>> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp") {
        return None;
    }

    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() as usize > MAX_IMAGE_BYTES {
        tracing::debug!(bytes = meta.len(), "copied image file missing or over limit; skipped");
        return None;
    }

    let (w, h) = image::ImageReader::open(path)
        .ok()?
        .with_guessed_format()
        .ok()?
        .into_dimensions()
        .ok()?;
    if u64::from(w) * u64::from(h) > MAX_FILE_IMAGE_PIXELS {
        tracing::debug!(w, h, "copied image file too large to decode; skipped");
        return None;
    }

    let decoded = image::open(path).ok()?;
    let mut png = Vec::new();
    decoded
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .ok()?;
    Some(png)
}

#[cfg(all(test, windows))]
mod file_tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("cliptack-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    fn write_image(path: &std::path::Path, format: image::ImageFormat) {
        let img = image::RgbImage::from_pixel(8, 4, image::Rgb([200, 30, 30]));
        image::DynamicImage::ImageRgb8(img)
            .save_with_format(path, format)
            .unwrap();
    }

    #[test]
    fn png_jpeg_gif_bmp_all_become_png() {
        for (name, fmt) in [
            ("a.png", image::ImageFormat::Png),
            ("a.jpg", image::ImageFormat::Jpeg),
            ("a.gif", image::ImageFormat::Gif),
            ("a.bmp", image::ImageFormat::Bmp),
        ] {
            let p = temp(name);
            write_image(&p, fmt);
            let png = image_file_to_png(&p).unwrap_or_else(|| panic!("{name} not converted"));
            assert_eq!(&png[..4], b"\x89PNG", "{name} did not come out as PNG");
            let back = image::load_from_memory(&png).unwrap();
            assert_eq!((back.width(), back.height()), (8, 4));
        }
    }

    #[test]
    fn non_image_extension_is_ignored() {
        let p = temp("notes.txt");
        std::fs::write(&p, "hello").unwrap();
        assert!(image_file_to_png(&p).is_none());
    }

    #[test]
    fn image_extension_with_garbage_content_is_ignored() {
        let p = temp("fake.png");
        std::fs::write(&p, b"this is not a png").unwrap();
        assert!(image_file_to_png(&p).is_none());
    }

    #[test]
    fn missing_file_and_directory_are_ignored() {
        let p = temp("gone.png");
        assert!(image_file_to_png(&p).is_none());
        let dir = temp("folder.png");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(image_file_to_png(&dir).is_none());
    }
}

/// Starts the watcher: a dedicated OS thread does the platform polling (Win32
/// clipboard calls prefer a stable thread, and a plain `sleep` loop allocates
/// nothing while idle), and hands anything interesting to an async task that
/// owns the database work.
pub fn spawn(app: AppHandle, db: Db, guard: SelfCopyGuard, gate: CaptureGate) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Captured>();
    let thread_guard = guard.clone();

    std::thread::Builder::new()
        .name("cliptack-clipboard".into())
        .spawn(move || {
            let mut state = PollState::default();
            loop {
                std::thread::sleep(POLL_INTERVAL);

                // The only work on an unchanged clipboard: one platform call and
                // an integer compare. Nothing is allocated and nothing is sent.
                let snapshot = platform::poll(&mut state);
                let captured = match snapshot {
                    Snapshot::Unchanged | Snapshot::Unsupported => continue,
                    Snapshot::Concealed => {
                        tracing::trace!("clipboard change marked concealed; not recorded");
                        continue;
                    }
                    Snapshot::Text { text, html } => Captured::Text {
                        hash: hash_bytes(text.as_bytes()),
                        text,
                        html,
                        source_app: platform::foreground_app(),
                    },
                    Snapshot::Image(png) => {
                        if png.len() > MAX_IMAGE_BYTES {
                            tracing::debug!(bytes = png.len(), "image over limit; skipped");
                            continue;
                        }
                        Captured::Image {
                            hash: hash_bytes(&png),
                            png,
                            source_app: platform::foreground_app(),
                        }
                    }
                    Snapshot::Files(paths) => {
                        let content = files_content(&paths);
                        Captured::Files {
                            hash: files_hash(&content),
                            title: files_title(&paths),
                            content,
                            source_app: platform::foreground_app(),
                        }
                    }
                };

                // In capture-shortcut mode an ordinary copy stops here, before
                // it reaches the database. The self-copy expectation is still
                // cleared, or a later genuine copy of the same content would be
                // mistaken for our own write coming back.
                if !gate.admit() {
                    thread_guard.take_if_matches(captured.hash());
                    continue;
                }

                if tx.send(captured).is_err() {
                    break; // receiver gone: app is shutting down
                }
            }
        })
        .expect("spawning clipboard watcher thread");

    tauri::async_runtime::spawn(async move {
        while let Some(captured) = rx.recv().await {
            if guard.take_if_matches(captured.hash()) {
                // This is our own `copy_item` write coming back around.
                continue;
            }
            if let Err(e) = ingest(&app, &db, captured).await {
                tracing::warn!(error = %e, "failed to record clipboard entry");
            }
        }
    });
}

enum Captured {
    Text {
        text: String,
        /// Not part of the hash: the same words are one clip however they were
        /// formatted, and the self-copy guard matches on the text alone.
        html: Option<String>,
        hash: String,
        source_app: Option<String>,
    },
    Image {
        png: Vec<u8>,
        hash: String,
        source_app: Option<String>,
    },
    Files {
        /// `files_content` of the paths.
        content: String,
        title: String,
        hash: String,
        source_app: Option<String>,
    },
}

impl Captured {
    fn hash(&self) -> &str {
        match self {
            Captured::Text { hash, .. }
            | Captured::Image { hash, .. }
            | Captured::Files { hash, .. } => hash,
        }
    }
}

async fn ingest(app: &AppHandle, db: &Db, captured: Captured) -> anyhow::Result<()> {
    // Scanned before the text moves into the row. Images and file lists are
    // never scanned: their text is OCR output or paths, read later or not
    // secret.
    let sensitive = match &captured {
        Captured::Text { text, .. } => crate::sensitive::scan(text),
        _ => None,
    };
    let new = match captured {
        Captured::Text {
            text,
            html,
            hash,
            source_app,
        } => {
            let content_type = detect::classify(&text);
            NewItem {
                kind: ItemKind::Clip,
                content_type,
                title: Some(detect::derive_title(&text, 120)),
                content: Some(text),
                blob_path: None,
                hash: Some(hash),
                source_app,
                // Captured clips are always unfiled; filing is a user action.
                folder_id: None,
                html,
            }
        }
        Captured::Image {
            png,
            hash,
            source_app,
        } => {
            let rel = write_blob(db, &hash, &png)?;
            NewItem {
                kind: ItemKind::Clip,
                content_type: ContentType::Image,
                title: Some(format!("Image ({} KB)", png.len() / 1024)),
                content: None,
                blob_path: Some(rel),
                hash: Some(hash),
                source_app,
                folder_id: None,
                html: None,
            }
        }
        Captured::Files {
            content,
            title,
            hash,
            source_app,
        } => NewItem {
            kind: ItemKind::Clip,
            content_type: ContentType::Files,
            title: Some(title),
            content: Some(content),
            blob_path: None,
            hash: Some(hash),
            source_app,
            folder_id: None,
            html: None,
        },
    };

    let outcome = queries::upsert_by_hash(&db.pool, new).await?;
    if let Some(kind) = sensitive {
        let id = match &outcome {
            Upsert::Inserted(item) => item.id.as_str(),
            Upsert::Bumped(id) => id.as_str(),
        };
        let expires = crate::db::model::now_millis() + crate::sensitive::TTL_MS;
        queries::mark_sensitive(&db.pool, id, kind.as_str(), expires).await?;
        // The kind only; the value itself never goes to the log.
        tracing::info!(kind = kind.as_str(), "sensitive clip captured; expiry armed");
    }

    match outcome {
        Upsert::Inserted(item) => {
            let is_image = item.blob_path.is_some();
            app.emit("item-added", item)?;
            if is_image {
                if let Some(ocr) = app.try_state::<crate::ocr::OcrQueue>() {
                    ocr.nudge();
                }
            }
        }
        Upsert::Bumped(id) => {
            // Re-copying the same thing must not grow the list, but the row does
            // move to the top, so the UI still needs to hear about it.
            app.emit("item-bumped", id)?;
        }
    }

    Ok(())
}

/// Blobs are sharded by the first hash byte so one directory never accumulates
/// thousands of entries. An identical image already on disk is not rewritten.
fn write_blob(db: &Db, hash: &str, png: &[u8]) -> anyhow::Result<String> {
    let shard = &hash[..2];
    let rel = format!("{shard}/{hash}.png");
    let dir = db.blob_dir.join(shard);
    let full = dir.join(format!("{hash}.png"));

    if full.exists() {
        return Ok(rel);
    }

    std::fs::create_dir_all(&dir)?;
    std::fs::write(&full, png)?;
    Ok(rel)
}
