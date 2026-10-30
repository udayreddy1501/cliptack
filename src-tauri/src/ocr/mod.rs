//! Text in images, so a screenshot can be found by the words in it and pasted
//! as text.
//!
//! Two engines, both local -- nothing leaves the machine:
//! - Windows: the OCR engine built into Windows 10 and later
//!   (`Windows.Media.Ocr`), in the languages the user has installed.
//! - Everywhere else, and on Windows when no OCR language is installed: the
//!   `tesseract` command, if it is installed. Without it, images are still
//!   captured as before; they just have no text to search.
//!
//! Recognition runs off the clipboard path, one image at a time, in a worker
//! that wakes when an image lands and also works through older images that
//! were captured before this existed.

#[cfg(windows)]
#[path = "win.rs"]
mod native;
mod tesseract;

use crate::db::{queries, Db};
use image::RgbaImage;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tokio::sync::Notify;

#[derive(Debug)]
pub enum OcrError {
    /// No engine on this machine. Nothing is recorded, so the image is tried
    /// again once one is installed.
    Unavailable(String),
    /// This image could not be read. Recorded as "no text" so it is not
    /// retried on every pass.
    Failed(String),
}

impl std::fmt::Display for OcrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OcrError::Unavailable(s) | OcrError::Failed(s) => f.write_str(s),
        }
    }
}

/// The text in a PNG, one recognised line per line. Empty when there is none.
pub fn recognize(png: &[u8]) -> Result<String, OcrError> {
    #[cfg(windows)]
    match native::recognize(png) {
        Err(OcrError::Unavailable(why)) => {
            tracing::debug!(why, "Windows OCR unavailable; trying tesseract");
        }
        other => return other,
    }
    tesseract::recognize(png)
}

/// Decodes and readies an image for an engine: transparency flattened onto
/// white (text on a transparent background would otherwise read as text on
/// black), small captures doubled -- a snipped line of screen text sits near
/// the engines' minimum glyph height -- and anything over `max_side` scaled
/// down to fit.
fn prepare(png: &[u8], max_side: u32) -> Result<RgbaImage, OcrError> {
    let decoded = image::load_from_memory_with_format(png, image::ImageFormat::Png)
        .map_err(|e| OcrError::Failed(format!("could not decode image: {e}")))?;
    let mut img = decoded.to_rgba8();
    for p in img.pixels_mut() {
        let a = u16::from(p.0[3]);
        for c in &mut p.0[..3] {
            *c = ((u16::from(*c) * a + 255 * (255 - a)) / 255) as u8;
        }
        p.0[3] = 255;
    }

    let (w, h) = img.dimensions();
    let longest = w.max(h).max(1);
    let scale = if longest > max_side {
        f64::from(max_side) / f64::from(longest)
    } else if longest * 2 <= max_side.min(UPSCALE_BELOW * 2) {
        2.0
    } else {
        1.0
    };
    if scale != 1.0 {
        let nw = ((f64::from(w) * scale).round() as u32).clamp(1, max_side);
        let nh = ((f64::from(h) * scale).round() as u32).clamp(1, max_side);
        img = image::imageops::resize(&img, nw, nh, image::imageops::FilterType::Triangle);
    }
    Ok(img)
}

/// Images whose longest side is under this are doubled before recognition.
const UPSCALE_BELOW: u32 = 1200;

/// One line per recognised line, trimmed, blank lines dropped.
fn tidy(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Wakes the worker. Cheap and idempotent: several images landing at once
/// collapse into one pass, which picks up all of them.
#[derive(Clone)]
pub struct OcrQueue(Arc<Notify>);

impl OcrQueue {
    pub fn nudge(&self) {
        self.0.notify_one();
    }
}

/// After launch, wait this long before working through older images, so
/// start-up stays quick.
const FIRST_PASS_DELAY: Duration = Duration::from_secs(20);
/// Between images during a pass. Keeps a backlog of hundreds from pinning a
/// core while the user is working.
const BETWEEN_IMAGES: Duration = Duration::from_millis(400);

pub fn spawn(app: AppHandle, db: Db) -> OcrQueue {
    let notify = Arc::new(Notify::new());
    let queue = OcrQueue(notify.clone());

    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(FIRST_PASS_DELAY).await;
        loop {
            if let Err(e) = run_pass(&app, &db).await {
                tracing::warn!(error = %e, "image text pass failed");
            }
            notify.notified().await;
        }
    });

    queue
}

/// Recognises every live image that has not been read yet, newest first, then
/// returns. Stops early, leaving the rest for later, when there is no engine.
async fn run_pass(app: &AppHandle, db: &Db) -> anyhow::Result<()> {
    while let Some((id, rel)) = queries::next_image_without_text(&db.pool).await? {
        let path = db.blob_dir.join(&rel);
        let outcome = tauri::async_runtime::spawn_blocking(move || {
            let png = std::fs::read(&path).map_err(|e| OcrError::Failed(format!("could not read blob: {e}")))?;
            recognize(&png)
        })
        .await?;

        let text = match outcome {
            Ok(text) => text,
            Err(OcrError::Unavailable(why)) => {
                tracing::info!(why, "no OCR engine; images will not be searchable by their text");
                return Ok(());
            }
            Err(OcrError::Failed(why)) => {
                tracing::debug!(id, why, "image text: recognition failed");
                String::new()
            }
        };

        // Empty means "read, nothing found", so the image is not read again.
        queries::set_image_text(&db.pool, &id, &text).await?;
        if !text.is_empty() {
            let _ = app.emit("item-updated", &id);
        }
        tokio::time::sleep(BETWEEN_IMAGES).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(img: &RgbaImage) -> Vec<u8> {
        let mut out = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
        out
    }

    #[test]
    fn transparency_is_flattened_onto_white() {
        let img = RgbaImage::from_pixel(4, 4, image::Rgba([0, 0, 0, 0]));
        let out = prepare(&png(&img), 4000).unwrap();
        assert!(out.pixels().all(|p| p.0 == [255, 255, 255, 255]));
    }

    #[test]
    fn small_captures_are_doubled_and_large_ones_fit() {
        let small = RgbaImage::from_pixel(300, 40, image::Rgba([10, 10, 10, 255]));
        assert_eq!(prepare(&png(&small), 4000).unwrap().dimensions(), (600, 80));

        let big = RgbaImage::from_pixel(5000, 1000, image::Rgba([10, 10, 10, 255]));
        assert_eq!(prepare(&png(&big), 2500).unwrap().dimensions(), (2500, 500));

        let mid = RgbaImage::from_pixel(1600, 900, image::Rgba([10, 10, 10, 255]));
        assert_eq!(prepare(&png(&mid), 4000).unwrap().dimensions(), (1600, 900));
    }

    #[test]
    fn garbage_is_a_failure_not_a_panic() {
        assert!(matches!(prepare(b"not a png", 4000), Err(OcrError::Failed(_))));
    }

    #[test]
    fn tidy_drops_blank_lines_and_edges() {
        assert_eq!(tidy("  Hello world \r\n\r\n second\n\n"), "Hello world\nsecond");
        assert_eq!(tidy("\n \n"), "");
    }

    /// The real engine on a real image: set CLIPTACK_OCR_SAMPLE to a PNG with
    /// known words in it and CLIPTACK_OCR_EXPECT to one of them.
    #[test]
    #[ignore]
    fn recognises_a_sample_image() {
        let path = std::env::var("CLIPTACK_OCR_SAMPLE").expect("CLIPTACK_OCR_SAMPLE");
        let expect = std::env::var("CLIPTACK_OCR_EXPECT").expect("CLIPTACK_OCR_EXPECT");
        let started = std::time::Instant::now();
        let text = recognize(&std::fs::read(path).unwrap()).expect("recognise");
        println!("took {:?}\n---\n{text}\n---", started.elapsed());
        assert!(text.to_lowercase().contains(&expect.to_lowercase()), "{text:?}");
    }
}
