//! `Windows.Media.Ocr`: the engine Windows itself uses for "copy text from
//! image". It recognises the languages installed under Settings > Time &
//! language, and with none of those it is unavailable rather than wrong.

use super::OcrError;
use windows::Graphics::Imaging::{BitmapAlphaMode, BitmapPixelFormat, SoftwareBitmap};
use windows::Media::Ocr::OcrEngine;
use windows::Storage::Streams::DataWriter;

pub fn recognize(png: &[u8]) -> Result<String, OcrError> {
    let engine = OcrEngine::TryCreateFromUserProfileLanguages()
        .map_err(|e| OcrError::Unavailable(format!("no Windows OCR language installed ({e})")))?;
    let max_side = OcrEngine::MaxImageDimension().unwrap_or(2600);
    let img = super::prepare(png, max_side)?;

    let (w, h) = img.dimensions();
    let mut bgra = img.into_raw();
    for px in bgra.chunks_exact_mut(4) {
        px.swap(0, 2);
    }

    let failed = |e: windows::core::Error| OcrError::Failed(format!("Windows OCR: {e}"));
    let writer = DataWriter::new().map_err(failed)?;
    writer.WriteBytes(&bgra).map_err(failed)?;
    let buffer = writer.DetachBuffer().map_err(failed)?;
    let bitmap = SoftwareBitmap::CreateCopyWithAlphaFromBuffer(
        &buffer,
        BitmapPixelFormat::Bgra8,
        w as i32,
        h as i32,
        BitmapAlphaMode::Ignore,
    )
    .map_err(failed)?;

    // `get` blocks this thread until the engine is done; callers are already
    // on a blocking-pool thread.
    let result = engine.RecognizeAsync(&bitmap).map_err(failed)?.get().map_err(failed)?;
    let lines = result.Lines().map_err(failed)?;
    let mut out = String::new();
    for i in 0..lines.Size().map_err(failed)? {
        let line = lines.GetAt(i).map_err(failed)?;
        out.push_str(&line.Text().map_err(failed)?.to_string_lossy());
        out.push('\n');
    }
    Ok(super::tidy(&out))
}
