//! A clip as a QR code, so it can be picked up with a phone's camera without
//! sending it anywhere. Encoded here; the panel draws the modules as an SVG it
//! builds itself, so no markup crosses the IPC boundary.

use qrcode::{Color, EcLevel, QrCode};
use serde::Serialize;

/// Roughly what the largest code (version 40) holds as UTF-8 at the lowest
/// error correction. Said in the error so a too-long clip reads as a limit of
/// QR codes rather than a fault.
const MAX_BYTES: usize = 2953;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QrMatrix {
    /// Modules per side.
    pub width: usize,
    /// Row-major, `width * width` long, `true` for a dark module.
    pub modules: Vec<bool>,
}

/// Medium error correction where it fits, so a code photographed off a glossy
/// screen at an angle still reads; low where the text needs the room.
pub fn encode(text: &str) -> Result<QrMatrix, String> {
    let code = QrCode::with_error_correction_level(text, EcLevel::M)
        .or_else(|_| QrCode::with_error_correction_level(text, EcLevel::L))
        .map_err(|_| {
            format!(
                "Too long for a QR code: {} bytes, and a QR code holds at most {MAX_BYTES}",
                text.len()
            )
        })?;
    Ok(QrMatrix {
        width: code.width(),
        modules: code.to_colors().into_iter().map(|c| c == Color::Dark).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_encodes_to_a_square_matrix() {
        let m = encode("https://vishnuvnathan.github.io/cliptack/").unwrap();
        assert_eq!(m.modules.len(), m.width * m.width);
        assert!(m.width >= 21);
        // Every code starts with a finder pattern: its top-left module is dark.
        assert!(m.modules[0]);
    }

    #[test]
    fn longer_text_needs_a_bigger_code() {
        let short = encode("hi").unwrap().width;
        let long = encode(&"lorem ipsum ".repeat(60)).unwrap().width;
        assert!(long > short);
    }

    /// Rasterised exactly as `QrView.tsx` draws it -- module `i` at column
    /// `i % width`, row `i / width`, inside a 4-module quiet zone -- and read
    /// back by a decoder that shares no code with the encoder.
    fn scan(m: &QrMatrix) -> String {
        const QUIET: usize = 4;
        const SCALE: usize = 6;
        let side = (m.width + QUIET * 2) * SCALE;
        let img = image::GrayImage::from_fn(side as u32, side as u32, |x, y| {
            let (mx, my) = (x as usize / SCALE, y as usize / SCALE);
            let dark = mx >= QUIET
                && my >= QUIET
                && mx < QUIET + m.width
                && my < QUIET + m.width
                && m.modules[(my - QUIET) * m.width + (mx - QUIET)];
            image::Luma([if dark { 0 } else { 255 }])
        });
        let mut prepared = rqrr::PreparedImage::prepare(img);
        let grids = prepared.detect_grids();
        assert_eq!(grids.len(), 1, "expected exactly one code in the image");
        grids[0].decode().expect("decode").1
    }

    #[test]
    fn what_the_panel_draws_scans_back_to_the_text() {
        for text in [
            "https://vishnuvnathan.github.io/cliptack/",
            "Invoice 4471 — ü, 日本語, 🔑",
            &"a longer note body, line after line\n".repeat(30),
        ] {
            assert_eq!(scan(&encode(text).unwrap()), text);
        }
    }

    /// A screenshot of the real panel showing a code: set CLIPTACK_QR_SHOT to
    /// the PNG and CLIPTACK_QR_EXPECT to the text it should hold.
    #[test]
    #[ignore]
    fn decodes_a_screenshot_of_the_panel() {
        let shot = image::open(std::env::var("CLIPTACK_QR_SHOT").expect("CLIPTACK_QR_SHOT"))
            .unwrap()
            .to_luma8();
        let mut prepared = rqrr::PreparedImage::prepare(shot);
        let grids = prepared.detect_grids();
        assert_eq!(grids.len(), 1, "expected one code in the screenshot");
        let text = grids[0].decode().expect("decode").1;
        println!("decoded: {text:?}");
        assert_eq!(text, std::env::var("CLIPTACK_QR_EXPECT").unwrap());
    }

    #[test]
    fn too_long_says_so() {
        let err = encode(&"x".repeat(MAX_BYTES + 100)).unwrap_err();
        assert!(err.contains("Too long"), "{err}");
    }
}
