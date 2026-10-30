//! The fallback engine: the `tesseract` command, where the user has installed
//! it (`brew install tesseract`, `apt install tesseract-ocr`, or the Windows
//! installer). Cliptack does not ship it; without it, images simply have no
//! text.
//!
//! The image goes in on stdin and the text comes back on stdout, so nothing is
//! written to disk.

use super::OcrError;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A stuck process must not hold the worker forever.
const TIMEOUT: Duration = Duration::from_secs(30);
/// Same cap as the native engine: tesseract slows sharply on huge images.
const MAX_SIDE: u32 = 4000;

/// Where to look besides PATH. An app started from the Dock, a desktop entry or
/// the Start menu does not inherit the shell's PATH, so Homebrew's directory in
/// particular is invisible to it.
fn candidates() -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("tesseract")];
    if cfg!(target_os = "macos") {
        out.push("/opt/homebrew/bin/tesseract".into());
        out.push("/usr/local/bin/tesseract".into());
        out.push("/opt/local/bin/tesseract".into());
    } else if cfg!(windows) {
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(var) {
                let sub = if var == "LOCALAPPDATA" { r"Programs\Tesseract-OCR" } else { "Tesseract-OCR" };
                out.push(PathBuf::from(base).join(sub).join("tesseract.exe"));
            }
        }
    } else {
        out.push("/usr/bin/tesseract".into());
        out.push("/usr/local/bin/tesseract".into());
    }
    out
}

fn command(program: &PathBuf) -> Command {
    let mut cmd = Command::new(program);
    // `stdin stdout`: read the image from stdin, write the text to stdout.
    // `--psm 3` is fully automatic page segmentation, the default made explicit.
    cmd.args(["stdin", "stdout", "--psm", "3"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub fn recognize(png: &[u8]) -> Result<String, OcrError> {
    let img = super::prepare(png, MAX_SIDE)?;
    let mut prepared = Vec::new();
    img.write_to(&mut std::io::Cursor::new(&mut prepared), image::ImageFormat::Png)
        .map_err(|e| OcrError::Failed(format!("could not encode image: {e}")))?;

    let mut child = candidates()
        .iter()
        .find_map(|p| command(p).spawn().ok())
        .ok_or_else(|| OcrError::Unavailable("tesseract is not installed".into()))?;

    // Write and read on their own threads: a large image can fill the stdin
    // pipe before tesseract starts draining stdout, and a single thread doing
    // both in turn would deadlock against it.
    let mut stdin = child.stdin.take().expect("piped stdin");
    let writer = std::thread::spawn(move || stdin.write_all(&prepared));
    let mut stdout = child.stdout.take().expect("piped stdout");
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        stdout.read_to_string(&mut s).map(|_| s)
    });

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() > TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(OcrError::Failed("tesseract timed out".into()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => return Err(OcrError::Failed(format!("tesseract: {e}"))),
        }
    };

    let _ = writer.join();
    let text = reader
        .join()
        .map_err(|_| OcrError::Failed("tesseract output reader panicked".into()))?
        .map_err(|e| OcrError::Failed(format!("tesseract output: {e}")))?;
    if !status.success() {
        return Err(OcrError::Failed(format!("tesseract exited with {status}")));
    }
    Ok(super::tidy(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_name_is_tried_first_then_install_locations() {
        let c = candidates();
        assert_eq!(c[0], PathBuf::from("tesseract"));
        assert!(c.len() > 1);
        assert!(c.iter().all(|p| p.file_stem().is_some_and(|s| s == "tesseract")));
    }

    /// On a machine without tesseract this is the path every image takes on
    /// macOS and Linux, so it must be a clean "unavailable", not a failure that
    /// would mark the image as read.
    #[test]
    fn missing_binary_reads_as_unavailable() {
        if candidates().iter().any(|p| command(p).arg("--version").spawn().is_ok()) {
            return; // installed here; nothing to assert
        }
        let img = image::RgbaImage::from_pixel(4, 4, image::Rgba([0, 0, 0, 255]));
        let mut png = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png).unwrap();
        assert!(matches!(recognize(&png), Err(OcrError::Unavailable(_))));
    }
}
