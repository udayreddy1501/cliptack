/// What one poll tick found. `Unchanged` is the overwhelmingly common case and
/// must cost nothing beyond reading the platform change counter.
pub enum Snapshot {
    Unchanged,
    /// Clipboard changed, but the owner marked it as secret (password managers).
    /// The content is never read into memory on this path.
    Concealed,
    /// Clipboard changed but holds nothing we store (rich objects, or a copy
    /// of files too large to keep).
    Unsupported,
    /// `html` is the fragment the source app offered alongside the text, when
    /// it offered one.
    Text { text: String, html: Option<String> },
    /// Always PNG-encoded, whatever the platform handed us.
    Image(Vec<u8>),
    /// Files or folders copied in the file manager, as their paths. Never
    /// empty, and never more than `MAX_FILES`.
    Files(Vec<std::path::PathBuf>),
}

/// Per-platform watcher state. Holds the last change counter so an idle tick is
/// one syscall and an integer compare.
#[derive(Default)]
pub struct PollState {
    pub last_change: u64,
    pub primed: bool,
    /// Only used where no change counter exists (Linux), which is why it is
    /// allowed to sit unread on the other platforms.
    #[allow(dead_code)]
    pub last_text_hash: String,
}

pub const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;

/// A copy of more files than this is not recorded. Select-all on a big folder
/// would otherwise put a list of thousands of paths into one row and the index.
pub const MAX_FILES: usize = 1000;

/// Formatting bigger than this is dropped and the text kept on its own. A
/// spreadsheet copy can carry megabytes of styled table for a few cells.
pub const MAX_HTML_BYTES: usize = 1024 * 1024;
