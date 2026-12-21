//! Sensitive-clip guard.
//!
//! A clipboard history keeps everything, which is exactly wrong for the things
//! people copy only to paste once: an API key, a one-time token, a card number.
//! Password managers mark their copies as concealed and the watcher never
//! records them; everything else -- a key copied out of a dashboard, a token
//! out of a terminal -- lands in the history and stays for 1,000 clips.
//!
//! This module recognises those clips at capture time. The caller stores the
//! clip as usual and marks it with an expiry; `db::retention` hard-deletes it
//! once the expiry passes unless the user has pinned it on purpose.
//!
//! Design rules, in order:
//! 1. **Precision over recall.** A false positive deletes something the user
//!    wanted, so every detector needs structure, not just "looks random":
//!    a fixed vendor prefix, a checksum (Luhn, ISO 13616 mod-97), a decodable
//!    JWT header, or a PEM armour line. The entropy detector, the one
//!    heuristic, is gated hard (single token, length, character classes).
//! 2. **Cheap.** Runs once per captured text, never on render. Input past
//!    `SCAN_LIMIT` is not scanned at all: a pasted log file is not a secret.
//! 3. **Pure.** No I/O, no clock, so every rule is unit-tested here.

use once_cell::sync::Lazy;
use regex::Regex;

/// How long a sensitive clip lives before `db::retention` deletes it. Long
/// enough to copy a key and paste it into the next window, a re-copy restarts
/// it, and pinning cancels it.
pub const TTL_MS: i64 = 2 * 60 * 1000;

/// Longest clip that is scanned. Secrets are short; a 4KB clip that happens to
/// contain one is a document, and deleting a document is the worse error.
pub const SCAN_LIMIT: usize = 4 * 1024;

/// What was found. `as_str` is the value stored in `items.sensitive_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveKind {
    PrivateKey,
    AwsAccessKey,
    GitHubToken,
    SlackToken,
    StripeSecretKey,
    GoogleApiKey,
    OpenAiKey,
    Jwt,
    PaymentCard,
    Iban,
    UkNationalInsurance,
    HighEntropyToken,
}

impl SensitiveKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SensitiveKind::PrivateKey => "private_key",
            SensitiveKind::AwsAccessKey => "aws_access_key",
            SensitiveKind::GitHubToken => "github_token",
            SensitiveKind::SlackToken => "slack_token",
            SensitiveKind::StripeSecretKey => "stripe_secret_key",
            SensitiveKind::GoogleApiKey => "google_api_key",
            SensitiveKind::OpenAiKey => "openai_key",
            SensitiveKind::Jwt => "jwt",
            SensitiveKind::PaymentCard => "payment_card",
            SensitiveKind::Iban => "iban",
            SensitiveKind::UkNationalInsurance => "uk_ni_number",
            SensitiveKind::HighEntropyToken => "high_entropy_token",
        }
    }
}

// --- Vendor formats: fixed prefix + fixed alphabet + bounded length ---------

static RE_PRIVATE_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")
        .unwrap()
});
static RE_AWS: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap());
static RE_GITHUB: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b").unwrap()
});
static RE_SLACK: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bxox[abposr]-[A-Za-z0-9-]{10,250}\b").unwrap());
static RE_STRIPE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,99}\b").unwrap());
static RE_GOOGLE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bAIza[0-9A-Za-z_\-]{35}\b").unwrap());
static RE_OPENAI: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,}\b").unwrap());

// --- Structured tokens: shape + a check that the shape alone cannot pass ----

static RE_JWT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}\b").unwrap()
});
/// 13-19 digits, optionally grouped by single spaces or dashes.
static RE_CARD: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").unwrap());
static RE_IBAN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b").unwrap());
/// HMRC format: two prefix letters (D, F, I, Q, U, V never used; O not second),
/// six digits, suffix A-D.
static RE_UK_NI: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b").unwrap()
});

/// Scans one captured text clip. `None` means "store as usual".
pub fn scan(text: &str) -> Option<SensitiveKind> {
    if text.len() > SCAN_LIMIT {
        return None;
    }
    let t = text.trim();
    if t.is_empty() {
        return None;
    }

    // Highest-confidence first: an armoured private key is unambiguous.
    if RE_PRIVATE_KEY.is_match(t) {
        return Some(SensitiveKind::PrivateKey);
    }
    let vendor: [(&Lazy<Regex>, SensitiveKind); 6] = [
        (&RE_AWS, SensitiveKind::AwsAccessKey),
        (&RE_GITHUB, SensitiveKind::GitHubToken),
        (&RE_SLACK, SensitiveKind::SlackToken),
        (&RE_STRIPE, SensitiveKind::StripeSecretKey),
        (&RE_GOOGLE, SensitiveKind::GoogleApiKey),
        (&RE_OPENAI, SensitiveKind::OpenAiKey),
    ];
    for (re, kind) in vendor {
        if re.is_match(t) {
            return Some(kind);
        }
    }
    if RE_JWT.find_iter(t).any(|m| is_jwt(m.as_str())) {
        return Some(SensitiveKind::Jwt);
    }
    // A leading minus sign makes it a negative number, not a card.
    if RE_CARD
        .find_iter(t)
        .any(|m| !t[..m.start()].ends_with('-') && is_payment_card(m.as_str()))
    {
        return Some(SensitiveKind::PaymentCard);
    }
    if RE_IBAN.find_iter(t).any(|m| is_iban(m.as_str())) {
        return Some(SensitiveKind::Iban);
    }
    if RE_UK_NI.find_iter(t).any(|m| is_uk_ni(m.as_str())) {
        return Some(SensitiveKind::UkNationalInsurance);
    }
    if is_high_entropy_token(t) {
        return Some(SensitiveKind::HighEntropyToken);
    }
    None
}

/// Luhn (ISO/IEC 7812-1) check over the digits of `s`, ignoring separators.
pub fn luhn_valid(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() < 2 {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum % 10 == 0
}

/// A card number needs a valid length, an issuer-range first digit and a
/// passing Luhn check; see the body for the two shapes that pass Luhn but are
/// not cards.
fn is_payment_card(candidate: &str) -> bool {
    let digits: String = candidate.chars().filter(|c| c.is_ascii_digit()).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // Printed cards group digits in fours (Amex 4-6-5). Single digits split by
    // spaces are a list of numbers -- "0 1 2 3 4 ..." -- not a card.
    if candidate
        .split([' ', '-'])
        .any(|group| group.len() < 3)
    {
        return false;
    }
    // Visa 4, Mastercard 2/5, Amex 3, Discover/UnionPay 6.
    if !matches!(digits.as_bytes()[0], b'2'..=b'6') {
        return false;
    }
    // Six or more of one digit in a row is a round number or a placeholder
    // (42000000000000, 0000 0000 ...), several of which pass Luhn. Measured on
    // ordinary source code these were the detector's only false positives.
    let longest_run = digits
        .as_bytes()
        .chunk_by(|a, b| a == b)
        .map(|run| run.len())
        .max()
        .unwrap_or(0);
    if longest_run >= 6 {
        return false;
    }
    luhn_valid(&digits)
}

/// ISO 13616 IBAN check: move the first four characters to the end, map
/// letters to 10..35, and the number must be 1 mod 97. Computed piecewise so
/// no big-integer type is needed.
pub fn iban_valid(s: &str) -> bool {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&compact.len()) || !compact.is_ascii() {
        return false;
    }
    let (head, tail) = compact.split_at(4);
    let mut rem: u32 = 0;
    for c in tail.chars().chain(head.chars()) {
        let v = match c {
            '0'..='9' => c as u32 - '0' as u32,
            'A'..='Z' => c as u32 - 'A' as u32 + 10,
            _ => return false,
        };
        rem = if v >= 10 { (rem * 100 + v) % 97 } else { (rem * 10 + v) % 97 };
    }
    rem == 1
}

fn is_iban(candidate: &str) -> bool {
    iban_valid(candidate)
}

/// The regex already encodes HMRC's prefix rules; the explicitly invalid
/// prefixes below are the ones it cannot express in a character class.
fn is_uk_ni(candidate: &str) -> bool {
    let compact: String = candidate
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    let prefix = &compact[..2];
    !matches!(prefix, "BG" | "GB" | "KN" | "NK" | "NT" | "TN" | "ZZ")
}

/// A JWT's first segment must decode to JSON naming an algorithm. Three dotted
/// base64 runs alone are common in build hashes and asset names.
fn is_jwt(candidate: &str) -> bool {
    let header = match candidate.split('.').next() {
        Some(h) => h,
        None => return false,
    };
    match base64url_decode(header) {
        Some(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(v) => v.get("alg").is_some(),
            Err(_) => false,
        },
        None => false,
    }
}

/// Minimal unpadded base64url decoder; adding a crate for one header is not
/// worth the dependency.
fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    let mut n = 0u32;
    for b in s.bytes() {
        counts[b as usize] += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    let n = n as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Minimum entropy for the generic detector. Random base62 of this length sits
/// around 4.8-5.2; English words, UUIDs (hex, 4 classes max) and file hashes
/// (hex: at most 4.0) fall below it.
pub const ENTROPY_THRESHOLD: f64 = 4.3;

/// The one heuristic detector, so it is gated hard: a single token of 32-200
/// characters with no spaces, mixing upper, lower and digits, that is not a
/// URL, path or hex digest, and whose entropy clears the threshold.
fn is_high_entropy_token(t: &str) -> bool {
    if !(32..=200).contains(&t.len()) || t.contains(char::is_whitespace) {
        return false;
    }
    // Keys, tokens and passwords-as-keys are drawn from base64/base62-style
    // alphabets. Anything else -- brackets, quotes, colons, commas, '/', '@' --
    // is code, a path, a URL or an address. Measured: without this rule one
    // line in ~1,150 of ordinary source code was flagged; with it, none.
    if !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '=' | '.')) {
        return false;
    }
    if t.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return false; // sha256, git hash, UUID
    }
    let upper = t.chars().any(|c| c.is_ascii_uppercase());
    let lower = t.chars().any(|c| c.is_ascii_lowercase());
    let digit = t.chars().any(|c| c.is_ascii_digit());
    if !(upper && lower && digit) {
        return false;
    }
    shannon_entropy(t) >= ENTROPY_THRESHOLD
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test fixtures are the vendors' published *example* values or are built
    // here; none is a live credential.

    #[test]
    fn private_key_armour() {
        let armour = |end: &str| format!("-----{end} OPENSSH {} KEY-----", "PRIVATE");
        let k = format!("{}\nb3BlbnNzaC1rZXktdjEAAAAA\n{}", armour("BEGIN"), armour("END"));
        assert_eq!(scan(&k), Some(SensitiveKind::PrivateKey));
        assert_eq!(scan("-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----"), None);
    }

    #[test]
    fn vendor_prefixes() {
        assert_eq!(scan("AKIAIOSFODNN7EXAMPLE"), Some(SensitiveKind::AwsAccessKey));
        let gh = format!("ghp_{}", "a1B2c3D4e5".repeat(4));
        assert_eq!(scan(&gh), Some(SensitiveKind::GitHubToken));
        // Built at run time so secret scanners (GitHub push protection) do not
        // mistake the fixture for a live token.
        let slack = format!("xox{}-{}-{}-{}", "b", "123456789012", "1234567890123", "AbCdEfGhIjKlMnOpQrStUvWx");
        assert_eq!(scan(&slack), Some(SensitiveKind::SlackToken));
        let stripe = format!("sk_live_{}", "4eC39HqLyjWDarjtT1zdp7dc");
        assert_eq!(scan(&stripe), Some(SensitiveKind::StripeSecretKey));
        let google = format!("AIza{}", "SyA-1234567890abcdefghijklmnopqrstu");
        assert_eq!(scan(&google), Some(SensitiveKind::GoogleApiKey));
        let openai = format!("sk-proj-{}", "Ab3dEf6hIj9lMn2pQr5tUv8xYz1bCd4f");
        assert_eq!(scan(&openai), Some(SensitiveKind::OpenAiKey));
    }

    #[test]
    fn vendor_prefix_inside_a_sentence_is_still_caught() {
        assert_eq!(
            scan("use key AKIAIOSFODNN7EXAMPLE for staging"),
            Some(SensitiveKind::AwsAccessKey)
        );
    }

    #[test]
    fn jwt_needs_a_real_header() {
        // Header {"alg":"HS256","typ":"JWT"}, the jwt.io example.
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert_eq!(scan(jwt), Some(SensitiveKind::Jwt));
        // Same shape, header that is not JSON: not labelled a JWT. (It is still
        // a long random token, so the generic entropy detector may claim it --
        // the label matters for the panel badge, not the expiry.)
        let fake = "eyJub3QganNvbiBhdCBhbGw.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert_ne!(scan(fake), Some(SensitiveKind::Jwt));
        assert!(!is_jwt(fake));
    }

    #[test]
    fn luhn_known_values() {
        assert!(luhn_valid("4539 1488 0343 6467"));
        assert!(luhn_valid("79927398713"));
        assert!(!luhn_valid("4539 1488 0343 6468"));
    }

    #[test]
    fn payment_cards() {
        assert_eq!(scan("4539 1488 0343 6467"), Some(SensitiveKind::PaymentCard));
        assert_eq!(scan("5105-1051-0510-5100"), Some(SensitiveKind::PaymentCard));
        assert_eq!(scan("card: 378282246310005 exp 09/29"), Some(SensitiveKind::PaymentCard));
        // Fails Luhn: an order number, not a card.
        assert_eq!(scan("4539 1488 0343 6468"), None);
        // Passes Luhn but is a placeholder or a round number in code.
        assert_eq!(scan("0000 0000 0000 0000"), None);
        assert_eq!(scan("42000000000000"), None);
        assert_eq!(scan("value: -4539148803436467"), None);
        assert_eq!(scan("4 5 3 9 1 4 8 8 0 3 4 3 6 4 6 7"), None);
        // A phone number and a timestamp.
        assert_eq!(scan("+44 20 7946 0958"), None);
        assert_eq!(scan("1734742800000"), None);
    }

    #[test]
    fn iban_mod97() {
        assert!(iban_valid("GB82 WEST 1234 5698 7654 32"));
        assert!(iban_valid("DE89370400440532013000"));
        assert!(!iban_valid("GB82 WEST 1234 5698 7654 33"));
        assert_eq!(scan("GB82 WEST 1234 5698 7654 32"), Some(SensitiveKind::Iban));
        assert_eq!(scan("GB82 WEST 1234 5698 7654 33"), None);
    }

    #[test]
    fn uk_national_insurance() {
        assert_eq!(scan("QQ 12 34 56 C"), None, "QQ is HMRC's example prefix and never issued");
        assert_eq!(scan("AB 12 34 56 C"), Some(SensitiveKind::UkNationalInsurance));
        assert_eq!(scan("ab123456c"), Some(SensitiveKind::UkNationalInsurance));
        assert_eq!(scan("GB 12 34 56 A"), None);
        assert_eq!(scan("AB 12 34 56 E"), None);
    }

    #[test]
    fn entropy_detector_catches_unprefixed_keys() {
        let key = "q7Lw2Xv9Rk4Tz8Np1Ys6Hd3Fb5Mc0Gj7Ve2Ua9";
        assert_eq!(scan(key), Some(SensitiveKind::HighEntropyToken));
    }

    #[test]
    fn ordinary_clips_are_left_alone() {
        let ordinary = [
            "Meeting moved to 3pm on Thursday, room 4.12",
            "https://github.com/vishnuvnathan/cliptack/pull/12?tab=files",
            "C:\\Users\\Dell\\Documents\\report-final-v3.docx",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", // sha256
            "550e8400-e29b-41d4-a716-446655440000",                               // UUID
            "fn main() {\n    let total = items.iter().map(|i| i.price).sum::<u32>();\n}",
            "ThisIsAVeryLongCamelCaseIdentifierName",
            "user.name@example.co.uk",
            "#7aa2f7",
            "",
        ];
        for s in ordinary {
            assert_eq!(scan(s), None, "false positive on {s:?}");
        }
    }

    #[test]
    fn oversized_clips_are_not_scanned() {
        let mut big = "lorem ipsum ".repeat(SCAN_LIMIT / 12 + 1);
        big.push_str(" AKIAIOSFODNN7EXAMPLE");
        assert!(big.len() > SCAN_LIMIT);
        assert_eq!(scan(&big), None);
    }

    #[test]
    fn entropy_values() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaa"), 0.0);
        assert!((shannon_entropy("ab") - 1.0).abs() < 1e-9);
        assert!(shannon_entropy("e3b0c44298fc1c149afbf4c8996fb924") <= 4.0);
    }

    #[test]
    fn base64url_round_trip() {
        assert_eq!(base64url_decode("eyJhbGciOiJIUzI1NiJ9").unwrap(), br#"{"alg":"HS256"}"#);
        assert!(base64url_decode("not base64!").is_none());
    }

    /// Measurement, not a check: `cargo test --release -- --ignored --nocapture
    /// sensitive_bench`. Prints mean time per scan and the false-positive count
    /// over every line of text in the files listed (one path per line) in the
    /// file named by SENSITIVE_CORPUS.
    #[test]
    #[ignore]
    fn sensitive_bench() {
        use std::time::Instant;
        let samples = [
            "Meeting moved to 3pm on Thursday, room 4.12",
            "https://github.com/vishnuvnathan/cliptack/pull/12?tab=files",
            "fn main() {\n    let total = items.iter().map(|i| i.price).sum::<u32>();\n}",
            "AKIAIOSFODNN7EXAMPLE",
            "4539 1488 0343 6467",
            "q7Lw2Xv9Rk4Tz8Np1Ys6Hd3Fb5Mc0Gj7Ve2Ua9",
        ];
        for s in samples { let _ = scan(s); } // warm the Lazy regexes
        let iters = 20_000;
        let start = Instant::now();
        let mut hits = 0;
        for _ in 0..iters {
            for s in samples {
                if scan(std::hint::black_box(s)).is_some() { hits += 1; }
            }
        }
        let per = start.elapsed().as_nanos() as f64 / (iters * samples.len()) as f64;
        println!("BENCH mean_ns_per_scan={per:.0} hits={hits}");

        if let Ok(list_file) = std::env::var("SENSITIVE_CORPUS") {
            let list = std::fs::read_to_string(list_file).unwrap_or_default();
            let (mut lines, mut flagged) = (0usize, Vec::new());
            for path in list.lines() {
                let Ok(text) = std::fs::read_to_string(path) else { continue };
                for l in text.lines().filter(|l| !l.trim().is_empty()) {
                    lines += 1;
                    if let Some(k) = scan(l) { flagged.push((k.as_str(), l.trim().chars().take(70).collect::<String>())); }
                }
            }
            println!("CORPUS lines={lines} flagged={}", flagged.len());
            if let Ok(pos) = std::env::var("SENSITIVE_POSITIVES") {
                let text = std::fs::read_to_string(pos).unwrap_or_default();
                let mut per: std::collections::BTreeMap<String, (u32, u32, u32)> = Default::default();
                for row in text.lines() {
                    let Some((want, value)) = row.split_once('\t') else { continue };
                    let e = per.entry(want.to_string()).or_default();
                    e.0 += 1;
                    match scan(value) {
                        Some(k) if k.as_str() == want => e.1 += 1,
                        Some(_) => e.2 += 1,
                        None => {}
                    }
                }
                for (k, (n, exact, other)) in per {
                    println!("RECALL {k} n={n} exact={exact} other_kind={other}");
                }
            }
            for (k, l) in flagged { println!("FLAG {k}: {l}"); }
        }
    }
}
