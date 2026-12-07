//! Parity of the `--token-count` estimate with `tokenx@1.3.0`'s
//! `estimateTokenCount`, through the compiled binary.
//!
//! `--token-count` prints only a count, of the compact JSON the command would
//! have printed. A failed read echoes the requested path once in its error
//! message, so a path with the text under test between two spaces puts that
//! text into the counted document. Spaces separate tokenx segments, so the
//! text is counted independently of the rest of the document: its estimate is
//! the count for that path minus the count for the same path with nothing
//! between the spaces. Text that JSON escapes (quotes, backslashes, ASCII
//! control characters) cannot be measured this way and is not covered here.
//!
//! Expected counts come from running `tokenx@1.3.0`'s `estimateTokenCount` on
//! each input.

// Tests assert by panicking.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

/// Estimates the token count of text by embedding it in an unreadable path.
struct Estimator {
    directory: TempDir,
    baseline: u64,
}

impl Estimator {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a temporary directory should be created");
        let baseline = count_for_path_containing(directory.path(), "");
        Self {
            directory,
            baseline,
        }
    }

    fn estimate(&self, text: &str) -> u64 {
        count_for_path_containing(self.directory.path(), text)
            .checked_sub(self.baseline)
            .expect("a path with text should not count fewer tokens than the same path without")
    }
}

/// The count `rea inspect-elf-notes --token-count` prints for a path under
/// `directory` that does not exist and holds `text` between two spaces.
fn count_for_path_containing(directory: &Path, text: &str) -> u64 {
    let prefix = directory
        .to_str()
        .expect("the temporary directory path should be UTF-8");
    let path = format!("{prefix}/missing/ {text} /x");
    let output = Command::new(env!("CARGO_BIN_EXE_rea"))
        .args(["inspect-elf-notes", path.as_str(), "--token-count"])
        .output()
        .expect("the rea binary should run");
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout should be UTF-8");
    assert_eq!(
        output.status.code(),
        Some(1),
        "an unreadable image should fail; stdout: {stdout}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
        .trim_end()
        .parse()
        .expect("stdout should be one token count")
}

fn assert_estimates(cases: &[(&str, u64)]) {
    let estimator = Estimator::new();
    for &(text, expected) in cases {
        assert_eq!(
            estimator.estimate(text),
            expected,
            "{text:?} should be estimated at {expected} tokens"
        );
    }
}

#[test]
fn whitespace_alone_adds_no_tokens() {
    assert_estimates(&[("\u{a0}\u{2003}\u{3000}\u{feff}", 0)]);
}

#[test]
fn short_words_count_one_token_each() {
    assert_estimates(&[
        ("a", 1),
        ("abc", 1),
        ("hello world", 2),
        ("Hello, world!", 4),
    ]);
}

#[test]
fn a_digit_run_is_one_token_and_dots_and_commas_separate_numbers() {
    assert_estimates(&[("12345", 1), ("3.14", 3), ("1,000", 3), ("1.2.3", 5)]);
}

#[test]
fn a_segment_with_a_cjk_character_counts_one_token_per_character() {
    let seven_characters = "中".repeat(7);
    assert_estimates(&[
        ("中文", 2),
        ("abc中文def", 8),
        ("中文 and English words here", 7),
        (seven_characters.as_str(), 7),
    ]);
}

#[test]
fn german_letters_use_three_characters_per_token() {
    assert_estimates(&[
        ("Straße", 2),
        ("Größe und Äpfel", 5),
        ("ẞ and ß and ẞß", 5),
        ("ÄÖÜ äöü", 2),
    ]);
}

#[test]
fn romance_letters_use_three_characters_per_token() {
    assert_estimates(&[
        ("héllo wörld", 4),
        ("café naïve résumé", 6),
        ("Ça va? Très bien!", 7),
    ]);
}

#[test]
fn central_european_letters_use_three_and_a_half_characters_per_token() {
    assert_estimates(&[("łódź ąćęł ńóśźż", 6), ("ěščřžýůúďťň", 4)]);
}

#[test]
fn letters_outside_the_language_tables_use_the_default_rate() {
    assert_estimates(&[("×÷ and ÿ Ÿ", 4), ("ſ ı İ", 3), ("ǅ ǈ ǋ", 3)]);
}

#[test]
fn lengths_are_counted_in_utf16_code_units() {
    assert_estimates(&[("emoji 😀 test", 3), ("😀😀abcd", 2), ("😀", 1)]);
}

#[test]
fn whitespace_follows_javascript_rather_than_rust() {
    assert_estimates(&[
        ("a\u{a0}b", 2),
        ("a\u{85}b", 1),
        ("\u{feff}x", 1),
        ("a\u{2028}b", 2),
    ]);
}

#[test]
fn punctuation_runs_count_by_length() {
    assert_estimates(&[
        ("--", 1),
        ("....", 2),
        (".....", 3),
        ("{}[]", 2),
        ("a.b,c;d:e", 9),
        ("path/to/file.txt", 7),
    ]);
}

#[test]
fn long_words_count_one_token_per_six_characters() {
    let hundred_characters = "x".repeat(100);
    assert_estimates(&[
        (hundred_characters.as_str(), 17),
        ("SHA256: 0123456789abcdef", 5),
        ("0x7fff12345678", 3),
    ]);
}

#[test]
fn a_long_sentence_is_estimated_by_its_words() {
    let twenty_sentences = "The quick brown fox jumps over the lazy dog. ".repeat(20);
    assert_estimates(&[(twenty_sentences.as_str(), 200)]);
}
