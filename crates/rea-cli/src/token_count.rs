//! Estimated token counts for `--token-count`.
//!
//! A port of `estimateTokenCount` from `tokenx@1.3.0`, the estimator that
//! upstream's `--token-count` uses, with the library's default options. The
//! estimate is heuristic and does not match any model's tokenizer. Lengths are
//! counted in UTF-16 code units, as JavaScript counts them.
//!
//! Upstream reference: `upstream:src/cli/cliResultOutput.ts` (`--token-count`).

/// The characters tokenx splits on. A run of them is one separator segment.
const PUNCTUATION: &str = ".,!?;(){}[]<>:/\\|@#$%^&*+=`~_-";

const DEFAULT_CHARS_PER_TOKEN: (usize, usize) = (6, 1);
const SHORT_TOKEN_THRESHOLD: usize = 3;

/// Language-specific average characters per token, checked in order. A
/// segment uses the first entry whose letters appear in it, ignoring case.
const LANGUAGE_CONFIGS: [(&str, usize, usize); 3] = [
    ("äöüßẞ", 3, 1),
    ("éèêëàâîïôûùüÿçœæáíóúñ", 3, 1),
    ("ąćęłńóśźżěščřžýůúďťň", 7, 2),
];

/// Ranges of CJK and Hangul characters. A segment containing any of them is
/// counted one token per character.
const CJK_RANGES: [(char, char); 14] = [
    ('\u{4e00}', '\u{9fff}'),
    ('\u{3400}', '\u{4dbf}'),
    ('\u{3000}', '\u{303f}'),
    ('\u{ff00}', '\u{ffef}'),
    ('\u{30a0}', '\u{30ff}'),
    ('\u{2e80}', '\u{2eff}'),
    ('\u{31c0}', '\u{31ef}'),
    ('\u{3200}', '\u{32ff}'),
    ('\u{3300}', '\u{33ff}'),
    ('\u{ac00}', '\u{d7af}'),
    ('\u{1100}', '\u{11ff}'),
    ('\u{3130}', '\u{318f}'),
    ('\u{a960}', '\u{a97f}'),
    ('\u{d7b0}', '\u{d7ff}'),
];

/// Estimate the number of tokens in `text`.
pub fn estimate_token_count(text: &str) -> u64 {
    let mut total = 0;
    let mut run: Option<CharClass> = None;
    let mut run_start = 0;
    for (index, character) in text.char_indices() {
        let class = CharClass::of(character);
        if run != Some(class) {
            if let Some(previous) = run {
                total += run_tokens(previous, &text[run_start..index]);
            }
            run = Some(class);
            run_start = index;
        }
    }
    if let Some(class) = run {
        total += run_tokens(class, &text[run_start..]);
    }
    total
}

/// The three kinds of run tokenx's split produces. Whitespace and punctuation
/// runs are separators; every other run is a word segment.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CharClass {
    Whitespace,
    Punctuation,
    Word,
}

impl CharClass {
    fn of(character: char) -> Self {
        if is_js_whitespace(character) {
            Self::Whitespace
        } else if PUNCTUATION.contains(character) {
            Self::Punctuation
        } else {
            Self::Word
        }
    }
}

fn token_count_from_usize(count: usize) -> u64 {
    // The public estimate is u64; larger host counts saturate rather than wrap.
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn run_tokens(class: CharClass, run: &str) -> u64 {
    match class {
        CharClass::Whitespace => 0,
        CharClass::Punctuation => {
            // Punctuation is ASCII, so the character count is the UTF-16 length.
            let length = run.chars().count();
            if length <= SHORT_TOKEN_THRESHOLD {
                1
            } else {
                token_count_from_usize(length.div_ceil(2))
            }
        }
        CharClass::Word => word_tokens(run),
    }
}

fn word_tokens(run: &str) -> u64 {
    if run.chars().any(is_cjk) {
        return token_count_from_usize(run.chars().count());
    }
    // tokenx's numeric pattern also admits `.` and `,`, but those are
    // separators, so a word run contains only digits here.
    if run.chars().all(|character| character.is_ascii_digit()) {
        return 1;
    }
    let units = run.encode_utf16().count();
    if units <= SHORT_TOKEN_THRESHOLD {
        return 1;
    }
    let (chars_numerator, chars_denominator) = LANGUAGE_CONFIGS
        .iter()
        .find(|(letters, _, _)| {
            run.chars()
                .any(|character| matches_ignoring_case(character, letters))
        })
        .map_or(DEFAULT_CHARS_PER_TOKEN, |(_, numerator, denominator)| {
            (*numerator, *denominator)
        });
    let whole_tokens = units / chars_numerator * chars_denominator;
    let remaining_units = units % chars_numerator;
    let fractional_token = (remaining_units * chars_denominator).div_ceil(chars_numerator);
    token_count_from_usize(whole_tokens + fractional_token)
}

fn is_cjk(character: char) -> bool {
    CJK_RANGES
        .iter()
        .any(|&(low, high)| (low..=high).contains(&character))
}

/// JavaScript's `\s`, which differs from Rust's `char::is_whitespace`: it
/// includes the byte-order mark and excludes U+0085.
fn is_js_whitespace(character: char) -> bool {
    matches!(
        character,
        '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// Whether `character` matches one of `letters` under the case-insensitive
/// rule of a JavaScript regular expression without the `u` flag.
fn matches_ignoring_case(character: char, letters: &str) -> bool {
    // Every letter in the table is non-ASCII, and its canonical form stays
    // non-ASCII, so no ASCII character can match.
    if character.is_ascii() {
        return false;
    }
    let folded = canonical(character);
    letters.chars().any(|letter| canonical(letter) == folded)
}

/// ECMAScript's non-Unicode `Canonicalize`: the uppercase form when it is a
/// single character, except that a non-ASCII character never maps to ASCII.
fn canonical(character: char) -> char {
    let mut upper = character.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(mapped), None) if !(u32::from(character) >= 128 && u32::from(mapped) < 128) => mapped,
        _ => character,
    }
}
