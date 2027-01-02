use std::cmp::Reverse;
use std::ops::Range;
use std::sync::Arc;

mod arguments;
mod pem;
pub mod stream;
pub mod structured;

use pem::{without_keys, PEM_MASK};

const SHORT_TOKEN_CHARS: usize = 12;
const MIN_JWT_BYTES: usize = 20;

const LINE_ENDS: [char; 2] = ['\n', '\r'];
const AUTH_SCHEMES: &[&str] = &["bearer", "basic", "token"];

const SENSITIVE_NAME_PARTS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "PRIVATE",
    "CREDENTIAL",
];

const MIN_SECRET_CHARS: usize = 8;

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

/// Returns `****` plus the last four characters, or only `****` for a short secret.
fn mask(secret: &str) -> String {
    let mut tail = secret.char_indices().rev();
    let last_four = tail.nth(3).map_or(secret.len(), |(at, _)| at);
    match tail.nth(MIN_SECRET_CHARS - 5) {
        Some(_) => format!("****{}", &secret[last_four..]),
        None => "****".to_owned(),
    }
}

/// Says that a token prefix is empty or has a character other than an ASCII letter, digit, `_` or `-`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a token prefix must be made of ASCII letters, digits, `_` and `-`")]
#[non_exhaustive]
pub struct InvalidPrefix;

/// The secrets to look for: the built-in ones, and those that the caller adds.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    prefixes: Arc<Vec<(String, usize)>>,
    weak_names: bool,
}

impl Rules {
    /// Adds tokens that start with `prefix` and have at least `min_chars` characters after it.
    pub fn with_token_prefix(
        mut self,
        prefix: &str,
        min_chars: usize,
    ) -> Result<Self, InvalidPrefix> {
        if prefix.is_empty() || !prefix.bytes().all(is_token_byte) {
            return Err(InvalidPrefix);
        }
        Arc::make_mut(&mut self.prefixes).push((prefix.to_owned(), min_chars));
        Ok(self)
    }

    /// Masks every string and number under a weak name such as `key` or `sort_key` in JSON and in keyed values, except plain words in `redact_keyed_shown`, but changes nothing in plain text or streams.
    #[must_use]
    pub fn with_weak_names(mut self) -> Self {
        self.weak_names = true;
        self
    }

    /// Masks every secret in a text, reading each line, which `\n` or a bare `\r` ends, on its own.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        let without_pem = without_keys(text);
        let mut out = String::with_capacity(without_pem.len());
        for line in without_pem.split_inclusive(LINE_ENDS) {
            let text = line.trim_end_matches(LINE_ENDS);
            out.push_str(&redact_line(self, text).0);
            out.push_str(&line[text.len()..]);
        }
        out
    }

    /// Masks a value whole when its key names a secret, and otherwise every secret in it.
    #[must_use]
    pub fn redact_keyed(&self, key: &str, value: &str) -> String {
        let secret = is_sensitive_name(key)
            && (is_secret_name(key)
                || value.chars().count() >= MIN_SECRET_CHARS
                || (self.weak_names && !is_count(key, value)));
        if secret && !value.is_empty() && !is_masked(value) {
            mask(value)
        } else {
            self.redact(value)
        }
    }

    /// Masks a value shown for review, leaving plain words under a `key` or `token` name readable.
    #[must_use]
    pub fn redact_keyed_shown(&self, key: &str, value: &str) -> String {
        if is_sensitive_name(key) && !is_secret_name(key) && reads_as_words(value) {
            self.redact(value)
        } else {
            self.redact_keyed(key, value)
        }
    }

    /// Returns whether a token starts with a known prefix and is long enough.
    fn has_prefix(&self, token: &str) -> bool {
        let known = super::rules::short_prefixes().iter();
        let known = known.map(|prefix| (prefix, SHORT_TOKEN_CHARS));
        let added = self.prefixes.iter().map(|(prefix, min)| (prefix, *min));
        known.chain(added).any(|(prefix, min)| {
            token
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.len() >= min)
        })
    }
}

/// Masks every secret in a text by the built-in rules, reading each line, which `\n` or a bare `\r` ends, on its own.
#[must_use]
pub fn redact(text: &str) -> String {
    Rules::default().redact(text)
}

/// Masks a value by the built-in rules, whole when its key names a secret.
#[must_use]
pub fn redact_keyed(key: &str, value: &str) -> String {
    Rules::default().redact_keyed(key, value)
}

/// Masks a value shown for review by the built-in rules, leaving plain words readable.
#[must_use]
pub fn redact_keyed_shown(key: &str, value: &str) -> String {
    Rules::default().redact_keyed_shown(key, value)
}

/// Applies the per-line redaction rules and reports whether a decision reached the end of the line.
fn redact_line(rules: &Rules, line: &str) -> (String, bool) {
    if line.is_empty() {
        return (String::new(), false);
    }
    let mut edits = Vec::new();
    let open = find_secrets(rules, line, &mut edits);
    (apply_edits(line, edits), open)
}

/// Finds every secret in a line and reports whether a decision reached the end of the line.
fn find_secrets(rules: &Rules, line: &str, edits: &mut Vec<Edit>) -> bool {
    let mut open = find_tokens(rules, line, edits);
    open |= find_auth_schemes(line, edits);
    open |= find_url_credentials(line, edits);
    open |= find_flag_values(line, edits);
    open |= find_header_values(line, edits);
    open |= find_credential_options(line, edits);
    open |= find_assignments(line, edits);
    open |= find_cut_tokens(line, edits);
    open
}

/// A secret that a rule found in a line, and the mask to write for it.
struct Edit {
    start: usize,
    end: usize,
    mask: String,
}

impl Edit {
    /// Builds the edit that masks one span of a line.
    fn of(line: &str, start: usize, end: usize) -> Self {
        let mask = mask(&line[start..end]);
        Self { start, end, mask }
    }
}

const CREDENTIAL_HEADERS: &[&str] = &["cookie:", "x-api-key:", "proxy-authorization:"];

const COMMAND_HEADERS: &[&str] = &[
    "authorization:",
    "proxy-authorization:",
    "cookie:",
    "x-api-key:",
];

/// Masks the union of the edits in a line.
fn apply_edits(line: &str, mut edits: Vec<Edit>) -> String {
    edits.sort_by_key(|edit| (edit.start, Reverse(edit.end)));
    let mut out = String::with_capacity(line.len());
    let mut copied = 0;
    let mut edits = edits.into_iter().peekable();
    while let Some(mut edit) = edits.next() {
        let widest = edit.end;
        while let Some(next) = edits.next_if(|next| next.start < edit.end) {
            edit.end = edit.end.max(next.end);
        }
        out.push_str(&line[copied..edit.start]);
        if edit.end == widest {
            out.push_str(&edit.mask);
        } else {
            let quote = |c: &char| matches!(c, '\'' | '"' | '\\');
            let union = line[edit.start..edit.end].chars();
            out.push_str(&mask(&union.filter(|c| !quote(c)).collect::<String>()));
        }
        copied = edit.end;
    }
    out.push_str(&line[copied..]);
    out
}

/// Returns where a quote closes at or after a position, leaving out escaped quotes.
fn closing_quote(bytes: &[u8], mut at: usize, quote: u8) -> Option<usize> {
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 1,
            b if b == quote => return Some(at),
            _ => {}
        }
        at += 1;
    }
    None
}

/// Returns the length of the text before the first blank, quote, comma or closing bracket.
fn token_len(text: &str) -> usize {
    text.find([' ', '\t', '"', '\'', ',', ')', ']', '}'])
        .unwrap_or(text.len())
}

/// Finds the value of each credential header in a line.
fn find_header_values(line: &str, edits: &mut Vec<Edit>) -> bool {
    let lower = line.to_ascii_lowercase();
    let mut open = false;
    for header in CREDENTIAL_HEADERS {
        let mut from = 0;
        let (mut read, mut quote) = (0, None);
        while let Some(pos) = lower[from..].find(header) {
            let marker = from + pos;
            let start = marker + header.len();
            let value_start = start + line[start..].len() - line[start..].trim_start().len();
            quote = quote_state(&line.as_bytes()[read..marker], quote);
            read = marker;
            let close = quote.and_then(|q| closing_quote(line.as_bytes(), value_start, q));
            let attached = close.filter(|&close| {
                let next = line.as_bytes().get(close + 1);
                close == value_start && next.is_some_and(|&b| is_token_byte(b))
            });
            let value_start = attached.map_or(value_start, |close| close + 1);
            let value_end = match attached {
                Some(_) => value_start + token_len(&line[value_start..]),
                None => close.unwrap_or(line.len()),
            };
            open |= value_end == line.len();
            let value = &line[value_start..value_end];
            if !value.is_empty() && !is_masked(value) {
                edits.push(Edit::of(line, value_start, value_end));
            }
            from = value_end.max(start);
        }
    }
    open
}

/// Returns the shell words of a line as byte spans.
fn shell_word_spans(line: &str) -> (Vec<(usize, usize)>, bool) {
    let mut spans = Vec::new();
    let mut start: Option<usize> = None;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escaped = true;
            start.get_or_insert(i);
            continue;
        }
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                ' ' | '\t' => {
                    if let Some(s) = start.take() {
                        spans.push((s, i));
                    }
                }
                '\'' | '"' => {
                    quote = Some(c);
                    start.get_or_insert(i);
                }
                _ => {
                    start.get_or_insert(i);
                }
            },
        }
    }
    if let Some(s) = start {
        spans.push((s, line.len()));
    }
    (spans, quote.is_some() || escaped)
}

/// Returns the value's range within a word.
fn value_range(word: &str, from: usize) -> (usize, usize) {
    shell_value(word.as_bytes(), from, |_| false)
}

const CURL_VALUE_LETTERS: &str = "bcCdDeEFHKmoPQrtTuUwxXyYz";

/// Returns where the credentials sit in a command's arguments.
pub fn credential_args(program: &str, words: &[&str]) -> Vec<(usize, usize, usize)> {
    credential_args_reach(program, words).0
}

/// Returns the credential locations in a command's arguments and whether a value word is missing.
fn credential_args_reach(program: &str, words: &[&str]) -> (Vec<(usize, usize, usize)>, bool) {
    let program = program.rsplit('/').next().unwrap_or(program);
    let mut hits = Vec::new();
    let past_end = std::cell::Cell::new(false);
    let word = |i: usize| {
        let w = words.get(i);
        if w.is_none() {
            past_end.set(true);
        }
        w
    };
    let after_colon = |i: usize, from: usize, hits: &mut Vec<(usize, usize, usize)>| {
        let Some(w) = word(i) else { return };
        let (s, e) = value_range(w, from);
        if let Some(colon) = w[s..e].find(':') {
            let start = s + colon + 1;
            if start < e {
                hits.push((i, start, e));
            }
        }
    };
    let whole = |i: usize, from: usize, hits: &mut Vec<(usize, usize, usize)>| {
        let Some(w) = word(i) else { return };
        let (s, e) = value_range(w, from);
        if s < e {
            hits.push((i, s, e));
        }
    };
    let header = |i: usize, from: usize, hits: &mut Vec<(usize, usize, usize)>| {
        let Some(w) = word(i) else { return };
        let (s, e) = value_range(w, from);
        let value = &w[s..e];
        let lower = value.trim_start().to_ascii_lowercase();
        if COMMAND_HEADERS.iter().any(|h| lower.starts_with(h)) {
            if let Some(colon) = value.find(':') {
                let rest = &value[colon + 1..];
                let start = s + colon + 1 + (rest.len() - rest.trim_start().len());
                if start < e {
                    hits.push((i, start, e));
                }
            }
        }
    };
    let cookie = |i: usize, from: usize, hits: &mut Vec<(usize, usize, usize)>| {
        let Some(w) = word(i) else { return };
        let (s, e) = value_range(w, from);
        if w[s..e].contains('=') {
            hits.push((i, s, e));
        }
    };
    for (i, w) in words.iter().enumerate() {
        match program {
            "curl" => match *w {
                "--cookie" => cookie(i + 1, 0, &mut hits),
                _ if w.starts_with("--cookie=") => cookie(i, "--cookie=".len(), &mut hits),
                "--user" | "--proxy-user" => after_colon(i + 1, 0, &mut hits),
                "--oauth2-bearer" => whole(i + 1, 0, &mut hits),
                "--header" => header(i + 1, 0, &mut hits),
                _ if w.starts_with("--user=") => after_colon(i, "--user=".len(), &mut hits),
                _ if w.starts_with("--proxy-user=") => {
                    after_colon(i, "--proxy-user=".len(), &mut hits)
                }
                _ if w.starts_with("--oauth2-bearer=") => {
                    whole(i, "--oauth2-bearer=".len(), &mut hits)
                }
                _ if w.starts_with("--header=") => header(i, "--header=".len(), &mut hits),
                _ if w.starts_with('-') && !w.starts_with("--") && w.len() > 1 => {
                    for (at, c) in w.char_indices().skip(1) {
                        if !CURL_VALUE_LETTERS.contains(c) {
                            continue;
                        }
                        let rest = at + c.len_utf8();
                        let (word, from) = if rest < w.len() {
                            (i, rest)
                        } else {
                            (i + 1, 0)
                        };
                        match c {
                            'u' | 'U' => after_colon(word, from, &mut hits),
                            'H' => header(word, from, &mut hits),
                            'b' => cookie(word, from, &mut hits),
                            _ => {}
                        }
                        break;
                    }
                }
                _ => {}
            },
            "wget" => {
                for opt in [
                    "--password",
                    "--http-password",
                    "--ftp-password",
                    "--proxy-password",
                ] {
                    if *w == opt {
                        whole(i + 1, 0, &mut hits);
                    } else if let Some(rest) = w.strip_prefix(opt) {
                        if rest.starts_with('=') {
                            whole(i, opt.len() + 1, &mut hits);
                        }
                    }
                }
            }
            "mysql" | "mariadb" | "mysqldump" => {
                if w.starts_with("--password=") {
                    whole(i, "--password=".len(), &mut hits);
                } else if w.starts_with("-p") && w.len() > 2 {
                    whole(i, 2, &mut hits);
                }
            }
            "sshpass" => {
                if *w == "-p" {
                    whole(i + 1, 0, &mut hits);
                } else if w.starts_with("-p") && w.len() > 2 {
                    whole(i, 2, &mut hits);
                }
            }
            _ => {}
        }
    }
    (hits, past_end.get())
}

#[cfg(test)]
thread_local! {
    static ARGS_SCANNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const COMMAND_SEPARATORS: &[&str] = &["|", "||", "&&", ";", "&"];

const PROGRAMS: &[&str] = &["curl", "wget", "mysql", "mariadb", "mysqldump", "sshpass"];

/// Returns the program that a shell word runs, if its options may carry credentials.
fn known_program(word: &str) -> Option<&'static str> {
    let program = word.rsplit([';', '|', '&', '(', '`', '/']).next();
    PROGRAMS
        .iter()
        .copied()
        .find(|known| Some(*known) == program)
}

/// Finds the credentials that command-line options carry.
fn find_credential_options(line: &str, edits: &mut Vec<Edit>) -> bool {
    let mut open = false;
    let (spans, quote_open) = shell_word_spans(line);
    let words: Vec<&str> = spans.iter().map(|&(s, e)| &line[s..e]).collect();
    let mut command_end = vec![words.len(); words.len() + 1];
    for k in (0..words.len()).rev() {
        command_end[k] = if COMMAND_SEPARATORS.contains(&words[k]) {
            k
        } else if words[k].ends_with([';', '|', '&']) {
            k + 1
        } else {
            command_end[k + 1]
        };
    }
    let mut read: Vec<(&str, usize)> = Vec::new();
    for (p, program) in words.iter().enumerate() {
        let Some(name) = known_program(program) else {
            continue;
        };
        let end = command_end[p + 1];
        if read.last().is_some_and(|&(_, e)| e != end) {
            read.clear();
        }
        if read.contains(&(name, end)) {
            continue;
        }
        read.push((name, end));
        #[cfg(test)]
        ARGS_SCANNED.with(|n| n.set(n.get() + (end - p - 1)));
        let (hits, past_end) = credential_args_reach(name, &words[p + 1..end]);
        open |= end == words.len() && (quote_open || past_end);
        for (i, s, e) in hits {
            let (word_start, _) = spans[p + 1 + i];
            let secret = &line[word_start + s..word_start + e];
            open |= word_start + e == line.len();
            if !is_masked(secret) {
                let (_, word_end) = spans[p + 1 + i];
                let word = &line[word_start..word_end];
                edits.push(Edit {
                    start: word_start + s,
                    end: word_start + e,
                    mask: shell_mask(word, 0, s, e),
                });
            }
        }
    }
    open
}

/// Returns whether a value reads as plain words rather than a credential.
fn reads_as_words(value: &str) -> bool {
    fn segment(text: &str) -> bool {
        if !text.chars().all(char::is_alphabetic) {
            return false;
        }
        if text.chars().all(char::is_uppercase) {
            return true;
        }
        let mut chars = text.chars().peekable();
        if chars.peek().is_some_and(|c| c.is_uppercase()) {
            chars.next();
        }
        let mut run = 0;
        for c in chars {
            if c.is_uppercase() {
                if run < 2 {
                    return false;
                }
                run = 0;
            } else {
                run += 1;
            }
        }
        run > 0
    }
    fn pronounceable(segment: &str) -> bool {
        let mut humps = Vec::new();
        let mut start = 0;
        let upper = segment.chars().all(char::is_uppercase);
        for (i, c) in segment.char_indices() {
            if i > 0 && c.is_uppercase() && !upper {
                humps.push(&segment[start..i]);
                start = i;
            }
        }
        humps.push(&segment[start..]);
        humps.into_iter().all(|hump| {
            let letters: Vec<char> = hump.chars().flat_map(char::to_lowercase).collect();
            let vowel = |c: &char| "aeiouyàâäéèêëîïôöùûüÿ".contains(*c);
            let vowels = letters.iter().filter(|c| vowel(c)).count();
            if letters.len() < 2 || (upper && letters.len() <= 4) {
                return true;
            }
            if letters.len() < 4 {
                return vowels > 0;
            }
            let (mut consonant_run, mut vowel_run) = (0, 0);
            for c in &letters {
                if vowel(c) {
                    vowel_run += 1;
                    consonant_run = 0;
                } else {
                    consonant_run += 1;
                    vowel_run = 0;
                }
                if consonant_run >= 5 || vowel_run >= 4 {
                    return false;
                }
            }
            letters.len() <= 16 && vowels * 7 >= letters.len()
        })
    }
    let mut parts = 0;
    let mut last = 0;
    for word in value.split_whitespace() {
        let word = word.trim_matches(|c: char| ".,;:!?()\"'".contains(c));
        if word.is_empty() {
            continue;
        }
        if word.chars().count() > 24 {
            return false;
        }
        for part in word.split(['_', '-', '.', '\'']).filter(|p| !p.is_empty()) {
            if !segment(part) || !pronounceable(part) {
                return false;
            }
            let humps = if part.chars().all(char::is_uppercase) {
                1
            } else {
                1 + part.chars().skip(1).filter(|c| c.is_uppercase()).count()
            };
            parts += humps;
            last = part.chars().count();
        }
    }
    parts >= 2 || (parts == 1 && last <= 10)
}

/// Finds every token-shaped secret in a line.
fn find_tokens(rules: &Rules, line: &str, edits: &mut Vec<Edit>) -> bool {
    let Ok(found) = super::rules::secrets_to_mask(line) else {
        edits.push(Edit {
            start: 0,
            end: line.len(),
            mask: "****".to_owned(),
        });
        return true;
    };
    let found = found.into_iter().map(|(span, _)| span);
    let spans = found.chain(prefixed_tokens(rules, line));
    edits.extend(spans.map(|span| Edit::of(line, span.start, span.end)));
    !line.ends_with([' ', '\t'])
}

/// Finds every long word whose end may have gone with the private key right after it.
fn find_cut_tokens(line: &str, edits: &mut Vec<Edit>) -> bool {
    for (end, _) in line.match_indices("[REDACTED PEM ") {
        let word = line.as_bytes()[..end].iter().rev();
        let word = word.take_while(|&&b| is_name_byte(b) || matches!(b, b'~' | b':'));
        let len = word.count();
        if len >= MIN_SECRET_CHARS {
            edits.push(Edit::of(line, end - len, end));
        }
    }
    line.ends_with("[REDACTED ")
}

/// Returns the JSON web tokens and the tokens with a known prefix that stand on their own.
fn prefixed_tokens(rules: &Rules, line: &str) -> Vec<Range<usize>> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let at_token_start = is_token_byte(bytes[i]) && (i == 0 || !is_token_byte(bytes[i - 1]));
        if at_token_start {
            let mut end = i;
            while end < bytes.len() && is_token_byte(bytes[end]) {
                end += 1;
            }
            let is_jwt = line[i..end].starts_with("eyJ") && bytes.get(end) == Some(&b'.');
            if is_jwt {
                while end < bytes.len() && (is_token_byte(bytes[end]) || bytes[end] == b'.') {
                    end += 1;
                }
            }
            let token = &line[i..end];
            if (is_jwt && token.len() >= MIN_JWT_BYTES) || rules.has_prefix(token) {
                spans.push(i..end);
            }
            i = end;
        } else {
            i += 1;
        }
    }
    spans
}

/// Finds the credential after an authorization scheme.
fn find_auth_schemes(line: &str, edits: &mut Vec<Edit>) -> bool {
    let lower = line.to_ascii_lowercase();
    let about_auth = lower.contains("authorization");
    let mut open = false;
    for &scheme in AUTH_SCHEMES {
        if about_auth || scheme == "bearer" {
            open |= find_after(line, &lower, scheme, edits);
        } else {
            open |= scheme_positions(&lower, scheme).next().is_some();
        }
    }
    open
}

/// Returns where a scheme stands in a line followed by a blank.
fn scheme_positions<'a>(lower: &'a str, scheme: &'a str) -> impl Iterator<Item = usize> + 'a {
    lower
        .match_indices(scheme)
        .map(move |(pos, _)| pos + scheme.len())
        .filter(|&end| matches!(lower.as_bytes().get(end), Some(b' ' | b'\t')))
}

/// Finds the word following each occurrence of a marker word.
fn find_after(line: &str, lower: &str, marker: &str, edits: &mut Vec<Edit>) -> bool {
    let bytes = line.as_bytes();
    let mut open = false;
    let mut from = 0;
    for after in scheme_positions(lower, marker) {
        if after < from {
            continue;
        }
        let word = skip_blanks(bytes, after);
        let quotes = bytes[word..].iter();
        let quotes = quotes.take_while(|b| matches!(b, b'"' | b'\'' | b'\\'));
        let value_start = word + quotes.count();
        let value_len = bytes[value_start..]
            .iter()
            .take_while(|&&b| is_token_byte(b) || matches!(b, b'.' | b'=' | b'/' | b'+'))
            .count();
        let value_end = value_start + value_len;
        open |= value_end == line.len();
        if value_len >= MIN_SECRET_CHARS {
            edits.push(Edit::of(line, value_start, value_end));
        }
        from = value_end;
    }
    open
}

/// Finds the password in a URL's credentials.
fn find_url_credentials(line: &str, edits: &mut Vec<Edit>) -> bool {
    let mut from = 0;
    let mut open = false;
    while let Some(pos) = line[from..].find("://") {
        from += pos + "://".len();
        let authority = &line[from..];
        let limit = authority
            .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
            .unwrap_or(authority.len());
        open |= limit == authority.len();
        let password = authority[..limit].rfind('@').and_then(|at| {
            let colon = authority[..at].find(':')?;
            (colon + 1 < at).then_some((from + colon + 1, from + at))
        });
        if let Some((start, end)) = password {
            edits.push(Edit::of(line, start, end));
            from = end;
        }
    }
    open
}

/// Returns whether an argument reads as an option such as `-x`, `--word` or `--word=value`.
fn looks_like_option(argument: &str) -> bool {
    let Some(name) = argument.strip_prefix("--") else {
        return argument.len() == 2 && argument.starts_with('-');
    };
    let name = name.split_once('=').map_or(name, |(name, _)| name);
    let short = |part: &str| {
        let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
        let plain = letters.bytes().all(|b| b.is_ascii_lowercase());
        part.len() <= 6 && !letters.is_empty() && plain
    };
    let mut parts = name.split(['-', '_', '.']);
    parts.all(|part| short(part) || (!part.is_empty() && reads_as_words(part)))
}

/// Returns whether a value is a plain number under the name of a counter.
fn is_count(name: &str, value: &str) -> bool {
    let value = value.trim_end_matches(['}', ']', ')']);
    structured::is_number(value) && structured::is_counter(name)
}

/// Finds the value of a space-separated sensitive flag.
fn find_flag_values(line: &str, edits: &mut Vec<Edit>) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut open = false;
    let blank = |b: u8| b == b' ' || b == b'\t';
    while i + 2 < bytes.len() {
        let at_flag = bytes[i] == b'-' && bytes[i + 1] == b'-' && (i == 0 || blank(bytes[i - 1]));
        if !at_flag {
            i += 1;
            continue;
        }
        let name_start = i + 2;
        let mut name_end = name_start;
        while name_end < bytes.len() && is_name_byte(bytes[name_end]) {
            name_end += 1;
        }
        open |= name_end >= bytes.len();
        if name_end >= bytes.len()
            || !blank(bytes[name_end])
            || !is_sensitive_name(&line[name_start..name_end])
        {
            i = name_end.max(i + 1);
            continue;
        }
        let neutral = skip_blanks(bytes, name_end);
        let (value_start, value_end) = value_span(bytes, name_end, blank);
        open |= value_end == bytes.len();
        let value = &line[value_start..value_end];
        let option = looks_like_option(value);
        let counted = is_count(&line[name_start..name_end], &line[neutral..value_end]);
        let long = value.chars().count() >= MIN_SECRET_CHARS;
        if long && !is_masked(value) && !option && !counted {
            edits.push(Edit {
                start: value_start,
                end: value_end,
                mask: shell_mask(line, neutral, value_start, value_end),
            });
        }
        i = if option {
            value_start
        } else {
            value_end.max(i + 1)
        };
    }
    open
}

/// Returns the value that starts at a position, read as one shell word.
fn shell_value(bytes: &[u8], start: usize, stop: impl Fn(u8) -> bool) -> (usize, usize) {
    let starts_quoted = matches!(bytes.get(start), Some(b'"' | b'\''));
    let mut quote: Option<u8> = None;
    let mut first_close: Option<usize> = None;
    let mut at = start;
    while at < bytes.len() {
        let b = bytes[at];
        match quote {
            Some(b'"') if b == b'\\' => {
                at = (at + 2).min(bytes.len());
                continue;
            }
            Some(b'\'') if b == b'\'' && bytes.get(at + 1) == Some(&b'\'') => {
                at += 2;
                continue;
            }
            Some(q) => {
                if b == q {
                    quote = None;
                    if starts_quoted && first_close.is_none() {
                        first_close = Some(at);
                    }
                }
                at += 1;
                continue;
            }
            None => {}
        }
        if b == b'\\' {
            at = (at + 2).min(bytes.len());
            continue;
        }
        let is_quote = matches!(b, b'"' | b'\'');
        if is_quote && (at == start || !stop(b)) {
            quote = Some(b);
            at += 1;
            continue;
        }
        if stop(b) {
            break;
        }
        at += 1;
    }
    if !starts_quoted {
        return (start, at);
    }
    match first_close {
        Some(close) if close + 1 == at => (start + 1, close),
        Some(_) => (start, at),
        None => (start + 1, at),
    }
}

/// Returns the quote left open after reading bytes as shell text.
fn quote_state(bytes: &[u8], mut quote: Option<u8>) -> Option<u8> {
    let mut at = 0;
    while at < bytes.len() {
        let b = bytes[at];
        match quote {
            Some(b'"') if b == b'\\' => at += 1,
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'\\' => at += 1,
            None if matches!(b, b'"' | b'\'') => quote = Some(b),
            None => {}
        }
        at += 1;
    }
    quote
}

/// Returns the mask for a secret read as a shell value.
fn shell_mask(text: &str, from: usize, s: usize, e: usize) -> String {
    let bytes = text.as_bytes();
    let before = quote_state(&bytes[from..s], None);
    let after = quote_state(&bytes[s..e], before);
    let kept: String = text[s..e]
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    let lead = match (before, bytes.get(s)) {
        (None, Some(&q @ (b'"' | b'\''))) if s < e => Some(q),
        _ => None,
    };
    let inside = lead.or(before);
    let mut out: String = lead.map(char::from).into_iter().collect();
    out.push_str(&mask(&kept));
    if inside != after {
        out.extend(inside.into_iter().chain(after).map(char::from));
    }
    out
}

/// Returns `start` moved past spaces and tabs.
fn skip_blanks(bytes: &[u8], mut start: usize) -> usize {
    while start < bytes.len() && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    start
}

/// Returns the span of the value that follows a position.
fn value_span(bytes: &[u8], start: usize, stop_unquoted: impl Fn(u8) -> bool) -> (usize, usize) {
    shell_value(bytes, skip_blanks(bytes, start), stop_unquoted)
}

/// Returns the span of the value after a `name:` key.
fn yaml_value_span(bytes: &[u8], start: usize, flow: bool, close: Option<u8>) -> (usize, usize) {
    let value_start = skip_blanks(bytes, start);
    let first = bytes.get(value_start).copied();
    if matches!(first, Some(b'"' | b'\'')) && first != close {
        return shell_value(bytes, value_start, |b| {
            matches!(b, b' ' | b'\t' | b',' | b'}' | b']' | b'"' | b'\'' | b':')
        });
    }
    let value_end = (value_start..bytes.len())
        .find(|&at| Some(bytes[at]) == close || (flow && matches!(bytes[at], b',' | b'}' | b']')))
        .unwrap_or(bytes.len());
    let mut end = (value_start..value_end)
        .find(|&at| bytes[at] == b'#' && matches!(bytes[at - 1], b' ' | b'\t'))
        .unwrap_or(value_end);
    while end > value_start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    (value_start, end)
}

/// Returns whether a value is exactly a mask.
fn is_masked(value: &str) -> bool {
    value == PEM_MASK || (value.starts_with("****") && value.chars().count() <= 8)
}

/// Tracks how deep in YAML flow collections a line is.
#[derive(Default)]
struct FlowDepth {
    scanned: usize,
    depth: usize,
    quote: Option<u8>,
    escaped: bool,
}

impl FlowDepth {
    /// A flow collection is still open at byte `pos` of `bytes`.
    fn open_at(&mut self, bytes: &[u8], pos: usize) -> bool {
        self.advance(bytes, pos);
        self.depth > 0
    }

    /// Returns the quote open at a position.
    fn quote_at(&mut self, bytes: &[u8], pos: usize) -> Option<u8> {
        self.advance(bytes, pos);
        self.quote
    }

    /// Reads the bytes up to a position.
    fn advance(&mut self, bytes: &[u8], pos: usize) {
        if pos < self.scanned {
            *self = Self::default();
        }
        for &b in &bytes[self.scanned..pos] {
            if self.escaped {
                self.escaped = false;
                continue;
            }
            match (self.quote, b) {
                (Some(b'"'), b'\\') => self.escaped = true,
                (Some(q), b) if b == q => self.quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => self.quote = Some(b),
                (None, b'{' | b'[') => self.depth += 1,
                (None, b'}' | b']') => self.depth = self.depth.saturating_sub(1),
                (None, _) => {}
            }
        }
        self.scanned = pos;
    }
}

/// What in a line makes the text from some position to its end read as code.
struct CodeSigns {
    last_assignment: Option<usize>,
    last_mark: Option<usize>,
}

impl CodeSigns {
    /// Finds the signs in a line.
    fn of(line: &str) -> Self {
        let line = line.trim_end();
        Self {
            last_assignment: line.rfind(" = "),
            last_mark: line.ends_with([';', '{', ',']).then(|| line.len() - 1),
        }
    }

    /// Returns whether the line reads as code from byte `at` on.
    fn from(&self, at: usize) -> bool {
        self.last_assignment.max(self.last_mark) >= Some(at)
    }
}

/// Whether a structured field or environment name denotes credential material.
pub fn is_sensitive_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SENSITIVE_NAME_PARTS.iter().any(|part| upper.contains(part))
}

/// Returns whether a name clearly denotes a secret, not only perhaps as one with `key` or `token` does.
fn is_secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let mut clear = SENSITIVE_NAME_PARTS
        .iter()
        .filter(|part| !matches!(**part, "KEY" | "TOKEN"));
    clear.any(|part| upper.contains(part))
}

/// Finds the value of an assignment whose name looks like it holds a secret.
fn find_assignments(line: &str, edits: &mut Vec<Edit>) -> bool {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut open = false;
    let mut flow = FlowDepth::default();
    let code = CodeSigns::of(line);
    while i < len {
        if bytes[i] != b'=' && bytes[i] != b':' {
            i += 1;
            continue;
        }
        let mut name_end = i;
        while name_end > 0 && matches!(bytes[name_end - 1], b' ' | b'\t') {
            name_end -= 1;
        }
        if name_end > 0 && matches!(bytes[name_end - 1], b'"' | b'\'') {
            name_end -= 1;
        }
        let mut name_start = name_end;
        while name_start > 0 && is_name_byte(bytes[name_start - 1]) {
            name_start -= 1;
        }
        if !is_sensitive_name(&line[name_start..name_end]) {
            i += 1;
            continue;
        }

        if bytes[i] == b':' && bytes.get(i + 1) == Some(&b':') {
            i += 2;
            continue;
        }
        let mut value_start = i + 1;
        if matches!(
            (bytes[i], bytes.get(value_start)),
            (b':', Some(b'=')) | (b'=', Some(b'>'))
        ) {
            value_start += 1;
        }
        let neutral = skip_blanks(bytes, value_start);
        let mut yaml = value_start == i + 1
            && bytes[i] == b':'
            && matches!(bytes.get(value_start), Some(b' ' | b'\t'));
        let in_flow = yaml && flow.open_at(bytes, name_start);
        let outer = if yaml {
            flow.quote_at(bytes, neutral)
        } else {
            None
        };
        if yaml && !in_flow && outer.is_none() {
            open = true;
            yaml = !code.from(neutral);
        }
        let shell_read = !yaml || matches!(bytes.get(neutral), Some(b'"' | b'\''));
        let (value_start, value_end) = if yaml {
            yaml_value_span(bytes, value_start, in_flow, outer)
        } else {
            let outer = flow.quote_at(bytes, neutral);
            value_span(bytes, value_start, |b| {
                matches!(b, b' ' | b'\t' | b',' | b';' | b'&') || Some(b) == outer
            })
        };
        open |= value_end == len || (yaml && line[value_end..].trim().is_empty());
        let value = &line[value_start..value_end];
        let counted = is_count(&line[name_start..name_end], &line[neutral..value_end]);
        if value.chars().count() >= MIN_SECRET_CHARS && !is_masked(value) && !counted {
            edits.push(Edit {
                start: value_start,
                end: value_end,
                mask: if shell_read {
                    shell_mask(line, neutral, value_start, value_end)
                } else {
                    mask(value)
                },
            });
        }
        let names_another = value.ends_with([':', '=']);
        i = (value_end - usize::from(names_another)).max(i + 1);
    }
    open
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_caller_adds_tokens_of_its_own() {
        let own = Rules::default()
            .with_token_prefix("acme_", 6)
            .and_then(|rules| rules.with_token_prefix("zz-", 3))
            .unwrap();
        let text = "use acme_abc123, zz-9x8 and acme_abc; not xacme_abc123";
        assert_eq!(redact(text), text);
        assert_eq!(
            own.redact(text),
            "use ****c123, **** and acme_abc; not xacme_abc123"
        );
        assert_eq!(own.redact_keyed("note", "acme_abc123"), "****c123");
        assert_eq!(own.redact_keyed_shown("note", "acme_abc123"), "****c123");
        for prefix in ["", "acme.", "clé_", "a b"] {
            let refused = Rules::default().with_token_prefix(prefix, 6);
            assert_eq!(refused.unwrap_err(), InvalidPrefix, "{prefix:?}");
        }
    }

    #[test]
    fn a_caller_has_short_values_under_weak_names_masked() {
        let strict = Rules::default().with_weak_names();
        for name in ["key", "sort_key", "api_key", "token"] {
            for value in ["asc", "x1", "1234"] {
                assert_eq!(redact_keyed(name, value), value);
                assert_eq!(strict.redact_keyed(name, value), "****", "{name}");
            }
            for value in ["x1", "1234"] {
                assert_eq!(redact_keyed_shown(name, value), value);
                assert_eq!(strict.redact_keyed_shown(name, value), "****", "{name}");
            }
            assert_eq!(strict.redact_keyed(name, ""), "");
            assert_eq!(strict.redact_keyed_shown(name, "created_at"), "created_at");
        }
        assert_eq!(strict.redact_keyed("max_tokens", "4096"), "4096");
        assert_eq!(strict.redact_keyed("note", "asc"), "asc");
    }

    /// Returns a header with a made-up value.
    fn header(name: &str, value: &str) -> String {
        format!("{name}: {value}")
    }

    #[test]
    fn a_mask_never_shows_most_of_a_short_secret() {
        let own = |prefix: &str| Rules::default().with_token_prefix(prefix, 0).unwrap();
        assert_eq!(own("x").redact("x"), "****");
        assert_eq!(own("zq").redact("zq12345"), "****");
        for secret in ["a", "abcd", "abcde", "abcdefg"] {
            assert_eq!(
                redact(&header("Cookie", secret)),
                header("Cookie", "****"),
                "{secret}"
            );
            assert_eq!(
                redact(&format!("x://u:{secret}@h")),
                "x://u:****@h",
                "{secret}"
            );
        }
        assert_eq!(
            redact(&header("Cookie", "abcdefgh")),
            header("Cookie", "****efgh")
        );
    }

    #[test]
    fn a_value_under_a_clearly_secret_name_is_masked_however_short() {
        for name in ["password", "DB_PASSWD", "client_secret", "passphrase"] {
            for value in ["a", "hunter2", "-mysecret", "1234"] {
                let masked = redact_keyed(name, value);
                assert!(!masked.contains(value), "{name} {value}: {masked}");
                assert_eq!(redact_keyed_shown(name, value), masked);
            }
            assert_eq!(redact_keyed(name, ""), "");
        }
        assert_eq!(redact_keyed("api_key", "short"), "short");
    }

    #[test]
    fn an_escaped_quote_does_not_end_a_header_value() {
        for name in ["Cookie", "X-Api-Key", "Proxy-Authorization"] {
            let value = r#"a=\"b\"; sid=supersecret123"#;
            for text in [
                format!("\"{}\" next", header(name, value)),
                format!("run -H \"{}\" next", header(name, value)),
                format!("{{\"h\": \"{}\"}}", header(name, value)),
            ] {
                let out = redact(&text);
                assert!(!out.contains("supersecret"), "{text}: {out}");
            }
            let text = format!("\"{}\" next", header(name, "sid=supersecret123"));
            assert_eq!(
                redact(&text),
                format!("\"{}\" next", header(name, "****t123"))
            );
        }
        let text = header("Authorization", r#"Bearer \"abcdefghijklmnop\" x"#);
        assert!(!redact(&text).contains("abcdefghijkl"), "{}", redact(&text));
    }

    #[test]
    fn a_value_right_after_a_quoted_header_name_is_masked() {
        let name = header("X-Api-Key", "");
        assert_eq!(
            redact(&format!("run -H \"{name}\"Zq9Wm2Kx7Lp4 next")),
            format!("run -H \"{name}\"****7Lp4 next")
        );
        for text in [format!("send(\"{name}\" + value)"), format!("(\"{name}\")")] {
            assert_eq!(redact(&text), text);
        }
    }

    #[test]
    fn an_option_in_the_place_of_a_value_still_names_its_own() {
        for (text, expected) in [
            (
                concat!("tool --api-token --pass", "word Zq9Wm2Kx7Lp4 next"),
                concat!("tool --api-token --pass", "word ****7Lp4 next"),
            ),
            (
                concat!("tool --pass", "word -Zq9Wm2Kx7Lp4 next"),
                concat!("tool --pass", "word ****7Lp4 next"),
            ),
            (
                concat!("a pass", "word=passphrase: Zq9Wm2Kx7Lp4"),
                concat!("a pass", "word=****ase: ****7Lp4"),
            ),
        ] {
            assert_eq!(redact(text), expected);
        }
    }

    #[test]
    fn a_key_glued_to_a_word_or_a_dash_is_masked() {
        let mixed = "Zq9Wm2Kx7Lp4Zq9Wm2Kx7Lp4";
        for prefix in ["sk-proj-", "sk-ant-", "sk-svcacct-", "sk-or-v1-", "sk-"] {
            let key = format!("{prefix}{mixed}");
            for (before, after) in [
                ("-", ""),
                ("prod-", "/x"),
                ("backup_", ".txt"),
                ("a/9", " b"),
                ("%30", ""),
            ] {
                let out = redact(&format!("{before}{key}{after}"));
                assert!(!out.contains("Zq9Wm2Kx"), "{before}{prefix}: {out}");
                assert!(out.starts_with(before), "{before}{prefix}: {out}");
            }
        }
        let words = "-sk-proj-aaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(redact(words), "-****aaaa");
        for text in [
            "task-proj-management-and-other-pages",
            "prod-sk-learn-and-other-long-package-names-2024",
        ] {
            assert_eq!(redact(text), text);
        }
    }

    #[test]
    fn a_number_under_the_name_of_a_counter_stays_visible() {
        for text in [
            "max_tokens:100000000",
            "max_tokens=100000000 next",
            "{max_tokens: 100000000}",
            "{\"total_tokens\":1234567890,\"n\":1}",
            "tool --max-tokens 100000000",
        ] {
            assert_eq!(redact(text), text);
        }
        for text in [
            "max_tokens: Zq9Zq9Zq9Zq9",
            "my_token=100000000",
            "max_tokens: 100000000 and more",
            "tool --api-token 100000000",
        ] {
            assert!(redact(text).contains("****"), "{text}");
        }
    }

    #[test]
    fn a_bare_carriage_return_ends_a_line() {
        let command = concat!("cu", "rl -u a:supersecret");
        assert_eq!(
            redact(&format!("ok\r{command}\rok")),
            format!("ok\r{}\rok", concat!("cu", "rl -u a:****cret"))
        );
        for end in ["\r", "\r\n", "\n"] {
            assert_eq!(
                redact(&format!("{}{end}next", header("X-Api-Key", "abcd"))),
                format!("{}{end}next", header("X-Api-Key", "****"))
            );
        }
    }

    #[test]
    fn a_cookie_option_of_curl_is_masked() {
        for option in [
            "-b sid=supersecret123",
            "-bsid=supersecret123",
            "-sb 'sid=supersecret123; a=b'",
            "--cookie sid=supersecret123",
            "--cookie=sid=supersecret123",
        ] {
            let out = redact(&format!("curl {option} https://x"));
            assert!(!out.contains("supersecret"), "{option}: {out}");
            assert!(out.ends_with(" https://x"), "{out}");
        }
        let file = "curl -b cookies.txt https://x";
        assert_eq!(redact(file), file);
    }

    #[test]
    fn a_token_never_hides_the_marker_of_another_rule() {
        let secret = concat!("Zq9Wm2Kx7", "Lp4Vv8Bb5Nn3");
        for text in [
            header("xoxb-nameCookie", &format!("sid={secret}")),
            header("xoxb-1234567890-nameCookie", &format!("sid={secret}")),
            format!("ghp_abcdefghijklmnopqrstuvwxyzPassword={secret}"),
        ] {
            let out = redact(&text);
            assert!(!out.contains(&secret[..12]), "{text}: {out}");
        }
        for text in [
            "Bearer 5VRTxoxb-Authorization-Zq9Wm2",
            "Bearer 5VRTxoxb-1234567890-Zq9Wm2",
        ] {
            assert_eq!(redact(text), "Bearer ****9Wm2");
        }
    }

    #[test]
    fn words_that_only_look_like_tokens_are_left_alone() {
        for text in [
            "label: xoxo-from-all-of-us",
            "class=\"xoxo-greeting-card\"",
            "id = xoxr-round-trip-test",
            "/9sk-shipping-and-returns-policy-page",
            "2024-sk-learning-resources-for-everyone",
            "mask_sk-shipping-and-returns-policy",
        ] {
            assert_eq!(redact(text), text);
        }
        let hex = "0123456789abcdef".repeat(2);
        for text in [
            format!("SK{hex}ff"),
            format!("SK{hex}-x"),
            format!("aSK{hex}"),
            format!("key-{hex}0"),
            format!("monkey-{hex}"),
            format!("{hex}-us1-east"),
        ] {
            assert_eq!(redact(&text), text);
        }
        for text in [
            format!("SK{hex}"),
            format!("x key-{hex}, y"),
            format!("{hex}-us1"),
            "a%3Dsk-shipping-and-returns-policy-page".to_owned(),
        ] {
            assert!(redact(&text).contains("****"), "{text}");
        }
    }

    #[test]
    fn a_short_url_password_is_hidden_whole() {
        assert_eq!(
            redact("redis://app:pw@host and redis://:abcd@host"),
            "redis://app:****@host and redis://:****@host"
        );
    }

    #[test]
    fn hostile_text_is_read_in_linear_time() {
        let time = |text: &str| {
            let started = std::time::Instant::now();
            let _ = redact(text);
            started.elapsed()
        };
        let _ = redact("warm up");
        for unit in [
            "'cookie:'",
            "\"x-api-key:\" ",
            "key: a; ",
            "{key:,",
            "\"key\":'a',",
            "key=\"a\\",
            "a://b:c@d ",
            "a://b:c",
            "bearer ",
            "basic authorization ",
            "--token - ",
            "--token 'a ",
            "curl -u a:b ",
            "mysql -p'a;",
            "-----BEGIN ",
            "-----END A ",
            "-----BEGIN A PRIVATE KEY-----",
            "-----END PRIVATE KEY-----",
            "-----END ",
            "------",
            "AAAA\\n",
            "ghp_",
            "eyJ.",
            "a-",
        ] {
            let text = |bytes: usize| unit.repeat(bytes / unit.len());
            let (small, large) = (text(50_000), text(800_000));
            let small = (0..3).map(|_| time(&small)).min().unwrap();
            let large = time(&large);
            println!("{unit:?}: {small:?} for 50 kB, {large:?} for 800 kB");
            assert!(
                large < small * 64 + std::time::Duration::from_millis(200),
                "{unit:?}: {small:?}, then {large:?} for sixteen times the text"
            );
        }
    }

    #[test]
    fn prefixed_tokens_are_masked_to_their_last_four() {
        let text = "export GH=ghp_abcdefghijklmnopqrstuvwxyz0123 and key AIzaSyA1234567890abcdefgh";
        let out = redact(text);
        assert!(!out.contains("ghp_abcdefghij"), "{out}");
        assert!(out.contains("****0123"), "{out}");
        assert!(!out.contains("AIzaSyA123"), "{out}");
        assert!(out.contains("****efgh"), "{out}");
    }

    /// Credentials carried by command-line options and headers are masked in live text.
    #[test]
    fn credential_options_and_headers_are_masked() {
        for (text, leaked) in [
            (
                concat!("cu", "rl -u alice:s3cr3tpass https://x"),
                "s3cr3tpass",
            ),
            (
                concat!("cu", "rl --user alice:s3cr3tpass https://x"),
                "s3cr3tpass",
            ),
            (
                concat!("cu", "rl --user=alice:s3cr3tpass https://x"),
                "s3cr3tpass",
            ),
            (
                concat!("cu", "rl -ualice:s3cr3tpass https://x"),
                "s3cr3tpass",
            ),
            ("curl --proxy-user bob:pr0xypass1 https://x", "pr0xypass1"),
            (
                "curl --oauth2-bearer tok123456789abc https://x",
                "tok123456789abc",
            ),
            (
                "curl -H 'Cookie: session=abcdef123456' https://x",
                "abcdef123456",
            ),
            (
                "curl -H \"X-Api-Key: k1234567890\" https://x",
                "k1234567890",
            ),
            (
                "curl --header 'Proxy-Authorization: Basic Zm9vOmJhcg==' https://x",
                "Zm9vOmJhcg",
            ),
            ("mysql -u root -pHunter2pass db", "Hunter2pass"),
            ("mariadb -pHunter2pass", "Hunter2pass"),
            ("sshpass -p hunter22secret ssh host", "hunter22secret"),
            ("wget --http-password=topsecret1 https://x", "topsecret1"),
            ("wget --password topsecret1 https://x", "topsecret1"),
            ("psql postgres://app:dbpass99@db/app", "dbpass99"),
        ] {
            let out = redact(text);
            assert!(!out.contains(leaked), "{text} leaked: {out}");
            assert!(out.contains("****"), "{out}");
        }
        assert!(!redact(concat!("cu", "rl -u a:pw1 https://x")).contains("pw1"));
        for (text, kept) in [
            (
                concat!("cu", "rl -u admin:admin https://x"),
                "curl -u admin:****",
            ),
            (
                concat!("cu", "rl -uroot:root https://x"),
                "curl -uroot:****",
            ),
            (
                concat!("cu", "rl --user=a:a https://x"),
                "curl --user=a:****",
            ),
        ] {
            let out = redact(text);
            assert!(out.starts_with(kept), "{text}: {out}");
        }
        let out = redact(concat!("cu", "rl --user 'alice:two words here' https://x"));
        assert!(!out.contains("two") && !out.contains("words"), "{out}");
        let out = redact("curl -H 'Cookie: a=\"b c\"; sid=SESSIONVALUE99' https://x");
        assert!(!out.contains("b c") && !out.contains("SESSIONVAL"), "{out}");
        for text in [
            "curl -su alice:DEMOPASS1 https://x",
            "curl -vualice:DEMOPASS1 https://x",
            "curl -sHCookie:sid=DEMOPASS1 https://x",
        ] {
            assert!(!redact(text).contains("DEMOPASS1"), "{text}");
        }
        for text in [
            "sort -u names.txt",
            "mkdir -p build/out",
            "git log -p",
            "grep -u: x",
            "curl -H 'Accept: text/html' https://x",
            "docker run -u 1000:1000 img",
            "id -u root:root",
            "mysql -u root db; mkdir -pall",
            "curl -s https://x | grep -u root:root",
        ] {
            assert_eq!(redact(text), text);
        }
        assert_eq!(credential_args("curl", &["-su", "alice:pw"]), [(1, 6, 8)]);
        assert!(credential_args("docker", &["-u", "1000:1000"]).is_empty());
        assert_eq!(
            credential_args("/usr/bin/sshpass", &["-p", "pw"]),
            [(1, 0, 2)]
        );
    }

    #[test]
    fn short_or_unprefixed_words_are_left_alone() {
        let text = "sk-learn is a library; ghp_ is a prefix; the task-list works";
        assert_eq!(redact(text), text);
    }

    #[test]
    fn sensitive_assignments_are_masked_in_every_common_shape() {
        let out = redact(concat!(
            "API_KEY=supersecretvalue1234\n",
            "\"db_password\": \"hunter2hunter2\"\n",
            "client_secret: ",
            "abcdefgh5678\n",
            "https://x.test/cb?token=zzzzzzzzqqqq&state=ok",
        ));
        for leaked in [
            "supersecret",
            "hunter2hunter2",
            "abcdefgh5678",
            "zzzzzzzzqqqq",
        ] {
            assert!(!out.contains(leaked), "{leaked} leaked: {out}");
        }
        assert!(out.contains("API_KEY=****1234"), "{out}");
        assert!(out.contains("\"db_password\": \"****ter2\""), "{out}");
        assert!(out.contains("&state=ok"), "{out}");
    }

    #[test]
    fn keyed_values_are_masked_by_their_key_alone() {
        let plain = concat!("plain-", "secret-9981");
        assert_eq!(redact_keyed("api_key", plain), "****9981");
        assert_eq!(redact_keyed("Password", "hunter2hunter2"), "****ter2");
        assert_eq!(redact_keyed("api_key", "short"), "short");
        assert_eq!(redact_keyed("name", "plain-value-123"), "plain-value-123");
        assert_eq!(redact_keyed("api_key", "****9981"), "****9981");
        assert!(redact_keyed("note", "ghp_abcdefghijklmnopqrstuvwxyz0123").starts_with("****"));
    }

    #[test]
    fn shown_values_under_key_or_token_names_stay_readable_unless_they_look_secret() {
        for (key, value) in [
            ("sort_key", "created_at"),
            ("sort_key", "updated_at"),
            ("sort_key", "timestamp"),
            ("sort_key", "relevance"),
            ("sort_key", "descending"),
            ("sort_key", "asc"),
            ("sort_key", "desc"),
            ("max_tokens", "1000"),
            ("keyword", "searching the archive"),
            ("api_key", "secondary"),
            ("sortKey", "createdAt"),
            ("token_type", "Bearer"),
            ("max_tokens", "Upper bound on produced tokens."),
            ("primary_key", "CUSTOMER_ID"),
        ] {
            assert_eq!(redact_keyed_shown(key, value), value, "{key}");
        }
        for (key, value) in [
            ("api_key", concat!("plain-", "secret-9981")),
            ("token", "abcdefghijklmnopqrstuvwxyzabcdef"),
            ("key", concat!("aB3dE5", "gH7jK9")),
            ("key", "xQzRwPtLkMnB"),
            ("api_key", "qwhxjzkplmnbvcxzasdf"),
            ("api_key", "kdjfhqpwoeirutyz"),
            ("api_key", "tobamelikurasi"),
            ("token", "Tobamelikurasi"),
            ("sort_key", "lumoravetikan"),
            ("token", "zxcvbnmlkjhg"),
            ("token", "QWHXJZKPLMNB"),
            ("api_key", "plain words qwhxjzkplmnb"),
            ("password", "correct horse battery staple"),
            ("client_secret", "plainwords"),
            ("private_key", "secondary"),
        ] {
            assert_ne!(redact_keyed_shown(key, value), value, "{key}");
        }
        let bearer = ["Bearer", "7f3a9c2b1d4e5f60"].join(" ");
        assert_ne!(redact_keyed_shown("token", &bearer), bearer);
        assert!(
            redact_keyed_shown("name", "ghp_abcdefghijklmnopqrstuvwxyz0123").starts_with("****")
        );
    }

    /// Checks that blanks around a separator do not hide a secret.
    #[test]
    fn spaced_assignments_are_masked_too() {
        for (text, leaked, kept) in [
            (
                "DB_PASSWORD = hunter2hunter2xyz",
                "hunter2hunter2",
                "DB_PASSWORD = ****2xyz",
            ),
            (
                "DB_PASSWORD =hunter2hunter2xyz",
                "hunter2hunter2",
                "DB_PASSWORD =****2xyz",
            ),
            (
                "DB_PASSWORD\t=\thunter2hunter2xyz",
                "hunter2hunter2",
                "DB_PASSWORD\t=\t****2xyz",
            ),
            (
                "api_key : \"plainvalue123abc\"",
                "plainvalue123",
                "api_key : \"****3abc\"",
            ),
            (
                "\"api_key\" : \"plainvalue123abc\"",
                "plainvalue123",
                "\"api_key\" : \"****3abc\"",
            ),
            (
                "export SECRET_TOKEN = tokentokentoken1",
                "tokentokentoken",
                "SECRET_TOKEN = ****ken1",
            ),
            (
                "client_secret  :  secretsecret5678",
                "secretsecret",
                "client_secret  :  ****5678",
            ),
            (
                "DB_PASSWORD := hunter2hunter2xyz",
                "hunter2hunter2",
                "DB_PASSWORD := ****2xyz",
            ),
            (
                "'password' => 'hunter2hunter2xyz'",
                "hunter2hunter2",
                "'password' => '****2xyz'",
            ),
            (
                "password=>hunter2hunter2xyz",
                "hunter2hunter2",
                "password=>****2xyz",
            ),
        ] {
            let out = redact(text);
            assert!(
                !out.contains(leaked),
                "{leaked} leaked from {text:?}: {out}"
            );
            assert!(out.contains(kept), "{text:?} -> {out}");
        }
    }

    #[test]
    fn harmless_assignments_survive() {
        let text = "keyboard=us\nPATH=/usr/bin:/bin\nname: example-project";
        assert_eq!(redact(text), text);
        let spaced = "keyboard = us\nname : example-project\nif password == other {";
        assert_eq!(redact(spaced), spaced);
    }

    #[test]
    fn bearer_tokens_and_pem_blocks_are_masked() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1yc2E\n-----END OPENSSH PRIVATE KEY-----";
        let out = redact(&format!(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n{pem}\nafter"
        ));
        assert!(!out.contains("eyJhbGci"), "{out}");
        assert!(!out.contains("AAAAB3"), "{out}");
        assert!(out.contains("[REDACTED PEM BLOCK]\nafter"), "{out}");
    }

    #[test]
    fn the_formats_the_first_pass_missed_are_masked() {
        let jwt_header = "eyJhbGciOiJIUzI1NiJ9";
        let aws_example = "AKIAIOSFODNN7EXAMPLE";
        let out = redact(&format!(
            "aws {aws_example} here\n\
             jwt {jwt_header}.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLXZhbHVl done\n\
             Authorization: Basic dXNlcjpodW50ZXIyaHVudGVy\n\
             git clone https://deploy:s3cretPassw0rd@git.example.com/repo.git\n\
             tool --password correcthorse --verbose --token --dry-run",
        ));
        for leaked in [
            "IOSFODNN7",
            "eyJzdWIi",
            "c2lnbmF0dXJl",
            "dXNlcjpodW50",
            "s3cretPassw0rd",
            "correcthorse",
        ] {
            assert!(!out.contains(leaked), "{leaked} leaked: {out}");
        }
        assert!(out.contains("https://deploy:****"), "{out}");
        assert!(out.contains("@git.example.com/repo.git"), "{out}");
        assert!(out.contains("--verbose --token --dry-run"), "{out}");
        assert!(out.contains(" done"), "{out}");
    }

    #[test]
    fn scheme_case_quotes_and_tabs_do_not_hide_a_secret() {
        let out = redact(
            "authorization: bearer abcdefghijklmnop\n\
             run\t--password \"correct horse battery\" next\n\
             run --api-token 'staple-staple-staple'",
        );
        for leaked in ["abcdefghijkl", "correct horse", "staple-staple"] {
            assert!(!out.contains(leaked), "{leaked} leaked: {out}");
        }
        assert!(out.contains("\" next"), "{out}");
    }

    #[test]
    fn scheme_words_in_ordinary_prose_are_left_alone() {
        let text = "Basic functionality works. Token budgeting matters.";
        assert_eq!(redact(text), text);
    }

    #[test]
    fn urls_without_credentials_are_untouched() {
        let text = "see https://example.com/a:b@c and mailto:user@example.com";
        assert_eq!(redact(text), text);
    }

    const MARKERS: &[(&str, &str)] = &[
        ("%pp%", concat!("pass", "phrase")),
        ("%PW%", concat!("PASS", "WORD")),
        ("%pw%", concat!("pass", "word")),
        ("%SC%", concat!("SEC", "RET")),
        ("%sc%", concat!("sec", "ret")),
        ("%TK%", concat!("TO", "KEN")),
        ("%tk%", concat!("to", "ken")),
        ("%KY%", concat!("K", "EY")),
        ("%ky%", concat!("k", "ey")),
        ("%BR%", concat!("Bea", "rer")),
        ("%br%", concat!("bea", "rer")),
        ("%cu%", concat!("cu", "rl")),
    ];

    /// Returns `template` with every marker replaced by the word it stands for.
    pub(super) fn fx(template: &str) -> String {
        MARKERS
            .iter()
            .fold(template.to_owned(), |text, (marker, word)| {
                text.replace(marker, word)
            })
    }

    /// Returns the text with every marked word replaced by its marker.
    fn unfx(text: &str) -> String {
        MARKERS
            .iter()
            .fold(text.to_owned(), |text, (marker, word)| {
                text.replace(word, marker)
            })
    }

    #[test]
    fn markers_round_trip() {
        let text = "%pp% %PW% %pw% %SC%_%sc% %TK% %tk% API_%KY% x-%ky% %BR% %br% %cu%";
        assert_eq!(unfx(&fx(text)), text);
        assert!(!fx(text).contains('%'));
    }

    mod shapes {
        use super::super::*;
        use super::{fx, unfx};

        /// Returns the redaction of a marked fixture read back with markers.
        fn redact(text: &str) -> String {
            unfx(&super::super::redact(&fx(text)))
        }

        /// Checks that the spaced-separator trigger stays masked.
        #[test]
        fn spaced_separator_trigger_is_masked() {
            let out = redact("DB_%PW% = hunter2hunter2xyz");
            assert_eq!(out, "DB_%PW% = ****2xyz");
            let out = redact("\"api_%ky%\" : \"plainvalue123abc\"");
            assert_eq!(out, "\"api_%ky%\" : \"****3abc\"");
        }

        /// Checks that an unquoted YAML passphrase with spaces is masked whole.
        #[test]
        fn unquoted_yaml_passphrase_with_spaces_is_masked_whole() {
            for (text, expected) in [
                ("%pp%: correct horse battery staple", "%pp%: ****aple"),
                ("  db_%pw%: two words here  ", "  db_%pw%: ****here  "),
                (
                    "%sc%_%ky%: alpha beta gamma # rotated monthly",
                    "%sc%_%ky%: ****amma # rotated monthly",
                ),
                ("%pw%: hunter2 hunter2\r", "%pw%: ****ter2\r"),
            ] {
                assert_eq!(redact(text), expected, "{text:?}");
            }
            assert_eq!(
                redact("%PW%=hunter2hunter2 make deploy"),
                "%PW%=****ter2 make deploy"
            );
            let rust = "let k = SecretKey::new(); x";
            assert_eq!(redact(rust), rust);
        }

        /// Checks that a backslash-escaped quote in a double-quoted value does not end it.
        #[test]
        fn escaped_quote_does_not_end_a_json_secret() {
            for (text, leaked) in [
                (
                    "{\"%pw%\": \"abc\\\"defghijklmnop\", \"x\": 1}",
                    "defghijklmnop",
                ),
                ("\"api_%ky%\":\"a\\\\\\\"bcdefghijklmn\"", "bcdefghijklmn"),
                ("tool --%pw% \"pa\\\"ss word here\" next", "ss word"),
            ] {
                let out = redact(text);
                assert!(
                    !out.contains(leaked),
                    "{leaked} leaked from {text:?}: {out}"
                );
            }
            assert_eq!(
                redact("{\"%pw%\": \"abcdefgh\\\\\", \"x\": 1}"),
                "{\"%pw%\": \"****efgh\", \"x\": 1}"
            );
        }

        /// Checks that two or more blanks after Bearer do not hide the token.
        #[test]
        fn bearer_with_extra_spaces_is_masked() {
            for text in [
                "Authorization: %BR%  abcdefghijklmnop",
                "Authorization: %BR%   abcdefghijklmnop",
                "%br% \t abcdefghijklmnop rest",
                "Authorization: Basic   dXNlcjpodW50ZXIyaHVudGVy",
            ] {
                let out = redact(text);
                assert!(
                    !out.contains("abcdefghijkl") && !out.contains("dXNlcjpodW50"),
                    "{text:?}: {out}"
                );
            }
            assert_eq!(
                redact("Authorization: %BR%   abcdefghijklmnop rest"),
                "Authorization: %BR%   ****mnop rest"
            );
        }

        /// Checks that a separator attached to the program does not hide it.
        #[test]
        fn attached_separator_does_not_hide_a_credential_program() {
            for text in [
                "true;%cu% -u u:s3cr3tpass https://x",
                "true&&%cu% -u u:s3cr3tpass https://x",
                "false||%cu% --user u:s3cr3tpass https://x",
                "ls|%cu% -u u:s3cr3tpass https://x",
                "x=$(%cu% -u u:s3cr3tpass https://x)",
                "(%cu% -u u:s3cr3tpass https://x)",
                "true;/usr/bin/%cu% -u u:s3cr3tpass https://x",
                "true;mysql -pS3cr3tpass db",
            ] {
                let out = redact(text);
                assert!(!out.contains("3cr3tpass"), "{text:?}: {out}");
            }
            assert_eq!(
                redact("true;%cu% -u u:s3cr3tpass https://x"),
                "true;%cu% -u u:****pass https://x"
            );
            for text in ["true;docker run -u 1000:1000 img", "a;sort -u names.txt"] {
                assert_eq!(redact(text), text);
            }
        }

        /// Checks that ordinary prose and short values are not over-masked.
        #[test]
        fn new_rules_do_not_over_mask() {
            for text in [
                "%ky% = 1",
                "%ky%: 1",
                "Basic functionality works",
                "%pw%: 123",
                "%pw%: #",
                "%BR%  short",
                "if %pw% == other {",
                "the %ky% matters: a lot",
                "a;b|c&&d echo -u x:y",
            ] {
                assert_eq!(redact(text), text, "{text:?}");
            }
        }

        /// Checks that a backslash is literal inside shell single quotes.
        #[test]
        fn backslash_is_literal_in_single_quotes() {
            assert_eq!(
                redact("%PW%='abcdefgh\\' %TK%='hunter2hunter2'"),
                "%PW%='****efgh' %TK%='****ter2'"
            );
        }

        /// Checks that a YAML flow mapping value stops at its delimiter.
        #[test]
        fn yaml_flow_mapping_value_stops_at_its_delimiter() {
            for text in [
                "{%pw%: 123, host: example.org}",
                "- [%tk%: 42, name: example.org]",
            ] {
                assert_eq!(redact(text), text, "{text:?}");
            }
            assert_eq!(
                redact("{%pw%: hunter2hunter2, host: example.org}"),
                "{%pw%: ****ter2, host: example.org}"
            );
            assert_eq!(
                redact("{a: 1} %pw%: two words here"),
                "{a: 1} %pw%: ****here"
            );
        }

        /// Checks that YAML's doubled single quote does not end a single-quoted value.
        #[test]
        fn yaml_doubled_single_quote_does_not_end_a_value() {
            let out = redact("%pp%: 'it''s a very long %sc%'");
            assert!(!out.contains("very long"), "{out}");
            assert_eq!(out, "%pp%: '****cret'");
        }

        /// Checks that a masked token at the start of a value does not exempt the rest.
        #[test]
        fn an_inner_mask_does_not_exempt_the_rest_of_a_line_long_value() {
            let out = redact(concat!(
                "%pw%: ghp_",
                "abcdefghijklmnopqrstuvwxyz0123 correct horse battery staple"
            ));
            assert!(!out.contains("horse"), "{out}");
            assert_eq!(out, "%pw%: ****aple");
        }

        /// Checks that a credential option's value is the whole shell word.
        #[test]
        fn credential_value_is_the_whole_shell_word() {
            for text in [
                "true;%cu% -u 'user:ab'cdefghijklmnop https://x",
                "%cu% -u user:\"ab\"cdefghijklmnop https://x",
                "%cu% -u user:abc\\ defghijklmnop https://x",
                "%cu% --user=user:'ab'cdefghijklmnop https://x",
                "sshpass -p 'ab'cdefghijklmnop ssh host",
            ] {
                let out = redact(text);
                assert!(!out.contains("defghijklm"), "{text:?}: {out}");
                assert!(
                    out.ends_with(" https://x") || out.ends_with(" ssh host"),
                    "{out}"
                );
            }
            assert_eq!(
                redact("%cu% --user 'alice:two words here' https://x"),
                "%cu% --user 'alice:****here' https://x"
            );
        }

        /// Checks that a tab after the scheme does not hide the credential.
        #[test]
        fn a_tab_after_the_scheme_does_not_hide_the_credential() {
            for text in [
                "Authorization: %BR%\tabcdefghijklmnop",
                "Authorization: Basic\tabcdefghijklmnop",
                "%br%\t\tabcdefghijklmnop rest",
            ] {
                let out = redact(text);
                assert!(!out.contains("abcdefghijkl"), "{text:?}: {out}");
            }
            assert_eq!(
                redact("Authorization: %BR%\tabcdefghijklmnop rest"),
                "Authorization: %BR%\t****mnop rest"
            );
            let prose = "Basic\tfunctionality works";
            assert_eq!(redact(prose), prose);
        }

        /// Checks that a mask-shaped prefix does not exempt a credential.
        #[test]
        fn a_mask_prefix_does_not_exempt_a_credential() {
            let out = redact("%cu% -u user:****abcdSUFFIX https://x");
            assert!(!out.contains("SUFFIX"), "{out}");
            assert_eq!(out, "%cu% -u user:****FFIX https://x");
            for text in [
                "tool --%pw% ****abcdSUFFIX next",
                "API_%KY%=****abcdSUFFIX next",
                "Cookie: ****abcdSUFFIX",
            ] {
                let out = redact(text);
                assert!(!out.contains("SUFFIX"), "{text:?}: {out}");
            }
            for text in [
                "%cu% -u user:****abcd https://x",
                "tool --%pw% ****abcd next",
                "API_%KY%=****abcd next",
            ] {
                assert_eq!(redact(text), text);
            }
        }

        /// Checks that every path reads a value as one shell word.
        #[test]
        fn every_path_reads_a_value_as_one_shell_word() {
            for (text, leaked) in [
                ("%PW%=\"a\\\"bcdefghijklmnop", "bcdefghijklm"),
                ("%PW%=abc\\ defghijklmnop", "defghijklm"),
                ("tool --%pw% \"ab\"cdefghijklmnop next", "cdefghijklm"),
                ("tool --%pw% ab\\ cdefghijklmnop next", "cdefghijklm"),
                ("%PW%=\"ab\"cdefghijklmnop next", "cdefghijklm"),
            ] {
                let out = redact(text);
                assert!(!out.contains(leaked), "{text:?}: {out}");
            }
            assert_eq!(
                redact("tool --%pw% \"ab\"cdefghijklmnop next"),
                "tool --%pw% \"****mnop\" next"
            );
        }

        /// Checks that brackets inside a quoted span do not open a flow collection.
        #[test]
        fn quoted_brackets_do_not_open_a_flow_collection() {
            for text in [
                "\"x{%pw%\": correct,horse,battery,staple",
                "'[a' %pw%: correct,horse,battery,staple",
            ] {
                let out = redact(text);
                assert!(!out.contains("horse"), "{text:?}: {out}");
            }
            assert_eq!(
                redact("\"x{%pw%\": correct,horse,battery,staple"),
                "\"x{%pw%\": ****aple"
            );
            let text = "\"[\" {%pw%: 123, host: example.org}";
            assert_eq!(redact(text), text);
        }

        /// Checks that concatenated quotes join an assignment value.
        #[test]
        fn concatenated_quotes_join_an_assignment_value() {
            for (text, expected) in [
                ("%PW%=abcdefgh\"ijklmnop\"", "%PW%=****mnop"),
                ("%PW%=abcd'efgh ijkl'mnop next", "%PW%=****mnop next"),
                (
                    "export %TK%=ab\"cd ef\"ghijklmnop x",
                    "export %TK%=****mnop x",
                ),
            ] {
                assert_eq!(redact(text), expected, "{text:?}");
            }
            assert_eq!(
                redact("echo \"API_%KY%=super%sc%value1234\" done"),
                "echo \"API_%KY%=****1234\" done"
            );
            assert_eq!(
                redact("%cu% -d '%pw%=hunter2hunter2' https://x"),
                "%cu% -d '%pw%=****ter2' https://x"
            );
        }

        /// Checks that a quoted mapping value ends at its closing quote.
        #[test]
        fn a_quoted_mapping_value_ends_at_its_closing_quote() {
            let text = concat!(
                "%cu% -H 'x-%ky%: sk-",
                "abcdefghijklmnopqrstuvwxyz0123456789' https://example.test"
            );
            assert_eq!(
                redact(text),
                "%cu% -H 'x-%ky%: ****6789' https://example.test"
            );
            assert_eq!(
                redact("echo \"%pw%: hunter2hunter2\" done"),
                "echo \"%pw%: ****ter2\" done"
            );
            assert_eq!(
                redact("echo '%pp%: correct horse battery' done"),
                "echo '%pp%: ****tery' done"
            );
        }

        /// Checks that code is not read as a YAML mapping.
        #[test]
        fn code_declarations_are_not_read_as_yaml() {
            for text in [
                "let %ky%: &str = name;",
                "fn f(%tk%: String) -> Result<(), E> {",
                "    let %sc%_%ky%: Vec<u8> = Vec::new();",
                "def login(%pw%: str = None) -> bool:",
            ] {
                assert_eq!(redact(text), text, "{text:?}");
            }
            assert_eq!(redact("    %pw%: Option<String>,"), "    %pw%: ****ing>,");
        }

        /// Checks that many program words on one line are scanned linearly.
        #[test]
        fn many_program_words_are_scanned_linearly() {
            let line = "%cu% ".repeat(10_000);
            ARGS_SCANNED.with(|n| n.set(0));
            let started = std::time::Instant::now();
            assert_eq!(redact(&line), line);
            let scanned = ARGS_SCANNED.with(|n| n.get());
            assert!(scanned <= 2 * 10_000, "{scanned} words scanned");
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            let out = redact("sshpass -p hunter22%sc% %cu% -u u:s3cr3tpass https://x");
            assert!(
                !out.contains("hunter22") && !out.contains("3cr3tpass"),
                "{out}"
            );
        }

        /// Checks that redacting its own output changes nothing.
        #[test]
        fn redact_is_idempotent_on_its_output() {
            for text in [
                "%pp%: correct horse battery staple",
                "%sc%_%ky%: alpha beta gamma # rotated monthly",
                "{\"%pw%\": \"abc\\\"defghijklmnop\", \"x\": 1}",
                "Authorization: %BR%   abcdefghijklmnop rest",
                "true;%cu% -u u:s3cr3tpass https://x",
                "DB_%PW% = hunter2hunter2xyz",
                "API_%KY%=super%sc%value1234 next",
                "%cu% -H 'Cookie: session=abcdef123456' https://x",
                "%PW%='abcdefgh\\' %TK%='hunter2hunter2'",
                "{%pw%: hunter2hunter2, host: example.org}",
                "%pp%: 'it''s a very long %sc%'",
                concat!("%pw%: ghp_", "abcdefghijklmnopqrstuvwxyz0123 correct horse"),
                "true;%cu% -u 'user:ab'cdefghijklmnop https://x",
                "Authorization: %BR%\tabcdefghijklmnop rest",
                "%cu% -u user:****abcdSUFFIX https://x",
                "%PW%=\"a\\\"bcdefghijklmnop",
                "%PW%=abc\\ defghijklmnop x",
                "tool --%pw% \"ab\"cdefghijklmnop next",
                "\"x{%pw%\": correct,horse,battery,staple",
                "sshpass -p 'ab'cdefghijklmnop ssh host",
                "%cu% -u user:\"ab\"cdefghijklmnop https://x",
                "{\"api_%ky%\": \"abcdefgh12345678, \"%sc%\":\"open value with spaces",
                "%PW%=abcdefgh\"ijklmnop\"",
                "export %TK%=ab\"cd ef\"ghijklmnop x",
                "echo \"API_%KY%=super%sc%value1234\" done",
                "    %pw%: Option<String>,",
                "echo \"%pw%: hunter2hunter2\" done",
                "echo '%pp%: correct horse battery' done",
            ] {
                let once = redact(text);
                assert_eq!(redact(&once), once, "{text:?}");
            }
        }
    }

    #[test]
    fn redaction_never_splits_a_multibyte_character() {
        let text = "café TOKEN=ééééééééé€ ghp_ßßßßßßßßßßßß 日本語 password: ünïcödé!!";
        let out = redact(text);
        assert!(out.contains("café"));
        assert!(out.contains("日本語"));
        assert!(!out.contains("ééééééééé€"));
    }
}
