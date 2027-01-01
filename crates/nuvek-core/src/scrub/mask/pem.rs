use super::super::{OpenKeys, KEY_MARKER_RE};
use super::reads_as_words;

pub(super) const PEM_MASK: &str = "[REDACTED PEM BLOCK]";

const DASHES: &str = "-----";
const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const BEGIN_WORD: &str = "BEGIN ";
const END_WORD: &str = "END ";

const MARKER_LIMIT: usize = 1024;
const LEAST_BEGINNING: usize = 16;
const LEAST_LEFT: usize = 4;
const CHECKSUM: usize = 5;
const MIN_WIDTH: usize = 40;
const MAX_WIDTH: usize = 76;
const MAX_BLANKS: usize = 64;
const OVERLONG_LABEL: &str = "\n";

const PUBLIC_LABELS: &[&str] = &[
    "CERTIFICATE-----",
    "CERTIFICATE REQUEST-----",
    "NEW CERTIFICATE REQUEST-----",
    "TRUSTED CERTIFICATE-----",
    "X509 CERTIFICATE-----",
    "X509 CRL-----",
    "PUBLIC KEY-----",
    "RSA PUBLIC KEY-----",
    "EC PARAMETERS-----",
    "DH PARAMETERS-----",
    "PGP PUBLIC KEY BLOCK-----",
    "PGP SIGNATURE-----",
];

/// Where the text read so far stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Outside,
    Block,
    Closing,
    Closed,
}

/// How a text that starts with a dash compares with a BEGIN or END line.
#[derive(Debug, PartialEq, Eq)]
enum Fit {
    Partial,
    Broken,
    Begins(String),
    Ends(String),
}

/// Compares `text`, whose every shorter start was partial, with the lines around a private key.
fn fit(text: &str) -> Fit {
    let Some(rest) = text.strip_prefix(DASHES) else {
        return if DASHES.starts_with(text) {
            Fit::Partial
        } else {
            Fit::Broken
        };
    };
    if BEGIN_WORD.starts_with(rest) || END_WORD.starts_with(rest) {
        return Fit::Partial;
    }
    let words = rest.strip_prefix(BEGIN_WORD);
    let Some(words) = words.or_else(|| rest.strip_prefix(END_WORD)) else {
        return Fit::Broken;
    };
    let label_char = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit();
    let name = words.trim_end_matches('-');
    let partial = |good: bool| if good { Fit::Partial } else { Fit::Broken };
    match words.len() - name.len() {
        0 if name.ends_with(label_char) => {
            let before = &name[..name.len() - 1];
            partial(!before.ends_with("--"))
        }
        0 => partial(
            name.strip_suffix(' ')
                .is_some_and(|n| n.ends_with(label_char)),
        ),
        1 => partial(name.ends_with(label_char)),
        dashes => {
            let named = name.strip_suffix(" BLOCK").unwrap_or(name);
            let named = named.strip_suffix("PRIVATE KEY");
            if !named.is_some_and(|before| before.is_empty() || before.ends_with(' ')) {
                return Fit::Broken;
            }
            if dashes < DASHES.len() {
                return Fit::Partial;
            }
            let found = KEY_MARKER_RE.captures(text);
            let Some(label) = found.as_ref().and_then(|found| found.get(2)) else {
                return Fit::Broken;
            };
            let label = label.as_str().to_owned();
            if text.starts_with(BEGIN) {
                Fit::Begins(label)
            } else {
                Fit::Ends(label)
            }
        }
    }
}

/// Returns whether the text after `-----BEGIN ` starts a label that holds nothing secret, and whether it is one.
fn public_label(after: &str) -> (bool, bool) {
    let partial = PUBLIC_LABELS.iter().any(|label| label.starts_with(after));
    (partial, PUBLIC_LABELS.contains(&after))
}

/// Returns whether `c` can be part of a line of base64.
fn is_body(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')
}

/// What a line of base64 is made of.
#[derive(Debug, Clone, Copy, Default)]
struct Line {
    len: usize,
    upper: bool,
    lower: bool,
    beyond_hex: bool,
    padded: bool,
    trailer: bool,
    begins: bool,
}

impl Line {
    /// Adds a character of base64.
    fn add(&mut self, c: char) {
        self.len += 1;
        self.upper |= c.is_ascii_uppercase();
        self.lower |= c.is_ascii_lowercase();
        self.beyond_hex |= !c.is_ascii_hexdigit();
        self.padded |= c == '=';
        self.trailer = self.len <= CHECKSUM && (self.trailer || (self.len == 1 && c == '='));
    }

    /// Returns whether the line can be a part of a key's first line.
    fn can_begin(&self) -> bool {
        self.len >= LEAST_BEGINNING && self.upper && self.lower && self.beyond_hex
    }

    /// Returns whether a whole line, which reads `text`, can be all that is left of a key's body.
    fn can_be_left(&self, text: &str) -> bool {
        let no_hash = self.beyond_hex || (self.upper && self.lower);
        let short = (LEAST_LEFT..MIN_WIDTH).contains(&self.len) && no_hash;
        let capital_inside = self.lower && text.chars().skip(1).any(|c| c.is_ascii_uppercase());
        self.trailer || (short && (capital_inside || !reads_as_words(text)))
    }

    /// Returns whether the line has a width that keys are written in.
    fn is_full(&self) -> bool {
        self.can_begin() && !self.padded && (MIN_WIDTH..=MAX_WIDTH).contains(&self.len)
    }
}

/// Which lines of a key's body the lines held back can be.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Run {
    #[default]
    Nothing,
    First,
    Full,
    Last,
}

impl Run {
    /// Returns what the lines can be with one more, or nothing if they are no body.
    fn with(self, before: Line, line: Line) -> Option<Self> {
        let shorter = line.len < before.len;
        match self {
            Self::Nothing => line.begins.then_some(Self::First),
            Self::First if line.is_full() => Some(Self::Full),
            Self::First => (line.len <= MAX_WIDTH).then_some(Self::Last),
            Self::Full if shorter => Some(Self::Last),
            Self::Full if line.len > before.len || !line.beyond_hex => None,
            Self::Full if line.padded => Some(Self::Last),
            Self::Full => Some(Self::Full),
            Self::Last => line.trailer.then_some(Self::Last),
        }
    }
}

/// The base64 lines held back in case the END line of a private key follows them.
#[derive(Default)]
struct Body {
    run: Run,
    earlier: Line,
    earlier_at: usize,
    before: Line,
    before_at: usize,
    line: Line,
    line_at: usize,
    blanks: usize,
    escape: bool,
    inline: bool,
    dropped: bool,
}

impl Body {
    /// Returns whether a line of base64 has just ended.
    fn at_line_start(&self) -> bool {
        self.run != Run::Nothing && self.line.len == 0 && !self.escape
    }
}

/// Base64 lines dropped for want of room.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Dropped {
    pub(super) bytes: usize,
    pub(super) again: bool,
    pub(super) whole_lines: bool,
}

/// Masks the PEM blocks in a whole text.
pub(super) fn without_keys(text: &str) -> String {
    let mut pem = Pem::default();
    let mut out = pem.pass(text);
    out.push_str(&pem.finish());
    out
}

/// Masks PEM blocks in text that arrives one character at a time.
#[derive(Default)]
pub(super) struct Pem {
    state: State,
    held: String,
    marker: Option<usize>,
    body: Body,
    open: OpenKeys,
    dashes: usize,
}

impl Pem {
    /// Reads `text` and returns what is outside every block, with a mask for each block.
    pub(super) fn pass(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            self.step(c, &mut out);
        }
        if self.held.is_empty() {
            self.held = String::new();
        }
        out
    }

    /// Ends the text and returns what was held back and is outside every block.
    pub(super) fn finish(&mut self) -> String {
        let mut out = String::new();
        if self.state == State::Closed {
            self.leave(&mut out);
        }
        if self.state == State::Outside {
            out.push_str(&self.held);
        }
        *self = Self::default();
        out
    }

    /// Returns the bytes kept in memory.
    pub(super) fn retained(&self) -> usize {
        self.held.capacity() + self.open.size()
    }

    /// Returns the bytes that would be kept without empty room.
    pub(super) fn retained_least(&self) -> usize {
        self.held.len() + self.open.size()
    }

    /// Returns the length of the text held back.
    pub(super) fn held(&self) -> usize {
        self.held.len()
    }

    /// Returns whether nothing that was read affects what follows.
    pub(super) fn is_idle(&self) -> bool {
        self.state == State::Outside
            && self.held.is_empty()
            && self.body.run == Run::Nothing
            && self.body.line.len == 0
    }

    /// Returns whether a private key has begun and not ended.
    pub(super) fn in_private_key(&self) -> bool {
        !self.open.is_empty()
    }

    /// Drops the base64 lines held back, but not a marker after them.
    pub(super) fn drop_body(&mut self) -> Dropped {
        let end = self.marker.unwrap_or(self.held.len());
        if self.state != State::Outside || end == 0 {
            return Dropped::default();
        }
        let dropped = Dropped {
            bytes: end,
            again: self.body.dropped,
            whole_lines: self.held[..end].ends_with(['\n', '\r']),
        };
        self.held = self.held[end..].to_owned();
        self.marker = self.marker.map(|_| 0);
        self.body.dropped = true;
        self.body.earlier_at = 0;
        self.body.before_at = 0;
        self.body.line_at = 0;
        dropped
    }

    /// Gives back memory, keeping room for `spare` more bytes.
    pub(super) fn shrink(&mut self, spare: usize) {
        self.held.shrink_to(self.held.len() + spare);
    }

    /// Reads one character.
    fn step(&mut self, c: char, out: &mut String) {
        match self.state {
            State::Outside => self.outside(c, out),
            State::Block => self.block(c),
            State::Closing => {
                self.dashes = if c == '-' { self.dashes + 1 } else { 0 };
                if self.dashes == DASHES.len() {
                    self.state = State::Closed;
                }
            }
            State::Closed if c == '-' && self.held.is_empty() => out.push(c),
            State::Closed => {
                self.held.push(c);
                if self.held == BEGIN_WORD {
                    self.enter(out);
                } else if !BEGIN_WORD.starts_with(&self.held) {
                    self.leave(out);
                }
            }
        }
    }

    /// Starts a block.
    fn enter(&mut self, out: &mut String) {
        out.push_str(PEM_MASK);
        self.held.clear();
        self.held.push_str(BEGIN);
        self.marker = None;
        self.body = Body::default();
        self.state = State::Block;
    }

    /// Reads what followed a closed block as text outside it.
    fn leave(&mut self, out: &mut String) {
        self.state = State::Outside;
        for c in std::mem::take(&mut self.held).chars() {
            self.outside(c, out);
        }
    }

    /// Releases everything held.
    fn release(&mut self, out: &mut String) {
        out.push_str(&self.held);
        self.held.clear();
        self.body = Body::default();
        self.marker = None;
    }

    /// Reads one character outside a block.
    fn outside(&mut self, c: char, out: &mut String) {
        if let Some(start) = self.marker {
            self.held.push(c);
            let marker = &self.held[start..];
            if let Some(after) = marker.strip_prefix(BEGIN) {
                let (partial, whole) = public_label(after);
                if whole {
                    self.release(out);
                } else if !partial {
                    let after = after.to_owned();
                    out.push_str(&self.held[..start]);
                    self.enter(out);
                    after.chars().for_each(|c| self.block(c));
                }
                return;
            }
            match fit(marker) {
                Fit::Partial if marker.len() <= MARKER_LIMIT => {}
                Fit::Ends(_) => {
                    out.push_str(PEM_MASK);
                    self.held.clear();
                    self.release(out);
                }
                _ => self.restart(out),
            }
            return;
        }
        if c == '-' {
            self.marker = Some(self.held.len());
            self.held.push(c);
            return;
        }
        let ends_line = match c {
            '\n' | '\r' => true,
            'n' | 'r' => self.body.escape,
            _ => false,
        };
        let held = self.body.line.len > 0 || self.body.run != Run::Nothing;
        if ends_line {
            self.held.push(c);
            self.body.escape = false;
            self.end_line(out);
        } else if is_body(c) && !self.body.escape {
            self.begin_line(c);
        } else if c == '\\' && held && !self.body.escape {
            self.held.push(c);
            self.body.escape = true;
        } else if matches!(c, ' ' | '\t') && self.body.at_line_start() {
            self.held.push(c);
            self.blank(out);
        } else {
            let indent = matches!(c, ' ' | '\t') && !self.body.inline && self.body.line.len == 0;
            self.release(out);
            self.body.inline = !indent;
            if is_body(c) {
                self.begin_line(c);
            } else {
                out.push(c);
            }
        }
    }

    /// Holds a character of base64, which may be the first of its line.
    fn begin_line(&mut self, c: char) {
        if self.body.line.len == 0 {
            self.body.line_at = self.held.len();
            self.body.blanks = 0;
        }
        self.held.push(c);
        self.body.line.add(c);
    }

    /// Counts a blank between two lines held back, and releases them if there are too many.
    fn blank(&mut self, out: &mut String) {
        self.body.blanks += 1;
        if self.body.run == Run::Nothing || self.body.blanks > MAX_BLANKS {
            self.release(out);
        }
    }

    /// Ends a line, and releases the lines that it shows to be no part of a key's body.
    fn end_line(&mut self, out: &mut String) {
        let mut line = std::mem::take(&mut self.body.line);
        if line.len == 0 {
            return self.blank(out);
        }
        let start = self.body.line_at;
        let text = self.held.get(start..start + line.len).unwrap_or_default();
        let inline = std::mem::take(&mut self.body.inline);
        line.begins = line.can_begin() || (!inline && line.can_be_left(text));
        loop {
            let body = &mut self.body;
            if let Some(run) = body.run.with(body.before, line) {
                body.run = run;
                (body.earlier, body.earlier_at) = (body.before, body.before_at);
                (body.before, body.before_at) = (line, body.line_at);
                return;
            }
            let full = body.before.is_full() && line.len <= body.before.len;
            let (run, at) = match body.run {
                Run::Nothing => return self.release(out),
                Run::Last if full && body.earlier.can_begin() => (Run::Full, body.earlier_at),
                Run::Full | Run::Last if body.before.begins => (Run::First, body.before_at),
                _ => (Run::Nothing, body.line_at),
            };
            body.run = run;
            body.dropped = false;
            body.earlier_at = 0;
            body.before_at = body.before_at.saturating_sub(at);
            body.line_at -= at;
            out.extend(self.held.drain(..at));
        }
    }

    /// Releases a marker that came to nothing, keeping what may start another or a base64 line.
    fn restart(&mut self, out: &mut String) {
        let dashes = self.held.len() - self.held.trim_end_matches('-').len();
        let keep = if dashes > 0 {
            dashes.min(DASHES.len())
        } else {
            self.held.len() - self.held.trim_end_matches(is_body).len()
        };
        let tail = self.held.split_off(self.held.len() - keep);
        self.release(out);
        self.body.inline = true;
        self.held = tail;
        if dashes > 0 {
            self.marker = Some(0);
        } else {
            self.held.chars().for_each(|c| self.body.line.add(c));
        }
    }

    /// Reads one character inside a block.
    fn block(&mut self, c: char) {
        if self.held.is_empty() && c != '-' {
            return;
        }
        self.held.push(c);
        match fit(&self.held) {
            Fit::Partial if self.held.len() <= MARKER_LIMIT => {}
            Fit::Begins(label) => {
                self.open.begin(&label);
                self.held.clear();
            }
            Fit::Ends(label) => {
                self.held.clear();
                if self.open.is_empty() || self.open.end(&label) {
                    self.state = State::Outside;
                }
            }
            broken => {
                if broken == Fit::Partial && self.held.starts_with(BEGIN) {
                    self.open.begin(OVERLONG_LABEL);
                }
                let dashes = self.held.len() - self.held.trim_end_matches('-').len();
                if self.open.is_empty() && self.held.starts_with(END) {
                    self.state = State::Closing;
                    self.dashes = dashes;
                    self.held.clear();
                } else {
                    self.held.clear();
                    self.held.push_str(&DASHES[..dashes.min(DASHES.len())]);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::redact as scrub;
    use super::super::redact;
    use super::*;

    /// Returns the BEGIN or END line of a key.
    fn edge(word: &str, label: &str) -> String {
        format!("{DASHES}{word} {label}{DASHES}")
    }

    /// Returns a made-up line of base64 that no other number gives.
    fn line(n: usize) -> String {
        wide(n, 64)
    }

    /// Returns a made-up line of base64 of some width.
    fn wide(n: usize, width: usize) -> String {
        let line = format!("{n:04}{}", "MIIEow+/".repeat(width / 8 + 1));
        line[..width].to_owned()
    }

    #[test]
    fn a_block_lasts_until_every_private_key_in_it_has_ended() {
        let (rsa, ec) = ("RSA PRIVATE KEY", "EC PRIVATE KEY");
        for (begin, inner, end) in [
            (rsa, edge("END", ec), rsa),
            (rsa, edge("END", "CERTIFICATE"), rsa),
            (
                rsa,
                format!("{}\n{}", edge("BEGIN", ec), edge("END", rsa)),
                ec,
            ),
            ("KEY", edge("BEGIN", rsa), rsa),
        ] {
            let (begin, end) = (edge("BEGIN", begin), edge("END", end));
            let text = format!("a\n{begin}\n{}\n{inner}\n{}\n{end}\nb", line(1), line(2));
            assert_eq!(redact(&text), format!("a\n{PEM_MASK}\nb"), "{text}");
        }
    }

    #[test]
    fn a_key_that_begins_where_a_block_closes_is_masked() {
        let (begin, end) = (edge("BEGIN", "PRIVATE KEY"), edge("END", "PRIVATE KEY"));
        for dashes in ["", "-"] {
            let text = format!("{END}x {dashes}{begin}\n{}\n{end} tail", line(1));
            let text = format!("{BEGIN}x\n{text}");
            assert_eq!(redact(&text), format!("{PEM_MASK}{dashes}{PEM_MASK} tail"));
        }
        let text = format!("{BEGIN}x {END}x {DASHES}BEG");
        assert_eq!(redact(&text), format!("{PEM_MASK}BEG"));
    }

    #[test]
    fn the_end_of_a_key_whose_beginning_is_missing_is_masked() {
        let end = edge("END", "RSA PRIVATE KEY");
        for newline in ["\n", "\r\n", "\\n", "\n    "] {
            let text = format!(
                "cut: {}{newline}{}{newline}ab=={newline}{end}",
                line(1),
                line(2)
            );
            assert_eq!(redact(&text), format!("cut: {PEM_MASK}"), "{newline:?}");
        }
        assert_eq!(
            redact(&format!("x \"ab=={end}\" y")),
            format!("x \"{PEM_MASK}\" y")
        );
        let public = edge("END", "PUBLIC KEY");
        let text = format!(
            "{}\n{}\n{public}\nthen {}\nwords",
            line(1),
            line(2),
            line(3)
        );
        assert_eq!(redact(&text), text);
    }

    #[test]
    fn a_key_without_its_beginning_is_masked_however_long() {
        for (width, count) in [(64, 300), (64, 5000), (70, 300), (76, 5000), (20_000, 1)] {
            let body: String = (0..count).map(|n| wide(n, width) + "\n").collect();
            assert_eq!(redact(&body), body);
            for cut in [0, 30, width - 16] {
                for last in ["", "ab==\n", "ab\n"] {
                    let text = format!("{}{last}{}", &body[cut..], edge("END", "PRIVATE KEY"));
                    assert_eq!(redact(&text), PEM_MASK, "{width} {count} {cut}");
                }
            }
        }
    }

    #[test]
    fn a_key_without_its_beginning_is_masked_at_any_usual_width() {
        let end = edge("END", "PRIVATE KEY");
        for width in 40..=MAX_WIDTH {
            let lines: Vec<String> = (0..4).map(|n| wide(n, width)).collect();
            let padded = format!("{}==", wide(4, width - 2));
            for newline in ["\n", "\r\n", "\\n"] {
                for last in [
                    String::new(),
                    format!("ab=={newline}"),
                    padded.clone() + newline,
                ] {
                    let body = lines.join(newline);
                    let text = format!("cut {body}{newline}{last}{end}");
                    assert_eq!(redact(&text), format!("cut {PEM_MASK}"), "{text}");
                    let json = serde_json::json!({ "log": text }).to_string();
                    let expected = serde_json::json!({ "log": format!("cut {PEM_MASK}") });
                    let out = super::super::structured::redact_text(None, &json);
                    assert_eq!(out, expected.to_string());
                }
            }
        }
    }

    #[test]
    fn a_word_glued_to_the_first_line_of_a_key_hides_none_of_it() {
        let end = edge("END", "PRIVATE KEY");
        let body = format!("{}\n{}\n{}\nab==\n{end}", line(2), line(3), line(4));
        for above in ["".to_owned(), format!("{}\n", line(1))] {
            for word in ["key=", "password", "n", "a_long_word_before_it"] {
                let out = redact(&format!("{above}{word}{body}"));
                for n in 2..5 {
                    assert!(!out.contains(&line(n)), "{out}");
                }
            }
        }
    }

    #[test]
    fn lines_that_cannot_be_the_body_of_a_key_stay_before_its_end() {
        let end = edge("END", "PRIVATE KEY");
        let hex = "0123456789abcdef".repeat(4);
        for above in [
            hex.clone(),
            format!("{hex}\n{hex}\n{hex}"),
            hex.to_uppercase(),
            "A-word\nshort".to_owned(),
            format!("{}\n{}", line(1), wide(2, 88)),
            format!("{}\nab==\n{}\n{}", line(1), line(2), wide(3, 40)),
        ] {
            let text = format!("{above}\n\n{}\n{}\n{end}", line(4), line(5));
            let out = redact(&text);
            let first = above.lines().next().unwrap_or_default();
            assert!(out.starts_with(first), "{text}\n{out}");
            assert!(out.ends_with(PEM_MASK), "{out}");
            assert!(!out.contains(&line(4)) && !out.contains(&line(5)), "{out}");
        }
    }

    #[test]
    fn certificates_and_public_keys_stay_visible() {
        for label in [
            "CERTIFICATE",
            "CERTIFICATE REQUEST",
            "PUBLIC KEY",
            "RSA PUBLIC KEY",
            "PGP PUBLIC KEY BLOCK",
        ] {
            let (begin, end) = (edge("BEGIN", label), edge("END", label));
            let text = format!("a\n{begin}\n{}\n{}\nab==\n{end}\nb", line(1), line(2));
            assert_eq!(redact(&text), text);
            let key = format!(
                "{}\n{}\n{}",
                edge("BEGIN", "PRIVATE KEY"),
                line(3),
                edge("END", "PRIVATE KEY")
            );
            assert_eq!(
                redact(&format!("{text}\n{key}")),
                format!("{text}\n{PEM_MASK}")
            );
            assert_eq!(
                redact(&format!("{begin}\n{key}\n{end}")),
                format!("{begin}\n{PEM_MASK}\n{end}")
            );
        }
        for label in ["KEY", "CERTIFICATES", "SECRET PUBLIC KEY", "PGP MESSAGE"] {
            let text = format!("{}\n{}", edge("BEGIN", label), line(1));
            assert_eq!(redact(&text), PEM_MASK);
        }
    }

    #[test]
    fn an_overlong_label_never_shows_what_follows_it() {
        let label = "LONG ".repeat(MARKER_LIMIT);
        let text = format!("{BEGIN}{label}PRIVATE KEY{DASHES}\n{}\n", line(1));
        let end = edge("END", "PRIVATE KEY");
        assert_eq!(redact(&format!("{text}{end}{}", line(2))), PEM_MASK);
    }

    #[test]
    fn every_key_line_that_scrub_removes_is_removed() {
        let edges = [
            "RSA PRIVATE KEY",
            "PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
            "CERTIFICATE",
        ];
        let mut pieces: Vec<String> = [
            "\n", "\n", "\n", "\\n", "\r\n", "-", DASHES, "note: x.", "é",
        ]
        .map(String::from)
        .to_vec();
        for label in edges {
            pieces.extend([edge("BEGIN", label), edge("END", label)]);
        }
        let mut seed = 0x5eed_u64;
        let mut draw = |n: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        };
        let mut removed = 0;
        for _ in 0..20_000 {
            let count = draw(14);
            let text: String = (0..count)
                .map(|n| match draw(3) {
                    0 => format!("{}\n", line(n)),
                    _ => pieces[draw(pieces.len())].clone(),
                })
                .collect();
            let (by_scrub, by_mask) = (scrub(&text), redact(&text));
            for n in (0..count).map(line).filter(|n| text.contains(n)) {
                if !by_scrub.contains(&n) {
                    removed += 1;
                    assert!(!by_mask.contains(&n), "{text:?}\n{by_scrub:?}\n{by_mask:?}");
                }
            }
        }
        assert!(removed > 10_000, "{removed}");
    }
}
