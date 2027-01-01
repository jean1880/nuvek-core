use super::super::{OpenKeys, KEY_MARKER_RE};

pub(super) const PEM_MASK: &str = "[REDACTED PEM BLOCK]";

const DASHES: &str = "-----";
const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const BEGIN_WORD: &str = "BEGIN ";
const END_WORD: &str = "END ";

const MARKER_LIMIT: usize = 1024;
const FULL_LINE: usize = 16;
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

/// The base64 lines held back in case the END line of a private key follows them.
#[derive(Default)]
struct Body {
    line: usize,
    lines: bool,
    escape: bool,
}

impl Body {
    /// Returns whether a line of base64 has just ended.
    fn at_line_start(&self) -> bool {
        self.lines && self.line == 0 && !self.escape
    }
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
            && !self.body.lines
            && self.body.line == 0
    }

    /// Returns whether a private key has begun and not ended.
    pub(super) fn in_private_key(&self) -> bool {
        !self.open.is_empty()
    }

    /// Drops the base64 lines held back, but not a marker after them, and returns their length.
    pub(super) fn drop_body(&mut self) -> usize {
        if self.state != State::Outside {
            return 0;
        }
        let end = self.marker.unwrap_or(self.held.len());
        self.held = self.held[end..].to_owned();
        self.marker = self.marker.map(|_| 0);
        end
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
        let held = self.body.line > 0 || self.body.lines;
        if ends_line {
            let line = std::mem::take(&mut self.body.line);
            self.held.push(c);
            self.body.escape = false;
            self.body.lines |= line >= FULL_LINE;
            if !self.body.lines {
                self.release(out);
            }
        } else if is_body(c) && !self.body.escape {
            self.held.push(c);
            self.body.line += 1;
        } else if c == '\\' && held && !self.body.escape {
            self.held.push(c);
            self.body.escape = true;
        } else if matches!(c, ' ' | '\t') && self.body.at_line_start() {
            self.held.push(c);
        } else {
            self.release(out);
            if is_body(c) {
                self.held.push(c);
                self.body.line = 1;
            } else {
                out.push(c);
            }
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
        self.held = tail;
        if dashes > 0 {
            self.marker = Some(0);
        } else {
            self.body.line = keep;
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
        format!("{n:04}{}", "MIIEow+/".repeat(5))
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
        for (width, count) in [(64, 300), (64, 5000), (20_000, 1), (70_000, 2)] {
            let body = format!("{}\n", "A".repeat(width)).repeat(count);
            let text = format!("{body}{}", edge("END", "PRIVATE KEY"));
            assert_eq!(redact(&text), PEM_MASK, "{width} {count}");
            assert_eq!(redact(&body), body);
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
