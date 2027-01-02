use super::arguments::{programs_in, Arguments};
use super::pem::{Pem, PEM_MASK};
use super::{
    is_masked, is_name_byte, is_sensitive_name, looks_like_option, mask, reads_as_words, Rules,
    COMMAND_HEADERS, MIN_SECRET_CHARS, PROGRAMS,
};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;

const MAX_DEPTH: usize = 128;
const MAX_TEXTS_WITHIN: usize = 16;
const WITHHELD: &str = "[Sensitive JSON text withheld.]";
const LITERALS: &[&str] = &["true", "false", "null"];

/// Says that JSON text is nested too deep to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the JSON text is nested too deep to check for secrets")]
#[non_exhaustive]
pub struct TooDeep;

/// JSON text after masking, and what masking changed besides values.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MaskedJson {
    pub text: String,
    pub keys_changed: bool,
    pub spelling_changed: bool,
    pub strings: Vec<Range<usize>>,
}

/// What a scanner has read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Object,
    Array,
    Close,
    Key,
    Text,
    Bare,
}

/// Why a scanner stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    NotJson,
    TooDeep,
}

/// What may come next in JSON text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Want {
    Value,
    ValueOrEnd,
    Key,
    KeyOrEnd,
    CommaOrEnd,
}

/// Reads JSON values that follow one another, without recursion.
struct Scanner<'a> {
    text: &'a str,
    at: usize,
    span: Range<usize>,
    objects: Vec<bool>,
    want: Want,
}

impl<'a> Scanner<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            at: if text.starts_with('\u{FEFF}') { 3 } else { 0 },
            span: 0..0,
            objects: Vec::new(),
            want: Want::Value,
        }
    }

    /// Skips blanks and returns the byte after them.
    fn peek(&mut self) -> Option<u8> {
        let rest = &self.text.as_bytes()[self.at..];
        let blank = |b: &&u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r');
        self.at += rest.iter().take_while(blank).count();
        self.text.as_bytes().get(self.at).copied()
    }

    /// Returns the next token, or nothing at the end of complete text.
    fn next(&mut self) -> Result<Option<Token>, Stop> {
        loop {
            let Some(byte) = self.peek() else {
                let complete = self.objects.is_empty() && self.want == Want::Value;
                return if complete {
                    Ok(None)
                } else {
                    Err(Stop::NotJson)
                };
            };
            let object = self.objects.last() == Some(&true);
            let start = self.at;
            let token = match (self.want, byte) {
                (Want::CommaOrEnd, b',') => {
                    self.at += 1;
                    self.want = if object { Want::Key } else { Want::Value };
                    continue;
                }
                (Want::CommaOrEnd | Want::KeyOrEnd, b'}') if object => self.close(),
                (Want::CommaOrEnd | Want::ValueOrEnd, b']') if !object => self.close(),
                (Want::Key | Want::KeyOrEnd, b'"') => {
                    self.string()?;
                    self.span = start..self.at;
                    if self.peek() != Some(b':') {
                        return Err(Stop::NotJson);
                    }
                    self.at += 1;
                    self.want = Want::Value;
                    return Ok(Some(Token::Key));
                }
                (Want::Value | Want::ValueOrEnd, b'{') => self.open(true)?,
                (Want::Value | Want::ValueOrEnd, b'[') => self.open(false)?,
                (Want::Value | Want::ValueOrEnd, b'"') => {
                    self.string()?;
                    self.end_value();
                    Token::Text
                }
                (Want::Value | Want::ValueOrEnd, _) => {
                    self.bare()?;
                    self.end_value();
                    Token::Bare
                }
                _ => return Err(Stop::NotJson),
            };
            self.span = start..self.at;
            return Ok(Some(token));
        }
    }

    fn open(&mut self, object: bool) -> Result<Token, Stop> {
        if self.objects.len() == MAX_DEPTH {
            return Err(Stop::TooDeep);
        }
        self.at += 1;
        self.objects.push(object);
        let (want, token) = if object {
            (Want::KeyOrEnd, Token::Object)
        } else {
            (Want::ValueOrEnd, Token::Array)
        };
        self.want = want;
        Ok(token)
    }

    fn close(&mut self) -> Token {
        self.at += 1;
        self.objects.pop();
        self.end_value();
        Token::Close
    }

    fn end_value(&mut self) {
        self.want = if self.objects.is_empty() {
            Want::Value
        } else {
            Want::CommaOrEnd
        };
    }

    /// Reads a string, whose escapes must all be known.
    fn string(&mut self) -> Result<(), Stop> {
        let bytes = self.text.as_bytes();
        self.at += 1;
        loop {
            match bytes.get(self.at) {
                None => return Err(Stop::NotJson),
                Some(b'"') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.at += match bytes.get(self.at + 1) {
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => 2,
                        Some(b'u') if unit(&bytes[self.at..]).is_some() => 6,
                        _ => return Err(Stop::NotJson),
                    };
                }
                Some(_) => self.at += 1,
            }
        }
    }

    /// Reads a number, `true`, `false` or `null`.
    fn bare(&mut self) -> Result<(), Stop> {
        let rest = &self.text[self.at..];
        let len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            .count();
        let word = &rest[..len];
        if !LITERALS.contains(&word) && !is_number(word) {
            return Err(Stop::NotJson);
        }
        self.at += len;
        Ok(())
    }
}

/// Returns whether a word is a JSON number of any size.
pub(super) fn is_number(word: &str) -> bool {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let word = word.strip_prefix('-').unwrap_or(word);
    let (word, exponent) = match word.split_once(['e', 'E']) {
        Some((word, exponent)) => (word, Some(exponent)),
        None => (word, None),
    };
    let (whole, fraction) = match word.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (word, None),
    };
    digits(whole)
        && (whole == "0" || !whole.starts_with('0'))
        && fraction.is_none_or(digits)
        && exponent.is_none_or(|e| digits(e.strip_prefix(['+', '-']).unwrap_or(e)))
}

/// Returns the number in the `\uXXXX` that the bytes start with.
fn unit(bytes: &[u8]) -> Option<u32> {
    let hex = bytes.get(..6)?.strip_prefix(br"\u")?;
    hex.iter().try_fold(0, |number, &b| {
        Some(number * 16 + char::from(b).to_digit(16)?)
    })
}

/// Returns what the inside of a scanned string spells, with U+FFFD for half a surrogate pair.
fn decode(inside: &str) -> Cow<'_, str> {
    if !inside.contains('\\') {
        return Cow::Borrowed(inside);
    }
    let mut out = String::with_capacity(inside.len());
    let mut rest = inside;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(high) = unit(rest.as_bytes()) else {
            out.push(match rest.as_bytes().get(1) {
                Some(b'b') => '\u{8}',
                Some(b'f') => '\u{C}',
                Some(b'n') => '\n',
                Some(b'r') => '\r',
                Some(b't') => '\t',
                Some(&other) => char::from(other),
                None => '\\',
            });
            rest = rest.get(2..).unwrap_or_default();
            continue;
        };
        rest = &rest[6..];
        let low = unit(rest.as_bytes()).filter(|low| (0xDC00..0xE000).contains(low));
        match low {
            Some(low) if (0xD800..0xDC00).contains(&high) => {
                let pair = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00);
                out.push(char::from_u32(pair).unwrap_or('\u{FFFD}'));
                rest = &rest[6..];
            }
            _ => out.push(char::from_u32(high).unwrap_or('\u{FFFD}')),
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Writes a text as a JSON string.
fn encode(text: &str) -> String {
    Value::from(text).to_string()
}

/// What a text is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Plain,
    Containers,
    Mixed,
}

/// Reads a text to its end and returns whether it is JSON with an object or array at its root.
fn shape(text: &str) -> Result<Shape, TooDeep> {
    let mut scanner = Scanner::new(text);
    let (mut containers, mut scalars) = (false, false);
    loop {
        let root = scanner.objects.is_empty();
        match scanner.next() {
            Ok(Some(Token::Object | Token::Array)) => containers |= root,
            Ok(Some(Token::Text | Token::Bare)) => scalars |= root,
            Ok(Some(Token::Key | Token::Close)) => {}
            Ok(None) if containers && scalars => return Ok(Shape::Mixed),
            Ok(None) if containers => return Ok(Shape::Containers),
            Ok(None) | Err(Stop::NotJson) => return Ok(Shape::Plain),
            Err(Stop::TooDeep) => return Err(TooDeep),
        }
    }
}

const COUNTER_NAMES: &[&str] = &[
    "max_tokens",
    "total_tokens",
    "input_tokens",
    "output_tokens",
    "prompt_tokens",
    "completion_tokens",
    "cached_tokens",
    "reasoning_tokens",
    "max_input_tokens",
    "max_output_tokens",
    "max_completion_tokens",
    "cached_input_tokens",
    "reasoning_output_tokens",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
    "token_count",
];

const HARMLESS_KEY_WORDS: &[&str] = &[
    "key",
    "keys",
    "keyword",
    "keywords",
    "keyboard",
    "keyframe",
    "keyframes",
    "hotkey",
    "hotkeys",
    "primary",
    "foreign",
    "unique",
    "composite",
    "sort",
    "order",
    "group",
    "partition",
    "has",
    "is",
    "row",
    "column",
    "index",
    "object",
    "cache",
    "map",
    "parent",
    "type",
    "name",
];

const MAX_IDENTIFIER_CHARS: usize = 32;

/// What a name says about the value under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Plain,
    Weak,
    Counter,
    Secret,
}

impl Kind {
    fn of(name: &str) -> Self {
        let header = |header: &&str| {
            let header = header.strip_suffix(':').unwrap_or(header);
            header.eq_ignore_ascii_case(name.trim())
        };
        if COMMAND_HEADERS.iter().any(header) || header(&"set-cookie") {
            return Self::Secret;
        }
        let words = words_of(name);
        if words.iter().any(|word| word == "pin") {
            return Self::Secret;
        }
        if !is_sensitive_name(name) {
            return Self::Plain;
        }
        let harmless = |word: &String| HARMLESS_KEY_WORDS.contains(&word.as_str());
        if COUNTER_NAMES.contains(&words.join("_").as_str()) {
            Self::Counter
        } else if words.iter().all(harmless) {
            Self::Weak
        } else {
            Self::Secret
        }
    }
}

/// Returns whether a name is that of a number of tokens.
pub(super) fn is_counter(name: &str) -> bool {
    Kind::of(name) == Kind::Counter
}

/// Returns the words of a name in lower case, split at marks and at capitals.
fn words_of(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut chars = name.chars().peekable();
    let mut before = None;
    while let Some(c) = chars.next() {
        let hump = c.is_uppercase()
            && (before.is_some_and(|b: char| !b.is_uppercase())
                || chars.peek().is_some_and(|next| next.is_lowercase()));
        before = Some(c);
        if hump || !c.is_alphanumeric() {
            words.push(String::new());
        }
        if let Some(word) = words.last_mut().filter(|_| c.is_alphanumeric()) {
            word.extend(c.to_lowercase());
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// The name that a value stands under, and what it says about the value.
#[derive(Clone)]
pub(super) struct Name {
    text: Rc<str>,
    kind: Kind,
}

impl Name {
    /// Returns whether everything under the name is a secret.
    pub(super) fn is_secret(&self) -> bool {
        self.kind == Kind::Secret
    }

    /// Reads a name, which the rules may take for that of a secret when it is only perhaps one.
    fn new(rules: &Rules, text: &str) -> Self {
        let kind = match Kind::of(text) {
            Kind::Weak if rules.weak_names => Kind::Secret,
            kind => kind,
        };
        Self {
            text: text.into(),
            kind,
        }
    }

    /// Returns the name for what is inside an object or a list under this one.
    fn nested(mut self) -> Self {
        if self.kind == Kind::Counter {
            self.kind = Kind::Secret;
        }
        self
    }

    /// Returns the name that decides for a value under `self` inside what is under `outer`.
    fn inside(self, outer: Option<&Self>) -> Self {
        match outer {
            Some(outer) if outer.kind == Kind::Secret => outer.clone(),
            Some(outer) if outer.kind == Kind::Weak && self.kind == Kind::Plain => outer.clone(),
            _ => self,
        }
    }
}

/// An object or a list around the value being read, and the command it holds.
struct Level {
    under: Option<Name>,
    name: Option<Name>,
    list: bool,
    arguments: Arguments,
}

/// Returns the programs that the strings of each object name, by where the object starts.
fn programs_by_object(text: &str) -> HashMap<usize, Vec<&'static str>> {
    let mut found: HashMap<usize, Vec<&'static str>> = HashMap::new();
    if !text.contains(r"\u") && !PROGRAMS.iter().any(|program| text.contains(program)) {
        return found;
    }
    let mut scanner = Scanner::new(text);
    let mut starts = Vec::new();
    while let Ok(Some(token)) = scanner.next() {
        let span = scanner.span.clone();
        match token {
            Token::Object | Token::Array => starts.push((span.start, token)),
            Token::Close => drop(starts.pop()),
            Token::Key | Token::Bare => {}
            Token::Text => {
                let Some(&(start, Token::Object)) = starts.last() else {
                    continue;
                };
                for program in programs_in(&decode(&text[span.start + 1..span.end - 1])) {
                    let programs = found.entry(start).or_default();
                    if !programs.contains(&program) {
                        programs.push(program);
                    }
                }
            }
        }
    }
    found
}

/// A name or value to mask.
struct Part<'a> {
    token: Token,
    text: &'a str,
    name: Option<&'a Name>,
    arguments: Option<&'a mut Arguments>,
}

/// Masks the names, the strings and, under a name that says it is a secret, the numbers of scanned JSON text.
fn walk(
    rules: &Rules,
    text: &str,
    parent: Option<&Name>,
    mut mask: impl FnMut(Part<'_>) -> String,
) -> Result<MaskedJson, Stop> {
    let mut scanner = Scanner::new(text);
    let mut programs = programs_by_object(text);
    let mut levels: Vec<Level> = Vec::new();
    let mut masked = MaskedJson {
        text: String::with_capacity(text.len()),
        keys_changed: false,
        spelling_changed: false,
        strings: Vec::new(),
    };
    let mut copied = 0;
    while let Some(token) = scanner.next()? {
        let span = scanner.span.clone();
        let name = match levels.last() {
            None => parent,
            Some(level) if level.list => level.under.as_ref(),
            Some(level) => level.name.as_ref(),
        }
        .cloned();
        let original = &text[span.clone()];
        let read = match token {
            Token::Close => {
                levels.pop();
                continue;
            }
            Token::Object | Token::Array => {
                let list = token == Token::Array;
                let programs = match levels.last() {
                    Some(level) if list && !level.list => level.arguments.programs.clone(),
                    _ => programs.remove(&span.start).unwrap_or_default(),
                };
                levels.push(Level {
                    under: name.map(Name::nested),
                    name: None,
                    list,
                    arguments: Arguments::of(programs),
                });
                continue;
            }
            Token::Bare => {
                if LITERALS.contains(&original) {
                    continue;
                }
                let level = levels.last_mut().filter(|level| level.list);
                let due = level.is_some_and(|level| level.arguments.hides_number(original));
                if !due && !name.as_ref().is_some_and(Name::is_secret) {
                    continue;
                }
                Cow::Borrowed(original)
            }
            Token::Key | Token::Text => {
                masked.strings.push(span.clone());
                decode(&original[1..original.len() - 1])
            }
        };
        let level = levels.last_mut().filter(|level| level.list);
        let safe = mask(Part {
            token,
            text: &read,
            name: name.as_ref().filter(|_| token != Token::Key),
            arguments: level.map(|level| &mut level.arguments),
        });
        if token == Token::Key {
            if let Some(level) = levels.last_mut() {
                let name = Name::new(rules, &read);
                level.name = Some(name.inside(level.under.as_ref()));
            }
        }
        if safe != read {
            masked.keys_changed |= token == Token::Key;
            masked.spelling_changed |= encode(&read) != original;
            masked.text.push_str(&text[copied..span.start]);
            masked.text.push_str(&encode(&safe));
            copied = span.end;
        }
    }
    masked.text.push_str(&text[copied..]);
    Ok(masked)
}

/// Hands every name and string of JSON text to `mask`, and every number under a name that says it is a secret.
pub fn mask_json(
    text: &str,
    parent: Option<&str>,
    mut mask: impl FnMut(Option<&str>, &str, bool) -> String,
) -> Result<Option<MaskedJson>, TooDeep> {
    if shape(text)? != Shape::Containers {
        return Ok(None);
    }
    let rules = Rules::default();
    let parent = parent.map(|name| Name::new(&rules, name));
    let masked = walk(&rules, text, parent.as_ref(), |part| {
        let name = part.name.map(|name| &*name.text);
        mask(name, part.text, part.token == Token::Key)
    });
    masked.map(Some).map_err(|_| TooDeep)
}

/// Masks every secret in text that may be JSON, by the built-in rules.
#[must_use]
pub fn redact_text(parent: Option<&str>, text: &str) -> String {
    Rules::default().redact_text(parent, text)
}

/// Splits an argument such as `--name=value` or `name=value` into its name and its value.
fn split_argument(text: &str) -> Option<(&str, Option<&str>)> {
    let (name, value) = match text.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (text, None),
    };
    let bare = name.trim_start_matches('-');
    let option = bare.len() < name.len() || value.is_some();
    (option && !bare.is_empty() && bare.bytes().all(is_name_byte)).then_some((bare, value))
}

impl Rules {
    /// Masks every secret in text that may be JSON, and everything under a name that says it is a secret.
    #[must_use]
    pub fn redact_text(&self, parent: Option<&str>, text: &str) -> String {
        let parent = parent.map(|name| Name::new(self, name));
        self.redact_within(parent.as_ref(), text, 0)
    }

    /// Masks a text that lies `within` that many strings of other JSON text.
    fn redact_within(&self, parent: Option<&Name>, text: &str, within: usize) -> String {
        let shape = match shape(text) {
            Ok(Shape::Plain) => return self.redact_leaf(parent, text),
            Ok(shape) if within < MAX_TEXTS_WITHIN => shape,
            Ok(_) | Err(TooDeep) => return WITHHELD.to_owned(),
        };
        let mut pem = Pem::default();
        let masked = walk(self, text, parent, |part| {
            self.redact_part(part, &mut pem, within + 1)
        });
        match masked {
            Ok(masked) if shape == Shape::Mixed => self.redact(&masked.text),
            Ok(masked) => masked.text,
            Err(_) => WITHHELD.to_owned(),
        }
    }

    /// Masks one name or value of JSON text, with the private key that may be open before it.
    fn redact_part(&self, part: Part<'_>, pem: &mut Pem, within: usize) -> String {
        let Part { token, text, .. } = part;
        if token == Token::Bare {
            return hide(text);
        }
        let in_key = pem.in_private_key();
        pem.pass(text);
        pem.pass("\n");
        if in_key && (token == Token::Text || !reads_as_words(text)) {
            return PEM_MASK.to_owned();
        }
        if token == Token::Key {
            return self.redact_plain(text);
        }
        match part.arguments {
            Some(arguments) if !part.name.is_some_and(Name::is_secret) => {
                self.redact_argument(arguments, part.name, text, within)
            }
            _ => self.redact_within(part.name, text, within),
        }
    }

    /// Masks a string of a list, which may be an option or the value of the option before it.
    fn redact_argument(
        &self,
        arguments: &mut Arguments,
        parent: Option<&Name>,
        text: &str,
        within: usize,
    ) -> String {
        let argument = split_argument(text);
        let named = argument.map(|(name, value)| (Name::new(self, name), value));
        let named = named.filter(|(name, _)| name.kind != Kind::Plain);
        let before = arguments.option.take();
        let masked = arguments.mask_next(self, text);
        if let Some(before) = before.filter(|_| !looks_like_option(text)) {
            return self.redact_setting(&before, &masked);
        }
        match named {
            Some((name, Some(value))) => {
                let start = &text[..text.len() - value.len()];
                let shown = self.redact_leaf(parent, text).starts_with(start);
                match masked.strip_prefix(start).filter(|_| shown) {
                    Some(value) => format!("{start}{}", self.redact_setting(&name, value)),
                    None => hide(text),
                }
            }
            Some((name, None)) => {
                arguments.option = Some(name);
                self.redact_within(parent, &masked, within)
            }
            None => self.redact_within(parent, &masked, within),
        }
    }

    /// Masks the value of an option.
    fn redact_setting(&self, name: &Name, value: &str) -> String {
        if name.kind == Kind::Counter && is_number(value) {
            value.to_owned()
        } else {
            self.redact_leaf(Some(name), value)
        }
    }

    /// Masks a text that is not JSON.
    fn redact_leaf(&self, parent: Option<&Name>, text: &str) -> String {
        let harmless = || {
            (text.len() < MIN_SECRET_CHARS && is_number(text))
                || (text.chars().count() <= MAX_IDENTIFIER_CHARS && reads_as_words(text))
        };
        match parent.map_or(Kind::Plain, |name| name.kind) {
            Kind::Secret | Kind::Counter => hide(text),
            Kind::Weak if !harmless() => hide(text),
            Kind::Weak | Kind::Plain => self.redact_plain(text),
        }
    }

    /// Masks plain text, with its `\uXXXX` escapes read if they hide a secret.
    fn redact_plain(&self, text: &str) -> String {
        let clean = self.redact(text);
        let read = read_escapes(&clean);
        if read == clean {
            return clean;
        }
        let safe = self.redact(&read);
        if safe == read {
            clean
        } else {
            safe
        }
    }
}

/// Masks a value whole.
fn hide(value: &str) -> String {
    if value.is_empty() || is_masked(value) {
        value.to_owned()
    } else {
        mask(value)
    }
}

/// Returns a text with every `\uXXXX` that stands for a printable ASCII character read.
fn read_escapes(text: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut copied = 0;
    for (at, _) in text.match_indices(r"\u") {
        let read = unit(&text.as_bytes()[at..]).and_then(char::from_u32);
        if let Some(c) = read.filter(|c| (' '..='~').contains(c)) {
            out.push_str(&text[copied..at]);
            out.push(c);
            copied = at + 6;
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adjacent_json_values_progress_and_deep_json_fails_closed() {
        for input in ["[]{}", "{\"tokens\":[\"private-1111\"]}[]"] {
            assert_eq!(
                redact_text(None, input),
                input.replace("private-1111", "****1111")
            );
        }
        let deep = format!(
            "{{\"tokens\":{}\"private-1111\"{}}}",
            "[".repeat(130),
            "]".repeat(130)
        );
        assert!(mask_json(&deep, None, |_, value, _| value.into()).is_err());
        assert_eq!(redact_text(None, &deep), "[Sensitive JSON text withheld.]");
    }
    #[test]
    fn primitive_roots_are_plain_text_and_changed_escape_spellings_are_flagged() {
        for input in [
            r#""\u0065cho a\/b""#,
            "123",
            "true",
            "null",
            "{}\n\"plain\"",
            "0[]",
            "true{}",
            "1\"text\"",
        ] {
            assert!(
                mask_json(input, None, |_, _, _| panic!("primitive interpreted"))
                    .unwrap()
                    .is_none()
            );
        }
        let input = r#"{"value":"\u0061 a\/b secret","untouched":"\u0062"}"#;
        let masked = mask_json(input, None, |_, value, _| {
            value.replace("secret", "[REDACTED]")
        })
        .unwrap()
        .unwrap();
        assert!(masked.spelling_changed);
        assert!(masked.text.contains(r#""untouched":"\u0062""#));
    }
    #[test]
    fn json_sequences_preserve_formatting_duplicates_and_escapes_outside_masked_values() {
        let input = " {\"name\":\"\\u96ea\", \"name\":\"kept\",\"tokens\":[\"array-private-1111\", [\"nested-private-2222\"]]}\n{\"ordinary\": \"visible\"} ";
        let expected = input
            .replace("array-private-1111", "****1111")
            .replace("nested-private-2222", "****2222");
        assert_eq!(redact_text(None, input), expected);
        let plain = " {\"name\":\"\\u96ea\", \"name\":\"kept\"}\n[1, 2] ";
        assert_eq!(redact_text(None, plain), plain);
    }
    #[test]
    fn non_json_shell_text_is_not_interpreted_and_json_key_changes_are_reported() {
        for text in ["[ -d . ] && echo present", "{ echo present; } # note"] {
            assert!(mask_json(text, None, |_, value, _| value.into())
                .unwrap()
                .is_none());
        }
        let masked = mask_json(
            "{\"escaped\\u005fkey\": \"visible\"}",
            None,
            |_, value, key| {
                if key {
                    "[REDACTED]".into()
                } else {
                    value.into()
                }
            },
        )
        .unwrap()
        .unwrap();
        assert!(masked.keys_changed);
        assert_eq!(masked.text, "{\"[REDACTED]\": \"visible\"}");
    }

    /// Redacts text that stands under no name.
    fn clean(text: &str) -> String {
        redact_text(None, text)
    }

    /// Spells every character of a text as `\uXXXX`.
    fn escaped(text: &str) -> String {
        text.encode_utf16()
            .map(|unit| format!("\\u{unit:04x}"))
            .collect()
    }

    /// Returns the BEGIN or END line of a key.
    fn edge(word: &str) -> String {
        format!("-----{word} PRIVATE KEY-----")
    }

    #[test]
    fn a_value_under_a_sensitive_name_is_masked_whatever_its_form() {
        for (value, masked) in [
            (r#""correct horse""#, r#""****orse""#),
            (r#""hunter2""#, r#""****""#),
            (r#""a""#, r#""****""#),
            (r#""""#, r#""""#),
            ("null", "null"),
            ("1234", r#""****""#),
            ("-1234567.5e+3", r#""****5e+3""#),
            ("true", "true"),
            ("false", "false"),
            (
                r#"[ 1, "two",[3 ,[]] ]"#,
                r#"[ "****", "****",["****" ,[]] ]"#,
            ),
            (r#"{"id" : 7,"a":{}}"#, r#"{"id" : "****","a":{}}"#),
            (
                r#""{\"user\": \"bob\", \"n\": [5]}""#,
                r#""{\"user\": \"****\", \"n\": [\"****\"]}""#,
            ),
        ] {
            for name in ["password", "apiKey", "DB_SECRET"] {
                let text = format!("{{\"a\":1, \"{name}\" : {value} ,\"b\":[2]}}");
                let expected = format!("{{\"a\":1, \"{name}\" : {masked} ,\"b\":[2]}}");
                assert_eq!(clean(&text), expected);
                let shown = mask_json(&text, None, |_, text, _| text.into());
                assert_eq!(shown.unwrap().unwrap().text, text);
            }
            let text = format!("[{value}]");
            assert_eq!(redact_text(Some("token"), &text), format!("[{masked}]"));
        }
        for text in ["hunter2", "12345678", "correct horse"] {
            assert!(!redact_text(Some("password"), text).contains(text));
            assert_eq!(redact_text(Some("note"), text), text);
        }
    }

    #[test]
    fn a_header_or_an_option_before_its_value_names_a_secret() {
        for (text, expected) in [
            (
                r#"{"Authorization":"Basic dXNlcjpodW50ZXIy","n":1}"#,
                r#"{"Authorization":"****ZXIy","n":1}"#,
            ),
            (
                r#"{"set-cookie":["sid=abcdef123456"]}"#,
                r#"{"set-cookie":["****3456"]}"#,
            ),
            (
                r#"{"authorization":{"type":"oauth","on":true}}"#,
                r#"{"authorization":{"type":"****","on":true}}"#,
            ),
            (
                r#"{"Cookie":{"sid":["supersecret123",7]}}"#,
                r#"{"Cookie":{"sid":["****t123","****"]}}"#,
            ),
            (
                r#"{"Cookie":"{\"sid\":\"supersecret123\"}","n":"supersecret123"}"#,
                r#"{"Cookie":"{\"sid\":\"****t123\"}","n":"supersecret123"}"#,
            ),
            (
                r#"{"password":["--token","hunter2","--x=hunter2"]}"#,
                r#"{"password":["****","****","****ter2"]}"#,
            ),
            (
                r#"["--password","s3cr3t","s3cr3t"]"#,
                r#"["--password","****","s3cr3t"]"#,
            ),
            (r#"["--token","s3cr3t"]"#, r#"["--token","****"]"#),
            (
                r#"["--password","-mysecret","--token","abc"]"#,
                r#"["--password","****cret","--token","****"]"#,
            ),
            (
                r#"["--password","--token","abc"]"#,
                r#"["--password","--token","****"]"#,
            ),
            (
                r#"["--max-tokens","4096","PASSWORD=abc","--pin","1234","a=b"]"#,
                r#"["--max-tokens","4096","PASSWORD=****","--pin","****","a=b"]"#,
            ),
            (
                r#"["--password=s3cr3t","--sort=asc"]"#,
                r#"["--password=****","--sort=asc"]"#,
            ),
            (r#"["--sort-key","asc"]"#, r#"["--sort-key","asc"]"#),
            (
                r#"["tool","--password","hunter2hunter2","--verbose","words"]"#,
                r#"["tool","--password","****ter2","--verbose","words"]"#,
            ),
            (
                r#"["--password","--verbose","words here"]"#,
                r#"["--password","--verbose","words here"]"#,
            ),
        ] {
            assert_eq!(clean(text), expected);
        }
    }

    #[test]
    fn counters_and_harmless_names_keep_their_values() {
        for text in [
            r#"{"max_tokens":4096,"total_tokens":123,"maxTokens":1,"input_tokens":1.5}"#,
            r#"{"usage":{"output_tokens":[],"prompt_tokens":17}}"#,
            r#"{"key":"user_id"}"#,
            r#"{"primary_key":7,"keyword":"searching","keys":["created_at","name"]}"#,
            r#"{"has_key":false,"password":null,"secret":true}"#,
        ] {
            assert_eq!(clean(text), text);
        }
        for (text, expected) in [
            (r#"{"max_tokens":"4096"}"#, r#"{"max_tokens":"****"}"#),
            (r#"{"max_tokens":[4096]}"#, r#"{"max_tokens":["****"]}"#),
            (
                r#"{"max_tokens":{"n":4096}}"#,
                r#"{"max_tokens":{"n":"****"}}"#,
            ),
            (
                r#"{"password":{"max_tokens":4096}}"#,
                r#"{"password":{"max_tokens":"****"}}"#,
            ),
            (r#"{"my_tokens":4096}"#, r#"{"my_tokens":"****"}"#),
            (r#"{"token":4096}"#, r#"{"token":"****"}"#),
            (
                r#"{"pin":1234,"cardPin":"1234"}"#,
                r#"{"pin":"****","cardPin":"****"}"#,
            ),
            (
                r#"{"key":"hunter2","api_key":"swordfish"}"#,
                r#"{"key":"****","api_key":"****fish"}"#,
            ),
            (r#"{"key":"Zq9Zq9Zq9Zq9"}"#, r#"{"key":"****9Zq9"}"#),
            (
                r#"{"spin":1,"key":{"password":1}}"#,
                r#"{"spin":1,"key":{"password":"****"}}"#,
            ),
        ] {
            assert_eq!(clean(text), expected);
        }
    }

    #[test]
    fn a_caller_has_every_value_under_a_weak_name_masked() {
        let strict = Rules::default().with_weak_names();
        for name in [
            "key",
            "keys",
            "key_name",
            "sort_key",
            "primary_key",
            "cache_key",
            "sortKey",
        ] {
            for (value, masked) in [
                (r#""RBIODZTH""#, r#""****DZTH""#),
                (r#""asc""#, r#""****""#),
                ("7", r#""****""#),
                (
                    r#"["created_at",{"id":42}]"#,
                    r#"["****d_at",{"id":"****"}]"#,
                ),
                (r#""{\"id\":\"words\"}""#, r#""{\"id\":\"****\"}""#),
                (r#"{"max_tokens":5}"#, r#"{"max_tokens":"****"}"#),
                ("[null,true,\"\"]", "[null,true,\"\"]"),
            ] {
                let text = format!("{{\"{name}\" : {value}}}");
                let expected = format!("{{\"{name}\" : {masked}}}");
                assert_eq!(strict.redact_text(None, &text), expected);
                assert_eq!(strict.redact_text(None, &expected), expected);
            }
            assert_eq!(strict.redact_text(Some(name), "RBIODZTH"), "****DZTH");
            let text = format!(r#"["run","--{name}","asc","--{name}",7,"--{name}=asc","asc"]"#);
            let expected =
                format!(r#"["run","--{name}","****","--{name}","****","--{name}=****","asc"]"#);
            assert_eq!(strict.redact_text(None, &text), expected);
        }
        let text = r#"{"max_tokens":4096,"name":"RBIODZTH","keyword":null,"count":7}"#;
        assert_eq!(strict.redact_text(None, text), text);
    }

    #[test]
    fn strings_beside_json_are_also_read_as_plain_text() {
        let secret = "Zq9Zq9Zq9Zq9";
        for text in [
            format!("{{\"a\":1}}\n\"password=\" \"{secret}\""),
            format!("\"--password\" {{}} \"x\" \"password: {secret}\""),
            format!("[] \"password\" : {secret}"),
        ] {
            let out = clean(&text);
            assert!(!out.contains(secret), "{text}: {out}");
        }
        let text = "{\"a\":1}\n\"plain\" 7 [\"b\"]";
        assert_eq!(clean(text), text);
    }

    #[test]
    fn escapes_hide_neither_a_name_nor_a_secret() {
        let token = concat!("gh", "p_abcdefghijklmnopqrstuvwxyz0123");
        let (name, note) = (escaped("password"), escaped("note"));
        assert_eq!(
            clean(&format!(r#"{{"{name}":12345678}}"#)),
            format!(r#"{{"{name}":"****5678"}}"#)
        );
        assert_eq!(
            clean(r#"{"\u0070assword":"hunter2hunter2"}"#),
            r#"{"\u0070assword":"****ter2"}"#
        );
        for text in [token.to_owned(), format!("see {token} 😀")] {
            let masked = clean(&text);
            assert!(!masked.contains(token));
            assert_eq!(
                clean(&format!(r#"{{"{note}":"{}"}}"#, escaped(&text))),
                format!(r#"{{"{note}":{}}}"#, encode(&masked))
            );
            assert_eq!(
                clean(&format!(r#"{{"{}":1}}"#, escaped(&text))),
                format!(r#"{{{}:1}}"#, encode(&masked))
            );
            let twice = encode(&format!(r#"["{}"]"#, escaped(&text)));
            let inner = encode(&format!("[{}]", encode(&masked)));
            assert_eq!(clean(&format!("[{twice}]")), format!("[{inner}]"));
        }
    }

    #[test]
    fn broken_json_is_cleaned_as_plain_text() {
        for text in [
            r#"{"note":"see @", "x":"#,
            r#"{"note":"see @",}"#,
            r#"{'note':"see @"}"#,
            r#"{"note":"see @" "x"}"#,
            r#"{"note":"see @"]"#,
            r#"{"note":"see @"}}"#,
            r#"log: {"note":"see @"}"#,
            r#"{"note":"see @", "x":"\x"}"#,
            r#"{"note":"see @", "x":01}"#,
            r#"{"note":"see @", "x":nul}"#,
        ] {
            let token = concat!("gh", "p_abcdefghijklmnopqrstuvwxyz0123");
            let expected = text.replace('@', "****0123");
            assert_eq!(clean(&text.replace('@', token)), expected);
            let hidden = clean(&text.replace('@', &escaped(token)));
            assert!(hidden.contains("****0123"), "{hidden}");
            assert!(!hidden.contains("0061"), "{hidden}");
        }
        let cut = clean(r#"{"\u0070assword": "hunter2hunter2", "x": tr"#);
        assert!(!cut.contains("hunter2"), "{cut}");
        let plain = r"C:\users \u00e9 \u0041 \u";
        assert_eq!(clean(plain), plain);
    }

    #[test]
    fn several_values_are_handled_like_one() {
        for gap in ["", "\n", " \r\n\t"] {
            let one = r#"{"password": 12345678, "n": [1.0]}"#;
            let masked = r#"{"password": "****5678", "n": [1.0]}"#;
            assert_eq!(
                clean(&format!("{one}{gap}[]{gap}{one}{gap}")),
                format!("{masked}{gap}[]{gap}{masked}{gap}")
            );
            assert_eq!(
                clean(&format!("\"a\"{gap}{one}{gap}null")),
                format!("\"a\"{gap}{masked}{gap}null")
            );
        }
    }

    #[test]
    fn json_that_some_parsers_refuse_is_still_read() {
        for other in [
            r#""\ud83d""#,
            r#""\ude00\ud83d x""#,
            "1e999",
            "123456789012345678901234567890",
            "\"a\nb\u{1}\"",
        ] {
            for start in ["", "\u{FEFF}"] {
                let text = format!("{start}{{\"x\": {other}, \"n\": 1, \"secret\": 98765432}}");
                let expected = text.replace("98765432", "\"****5432\"");
                assert_eq!(clean(&text), expected);
            }
        }
    }

    #[test]
    fn text_nested_too_deep_is_never_shown() {
        let nest = |depth: usize, inside: &str| {
            format!("{}{inside}{}", "[".repeat(depth), "]".repeat(depth))
        };
        let inside = r#"{"password":"hunter2hunter2"}"#;
        assert_eq!(
            clean(&nest(127, inside)),
            nest(127, r#"{"password":"****ter2"}"#)
        );
        for text in [
            nest(128, inside),
            nest(1_000_000, inside),
            "[".repeat(1_000_000),
            r#"{"a":"#.repeat(300_000),
        ] {
            assert_eq!(clean(&text), WITHHELD);
            assert!(mask_json(&text, None, |_, text, _| text.into()).is_err());
        }
        let mut text = inside.to_owned();
        for level in 1..200 {
            text = format!(
                "[\"{}\"]",
                text.replace('\\', r"\u005c").replace('"', r"\u0022")
            );
            if level > 40 {
                text = format!("[{}]", encode(WITHHELD));
            }
            let out = clean(&text);
            assert!(!out.contains("hunter2"), "{level}");
            if level == MAX_TEXTS_WITHIN {
                assert!(out.contains(WITHHELD));
            }
        }
    }

    #[test]
    fn a_private_key_split_over_a_list_is_masked() {
        let body = "MIIEow+/".repeat(8);
        let text = format!(
            r#"{{"lines":["a","{}","{body}","{body}","ab==","{}","b"],"c":"d"}}"#,
            edge("BEGIN"),
            edge("END")
        );
        let hidden = [encode(PEM_MASK), encode(PEM_MASK), encode(PEM_MASK)].join(",");
        let hidden = format!("{hidden},{},{}", encode(PEM_MASK), encode(PEM_MASK));
        assert_eq!(
            clean(&text),
            format!(r#"{{"lines":["a",{hidden},"b"],"c":"d"}}"#)
        );
        let whole = format!("{}\n{body}\n{}", edge("BEGIN"), edge("END"));
        assert_eq!(
            clean(&format!("[{}, \"b\"]", encode(&whole))),
            format!("[{}, \"b\"]", encode(PEM_MASK))
        );
    }

    #[test]
    fn a_callers_own_tokens_are_masked_in_json() {
        let rules = Rules::default().with_token_prefix("acme_", 6).unwrap();
        let text = r#"{"note": ["acme_abc123", "{\"x\":\"acme_xyz7890\"}"]}"#;
        assert_eq!(
            rules.redact_text(None, text),
            r#"{"note": ["****c123", "{\"x\":\"****7890\"}"]}"#
        );
        assert_eq!(clean(text), text);
    }

    /// Returns a made-up JSON value with random blanks around its parts.
    fn grow(draw: &mut impl FnMut(usize) -> usize, depth: usize) -> String {
        const BLANKS: &[&str] = &["", "", " ", "\n\t"];
        const NAMES: &[&str] = &["a", "password", "\\u0070assword", "x y", "\\\"key\\\\", ""];
        const VALUES: &[&str] = &[
            "0",
            "-1.5e3",
            "true",
            "null",
            "\"\"",
            "\"a\\/b\"",
            "\"hunter2hunter2\"",
            "\"[1,\\\"b\\\"]\"",
            "\"password: hunter2hunter2\"",
        ];
        let kind = if depth == 0 { 2 } else { draw(4) };
        let before = BLANKS[draw(BLANKS.len())];
        let after = BLANKS[draw(BLANKS.len())];
        if kind > 1 {
            return format!("{before} {}{after}", VALUES[draw(VALUES.len())]);
        }
        let items: Vec<String> = (0..draw(4))
            .map(|_| {
                let value = grow(draw, depth - 1);
                match kind {
                    0 => value,
                    _ => format!("{before}\"{}\"{after}:{value}", NAMES[draw(NAMES.len())]),
                }
            })
            .collect();
        let (open, close) = [("[", "]"), ("{", "}")][kind];
        format!("{before}{open}{after}{}{close}", items.join(","))
    }

    /// Parses JSON values that follow one another.
    fn parse(text: &str) -> Option<Vec<Value>> {
        let values = serde_json::Deserializer::from_str(text).into_iter();
        values.collect::<Result<_, _>>().ok()
    }

    /// Returns a value with every string, and every number under a secret name, blanked.
    fn outline(value: &Value, named: bool) -> Value {
        match value {
            Value::Array(items) => items.iter().map(|item| outline(item, named)).collect(),
            Value::Object(fields) => {
                let fields = fields.iter();
                let blank = |(name, value): (&String, &Value)| {
                    let named = named || Kind::of(name) == Kind::Secret;
                    (name.clone(), outline(value, named))
                };
                Value::Object(fields.map(blank).collect())
            }
            Value::String(_) => Value::from("text"),
            Value::Number(_) if named => Value::from("text"),
            other => other.clone(),
        }
    }

    #[test]
    fn valid_json_stays_valid_and_keeps_its_structure() {
        let mut seed = 0x1ead_u64;
        let mut draw = |n: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        };
        let mut valid = 0;
        for _ in 0..20_000 {
            let mut text: String = (0..1 + draw(3)).map(|_| grow(&mut draw, 4)).collect();
            if draw(3) == 0 {
                text.remove(draw(text.len()));
            }
            let values = parse(&text).filter(|values| {
                let container = |value: &Value| value.is_object() || value.is_array();
                !values.is_empty() && values.iter().all(container)
            });
            let Some(values) = values else {
                continue;
            };
            valid += 1;
            let out = clean(&text);
            let masked = parse(&out).unwrap_or_else(|| panic!("{text:?} -> {out:?}"));
            let outlines = |values: &[Value]| -> Vec<Value> {
                values.iter().map(|value| outline(value, false)).collect()
            };
            assert_eq!(outlines(&values), outlines(&masked), "{text:?} -> {out:?}");
        }
        assert!(valid > 2000, "{valid}");
    }

    #[test]
    fn hostile_json_is_read_in_linear_time() {
        let time = |text: &str| {
            let started = std::time::Instant::now();
            let _ = clean(text);
            started.elapsed()
        };
        let list = |unit: &str, bytes: usize| format!("[{}0]", unit.repeat(bytes / unit.len()));
        let under = |unit: &str, name: &str, bytes: usize| {
            let name = name.repeat(bytes / 2 / name.len());
            format!("{{\"{name}\":{}}}", list(unit, bytes / 2))
        };
        let within = |bytes: usize| {
            let depth = bytes / 5;
            format!("[\"[\\u0022{}\\u0022]\"]", r"\u005c".repeat(depth))
        };
        let shapes: [(&str, &dyn Fn(usize) -> String); 16] = [
            ("commands", &|n| list("\"curl\",\"-u\",\"a:b\",", n)),
            ("marks", &|n| list("\"=\",\"key\",\":\",", n)),
            ("headers", &|n| list("\"cookie:\",\"bearer\",", n)),
            ("lists of a command", &|n| {
                let lists = "\"a\":[\"-b\",\"a=b\"],".repeat(n / 17);
                format!("{{{lists}\"c\":\"curl wget mysql\"}}")
            }),
            ("empty strings", &|n| list("\"\",", n)),
            ("short strings", &|n| list("\"a\",", n)),
            ("options", &|n| list("\"--key\",\"a\",", n)),
            ("empty lists", &|n| list("[],", n)),
            ("fields", &|n| list("{\"key\":1},", n)),
            ("escapes", &|n| format!("[\"{}\"]", r"\u0061".repeat(n / 6))),
            ("backslashes", &|n| format!("[\"{}\"]", r"\\".repeat(n / 2))),
            ("text in text", &within),
            ("a long name", &|n| under("[1],", "n", n)),
            ("a long sensitive name", &|n| under("\"a\",", "key", n)),
            ("broken", &|n| {
                format!("{{{}", r#""key":"\u0061","#.repeat(n / 15))
            }),
            ("keys begin", &|n| {
                list(&format!("\"{}\",", edge("BEGIN")), n)
            }),
        ];
        for (name, shape) in shapes {
            let (small, large) = (shape(25_000), shape(400_000));
            let small = (0..3).map(|_| time(&small)).min().unwrap();
            let large = time(&large);
            println!("{name}: {small:?} for 25 kB, {large:?} for 400 kB");
            assert!(
                large < small * 64 + std::time::Duration::from_millis(200),
                "{name}: {small:?}, then {large:?} for sixteen times the text"
            );
        }
    }
}
