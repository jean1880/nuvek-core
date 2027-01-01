use super::Found;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::{LazyLock, OnceLock};

const RULES_FILE: &str = include_str!("secret-rules.toml");

const EDGE_START: &str = r"(?:^|(?u:[^A-Za-z])|\\[abfnrtv]|\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2}|\[[0-9;]*m)";
const EDGE_WHOLE: &str = r"(?:^|(?u:[^A-Za-z0-9_-])|\\[abfnrtv]|\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2}|\[[0-9;]*m)";
const EDGE_END: &str = r"(?:(?u:[^A-Za-z0-9_-])|$)";

const KEYWORDS_PER_FINDER: usize = 60;
const LONG_KEYWORD: usize = 4;
const RANDOM_PART: usize = 12;

static RULES: LazyLock<Option<RuleSet>> = LazyLock::new(|| match RuleSet::parse(RULES_FILE) {
    Ok(rules) => Some(rules),
    Err(e) => {
        tracing::error!("secret rules: {e}; every text is treated as a secret");
        None
    }
});

/// The rules file: where the adapted entries come from, and the entries themselves.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    #[serde(rename = "upstream")]
    _upstream: toml::Table,
    own: Vec<toml::Table>,
    gitleaks: Vec<toml::Table>,
}

/// What must surround a secret for it to count.
#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Edge {
    #[default]
    None,
    Start,
    Word,
    Whole,
}

/// One entry of the rules file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    keywords: Vec<String>,
    pattern: String,
    #[serde(default)]
    edge: Edge,
    mask_pattern: Option<String>,
    mask_edge: Option<Edge>,
    #[serde(default)]
    short: Vec<String>,
    examples: Vec<String>,
}

impl Entry {
    /// Reads one entry, naming it in the error when it is malformed.
    fn read(table: toml::Table) -> Result<Self, String> {
        let name = match table.get("name").and_then(toml::Value::as_str) {
            Some(name) => format!("entry {name:?}"),
            None => format!("an entry without a name ({table})"),
        };
        let entry: Self = table
            .try_into()
            .map_err(|e: toml::de::Error| format!("{name}: {}", e.message()))?;
        let usable = |k: &String| !k.is_empty() && k.is_ascii();
        if entry.keywords.is_empty() || !entry.keywords.iter().all(usable) {
            return Err(format!("{name}: keywords must be non-empty ASCII text"));
        }
        if !entry.short.iter().all(usable) {
            return Err(format!(
                "{name}: short prefixes must be non-empty ASCII text"
            ));
        }
        if entry.examples.is_empty() {
            return Err(format!("{name}: it has no example"));
        }
        Ok(entry)
    }
}

/// Says that a rule's pattern does not compile, so its secrets cannot be told apart.
pub(super) struct Malformed;

/// A kind of secret, whose patterns are compiled the first time they are needed.
struct Rule {
    name: String,
    pattern: String,
    edge: Edge,
    bare: OnceLock<Option<Regex>>,
    edged: OnceLock<Option<Regex>>,
    to_mask: Option<Box<Rule>>,
}

impl Rule {
    /// Takes the rule from its entry.
    fn new(entry: Entry) -> Self {
        let to_mask = (entry.mask_pattern.is_some() || entry.mask_edge.is_some()).then(|| {
            let pattern = entry.mask_pattern.as_ref().unwrap_or(&entry.pattern);
            Box::new(Self::of(
                &entry.name,
                pattern,
                entry.mask_edge.unwrap_or(entry.edge),
            ))
        });
        Self {
            to_mask,
            ..Self::of(&entry.name, &entry.pattern, entry.edge)
        }
    }

    /// Builds a rule that finds the same for every caller.
    fn of(name: &str, pattern: &str, edge: Edge) -> Self {
        Self {
            name: name.to_owned(),
            pattern: pattern.to_owned(),
            edge,
            bare: OnceLock::new(),
            edged: OnceLock::new(),
            to_mask: None,
        }
    }

    /// Builds an error that names the rule.
    fn error(&self, why: impl std::fmt::Display) -> String {
        format!("entry {:?}: {why}", self.name)
    }

    /// Compiles a pattern in which every class is ASCII.
    fn compile(&self, pattern: &str) -> Result<Regex, String> {
        RegexBuilder::new(pattern)
            .unicode(false)
            .build()
            .map_err(|e| self.error(format!("the pattern does not compile: {e}")))
    }

    /// Compiles the pattern alone.
    fn compile_bare(&self) -> Result<Regex, String> {
        let bare = self.compile(&self.pattern)?;
        if bare.captures_len() > 1 {
            return Err(self.error("the pattern has a capture group"));
        }
        if bare.is_match("") {
            return Err(self.error("the pattern matches empty text"));
        }
        Ok(bare)
    }

    /// Compiles the pattern as a group between its edges.
    fn compile_edged(&self) -> Result<Regex, String> {
        let pattern = &self.pattern;
        self.compile(&match self.edge {
            Edge::None => format!("({pattern})"),
            Edge::Start | Edge::Word => format!("{EDGE_START}({pattern})"),
            Edge::Whole => format!("{EDGE_WHOLE}({pattern}){EDGE_END}"),
        })
    }

    /// Returns the regex to search the text with, or `None` when the text cannot hold this secret.
    fn regex_for(&self, text: &str) -> Result<Option<&Regex>, Malformed> {
        let usable = |compiled: Result<Regex, String>| {
            compiled
                .inspect_err(|e| tracing::error!("secret rules: {e}; the text is withheld"))
                .ok()
        };
        let bare = self.bare.get_or_init(|| usable(self.compile_bare()));
        let bare = bare.as_ref().ok_or(Malformed)?;
        if !bare.is_match(text) {
            return Ok(None);
        }
        if matches!(self.edge, Edge::None) {
            return Ok(Some(bare));
        }
        let edged = self.edged.get_or_init(|| usable(self.compile_edged()));
        edged.as_ref().ok_or(Malformed).map(Some)
    }
}

/// Returns the length of the unbroken run of key characters that `text` starts with.
fn run_on(text: &str) -> usize {
    let key = |b: &u8| b.is_ascii_alphanumeric() || b"_-+/=~".contains(b);
    let run = text
        .bytes()
        .take_while(|b| key(b) || b".:".contains(b))
        .count();
    text.as_bytes()[..run]
        .iter()
        .rposition(key)
        .map_or(0, |last| last + 1)
}

/// Returns where the first match at or after `at` starts with its edge, and where it lies without one.
fn next_match(regex: &Regex, text: &str, at: usize) -> Option<(usize, Range<usize>)> {
    if regex.captures_len() == 1 {
        let found = regex.find_at(text, at)?;
        return Some((found.start(), found.range()));
    }
    let found = regex.captures_at(text, at)?;
    Some((found.get(0)?.start(), found.get(1)?.range()))
}

/// Returns whether a part of a token is long and mixes digits with both cases, as words do not.
fn looks_random(token: &str) -> bool {
    token.split(['-', '_']).any(|part| {
        let has = |kind: fn(&u8) -> bool| part.as_bytes().iter().any(kind);
        part.len() >= RANDOM_PART
            && has(u8::is_ascii_digit)
            && has(u8::is_ascii_uppercase)
            && has(u8::is_ascii_lowercase)
    })
}

/// The rules, and the keywords that say which of them can match a text.
struct RuleSet {
    rules: Vec<Rule>,
    finders: Vec<Regex>,
    by_keyword: HashMap<String, Vec<usize>>,
    short: Vec<String>,
}

impl RuleSet {
    /// Reads a rules file, or says which entry is malformed.
    fn parse(text: &str) -> Result<Self, String> {
        let file: RulesFile = toml::from_str(text).map_err(|e| e.to_string())?;
        let entries = file
            .own
            .into_iter()
            .chain(file.gitleaks)
            .map(Entry::read)
            .collect::<Result<Vec<_>, _>>()?;
        let mut keywords: Vec<&str> = entries
            .iter()
            .flat_map(|e| e.keywords.iter().map(String::as_str))
            .collect();
        keywords.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        keywords.dedup();
        let by_keyword = keywords
            .iter()
            .map(|found| {
                let starts = |e: &Entry| e.keywords.iter().any(|k| found.starts_with(k.as_str()));
                let rules = entries.iter().enumerate().filter(|(_, e)| starts(e));
                ((*found).to_string(), rules.map(|(i, _)| i).collect())
            })
            .collect();
        let finders = keywords
            .chunk_by(|a, b| a.len().min(LONG_KEYWORD) == b.len().min(LONG_KEYWORD))
            .flat_map(|same| same.chunks(KEYWORDS_PER_FINDER))
            .map(|chunk| {
                let any: Vec<String> = chunk.iter().map(|k| regex::escape(k)).collect();
                Regex::new(&any.join("|")).map_err(|e| format!("the keywords: {e}"))
            })
            .collect::<Result<_, _>>()?;
        let short = entries.iter().flat_map(|e| e.short.clone()).collect();
        Ok(Self {
            rules: entries.into_iter().map(Rule::new).collect(),
            finders,
            by_keyword,
            short,
        })
    }

    /// Returns the rules with a keyword in the text.
    fn candidates(&self, text: &str) -> impl Iterator<Item = &Rule> {
        let mut present = Vec::new();
        for finder in &self.finders {
            let mut at = 0;
            while let Some(found) = finder.find_at(text, at) {
                present.resize(self.rules.len(), false);
                for &rule in self.by_keyword.get(found.as_str()).into_iter().flatten() {
                    present[rule] = true;
                }
                at = found.start() + 1;
            }
        }
        self.rules
            .iter()
            .zip(present)
            .filter_map(|(rule, present)| present.then_some(rule))
    }

    /// Returns where every secret lies and the name of its rule, in order and merged.
    fn secrets(&'static self, text: &str, to_mask: bool) -> Result<Vec<Found>, Malformed> {
        let mut found = Vec::new();
        for rule in self.candidates(text) {
            let rule = match &rule.to_mask {
                Some(other) if to_mask => other,
                _ => rule,
            };
            let Some(regex) = rule.regex_for(text)? else {
                continue;
            };
            let (mut at, mut run_end) = (0, 0);
            while let Some((edge, mut span)) = next_match(regex, text, at) {
                at = span.end;
                let glued = matches!(
                    text.as_bytes()[edge..span.start],
                    [b'0'..=b'9' | b'_' | b'-']
                );
                if matches!(rule.edge, Edge::Word) && glued && !looks_random(&text[span.clone()]) {
                    continue;
                }
                if !matches!(rule.edge, Edge::Whole) {
                    if span.end > run_end {
                        run_end = span.end + run_on(&text[span.end..]);
                    }
                    span.end = run_end;
                }
                found.push((span, rule.name.as_str()));
            }
        }
        found.sort_by_key(|(span, _)| span.start);
        let mut merged: Vec<Found> = Vec::with_capacity(found.len());
        for (span, name) in found {
            match merged.last_mut() {
                Some((last, _)) if span.start < last.end => last.end = last.end.max(span.end),
                _ => merged.push((span, name)),
            }
        }
        Ok(merged)
    }

    /// True when the text holds a secret, or a rule that could tell is malformed.
    fn has_secret(&self, text: &str) -> bool {
        self.candidates(text).any(|rule| {
            let found = |regex: Option<&Regex>| regex.is_some_and(|r| r.is_match(text));
            rule.regex_for(text).map_or(true, found)
        })
    }
}

/// Returns every secret the rules find, in order and merged.
pub(super) fn secrets(text: &str) -> Result<Vec<Found>, Malformed> {
    RULES.as_ref().ok_or(Malformed)?.secrets(text, false)
}

/// Returns every secret the rules find, read the way `scrub::mask` reads them.
pub(super) fn secrets_to_mask(text: &str) -> Result<Vec<Found>, Malformed> {
    RULES.as_ref().ok_or(Malformed)?.secrets(text, true)
}

/// Returns the prefixes after which a few characters are enough where the last four stay readable.
pub(super) fn short_prefixes() -> &'static [String] {
    RULES.as_ref().map_or(&[], |rules| &rules.short)
}

/// True when the rules find a secret, or cannot be read.
pub(super) fn has_secret(text: &str) -> bool {
    RULES.as_ref().is_none_or(|rules| rules.has_secret(text))
}

#[cfg(test)]
mod tests {
    use super::super::example::{fill, Example};
    use super::super::{redact, replace_found, PLACEHOLDER};
    use super::*;

    /// Masks a text by the given rules.
    fn masked(rules: &'static RuleSet, text: &str) -> String {
        let found = rules.secrets(text, false);
        found.map_or(PLACEHOLDER.to_string(), |found| {
            replace_found(text, &found, |_| PLACEHOLDER.to_string())
        })
    }

    /// Returns every entry of the shipped rules file.
    fn shipped() -> Vec<Entry> {
        let file: RulesFile = toml::from_str(RULES_FILE).unwrap();
        let tables = file.own.into_iter().chain(file.gitleaks);
        tables.map(|t| Entry::read(t).unwrap()).collect()
    }

    /// Fills a template from a fixed sequence, mixing letters, digits and case.
    fn example(template: &str) -> Example {
        let mut n = 7usize;
        fill(template, |alphabet, length| {
            let chars: Vec<char> = alphabet.chars().collect();
            let mut next = || {
                n = (n * 1_103_515_245 + 12_345) % (1 << 31);
                chars[(n >> 16) % chars.len()]
            };
            (0..length).map(|_| next()).collect()
        })
        .unwrap()
    }

    /// Reads a rules file and keeps it for as long as the tests run.
    fn kept(file: &str) -> &'static RuleSet {
        Box::leak(Box::new(RuleSet::parse(file).unwrap()))
    }

    /// Returns a rules file holding one entry with the given body.
    fn file_with(entry: &str) -> String {
        format!("own = []\n[upstream]\n[[gitleaks]]\n{entry}\n")
    }

    #[test]
    fn every_example_is_caught_by_its_own_entry() {
        let mut names = std::collections::HashSet::new();
        for entry in shipped() {
            assert!(
                names.insert(entry.name.clone()),
                "{} is there twice",
                entry.name
            );
            let examples: Vec<Example> = entry.examples.iter().map(|t| example(t)).collect();
            for keyword in &entry.keywords {
                assert!(
                    examples.iter().any(|e| e.text.contains(keyword.as_str())),
                    "{}: no example has the keyword {keyword}",
                    entry.name
                );
            }
            let (templates, keywords) = (entry.examples.clone(), entry.keywords.clone());
            let rule = Rule::new(entry);
            let compiled = [rule.compile_bare(), rule.compile_edged()].map(Result::unwrap);
            for (template, made_up) in templates.iter().zip(&examples) {
                assert!(
                    keywords.iter().any(|k| made_up.text.contains(k.as_str())),
                    "{}: {template} has none of the keywords",
                    rule.name
                );
                for regex in &compiled {
                    assert_eq!(
                        next_match(regex, &made_up.text, 0),
                        Some((0, 0..made_up.text.len())),
                        "{}: {template} is not caught whole",
                        rule.name
                    );
                }
                let to_mask = secrets_to_mask(&made_up.text).ok().unwrap();
                assert_eq!(
                    to_mask.first().map(|(span, _)| span.clone()),
                    Some(0..made_up.text.len()),
                    "{}: {template} is not masked whole",
                    rule.name
                );
            }
        }
    }

    #[test]
    fn only_the_secret_is_replaced_wherever_it_stands() {
        for entry in shipped() {
            for template in &entry.examples {
                let key = example(template).text;
                for (before, after) in [
                    ("", ""),
                    ("", "\n"),
                    ("key=", ", then"),
                    ("é", "é"),
                    ("ключ", "ключ"),
                    ("\"", "\""),
                    ("(", ")"),
                    (r"line\n", r"\nline"),
                    (r"\u003d", r"\u0026"),
                    ("v%3D", "%26"),
                    ("\u{1b}[32m", "\u{1b}[0m"),
                ] {
                    let text = format!("{before}{key}{after}");
                    assert!(has_secret(&text), "{}: {before}…{after}", entry.name);
                    assert_eq!(
                        redact(&text),
                        format!("{before}{PLACEHOLDER}{after}"),
                        "{}: {template}",
                        entry.name
                    );
                }
                let twice = redact(&format!("{key} {key}"));
                assert_eq!(
                    twice,
                    format!("{PLACEHOLDER} {PLACEHOLDER}"),
                    "{}",
                    entry.name
                );
            }
        }
    }

    #[test]
    fn whatever_runs_on_from_a_secret_is_replaced_with_it() {
        let other = example("AKIA<upper:16>").text;
        for entry in shipped() {
            if matches!(entry.edge, Edge::Whole) {
                continue;
            }
            for template in &entry.examples {
                let key = example(template).text;
                for text in [
                    key.repeat(3),
                    format!("{key}{other}"),
                    format!("{key}:tail.end"),
                ] {
                    assert_eq!(redact(&text), PLACEHOLDER, "{}: {template}", entry.name);
                }
                let sentence = format!("{key}: then");
                assert_eq!(redact(&sentence), format!("{PLACEHOLDER}: then"));
            }
        }
        for template in [
            "fo1_<alnum:43>fm1a_<alnum:60>+<alnum:40>",
            "glft-<alnum:20>glft-<alnum:20>.01.<alnum:8>glft-<alnum:20>",
            "eyJ<alnum:33>..<url:16>.<url:60>.<url:22>",
            "eyJ<alnum:33>.<url:60>.<url:16>.<url:60>.<url:22>",
            "<alnum:3>8Q~<alnum:60>",
        ] {
            assert_eq!(redact(&example(template).text), PLACEHOLDER, "{template}");
        }
    }

    #[test]
    fn a_malformed_entry_is_named_and_withholds_the_text() {
        let good =
            "name = 'made-up'\nkeywords = ['mk_']\npattern = 'mk_[a-z]{4}'\nexamples = ['mk_abcd']";
        let rules = kept(&file_with(good));
        assert_eq!(masked(rules, "a mk_abcd b"), format!("a {PLACEHOLDER} b"));
        for (from, to) in [
            ("pattern", "patern"),
            ("['mk_']", "[]"),
            ("['mk_']", "['']"),
            ("['mk_']", "['clé']"),
            ("['mk_abcd']", "[]"),
            ("['mk_abcd']", "['mk_abcd']\nedge = 'left'"),
        ] {
            let error = RuleSet::parse(&file_with(&good.replace(from, to)))
                .err()
                .unwrap();
            assert!(error.contains("made-up"), "{to}: {error}");
        }
        for pattern in ["mk_[a-z", "mk_([a-z])", "(?:mk_)*", r"mk_(?=a)"] {
            let entry = good.replace("mk_[a-z]{4}", pattern);
            let rules = kept(&file_with(&entry));
            let error = rules.rules[0].compile_bare().unwrap_err();
            assert!(error.contains("made-up"), "{pattern}: {error}");
            assert!(rules.has_secret("a mk_abcd b"));
            assert_eq!(masked(rules, "a mk_abcd b"), PLACEHOLDER);
            assert_eq!(masked(rules, "no keyword"), "no keyword");
        }
        assert!(RuleSet::parse("[[gitleaks]]\nname = ").is_err());
    }

    #[test]
    fn overlapping_secrets_are_replaced_once() {
        let entry = |name: &str, pattern: &str| {
            format!("[[own]]\nname = '{name}'\nkeywords = ['mk_']\npattern = '{pattern}'\nexamples = ['x']\n")
        };
        let file = format!(
            "gitleaks = []\n[upstream]\n{}{}",
            entry("inner", "mk_[a-z]{4}"),
            entry("outer", "[0-9]{4}mk_[a-z]{4}[0-9]+")
        );
        let rules = kept(&file);
        assert_eq!(
            masked(rules, "é 1234mk_abcd99 é"),
            format!("é {PLACEHOLDER} é")
        );
    }

    #[test]
    fn redacting_stays_linear_on_repeated_keywords() {
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for keyword in shipped().iter().flat_map(|e| &e.keywords) {
                let _ = redact(&keyword.repeat(100_000 / keyword.len()));
            }
            let _ = sent.send(());
        });
        let limit = std::time::Duration::from_secs(60);
        assert!(received.recv_timeout(limit).is_ok());
    }

    #[test]
    fn near_misses_are_left_alone() {
        let hex = |n: usize| "0123456789abcdef".repeat(8)[..n].to_string();
        for text in [
            format!("cache-key-{}", hex(32)),
            format!("key-{}", hex(64)),
            format!("commit 4b1d{}", hex(36)),
            format!("sha256:4b1d{}", hex(60)),
            format!("bucket {}-us-east-1", hex(32)),
            format!("di{}-encryptionmigration2026rollout", "sk"),
            format!("a{0}-me-a{0}-you-a{0}-everyone-a{0}-again", "sk"),
            "TASK_live_configurationvalues".to_string(),
            "disk_test_configurationvalues".to_string(),
            "ASIAPACIFICREGIONHEADQUARTERS".to_string(),
            "hf_hub_download_with_retries_and_progress".to_string(),
            "npm_config_registry_with_a_very_long_name_here".to_string(),
        ] {
            assert_eq!(redact(&text), text);
            assert!(!has_secret(&text), "{text}");
        }
    }
}
