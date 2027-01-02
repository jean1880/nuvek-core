use super::*;
use nuvek_core::scrub::mask::stream::{Limits, StreamSanitiser};
use nuvek_core::scrub::mask::Rules;

const WEAK_NAMES: &[&str] = &[
    "key",
    "keys",
    "key_name",
    "sort_key",
    "primary_key",
    "cache_key",
    "sortKey",
    "Partition-Key",
];

const SHAPES: &[&str] = &[
    r#"{"N":"@"}"#,
    r#"{"N":["a b",["@"]]}"#,
    r#"{"N":{"note":"@"}}"#,
    r#"{"N":{"rows":[{"id":"@"}]}}"#,
    r#"{"note":"{\"N\":\"@\"}"}"#,
    r#"["--N","@"]"#,
    r#"["--N=@"]"#,
];

/// How many values of each kind the default rules mask; the setting masks all.
const WEAK_BASELINE: &[(&str, usize)] = &[
    ("capitals", 17),
    ("word", 0),
    ("short digits", 0),
    ("short mixed", 56),
    ("letters and digits", 56),
    ("bare number", 8),
];

/// Makes up a value of one kind.
type MakeValue = fn(&mut Rng) -> String;

/// Returns a made-up value that reads as a word.
fn word(r: &mut Rng) -> String {
    (0..4)
        .map(|_| r.pick("bdfgklmnprst", 1) + &r.pick("aeiou", 1))
        .collect()
}

/// Returns JSON texts that hold made-up values under weak names, with each value.
fn weak_samples() -> Vec<(&'static str, Vec<(String, String)>)> {
    let kinds: [(&str, MakeValue); 6] = [
        ("capitals", |r| {
            r.pick("BDRTZ", 1) + &r.pick("AEIO", 1) + &r.pick(UPPER, 6)
        }),
        ("word", word),
        ("short digits", |r| r.pick("123456789", 1) + &r.digits(5)),
        ("short mixed", |r| r.pick("123456789", 1) + &r.alnum(5)),
        ("letters and digits", |r| {
            r.pick("123456789", 1) + &r.alnum(19)
        }),
        ("bare number", |r| r.pick("123456789", 1) + &r.digits(9)),
    ];
    let samples = kinds.into_iter().map(|(kind, value)| {
        let mut r = Rng::new(SEED, kind);
        let mut texts = Vec::new();
        for name in WEAK_NAMES {
            for shape in SHAPES {
                let value = value(&mut r);
                let shape = match kind {
                    "bare number" if shape.contains(r"\") => shape.replace("\\\"@\\\"", "@"),
                    "bare number" => shape.replace("\"@\"", "@"),
                    _ => (*shape).to_owned(),
                };
                texts.push((shape.replace('N', name).replace('@', &value), value));
            }
        }
        (kind, texts)
    });
    samples.collect()
}

/// Returns ordinary JSON, with and without weak names.
fn ordinary_json() -> Vec<(&'static str, Vec<String>)> {
    let owned = |texts: &[&str]| texts.iter().map(ToString::to_string).collect::<Vec<_>>();
    let text = ordinary(SEED).into_iter().flat_map(|(_, texts)| texts);
    vec![
        (
            "under weak names",
            owned(&[
                r#"{"sort_key":"created_at","order":"desc"}"#,
                r#"{"primary_key":7,"keyword":"searching"}"#,
                r#"{"keys":["created_at","name"]}"#,
                r#"{"cache_key":"session","hit":true}"#,
                r#"{"key":"Enter","code":13}"#,
            ]),
        ),
        (
            "under other names",
            owned(&[
                r#"{"max_tokens":4096,"usage":{"input_tokens":120000,"total_tokens":120900}}"#,
                r#"{"name":"RBIODZTH","count":12345678}"#,
                r#"{"key":null,"keys":[],"has_key":true}"#,
                r#"{"event":"login","user":"alice","port":51234}"#,
                r#"["sort","--unique","names.txt"]"#,
            ]),
        ),
        (
            "text in a list",
            text.map(|text| serde_json::json!([text]).to_string())
                .collect(),
        ),
    ]
}

#[test]
fn weak_name_score() {
    let (default, strict) = (Rules::default(), Rules::default().with_weak_names());
    let mut report = String::from("\nvalues under weak names caught in JSON\n");
    let mut failures = Vec::new();
    let _ = writeln!(
        report,
        "{:<28}{:>6}{:>9}{:>17}",
        "kind", "tried", "default", "with_weak_names"
    );
    for (kind, samples) in weak_samples() {
        let hidden = |rules: &Rules| {
            let shown = |(text, value): &&(String, String)| {
                !rules.redact_text(None, text).contains(value.as_str())
            };
            samples.iter().filter(shown).count()
        };
        let (a, b) = (hidden(&default), hidden(&strict));
        let _ = writeln!(report, "{kind:<28}{:>6}{a:>9}{b:>17}", samples.len());
        let expected = WEAK_BASELINE.iter().find(|(name, _)| *name == kind);
        if expected != Some(&(kind, a)) || b != samples.len() {
            failures.push(format!("{kind}: {a} and {b} of {}", samples.len()));
        }
    }
    let _ = writeln!(report, "\nordinary JSON changed");
    for (category, texts) in ordinary_json() {
        let changed = |rules: &Rules| {
            let changed = |text: &&String| rules.redact_text(None, text) != **text;
            texts.iter().filter(changed).count()
        };
        let (a, b) = (changed(&default), changed(&strict));
        let _ = writeln!(report, "{category:<28}{:>6}{a:>9}{b:>17}", texts.len());
        if category == "under weak names" {
            if (a, b) != (0, texts.len()) {
                failures.push(format!("{category}: {a} and {b} changed"));
            }
            continue;
        }
        for text in texts {
            if default.redact_text(None, &text) != strict.redact_text(None, &text) {
                failures.push(format!("{category}: the setting changes {text}"));
            }
        }
    }
    println!("{report}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_setting_changes_nothing_in_plain_text_or_in_streams() {
    let (default, strict) = (Rules::default(), Rules::default().with_weak_names());
    let weak = weak_samples().into_iter().flat_map(|(_, texts)| texts);
    let lines = [
        "key=RBIODZTH",
        "--sort-key created_at",
        "key: it",
        "password=short",
    ];
    let ordinary = ordinary(SEED).into_iter().flat_map(|(_, texts)| texts);
    let texts = weak.map(|(text, _)| text).chain(ordinary);
    for text in texts.chain(lines.map(str::to_owned)) {
        let expected = default.redact(&text);
        assert_eq!(strict.redact(&text), expected);
        let mut stream = StreamSanitiser::with_rules(Limits::default(), strict.clone());
        let shown: String = text
            .as_bytes()
            .chunks(3)
            .map(|piece| stream.push_bytes("a", piece).text)
            .collect();
        assert_eq!(shown + &stream.finish("a").text, expected);
    }
    assert_eq!(strict.redact("key=RBIODZTH"), "key=****DZTH");
    assert_eq!(strict.redact("key: it"), "key: it");
}
