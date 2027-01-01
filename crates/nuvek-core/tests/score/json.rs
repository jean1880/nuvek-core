use super::*;
use nuvek_core::scrub::mask::structured::redact_text;

/// Spells every character of a text as `\uXXXX`.
fn escaped(text: &str) -> String {
    text.encode_utf16()
        .map(|unit| format!("\\u{unit:04x}"))
        .collect()
}

#[test]
fn every_sample_is_masked_inside_json_as_it_is_outside() {
    let (mut found, mut as_json) = (0, 0);
    for placed in samples() {
        let expected = redact_text(None, &placed.text);
        if caught(&placed, &placeholders(&mask::redact(&placed.text))) {
            let out = placeholders(&expected);
            assert!(caught(&placed, &out), "{placed:?}\n{out:?}");
            found += 1;
        }
        for spelled in [
            serde_json::to_string(&placed.text).expect("a string"),
            format!("\"{}\"", escaped(&placed.text)),
        ] {
            let text = format!("{{\"n\" : 1.50, \"note\":[ {spelled} ]}}\n[]");
            let out = redact_text(None, &text);
            let (object, rest) = out.split_once('\n').expect("two lines");
            let value: serde_json::Value = serde_json::from_str(object).expect("valid JSON");
            assert_eq!(value["note"][0], expected.as_str(), "{text}");
            assert!(
                object.starts_with("{\"n\" : 1.50, \"note\":[ \"") && object.ends_with("\" ]}")
            );
            assert_eq!(rest, "[]");
            as_json += 1;
        }
    }
    assert!(found > 1000 && as_json > 2000, "{found} {as_json}");
}

#[test]
fn ordinary_text_is_read_in_json_as_outside() {
    for (_, texts) in ordinary(SEED) {
        for text in texts {
            if !text.trim_start().starts_with(['{', '[']) {
                assert_eq!(redact_text(None, &text), mask::redact(&text));
            }
        }
    }
}
