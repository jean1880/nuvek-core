use super::*;
use nuvek_core::scrub::mask::structured::redact_text;
use regex::Regex;

const WINDOW: usize = 8;

/// Text that `redact` takes for a secret and `mask` leaves alone on purpose, and where to break it.
struct Exception {
    name: &'static str,
    shape: &'static str,
    broken_at: fn(&str) -> Option<usize>,
}

/// Returns where the base64 lines start that `mask` takes for the last part of a private key.
fn start_of_key_tail(found: &str) -> Option<usize> {
    let tail = r"(?:[A-Za-z0-9+/=]{16,}(?:[\r\n]|\\[rn])(?:[A-Za-z0-9+/=]*(?:[\r\n]|\\[rn])+[ \t]*|[ \t]+)*)?[A-Za-z0-9+/=]*-----END";
    let tail = Regex::new(tail).expect("a valid shape");
    tail.find(found)
        .map(|tail| tail.start())
        .filter(|start| *start > 0)
}

/// Returns every deliberate exception, each of which has a shape that ordinary words have too.
fn exceptions() -> [Exception; 4] {
    [
        Exception {
            name: "sk- inside a longer word",
            shape: "[0-9_-]sk-",
            broken_at: |_| Some(2),
        },
        Exception {
            name: "a Slack prefix before words",
            shape: "xox[abeoprs]-[0-9A-Za-z-]{10,}",
            broken_at: |found| {
                let body = found[5..].trim_start_matches(|c: char| c.is_ascii_alphabetic());
                let token = body.starts_with(|c: char| c.is_ascii_digit()) && body.len() > 9;
                (!token).then_some(1)
            },
        },
        Exception {
            name: "SK and hexadecimal digits as a part of a longer word",
            shape: "[0-9_-]?SK[A-Fa-f0-9]{32}[A-Za-z0-9_+/=~.:-]*",
            broken_at: |found| (found.len() > 34).then_some(found.find('S')? + 1),
        },
        Exception {
            name: "words before the last part of a private key",
            shape: r"(?:[A-Za-z0-9+/=\s]|\\[rn])+-----END (?:[A-Z0-9]+ )*PRIVATE KEY",
            broken_at: start_of_key_tail,
        },
    ]
}

/// Returns a text in which no deliberate exception looks like a secret, and the names of those it had.
fn without_exceptions(text: &str) -> (String, Vec<&'static str>) {
    let mut out = text.to_string();
    let mut names = Vec::new();
    for exception in exceptions() {
        let shape = Regex::new(exception.shape).expect("a valid shape");
        let next = |text: &str| {
            let mut found = shape.find_iter(text);
            found.find_map(|found| Some(found.start() + (exception.broken_at)(found.as_str())?))
        };
        while let Some(at) = next(&out) {
            out.insert(at, '|');
            names.push(exception.name);
        }
    }
    names.dedup();
    (out, names)
}

/// Returns whether any eight characters in a row of a secret are in a text.
fn shows(text: &str, secret: &str) -> bool {
    let windows = secret.as_bytes().windows(WINDOW);
    windows
        .filter_map(|window| std::str::from_utf8(window).ok())
        .any(|window| text.contains(window))
}

/// Draws one item of a list.
fn one<'a, T>(r: &mut Rng, items: &'a [T]) -> &'a T {
    &items[(r.draw() % items.len() as u64) as usize]
}

/// Returns a made-up text of markers, secrets and plain pieces, and the secrets in it.
fn soup(r: &mut Rng, fakes: &[Fake]) -> (String, Vec<String>) {
    const PIECES: &[&str] = &[
        " ",
        " ",
        " ",
        "\n",
        "\n",
        "\r\n",
        "\r",
        "\t",
        "\"",
        "'",
        ":",
        "=",
        ": ",
        ",",
        "{",
        "}",
        "[",
        "]",
        "-",
        "_",
        ".",
        "/",
        "\\",
        "\\n",
        "\\\"",
        "%3D",
        "é",
        "****",
        "password",
        "password: ",
        "password=",
        "api_key=",
        "Cookie: ",
        "cookie: sid=",
        "name",
        "key",
        "Basic ",
        "Authorization: ",
        "Bearer ",
        "--token ",
        "--password",
        "curl -u a:",
        "curl -b ",
        "mysql -p",
        "https://u:",
        "@example.com/",
        "ghp_",
        "sk-",
        "xoxb-",
        "xoxo-from-",
        "AKIA",
        "SK",
        "eyJ",
        "key-",
        "-us1",
        "-----",
        "-----BEGIN ",
        "-----END ",
        "PRIVATE KEY-----",
        "CERTIFICATE-----",
        "# ",
        "true",
        "7",
    ];
    let (mut text, mut secrets) = (String::new(), Vec::new());
    for _ in 0..1 + r.draw() % 9 {
        match r.draw() % 8 {
            0 => {
                let fake = one(r, fakes);
                text.push_str(&fake.text);
                secrets.extend(fake.secrets.clone());
            }
            1 => {
                let atom = r.alnum(24);
                text.push_str(&atom);
                secrets.push(atom);
            }
            2 => {
                let line = r.b64(64);
                text.push_str(&line);
                text.push('\n');
                secrets.push(line);
            }
            3 => {
                let edge = one(
                    r,
                    &[
                        concat!("-----BEG", "IN PRIVATE KEY-----\n"),
                        concat!("-----E", "ND PRIVATE KEY-----"),
                    ],
                );
                text.push_str(edge);
            }
            _ => text.push_str(one(r, PIECES)),
        }
    }
    (text, secrets)
}

/// Returns a made-up JSON value whose names and strings are soups.
fn json_soup(
    r: &mut Rng,
    fakes: &[Fake],
    secrets: &mut Vec<String>,
    depth: u64,
) -> serde_json::Value {
    const NAMES: &[&str] = &[
        "a",
        "note",
        "key",
        "password",
        "max_tokens",
        "Cookie",
        "sort_key",
    ];
    match r.draw() % (3 + depth) {
        0 => serde_json::Value::from(r.draw() % 1000),
        1 | 2 => {
            let (text, more) = soup(r, fakes);
            secrets.extend(more);
            text.into()
        }
        3 => {
            let inner = json_soup(r, fakes, secrets, depth - 1);
            inner.to_string().into()
        }
        kind => {
            let values: Vec<_> = (0..r.draw() % 4)
                .map(|_| json_soup(r, fakes, secrets, depth - 1))
                .collect();
            if kind % 2 == 0 {
                return values.into();
            }
            let named = values.into_iter().map(|value| {
                let name = if r.draw() % 6 == 0 {
                    let (name, more) = soup(r, fakes);
                    secrets.extend(more);
                    name
                } else {
                    (*one(r, NAMES)).to_string()
                };
                (name, value)
            });
            serde_json::Value::Object(named.collect())
        }
    }
}

/// Checks that `mask` hides each secret that `redact` hides, and counts the secrets and the exceptions.
fn compare(text: &str, secrets: &[String], seen: &mut HashSet<&'static str>) -> usize {
    let by_redact = redact(text);
    let hidden: Vec<&String> = secrets
        .iter()
        .filter(|secret| shows(text, secret) && !shows(&by_redact, secret))
        .collect();
    if hidden.is_empty() {
        return 0;
    }
    for out in [mask::redact(text), redact_text(None, text)] {
        for secret in hidden.iter().filter(|secret| shows(&out, secret)) {
            let (plain, names) = without_exceptions(text);
            assert!(
                !names.is_empty() && shows(&redact(&plain), secret),
                "only redact hides {secret:?}\nin   {text:?}\nredact {by_redact:?}\nmask   {out:?}"
            );
            seen.extend(names);
        }
    }
    hidden.len()
}

#[test]
fn whatever_redact_hides_mask_hides_too() {
    let mut r = Rng::new(SEED, "differential");
    let fakes: Vec<Fake> = kinds()
        .into_iter()
        .flat_map(|(_, generate)| [generate(&mut r), generate(&mut r)])
        .collect();
    let (mut plain, mut json, mut seen) = (0, 0, HashSet::new());
    for _ in 0..30_000 {
        let (text, secrets) = soup(&mut r, &fakes);
        plain += compare(&text, &secrets, &mut seen);
    }
    for _ in 0..15_000 {
        let mut secrets = Vec::new();
        let roots: Vec<String> = (0..1 + r.draw() % 2)
            .map(|_| json_soup(&mut r, &fakes, &mut secrets, 3).to_string())
            .collect();
        json += compare(&roots.join("\n"), &secrets, &mut seen);
    }
    println!("{plain} secrets in text, {json} in JSON; exceptions seen: {seen:?}");
    assert!(plain > 10_000 && json > 5_000, "{plain} {json}");
}

#[test]
fn each_exception_is_left_alone_by_mask_only() {
    let mut names: HashSet<&str> = exceptions()
        .iter()
        .map(|exception| exception.name)
        .collect();
    for (name, text) in [
        (
            "sk- inside a longer word",
            "mask_sk-learn-and-other-long-package-names",
        ),
        ("a Slack prefix before words", "label: xoxo-from-all-of-us"),
        (
            "SK and hexadecimal digits as a part of a longer word",
            concat!("SK01234567", "89abcdef0123456789abcdef01"),
        ),
        (
            "words before the last part of a private key",
            "see the words before\n-----END SHORT PRIVATE KEY",
        ),
    ] {
        let text = text.replace("PRIVATE KEY", "PRIVATE KEY-----");
        let words = text.split("-----").next().expect("a first part");
        assert!(!redact(&text).starts_with(words), "{name}");
        assert!(mask::redact(&text).starts_with(words), "{name}");
        assert_eq!(without_exceptions(&text).1, [name]);
        assert!(names.remove(name), "{name}");
    }
    assert!(names.is_empty(), "{names:?}");
}
