#![cfg(feature = "scrub")]

#[path = "score/differential.rs"]
mod differential;
#[path = "../src/scrub/example.rs"]
mod example;
#[path = "score/json.rs"]
mod json;
#[path = "score/stream.rs"]
mod stream;
#[path = "score/weak.rs"]
mod weak;

use base64::Engine;
use nuvek_core::scrub::{mask, redact, redact_config};
use std::collections::HashSet;
use std::fmt::Write;

const RULES_FILE: &str = include_str!("../src/scrub/secret-rules.toml");

const SEED: u64 = 0x5C0E_2026;
const INSTANCES: usize = 4;
const PLACEHOLDER: &str = "«REDACTED-SECRET»";

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGIT: &str = "0123456789";
const HEX: &str = "0123456789abcdef";
const BECH32: &str = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";

const BASELINE: &[(&str, usize, usize)] = &[
    ("github ghp", 36, 36),
    ("github gho", 36, 36),
    ("github ghu", 36, 36),
    ("github ghs", 36, 36),
    ("github ghr", 36, 36),
    ("sk alphanumeric", 36, 36),
    ("sk url-safe", 36, 36),
    ("google api", 36, 36),
    ("aws access key id", 36, 36),
    ("slack xoxb", 36, 36),
    ("slack xoxa", 36, 36),
    ("slack xoxp", 36, 36),
    ("slack xoxr", 36, 36),
    ("slack xoxs", 36, 36),
    ("jwt", 36, 36),
    ("discord webhook", 36, 36),
    ("discordapp webhook", 36, 36),
    ("pem rsa", 36, 36),
    ("pem ec", 36, 36),
    ("pem openssh", 36, 36),
    ("pem encrypted", 36, 36),
    ("pem plain", 36, 36),
    ("pem cut off", 36, 36),
    ("pgp private key block", 36, 36),
    ("github fine-grained pat", 36, 36),
    ("gitlab pat", 36, 36),
    ("gitlab runner", 36, 36),
    ("stripe secret", 36, 36),
    ("stripe restricted", 36, 36),
    ("stripe webhook secret", 36, 36),
    ("npm", 36, 36),
    ("pypi", 36, 36),
    ("hugging face", 36, 36),
    ("anthropic", 36, 36),
    ("sendgrid", 36, 36),
    ("twilio api key", 36, 36),
    ("digitalocean pat", 36, 36),
    ("shopify access token", 36, 36),
    ("telegram bot", 36, 36),
    ("age secret key", 36, 36),
    ("azure client secret", 36, 36),
    ("azure storage key", 0, 8),
    ("cloudflare api token", 0, 8),
    ("vault service token", 36, 36),
    ("docker pat", 36, 36),
    ("postman", 36, 36),
    ("atlassian", 36, 36),
    ("databricks", 36, 36),
    ("linear", 36, 36),
    ("slack app token", 36, 36),
    ("slack webhook", 36, 36),
    ("grafana service account", 36, 36),
    ("mailgun", 36, 36),
    ("github ghp cut short", 0, 8),
    ("assignment", 0, 32),
    ("spaced assignment", 0, 28),
    ("colon-equals assignment", 0, 4),
    ("arrow assignment", 0, 4),
    ("json member", 0, 36),
    ("unquoted passphrase", 0, 4),
    ("password flag", 0, 4),
    ("quoted flag passphrase", 0, 4),
    ("lone bearer", 0, 4),
    ("basic authorization", 0, 32),
    ("api key header", 0, 32),
    ("cookie header", 0, 32),
    ("url password", 0, 32),
    ("curl user option", 0, 4),
    ("mysql password option", 0, 4),
    ("sshpass password option", 0, 4),
    ("wget password option", 0, 36),
];

const MASK_MISSES: &[(&str, usize)] = &[
    ("azure storage key", 8),
    ("cloudflare api token", 8),
    ("arrow assignment", 28),
    ("json member", 32),
    ("curl user option", 16),
    ("mysql password option", 16),
    ("sshpass password option", 16),
];

/// A small seeded generator (SplitMix64).
struct Rng(u64);

impl Rng {
    /// Seeds a generator from the run seed and a name.
    fn new(seed: u64, name: &str) -> Self {
        Self(name.bytes().fold(seed ^ 0xCBF2_9CE4_8422_2325, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3)
        }))
    }

    /// Returns the next number.
    fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns `len` characters drawn from `alphabet`.
    fn pick(&mut self, alphabet: &str, len: usize) -> String {
        let chars: Vec<char> = alphabet.chars().collect();
        (0..len)
            .map(|_| chars[(self.draw() % chars.len() as u64) as usize])
            .collect()
    }

    /// Returns `len` letters and digits.
    fn alnum(&mut self, len: usize) -> String {
        self.pick(&[UPPER, LOWER, DIGIT].concat(), len)
    }

    /// Returns `len` characters of the URL-safe alphabet.
    fn url_safe(&mut self, len: usize) -> String {
        self.pick(&[UPPER, LOWER, DIGIT, "-_"].concat(), len)
    }

    /// Returns `len` digits.
    fn digits(&mut self, len: usize) -> String {
        self.pick(DIGIT, len)
    }

    /// Returns `len` lower-case hexadecimal digits.
    fn hex(&mut self, len: usize) -> String {
        self.pick(HEX, len)
    }

    /// Returns `len` characters of the standard base64 alphabet.
    fn b64(&mut self, len: usize) -> String {
        self.pick(&[UPPER, LOWER, DIGIT, "+/"].concat(), len)
    }

    /// Returns `len` random bytes.
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.draw() as u8).collect()
    }
}

/// A made-up key: its full text, and the parts of it that must not survive.
#[derive(Debug, PartialEq)]
struct Fake {
    text: String,
    secrets: Vec<String>,
}

/// Builds a key from a public prefix and a secret body.
fn key(prefix: &str, secret: String) -> Fake {
    Fake {
        text: format!("{prefix}{secret}"),
        secrets: vec![secret],
    }
}

/// Builds a private key block, optionally cut off before its END line.
fn pem(r: &mut Rng, label: &str, cut_off: bool) -> Fake {
    let lines: Vec<String> = (0..4).map(|_| r.b64(64)).collect();
    let edge = |word: &str| format!("-----{word} {label}-----");
    let mut text = format!("{}\n{}", edge("BEGIN"), lines.join("\n"));
    if !cut_off {
        let _ = write!(text, "\n{}", edge("END"));
    }
    Fake {
        text,
        secrets: lines,
    }
}

/// Builds a JSON web token, whose payload and signature are the secret.
fn jwt(r: &mut Rng) -> Fake {
    let header = format!("ey{}{}", "J", r.alnum(33));
    let secret = format!("ey{}{}.{}", "J", r.url_safe(60), r.url_safe(43));
    key(&format!("{header}."), secret)
}

type Generator = fn(&mut Rng) -> Fake;

/// Returns every kind of key with the function that fakes it.
fn kinds() -> Vec<(&'static str, Generator)> {
    vec![
        ("github ghp", |r| key(&["gh", "p_"].concat(), r.alnum(36))),
        ("github gho", |r| key(&["gh", "o_"].concat(), r.alnum(36))),
        ("github ghu", |r| key(&["gh", "u_"].concat(), r.alnum(36))),
        ("github ghs", |r| key(&["gh", "s_"].concat(), r.alnum(36))),
        ("github ghr", |r| key(&["gh", "r_"].concat(), r.alnum(36))),
        ("sk alphanumeric", |r| {
            key(&["s", "k-"].concat(), r.alnum(48))
        }),
        ("sk url-safe", |r| {
            let body = format!("{}_{}-{}", r.alnum(10), r.url_safe(30), r.alnum(10));
            key(&["s", "k-proj-"].concat(), body)
        }),
        ("google api", |r| {
            key(&["AI", "za"].concat(), r.url_safe(35))
        }),
        ("aws access key id", |r| {
            key(
                &["AK", "IA"].concat(),
                r.pick(&[UPPER, "234567"].concat(), 16),
            )
        }),
        ("slack xoxb", |r| slack(r, "b")),
        ("slack xoxa", |r| slack(r, "a")),
        ("slack xoxp", |r| slack(r, "p")),
        ("slack xoxr", |r| slack(r, "r")),
        ("slack xoxs", |r| slack(r, "s")),
        ("jwt", jwt),
        ("discord webhook", |r| webhook(r, "discord.com")),
        ("discordapp webhook", |r| webhook(r, "discordapp.com")),
        ("pem rsa", |r| pem(r, "RSA PRIVATE KEY", false)),
        ("pem ec", |r| pem(r, "EC PRIVATE KEY", false)),
        ("pem openssh", |r| pem(r, "OPENSSH PRIVATE KEY", false)),
        ("pem encrypted", |r| pem(r, "ENCRYPTED PRIVATE KEY", false)),
        ("pem plain", |r| pem(r, "PRIVATE KEY", false)),
        ("pem cut off", |r| pem(r, "PRIVATE KEY", true)),
        ("pgp private key block", |r| {
            pem(r, "PGP PRIVATE KEY BLOCK", false)
        }),
        ("github fine-grained pat", |r| {
            let body = format!("{}_{}", r.alnum(22), r.alnum(59));
            key(&["github", "_pat_"].concat(), body)
        }),
        ("gitlab pat", |r| {
            key(&["gl", "pat-"].concat(), r.url_safe(20))
        }),
        ("gitlab runner", |r| {
            key(&["gl", "rt-"].concat(), r.url_safe(20))
        }),
        ("stripe secret", |r| {
            key(&["s", "k_live_"].concat(), r.alnum(32))
        }),
        ("stripe restricted", |r| {
            key(&["r", "k_live_"].concat(), r.alnum(32))
        }),
        ("stripe webhook secret", |r| {
            key(&["wh", "sec_"].concat(), r.alnum(32))
        }),
        ("npm", |r| key(&["np", "m_"].concat(), r.alnum(36))),
        ("pypi", |r| {
            key(&["py", "pi-AgEIcHlwaS5vcmc"].concat(), r.url_safe(70))
        }),
        ("hugging face", |r| {
            key(&["h", "f_"].concat(), r.pick(&[UPPER, LOWER].concat(), 34))
        }),
        ("anthropic", |r| {
            let body = format!("{}AA", r.url_safe(93));
            key(&["s", "k-ant-api03-"].concat(), body)
        }),
        ("sendgrid", |r| {
            let body = format!("{}.{}", r.url_safe(22), r.url_safe(43));
            key(&["S", "G."].concat(), body)
        }),
        ("twilio api key", |r| key(&["S", "K"].concat(), r.hex(32))),
        ("digitalocean pat", |r| {
            key(&["do", "p_v1_"].concat(), r.hex(64))
        }),
        ("shopify access token", |r| {
            key(&["shp", "at_"].concat(), r.hex(32))
        }),
        ("telegram bot", |r| {
            let id = format!("{}:", r.digits(10));
            key(&id, format!("AA{}", r.url_safe(33)))
        }),
        ("age secret key", |r| {
            key(&["AGE-SECRET", "-KEY-1"].concat(), r.pick(BECH32, 58))
        }),
        ("azure client secret", |r| {
            let body = format!("{}{}Q~{}", r.alnum(3), r.digits(1), r.alnum(34));
            key("", body)
        }),
        ("azure storage key", |r| key("", format!("{}==", r.b64(86)))),
        ("cloudflare api token", |r| key("", r.url_safe(40))),
        ("vault service token", |r| {
            key(&["hv", "s."].concat(), r.url_safe(95))
        }),
        ("docker pat", |r| {
            key(&["dckr", "_pat_"].concat(), r.url_safe(27))
        }),
        ("postman", |r| {
            let body = format!("{}-{}", r.hex(24), r.hex(34));
            key(&["PM", "AK-"].concat(), body)
        }),
        ("atlassian", |r| {
            let body = format!("{}={}", r.url_safe(180), r.pick(HEX, 8).to_uppercase());
            key(&["ATA", "TT3xFfGF0"].concat(), body)
        }),
        ("databricks", |r| key(&["da", "pi"].concat(), r.hex(32))),
        ("linear", |r| key(&["lin", "_api_"].concat(), r.alnum(40))),
        ("slack app token", |r| {
            let body = format!("1-A{}-{}-{}", r.digits(10), r.digits(13), r.hex(64));
            key(&["xa", "pp-"].concat(), body)
        }),
        ("slack webhook", |r| {
            let ids = format!("T{}/B{}/", r.digits(9), r.digits(9));
            let url = format!("https://hooks.{}.com/services/{ids}", "slack");
            key(&url, r.alnum(24))
        }),
        ("grafana service account", |r| {
            let body = format!("{}_{}", r.alnum(32), r.hex(8));
            key(&["gl", "sa_"].concat(), body)
        }),
        ("mailgun", |r| key(&["ke", "y-"].concat(), r.hex(32))),
        ("github ghp cut short", |r| {
            key(&["gh", "p_"].concat(), r.alnum(16))
        }),
        ("assignment", |r| key("DB_PASSWORD=", r.alnum(20))),
        ("spaced assignment", |r| key("db_password = ", r.alnum(20))),
        ("colon-equals assignment", |r| {
            key("api_key := ", r.alnum(20))
        }),
        ("arrow assignment", |r| {
            framed("'password' => '", r.alnum(20), "'")
        }),
        ("json member", |r| {
            framed("{\"password\": \"", r.alnum(20), "\"}")
        }),
        ("unquoted passphrase", |r| key("passphrase: ", words(r))),
        ("password flag", |r| {
            framed("tool --password ", r.alnum(20), " --verbose")
        }),
        ("quoted flag passphrase", |r| {
            framed("tool --api-token '", words(r), "' next")
        }),
        ("lone bearer", |r| key("bearer ", r.alnum(24))),
        ("basic authorization", |r| {
            key("Authorization: Basic ", r.b64(28))
        }),
        ("api key header", |r| key("X-Api-Key: ", r.alnum(24))),
        ("cookie header", |r| key("Cookie: session=", r.alnum(24))),
        ("url password", |r| {
            framed("postgres://app:", r.alnum(20), "@db.example.com/app")
        }),
        ("curl user option", |r| {
            let before = ["curl -u", " alice:"].concat();
            framed(&before, r.alnum(20), " https://example.com")
        }),
        ("mysql password option", |r| {
            framed("mysql -u root -p", r.alnum(20), " db")
        }),
        ("sshpass password option", |r| {
            framed("sshpass -p ", r.alnum(20), " ssh host.example.com")
        }),
        ("wget password option", |r| {
            framed("wget --http-password=", r.alnum(20), " https://example.com")
        }),
    ]
}

/// Builds a fake whose secret has public text on both sides.
fn framed(before: &str, secret: String, after: &str) -> Fake {
    Fake {
        text: format!("{before}{secret}{after}"),
        secrets: vec![secret],
    }
}

/// Returns four made-up words.
fn words(r: &mut Rng) -> String {
    [0; 4].map(|_| r.pick(LOWER, 7)).join(" ")
}

/// Builds a Slack token of the given letter.
fn slack(r: &mut Rng, letter: &str) -> Fake {
    let body = format!("{}-{}-{}", r.digits(12), r.digits(12), r.alnum(24));
    key(&format!("xo{}{letter}-", "x"), body)
}

/// Builds a Discord webhook URL, whose last segment is the secret.
fn webhook(r: &mut Rng, host: &str) -> Fake {
    let prefix = format!("https://{host}/api/webhooks/{}/", r.digits(18));
    key(&prefix, r.url_safe(68))
}

/// Returns every example of the rules file, by rule, placed in every setting.
fn rule_examples(seed: u64) -> Vec<(String, Vec<Placed>)> {
    let file: toml::Table = toml::from_str(RULES_FILE).expect("the rules file is valid");
    let entries = ["own", "gitleaks"].map(|k| file[k].as_array().expect("a list of entries"));
    entries
        .into_iter()
        .flatten()
        .map(|entry| {
            let name = entry["name"].as_str().expect("a name");
            let mut r = Rng::new(seed, name);
            let examples = entry["examples"].as_array().expect("a list of examples");
            let placed = examples.iter().flat_map(|template| {
                let template = template.as_str().expect("an example");
                let made_up = example::fill(template, |alphabet, len| r.pick(alphabet, len));
                let example::Example { text, secrets } = made_up.expect("a valid example");
                place(&Fake { text, secrets })
            });
            (name.to_string(), placed.collect())
        })
        .collect()
}

/// Returns the settings a key is placed in, as the text before and after it.
fn settings(k: &str) -> Vec<(String, String)> {
    let multi_line = k.contains('\n');
    let fixed: &[(&str, &str)] = &[
        ("", ""),
        ("the value is \"", "\" for now"),
        ("use '", "' here"),
        ("VALUE=", "\nnext line"),
        ("api_key: ", "\nnext line"),
        ("see (", "), then stop."),
        ("キーは", "です"),
    ];
    let natural: &[(&str, &str)] = if multi_line {
        &[("{\"data\":\"", "\"}"), ("data: |\n  ", "\nnext: 1")]
    } else {
        &[
            ("GET https://example.com/cb?v=", "&page=2 HTTP/1.1"),
            ("Authorization: Bearer ", "\nAccept: */*"),
        ]
    };
    fixed
        .iter()
        .chain(natural)
        .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
        .collect()
}

/// A fake key in one setting.
#[derive(Debug, PartialEq)]
struct Placed {
    text: String,
    public: Vec<String>,
}

/// Splits a text into what stays public around its secret parts.
fn public_parts(text: &str, secrets: &[String]) -> Vec<String> {
    let mut rest = text;
    let mut public = Vec::new();
    for secret in secrets {
        let (before, after) = rest
            .split_once(secret.as_str())
            .expect("secret is in the text");
        public.push(before.to_string());
        rest = after;
    }
    public.push(rest.to_string());
    public
}

/// Places a fake in every setting, rewriting its newlines where the setting would.
fn place(fake: &Fake) -> Vec<Placed> {
    settings(&fake.text)
        .into_iter()
        .map(|(before, after)| {
            let body = if before.starts_with('{') {
                fake.text.replace('\n', r"\n")
            } else if before.ends_with("  ") {
                fake.text.replace('\n', "\n  ")
            } else {
                fake.text.clone()
            };
            let text = format!("{before}{body}{after}");
            let public = public_parts(&text, &fake.secrets);
            Placed { text, public }
        })
        .collect()
}

/// Returns every placed fake of one kind.
fn corpus(seed: u64, name: &str, generate: Generator) -> Vec<Placed> {
    let mut r = Rng::new(seed, name);
    (0..INSTANCES)
        .flat_map(|_| place(&generate(&mut r)))
        .collect()
}

/// True when the output holds a placeholder and everything else in it is public text, in order.
fn caught(placed: &Placed, out: &str) -> bool {
    let pieces: Vec<&str> = out.split(PLACEHOLDER).collect();
    let [first, middle @ .., last] = pieces.as_slice() else {
        return false;
    };
    let public = &placed.public;
    let end = public.len() - 1;
    if !public[0].starts_with(first) {
        return false;
    }
    let (mut part, mut at) = (0, first.len());
    for piece in middle {
        loop {
            if let Some(found) = public[part][at..].find(piece) {
                at += found + piece.len();
                break;
            }
            if part == end {
                return false;
            }
            (part, at) = (part + 1, 0);
        }
    }
    public[end].ends_with(last) && (part < end || public[end].len() - last.len() >= at)
}

/// Returns ordinary text by category, none of which should change.
fn ordinary(seed: u64) -> Vec<(&'static str, Vec<String>)> {
    let mut r = Rng::new(seed, "ordinary");
    let b64 = base64::engine::general_purpose::STANDARD;
    let owned = |lines: &[&str]| lines.iter().map(ToString::to_string).collect::<Vec<_>>();
    let mut many = |make: &dyn Fn(&mut Rng) -> String| -> Vec<String> {
        (0..10).map(|_| make(&mut r)).collect()
    };
    let git = many(&|r| format!("commit {} (HEAD -> main)", r.hex(40)));
    let uuids = many(&|r| {
        format!(
            "request {}-{}-4{}-a{}-{} finished",
            r.hex(8),
            r.hex(4),
            r.hex(3),
            r.hex(3),
            r.hex(12)
        )
    });
    let digests = many(&|r| format!("image: example/app@sha256:{}", r.hex(64)));
    let integrity = many(&|r| format!("integrity sha256-{}", b64.encode(r.bytes(32))));
    let encoded = many(&|r| {
        let row = format!("{{\"id\":{},\"name\":\"item\",\"ok\":true}}", r.digits(5));
        format!("payload {}", b64.encode(row))
    });
    let blobs = many(&|r| {
        let bytes = r.bytes(60);
        format!("<img src=\"data:image/png;base64,{}\">", b64.encode(bytes))
    });
    let cache_keys = many(&|r| format!("restored cache-key-{} in 2s", r.hex(32)));
    let regions = many(&|r| format!("s3://logs-{}-us-east-1/{}", r.hex(32), r.hex(40)));
    let sparse = many(&|r| {
        let bytes: Vec<u8> = (0..300)
            .map(|_| {
                if r.draw().is_multiple_of(4) {
                    r.draw() as u8
                } else {
                    0
                }
            })
            .collect();
        format!("wasm {}", b64.encode(bytes))
    });
    let shouted = many(&|r| format!("SERIAL {}-{}", r.pick(UPPER, 20), r.pick(UPPER, 12)));
    vec![
        ("cache keys", cache_keys),
        ("bucket names", regions),
        ("base64 of sparse binary", sparse),
        ("serial numbers", shouted),
        (
            "near a new prefix",
            owned(&[
                "npm_config_registry=https://registry.example.com npm_lifecycle_event=build",
                "from huggingface_hub import hf_hub_download, hf_raise_for_status",
                "SELECT s.customer_identifier_reference FROM sales s",
                "const API-VERSION-HEADER = 'API-KEY-NAME-PLACEHOLDER';",
                "TASK_LIVE_CONFIGURATION disk_test_configurationvalues risk_live_monitoringservice",
                "libssl.so.3 xsl.transformation_stylesheet_parameters",
                concat!("the gl", "ft-extension-for-structural-metadata loader"),
                "test_sm_pat_parser and sm_pat_header_length",
                "path=/srv/app/patches/pattern.compiled.matcher",
                "[192.0.2.10]:2222 ssh-ed25519 key added at 12:34:56:AA",
                "version v1.0-rc.1 replaces v1.0-beta",
                "access-production-logs and access-sandbox-metrics dashboards",
                "https://api.telegram.org/bot<token>/getMe",
                "export HF_HOME=/data/hf_cache_directory_for_models",
                "hooks.slack.com/services is the host for incoming webhooks",
                "ASIAPACIFICREGIONHEADQUARTERS",
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
            ]),
        ),
        (
            "commands and declarations",
            owned(&[
                "sort -u names.txt",
                "mkdir -p build/out",
                "git log -p",
                "docker run -u 1000:1000 img",
                "mysql -u root db; mkdir -pall",
                "curl -H 'Accept: text/html' https://example.com",
                "if password == other {",
                "let k = SecretKey::new(); x",
                "let secret_key: Vec<u8> = Vec::new();",
                "fn f(token: String) -> Result<(), E> {",
                "def login(password: str = None) -> bool:",
                "{password: 123, host: example.org}",
                "Basic functionality works. Token budgeting matters.",
            ]),
        ),
        (
            "source code",
            owned(&[
                "let token: TokenKind = lexer.next_token();",
                "const password = form.querySelector('#password').value;",
                "fn private_key_path(dir: &Path) -> PathBuf { dir.join(\"id\") }",
                "if auth == AuthMode::None { return Ok(()); }",
                "self.secret = Secret::from_env(name)?;",
                "api_key: Option<String>,",
                "for (key, value) in headers.iter() { map.insert(key, value); }",
                "def get_token(self) -> str: return self._token",
                "export const skeleton = 'sk-' + 'loading';",
                "cookie: req.cookies.session,",
            ]),
        ),
        (
            "logs",
            owned(&[
                "2026-01-02T03:04:05Z INFO server: listening on 192.0.2.10:8080",
                "auth: failed for user alice from 192.0.2.44 port 51234",
                "WARN token expired, refreshing",
                "passed: 3, failed: 0, skipped: 1",
                "kernel: usb 1-4: new high-speed USB device number 7",
                "GET /api/v1/keys?page=2 200 14ms",
                "ERROR secret: not found in store",
                "compiling nuvek-core v1.1.1",
            ]),
        ),
        (
            "prose",
            owned(&[
                "The password: choose a long one and keep it in a manager.",
                "A bearer token is sent in the Authorization header.",
                "Never paste a private key into an issue.",
                "Keys that start with sk- or ghp_ are recognised by their prefix.",
                "Ask the author: the cookie banner is still broken.",
                "Voilà, la clé est sous le paillasson — 鍵はここです。",
            ]),
        ),
        (
            "hyphenated words",
            owned(&[
                "see the disk-usage-report-for-the-storage-array",
                "a risk-assessment-and-mitigation-plan",
                "the task-runner-configuration-reference-guide",
                "class=\"mask-image-linear-gradient-to-bottom\"",
                "ask-me-anything-session-notes-and-questions",
                "desk-booking-service-integration-tests",
                "branch feature/disk-encryptionmigration2026rollout",
                "host kiosk-frontdesksignagecontroller01",
            ]),
        ),
        (
            "paths and urls",
            owned(&[
                "https://example.com/docs/getting-started#tokens",
                "/usr/share/doc/openssl/README",
                "https://example.com:8443/path@v2",
                "git@example.com:team/project.git",
                "src/auth/token_store.rs:42:7",
                "https://discord.com/channels/1000/2000",
            ]),
        ),
        (
            "configuration",
            owned(&[
                "max_tokens: 4096",
                "password_min_length = 12",
                "token_ttl: 3600",
                "auth: none",
                "secret_name: database-credentials",
                "private: true",
                "PasswordAuthentication no",
                "\"tokenizer\": \"cl100k_base\"",
            ]),
        ),
        (
            "public keys and certificates",
            vec![
                format!(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{} a@example.com",
                    r.b64(43)
                ),
                format!(
                    "-----BEGIN {label}-----\n{}\n-----END {label}-----",
                    r.b64(64),
                    label = "CERTIFICATE"
                ),
                format!(
                    "-----BEGIN {label}-----\n{}\n-----END {label}-----",
                    r.b64(64),
                    label = "PUBLIC KEY"
                ),
            ],
        ),
        ("git hashes", git),
        ("uuids", uuids),
        ("image digests", digests),
        ("integrity hashes", integrity),
        ("base64 of records", encoded),
        ("base64 of binary", blobs),
    ]
}

/// Returns how many fakes `redact` and `redact_config` each caught.
fn score(fakes: &[Placed]) -> (usize, usize) {
    let count = |f: fn(&str) -> String| fakes.iter().filter(|p| caught(p, &f(&p.text))).count();
    (count(redact), count(redact_config))
}

#[test]
fn secret_remover_score() {
    let mut report = String::from("\nfakes caught\n");
    let mut failures = Vec::new();
    let (mut tried, mut plain, mut config) = (0, 0, 0);
    let _ = writeln!(
        report,
        "{:<28}{:>6}{:>8}{:>15}",
        "kind", "tried", "redact", "redact_config"
    );
    let mut names = HashSet::new();
    for (name, generate) in kinds() {
        if !names.insert(name) {
            failures.push(format!("{name}: two kinds share this name"));
        }
        let fakes = corpus(SEED, name, generate);
        let (a, b) = score(&fakes);
        let _ = writeln!(report, "{name:<28}{:>6}{a:>8}{b:>15}", fakes.len());
        tried += fakes.len();
        plain += a;
        config += b;
        match BASELINE.iter().find(|(n, ..)| *n == name) {
            None => failures.push(format!("{name}: no baseline; add (\"{name}\", {a}, {b})")),
            Some(&(_, base_a, base_b)) => {
                for (function, now, before) in [("redact", a, base_a), ("redact_config", b, base_b)]
                {
                    if now < before {
                        failures.push(format!(
                            "{name}: {function} caught {now} of {}, baseline {before}",
                            fakes.len()
                        ));
                    } else if now > before {
                        let _ = writeln!(
                            report,
                            "  better: {function} on {name}, {before} -> {now}; raise the baseline"
                        );
                    }
                }
            }
        }
    }
    let _ = writeln!(report, "{:<28}{tried:>6}{plain:>8}{config:>15}", "total");

    let (mut tried, mut plain, mut config) = (0, 0, 0);
    for (name, fakes) in rule_examples(SEED) {
        let (a, b) = score(&fakes);
        if (a, b) != (fakes.len(), fakes.len()) {
            failures.push(format!(
                "rule {name}: redact caught {a} and redact_config {b} of {}",
                fakes.len()
            ));
        }
        tried += fakes.len();
        plain += a;
        config += b;
    }
    let label = "examples in the rules file";
    let _ = writeln!(report, "{label:<28}{tried:>6}{plain:>8}{config:>15}");

    let _ = writeln!(report, "\nordinary text changed");
    let _ = writeln!(
        report,
        "{:<28}{:>6}{:>8}{:>15}",
        "category", "tried", "redact", "redact_config"
    );
    let mut changes = String::new();
    let (mut tried, mut plain, mut config) = (0, 0, 0);
    for (category, samples) in ordinary(SEED) {
        let (mut a, mut b) = (0, 0);
        for text in &samples {
            let (first, second) = (redact(text), redact_config(text));
            a += usize::from(first != *text);
            b += usize::from(second != *text);
            if first != *text || second != *text {
                let (by, out) = if first == *text {
                    ("redact_config", &second)
                } else if second == *text {
                    ("redact", &first)
                } else {
                    ("both", &second)
                };
                let _ = writeln!(changes, "[{category}, {by}] {text:?} -> {out:?}");
            }
        }
        let _ = writeln!(report, "{category:<28}{:>6}{a:>8}{b:>15}", samples.len());
        tried += samples.len();
        plain += a;
        config += b;
    }
    let _ = writeln!(report, "{:<28}{tried:>6}{plain:>8}{config:>15}", "total");
    println!("{report}\nwhat was changed\n{changes}");

    for (name, ..) in BASELINE {
        if !kinds().iter().any(|(n, _)| n == name) {
            failures.push(format!("{name}: in the baseline but no longer generated"));
        }
    }
    assert!(
        failures.is_empty(),
        "the secret remover score got worse:\n{}",
        failures.join("\n")
    );
}

/// Returns every fake of the scored test, of its own kinds and from the rules file.
fn samples() -> impl Iterator<Item = Placed> {
    let fakes = kinds()
        .into_iter()
        .flat_map(|(name, generate)| corpus(SEED, name, generate));
    fakes.chain(rule_examples(SEED).into_iter().flat_map(|(_, f)| f))
}

/// Returns what `mask::redact` leaves of a text, with its masks written as placeholders.
fn masked(text: &str) -> String {
    placeholders(&mask::redact(text))
}

/// Returns masked text with every mask written as a placeholder.
fn placeholders(masked: &str) -> String {
    let out = masked.replace("[REDACTED PEM BLOCK]", PLACEHOLDER);
    let mut parts = out.split("****");
    let mut rest = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let last_four = part.char_indices().nth(4).map_or(part.len(), |(at, _)| at);
        rest.push_str(PLACEHOLDER);
        rest.push_str(&part[last_four..]);
    }
    rest
}

#[test]
fn mask_score() {
    let mut report = String::from("\nfakes caught by mask::redact\n");
    let mut failures = Vec::new();
    let generated = kinds()
        .into_iter()
        .map(|(name, generate)| (name.to_string(), corpus(SEED, name, generate)));
    let examples = rule_examples(SEED).into_iter();
    for (name, fakes) in generated.chain(examples.map(|(name, f)| (format!("rule {name}"), f))) {
        let mut count = 0;
        for placed in &fakes {
            let out = masked(&placed.text);
            if caught(placed, &out) {
                count += 1;
            } else if caught(placed, &redact(&placed.text)) {
                failures.push(format!("{name}: only redact catches {:?}", placed.text));
            }
        }
        let _ = writeln!(report, "{name:<48}{:>6}{count:>8}", fakes.len());
        let expected = MASK_MISSES
            .iter()
            .find(|(missed, _)| *missed == name)
            .map_or(fakes.len(), |(_, caught)| *caught);
        if count < expected {
            failures.push(format!("{name}: caught {count}, baseline {expected}"));
        }
    }
    let _ = writeln!(report, "\nordinary text changed");
    for (category, samples) in ordinary(SEED) {
        for text in samples {
            let out = mask::redact(&text);
            if out != text {
                let _ = writeln!(report, "[{category}] {text:?} -> {out:?}");
            }
        }
    }
    println!("{report}");
    assert!(
        failures.is_empty(),
        "the mask score got worse:\n{}",
        failures.join("\n")
    );
}

#[test]
fn the_same_seed_gives_the_same_result() {
    let run = |seed| {
        let fakes: Vec<Placed> = kinds()
            .into_iter()
            .flat_map(|(name, generate)| corpus(seed, name, generate))
            .collect();
        let scored = score(&fakes);
        (fakes, ordinary(seed), scored)
    };
    let first = run(SEED);
    assert_eq!(first, run(SEED));
    assert_ne!(first.0, run(SEED + 1).0);
}

#[test]
fn a_partly_removed_key_does_not_count_as_caught() {
    let secrets = ["abcdefghij".to_string()];
    let text = "see (v=abcdefghij), then".to_string();
    let public = public_parts(&text, &secrets);
    let placed = Placed { text, public };
    let ph = PLACEHOLDER;
    for out in [
        format!("see (v={ph}), then"),
        format!("see (v={ph}"),
        format!("{ph}, then"),
    ] {
        assert!(caught(&placed, &out), "should count: {out}");
    }
    for out in [
        format!("see (v={ph}ij), then"),
        format!("see (v=ab{ph}), then"),
        format!("see (v={ph} ij), then"),
        format!("see (v={ph}de{ph}), then"),
        format!("see (v={ph}) cdef"),
        String::new(),
        "see (v=), then".to_string(),
    ] {
        assert!(!caught(&placed, &out), "should not count: {out}");
    }
}
