use super::pem::without_keys;
use super::structured::Name;
use super::{
    apply_edits, credential_args, find_assignments, find_auth_schemes, find_header_values,
    find_secrets, is_masked, known_program, Edit, Rules, AUTH_SCHEMES, LINE_ENDS,
};

const MARKS: [char; 3] = [':', '=', '>'];
const AUTHORIZATION: &str = "authorization";

/// Returns the programs named in a text whose options may carry credentials.
pub(super) fn programs_in(text: &str) -> impl Iterator<Item = &'static str> + '_ {
    text.split_whitespace().filter_map(known_program)
}

/// What the strings of a list read so far say about the next one.
#[derive(Default)]
pub(super) struct Arguments {
    pub(super) option: Option<Name>,
    pub(super) programs: Vec<&'static str>,
    before: String,
    about_auth: bool,
}

impl Arguments {
    /// Starts a list of arguments for some programs.
    pub(super) fn of(programs: Vec<&'static str>) -> Self {
        Self {
            programs,
            ..Self::default()
        }
    }

    /// Masks in the next string what the strings before it make a secret.
    pub(super) fn mask_next(&mut self, rules: &Rules, text: &str) -> String {
        let clean = without_keys(text);
        let mut edits = self.find(&clean);
        self.read(text);
        if edits.is_empty() {
            return text.to_owned();
        }
        let mut at = 0;
        for line in clean.split_inclusive(LINE_ENDS) {
            let first = edits.len();
            find_secrets(rules, line.trim_end_matches(LINE_ENDS), &mut edits);
            for edit in &mut edits[first..] {
                edit.start += at;
                edit.end += at;
            }
            at += line.len();
        }
        apply_edits(&clean, edits)
    }

    /// Finds in the next string what the strings before it make a secret.
    fn find(&self, text: &str) -> Vec<Edit> {
        let mut edits = Vec::new();
        for program in &self.programs {
            for (word, start, end) in credential_args(program, &[&self.before, text]) {
                if word == 1 && !is_masked(&text[start..end]) {
                    edits.push(Edit::of(text, start, end));
                }
            }
        }
        self.find_marked(text, &mut edits);
        edits
    }

    /// Returns whether the next value, a number, is a secret.
    pub(super) fn hides_number(&mut self, number: &str) -> bool {
        let option = self.option.take();
        let found = !self.find(number).is_empty();
        self.read(number);
        found || option.is_some_and(|name| name.is_secret())
    }

    /// Finds the value of a name, a header or a scheme that the string before ends with.
    fn find_marked(&self, text: &str, edits: &mut Vec<Edit>) {
        let before = self.before.trim_end();
        let before = &before[before.rfind(LINE_ENDS).map_or(0, |end| end + 1)..];
        let lower = before.to_ascii_lowercase();
        let scheme = AUTH_SCHEMES.iter().any(|scheme| lower.ends_with(scheme));
        if !scheme && !before.ends_with(MARKS) {
            return;
        }
        let about = if self.about_auth { AUTHORIZATION } else { "" };
        let value = text.split(LINE_ENDS).next().unwrap_or_default();
        let line = format!("{about} {before} {value}");
        let at = line.len() - value.len();
        let mut found = Vec::new();
        find_auth_schemes(&line, &mut found);
        find_header_values(&line, &mut found);
        find_assignments(&line, &mut found);
        for edit in found.iter().filter(|edit| edit.end > at) {
            edits.push(Edit::of(text, edit.start.max(at) - at, edit.end - at));
        }
    }

    /// Reads a string that comes before the next one.
    fn read(&mut self, text: &str) {
        for program in programs_in(text) {
            if !self.programs.contains(&program) {
                self.programs.push(program);
            }
        }
        self.about_auth |= text.to_ascii_lowercase().contains(AUTHORIZATION);
        let marks = !text.is_empty() && text.chars().all(|c| MARKS.contains(&c));
        if !marks || self.before.ends_with(MARKS) {
            self.before.clear();
        }
        self.before.push_str(text);
    }
}

#[cfg(test)]
mod tests {
    use super::super::redact;
    use super::super::structured::redact_text;
    use serde_json::Value;

    /// Masks JSON text that stands under no name.
    fn clean(text: &str) -> String {
        redact_text(None, text)
    }

    /// Returns a JSON list of texts.
    fn list_of(words: &[&str]) -> String {
        Value::from(words.to_vec()).to_string()
    }

    #[test]
    fn a_value_after_a_secret_option_is_masked_unless_it_is_an_option() {
        for name in ["--api-key", "--token", "--password", "--sort-key"] {
            for value in ["-Zq9Wm2Kx7Lp4", "--Zq9Wm2Kx7Lp4", "--Zq9Wm2=Kx7Lp4"] {
                let out = clean(&format!(r#"["{name}","{value}","words"]"#));
                assert_eq!(out, format!(r#"["{name}","****7Lp4","words"]"#));
            }
            for option in ["--verbose", "-v", "--http2", "--log-level=debug"] {
                let text = format!(r#"["{name}","{option}","words"]"#);
                assert_eq!(clean(&text), text);
            }
        }
        for (text, expected) in [
            (
                concat!(r#"["--token","--pass"#, r#"word=Zq9Wm2Kx7Lp4"]"#),
                concat!(r#"["--token","--pass"#, r#"word=****7Lp4"]"#),
            ),
            (
                r#"["--token",12345678,12345678]"#,
                r#"["--token","****5678",12345678]"#,
            ),
            (
                r#"["--max-tokens",-1,"--count",12]"#,
                r#"["--max-tokens",-1,"--count",12]"#,
            ),
        ] {
            assert_eq!(clean(text), expected);
        }
    }

    /// Returns the arguments of made-up commands, each with one secret.
    fn commands() -> Vec<Vec<&'static str>> {
        const S: &str = "Zq9Wm2Kx7Lp4";
        let mut commands = Vec::new();
        for option in ["-u", "-U", "--user", "--proxy-user", "-su"] {
            commands.push(vec!["curl", option, "user:Zq9Wm2Kx7Lp4", "x.test"]);
        }
        for option in ["-b", "--cookie", "-sSb"] {
            commands.push(vec!["curl", option, "sid=Zq9Wm2Kx7Lp4", "x.test"]);
        }
        for header in [
            "Authorization: Custom Zq9Wm2Kx7Lp4",
            "Cookie: a=Zq9Wm2Kx7Lp4",
            "X-Api-Key: Zq9Wm2Zq9Wm2",
        ] {
            commands.push(vec!["curl", "-H", header, "x.test"]);
            commands.push(vec!["curl", "--header", header, "x.test"]);
        }
        commands.extend([
            vec!["curl", "-uuser:Zq9Wm2Kx7Lp4"],
            vec!["curl", "-bsid=Zq9Wm2Kx7Lp4"],
            vec!["curl", "-HX-Api-Key: Zq9Wm2Zq9Wm2"],
            vec!["curl", "--user=user:Zq9Wm2Kx7Lp4"],
            vec!["curl", concat!("--coo", "kie=sid=Zq9Wm2Kx7Lp4")],
            vec!["curl", concat!("--header=Coo", "kie: sid=Zq9Wm2Kx7Lp4")],
            vec!["curl", "--oauth2-bearer", S],
            vec!["curl", "--oauth2-bearer=Zq9Wm2Zq9Wm2"],
            vec!["curl", concat!("https://user:Zq9Wm2Kx7Lp4", "@x.test/")],
            vec!["wget", "--password", S, "x.test"],
            vec![
                "wget",
                concat!("--http-pass", "word=Zq9Wm2Kx7Lp4"),
                "x.test",
            ],
            vec!["wget", "--ftp-password", S, "x.test"],
            vec!["wget", "--proxy-password", S, "x.test"],
            vec!["mysql", "-pZq9Wm2Kx7Lp4", "db"],
            vec!["mariadb", concat!("--pass", "word=Zq9Wm2Kx7Lp4"), "db"],
            vec!["mysqldump", "-u", "root", "-pZq9Wm2Kx7Lp4"],
            vec!["sshpass", "-p", S, "ssh", "-p", "22"],
            vec!["sshpass", "-pZq9Wm2Kx7Lp4", "ssh"],
            vec!["tool", "--token", S, "next"],
            vec!["tool", "--client-secret", "-Zq9Wm2Zq9Wm2", "next"],
            vec!["tool", concat!("--api-", "key=Zq9Wm2Zq9Wm2"), "next"],
            vec!["tool", "API_KEY=", S, "next"],
            vec!["tool", "API_KEY", "=", S, "next"],
            vec!["tool", "Bearer", S, "next"],
            vec!["tool", "Authorization:", "Bearer", S],
            vec!["tool", "Authorization: Basic", S],
            vec!["tool", "X-Api-Key:", S],
            vec!["tool", concat!("gh", "p_Zq9Wm2Kx7Lp4Zq9Wm2Kx7Lp4"), "next"],
        ]);
        commands
    }

    /// Returns the command that a list of arguments stands for.
    fn in_shell(words: &[&str]) -> String {
        let quoted = words.iter().map(|word| {
            if word.contains([' ', '|', ';', '&']) && !word.ends_with(" Basic") {
                format!("'{word}'")
            } else {
                (*word).to_string()
            }
        });
        quoted.collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn a_list_of_arguments_hides_what_the_command_as_text_hides() {
        const SECRET: &str = "Zq9Wm2";
        for command in commands() {
            for before in [
                &[][..],
                &["sudo"],
                &["sudo", "-u", "www"],
                &["env", "A=b"],
                &["timeout", "5", "sudo"],
            ] {
                let words = [before, &command].concat();
                let shell = in_shell(&words);
                let text = redact(&shell);
                assert!(!text.contains(SECRET), "{shell}: {text}");
                let list = clean(&list_of(&words));
                assert!(!list.contains(SECRET), "{shell}: {list}");
                let shown: Vec<String> = serde_json::from_str(&list).unwrap();
                let shown: Vec<&str> = shown.iter().map(|word| &**word).collect();
                if !shell.contains("tool ") {
                    assert_eq!(in_shell(&shown), text, "{shell}");
                }
            }
            let (program, rest) = (command[0], list_of(&command[1..]));
            for program in [program.to_string(), format!("/usr/bin/{program}")] {
                for text in [
                    format!("[\"{program}\",{}", &rest[1..]),
                    format!("{{\"command\":\"{program}\",\"args\":{rest}}}"),
                    format!("{{\"args\":{rest},\"n\":{{}},\"command\":\"sudo {program}\"}}"),
                ] {
                    let out = clean(&text);
                    assert!(!out.contains(SECRET), "{text}: {out}");
                }
            }
        }
    }

    #[test]
    fn a_list_hides_whatever_random_arguments_hide_as_text() {
        const WORDS: &[&str] = &[
            "curl",
            "wget",
            "mysql",
            "sshpass",
            "sudo",
            "tool",
            "-u",
            "-b",
            "-H",
            "-p",
            "-s",
            "-v",
            "--cookie",
            "--user",
            "--token",
            "--password",
            "--verbose",
            "--header",
            "x.test",
            "Bearer",
            "X-Api-Key:",
            "API_KEY=",
            "API_KEY",
            "=",
            "|",
            ";",
            "{}",
        ];
        const SHAPES: &[&str] = &[
            "@",
            "-@",
            "-p@",
            "u:@",
            "a=@",
            "-bs=@",
            "X-Api-Key: @",
            "-uu:@",
        ];
        let mut seed = 0xa59_u64;
        let mut draw = |n: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        };
        let mut hidden = 0;
        for _ in 0..30_000 {
            let mut secrets = Vec::new();
            let words: Vec<String> = (0..2 + draw(7))
                .map(|n| {
                    if draw(3) > 0 {
                        return WORDS[draw(WORDS.len())].to_string();
                    }
                    let secret = format!("Zq{n}Wm2Kx7Lp4");
                    let word = SHAPES[draw(SHAPES.len())].replace('@', &secret);
                    secrets.push((n, secret));
                    word
                })
                .collect();
            let words: Vec<&str> = words.iter().map(|word| &**word).collect();
            let text = redact(&in_shell(&words));
            let list = clean(&list_of(&words));
            for (n, secret) in secrets {
                let header = words[..n].iter().rposition(|word| *word == "X-Api-Key:");
                let past_its_value = header.is_some_and(|at| at + 1 < n);
                if text.contains(&*secret) || past_its_value {
                    continue;
                }
                hidden += 1;
                assert!(!list.contains(&*secret), "{words:?}\n{text}\n{list}");
            }
        }
        assert!(hidden > 10_000, "{hidden}");
    }

    #[test]
    fn a_secret_that_goes_beyond_the_value_before_it_is_masked_whole() {
        let body = "MIIEow+/".repeat(8);
        let key = format!("-----BEGIN PRIVATE KEY-----\n{body}\n{body}");
        let out = clean(&list_of(&["sid", "API_KEY=", &key]));
        assert!(!out.contains("MIIE"), "{out}");
        let bot = format!("1234567890:AA{}", "Zq9Wm2Kx7Lp".repeat(3));
        let out = clean(&list_of(&["Bearer", &bot]));
        assert!(!out.contains("Zq9Wm2Kx"), "{out}");
    }

    #[test]
    fn lists_that_hold_no_credentials_keep_their_words() {
        for text in [
            r#"["--sort-key","created_at"]"#,
            r#"["docker","run","-p3306:3306","mysql"]"#,
            r#"["ssh","-p","2222","-b","a=b"]"#,
            r#"["curl","-s","-o","out=1","https://x.test"]"#,
            r#"{"image":"mysql:8","ports":["3306:3306"],"args":["--verbose"]}"#,
            r#"["Name:","Ada","Basic","plan details"]"#,
        ] {
            assert_eq!(clean(text), text);
        }
    }
}
