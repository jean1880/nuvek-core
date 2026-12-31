/// A made-up secret: its full text, and the filled-in parts that must not survive.
#[derive(Debug, PartialEq)]
pub struct Example {
    pub text: String,
    pub secrets: Vec<String>,
}

/// Returns the characters a class name stands for.
fn alphabet(class: &str) -> Option<&'static str> {
    Some(match class {
        "alnum" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "alpha" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "upper" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "digit" => "0123456789",
        "hex" => "0123456789abcdef",
        "url" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        "b64" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        "base32" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
        "bech32" => "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L",
        _ => return None,
    })
}

/// Fills each `<class:length>` of a template with characters that `pick` draws from its alphabet.
pub fn fill(
    template: &str,
    mut pick: impl FnMut(&str, usize) -> String,
) -> Result<Example, String> {
    let bad = || format!("the example {template:?} has a bad part");
    let mut text = String::new();
    let mut secrets = Vec::new();
    let mut rest = template;
    while let Some((before, tail)) = rest.split_once('<') {
        let (part, after) = tail.split_once('>').ok_or_else(bad)?;
        let (class, length) = part.split_once(':').ok_or_else(bad)?;
        let length: usize = length.parse().map_err(|_| bad())?;
        let filled = if (class, length) == ("uuid", 36) {
            [8, 4, 4, 4, 12]
                .map(|n| pick("0123456789abcdef", n))
                .join("-")
        } else {
            pick(alphabet(class).ok_or_else(bad)?, length)
        };
        text.push_str(before);
        text.push_str(&filled);
        secrets.push(filled);
        rest = after;
    }
    text.push_str(rest);
    Ok(Example { text, secrets })
}
