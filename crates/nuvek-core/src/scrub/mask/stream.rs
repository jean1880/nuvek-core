use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash, RandomState};

use super::pem::Pem;
use super::{redact_line, Rules, LINE_ENDS};

pub const DEFAULT_PER_STREAM_BYTES: usize = 64 * 1024;

pub const DEFAULT_AGGREGATE_BYTES: usize = 4 * 1024 * 1024;

pub const DEFAULT_MAX_STREAMS: usize = 1024;

pub const WITHHELD_NOTICE: &str = "[withheld: text too long to check for secrets]";

const PIECE_BYTES: usize = 4096;

const SPARE_BYTES: usize = 64;

const MORE_REFUSED: usize = 64 * 1024;
const FILTER_WORDS: usize = 128 * 1024;
const FILTER_PROBES: u64 = 6;

const LONG_LINE: usize = 4096;
const JUDGE_SHARE: usize = 32;
const JUDGE_SHARE_LONG: usize = 8;

/// Limits on what the sanitiser may hold, to change one by one from the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    pub per_stream_bytes: usize,
    pub aggregate_bytes: usize,
    pub max_streams: usize,
}

impl Limits {
    /// Sets how many bytes one stream may hold.
    #[must_use]
    pub fn with_per_stream_bytes(mut self, bytes: usize) -> Self {
        self.per_stream_bytes = bytes;
        self
    }

    /// Sets how many bytes all streams together may hold.
    #[must_use]
    pub fn with_aggregate_bytes(mut self, bytes: usize) -> Self {
        self.aggregate_bytes = bytes;
        self
    }

    /// Sets how many streams may hold text at once.
    #[must_use]
    pub fn with_max_streams(mut self, streams: usize) -> Self {
        self.max_streams = streams;
        self
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_stream_bytes: DEFAULT_PER_STREAM_BYTES,
            aggregate_bytes: DEFAULT_AGGREGATE_BYTES,
            max_streams: DEFAULT_MAX_STREAMS,
        }
    }
}

/// What one call made safe to show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Published {
    pub text: String,
    pub replace: bool,
    pub withheld_bytes: usize,
    pub overflowed: bool,
}

/// Marks a withholding for want of room.
fn notice(p: &mut Published) {
    if !p.text.ends_with(WITHHELD_NOTICE) {
        p.text.push_str(WITHHELD_NOTICE);
    }
    p.overflowed = true;
}

/// One stream's state.
#[derive(Default)]
struct Stream {
    rules: Rules,
    pem: Pem,
    line: String,
    cut: usize,
    out_len: usize,
    judged: usize,
    blank: usize,
    discarding: bool,
    sealed: bool,
    carry: Vec<u8>,
}

/// Splits `text` into pieces on character boundaries.
fn pieces(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let mut end = rest.len().min(PIECE_BYTES);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (piece, tail) = rest.split_at(end);
        rest = tail;
        Some(piece)
    })
}

impl Stream {
    /// Returns the bytes this stream holds, by capacity.
    fn retained(&self) -> usize {
        self.pem.retained() + self.line.capacity() + self.carry.capacity()
    }

    /// Input bytes held and not yet published.
    fn uncertain(&self) -> usize {
        self.pem.held() + self.line.len() - self.cut + self.carry.len()
    }

    /// Returns whether nothing is pending.
    fn is_idle(&self) -> bool {
        self.pem.is_idle()
            && !self.discarding
            && !self.sealed
            && self.line.is_empty()
            && self.carry.is_empty()
    }

    fn feed_str(&mut self, text: &str, budget: usize, p: &mut Published) {
        for piece in pieces(text) {
            if self.sealed {
                p.withheld_bytes += piece.len();
                continue;
            }
            let out = self.pem.pass(piece);
            self.lines(&out, budget, p);
            self.enforce(budget, p);
        }
    }

    fn feed_bytes(&mut self, bytes: &[u8], budget: usize, p: &mut Published) {
        for piece in bytes.chunks(PIECE_BYTES) {
            if self.sealed {
                p.withheld_bytes += piece.len();
                continue;
            }
            let (text, carry) = decode(std::mem::take(&mut self.carry), piece);
            self.carry = carry;
            let out = self.pem.pass(&text);
            self.lines(&out, budget, p);
            self.enforce(budget, p);
        }
    }

    /// Gives back memory that holds no text and is more than the text would grow into.
    fn trim(&mut self) {
        let least = |len: usize| 2 * len + SPARE_BYTES;
        if self.line.capacity() > least(self.line.len()) {
            self.line.shrink_to(least(self.line.len()));
        }
        if self.pem.retained() > least(self.pem.retained_least()) {
            self.pem.shrink(self.pem.held() + SPARE_BYTES);
        }
    }

    /// Keeps every buffer within `budget`: empty room goes first, then the line, then base64 lines.
    fn enforce(&mut self, budget: usize, p: &mut Published) {
        if self.retained() <= budget {
            return;
        }
        let least = self.pem.retained_least() + self.line.len() + self.carry.len();
        let spare = budget.saturating_sub(least);
        self.line.shrink_to(self.line.len() + spare / 2);
        self.pem.shrink(spare / 4);
        self.carry.shrink_to_fit();
        if self.retained() <= budget {
            return;
        }
        if !self.line.is_empty() {
            self.overflow_line(0, p);
        }
        if self.retained() > budget {
            let dropped = self.pem.drop_body();
            p.withheld_bytes += dropped.bytes;
            if dropped.bytes > 0 {
                if !dropped.again && !self.discarding {
                    notice(p);
                }
                if dropped.whole_lines {
                    self.reset_line();
                } else {
                    self.discarding = true;
                }
                if dropped.whole_lines && !dropped.again {
                    p.text.push('\n');
                }
            }
        }
        if self.retained() > budget {
            p.withheld_bytes += self.uncertain();
            notice(p);
            *self = Stream {
                sealed: true,
                ..Stream::default()
            };
        }
    }

    /// Drops the current line's unpublished bytes (and `extra` more) and the rest of the line.
    fn overflow_line(&mut self, extra: usize, p: &mut Published) {
        p.withheld_bytes += self.line.len() - self.cut + extra;
        notice(p);
        self.reset_line();
        self.line = String::new();
        self.discarding = true;
    }

    /// Runs the line stage, publishing what is safe.
    fn lines(&mut self, text: &str, budget: usize, p: &mut Published) {
        for piece in text.split_inclusive(LINE_ENDS) {
            let segment = piece.trim_end_matches(LINE_ENDS);
            self.append(segment, budget, p);
            if segment.len() < piece.len() {
                self.end_line(p);
                p.text.push_str(&piece[segment.len()..]);
            }
        }
        self.publish_safe_prefix(p);
    }

    /// Adds `segment` to the line, growing its buffer no further than the budget allows.
    fn append(&mut self, segment: &str, budget: usize, p: &mut Published) {
        if segment.is_empty() {
            return;
        }
        if self.discarding {
            p.withheld_bytes += segment.len();
            return;
        }
        let room = budget.saturating_sub(self.pem.retained_least() + self.carry.len());
        let needed = self.line.len() + segment.len();
        if needed > room {
            self.overflow_line(segment.len(), p);
            return;
        }
        if needed > self.line.capacity() {
            let target = needed.max(self.line.capacity().saturating_mul(2)).min(room);
            self.line.reserve_exact(target - self.line.len());
        }
        if let Some(blank) = segment.rfind([' ', '\t']) {
            self.blank = self.line.len() + blank + 1;
        }
        self.line.push_str(segment);
    }

    fn reset_line(&mut self) {
        self.line.clear();
        self.line.shrink_to(PIECE_BYTES);
        self.cut = 0;
        self.out_len = 0;
        self.judged = 0;
        self.blank = 0;
        self.discarding = false;
    }

    /// Publishes the rest of the current line, which is complete, and starts the next.
    fn end_line(&mut self, p: &mut Published) {
        if !self.discarding {
            let (full, _) = redact_line(&self.rules, &self.line);
            #[cfg(debug_assertions)]
            {
                let published = redact_line(&self.rules, &self.line[..self.cut]).0;
                debug_assert!(
                    full.starts_with(&published),
                    "a published prefix changed: {published:?} vs {full:?}"
                );
            }
            p.text.push_str(full.get(self.out_len..).unwrap_or(&full));
        }
        self.reset_line();
    }

    /// Publishes the line up to its last blank if no rule's decision reaches that blank.
    fn publish_safe_prefix(&mut self, p: &mut Published) {
        if self.discarding {
            return;
        }
        let cut = self.blank;
        let share = match self.line.len() {
            ..=LONG_LINE => JUDGE_SHARE,
            _ => JUDGE_SHARE_LONG,
        };
        if cut <= self.judged || cut - self.judged < self.line.len() / share {
            return;
        }
        self.judged = cut;
        let prefix = &self.line[..cut];
        let (out, open) = redact_line(&self.rules, prefix);
        let blank_kept = out.ends_with(&prefix[cut - 1..]);
        if open || !blank_kept || out.len() < self.out_len || !out.is_char_boundary(self.out_len) {
            return;
        }
        #[cfg(debug_assertions)]
        {
            let published = redact_line(&self.rules, &self.line[..self.cut]).0;
            debug_assert!(out.starts_with(&published), "{published:?} vs {out:?}");
        }
        p.text.push_str(&out[self.out_len..]);
        self.out_len = out.len();
        self.cut = cut;
    }

    /// Ends the stream, publishing its last line.
    fn finish(mut self, p: &mut Published) {
        if self.sealed {
            return;
        }
        if !self.carry.is_empty() {
            self.carry = Vec::new();
            let text = self.pem.pass("\u{FFFD}");
            self.lines(&text, usize::MAX, p);
        }
        let tail = self.pem.finish();
        self.lines(&tail, usize::MAX, p);
        self.end_line(p);
    }
}

/// Decodes `bytes` after `carry` as lossy UTF-8.
fn decode(mut carry: Vec<u8>, bytes: &[u8]) -> (String, Vec<u8>) {
    carry.extend_from_slice(bytes);
    let mut out = String::new();
    let mut rest = carry.as_slice();
    loop {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                return (out, Vec::new());
            }
            Err(e) => {
                let (valid, after) = rest.split_at(e.valid_up_to());
                out.push_str(&String::from_utf8_lossy(valid));
                match e.error_len() {
                    Some(bad) => {
                        out.push('\u{FFFD}');
                        rest = &after[bad..];
                    }
                    None => return (out, after.to_vec()),
                }
            }
        }
    }
}

/// The streams that lost text: some by id, and any number more in a filter that never misses one.
#[derive(Default)]
struct Refused {
    ids: HashSet<Id>,
    filter: Vec<u64>,
}

impl Refused {
    /// Returns the places of an id in the filter.
    fn places([a, b]: Id) -> impl Iterator<Item = (usize, u64)> {
        (0..FILTER_PROBES).map(move |n| {
            let bit = a.wrapping_add(n.wrapping_mul(b | 1)) % (FILTER_WORDS as u64 * 64);
            ((bit / 64) as usize, 1 << (bit % 64))
        })
    }

    /// Returns whether a stream lost text, or may have.
    fn contains(&self, id: Id) -> bool {
        let filtered = || Self::places(id).all(|(word, bit)| self.filter[word] & bit != 0);
        self.ids.contains(&id) || (!self.filter.is_empty() && filtered())
    }

    /// Adds a stream, to the filter if there are `most` ids.
    fn insert(&mut self, id: Id, most: usize) {
        if self.contains(id) {
            return;
        }
        if self.ids.len() < most {
            self.ids.insert(id);
            return;
        }
        self.filter.resize(FILTER_WORDS, 0);
        for (word, bit) in Self::places(id) {
            self.filter[word] |= bit;
        }
    }
}

/// Publishes streamed text per stream, each known by a key of the caller's own.
pub struct StreamSanitiser {
    rules: Rules,
    streams: HashMap<Id, Stream>,
    refused: Refused,
    seeds: (RandomState, RandomState),
    limits: Limits,
    retained: usize,
}

impl std::fmt::Debug for StreamSanitiser {
    /// Leaves out the held text, which may hold secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamSanitiser")
            .field("limits", &self.limits)
            .field("open_streams", &self.streams.len())
            .field("retained_bytes", &self.retained)
            .finish_non_exhaustive()
    }
}

/// A caller's key as stored: two digests with seeds that nobody else knows.
type Id = [u64; 2];

impl Default for StreamSanitiser {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

impl StreamSanitiser {
    /// Builds a sanitiser with the built-in rules.
    pub fn new(limits: Limits) -> Self {
        Self::with_rules(limits, Rules::default())
    }

    /// Builds a sanitiser that also looks for the caller's own tokens.
    pub fn with_rules(limits: Limits, rules: Rules) -> Self {
        Self {
            rules,
            streams: HashMap::new(),
            refused: Refused::default(),
            seeds: (RandomState::new(), RandomState::new()),
            limits,
            retained: 0,
        }
    }

    fn id(&self, key: &(impl Hash + ?Sized)) -> Id {
        [self.seeds.0.hash_one(key), self.seeds.1.hash_one(key)]
    }

    /// Returns the bytes all streams retain now.
    pub fn retained_bytes(&self) -> usize {
        self.retained
    }

    /// Returns the number of streams holding state.
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    /// Returns whether so many streams are refused that new ones are refused without a notice.
    pub fn saturated(&self) -> bool {
        self.refused.ids.len() > self.limits.max_streams
    }

    /// Refuses a stream until it ends, or past 65,536 such streams until all are cancelled together.
    fn refuse(&mut self, id: Id) {
        let most = self.limits.max_streams.saturating_add(MORE_REFUSED);
        self.refused.insert(id, most);
    }

    /// Runs `f` on a stream within its byte budget.
    fn feed(
        &mut self,
        id: Id,
        input_len: usize,
        p: &mut Published,
        f: impl FnOnce(&mut Stream, usize, &mut Published),
    ) {
        if input_len == 0 {
            return;
        }
        let existing = self.streams.remove(&id);
        let had = existing.is_some();
        let full = self.streams.len() >= self.limits.max_streams;
        if !had && (self.refused.contains(id) || (full && self.saturated())) {
            p.withheld_bytes += input_len;
            self.refuse(id);
            return;
        }
        let mut stream = existing.unwrap_or_else(|| Stream {
            rules: self.rules.clone(),
            ..Stream::default()
        });
        let others = self.retained - stream.retained();
        let budget = self
            .limits
            .per_stream_bytes
            .min(self.limits.aggregate_bytes.saturating_sub(others));
        f(&mut stream, budget, p);
        self.retained = others;
        if stream.is_idle() {
            return;
        }
        if !had && full {
            p.withheld_bytes += stream.uncertain();
            notice(p);
            self.refuse(id);
            return;
        }
        stream.trim();
        self.retained += stream.retained();
        self.streams.insert(id, stream);
    }

    fn take(&mut self, id: Id) -> Option<Stream> {
        let stream = self.streams.remove(&id)?;
        self.retained -= stream.retained();
        Some(stream)
    }

    /// Adds `chunk` to `key`'s stream; returns what became safe to publish.
    pub fn push(&mut self, key: &(impl Hash + ?Sized), chunk: &str) -> Published {
        let mut p = Published::default();
        self.feed(self.id(key), chunk.len(), &mut p, |s, budget, p| {
            s.feed_str(chunk, budget, p)
        });
        p
    }

    /// Adds raw bytes to `key`'s stream.
    pub fn push_bytes(&mut self, key: &(impl Hash + ?Sized), chunk: &[u8]) -> Published {
        let mut p = Published::default();
        self.feed(self.id(key), chunk.len(), &mut p, |s, budget, p| {
            s.feed_bytes(chunk, budget, p)
        });
        p
    }

    /// Ends `key`'s stream: publishes the rest of its last line, redacted, and forgets it.
    pub fn finish(&mut self, key: &(impl Hash + ?Sized)) -> Published {
        let mut p = Published::default();
        let id = self.id(key);
        if self.refused.ids.remove(&id) {
            return p;
        }
        if let Some(stream) = self.take(id) {
            stream.finish(&mut p);
        }
        p
    }

    /// Abandons `key`'s stream.
    pub fn cancel(&mut self, key: &(impl Hash + ?Sized)) -> Published {
        let mut p = Published::default();
        let id = self.id(key);
        self.refused.ids.remove(&id);
        if let Some(stream) = self.take(id) {
            p.withheld_bytes = stream.uncertain();
        }
        p
    }

    /// Abandons and forgets every stream, for a caller that sends nothing more for any of them.
    pub fn cancel_all(&mut self) {
        self.streams.clear();
        self.refused = Refused::default();
        self.retained = 0;
    }

    /// Replaces `key`'s stream with a provider's snapshot.
    pub fn replace_snapshot(&mut self, key: &(impl Hash + ?Sized), full_text: &str) -> Published {
        let id = self.id(key);
        self.refused.ids.remove(&id);
        self.take(id);
        let mut p = self.push(key, full_text);
        p.replace = true;
        p
    }
}

#[cfg(test)]
mod tests {
    use super::super::redact;
    use super::super::tests::fx;
    use super::*;

    const KEEP_CAPACITY: usize = 4096;

    /// A key such as a caller may use.
    #[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
    struct StreamKey {
        worker: String,
        generation: u64,
        item: String,
        stream: String,
    }

    const PEM: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1yc2E\n-----END OPENSSH PRIVATE KEY-----";

    /// Returns representative text for every rule family.
    fn fixtures() -> Vec<(String, &'static str)> {
        let aws = "AKIAIOSFODNN7EXAMPLE";
        vec![
            (
                concat!("export GH=ghp", "_abcdefghijklmnopqrstuvwxyz0123 and").into(),
                "ghp_abcdefghij",
            ),
            (
                concat!("ke", "y AI", "za", "SyA1234567890abcdefgh end").into(),
                "AIzaSyA123",
            ),
            (format!("aws {aws} here"), "IOSFODNN7"),
            (
                concat!(
                    "jwt eyJhbGciOiJIUzI1NiJ9",
                    ".eyJzdWIiOiIxMjM0NSJ9",
                    ".c2lnbmF0dXJl done"
                )
                .into(),
                "eyJzdWIi",
            ),
            (
                concat!("Authorization: Bear", "er abcdefghijklmnop rest").into(),
                "abcdefghijkl",
            ),
            (
                concat!("Bas", "ic dXNlcjpodW50ZXIyaHVudGVy is the authorization").into(),
                "dXNlcjpodW50",
            ),
            (
                "token abcdefgh12345678 then authorization: x".into(),
                "abcdefgh1234",
            ),
            (
                concat!(
                    "clone https://deploy:",
                    "s3cretPassw0rd@git.example.com/r.git now"
                )
                .into(),
                "s3cretPassw0rd",
            ),
            (
                "tool --password correcthorse --verbose".into(),
                "correcthorse",
            ),
            (
                "run --api-token 'staple staple staple' next".into(),
                "staple staple",
            ),
            (
                concat!("cu", "rl -u alice:s3cr3tpass https://x").into(),
                "s3cr3tpass",
            ),
            (
                concat!("cu", "rl -s --user 'alice:two words here' https://x").into(),
                "two words",
            ),
            (
                "curl -H 'Cookie: session=abcdef123456' https://x".into(),
                "abcdef123456",
            ),
            ("X-Api-Key: k1234567890 to the end".into(), "k1234567890"),
            ("mysql -u root -pHunter2pass db".into(), "Hunter2pass"),
            (
                "sshpass -p hunter22secret ssh host".into(),
                "hunter22secret",
            ),
            ("wget --password topsecret1 https://x".into(), "topsecret1"),
            ("API_KEY=supersecretvalue1234 next".into(), "supersecret"),
            (
                "\"db_password\": \"hunter2 hunter2\", \"x\": 1".into(),
                "hunter2 hunter2",
            ),
            (format!("before {PEM} after\nnext"), "AAAAB3"),
            (format!("key: {PEM}"), "AAAAB3"),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEunterminated".into(),
                "MIIEun",
            ),
            (
                "café TOKEN=ééééééééé€ ghp_ßßßßßßßßßßßß 日本語 password: ünïcödé!!".into(),
                "ééééééééé€",
            ),
            (
                "{\"api_key\": \"abcdefgh12345678, \"secret\":\"open value with spaces".into(),
                "abcdefgh1234",
            ),
        ]
    }

    const EXTRAS: &[&[u8]] = &[
        b"API_KEY=supersecretvalue1234\r\nnext line\r\n",
        concat!(
            "-----BEG",
            "IN RSA PRIVATE KEY-----\r\nMIIEsecretbody\r\n-----END RSA PRIVATE KEY-----\r\nafter\r\n"
        )
        .as_bytes(),
        concat!(
            "Authorization: Bear",
            "er abcdefghijklmnop\r\nBas",
            "ic dXNlcjpodW50ZXIyaHVudGVy\r\n"
        )
        .as_bytes(),
        b"curl -u alice:s3cr3tpass\r\n https://x",
        b"\"api_key\":\"abc\r\ndefghijklmnop\"\r\n",
        b"url https://user:pa\r\nss@host/x and https://u:pw123456@h/\r\n",
        b"pre \xff-----BEGIN KEY-----\nMIIE\xfe\n-----END KEY-----\xc3 post",
        b"password: \xe2\x82hunter2hunter2 \xff token=\xf0\x9f\x92supersecret99",
        b"ghp_abcdefghijkl\xffmnopqrstuvwxyz0123 and Bearer abc\xc0defghijklmn",
        b"-----BEG\xffIN KEY----- not a block; -----BEGIN \xffKEY\n-----END\xff -----END x----- tail",
        b"Cookie: sid=\xff\xfeabcdef123456\r\nX-Api-Key:\t\xe6\x97k1234567890",
    ];

    const BASELINE: &[&str] = &[
        "export GH=****0123 and",
        "key ****efgh end",
        "aws ****MPLE here",
        "jwt ****dXJl done",
        "Authorization: Bearer ****mnop rest",
        "Basic ****dGVy is the authorization",
        "token ****5678 then authorization: x",
        "clone https://deploy:****w0rd@git.example.com/r.git now",
        "tool --password ****orse --verbose",
        "run --api-token '****aple' next",
        "curl -u alice:****pass https://x",
        "curl -s --user 'alice:****here' https://x",
        "curl -H 'Cookie: ****3456' https://x",
        "X-Api-Key: **** end",
        "mysql -u root -p****pass db",
        "sshpass -p ****cret ssh host",
        "wget --password ****ret1 https://x",
        "API_KEY=****1234 next",
        "\"db_password\": \"****ter2\", \"x\": 1",
        "before [REDACTED PEM BLOCK] after\nnext",
        "key: [REDACTED PEM BLOCK]",
        "[REDACTED PEM BLOCK]",
        "café TOKEN=****ééé€ ghp_ßßßßßßßßßßßß 日本語 password: ****dé!!",
        "{\"api_key\": \"****cret\"\":\"****aces",
        "API_KEY=****1234\r\nnext line\r\n",
        "[REDACTED PEM BLOCK]\r\nafter\r\n",
        "Authorization: Bearer ****mnop\r\nBasic dXNlcjpodW50ZXIyaHVudGVy\r\n",
        "curl -u alice:****pass\r\n https://x",
        "\"api_key\":\"abc\r\ndefghijklmnop\"\r\n",
        "url https://user:pa\r\nss@host/x and https://u:****3456@h/\r\n",
        "pre \u{FFFD}[REDACTED PEM BLOCK]\u{FFFD} post",
        concat!("pass", "word: ****et99"),
        "****ijkl\u{FFFD}mnopqrstuvwxyz0123 and Bearer abc\u{FFFD}defghijklmn",
        "-----BEG\u{FFFD}IN KEY----- not a block; [REDACTED PEM BLOCK] tail",
        "Cookie: ****3456\r\nX-Api-Key:\t****7890",
    ];

    fn baseline_inputs() -> Vec<Vec<u8>> {
        fixtures()
            .into_iter()
            .map(|(t, _)| t.into_bytes())
            .chain(EXTRAS.iter().map(|b| b.to_vec()))
            .collect()
    }

    /// Pushes chunks into one stream and returns everything published.
    fn run(chunks: &[&str]) -> String {
        let whole: String = chunks.concat();
        let expected = redact(&whole);
        let mut s: StreamSanitiser = StreamSanitiser::default();
        let mut published = String::new();
        for chunk in chunks {
            let p = s.push(&sk(0), chunk);
            assert!(!p.replace && !p.overflowed);
            published.push_str(&p.text);
            assert!(
                expected.starts_with(&published),
                "published ahead of redact for {chunks:?}:\n{published:?}\n{expected:?}"
            );
        }
        published.push_str(&s.finish(&sk(0)).text);
        assert_eq!(s.retained_bytes(), 0);
        assert_eq!(s.open_streams(), 0);
        published
    }

    /// Builds a distinct stream key per number.
    fn sk(n: u32) -> StreamKey {
        StreamKey {
            item: n.to_string(),
            ..StreamKey::default()
        }
    }

    fn boundaries(text: &str) -> Vec<usize> {
        (0..=text.len())
            .filter(|&i| text.is_char_boundary(i))
            .collect()
    }

    fn limits(per_stream_bytes: usize, aggregate_bytes: usize) -> Limits {
        Limits {
            per_stream_bytes,
            aggregate_bytes,
            ..Limits::default()
        }
    }

    #[test]
    fn every_fixture_is_masked_by_redact_itself() {
        for (text, leaked) in fixtures() {
            assert!(!redact(&text).contains(leaked), "{text}: {}", redact(&text));
        }
    }

    #[test]
    fn redact_and_the_stream_match_the_frozen_pre_refactor_baseline() {
        let inputs = baseline_inputs();
        assert_eq!(inputs.len(), BASELINE.len());
        for (bytes, expected) in inputs.iter().zip(BASELINE) {
            assert_eq!(
                redact(&String::from_utf8_lossy(bytes)),
                *expected,
                "{bytes:?}"
            );
            for i in 0..=bytes.len() {
                let mut s: StreamSanitiser = StreamSanitiser::default();
                let mut out = s.push_bytes(&sk(0), &bytes[..i]).text;
                assert!(expected.starts_with(&out), "{i}: {out:?}");
                out.push_str(&s.push_bytes(&sk(0), &bytes[i..]).text);
                assert!(expected.starts_with(&out), "{i}: {out:?}");
                out.push_str(&s.finish(&sk(0)).text);
                assert_eq!(out, *expected, "split at {i}: {bytes:?}");
            }
            let mut s: StreamSanitiser = StreamSanitiser::default();
            let mut out = String::new();
            for b in bytes {
                out.push_str(&s.push_bytes(&sk(0), std::slice::from_ref(b)).text);
            }
            out.push_str(&s.finish(&sk(0)).text);
            assert_eq!(out, *expected, "byte by byte: {bytes:?}");
        }
    }

    #[test]
    fn every_single_and_double_split_publishes_exactly_redact() {
        for (text, leaked) in fixtures() {
            let expected = redact(&text);
            let cuts = boundaries(&text);
            for &i in &cuts {
                for &j in cuts.iter().filter(|&&j| j >= i) {
                    let out = run(&[&text[..i], &text[i..j], &text[j..]]);
                    assert_eq!(out, expected, "split at {i},{j}: {text:?}");
                    assert!(!out.contains(leaked));
                }
            }
        }
    }

    /// Checks that spaced and two-byte assignments stream like `redact`.
    #[test]
    fn spaced_and_two_byte_assignments_stream_like_redact() {
        for (text, leaked) in [
            ("DB_PASSWORD = hunter2hunter2xyz next\n", "hunter2hunter2"),
            ("\"api_key\" :\t\"plainvalue123abc\", x\n", "plainvalue123"),
            ("DB_PASSWORD := hunter2hunter2xyz\n", "hunter2hunter2"),
            ("'password' => 'hunter2hunter2xyz'\n", "hunter2hunter2"),
        ] {
            let expected = redact(text);
            assert!(!expected.contains(leaked), "{expected:?}");
            let cuts = boundaries(text);
            for &i in &cuts {
                for &j in cuts.iter().filter(|&&j| j >= i) {
                    let out = run(&[&text[..i], &text[i..j], &text[j..]]);
                    assert_eq!(out, expected, "split at {i},{j}: {text:?}");
                }
            }
        }
    }

    /// Checks that long, escaped and attached values stream like `redact`.
    #[test]
    fn line_long_escaped_and_attached_values_stream_like_redact() {
        for (text, leaked) in [
            ("%pp%: correct horse battery staple\nnext", "horse"),
            ("db_%pw%: two words here  \r\nok", "two words"),
            ("%sc%_%ky%: alpha beta gamma # rotated\n", "alpha beta"),
            ("%pw%: hunter2hunter2 #\n", "hunter2"),
            (
                "{\"%pw%\": \"abc\\\"defghijklmnop\", \"x\": 1}\n",
                "defghij",
            ),
            (
                "%PW%='abcdefgh\\' %TK%='hunter2hunter2' x\n",
                "hunter2hunter2",
            ),
            ("{%pw%: 123, host: example.org}\n", "****"),
            ("{%pw%: hunter2hunter2, host: x}\n", "hunter2hunter2"),
            ("%pp%: 'it''s a very long %sc%' x\n", "very long"),
            (
                concat!(
                    "%pw%: ghp_",
                    "abcdefghijklmnopqrstuvwxyz0123",
                    " correct horse battery staple\n"
                ),
                "horse",
            ),
            (
                "true;%cu% -u 'user:ab'cdefghijklmnop https://x\n",
                "defghijklm",
            ),
            ("%cu% -u user:abc\\ defghijklmnop https://x\n", "defghijklm"),
            ("%cu% -u user:****abcdSUFFIX https://x\n", "SUFFIX"),
            ("%PW%=abcdefgh\"ijklmnop\" x\n", "ijklmnop"),
            ("echo \"API_%KY%=super%sc%value1234\" done\n", "super%sc%"),
            ("%pw%: abc, def ghi jkl\n", "def ghi"),
            ("let %ky%: &str = name;\n", "****"),
            ("fn f(%tk%: String) -> Result<(), E> {\n", "****"),
            ("    %pw%: Option<String>,\n", "Option"),
            (
                concat!(
                    "%cu% -H 'x-%ky%: sk-",
                    "abcdefghijklmnopqrstuvwxyz0123456789' https://example.test\n"
                ),
                "abcdefghij",
            ),
            ("echo \"%pw%: hunter2hunter2\" done\n", "hunter2hunter2"),
            ("echo '%pp%: correct horse battery' done\n", "horse"),
            ("%PW%=\"a\\\"bcdefghijklmnop\n", "bcdefghijklm"),
            ("%PW%=abc\\ defghijklmnop x\n", "defghijklm"),
            ("tool --%pw% \"ab\"cdefghijklmnop next\n", "cdefghijklm"),
            ("\"x{%pw%\": correct,horse,battery,staple\n", "horse"),
            (
                "Authorization: %BR%\tabcdefghijklmnop rest\n",
                "abcdefghijkl",
            ),
            ("tool --%pw% \"pa\\\"ss word here\" next\n", "ss word"),
            (
                "Authorization: %BR%   abcdefghijklmnop rest\n",
                "abcdefghijkl",
            ),
            ("%br% \t abcdefghijklmnop\n", "abcdefghijkl"),
            ("true;%cu% -u u:s3cr3tpass https://x\n", "3cr3tpass"),
            ("x=$(%cu% --user u:s3cr3tpass https://x)\n", "3cr3tpass"),
            (
                "%ky%: -----BEGIN K-----\nMIIE\n-----END K----- tail\n",
                "MIIE",
            ),
        ] {
            let (text, leaked) = (fx(text), fx(leaked));
            let text = text.as_str();
            let expected = redact(text);
            assert!(!expected.contains(&leaked), "{expected:?}");
            let bytes = text.as_bytes();
            for i in 0..=bytes.len() {
                for j in i..=bytes.len() {
                    let mut s: StreamSanitiser = StreamSanitiser::default();
                    let mut out = String::new();
                    for part in [&bytes[..i], &bytes[i..j], &bytes[j..]] {
                        out.push_str(&s.push_bytes(&sk(0), part).text);
                        assert!(expected.starts_with(&out), "{i},{j} {text:?}: {out:?}");
                    }
                    out.push_str(&s.finish(&sk(0)).text);
                    assert_eq!(out, expected, "split at {i},{j}: {text:?}");
                }
            }
        }
    }

    #[test]
    fn char_by_char_publishes_exactly_redact() {
        for (text, _) in fixtures() {
            let chars: Vec<String> = text.chars().map(String::from).collect();
            let chunks: Vec<&str> = chars.iter().map(String::as_str).collect();
            assert_eq!(run(&chunks), redact(&text), "{text:?}");
        }
    }

    /// A tiny deterministic random number generator.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((self.0 >> 33) as usize) % n.max(1)
        }
    }

    /// Splits `text` at random char boundaries.
    fn random_chunks<'a>(text: &'a str, rng: &mut Lcg) -> Vec<&'a str> {
        let cuts = boundaries(text);
        let mut at: Vec<usize> = (0..rng.next(8))
            .map(|_| cuts[rng.next(cuts.len())])
            .collect();
        at.push(0);
        at.push(text.len());
        at.sort_unstable();
        at.windows(2).map(|w| &text[w[0]..w[1]]).collect()
    }

    /// Checks that random rule text never publishes ahead of `redact`.
    #[test]
    fn random_rule_soup_never_publishes_ahead_of_redact() {
        const PIECES: &[&str] = &[
            " ",
            " ",
            " ",
            "\t",
            "\n",
            "\r\n",
            "'",
            "\"",
            "=",
            ":",
            ";",
            "|",
            "&&",
            "@",
            "/",
            "://",
            "Bearer ",
            "basic ",
            "Token ",
            "authorization",
            "Authorization: ",
            "curl",
            "wget",
            "mysql",
            "sshpass",
            "-u",
            "-p",
            "-su",
            "-H",
            "--user",
            "--password",
            "--api-token",
            "--header",
            "--verbose",
            "alice:pw",
            "s3cr3tpass99",
            "abcdefghijklmnop",
            "ghp_",
            "sk-ant-",
            "AKIA",
            "eyJ",
            ".",
            "abc",
            "Cookie:",
            "X-Api-Key:",
            "API_KEY",
            "password",
            "secret",
            "https",
            "-----BEGIN ",
            "-----END ",
            "-----",
            "é",
            "日本",
            "😀",
            "ß",
            "\u{FFFD}",
            "****",
            "x",
            "1234",
            "\\",
            "\\\"",
            " #",
            "::",
            ": ",
            concat!("pass", "phrase"),
            "true;",
            "$(",
            concat!("Bea", "rer   "),
        ];
        let mut rng = Lcg(0x5eed);
        for _ in 0..6000 {
            let text: String = (0..rng.next(40))
                .map(|_| PIECES[rng.next(PIECES.len())])
                .collect();
            let chunks = random_chunks(&text, &mut rng);
            assert_eq!(run(&chunks), redact(&text), "{chunks:?}");
        }
    }

    #[test]
    fn random_chunkings_of_all_fixtures_together() {
        let corpus: String = fixtures()
            .into_iter()
            .map(|(t, _)| t)
            .collect::<Vec<_>>()
            .join("\n");
        let mut rng = Lcg(7);
        for _ in 0..300 {
            let chunks = random_chunks(&corpus, &mut rng);
            assert_eq!(run(&chunks), redact(&corpus));
        }
    }

    #[test]
    fn safe_text_is_published_before_its_line_ends() {
        let mut s: StreamSanitiser = StreamSanitiser::default();
        assert_eq!(
            s.push(&sk(0), "hello world, this ").text,
            "hello world, this "
        );
        assert_eq!(s.push(&sk(0), "is a te").text, "is a ");
        assert_eq!(s.push(&sk(0), "st and ").text, "test and ");
        assert_eq!(s.push(&sk(0), "ghp_abcdefghijkl").text, "");
        assert_eq!(
            s.push(&sk(0), "mnopqrstuvwxyz0123 ok ").text,
            "****0123 ok "
        );
        assert_eq!(s.push(&sk(0), "Token abcdefgh12345678 ").text, "");
        assert_eq!(
            s.push(&sk(0), "is fine\nnext ").text,
            "Token abcdefgh12345678 is fine\nnext "
        );
        assert_eq!(s.finish(&sk(0)).text, "");
    }

    #[test]
    fn interleaved_streams_keep_their_own_state() {
        let fx = fixtures();
        let mut s: StreamSanitiser = StreamSanitiser::default();
        let keys: Vec<StreamKey> = (0..fx.len())
            .map(|i| StreamKey {
                worker: format!("w{}", i % 3),
                generation: (i % 2) as u64,
                item: format!("item{i}"),
                stream: "text".into(),
            })
            .collect();
        let mut published = vec![String::new(); fx.len()];
        let longest = fx.iter().map(|(t, _)| t.len()).max().unwrap_or(0);
        for at in 0..longest {
            for (k, (text, _)) in fx.iter().enumerate() {
                if at < text.len() && text.is_char_boundary(at) {
                    let end = (at + 1..=text.len())
                        .find(|&e| text.is_char_boundary(e))
                        .unwrap_or(text.len());
                    published[k].push_str(&s.push(&keys[k], &text[at..end]).text);
                }
            }
        }
        for (k, (text, leaked)) in fx.iter().enumerate() {
            published[k].push_str(&s.finish(&keys[k]).text);
            assert_eq!(published[k], redact(text));
            assert!(!published[k].contains(leaked));
        }
        assert_eq!((s.retained_bytes(), s.open_streams()), (0, 0));
    }

    #[test]
    fn byte_chunks_split_anywhere_decode_like_lossy() {
        let mut bytes = "café ghp_ßßßßßßßßßßßß 日本語 TOKEN=ééééééééé€ 😀 x"
            .as_bytes()
            .to_vec();
        bytes.extend_from_slice(b" bad \xff\xfe and \xe6\x97");
        let expected = redact(&String::from_utf8_lossy(&bytes));
        for i in 0..=bytes.len() {
            for j in i..=bytes.len() {
                let mut s: StreamSanitiser = StreamSanitiser::default();
                let mut out = String::new();
                for part in [&bytes[..i], &bytes[i..j], &bytes[j..]] {
                    out.push_str(&s.push_bytes(&sk(0), part).text);
                    assert!(expected.starts_with(&out), "{i},{j}: {out:?}");
                }
                out.push_str(&s.finish(&sk(0)).text);
                assert_eq!(out, expected, "{i},{j}");
            }
        }
    }

    #[test]
    fn a_snapshot_replaces_the_deltas() {
        let mut s: StreamSanitiser = StreamSanitiser::default();
        assert_eq!(s.push(&sk(0), "API_KEY=supers").text, "");
        assert_eq!(s.push(&sk(0), "ecretv").text, "");
        let p = s.replace_snapshot(&sk(0), "API_KEY=supersecretvalue1234 done and ");
        assert!(p.replace);
        assert_eq!(p.text, "API_KEY=****1234 done and ");
        let mut rest = s.push(&sk(0), "ghp_abcdefghijklmnop").text;
        rest.push_str(&s.finish(&sk(0)).text);
        assert_eq!(rest, "****mnop");
        assert_eq!(s.retained_bytes(), 0);
        s.push(&sk(0), "Basic dXNlcjpodW50ZXIyaHVudGVy ");
        let p = s.replace_snapshot(&sk(0), "short\n");
        assert_eq!((p.text.as_str(), p.replace), ("short\n", true));
    }

    #[test]
    fn cancel_never_flushes_uncertain_bytes() {
        let mut s: StreamSanitiser = StreamSanitiser::default();
        let mut out = s.push(&sk(0), "safe words ").text;
        out.push_str(&s.push(&sk(0), "then ghp_abcdefghij").text);
        let p = s.cancel(&sk(0));
        assert_eq!(p.text, "");
        assert_eq!(p.withheld_bytes, "ghp_abcdefghij".len());
        assert_eq!(out, "safe words then ");
        assert_eq!((s.retained_bytes(), s.open_streams()), (0, 0));
        s.push(&sk(1), "x -----BEGIN KEY-----\nMIIE");
        assert_eq!(s.cancel(&sk(1)).text, "");
        assert_eq!(s.cancel(&sk(9)), Published::default());
        assert_eq!(s.finish(&sk(9)), Published::default());
    }

    #[test]
    fn a_huge_unterminated_line_is_withheld_not_flushed() {
        let mut s: StreamSanitiser = StreamSanitiser::new(limits(256, 1 << 20));
        let line = format!("{}Basic {} ", "word ".repeat(30), "Z".repeat(300));
        let mut out = String::new();
        let mut overflowed = false;
        for chunk in line.as_bytes().chunks(7) {
            let p = s.push_bytes(&sk(0), chunk);
            overflowed |= p.overflowed;
            out.push_str(&p.text);
            assert!(s.retained_bytes() <= 256);
        }
        assert!(overflowed);
        assert_eq!(out, format!("{}{WITHHELD_NOTICE}", "word ".repeat(30)));
        out.push_str(
            &s.push(
                &sk(0),
                " still dropped\nnext ghp_abcdefghijklmnopqrstuvwxyz0123",
            )
            .text,
        );
        out.push_str(&s.finish(&sk(0)).text);
        assert!(
            out.ends_with(&format!("{WITHHELD_NOTICE}\nnext ****0123")),
            "{out}"
        );
        assert!(!out.contains("ZZZZ") && !out.contains("still"));
    }

    #[test]
    fn a_huge_pem_block_is_dropped_as_it_streams() {
        let mut s: StreamSanitiser = StreamSanitiser::new(limits(128, 128));
        let mut out = s
            .push(&sk(0), concat!("key -----BEG", "IN RSA PRIVATE KEY-----\n"))
            .text;
        for _ in 0..1000 {
            out.push_str(&s.push(&sk(0), "MIIEowIBAAKCAQEA0123456789\n").text);
            assert!(s.retained_bytes() < 128);
        }
        out.push_str(&s.push(&sk(0), "-----END RSA PRIVATE KEY----- done\n").text);
        out.push_str(&s.finish(&sk(0)).text);
        assert_eq!(out, "key [REDACTED PEM BLOCK] done\n");
    }

    #[test]
    fn the_aggregate_bound_withholds_the_stream_that_crosses_it() {
        let mut s: StreamSanitiser = StreamSanitiser::new(limits(1024, 1500));
        let held = "x".repeat(1000);
        assert!(!s.push(&sk(0), &held).overflowed);
        let p = s.push(&sk(1), &held);
        assert!(p.overflowed);
        assert_eq!(p.text, WITHHELD_NOTICE);
        assert!(s.retained_bytes() >= 1000 && s.retained_bytes() <= 1500);
        assert_eq!(s.finish(&sk(0)).text, held);
    }

    /// Checks that partial markers and characters count against the limits.
    #[test]
    fn partial_markers_and_characters_count_against_the_limits() {
        let mut s: StreamSanitiser = StreamSanitiser::new(limits(0, 0));
        let p = s.push(&sk(0), "-----BEGIN");
        assert!(p.overflowed);
        assert_eq!((p.text.as_str(), p.withheld_bytes), (WITHHELD_NOTICE, 10));
        assert_eq!(s.retained_bytes(), 0);
        let p = s.push(
            &sk(0),
            " RSA KEY-----\nMIIE\n-----END RSA KEY-----\nafter\n",
        );
        assert_eq!(p.text, "");
        assert_eq!(s.retained_bytes(), 0);
        assert_eq!(s.finish(&sk(0)).text, "");
        let p = s.push_bytes(&sk(1), &[0xF0, 0x9F, 0x92]);
        assert!(p.overflowed);
        assert_eq!((p.text.as_str(), p.withheld_bytes), (WITHHELD_NOTICE, 3));
        assert_eq!(s.retained_bytes(), 0);
        assert_eq!(s.finish(&sk(1)).text, "");
        let mut s: StreamSanitiser = StreamSanitiser::default();
        assert_eq!(s.push(&sk(0), "a -----BEGIN").text, "a ");
        assert!(s.retained_bytes() > 0);
    }

    /// Checks that the aggregate bound holds across every buffer.
    #[test]
    fn the_aggregate_bound_holds_across_every_buffer() {
        let mut s: StreamSanitiser = StreamSanitiser::default();
        let full = "x".repeat(DEFAULT_PER_STREAM_BYTES);
        for k in 0..64 {
            assert!(!s.push(&sk(k), &full).overflowed);
            assert!(s.retained_bytes() <= DEFAULT_AGGREGATE_BYTES);
        }
        let p = s.push(&sk(64), "-----BEGIN");
        assert!(p.overflowed && !p.text.contains("-----"));
        let p = s.push_bytes(&sk(65), &[0xE6, 0x97]);
        assert!(p.overflowed);
        assert!(s.retained_bytes() <= DEFAULT_AGGREGATE_BYTES);
        assert_eq!(s.finish(&sk(3)).text, full);
    }

    /// Checks that idle streams release their entry and buffer.
    #[test]
    fn idle_streams_release_their_entry_and_buffer() {
        let mut s: StreamSanitiser = StreamSanitiser::new(Limits {
            max_streams: 4,
            ..Limits::default()
        });
        let line = format!("{}\n", "x_".repeat(32_500));
        for k in 0..300 {
            assert_eq!(s.push(&sk(k), &line).text, line);
            assert_eq!((s.retained_bytes(), s.open_streams()), (0, 0));
        }
        assert_eq!(s.push(&sk(5000), ""), Published::default());
        assert_eq!(s.open_streams(), 0);
        s.push(&sk(1), &"y_".repeat(30_000));
        assert!(s.retained_bytes() >= 60_000);
        s.push(&sk(1), "\n-----BEGIN");
        assert!(s.retained_bytes() < KEEP_CAPACITY);
        assert_eq!(s.open_streams(), 1);
    }

    #[test]
    fn streams_past_the_limit_are_refused_never_published() {
        let mut s: StreamSanitiser = StreamSanitiser::new(Limits {
            max_streams: 2,
            ..Limits::default()
        });
        s.push(&sk(0), "ghp_abc");
        s.push(&sk(1), "ghp_def");
        assert_eq!(s.open_streams(), 2);
        assert_eq!(s.push(&sk(2), "a whole line\n").text, "a whole line\n");
        let p = s.push(&sk(2), "safe words then ghp_abcdefghijkl");
        assert!(p.overflowed);
        assert_eq!(p.text, format!("safe words then {WITHHELD_NOTICE}"));
        assert_eq!(p.withheld_bytes, "ghp_abcdefghijkl".len());
        let p = s.push(&sk(2), "mnopqrstuvwx more\nnext line\n");
        assert_eq!(p.text, "");
        assert!(p.withheld_bytes > 0);
        assert_eq!(s.finish(&sk(2)), Published::default());
        assert_eq!(s.push(&sk(2), "new item\n").text, "new item\n");
        s.push(&sk(3), "token: ");
        s.push(&sk(4), "token: ");
        assert!(!s.saturated());
        s.push(&sk(5), "token: ");
        assert!(s.saturated());
        let p = s.push(&sk(6), "a whole line\n");
        assert_eq!((p.text.as_str(), p.withheld_bytes), ("", 13));
        let mut out = s.push(&sk(0), "defghijklmnopqrstuvwxyz0123\n").text;
        out.push_str(&s.finish(&sk(0)).text);
        assert_eq!(out, "****0123\n");
    }

    /// Checks that a huge key is stored bounded.
    #[test]
    fn a_huge_key_is_stored_bounded() {
        let mut s: StreamSanitiser = StreamSanitiser::new(Limits {
            max_streams: 1,
            ..Limits::default()
        });
        let huge = || StreamKey {
            worker: "w".repeat(1000),
            item: "b".repeat(100_000_000),
            ..StreamKey::default()
        };
        s.push(&huge(), "ghp_abc");
        let mut other = huge();
        other.generation = 1;
        assert!(s.push(&other, "ghp_def").overflowed);
        let stored: Vec<Id> = s
            .streams
            .keys()
            .chain(s.refused.ids.iter())
            .copied()
            .collect();
        assert_eq!(stored, [s.id(&huge()), s.id(&other)]);
        let p = s.push(&other, "ghijklmnopqrstuvwxyz0123\n");
        assert_eq!((p.text.as_str(), p.withheld_bytes), ("", 25));
        let mut out = s.push(&huge(), "defghijklmnopqrstuvwxyz0123\n").text;
        out.push_str(&s.finish(&huge()).text);
        assert_eq!(out, "****0123\n");
        assert_eq!(s.finish(&other), Published::default());
        assert_eq!(s.push(&other, "free again\n").text, "free again\n");
    }

    /// Checks that keys differing only late never share state.
    #[test]
    fn keys_that_differ_only_late_never_share_state() {
        let long = |last: char| StreamKey {
            item: format!("{}{last}", "x".repeat(10_000)),
            ..StreamKey::default()
        };
        let (a, b) = (long('a'), long('b'));
        let mut s = StreamSanitiser::new(Limits {
            aggregate_bytes: 18,
            ..Limits::default()
        });
        assert_eq!(s.id(&a), s.id(&a.clone()));
        assert_ne!(s.id(&a), s.id(&b));
        assert_eq!(s.push(&a, "password: ").text, "");
        let p = s.push(&b, "-----BEGIN");
        assert!(p.overflowed);
        assert_eq!(s.open_streams(), 2);
        s.cancel(&b);
        assert_eq!(s.finish(&b), Published::default());
        assert_eq!(s.push(&a, "hunter22\n").text, "password: ****er22\n");
        let mut s = StreamSanitiser::new(Limits {
            per_stream_bytes: 4,
            ..Limits::default()
        });
        assert!(s.push(&a, "-----BEGIN").overflowed);
        assert_eq!(s.push(&b, "ok\n").text, "ok\n");
        assert_eq!(s.push(&a, "more\n").text, "");
        let base = sk(1);
        for other in [
            StreamKey {
                worker: "w".into(),
                ..sk(1)
            },
            StreamKey {
                generation: 7,
                ..sk(1)
            },
            StreamKey {
                stream: "s".into(),
                ..sk(1)
            },
            sk(2),
        ] {
            assert_ne!(s.id(&base), s.id(&other));
        }
    }

    /// Checks that saturation is noticed once, then silent.
    #[test]
    fn saturation_is_noticed_once_then_silent() {
        let mut s: StreamSanitiser = StreamSanitiser::new(Limits {
            max_streams: 0,
            ..Limits::default()
        });
        let p = s.push(&sk(0), "x");
        assert!(s.saturated());
        assert_eq!((p.text.as_str(), p.overflowed), (WITHHELD_NOTICE, true));
        for key in [0, 0, 1, 2] {
            assert_eq!(s.push(&sk(key), ""), Published::default());
            let p = s.push(&sk(key), "more text\n");
            assert_eq!((p.text.as_str(), p.withheld_bytes), ("", 10));
            assert_eq!(s.push_bytes(&sk(key), b"\xff").text, "");
        }
    }

    /// Checks that one huge chunk is consumed in bounded pieces.
    #[test]
    fn one_huge_chunk_is_consumed_in_bounded_pieces() {
        let mut s: StreamSanitiser = StreamSanitiser::default();
        let huge = "word ".repeat(8 * 1024 * 1024 / 5);
        let p = s.push(&sk(0), &huge);
        assert!(p.overflowed);
        assert!(p.text.ends_with(WITHHELD_NOTICE));
        assert!(p.text.len() <= DEFAULT_PER_STREAM_BYTES + WITHHELD_NOTICE.len());
        assert!(huge.starts_with(&p.text[..p.text.len() - WITHHELD_NOTICE.len()]));
        assert!(s.retained_bytes() <= DEFAULT_PER_STREAM_BYTES);
        assert_eq!(s.finish(&sk(0)).text, "");
        let pem = format!(
            concat!(
                "k -----BEG",
                "IN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\nok\n"
            ),
            "A".repeat(8 * 1024 * 1024)
        );
        assert_eq!(s.push(&sk(0), &pem).text, "k [REDACTED PEM BLOCK]\nok\n");
        assert_eq!(
            s.push_bytes(&sk(1), pem.as_bytes()).text,
            "k [REDACTED PEM BLOCK]\nok\n"
        );
        assert_eq!((s.retained_bytes(), s.open_streams()), (0, 0));
        let lines = "API_KEY=supersecretvalue1234 é\n".repeat(100_000);
        let mut out = s.push(&sk(0), &lines).text;
        out.push_str(&s.finish(&sk(0)).text);
        assert_eq!(out, redact(&lines));
    }

    /// Returns the BEGIN or END line of a key.
    fn edge(word: &str) -> String {
        format!("-----{word} PRIVATE KEY-----")
    }

    /// Returns a made-up line of base64 that no other number gives.
    fn body(n: usize) -> String {
        wide(n, 64)
    }

    /// Returns a made-up line of base64 of some width.
    fn wide(n: usize, width: usize) -> String {
        let line = format!("{n:04}{}", "MIIEow+/".repeat(10));
        line[..width].to_owned()
    }

    #[test]
    fn a_key_that_never_ends_is_never_shown() {
        let text = format!("before {}\n{}", edge("BEGIN"), "MIIEow+/\n".repeat(5000));
        for size in [1, 7, 5000] {
            let mut s = StreamSanitiser::default();
            let mut out = String::new();
            for chunk in text.as_bytes().chunks(size) {
                out.push_str(&s.push_bytes(&sk(0), chunk).text);
                assert!(s.retained_bytes() < 1024);
            }
            out.push_str(&s.finish(&sk(0)).text);
            assert_eq!(out, "before [REDACTED PEM BLOCK]");
            assert_eq!((s.retained_bytes(), s.open_streams()), (0, 0));
        }
    }

    #[test]
    fn a_key_without_its_beginning_is_withheld_by_default() {
        let widths = [40, 48, 60, 64, 70, 76];
        for (count, width) in widths.iter().flat_map(|&w| [(300, w), (5000, w)]) {
            let lines: String = (0..count).map(|n| wide(n, width) + "\n").collect();
            let text = format!("{lines}ab==\n{}\nnext\n", edge("END"));
            for size in [1, 7, 4096, text.len()] {
                let mut s = StreamSanitiser::default();
                let mut out = String::new();
                let mut noticed = false;
                for chunk in text.as_bytes().chunks(size) {
                    let p = s.push_bytes(&sk(0), chunk);
                    noticed |= p.overflowed;
                    out.push_str(&p.text);
                }
                out.push_str(&s.finish(&sk(0)).text);
                assert!(!out.contains("MIIE"), "{count} by {size}");
                assert!(out.ends_with("\nnext\n"), "{count} by {size}: {out:?}");
                assert_eq!(noticed, count == 5000, "{count} by {size}");
                if !noticed {
                    assert_eq!(out, redact(&text));
                }
            }
        }
    }

    #[test]
    fn a_line_end_cut_in_two_streams_like_whole_text() {
        let command = concat!("cu", "rl -u a:supersecret");
        let password = concat!("pass", "word");
        for end in ["\r", "\r\n", "\n", "\r\r\n"] {
            let text = format!("ok{end}{command}{end}{password}: a b c d e{end}x y");
            let expected = redact(&text);
            assert!(!expected.contains("supersecret"), "{expected:?}");
            for i in boundaries(&text) {
                for j in boundaries(&text).into_iter().filter(|&j| j >= i) {
                    assert_eq!(run(&[&text[..i], &text[i..j], &text[j..]]), expected);
                }
            }
        }
    }

    #[test]
    fn streams_recover_once_there_is_room() {
        let mut s = StreamSanitiser::new(Limits {
            max_streams: 1,
            ..Limits::default()
        });
        for key in 0..4 {
            s.push(&sk(key), "ghp_abcd");
        }
        assert!(s.saturated());
        assert_eq!(s.push(&sk(9), "new\n").text, "");
        s.finish(&sk(0));
        assert_eq!(s.push(&sk(5), "new\nghp_").text, "new\n");
        for key in 1..4 {
            assert_eq!(s.push(&sk(key), "efghijklmnop tail\n").text, "");
        }
        for key in 1..10 {
            s.cancel(&sk(key));
        }
        assert!(!s.saturated());
        assert_eq!(s.push(&sk(1), "fresh\n").text, "fresh\n");
    }

    #[test]
    fn new_streams_are_shown_again_after_any_number_of_refusals() {
        let mut s = StreamSanitiser::new(Limits {
            max_streams: 1,
            ..Limits::default()
        });
        let refused = MORE_REFUSED as u64 + 3000;
        s.push(&0, "ghp_abcd");
        for key in 1..refused {
            assert!(!s.push(&key, "ghp_abcd").text.contains("abcd"));
        }
        assert!(s.saturated());
        for key in (0..MORE_REFUSED as u64).step_by(2) {
            s.cancel(&key);
        }
        for key in (1..refused).filter(|key| key % 2 == 1 || *key >= MORE_REFUSED as u64) {
            assert_eq!(s.push(&key, "efghijklmnop tail\n").text, "", "{key}");
        }
        for key in 0..refused {
            s.cancel(&key);
        }
        assert!(!s.saturated());
        let fresh = refused..refused + 1000;
        let shown = fresh.filter(|key| s.push(key, "fresh\n").text == "fresh\n");
        assert!(shown.count() > 990);
        s.cancel_all();
        for key in 0..refused {
            assert_eq!(s.push(&key, "fresh\n").text, "fresh\n");
        }
        assert_eq!((s.retained_bytes(), s.open_streams()), (0, 0));
    }

    /// Feeds a text in chunks and returns what was shown, and how much of it before the end.
    fn shown(text: &str, size: usize) -> (String, usize) {
        let mut s = StreamSanitiser::default();
        let mut out = String::new();
        for chunk in text.as_bytes().chunks(size) {
            out.push_str(&s.push_bytes(&sk(0), chunk).text);
        }
        let before_the_end = out.len();
        out.push_str(&s.finish(&sk(0)).text);
        (out, before_the_end)
    }

    /// Returns the lines after the full ones of a made-up key, which `tail` gives in random base64.
    fn last_lines(
        kind: usize,
        width: usize,
        tail: &mut impl FnMut(usize) -> String,
    ) -> Vec<String> {
        let short = 4 + width / 3;
        match kind {
            0 => vec![],
            1 => vec![tail(short)],
            2 => vec![tail(8)],
            3 => vec![tail(short) + "="],
            4 => vec![tail(6) + "=="],
            5 => vec![tail(width - 1) + "="],
            6 => vec![tail(width - 2) + "=="],
            7 => vec![tail(width - 1) + "=", "=".to_owned()],
            8 => vec![tail(width), "==".to_owned()],
            _ => vec![tail(width - 4)],
        }
    }

    #[test]
    fn no_line_of_a_clipped_key_survives() {
        let alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/";
        let (mut rng, mut letters) = (Lcg(0xc11b), Lcg(0x1e77));
        let mut tail = |len: usize| -> String {
            let chars = (0..len).map(|_| alphabet.as_bytes()[letters.next(64)]);
            chars.map(char::from).collect()
        };
        for round in 0..4 {
            for width in 40..=76 {
                for kind in 0..10 {
                    for (label, sum) in [
                        ("RSA PRIVATE KEY", false),
                        ("OPENSSH PRIVATE KEY", false),
                        ("PGP PRIVATE KEY BLOCK", false),
                        ("PGP PRIVATE KEY BLOCK", true),
                    ] {
                        let mut lines: Vec<String> = (0..6).map(|_| tail(width)).collect();
                        lines.extend(last_lines(kind, width, &mut tail));
                        if sum {
                            lines.push(format!("={}", tail(4)));
                        }
                        let body = &lines[rng.next(7)..];
                        let newline = ["\n", "\r\n", "\\n", "\n  "][rng.next(4)];
                        let clipped_in_line = body.first().is_some_and(|line| line.len() == width);
                        let before = match rng.next(3) {
                            0 if clipped_in_line => "cut ",
                            1 => "a line\n",
                            _ => "",
                        };
                        let joined: String =
                            body.iter().map(|line| format!("{line}{newline}")).collect();
                        let text = format!("{before}{joined}-----END {label}-----\nnext\n");
                        let json = serde_json::json!({ "log": text }).to_string();
                        let chunks = random_chunks(&text, &mut rng);
                        assert_eq!(run(&chunks), redact(&text));
                        for out in [
                            redact(&text),
                            super::super::structured::redact_text(None, &json),
                            run(&chunks),
                        ] {
                            for line in body.iter().filter(|line| line.len() > 2) {
                                assert!(
                                    !out.contains(&**line),
                                    "{round} {width} {kind} {label} {sum} {newline:?}\n{text}\n{out}"
                                );
                            }
                            assert!(out.contains("next"), "{text}\n{out}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn long_runs_of_hashes_are_shown_as_they_come() {
        for (width, digits) in [(40, 16), (64, 16), (44, 62), (88, 62)] {
            let mut rng = Lcg(7);
            let alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
            let mut line = || -> String {
                let digest_end = if width == 44 { "=" } else { "" };
                let chars =
                    (digest_end.len()..width).map(|_| alphabet.as_bytes()[rng.next(digits)]);
                chars.map(char::from).collect::<String>() + digest_end
            };
            for count in [1000, 2000] {
                let text: String = (0..count).map(|_| line() + "\n").collect();
                for size in [1, 4096, text.len()] {
                    let (out, before_the_end) = shown(&text, size);
                    assert!(out == text, "{width} {digits} by {size}");
                    assert!(before_the_end + 4 * width > text.len(), "{before_the_end}");
                }
            }
        }
    }

    #[test]
    fn text_goes_on_after_base64_that_is_no_key() {
        let encoded: String = (0..3000).map(|n| wide(n, 76) + "\n").collect();
        for end in ["ab==\n", ""] {
            let text = format!("$ base64 file\n{encoded}{end}$ next\nlast words\n");
            for size in [1, 7, 4096, text.len()] {
                let (out, _) = shown(&text, size);
                assert!(out.starts_with("$ base64 file\n"), "{size}");
                assert!(out.ends_with("$ next\nlast words\n"), "{size}");
                assert_eq!(out.matches(WITHHELD_NOTICE).count(), 1, "{size}");
            }
        }
        let text = format!("{}$ next\n", &encoded[..77 * 500]);
        assert!(shown(&text, 4096).0 == text);
    }

    #[test]
    fn room_kept_for_later_text_never_costs_a_stream_its_text() {
        let text = "word ".repeat(12_000);
        for limit in [text.len() + 16, 2 * text.len()] {
            let mut s = StreamSanitiser::new(limits(limit, limit));
            let mut out = String::new();
            for chunk in text.as_bytes().chunks(5) {
                let p = s.push_bytes(&sk(0), chunk);
                assert!(!p.overflowed);
                assert!(s.retained_bytes() <= limit);
                out.push_str(&p.text);
            }
            out.push_str(&s.finish(&sk(0)).text);
            assert_eq!(out, text);
        }
        let mut s = StreamSanitiser::new(limits(8192, 8192));
        s.push(&sk(0), &format!("{}\nab", "word ".repeat(800)));
        s.push(&sk(1), &"x".repeat(8000));
        let mut out = s.push(&sk(0), "cd").text;
        out.push_str(&s.finish(&sk(0)).text);
        assert_eq!(out, "abcd");
        let long = "x_".repeat(15_000);
        let mut s = StreamSanitiser::new(limits(40_000, 40_000));
        let mut out = String::new();
        for chunk in long.as_bytes().chunks(5) {
            out.push_str(&s.push_bytes(&sk(0), chunk).text);
        }
        out.push_str(&s.finish(&sk(0)).text);
        assert!(out == long, "a line shorter than the limit was withheld");
        let mut s = StreamSanitiser::new(limits(8192, 8192));
        for key in 0..2 {
            s.push(&sk(key), &"x_".repeat(2000));
            s.push(&sk(key), "\nab");
        }
        assert!(s.retained_bytes() < 1024, "{}", s.retained_bytes());
        assert!(!s.push(&sk(2), &"y_".repeat(3500)).overflowed);
    }

    #[test]
    fn a_callers_own_tokens_are_masked_at_every_cut() {
        let rules = Rules::default().with_token_prefix("acme_", 6).unwrap();
        let text = "use acme_abc123 and acme_abc here\nacme_xyz7890";
        let expected = rules.redact(text);
        assert_eq!(expected, "use ****c123 and acme_abc here\n****7890");
        for at in boundaries(text) {
            let mut s = StreamSanitiser::with_rules(Limits::default(), rules.clone());
            let mut out = s.push(&sk(0), &text[..at]).text;
            out.push_str(&s.push(&sk(0), &text[at..]).text);
            out.push_str(&s.finish(&sk(0)).text);
            assert_eq!(out, expected, "{at}");
        }
    }

    #[test]
    fn no_limit_ever_lets_a_secret_or_more_bytes_through() {
        let token = |n: usize| format!("{}{n:04}Zq8Zq8Zq8Zq8Zq8Zq8", concat!("gh", "p_"));
        let mut rng = Lcg(0xb0d9);
        for _ in 0..4000 {
            let mut secrets = Vec::new();
            let mut text = String::new();
            for n in 0..rng.next(8) {
                let (a, b) = (body(2 * n), body(2 * n + 1));
                text.push_str(&match rng.next(6) {
                    0 => format!("{}\n{a}\n{b}\nab{n}Yy==\n{}\n", edge("BEGIN"), edge("END")),
                    1 => format!("{a}\n{b}\nab{n}Yy==\n{}\n", edge("END")),
                    2 => format!("note {} and more\n", token(n)),
                    3 => format!("{}: {}\n", concat!("pass", "word"), token(n)),
                    4 => format!("some words here {n}\n"),
                    _ => "é word ".repeat(rng.next(20)),
                });
                secrets.extend([a, b, format!("ab{n}Yy=="), format!("{n:04}Zq8Zq8")]);
            }
            let bounds = limits(rng.next(400), rng.next(600));
            let most = bounds.per_stream_bytes.min(bounds.aggregate_bytes);
            let mut s = StreamSanitiser::new(bounds);
            let (mut out, mut noticed, mut withheld) = (String::new(), false, 0);
            for chunk in random_chunks(&text, &mut rng) {
                let p = s.push(&sk(0), chunk);
                assert!(s.retained_bytes() <= most, "{bounds:?}");
                out.push_str(&p.text);
                noticed |= p.overflowed;
                withheld += p.withheld_bytes;
            }
            out.push_str(&s.finish(&sk(0)).text);
            for secret in &secrets {
                assert!(!out.contains(secret), "{bounds:?} {text:?}\n{out:?}");
            }
            assert_eq!(noticed, out.contains(WITHHELD_NOTICE));
            assert!(noticed || withheld == 0);
            if !noticed {
                assert_eq!(out, redact(&text));
            }
        }
    }

    #[test]
    fn debug_output_leaves_out_the_held_text() {
        let mut s = StreamSanitiser::default();
        s.push(&sk(0), "hunter2hunter2");
        let shown = format!("{s:?}");
        assert!(
            !shown.contains("hunter2") && shown.contains("open_streams: 1"),
            "{shown}"
        );
    }

    #[test]
    fn hostile_streams_are_read_in_linear_time() {
        let time = |text: &str, size: usize| {
            let started = std::time::Instant::now();
            let mut s = StreamSanitiser::new(limits(usize::MAX, usize::MAX));
            for chunk in text.as_bytes().chunks(size) {
                s.push_bytes(&sk(0), chunk);
            }
            s.finish(&sk(0));
            started.elapsed()
        };
        let labels: String = (0..8000).map(|n| format!("{}\n", label(n))).collect();
        for unit in [
            "a ",
            "a",
            "key: a; ",
            "{key:,",
            "key=\"a\\",
            "a://b:c",
            "basic authorization ",
            "curl -u a:b ",
            "-----BEGIN ",
            "-----END ",
            "------",
            "AAAA\\n",
            "a\n",
            "\u{FFFD}",
            labels.as_str(),
        ] {
            for size in [1, 64] {
                let text = |bytes: usize| -> String {
                    let end = unit.len() * (bytes / unit.len() + 1);
                    unit.chars().cycle().take(end.min(bytes)).collect()
                };
                let (small, large) = (text(10_000), text(80_000));
                let small = (0..2).map(|_| time(&small, size)).min().unwrap();
                let large = time(&large, size);
                let unit = &unit[..unit.len().min(20)];
                println!("{unit:?} by {size}: {small:?} for 10 kB, {large:?} for 80 kB");
                assert!(
                    large < small * 8 * 4 + std::time::Duration::from_millis(100),
                    "{unit:?} by {size}: {small:?} then {large:?}"
                );
            }
        }
    }

    /// Returns the BEGIN line of a key with a label of its own.
    fn label(n: usize) -> String {
        format!("-----BEGIN A{n} PRIVATE KEY-----")
    }

    #[test]
    fn malformed_json_streams_like_redact() {
        let text = "{\"token\": \"ghp_abcdefghijklmnopqrstuvwxyz0123\", \"nested\": {\"api_key\":\n\"open string with spaces and \\\" quote, \"password\":\"pw\"}]]]";
        let mut rng = Lcg(42);
        for _ in 0..200 {
            let chunks = random_chunks(text, &mut rng);
            assert_eq!(run(&chunks), redact(text));
        }
    }
}
