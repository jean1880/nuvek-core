use super::*;
use nuvek_core::scrub::mask::stream::{StreamKey, StreamSanitiser};

/// Returns every sample of the scored test, ordinary text included.
fn samples() -> Vec<String> {
    let fakes = kinds()
        .into_iter()
        .flat_map(|(name, generate)| corpus(SEED, name, generate));
    let examples = rule_examples(SEED)
        .into_iter()
        .flat_map(|(_, placed)| placed);
    let ordinary = ordinary(SEED).into_iter().flat_map(|(_, texts)| texts);
    let mut samples: Vec<String> = fakes
        .chain(examples)
        .map(|placed| placed.text)
        .chain(ordinary)
        .collect();
    samples.sort_unstable();
    samples.dedup();
    samples
}

/// Streams the pieces and checks that they publish exactly `expected`, and never anything else first.
fn check<'a>(pieces: impl Iterator<Item = &'a [u8]>, expected: &str, case: &str) {
    let mut sanitiser = StreamSanitiser::default();
    let key = StreamKey::default();
    let mut shown = String::new();
    for piece in pieces {
        shown.push_str(&sanitiser.push_bytes(&key, piece).text);
        assert!(expected.starts_with(&shown), "{case}: {shown:?}");
    }
    shown.push_str(&sanitiser.finish(&key).text);
    assert_eq!(shown, expected, "{case}");
    assert_eq!(
        (sanitiser.retained_bytes(), sanitiser.open_streams()),
        (0, 0)
    );
}

/// Streams one sample cut at every byte, cut twice at random, and byte by byte.
fn check_sample(text: &str) {
    let expected = mask::redact(text);
    let bytes = text.as_bytes();
    for cut in 0..=bytes.len() {
        let pieces = [&bytes[..cut], &bytes[cut..]];
        check(
            pieces.into_iter(),
            &expected,
            &format!("{text:?} cut at {cut}"),
        );
    }
    let mut r = Rng::new(SEED, text);
    for _ in 0..16 {
        let mut cuts = [0; 2].map(|_| (r.draw() % (bytes.len() as u64 + 1)) as usize);
        cuts.sort_unstable();
        let [a, b] = cuts;
        let pieces = [&bytes[..a], &bytes[a..b], &bytes[b..]];
        check(
            pieces.into_iter(),
            &expected,
            &format!("{text:?} cut at {cuts:?}"),
        );
    }
    check(
        bytes.chunks(1),
        &expected,
        &format!("{text:?} byte by byte"),
    );
}

#[test]
fn every_sample_streams_like_whole_text_at_every_cut() {
    let samples = samples();
    assert!(samples.len() > 1000, "{}", samples.len());
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    std::thread::scope(|scope| {
        for worker in 0..workers {
            let share = samples.iter().skip(worker).step_by(workers);
            scope.spawn(move || share.for_each(|text| check_sample(text)));
        }
    });
}
