//! A client query and an upstream answer, through every step a real pair takes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tipiti_dns::wire::{self, Age, Answer, LocalData, Query, TtlLimits, WireError};

fuzz_target!(|input: (&[u8], &[u8], u16)| {
    let (request, answer, limit) = input;
    // The server never offers less than the 512 bytes of plain DNS.
    let limit = usize::from(limit).max(512);
    let mut out = Vec::new();
    let query = match Query::parse(request) {
        Ok(query) => query,
        Err(error) => {
            let _: Option<()> = wire::write_format_error(&mut out, request, error);
            return;
        }
    };
    let _: Result<Answer, WireError> = check_answer(answer, &query, request, limit, &mut out);

    // What is written here must be readable again.
    let encoded = query.encode(query.id, true);
    let again = Query::parse(&encoded).expect("an encoded query parses");
    assert_eq!((again.name.as_bytes(), again.qtype), (query.name.as_bytes(), query.qtype));
    wire::write_local(&mut out, request, &query, 0, LocalData::Name(&query.name), 60, limit);
    assert!(out.len() <= limit, "local answer: {} bytes | expected: at most {limit}", out.len());
});

fn check_answer(
    message: &[u8],
    query: &Query,
    request: &[u8],
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<Answer, WireError> {
    let limits = TtlLimits { min: 0, max: 86_400, negative: 3600 };
    // Also with a question that fits, which random bytes would rarely contain.
    let mut fitting = query.encode(query.id, false);
    let question_end = fitting.len() - 11;
    fitting.truncate(question_end);
    fitting[2] |= 0x80;
    fitting[10..12].copy_from_slice(&[0, 0]);
    if let Some((counts, records)) = message.split_at_checked(5) {
        fitting[3] = counts[0];
        fitting[7] = counts[1] % 8;
        fitting[9] = counts[2] % 8;
        fitting[11] = counts[3] % 8;
        fitting.extend_from_slice(records);
    }
    for message in [message, &fitting] {
        let _ = wire::strip_ech(message);
        let Ok(answer) = Answer::parse(message, query, limits) else { continue };
        answer.addresses();
        wire::cname_targets(&answer.message).for_each(drop);
        if let Some(stripped) = wire::strip_ech(&answer.message) {
            Answer::parse(&stripped, query, limits).expect("an answer without ECH still parses");
        }
        for age in [Age::Fresh(30), Age::Stale(30)] {
            out.clear();
            out.extend_from_slice(&answer.message);
            wire::personalize(out, request, query, age, limit);
            assert!(out.len() <= limit, "reply: {} bytes | expected: at most {limit}", out.len());
            let records = wire::Records::new(out).expect("a reply has a question");
            assert!(records.into_iter().all(|r| r.is_ok()), "expected: whole records | received: {out:02x?} for {request:02x?}, stored {:02x?}", answer.message);
        }
    }
    Answer::parse(&fitting, query, limits)
}
