//! Log files of older versions: a line of JSON for each entry, oldest first.

use super::matches;
use std::io::{self, Read, Seek, SeekFrom};
use tipiti_api::QueryFilter;
use tipiti_protocol::api::QueryEntry;

/// How much of a segment is read at a time.
const BLOCK: u64 = 64 << 10;
/// Enough to find a whole entry from any position, unless a URL is very long.
const PROBE: u64 = 4 << 10;

/// Adds matching entries older than `before`, newest first.
pub(super) fn read(
    file: &mut (impl Read + Seek),
    filter: &QueryFilter,
    before: u64,
    entries: &mut Vec<QueryEntry>,
) -> io::Result<()> {
    let end = end_of_older(file, before)?;
    lines_backwards(file, end, |line| {
        if line_id(line).is_some_and(|id| id >= before) || !may_match(filter, line) {
            return true;
        }
        let Ok(entry) = serde_json::from_slice::<QueryEntry>(line) else { return true };
        if entry.id < before
            && matches(filter, &entry.domain, &entry.client, entry.device.as_deref(), entry.outcome)
        {
            entries.push(entry);
        }
        entries.len() < filter.limit
    })
}

/// The id of the last line that has one.
pub(super) fn last_id(file: &mut (impl Read + Seek)) -> io::Result<Option<u64>> {
    let end = file.seek(SeekFrom::End(0))?;
    let mut last = None;
    lines_backwards(file, end, |line| {
        last = line_id(line);
        last.is_none()
    })?;
    Ok(last)
}

/// A position in a segment that every entry older than `before` ends at or
/// before. Ids only grow, so each step can skip half of what is left.
fn end_of_older(file: &mut (impl Read + Seek), before: u64) -> io::Result<u64> {
    let (mut low, mut high) = (0, file.seek(SeekFrom::End(0))?);
    let mut probe = Vec::with_capacity(PROBE as usize);
    while high - low > BLOCK {
        let middle = low + (high - low) / 2;
        file.seek(SeekFrom::Start(middle))?;
        probe.clear();
        file.by_ref().take(PROBE).read_to_end(&mut probe)?;
        let mut start = middle;
        // The probe begins inside a line. Only a whole entry can be trusted:
        // the digits at the start of a damaged line may be wrong.
        let entry = probe.split_inclusive(|b| *b == b'\n').find_map(|line| {
            let at = start;
            start += line.len() as u64;
            serde_json::from_slice::<QueryEntry>(line).ok().map(|entry| (at, entry.id))
        });
        match entry {
            Some((_, id)) if id < before => low = middle,
            Some((at, _)) => high = at,
            // Very long or damaged lines: what is left gets read line by line.
            None => break,
        }
    }
    Ok(high)
}

/// Calls `visit` with the lines before `end`, last one first, until it returns
/// `false`. A line may be longer than a block.
fn lines_backwards(
    file: &mut (impl Read + Seek),
    end: u64,
    mut visit: impl FnMut(&[u8]) -> bool,
) -> io::Result<()> {
    let mut start = end;
    // The end of a line whose beginning was not read yet.
    let mut tail: Vec<u8> = Vec::new();
    while start > 0 {
        // Reading as much again as is waiting keeps the copying in proportion
        // to the length of the line.
        let size = start.min(BLOCK.max(tail.len() as u64));
        start -= size;
        file.seek(SeekFrom::Start(start))?;
        let mut block = vec![0; size as usize];
        file.read_exact(&mut block)?;
        let mut unsearched = block.len();
        block.append(&mut tail);
        while let Some(newline) = block[..unsearched].iter().rposition(|b| *b == b'\n') {
            if !visit(&block[newline + 1..]) {
                return Ok(());
            }
            block.truncate(newline);
            unsearched = newline;
        }
        tail = block;
    }
    if !tail.is_empty() {
        visit(&tail);
    }
    Ok(())
}

/// The id at the start of a line, without parsing the rest. The comma shows
/// that no digit is missing, because a power loss can cut a line anywhere.
fn line_id(line: &[u8]) -> Option<u64> {
    let rest = line.strip_prefix(b"{\"id\":")?;
    let digits = &rest[..rest.iter().position(|b| *b == b',')?];
    str::from_utf8(digits).ok()?.parse().ok()
}

/// Rules out most lines without parsing them. JSON has the wanted text as it
/// is, or a backslash where a character was escaped.
fn may_match(filter: &QueryFilter, line: &[u8]) -> bool {
    let Ok(text) = str::from_utf8(line) else { return false };
    let has = |wanted: &str| wanted.is_empty() || text.contains(wanted) || line.contains(&b'\\');
    has(&filter.search) && has(&filter.client)
}

#[cfg(test)]
mod tests {
    use super::{super::tests::*, *};
    use tipiti_protocol::api::Outcome;

    fn all_lines_backwards(content: &[u8]) -> Vec<Vec<u8>> {
        let mut lines = Vec::new();
        let visit = |line: &[u8]| {
            lines.push(line.to_vec());
            true
        };
        lines_backwards(&mut io::Cursor::new(content), content.len() as u64, visit).unwrap();
        lines
    }

    /// A segment as a crash, a full disk or an odd name can leave it.
    fn damaged_segment(dice: &mut Dice, id: &mut u64, lines: u64) -> Vec<u8> {
        let mut content = Vec::new();
        for _ in 0..lines {
            *id += 1 + dice.below(3);
            let domain = dice.pick(&[
                "ads.example",
                "site.example",
                r"od\d.example",
                "\"q\".example",
                "bücher.example",
            ]);
            let mut entry = entry(*id, &format!("{}.{domain}", dice.below(50)));
            entry.client = format!("10.0.0.{}", dice.below(4));
            entry.device = dice.pick(&[None, Some("Ana's phone".into()), Some(r"TV \ den".into())]);
            entry.outcome = dice.pick(&[Outcome::Cached, Outcome::Blocked, Outcome::Forwarded]);
            if dice.below(400) == 0 {
                entry.url = Some("u".repeat(dice.pick(&[5_000, 70_000, 200_000])));
            }
            let mut line = line(&entry);
            match dice.below(60) {
                // The rest of the line is missing, and the next one follows directly.
                0 => line.truncate(dice.below(line.len() as u64) as usize),
                1 => line.splice(0..0, [0; 40]).for_each(drop),
                2 => line = b"{\"id\":99999999999,\"time\":garbage}\n".to_vec(),
                3 => line = b"{\"id\":1,garbage\n".to_vec(),
                4 => line = b"\n".to_vec(),
                5 => line[20] = 0xff,
                _ => {}
            }
            content.extend(line);
        }
        content
    }

    /// What the log answers when every segment is read from its beginning.
    fn read_forward(
        segments: &[(u64, Vec<QueryEntry>)],
        filter: &QueryFilter,
        before: u64,
    ) -> Vec<QueryEntry> {
        let mut found = Vec::new();
        for (_, entries) in segments.iter().rev().filter(|(first, _)| *first < before) {
            let older = entries.iter().take_while(|e| e.id < before);
            let mut matching: Vec<_> = older
                .filter(|e| matches(filter, &e.domain, &e.client, e.device.as_deref(), e.outcome))
                .cloned()
                .collect();
            matching.reverse();
            found.extend(matching);
        }
        found.truncate(filter.limit);
        found
    }

    #[test]
    fn segments_read_backwards_answer_like_segments_read_forward() {
        let mut dice = Dice(0x7197_1717);
        for round in 0..6 {
            let mut id = 1_000;
            let (mut files, mut parsed) = (Vec::new(), Vec::new());
            for lines in [3, 900, 0, 40, 900, 400] {
                let first = id + 1;
                let mut content = damaged_segment(&mut dice, &mut id, lines);
                if dice.below(2) == 0 {
                    content.pop();
                }
                let entries = content.split(|b| *b == b'\n').filter_map(|l| serde_json::from_slice(l).ok());
                parsed.push((first, entries.collect::<Vec<QueryEntry>>()));
                files.push((first, io::Cursor::new(content)));
                id += 1;
            }
            for _ in 0..100 {
                let filter = QueryFilter {
                    limit: dice.pick(&[1, 7, 100, 500, 100_000]),
                    before: None,
                    search: dice
                        .pick(&["", "", "7.ads", "site", r"d\d", "\"q", "ü", "absent", "domain", "\n"])
                        .into(),
                    client: dice.pick(&["", "", "10.0.0.3", "Ana's phone", r"TV \ den", "nobody"]).into(),
                    outcome: dice.pick(&[None, None, Some(Outcome::Blocked)]),
                };
                let inside = 1_000 + dice.below(id);
                let before = dice.pick(&[u64::MAX, 0, inside, inside, inside]);
                let mut found = Vec::new();
                for (_, file) in files.iter_mut().rev().filter(|(first, _)| *first < before) {
                    if found.len() < filter.limit {
                        read(file, &filter, before, &mut found).unwrap();
                    }
                }
                let ids = |entries: &[QueryEntry]| entries.iter().map(|e| e.id).collect::<Vec<_>>();
                let expected = read_forward(&parsed, &filter, before);
                assert_eq!(ids(&found), ids(&expected), "round {round}, before {before}, {filter:?}");
                assert!(
                    found == expected,
                    "round {round}, before {before}, {filter:?}: same ids, other fields"
                );
            }
        }
    }

    #[test]
    fn lines_come_backwards_whatever_their_length() {
        let block = BLOCK as usize;
        for lengths in [
            vec![],
            vec![0],
            vec![5, 0, 0, 7],
            vec![block - 1, block, block + 1],
            vec![3, 5 * block + 17, 2, 9 * block],
        ] {
            let lines: Vec<Vec<u8>> =
                lengths.iter().enumerate().map(|(n, length)| vec![b'a' + n as u8; *length]).collect();
            let content = lines.join(&b'\n');
            let visited = all_lines_backwards(&content);
            // An empty line at the very start is indistinguishable from the start.
            let expected: Vec<_> = lines
                .iter()
                .enumerate()
                .rev()
                .filter(|(n, l)| *n > 0 || !l.is_empty())
                .map(|(_, l)| l)
                .collect();
            assert!(
                visited.iter().eq(expected.iter().copied()),
                "lines of {lengths:?} bytes | received: {:?}",
                visited.iter().map(Vec::len).collect::<Vec<_>>()
            );
        }
        let mut visits = 0;
        let stop = |_: &[u8]| {
            visits += 1;
            visits < 2
        };
        lines_backwards(&mut io::Cursor::new(b"a\nb\nc\nd"), 7, stop).unwrap();
        assert_eq!(visits, 2, "lines visited after `visit` returned false");
    }

    /// Counts what is read, because reading too much is slow but not wrong.
    struct CountedFile {
        content: io::Cursor<Vec<u8>>,
        bytes_read: u64,
    }

    impl Read for CountedFile {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = self.content.read(buffer)?;
            self.bytes_read += count as u64;
            Ok(count)
        }
    }

    impl Seek for CountedFile {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.content.seek(position)
        }
    }

    #[test]
    fn halving_finds_an_entry_after_reading_little() {
        let content: Vec<u8> = (0..40_000).flat_map(|n| line(&entry(10 + 2 * n, "host.example"))).collect();
        let length = content.len() as u64;
        let mut file = CountedFile { content: io::Cursor::new(content), bytes_read: 0 };
        for before in [0, 10, 11, 4_000, 40_011, 80_007, 80_008, 80_009, u64::MAX] {
            file.bytes_read = 0;
            let end = end_of_older(&mut file, before).unwrap();
            let mut newest = None;
            lines_backwards(&mut file, end, |line| {
                newest = line_id(line).filter(|id| *id < before);
                newest.is_none()
            })
            .unwrap();
            let expected = if before <= 10 { None } else { Some((before - 1).min(80_008) & !1) };
            assert_eq!(newest, expected, "newest id before {before}");
            assert!(
                file.bytes_read < 5 * BLOCK,
                "before {before}: read {} of {length} bytes | expected: less than {}",
                file.bytes_read,
                5 * BLOCK
            );
        }
    }

    #[test]
    fn halving_never_skips_an_older_entry() {
        let mut content = Vec::new();
        // Every entry is asked for once, so some of them lie across the
        // position where a step looks.
        let ends: Vec<u64> = (0..2_000)
            .map(|id| {
                content.extend(line(&entry(id, "host.example")));
                content.len() as u64
            })
            .collect();
        let mut file = io::Cursor::new(content);
        for (id, end) in ends.iter().enumerate() {
            let found = end_of_older(&mut file, id as u64 + 1).unwrap();
            let expected = *end..=end + BLOCK + PROBE;
            assert!(expected.contains(&found), "after entry {id}: {found} | expected: {expected:?}");
        }
    }

    #[test]
    fn an_id_counts_only_with_the_comma_after_it() {
        for (line, expected) in [
            (r#"{"id":1234,"time":1}"#, Some(1234)),
            (r#"{"id":1234,"#, Some(1234)),
            (r#"{"id":1234"#, None),
            (r#"{"id":12"#, None),
            (r#"{"id":12{"id":1235,"time":1}"#, None),
            (r#"{"id":,"#, None),
            (r#"{"id":99999999999999999999999,"#, None),
            (r#"{"time":1,"id":1234,"#, None),
            ("", None),
        ] {
            assert_eq!(line_id(line.as_bytes()), expected, "{line}");
        }
    }

    #[test]
    fn the_id_is_the_first_field_written() {
        let line = line(&entry(1234, "host.example"));
        let text = String::from_utf8_lossy(&line);
        assert!(text.starts_with(r#"{"id":1234,"#), "{text} | expected to start with: {{\"id\":1234,");
    }

    #[test]
    fn lines_are_ruled_out_only_when_they_cannot_match() {
        let written = |domain: &str| line(&entry(1, domain));
        for (search, client, line, expected) in [
            ("host", "", written("host.example"), true),
            ("other", "", written("host.example"), false),
            ("host", "10.0.0.1", written("host.example"), true),
            ("host", "10.0.0.2", written("host.example"), false),
            (r"a\b", "", written(r"a\b.example"), true),
            ("a\"b", "", written("a\"b.example"), true),
            ("a\"b", "", written("host.example"), false),
            ("é", "", written("é.example"), true),
            // Another program may escape more than it has to.
            ("host", "", br#"{"id":1,"domain":"\u0068ost.example"}"#.to_vec(), true),
            ("", "", b"\xff".to_vec(), false),
        ] {
            let filter = QueryFilter { search: search.into(), client: client.into(), ..Default::default() };
            let text = String::from_utf8_lossy(&line);
            assert_eq!(may_match(&filter, &line), expected, "search {search:?}, client {client:?}: {text}");
        }
    }
}
