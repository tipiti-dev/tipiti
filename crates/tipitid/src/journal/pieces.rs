//! Log files: pieces one after another, oldest first. A piece has a [`Block`],
//! needs nothing from other pieces, and is written at once. Its length is at both
//! ends, so that a file can be read from its end:
//!
//! | Bytes | |
//! |---|---|
//! | 4 | length of the block |
//! | 4 | checksum of the next two fields |
//! | 8 | id of the first entry |
//! | | the block, see [`Block::write_to`] |
//! | 4 | the length again |
//!
//! All numbers have their lowest byte first. A crash can leave a part of a piece
//! anywhere. Whole ones before and after it are found by their lengths and checksum.

use super::block::{Block, Wanted};
use std::io::{self, Read, Seek, SeekFrom};
use tipiti_protocol::api::QueryEntry;
use xxhash_rust::xxh3::xxh3_64;

const HEADER: usize = 16;
/// Header and the length at the end.
const FRAME: usize = HEADER + 4;
/// How much of a file is read at a time.
const WINDOW: u64 = 64 << 10;
/// Enough to find a whole piece from any position, unless a URL is very long.
const PROBE: u64 = 40 << 10;
/// Larger than any piece: even entries that wait for a slow disk have 1 MiB
/// together, and the proxy reads URLs of at most 128 KiB. A damaged length could
/// otherwise ask for the whole file in memory.
const MAX_PIECE: u64 = 2 << 20;

/// Adds a piece to the bytes of a file.
pub(super) fn put_piece(file: &mut Vec<u8>, block: &Block) {
    let start = file.len();
    file.extend_from_slice(&[0; 8]);
    file.extend_from_slice(&block.first_id.to_le_bytes());
    block.write_to(file);
    let length = ((file.len() - start - HEADER) as u32).to_le_bytes();
    let checksum = xxh3_64(&file[start + 8..]) as u32;
    file[start..start + 4].copy_from_slice(&length);
    file[start + 4..start + 8].copy_from_slice(&checksum.to_le_bytes());
    file.extend_from_slice(&length);
}

struct Piece<'a> {
    first_id: u64,
    block: &'a [u8],
}

impl<'a> Piece<'a> {
    /// The piece that begins with these bytes, if it is whole.
    fn at_start(bytes: &'a [u8]) -> Option<Self> {
        let length = bytes.first_chunk::<4>()?;
        let end = (u32::from_le_bytes(*length) as usize).checked_add(HEADER)?;
        // Zeros are what a power loss leaves most often, and would match.
        if *length == [0; 4] || bytes.get(end..end.checked_add(4)?)? != length {
            return None;
        }
        let (checksum, rest) = bytes[4..end].split_first_chunk::<4>()?;
        let (first_id, block) = rest.split_first_chunk::<8>()?;
        let is_whole = xxh3_64(rest) as u32 == u32::from_le_bytes(*checksum);
        is_whole.then_some(Self { first_id: u64::from_le_bytes(*first_id), block })
    }

    fn size(&self) -> usize {
        self.block.len() + FRAME
    }

    /// The whole pieces among these bytes, which may begin and end anywhere.
    fn all(bytes: &'a [u8]) -> impl Iterator<Item = (usize, Self)> {
        let mut next = 0;
        std::iter::from_fn(move || {
            while next < bytes.len() {
                let at = next;
                if let Some(piece) = Self::at_start(&bytes[at..]) {
                    next += piece.size();
                    return Some((at, piece));
                }
                next += 1;
            }
            None
        })
    }
}

/// A part of a file in memory, for reading from the end to the beginning.
#[derive(Default)]
struct Window {
    start: u64,
    bytes: Vec<u8>,
}

impl Window {
    /// The bytes between two positions in the file.
    fn get(&mut self, file: &mut (impl Read + Seek), from: u64, to: u64) -> io::Result<&[u8]> {
        if from < self.start || to > self.start + self.bytes.len() as u64 {
            self.start = from.min(to.saturating_sub(WINDOW));
            self.bytes.resize((to - self.start) as usize, 0);
            file.seek(SeekFrom::Start(self.start))?;
            if let Err(error) = file.read_exact(&mut self.bytes) {
                self.bytes.clear();
                return Err(error);
            }
        }
        Ok(&self.bytes[(from - self.start) as usize..(to - self.start) as usize])
    }

    /// The bytes of the whole piece that ends at a position.
    fn piece_before(&mut self, file: &mut (impl Read + Seek), end: u64) -> io::Result<Option<Piece<'_>>> {
        if end < FRAME as u64 {
            return Ok(None);
        }
        let mut length = [0; 4];
        length.copy_from_slice(self.get(file, end - 4, end)?);
        let size = u64::from(u32::from_le_bytes(length)) + FRAME as u64;
        if size > end.min(MAX_PIECE) {
            return Ok(None);
        }
        let bytes = self.get(file, end - size, end)?;
        Ok(Piece::at_start(bytes).filter(|piece| piece.size() == bytes.len()))
    }
}

/// Calls `visit` with the blocks that begin before the id `before`, last one
/// first, until it returns `false`.
fn blocks_backwards(
    file: &mut (impl Read + Seek),
    before: u64,
    mut visit: impl FnMut(Block) -> bool,
) -> io::Result<()> {
    let mut window = Window::default();
    let mut end = end_of_older(file, before)?;
    while end > 0 {
        if let Some(piece) = window.piece_before(file, end)? {
            end -= piece.size() as u64;
            if piece.first_id < before
                && let Some(block) = Block::read(piece.first_id, piece.block)
                && !visit(block)
            {
                break;
            }
            continue;
        }
        // Damage. The next whole piece can end anywhere before it.
        let start = end.saturating_sub(WINDOW);
        let last = Piece::all(window.get(file, start, end)?).last();
        end = match last {
            Some((at, piece)) => start + (at + piece.size()) as u64,
            None if start == 0 => 0,
            // One can lie across the start.
            None => start + PROBE,
        };
    }
    Ok(())
}

/// A position that every piece that begins before the id `before` ends at or
/// before. Ids only grow, so each step can skip half of what is left.
fn end_of_older(file: &mut (impl Read + Seek), before: u64) -> io::Result<u64> {
    let (mut low, mut high) = (0, file.seek(SeekFrom::End(0))?);
    if before == u64::MAX {
        return Ok(high);
    }
    let mut probe = Vec::new();
    while high - low > WINDOW {
        let middle = low + (high - low) / 2;
        file.seek(SeekFrom::Start(middle))?;
        probe.clear();
        // A piece found at `high` or after it would leave the range as it is, forever.
        file.by_ref().take(PROBE.min(high - middle)).read_to_end(&mut probe)?;
        match Piece::all(&probe).next() {
            Some((_, piece)) if piece.first_id < before => low = middle,
            Some((at, _)) => high = middle + at as u64,
            // A very long piece or damage: what is left gets read piece by piece.
            None => break,
        }
    }
    Ok(high)
}

/// Adds matching entries older than `before`, newest first.
pub(super) fn read(
    file: &mut (impl Read + Seek),
    wanted: &Wanted<'_>,
    before: u64,
    entries: &mut Vec<QueryEntry>,
) -> io::Result<()> {
    blocks_backwards(file, before, |block| {
        block.search(wanted, before, entries);
        entries.len() < wanted.limit
    })
}

/// The id of the newest whole entry.
pub(super) fn last_id(file: &mut (impl Read + Seek)) -> io::Result<Option<u64>> {
    let mut last = None;
    blocks_backwards(file, u64::MAX, |block| {
        last = Some(block.last_id);
        false
    })?;
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            block::{MAX_BLOCK, OpenBlock},
            matches,
            tests::{Dice, Sample},
        },
        *,
    };
    use std::io::Cursor;
    use tipiti_api::QueryFilter;
    use tipiti_protocol::api::Outcome;

    /// A piece with these samples and ids, as many as have room, and its entries.
    fn piece(samples: &[(u64, Sample)]) -> (Vec<u8>, Vec<QueryEntry>) {
        let mut open = OpenBlock::new(samples[0].1.entry().max_size().max(MAX_BLOCK));
        let mut entries = Vec::new();
        for (id, sample) in samples {
            if !open.has_room(&sample.entry()) {
                break;
            }
            open.push(*id, &sample.entry());
            entries.push(sample.entry().to_api(*id));
        }
        let mut bytes = Vec::new();
        put_piece(&mut bytes, open.block());
        (bytes, entries)
    }

    fn random_piece(dice: &mut Dice, id: &mut u64, has_long_urls: bool) -> (Vec<u8>, Vec<QueryEntry>) {
        let samples: Vec<_> = (0..dice.pick(&[1, 1, 3, 40]))
            .map(|_| {
                *id += 1 + dice.below(3);
                let mut sample = Sample::random(dice, 50);
                if has_long_urls && dice.below(400) == 0 {
                    sample.url = Some("u".repeat(dice.pick(&[20_000, 70_000, 200_000])));
                }
                (*id, sample)
            })
            .collect();
        piece(&samples)
    }

    #[test]
    fn files_read_from_their_end_answer_like_a_list() {
        let mut dice = Dice(0x9_1ece);
        for round in 0..12 {
            let (mut file, mut whole, mut id) = (Vec::new(), Vec::new(), 1_000);
            for _ in 0..dice.pick(&[0, 1, 30, 600]) {
                let (mut bytes, entries) = random_piece(&mut dice, &mut id, round % 2 == 0);
                // Damage as a crash, a full disk or a bad sector can leave it.
                let length = bytes.len() as u64;
                match dice.below(if round % 2 == 0 { u64::MAX } else { 20 }) {
                    0 => bytes.truncate(dice.below(length) as usize),
                    1 => bytes.splice(0..0, vec![0; dice.pick(&[1, 40, 100_000])]).for_each(drop),
                    2 => bytes[dice.below(length) as usize] ^= 1 << dice.below(8),
                    3 => bytes.fill(0),
                    _ => {
                        whole.extend(entries);
                        file.extend(bytes);
                        continue;
                    }
                }
                // Only what is before a piece leaves it whole.
                if Piece::all(&bytes).next().is_some() {
                    whole.extend(entries);
                }
                file.extend(bytes);
            }
            let mut file = Cursor::new(file);
            assert_eq!(last_id(&mut file).unwrap(), whole.last().map(|e: &QueryEntry| e.id), "round {round}");
            for _ in 0..25 {
                let filter = QueryFilter {
                    limit: dice.pick(&[1, 7, 500, 100_000]),
                    search: dice.pick(&["", "", "7.site", "ü", "nowhere"]).into(),
                    client: dice.pick(&["", "", "10.0.0.3", "Gerät 2"]).into(),
                    outcome: dice.pick(&[None, None, Some(Outcome::Blocked)]),
                    before: None,
                };
                let inside = 1_000 + dice.below(id);
                let before = dice.pick(&[u64::MAX, 0, inside, inside, inside]);
                let mut received = Vec::new();
                read(&mut file, &Wanted::new(&filter), before, &mut received).unwrap();
                let expected = whole.iter().rev().filter(|e| {
                    e.id < before && matches(&filter, &e.domain, &e.client, e.device.as_deref(), e.outcome)
                });
                let expected: Vec<_> = expected.take(filter.limit).collect();
                let ids = |entries: &mut dyn Iterator<Item = u64>| entries.collect::<Vec<_>>();
                assert_eq!(
                    ids(&mut received.iter().map(|e| e.id)),
                    ids(&mut expected.iter().map(|e| e.id)),
                    "round {round}, before {before}, {filter:?}"
                );
                assert!(received.iter().eq(expected), "round {round}: same ids, other fields");
            }
        }
    }

    /// Every way to cut the last piece, as a crash can do it, with one more
    /// written behind it later.
    #[test]
    fn a_cut_piece_harms_no_other() {
        let of = |id: u64| piece(&[(id, Sample { domain: format!("{id}.example"), ..Sample::default() })]).0;
        let cut = of(2);
        for length in 0..=cut.len() {
            let mut expected = vec![3, 1];
            if length == cut.len() {
                expected.insert(1, 2);
            }
            let mut file = Cursor::new([&of(1)[..], &cut[..length], &of(3)[..]].concat());
            let mut ids = Vec::new();
            let visit = |block: Block| {
                ids.push(block.first_id);
                true
            };
            blocks_backwards(&mut file, u64::MAX, visit).unwrap();
            assert_eq!(ids, expected, "pieces when {length} of {} bytes are there", cut.len());
        }
    }

    /// Counts what is read, because reading too much is slow but not wrong.
    struct CountedFile {
        content: Cursor<Vec<u8>>,
        bytes_read: u64,
    }

    impl Read for CountedFile {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = self.content.read(buffer)?;
            self.bytes_read += count as u64;
            assert!(self.bytes_read < 64 << 20, "the search goes on without an end");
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
        let of = |id: u64| piece(&[(id, Sample::default()), (id + 1, Sample::default())]).0;
        let content: Vec<u8> = (0..40_000).flat_map(|n| of(10 + 10 * n)).collect();
        let length = content.len() as u64;
        let mut file = CountedFile { content: Cursor::new(content), bytes_read: 0 };
        for (before, expected) in [
            (10, None),
            (11, Some(10)),
            (20, Some(10)),
            (21, Some(20)),
            (200_005, Some(200_000)),
            (400_000, Some(399_990)),
            (400_001, Some(400_000)),
            (u64::MAX, Some(400_000)),
        ] {
            file.bytes_read = 0;
            let mut newest = None;
            blocks_backwards(&mut file, before, |block| {
                newest = Some(block.first_id);
                false
            })
            .unwrap();
            assert_eq!(newest, expected, "the newest piece before {before}");
            assert!(
                file.bytes_read < 10 * WINDOW,
                "before {before}: read {} of {length} bytes | expected: less than {}",
                file.bytes_read,
                10 * WINDOW
            );
        }
    }

    /// The end of a probe can hold a short piece that begins where the range ends,
    /// after a long one that reaches back beyond its middle.
    #[test]
    fn halving_ends_with_short_pieces_after_long_ones() {
        // Different numbers of pieces, so that the halves begin at different places.
        for (size, count) in
            [30, 33, 36, 39, 42].into_iter().flat_map(|k| (6..=24).map(move |n| (k << 10, n)))
        {
            let of = |n: u64| {
                let url = n.is_multiple_of(3).then(|| "u".repeat(size));
                piece(&[(10 * n, Sample { url, ..Sample::default() })]).0
            };
            let content: Vec<u8> = (1..=count).flat_map(of).collect();
            for before in (1..=10 * count + 5).step_by(4) {
                let mut file = CountedFile { content: Cursor::new(content.clone()), bytes_read: 0 };
                let mut newest = None;
                blocks_backwards(&mut file, before, |block| {
                    newest = Some(block.first_id);
                    false
                })
                .unwrap();
                let expected = Some((before - 1) / 10 * 10).filter(|id| *id > 0);
                assert_eq!(
                    newest,
                    expected.map(|id| id.min(10 * count)),
                    "before {before} of {count} pieces, {size} bytes"
                );
            }
        }
    }

    #[test]
    fn a_damaged_length_does_not_load_the_whole_file() {
        let of = |id: u64| piece(&[(id, Sample::default())]).0;
        let mut content: Vec<u8> = (1..=120_000).flat_map(of).collect();
        let length = content.len() as u64;
        assert!(length > 2 * MAX_PIECE, "{length} bytes are too few for this test");
        // Reads as the end of a piece that is nearly as long as the file.
        content.extend((length as u32 - 100).to_le_bytes());
        let mut file = CountedFile { content: Cursor::new(content), bytes_read: 0 };
        assert_eq!(last_id(&mut file).unwrap(), Some(120_000));
        assert!(
            file.bytes_read < 4 * WINDOW,
            "read {} of {length} bytes | expected: less than {}",
            file.bytes_read,
            4 * WINDOW
        );
    }

    /// Files stay on disk when Tipiti is updated.
    #[test]
    fn the_format_stays_the_same() {
        let sample = Sample {
            device: Some("tv".into()),
            domain: "a.ads.example".into(),
            outcome: Outcome::Blocked,
            code: 3,
            duration_us: 300,
            reason: Some(tipiti_protocol::api::Reason {
                lists: vec!["ads".into()],
                rule: "||ads.example^".into(),
            }),
            ..Sample::default()
        };
        let (bytes, _) = piece(&[(1_000, sample.clone()), (1_200, sample)]);
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let expected = "3500000098722724e803000000000000c801010403010107000b00040a00000100027476000403\
                        6164730100ac020d612e6164732e6578616d706c650801c801ac02c0140835000000";
        assert_eq!(hex, expected, "a piece with two entries");
    }
}
