//! The file of a backup: a `tar` archive in gzip, so that it can be looked into
//! without Ampulex. Writes and reads only the little of `tar` that this needs.

use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use std::io::{self, BufRead, Read, Write};

const BLOCK: usize = 512;
/// The longest name without the field for the directories above it.
const SHORT_NAME: usize = 100;
/// Ends an archive, as `tar` wants it.
const END: [u8; 2 * BLOCK] = [0; 2 * BLOCK];

/// What the archive says about one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// With `/` between directories.
    pub name: String,
    /// Who may read it, as on Unix.
    pub mode: u32,
    /// Seconds since 1970.
    pub modified: u64,
    pub size: u64,
}

pub struct Writer<W: Write>(GzEncoder<W>);

impl<W: Write> Writer<W> {
    pub fn new(to: W) -> Self {
        Self(GzEncoder::new(to, Compression::default()))
    }

    /// Adds a file with exactly the size that `entry` has. Fails if `content` ends before that.
    pub fn add(&mut self, entry: &Entry, content: impl Read) -> io::Result<()> {
        self.0.write_all(&header(entry).map_err(io::Error::other)?)?;
        let copied = io::copy(&mut content.take(entry.size), &mut self.0)?;
        if copied < entry.size {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.0.write_all(&END[..padding(entry.size)])
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.0.write_all(&END)?;
        self.0.finish()
    }
}

/// How many bytes fill the last block of a file.
fn padding(size: u64) -> usize {
    (size.wrapping_neg() % BLOCK as u64) as usize
}

fn header(entry: &Entry) -> Result<[u8; BLOCK], String> {
    let Entry { name, mode, modified, size } = entry;
    let (directories, file) = match name.len() {
        0..=SHORT_NAME => ("", name.as_str()),
        // The first `/` after which the rest fits.
        _ => name
            .split_at_checked(name.len() - SHORT_NAME - 1)
            .and_then(|(start, rest)| {
                let at = start.len() + rest.find('/')?;
                (at <= 155).then(|| (&name[..at], &name[at + 1..]))
            })
            .ok_or_else(|| format!("invalid name: {name:?} | expected: at most {SHORT_NAME} bytes"))?,
    };
    let mut block = [0; BLOCK];
    let mut put = |at: usize, text: &str| block[at..at + text.len()].copy_from_slice(text.as_bytes());
    put(0, file);
    put(100, &format!("{mode:07o}"));
    put(108, "0000000");
    put(116, "0000000");
    if *size > 0o777_7777_7777 {
        return Err(format!("{name} has {size} bytes | expected: less than 8 GiB"));
    }
    put(124, &format!("{size:011o}"));
    put(136, &format!("{:011o}", modified.min(&0o777_7777_7777)));
    put(156, "0");
    put(257, "ustar\x0000");
    put(345, directories);
    let sum = checksum(&block);
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    Ok(block)
}

/// The sum of a header, in which its own field counts as spaces.
fn checksum(block: &[u8; BLOCK]) -> u32 {
    let others = block[..148].iter().chain(&block[156..]);
    others.map(|byte| u32::from(*byte)).sum::<u32>() + 8 * u32::from(b' ')
}

fn parse(block: &[u8; BLOCK]) -> Option<Entry> {
    let text = |at: usize, length: usize| {
        let field = &block[at..at + length];
        std::str::from_utf8(&field[..field.iter().position(|b| *b == 0).unwrap_or(length)]).ok()
    };
    let number = |at, length| u64::from_str_radix(text(at, length)?.trim_end_matches(' '), 8).ok();
    // Nothing but plain files: a link could lead out of the directories.
    if number(148, 8)? != u64::from(checksum(block)) || text(257, 6)? != "ustar" || block[156] != b'0' {
        return None;
    }
    let (file, directories) = (text(0, SHORT_NAME)?, text(345, 155)?);
    let name = if directories.is_empty() { file.into() } else { format!("{directories}/{file}") };
    Some(Entry { name, mode: number(100, 8)? as u32, modified: number(136, 12)?, size: number(124, 12)? })
}

/// Reads an archive to its end, where gzip has the checksum, and gives each file
/// to `visit`. What `visit` leaves of a file is skipped.
pub fn read(
    from: impl BufRead,
    mut visit: impl FnMut(&Entry, &mut dyn Read) -> Result<(), String>,
) -> Result<(), String> {
    let damaged = |what: &dyn std::fmt::Display| {
        format!("the file is damaged or no backup: {what} | expected: a file that \"ampulexd backup\" wrote")
    };
    let mut from = GzDecoder::new(from);
    let mut block = [0; BLOCK];
    loop {
        from.read_exact(&mut block).map_err(|e| damaged(&e))?;
        if block == END[..BLOCK] {
            break;
        }
        let entry = parse(&block).ok_or_else(|| damaged(&"invalid header of a file in it"))?;
        let mut content = (&mut from).take(entry.size);
        visit(&entry, &mut content)?;
        io::copy(&mut content, &mut io::sink()).map_err(|e| damaged(&e))?;
        // Also set when the archive ended before the file did.
        if content.limit() > 0 {
            return Err(damaged(&format!("{} is cut off", entry.name)));
        }
        from.read_exact(&mut block[..padding(entry.size)]).map_err(|e| damaged(&e))?;
    }
    from.read_exact(&mut block).map_err(|e| damaged(&e))?;
    // This read checks the checksum.
    let is_end = from.read(&mut [0]).map_err(|e| damaged(&e))? == 0;
    if is_end && block == END[..BLOCK] { Ok(()) } else { Err(damaged(&"more data after its end")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, size: u64) -> Entry {
        Entry { name: name.into(), mode: 0o600, modified: 1_798_848_000, size }
    }

    fn write(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new());
        for (name, content) in files {
            writer.add(&entry(name, content.len() as u64), *content).unwrap();
        }
        writer.finish().unwrap()
    }

    fn read_all(bytes: &[u8]) -> Result<Vec<(Entry, Vec<u8>)>, String> {
        let mut found = Vec::new();
        read(bytes, |entry, content| {
            let mut bytes = Vec::new();
            content.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            found.push((entry.clone(), bytes));
            Ok(())
        })?;
        Ok(found)
    }

    #[test]
    fn files_of_every_size_and_length_of_name_come_back() {
        let long = format!("data/{}/{}", "d".repeat(140), "f".repeat(SHORT_NAME));
        let edge = "n".repeat(SHORT_NAME);
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("a/one", vec![1]),
            (&edge, vec![2; 511]),
            (&long, vec![3; 512]),
            ("z", vec![4; 513]),
        ];
        let borrowed: Vec<_> = files.iter().map(|(name, content)| (*name, content.as_slice())).collect();
        let found = read_all(&write(&borrowed)).unwrap();
        let expected: Vec<_> =
            files.into_iter().map(|(name, content)| (entry(name, content.len() as u64), content)).collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn what_does_not_fit_is_refused() {
        for (entry, expected) in [
            (entry(&"n".repeat(SHORT_NAME + 1), 0), "at most 100 bytes"),
            (entry(&format!("{}/f", "d".repeat(156)), 0), "at most 100 bytes"),
            (entry("large", 1 << 33), "less than 8 GiB"),
        ] {
            let error = header(&entry).unwrap_err();
            assert!(error.contains(expected), "{error} | expected: {expected}");
        }
        assert!(header(&entry("largest", (1 << 33) - 1)).is_ok());
    }

    #[test]
    fn a_file_that_became_shorter_is_an_error() {
        let error = Writer::new(Vec::new()).add(&entry("short", 3), &b"ab"[..]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn no_damage_goes_unnoticed() {
        let whole = write(&[("a", b"some content"), ("b", &[7; 600])]);
        assert!(read_all(&whole).is_ok());
        for length in 0..whole.len() {
            assert!(read_all(&whole[..length]).is_err(), "cut off after {length} of {} bytes", whole.len());
        }
        // The first ten bytes are the header of gzip, with a time and a system
        // that mean nothing here.
        for at in 10..whole.len() {
            let mut damaged = whole.clone();
            damaged[at] ^= 0x10;
            assert!(read_all(&damaged).is_err(), "byte {at} changed");
        }
    }

    /// Gzip without an archive of ours in it.
    #[test]
    fn other_content_is_refused() {
        let pack = |bytes: &[u8]| {
            let mut out = GzEncoder::new(Vec::new(), Compression::fast());
            out.write_all(bytes).unwrap();
            out.finish().unwrap()
        };
        let mut link = header(&entry("link", 0)).unwrap();
        link[156] = b'2';
        let sum = format!("{:06o}\0 ", checksum(&link));
        link[148..156].copy_from_slice(sum.as_bytes());
        for (name, content) in [
            ("text", vec![b'x'; 2 * BLOCK]),
            ("a link", [&link[..], &END].concat()),
            ("more after the end", [&END[..], b"x"].concat()),
        ] {
            let error = read_all(&pack(&content)).unwrap_err();
            assert!(error.contains("damaged or no backup"), "{name}: {error}");
        }
        assert!(read_all(b"[dns]\nport = 53\n").unwrap_err().contains("damaged or no backup"), "no gzip");
        assert_eq!(read_all(&pack(&END)), Ok(vec![]), "an empty archive");
    }
}
