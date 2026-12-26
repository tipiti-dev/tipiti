//! Downloaded lists as they are kept: as gzip, because on a router they lie on
//! a RAM disk. The checksum inside also finds damage.

use flate2::{Compression, bufread::MultiGzDecoder, write::GzEncoder};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
};
use tipiti_filter::{Inspection, inspect_list};
use tipiti_platform::files;

/// What was found in a list while it was stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    /// Bytes of the text.
    pub bytes: u64,
    /// Bytes of the file.
    pub file_bytes: u64,
    pub found: Inspection,
}

/// The largest list to accept.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Bytes from the server and bytes of the text.
    pub text: u64,
    /// Bytes of the file, which is in memory on a RAM disk.
    pub file: u64,
}

impl Limits {
    /// Refuses a list whose size is known to be too large before it is read.
    pub fn check_size(&self, bytes: u64) -> Result<(), String> {
        if bytes <= self.text {
            return Ok(());
        }
        Err(format!("the list has {bytes} bytes | expected: at most {} (limits.list_download)", self.text))
    }
}

/// Refuses to write more than the limit.
struct Capped<W> {
    to: W,
    remaining: u64,
}

impl<W: Write> Write for Capped<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let left = self.remaining.checked_sub(buffer.len() as u64);
        left.ok_or_else(|| io::Error::other("the list needs more memory than is free"))?;
        let length = self.to.write(buffer)?;
        self.remaining -= length as u64;
        Ok(length)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

/// Refuses to read more than the limit.
struct Limited<R> {
    from: R,
    remaining: u64,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = self.from.read(buffer)?;
        self.remaining = self
            .remaining
            .checked_sub(length as u64)
            .ok_or_else(|| io::Error::other("the list is larger than limits.list_download"))?;
        Ok(length)
    }
}

/// Writes a copy of everything that is read.
struct Tee<R, W> {
    from: R,
    to: W,
}

impl<R: Read, W: Write> Read for Tee<R, W> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = self.from.read(buffer)?;
        self.to.write_all(&buffer[..length])?;
        Ok(length)
    }
}

/// Reads a list to its end while it goes to `path`: as the server sent it when
/// that is gzip, compressed here otherwise. Fails if it is damaged, not a list
/// or larger than the limits.
pub fn store(source: impl Read, is_gzip: bool, limits: Limits, path: &Path) -> Result<Stored, String> {
    let file = File::create(path).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    let mut file = BufWriter::new(Capped { to: file, remaining: limits.file });
    let limit = limits.text;
    let source = Limited { from: source, remaining: limit };
    let checked = if is_gzip {
        let copied = BufReader::new(Tee { from: source, to: &mut file });
        // A gzip file may have several parts, and one decoder reads only the first.
        check(MultiGzDecoder::new(copied), limit)
    } else {
        let mut encoder = GzEncoder::new(&mut file, Compression::fast());
        check(Tee { from: source, to: &mut encoder }, limit)
            .and_then(|checked| encoder.finish().map(|_| checked))
    };
    let (bytes, found) = checked.map_err(|error| match error.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
            format!("the download is damaged: {error}")
        }
        _ => error.to_string(),
    })?;
    if !found.count.is_list {
        return Err("the download has no usable rules; the previous version stays active".into());
    }
    let file = file.into_inner().map_err(|e| e.to_string())?;
    let file_bytes = file.to.metadata().map_err(|e| e.to_string())?.len();
    Ok(Stored { bytes, file_bytes, found })
}

fn check(text: impl Read, limit: u64) -> io::Result<(u64, Inspection)> {
    let mut text = BufReader::new(Limited { from: text, remaining: limit });
    let found = inspect_list(&mut text)?;
    Ok((limit - text.get_ref().remaining, found))
}

/// Opens a stored list, or the plain text of an earlier version. A damaged
/// compressed file fails while it is read, at its end at the latest.
pub fn open(path: &Path) -> io::Result<Box<dyn BufRead + Send>> {
    let file = BufReader::new(File::open(path)?);
    Ok(match path.extension().is_some_and(|end| end == "gz") {
        true => Box::new(BufReader::new(MultiGzDecoder::new(file))),
        false => Box::new(file),
    })
}

/// A file on a RAM disk that is read once. What was read takes no memory.
struct Consumed {
    file: File,
    read: u64,
    released: u64,
}

impl Consumed {
    const STEP: u64 = 64 << 10;
}

impl Read for Consumed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.read - self.released >= Self::STEP {
            files::release_start(&self.file, self.read);
            self.released = self.read;
        }
        let length = self.file.read(buffer)?;
        self.read += length as u64;
        Ok(length)
    }
}

/// Like [`open`], but the file is gone afterwards, whether it is read to its
/// end or not.
pub fn take(path: &Path) -> io::Result<Box<dyn BufRead + Send>> {
    let file = File::options().read(true).write(true).open(path)?;
    if fs::remove_file(path).is_err() {
        // Windows may refuse to delete an open file.
        return open(path);
    }
    let file = BufReader::new(Consumed { file, read: 0, released: 0 });
    Ok(match path.extension().is_some_and(|end| end == "gz") {
        true => Box::new(BufReader::new(MultiGzDecoder::new(file))),
        false => Box::new(file),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const LIMIT: Limits = Limits { text: 1 << 20, file: 1 << 20 };

    /// A file that is deleted when the test ends.
    struct TestFile(PathBuf);

    impl TestFile {
        fn new(name: &str) -> Self {
            Self(std::env::temp_dir().join(format!("tipiti-store-{}-{name}", std::process::id())))
        }
        fn read(&self) -> io::Result<String> {
            let mut text = String::new();
            open(&self.0)?.read_to_string(&mut text)?;
            Ok(text)
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn gzip(text: &str) -> Vec<u8> {
        let mut out = GzEncoder::new(Vec::new(), Compression::default());
        out.write_all(text.as_bytes()).unwrap();
        out.finish().unwrap()
    }

    fn sample() -> String {
        (0..20_000).map(|n| format!("||host{n}.example^\n! note {n}\n")).collect()
    }

    #[test]
    fn a_file_never_gets_larger_than_its_limit() {
        let (file, text) = (TestFile::new("capped.gz"), sample());
        for (sent, is_gzip) in [(gzip(&text), true), (text.clone().into_bytes(), false)] {
            let size = store(&sent[..], is_gzip, LIMIT, &file.0).unwrap().file_bytes;
            assert!(store(&sent[..], is_gzip, Limits { file: size, ..LIMIT }, &file.0).is_ok());
            let error = store(&sent[..], is_gzip, Limits { file: size - 1, ..LIMIT }, &file.0).unwrap_err();
            assert!(error.contains("more memory than is free"), "gzip {is_gzip}: {error}");
            assert!(fs::metadata(&file.0).unwrap().len() < size, "gzip {is_gzip}: too much was written");
        }
    }

    #[test]
    fn a_list_can_be_read_while_its_file_disappears() {
        // Longer than several steps, also when it is compressed.
        let text: String = (0..60_000_u64)
            .map(|n| format!("||{:x}.example^\n", n.wrapping_mul(0x9e37_79b9_7f4a_7c15)))
            .collect();
        for (name, is_gzip) in [("taken.gz", true), ("taken.txt", false)] {
            let file = TestFile::new(name);
            fs::write(&file.0, if is_gzip { gzip(&text) } else { text.clone().into_bytes() }).unwrap();
            assert!(fs::metadata(&file.0).unwrap().len() > 4 * Consumed::STEP);
            let mut read = String::new();
            take(&file.0).unwrap().read_to_string(&mut read).unwrap();
            assert!(read == text, "{name}: {} bytes | expected: the {} written", read.len(), text.len());
            assert!(!file.0.exists() || cfg!(windows), "{name} is still there");
        }
    }

    #[test]
    fn lists_come_back_as_they_were_whatever_the_server_sent() {
        let (file, text) = (TestFile::new("same.gz"), sample());
        let plain = store(text.as_bytes(), false, LIMIT, &file.0).unwrap();
        assert_eq!((plain.bytes, plain.found.count.domains), (text.len() as u64, 20_000));
        assert_eq!(plain.file_bytes, fs::metadata(&file.0).unwrap().len());
        assert!(plain.file_bytes < plain.bytes / 3, "{} bytes for {}", plain.file_bytes, plain.bytes);
        assert!(file.read().unwrap() == text, "a list compressed here is another one now");

        let (first, second) = text.split_at(text.len() / 3);
        for sent in [gzip(&text), [gzip(first), gzip(second)].concat()] {
            let stored = store(&sent[..], true, LIMIT, &file.0).unwrap();
            assert_eq!((stored.bytes, stored.found), (plain.bytes, plain.found));
            assert!(fs::read(&file.0).unwrap() == sent, "expected the bytes that the server sent");
            assert!(file.read().unwrap() == text, "a list compressed by the server is another one now");
        }
    }

    #[test]
    fn plain_files_of_earlier_versions_open() {
        let file = TestFile::new("plain.txt");
        fs::write(&file.0, "||a.com^\n").unwrap();
        assert_eq!(file.read().unwrap(), "||a.com^\n");
    }

    #[test]
    fn damage_is_found_in_downloads_and_in_files() {
        let (file, packed) = (TestFile::new("damaged.gz"), gzip(&sample()));
        let mut changed = packed.clone();
        changed[packed.len() / 2] ^= 4;
        let mut wrong_sum = packed.clone();
        wrong_sum[packed.len() - 6] ^= 1;
        let garbage = [&packed[..], b"garbage"].concat();
        for (name, damaged) in [
            ("a lost end", &packed[..packed.len() - 9]),
            ("a lost checksum", &packed[..packed.len() - 8]),
            ("only the start", &packed[..100]),
            ("nothing", &[]),
            ("a changed bit", &changed),
            ("another checksum", &wrong_sum),
            ("more after the end", &garbage),
        ] {
            let error = store(damaged, true, LIMIT, &file.0).expect_err(name);
            assert!(error.starts_with("the download is damaged"), "{name}: {error}");
            fs::write(&file.0, damaged).unwrap();
            assert!(file.read().is_err(), "a file with {name} was read without an error");
        }
    }

    #[test]
    fn a_known_size_above_the_limit_is_refused() {
        let limits = Limits { text: 10, ..LIMIT };
        assert_eq!(limits.check_size(10), Ok(()));
        assert_eq!(
            limits.check_size(11).unwrap_err(),
            "the list has 11 bytes | expected: at most 10 (limits.list_download)"
        );
    }

    #[test]
    fn limits_count_before_and_after_decompression() {
        let (file, text) = (TestFile::new("limit.gz"), sample());
        let packed = gzip(&text);
        for (sent, is_gzip) in [(&packed[..], true), (text.as_bytes(), false)] {
            let size = text.len() as u64;
            assert!(
                store(sent, is_gzip, Limits { text: size, ..LIMIT }, &file.0).is_ok(),
                "a list as large as the limit"
            );
            let error = store(sent, is_gzip, Limits { text: size - 1, ..LIMIT }, &file.0).unwrap_err();
            assert!(error.contains("limits.list_download"), "one byte less, gzip {is_gzip}: {error}");
        }
        // Empty parts take space on the disk but have no text.
        let empty: Vec<u8> = gzip("").repeat(2_000);
        let error = store(&empty[..], true, Limits { text: 30_000, ..LIMIT }, &file.0).unwrap_err();
        assert!(error.contains("limits.list_download"), "{} bytes without text: {error}", empty.len());
        assert!(fs::metadata(&file.0).unwrap().len() <= 30_000);
    }

    #[test]
    fn pages_are_refused() {
        let file = TestFile::new("page.gz");
        let page = "\n <!doctype html><p>Service unavailable ||x^";
        for (sent, is_gzip) in [(page.as_bytes(), false), (&gzip(page)[..], true)] {
            let error = store(sent, is_gzip, LIMIT, &file.0).unwrap_err();
            assert!(error.contains("no usable rules"), "gzip {is_gzip}: {error}");
        }
    }
}
