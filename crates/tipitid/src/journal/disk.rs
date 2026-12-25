//! The log on disk.

use super::{
    block::{Entry, MAX_BLOCK, OpenBlock, Wanted},
    lines, lock, pieces,
};
use std::{
    cmp::Reverse,
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tipiti_api::QueryFilter;
use tipiti_protocol::api::QueryEntry;
use tokio::sync::Notify;

/// The disk log is split so that dropping old entries is deleting a file.
const SEGMENTS: u64 = 8;
/// When this much waits for the disk, it is written at once.
pub(super) const WRITE_BUFFER: usize = 128 << 10;
/// Entries that wait for a slow disk take no more memory than this, about.
const MAX_PENDING: u64 = 1 << 20;

/// Entries in numbered files named after their first id. New entries wait in
/// memory until [`Self::flush`]. Only that, a clear and a search wait for the disk.
pub(super) struct DiskLog {
    /// Every DNS answer needs it while the disk log is on.
    pending: Mutex<Pending>,
    /// Locked while the disk works. Whoever needs other locks too takes this one
    /// first. That also keeps the entries in order.
    files: Mutex<Files>,
    /// Entries or a new limit wait for a flush.
    pub(super) is_waiting: Notify,
    /// They should not wait for more.
    pub(super) is_urgent: Notify,
}

/// What waits for a flush.
#[derive(Default)]
struct Pending {
    limit: u64,
    /// Full blocks, as files have them.
    pieces: Vec<u8>,
    open: Option<OpenBlock>,
    first_id: u64,
    /// Size of the pieces that a flush is writing.
    writing: usize,
    /// Size of all files after the last flush.
    written: u64,
    /// Entries that found no room since the last flush.
    lost: u64,
}

struct Files {
    directory: PathBuf,
    /// The last one that was not 0.
    limit: u64,
    /// Oldest first.
    segments: VecDeque<Segment>,
    /// The newest one, open for more.
    current: Option<File>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Segment {
    first_id: u64,
    size: u64,
    format: Format,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Format {
    /// See [`lines`]. Such files are only read.
    Lines,
    /// See [`pieces`]. Another format needs another file extension, because older
    /// versions skip files with one they do not know.
    Pieces,
}

impl Format {
    fn extension(self) -> &'static str {
        match self {
            Self::Lines => "jsonl",
            Self::Pieces => "blocks",
        }
    }
}

impl Segment {
    fn path(&self, directory: &Path) -> PathBuf {
        directory.join(format!("queries-{:016}.{}", self.first_id, self.format.extension()))
    }

    fn of_file(file: &fs::DirEntry) -> Option<Self> {
        let name = file.file_name().into_string().ok()?;
        let (first_id, extension) = name.strip_prefix("queries-")?.split_once('.')?;
        let format = [Format::Lines, Format::Pieces].into_iter().find(|f| f.extension() == extension)?;
        Some(Self { first_id: first_id.parse().ok()?, size: file.metadata().ok()?.len(), format })
    }
}

impl DiskLog {
    pub(super) fn open(directory: PathBuf, limit: u64) -> Self {
        let log = Self {
            pending: Mutex::new(Pending { limit, ..Pending::default() }),
            files: Mutex::new(Files::open(directory)),
            is_waiting: Notify::new(),
            is_urgent: Notify::new(),
        };
        log.flush();
        log
    }

    pub(super) fn set_limit(&self, limit: u64) {
        let old = std::mem::replace(&mut lock(&self.pending).limit, limit);
        if old != limit {
            self.is_waiting.notify_one();
            self.is_urgent.notify_one();
        }
    }

    pub(super) fn used(&self) -> u64 {
        let pending = lock(&self.pending);
        pending.written + (pending.writing + pending.exact_size()) as u64
    }

    /// About how many bytes wait for a flush.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        lock(&self.pending).size()
    }

    pub(super) fn last_id(&self) -> u64 {
        lock(&self.files).last_id()
    }

    /// Adds matching entries older than `before`, newest first, until there are
    /// as many as the filter wants.
    pub(super) fn search(
        &self,
        filter: &QueryFilter,
        wanted: &Wanted<'_>,
        before: u64,
        entries: &mut Vec<QueryEntry>,
    ) {
        self.flush();
        let (directory, segments) = {
            let files = lock(&self.files);
            (files.directory.clone(), files.segments.clone())
        };
        // Newest first. What was read of a file before an error still counts.
        let files_of = |format| {
            let older = segments.iter().rev().filter(move |s| s.format == format && s.first_id < before);
            older.filter_map(|segment| File::open(segment.path(&directory)).ok())
        };
        let known = entries.len();
        for mut file in files_of(Format::Pieces) {
            if entries.len() >= filter.limit {
                break;
            }
            let _ = pieces::read(&mut file, wanted, before, entries);
        }

        // After a downgrade, an older version may have written lines that are newer
        // than some pieces.
        let filter = QueryFilter { limit: filter.limit - known, ..filter.clone() };
        let mut found = Vec::new();
        for mut file in files_of(Format::Lines) {
            let is_full = entries.len() - known >= filter.limit;
            let is_older = |oldest: &QueryEntry| {
                lines::last_id(&mut file).ok().flatten().is_none_or(|last| last < oldest.id)
            };
            if found.len() >= filter.limit || is_full && entries.last().is_some_and(is_older) {
                break;
            }
            let _ = lines::read(&mut file, &filter, before, &mut found);
        }
        if !found.is_empty() {
            entries.append(&mut found);
            entries[known..].sort_unstable_by_key(|entry| Reverse(entry.id));
            entries.truncate(known + filter.limit);
        }
    }

    pub(super) fn write(&self, id: u64, entry: &Entry<'_>) {
        let mut pending = lock(&self.pending);
        let before = pending.size();
        pending.add(id, entry);
        let after = pending.size();
        drop(pending);
        if before == 0 && after > 0 {
            self.is_waiting.notify_one();
        }
        if before < WRITE_BUFFER && after >= WRITE_BUFFER {
            self.is_urgent.notify_one();
        }
    }

    pub(super) fn flush(&self) {
        self.flush_with(|| {});
    }

    /// `pause` runs when the pieces are about to be written, as if the disk were slow.
    fn flush_with(&self, pause: impl FnOnce()) {
        let mut files = lock(&self.files);
        let (pieces, first_id, limit, lost) = {
            let mut pending = lock(&self.pending);
            pending.close();
            let pieces = std::mem::take(&mut pending.pieces);
            pending.writing = pieces.len();
            (pieces, pending.first_id, pending.limit, std::mem::take(&mut pending.lost))
        };
        pause();
        files.append(&pieces, first_id, limit);
        {
            let mut pending = lock(&self.pending);
            pending.writing = 0;
            pending.written = files.used();
        }
        if lost > 0 {
            eprintln!("tipitid: the disk is too slow for the query log: {lost} entries were not written");
        }
    }

    /// Waits for a flush under way, so that its entries leave too. `clear_memory`
    /// returns the lock of the log in memory, so that no entry can come between.
    pub(super) fn clear_with<T>(&self, clear_memory: impl FnOnce() -> T) -> io::Result<()> {
        let mut files = lock(&self.files);
        let memory = clear_memory();
        lock(&self.pending).clear();
        drop(memory);
        let result = files.clear();
        lock(&self.pending).written = files.used();
        result
    }
}

impl Pending {
    /// About the bytes that wait, without counting shapes of the open block.
    fn size(&self) -> usize {
        self.pieces.len() + self.open.as_ref().map_or(0, |open| open.block().len())
    }

    fn add(&mut self, id: u64, entry: &Entry<'_>) {
        if self.limit == 0 {
            return;
        }
        let (size, more) = (self.size(), entry.max_size());
        if size == 0 {
            self.first_id = id;
        } else if (size + more) as u64 > MAX_PENDING.min(self.limit / 4) {
            // A slow disk loses log entries, never DNS service. All pieces go to
            // one file, which must stay a small part of the log.
            self.lost += 1;
            return;
        }
        if !self.open.as_ref().is_some_and(|open| open.has_room(entry)) {
            self.close();
        }
        self.open.get_or_insert_with(|| OpenBlock::new(more.max(MAX_BLOCK))).push(id, entry);
    }

    /// Makes a piece of the open block.
    fn close(&mut self) {
        if let Some(open) = self.open.take() {
            pieces::put_piece(&mut self.pieces, open.block());
        }
    }

    /// Exactly what a flush would write now.
    fn exact_size(&self) -> usize {
        let mut last = Vec::new();
        if let Some(open) = &self.open {
            pieces::put_piece(&mut last, open.block());
        }
        self.pieces.len() + last.len()
    }

    fn clear(&mut self) {
        self.pieces = Vec::new();
        self.open = None;
    }
}

impl Files {
    fn open(directory: PathBuf) -> Self {
        let files = fs::read_dir(&directory).into_iter().flatten().flatten();
        let mut segments: Vec<_> = files.filter_map(|file| Segment::of_file(&file)).collect();
        segments.sort_unstable();
        Self { directory, limit: 0, segments: segments.into(), current: None }
    }

    fn used(&self) -> u64 {
        self.segments.iter().map(|segment| segment.size).sum()
    }

    /// Ids must keep growing across restarts, even if the clock went back.
    fn last_id(&self) -> u64 {
        // Either format can have the newest entry, see [`DiskLog::search`].
        let newest = [Format::Lines, Format::Pieces]
            .into_iter()
            .filter_map(|format| self.segments.iter().rfind(|segment| segment.format == format));
        let last_ids = newest.map(|segment| {
            // A power loss can damage the end, so this is the last whole entry.
            let last = File::open(segment.path(&self.directory)).and_then(|mut file| match segment.format {
                Format::Lines => lines::last_id(&mut file),
                Format::Pieces => pieces::last_id(&mut file),
            });
            last.ok().flatten().unwrap_or(segment.first_id)
        });
        last_ids.max().unwrap_or(0)
    }

    /// Writes whole pieces and applies the limit. A limit of 0 means that the log
    /// was turned off after these pieces came.
    fn append(&mut self, pieces: &[u8], first_id: u64, limit: u64) {
        if limit > 0 {
            self.limit = limit;
        }
        if !pieces.is_empty() {
            self.write_with(pieces, first_id, |file, pieces| file.write_all(pieces));
        }
        self.enforce_limit();
        if limit == 0 {
            self.current = None;
        }
    }

    fn write_with(
        &mut self,
        pieces: &[u8],
        first_id: u64,
        write_all: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
    ) {
        let most = self.limit / SEGMENTS;
        let has_room = |segment: &Segment| segment.format == Format::Pieces && segment.size < most;
        if !self.segments.back().is_some_and(has_room) {
            self.current = None;
            self.segments.push_back(Segment { first_id, size: 0, format: Format::Pieces });
        }
        let Some(segment) = self.segments.back_mut() else { return };
        if self.current.is_none() {
            let _ = tipiti_platform::files::create_private_directory(&self.directory);
            let path = segment.path(&self.directory);
            self.current = OpenOptions::new().create(true).append(true).open(path).ok();
        }
        // A full disk loses log entries, never DNS service.
        if let Some(file) = &mut self.current {
            segment.size = match write_all(file, pieces) {
                Ok(()) => segment.size + pieces.len() as u64,
                // A part may be in the file. Readers skip it.
                Err(_) => file.metadata().map_or(segment.size, |file| file.len()),
            };
        }
    }

    fn enforce_limit(&mut self) {
        // With the disk log off, existing files stay until the user clears the log.
        while self.limit > 0 && self.used() > self.limit {
            let Some(oldest) = self.segments.pop_front() else { return };
            if self.segments.is_empty() {
                self.current = None;
            }
            let _ = fs::remove_file(oldest.path(&self.directory));
        }
    }

    fn clear(&mut self) -> io::Result<()> {
        self.current = None;
        while let Some(oldest) = self.segments.front() {
            match fs::remove_file(oldest.path(&self.directory)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => self.segments.pop_front(),
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{tests::*, unix_micros},
        *,
    };
    use crate::journal::Journal;
    use std::time::Duration;
    use tipiti_protocol::{ByteSize, api::Outcome};

    fn write(log: &DiskLog, id: u64, domain: &str) {
        log.write(id, &Sample { domain: domain.into(), ..Sample::default() }.entry());
    }

    #[test]
    fn nothing_waits_for_a_write_and_the_order_stays() {
        let test = TestJournal::new("during-write", |c| c.limits.log_disk = ByteSize::mib(1));
        test.add("1.example", Outcome::Cached);
        let mut used = test.journal.disk_used();
        assert!(used > 0, "bytes of an entry that waits");
        test.journal.disk.flush_with(|| {
            // These would hang if they needed the lock of the files.
            assert_eq!(test.journal.disk_used(), used, "bytes while they are written");
            test.add("2.example", Outcome::Cached);
            test.add("3.example", Outcome::Cached);
            used = test.journal.disk_used();
            test.journal.configure(&test.config);
        });
        assert_eq!(test.on_disk(), ["1.example"]);
        assert_eq!(test.journal.disk_used(), used, "bytes on disk and of the entries that wait");
        test.journal.flush();
        assert_eq!(test.on_disk(), ["1.example", "2.example", "3.example"]);
        assert_eq!(test.journal.disk_used(), used, "bytes on disk");
    }

    /// Runs `other` in a second thread while a flush is stuck, and lets the flush
    /// end only after `other` had time to overtake it.
    fn during_a_slow_write(test: &TestJournal, other: impl FnOnce() + Send) {
        std::thread::scope(|scope| {
            test.journal.disk.flush_with(|| {
                let (sender, started) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    sender.send(()).unwrap();
                    other();
                });
                started.recv().unwrap();
                std::thread::sleep(Duration::from_millis(50));
            });
        });
    }

    #[test]
    fn a_flush_at_shutdown_waits_for_the_one_under_way() {
        let test = TestJournal::new("shutdown", |c| c.limits.log_disk = ByteSize::mib(1));
        test.add("1.example", Outcome::Cached);
        during_a_slow_write(&test, || {
            test.add("2.example", Outcome::Cached);
            test.journal.flush();
            assert_eq!(test.on_disk(), ["1.example", "2.example"], "on disk when the last flush returns");
        });
    }

    #[test]
    fn clearing_the_log_also_deletes_what_is_being_written() {
        let test = TestJournal::new("clear-write", |c| c.limits.log_disk = ByteSize::mib(1));
        test.add("1.example", Outcome::Cached);
        during_a_slow_write(&test, || {
            test.add("2.example", Outcome::Cached);
            test.journal.clear().unwrap();
        });
        assert_eq!(test.all(QueryFilter::default()), [""; 0], "entries after clearing");
        assert_eq!(fs::read_dir(&test.directory).unwrap().count(), 0, "files after clearing");
        assert_eq!(test.journal.disk_used(), 0, "bytes used after clearing");
        test.add("3.example", Outcome::Cached);
        test.journal.flush();
        assert_eq!(test.on_disk(), ["3.example"]);
    }

    #[test]
    fn entries_that_wait_for_a_slow_disk_have_a_limit() {
        let limit = 1 << 20;
        for (log_disk, most) in [(limit, limit as usize / 4), (64 * limit, MAX_PENDING as usize)] {
            let test = TestJournal::new(&format!("pending-{log_disk}"), |c| {
                c.limits.log_disk = ByteSize(log_disk);
            });
            let long = "x".repeat(10_000);
            let disk = &test.journal.disk;
            let expected = most / 10_100;
            write(disk, 1, "first.example");
            disk.flush_with(|| {
                for n in 0..expected as u64 + 20 {
                    write(disk, 2 + n, &format!("{n:03}.{long}"));
                    let waiting = lock(&disk.pending).exact_size();
                    assert!(waiting <= most, "{waiting} bytes wait | expected: at most {most}");
                }
            });
            let lost = lock(&disk.pending).lost as usize;
            assert!((18..=22).contains(&lost), "{lost} entries without room | expected: about 20");
            disk.flush();
            assert_eq!(lock(&disk.pending).lost, 0, "lost entries after they were reported");
            write(disk, 1_000, "last.example");
            disk.flush();
            let found = test.on_disk();
            assert_eq!(found.len(), expected + 20 - lost + 2, "entries on disk, all but the lost ones");
            assert_eq!((&*found[0], found.last().unwrap().as_str()), ("first.example", "last.example"));
            // Larger than the limit, but alone.
            write(disk, 1_001, &"x".repeat(most));
            disk.flush();
            assert_eq!(test.on_disk().last().map(String::len), Some(most), "bytes of the longest name");
            assert!(test.journal.disk_used() <= log_disk);
        }
    }

    #[test]
    fn a_new_disk_limit_applies_at_the_next_flush() {
        let mut test = TestJournal::new("new-limit", |c| c.limits.log_disk = ByteSize::mib(4));
        let set = |test: &mut TestJournal, limit| {
            test.config.limits.log_disk = limit;
            test.journal.configure(&test.config);
            test.journal.flush();
        };
        for n in 0..70_000 {
            test.add(&format!("host{n}.example"), Outcome::Cached);
        }
        set(&mut test, ByteSize::mib(1));
        let used = test.journal.disk_used();
        assert!((1 << 19..=1 << 20).contains(&used), "{used} bytes used | expected: up to 1 MiB");
        test.add("last.example", Outcome::Cached);
        set(&mut test, ByteSize(0));
        let kept = test.on_disk();
        assert_eq!(kept.last().unwrap(), "last.example", "the newest entry from before the log was off");
        test.add("off.example", Outcome::Cached);
        test.journal.flush();
        assert_eq!(test.on_disk(), kept, "files with the log off");
        assert!(lock(&test.journal.disk.files).current.is_none(), "an open file with the log off");
    }

    #[tokio::test(start_paused = true)]
    async fn the_writer_rests_until_there_is_something_to_write() {
        let delay = Duration::from_secs(5);
        let mut test = TestJournal::new("writer", |c| c.limits.log_disk = ByteSize::mib(1));
        let writer = tokio::spawn(test.journal.clone().write_disk_log(delay));
        // Returns the time until the disk has everything.
        async fn time_to_write(test: &TestJournal) -> Duration {
            let start = tokio::time::Instant::now();
            loop {
                let pending = test.journal.disk.waiting();
                if pending == 0 && lock(&test.journal.disk.files).limit == test.config.limits.log_disk.0 {
                    return start.elapsed();
                }
                assert!(
                    start.elapsed() < Duration::from_secs(60),
                    "{pending} bytes still wait after a minute"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        for _ in 0..2 {
            tokio::time::sleep(3 * delay).await;
            assert!(!test.directory.exists(), "the writer must not touch the disk without entries");
        }
        for name in ["1.example", "2.example"] {
            test.add(name, Outcome::Cached);
            let time = time_to_write(&test).await;
            assert!(
                (delay..delay * 2).contains(&time),
                "{name} on disk after {time:?} | expected: {delay:?}"
            );
        }
        assert_eq!(test.on_disk(), ["1.example", "2.example"]);

        while test.journal.disk.waiting() < WRITE_BUFFER {
            let id = unix_micros();
            write(&test.journal.disk, id, &format!("{id}{}", "x".repeat(1_000)));
        }
        let time = time_to_write(&test).await;
        assert!(time < delay / 2, "a full buffer on disk after {time:?} | expected: at once");

        test.config.limits.log_disk = ByteSize::mib(2);
        test.journal.configure(&test.config);
        let time = time_to_write(&test).await;
        assert!(time < delay / 2, "a new limit applied after {time:?} | expected: at once");
        writer.abort();
    }

    /// Lines of an older version stay as they are, also with a line that a crash
    /// cut off, and new entries go to another file.
    #[test]
    fn files_of_older_versions_stay_readable() {
        let mut test = TestJournal::new("older", |c| c.limits.log_disk = ByteSize::mib(1));
        fs::create_dir_all(&test.directory).unwrap();
        let lines = |ids: std::ops::Range<u64>| {
            ids.flat_map(|id| line(&entry(id, &format!("{id}.example")))).collect::<Vec<u8>>()
        };
        let segment = |first_id, format| Segment { first_id, size: 0, format }.path(&test.directory);
        let (old, newest) = (lines(100..4_000), [lines(4_000..4_100), b"{\"id\":41".to_vec()].concat());
        fs::write(segment(100, Format::Lines), &old).unwrap();
        fs::write(segment(4_000, Format::Lines), &newest).unwrap();
        fs::write(test.directory.join("queries-9.other"), "not ours").unwrap();

        test.journal = Journal::new(test.directory.clone(), &test.config);
        assert_eq!(test.journal.disk_used(), (old.len() + newest.len()) as u64, "bytes of the old files");
        assert_eq!(test.journal.disk.last_id(), 4_099);
        test.add("new.example", Outcome::Cached);
        test.journal.flush();
        let expected: Vec<_> =
            (100..4_100).map(|id| format!("{id}.example")).chain(["new.example".to_owned()]).collect();
        assert!(
            test.on_disk() == expected,
            "{} entries | expected: {}",
            test.on_disk().len(),
            expected.len()
        );
        assert_eq!(fs::read(segment(4_000, Format::Lines)).unwrap(), newest, "the newest old file");
        let last = lock(&test.journal.disk.files).segments.back().copied().unwrap();
        assert_eq!(last.format, Format::Pieces, "the format of a new file");

        // New files count together with the old ones, which leave first.
        for n in 0..40_000 {
            test.add(&format!("{n}.{}.example", "x".repeat(20)), Outcome::Cached);
        }
        test.journal.flush();
        assert!(!segment(100, Format::Lines).exists(), "the oldest file after the limit was reached");
        assert!(test.journal.disk_used() <= 1 << 20);
        test.journal.clear().unwrap();
        let left: Vec<_> = fs::read_dir(&test.directory).unwrap().map(|f| f.unwrap().file_name()).collect();
        assert_eq!(left, ["queries-9.other"], "files after clearing");
    }

    /// An older version goes on with its last file and does not see the new ones,
    /// so both formats can have entries from the same time.
    #[test]
    fn entries_stay_in_order_after_a_downgrade_and_an_update() {
        let test = TestJournal::new("downgrade", |c| c.limits.log_disk = ByteSize::mib(64));
        let mut old = Vec::new();
        for id in 1..=9_000 {
            let domain = format!("{id}.{}.example", if id % 7 == 0 { "rare" } else { "usual" });
            // The versions take turns, for 1,000 entries each.
            if id / 1_000 % 2 == 0 {
                old.extend(line(&entry(id, &domain)));
            } else {
                write(&test.journal.disk, id, &domain);
                if id % 100 == 0 {
                    test.journal.flush();
                }
            }
        }
        test.journal.flush();
        let path = Segment { first_id: 1, size: 0, format: Format::Lines }.path(&test.directory);
        fs::write(path, old).unwrap();
        let journal = Journal::new(test.directory.clone(), &test.config);
        assert_eq!(journal.disk.last_id(), 9_000, "the last id, which is in the {:?}", Format::Pieces);
        for (limit, search) in [(7, "rare"), (100, ""), (1_500, "usual"), (1_500, "nowhere"), (20_000, "")] {
            let mut filter = QueryFilter { limit, search: search.into(), ..Default::default() };
            let mut received = Vec::new();
            loop {
                let page = journal.queries(&filter);
                received.extend(page.entries.iter().map(|entry| entry.id));
                filter.before = page.next;
                if page.next.is_none() {
                    break;
                }
            }
            let is_wanted = |id: &u64| match search {
                "rare" => id.is_multiple_of(7),
                "usual" => !id.is_multiple_of(7),
                other => other.is_empty(),
            };
            let expected: Vec<u64> = (1..=9_000).rev().filter(is_wanted).collect();
            let same = received.iter().zip(&expected).take_while(|(a, b)| a == b).count();
            assert!(
                received == expected,
                "pages of {limit} for {search:?}: {} entries, the first {same} are right | expected: {}",
                received.len(),
                expected.len()
            );
        }
    }

    /// A disk with room for so many bytes more.
    struct NearlyFullDisk {
        room: usize,
    }

    impl NearlyFullDisk {
        fn write_all(&self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
            file.write_all(&bytes[..self.room.min(bytes.len())])?;
            if bytes.len() > self.room { Err(io::ErrorKind::StorageFull.into()) } else { Ok(()) }
        }
    }

    #[test]
    fn a_write_that_fails_partway_loses_only_its_own_entries() {
        let both: Vec<u8> = [(2, "second.example"), (3, "third.example")]
            .into_iter()
            .flat_map(|(id, domain)| {
                let mut open = OpenBlock::new(MAX_BLOCK);
                open.push(id, &Sample { domain: domain.into(), ..Sample::default() }.entry());
                let mut piece = Vec::new();
                pieces::put_piece(&mut piece, open.block());
                piece
            })
            .collect();
        // The first name is one byte longer.
        let one = both.len() / 2 + 1;
        for (room, expected) in [
            (0, vec!["first.example", "last.example"]),
            (one / 2, vec!["first.example", "last.example"]),
            (one, vec!["first.example", "second.example", "last.example"]),
            (one + 5, vec!["first.example", "second.example", "last.example"]),
            (both.len(), vec!["first.example", "second.example", "third.example", "last.example"]),
        ] {
            let test = TestJournal::new("partial-write", |c| c.limits.log_disk = ByteSize::mib(1));
            let log = &test.journal.disk;
            write(log, 1, "first.example");
            log.flush();
            let disk = NearlyFullDisk { room };
            lock(&log.files).write_with(&both, 2, |file, bytes| disk.write_all(file, bytes));
            let path = lock(&log.files).segments[0].path(&test.directory);
            let size = || fs::metadata(&path).unwrap().len();
            assert_eq!(
                lock(&log.files).used(),
                size(),
                "bytes counted after {room} of {} were written",
                both.len()
            );

            write(log, 4, "last.example");
            log.flush();
            assert_eq!(log.used(), size(), "bytes counted after the next write, room {room}");
            assert_eq!(test.on_disk(), expected, "entries after {room} of {} bytes were written", both.len());
        }
    }

    #[test]
    fn new_ids_start_after_the_last_whole_one() {
        let test = TestJournal::new("last-id", |c| c.limits.log_disk = ByteSize::mib(1));
        // Ids far in the future, as if the clock had gone back since.
        let last = 1 << 60;
        write(&test.journal.disk, last - 1, "a.example");
        test.journal.flush();
        write(&test.journal.disk, last, "b.example");
        test.journal.flush();
        let newest = lock(&test.journal.disk.files).segments[0];
        let pieces = fs::read(newest.path(&test.directory)).unwrap();
        let old = [line(&entry(last - 1, "a.example")), line(&entry(last, "b.example"))].concat();
        fs::remove_file(newest.path(&test.directory)).unwrap();
        for (format, whole) in [(Format::Pieces, pieces), (Format::Lines, old)] {
            let path = Segment { first_id: 5, size: 0, format }.path(&test.directory);
            for damage in [Vec::new(), b"{\"id\":11529".to_vec(), vec![0; 200_000], whole[..20].to_vec()] {
                fs::write(&path, [whole.clone(), damage.clone()].concat()).unwrap();
                let reopened = DiskLog::open(test.directory.clone(), 1 << 20);
                assert_eq!(reopened.last_id(), last, "{format:?} after {} bytes of damage", damage.len());
            }
            for content in ["", "no entry here"] {
                fs::write(&path, content).unwrap();
                let reopened = DiskLog::open(test.directory.clone(), 1 << 20);
                assert_eq!(reopened.last_id(), 5, "a file with {content:?} has only the id in its name");
            }
            fs::remove_file(path).unwrap();
        }
    }
}
