//! The log on disk.

use super::{lock, matches};
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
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
/// Entries that wait for a slow disk take no more memory than this.
const MAX_PENDING: u64 = 1 << 20;
/// How much of a segment is read at a time.
const BLOCK: u64 = 64 << 10;
/// Enough to find a whole entry from any position, unless a URL is very long.
const PROBE: u64 = 4 << 10;

/// Entries as JSON lines, in numbered files named after their first id. New
/// entries wait in memory until [`Self::flush`]. Only that, a clear and a search
/// wait for the disk.
pub(super) struct DiskLog {
    /// Every DNS answer needs it while the disk log is on.
    pub(super) pending: Mutex<Pending>,
    /// Locked while the disk works. Whoever needs other locks too takes this one
    /// first. That also keeps the entries in order.
    files: Mutex<Files>,
    /// Entries or a new limit wait for a flush.
    pub(super) is_waiting: Notify,
    /// They should not wait for more.
    pub(super) is_urgent: Notify,
}

#[derive(Default)]
pub(super) struct Pending {
    limit: u64,
    pub(super) lines: Vec<u8>,
    first_id: u64,
    /// Size of the lines that a flush is writing.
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
    /// `(first id, size)`, oldest first.
    sizes: VecDeque<(u64, u64)>,
    current: Option<File>,
}

fn segment_path(directory: &Path, id: u64) -> PathBuf {
    directory.join(format!("queries-{id:016}.jsonl"))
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

    pub(super) fn is_enabled(&self) -> bool {
        lock(&self.pending).limit > 0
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
        pending.written + (pending.writing + pending.lines.len()) as u64
    }

    pub(super) fn last_id(&self) -> u64 {
        lock(&self.files).last_id()
    }

    pub(super) fn segments(&self) -> Vec<(u64, PathBuf)> {
        lock(&self.files).segments()
    }

    pub(super) fn write(&self, entry: &QueryEntry) {
        let mut pending = lock(&self.pending);
        let before = pending.lines.len();
        pending.add(entry);
        let after = pending.lines.len();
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

    /// `pause` runs when the lines are about to be written, as if the disk were slow.
    fn flush_with(&self, pause: impl FnOnce()) {
        let mut files = lock(&self.files);
        let (lines, first_id, limit, lost) = {
            let mut pending = lock(&self.pending);
            let lines = std::mem::take(&mut pending.lines);
            pending.writing = lines.len();
            (lines, pending.first_id, pending.limit, std::mem::take(&mut pending.lost))
        };
        pause();
        files.append(lines, first_id, limit);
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
        lock(&self.pending).lines = Vec::new();
        drop(memory);
        let result = files.clear();
        lock(&self.pending).written = files.used();
        result
    }
}

impl Pending {
    fn add(&mut self, entry: &QueryEntry) {
        if self.limit == 0 {
            return;
        }
        let before = self.lines.len();
        if serde_json::to_writer(&mut self.lines, entry).is_err() {
            self.lines.truncate(before);
            return;
        }
        self.lines.push(b'\n');
        if before == 0 {
            self.first_id = entry.id;
        } else if self.lines.len() as u64 > MAX_PENDING.min(self.limit / 4) {
            // A slow disk loses log entries, never DNS service. All lines go to
            // one file, which must stay a small part of the log.
            self.lines.truncate(before);
            self.lost += 1;
        }
    }
}

impl Files {
    fn open(directory: PathBuf) -> Self {
        let mut sizes: Vec<(u64, u64)> = fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let id = name.strip_prefix("queries-")?.strip_suffix(".jsonl")?.parse().ok()?;
                Some((id, entry.metadata().ok()?.len()))
            })
            .collect();
        sizes.sort_unstable();
        Self { directory, limit: 0, sizes: sizes.into(), current: None }
    }

    fn used(&self) -> u64 {
        self.sizes.iter().map(|(_, size)| size).sum()
    }

    /// Ids must keep growing across restarts, even if the clock went back.
    fn last_id(&self) -> u64 {
        let Some(&(first, _)) = self.sizes.back() else { return 0 };
        let mut last = None;
        let _ = File::open(segment_path(&self.directory, first)).and_then(|mut file| {
            let end = file.seek(SeekFrom::End(0))?;
            // A power loss can damage the last lines, so the search goes on
            // until one has an id.
            lines_backwards(&mut file, end, |line| {
                last = line_id(line);
                last.is_none()
            })
        });
        last.unwrap_or(first)
    }

    /// Writes whole lines and applies the limit. A limit of 0 means that the log
    /// was turned off after these lines came.
    fn append(&mut self, lines: Vec<u8>, first_id: u64, limit: u64) {
        if limit > 0 {
            self.limit = limit;
        }
        if !lines.is_empty() {
            self.write(lines, first_id);
        }
        self.enforce_limit();
        if limit == 0 {
            self.current = None;
        }
    }

    fn write(&mut self, lines: Vec<u8>, first_id: u64) {
        self.write_with(lines, first_id, |file, lines| file.write_all(lines));
    }

    fn write_with(
        &mut self,
        mut lines: Vec<u8>,
        first_id: u64,
        write_all: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
    ) {
        let segment_limit = self.limit / SEGMENTS;
        if self.sizes.back().is_none_or(|(_, size)| *size >= segment_limit) {
            self.current = None;
            self.sizes.push_back((first_id, 0));
        }
        if self.current.is_none()
            && let Some(&(id, _)) = self.sizes.back()
        {
            let _ = tipiti_platform::files::create_private_directory(&self.directory);
            let path = segment_path(&self.directory, id);
            self.current = OpenOptions::new().create(true).read(true).append(true).open(path).ok();
            // Otherwise the first new entry would be lost together with that line.
            if self.current.as_mut().is_some_and(ends_inside_line) {
                lines.insert(0, b'\n');
            }
        }
        // A full disk loses log entries, never DNS service.
        if let Some(file) = &mut self.current
            && let Some((_, size)) = self.sizes.back_mut()
        {
            if write_all(file, &lines).is_ok() {
                *size += lines.len() as u64;
            } else {
                // A part may be in the file. The next write opens it again and
                // finds the cut line at its end.
                *size = file.metadata().map_or(*size, |file| file.len());
                self.current = None;
            }
        }
    }

    fn enforce_limit(&mut self) {
        // With the disk log off, existing files stay until the user clears the log.
        while self.limit > 0 && self.used() > self.limit {
            let Some((id, _)) = self.sizes.pop_front() else { return };
            if self.sizes.is_empty() {
                self.current = None;
            }
            let _ = fs::remove_file(segment_path(&self.directory, id));
        }
    }

    fn clear(&mut self) -> io::Result<()> {
        self.current = None;
        while let Some(&(id, _)) = self.sizes.front() {
            match fs::remove_file(segment_path(&self.directory, id)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => self.sizes.pop_front(),
            };
        }
        Ok(())
    }

    fn segments(&self) -> Vec<(u64, PathBuf)> {
        self.sizes.iter().map(|(id, _)| (*id, segment_path(&self.directory, *id))).collect()
    }
}

/// Whether a crash cut off the last line.
fn ends_inside_line(file: &mut File) -> bool {
    let mut last = [0];
    let is_read = file.seek(SeekFrom::End(-1)).and_then(|_| file.read_exact(&mut last)).is_ok();
    is_read && last != *b"\n"
}

/// Adds matching entries older than `before`, newest first.
pub(super) fn read_segments(
    segments: &[(u64, PathBuf)],
    filter: &QueryFilter,
    before: u64,
    entries: &mut Vec<QueryEntry>,
) {
    for (first, path) in segments.iter().rev() {
        if *first >= before {
            continue;
        }
        let Ok(mut file) = File::open(path) else { continue };
        // What was read before an error still counts.
        let _ = end_of_older(&mut file, before).and_then(|end| {
            lines_backwards(&mut file, end, |line| {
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
        });
        if entries.len() >= filter.limit {
            return;
        }
    }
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
    use super::{
        super::{tests::*, unix_micros},
        *,
    };
    use std::time::Duration;
    use tipiti_protocol::{ByteSize, api::Outcome};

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
            let fitting = most / (line(&entry(unix_micros(), &format!("100.{long}"))).len());
            test.journal.disk.write(&entry(1, "first.example"));
            test.journal.disk.flush_with(|| {
                for n in 0..fitting + 20 {
                    test.journal.disk.write(&entry(unix_micros(), &format!("{:03}.{long}", n)));
                    let waiting = lock(&test.journal.disk.pending).lines.len();
                    assert!(waiting <= most, "{waiting} bytes wait | expected: at most {most}");
                }
                assert_eq!(lock(&test.journal.disk.pending).lost, 20, "entries without room");
            });
            test.journal.flush();
            assert_eq!(lock(&test.journal.disk.pending).lost, 0, "lost entries after they were reported");
            test.journal.disk.write(&entry(unix_micros(), "last.example"));
            test.journal.flush();
            let found = test.on_disk();
            assert_eq!(found.len(), fitting + 2, "entries on disk, all but the lost ones");
            assert_eq!((&*found[0], &*found[fitting + 1]), ("first.example", "last.example"));
            // Larger than the limit, but alone.
            test.journal.disk.write(&entry(unix_micros(), &"x".repeat(most)));
            test.journal.flush();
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
        for n in 0..20_000 {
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
                let pending = lock(&test.journal.disk.pending).lines.len();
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

        while lock(&test.journal.disk.pending).lines.len() < WRITE_BUFFER {
            test.journal.disk.write(&entry(unix_micros(), &"x".repeat(1_000)));
        }
        let time = time_to_write(&test).await;
        assert!(time < delay / 2, "a full buffer on disk after {time:?} | expected: at once");

        test.config.limits.log_disk = ByteSize::mib(2);
        test.journal.configure(&test.config);
        let time = time_to_write(&test).await;
        assert!(time < delay / 2, "a new limit applied after {time:?} | expected: at once");
        writer.abort();
    }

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
        let directory = std::env::temp_dir().join(format!("tipiti-journal-backwards-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let mut dice = Dice(0x7197_1717);
        for round in 0..6 {
            let mut id = 1_000;
            let (mut paths, mut parsed) = (Vec::new(), Vec::new());
            for lines in [3, 900, 0, 40, 900, 400] {
                let first = id + 1;
                let mut content = damaged_segment(&mut dice, &mut id, lines);
                if dice.below(2) == 0 {
                    content.pop();
                }
                let path = segment_path(&directory, first);
                fs::write(&path, &content).unwrap();
                paths.push((first, path));
                let entries = content.split(|b| *b == b'\n').filter_map(|l| serde_json::from_slice(l).ok());
                parsed.push((first, entries.collect::<Vec<QueryEntry>>()));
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
                read_segments(&paths, &filter, before, &mut found);
                let ids = |entries: &[QueryEntry]| entries.iter().map(|e| e.id).collect::<Vec<_>>();
                let expected = read_forward(&parsed, &filter, before);
                assert_eq!(ids(&found), ids(&expected), "round {round}, before {before}, {filter:?}");
                assert!(
                    found == expected,
                    "round {round}, before {before}, {filter:?}: same ids, other fields"
                );
            }
            for (_, path) in paths {
                fs::remove_file(path).unwrap();
            }
        }
        fs::remove_dir_all(&directory).unwrap();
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

    #[test]
    fn the_first_entry_after_a_crash_is_not_lost() {
        let test = TestJournal::new("cut-line", |c| c.limits.log_disk = ByteSize::mib(1));
        fs::create_dir_all(&test.directory).unwrap();
        let path = segment_path(&test.directory, 5);
        let whole = line(&entry(5, "old.example"));
        for (end, separator) in [("", ""), ("{\"id\":6,\"ti", "\n")] {
            let before = [&whole[..], end.as_bytes()].concat();
            fs::write(&path, &before).unwrap();
            let log = DiskLog::open(test.directory.clone(), 1 << 20);
            for (id, name) in [(7, "first.example"), (8, "second.example")] {
                log.write(&entry(id, name));
                log.flush();
            }
            let new = [line(&entry(7, "first.example")), line(&entry(8, "second.example"))].concat();
            let expected = [&before[..], separator.as_bytes(), &new[..]].concat();
            let received = fs::read(&path).unwrap();
            let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            assert_eq!(text(&received), text(&expected), "the segment after {end:?}");
            assert_eq!(log.used(), received.len() as u64, "bytes counted after {end:?}");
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
        let lines = [line(&entry(2, "second.example")), line(&entry(3, "third.example"))];
        let (one, both) = (lines[0].len(), lines.concat().len());
        for (room, expected) in [
            (0, vec!["first.example", "last.example"]),
            (one / 2, vec!["first.example", "last.example"]),
            (one, vec!["first.example", "second.example", "last.example"]),
            (one + 5, vec!["first.example", "second.example", "last.example"]),
            (both, vec!["first.example", "second.example", "third.example", "last.example"]),
        ] {
            let test = TestJournal::new("partial-write", |c| c.limits.log_disk = ByteSize::mib(1));
            let log = &test.journal.disk;
            log.write(&entry(1, "first.example"));
            log.flush();
            let disk = NearlyFullDisk { room };
            lock(&log.files).write_with(lines.concat(), 2, |file, bytes| disk.write_all(file, bytes));
            let path = &log.segments()[0].1;
            let size = || fs::metadata(path).unwrap().len();
            assert_eq!(lock(&log.files).used(), size(), "bytes counted after {room} of {both} were written");

            log.write(&entry(4, "last.example"));
            log.flush();
            assert_eq!(log.used(), size(), "bytes counted after the next write, room {room}");
            let mut found = test.all(QueryFilter::default());
            found.reverse();
            assert_eq!(found, expected, "entries after {room} of {both} bytes were written");
        }
    }

    #[test]
    fn new_ids_start_after_the_last_whole_one() {
        let test = TestJournal::new("last-id", |c| c.limits.log_disk = ByteSize::mib(1));
        fs::create_dir_all(&test.directory).unwrap();
        let path = segment_path(&test.directory, 5);
        // Ids far in the future, as if the clock had gone back since.
        let last = 1 << 60;
        let whole = [line(&entry(last - 1, "a.example")), line(&entry(last, "b.example"))].concat();
        for (damage, expected) in [
            (Vec::new(), last),
            (b"{\"id\":11529".to_vec(), last),
            (vec![0; 3 * BLOCK as usize], last),
            (format!("{{\"id\":{},\"ti", last + 1).into_bytes(), last + 1),
        ] {
            fs::write(&path, [whole.clone(), damage.clone()].concat()).unwrap();
            let shown = String::from_utf8_lossy(&damage[..damage.len().min(30)]).into_owned();
            let reopened = DiskLog::open(test.directory.clone(), 1 << 20);
            assert_eq!(reopened.last_id(), expected, "after {} bytes of damage: {shown:?}", damage.len());
        }
        for content in ["", "no entry here"] {
            fs::write(&path, content).unwrap();
            let reopened = DiskLog::open(test.directory.clone(), 1 << 20);
            assert_eq!(reopened.last_id(), 5, "a segment with {content:?} has only the id in its name");
        }
    }
}
