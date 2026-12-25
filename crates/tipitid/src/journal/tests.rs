use super::*;
use disk::WRITE_BUFFER;
use std::{cmp::Reverse, collections::HashMap, fs};
use tipiti_dns::wire;
use tipiti_protocol::{
    ByteSize,
    api::{Count, Reason},
};

pub(super) struct TestJournal {
    pub(super) journal: Arc<Journal>,
    pub(super) directory: PathBuf,
    pub(super) config: Config,
}

impl TestJournal {
    pub(super) fn new(name: &str, change: impl FnOnce(&mut Config)) -> Self {
        let directory = std::env::temp_dir().join(format!("tipiti-journal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let mut config = Config::default();
        change(&mut config);
        Self { journal: Journal::new(directory.clone(), &config), directory, config }
    }

    pub(super) fn add(&self, domain: &str, outcome: Outcome) {
        self.add_sample(&Sample { domain: domain.into(), outcome, ..Sample::default() });
    }

    fn add_sample(&self, sample: &Sample) {
        self.journal.store(sample.entry());
        // As `write_disk_log` would do.
        if self.journal.disk.waiting() >= WRITE_BUFFER {
            self.journal.flush();
        }
    }

    /// The domains in the files, oldest first, as another process would find them.
    pub(super) fn on_disk(&self) -> Vec<String> {
        let filter = QueryFilter { limit: usize::MAX, ..Default::default() };
        let mut entries = Vec::new();
        DiskLog::open(self.directory.clone(), 0).search(
            &filter,
            &Wanted::new(&filter),
            u64::MAX,
            &mut entries,
        );
        entries.into_iter().rev().map(|entry| entry.domain).collect()
    }

    pub(super) fn all(&self, filter: QueryFilter) -> Vec<String> {
        self.pages(QueryFilter { limit: 7, ..filter }).into_iter().map(|entry| entry.domain).collect()
    }

    /// The entries of all pages, newest first.
    fn pages(&self, mut filter: QueryFilter) -> Vec<QueryEntry> {
        let mut found = Vec::new();
        loop {
            let page = self.journal.queries(&filter);
            assert!(
                page.entries.len() <= filter.limit,
                "{} entries on a page: {filter:?}",
                page.entries.len()
            );
            found.extend(page.entries);
            match page.next {
                Some(next) => filter.before = Some(next),
                None => return found,
            }
        }
    }
}

impl Drop for TestJournal {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// Numbers that look random but are the same in every run.
pub(super) struct Dice(pub(super) u64);

impl Dice {
    pub(super) fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }

    pub(super) fn pick<T: Clone>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len() as u64) as usize].clone()
    }
}

/// An entry as the resolver or the proxy would report it.
#[derive(Clone, Debug)]
pub(super) struct Sample {
    pub client: IpAddr,
    pub device: Option<String>,
    pub domain: String,
    pub kind: Kind,
    pub outcome: Outcome,
    pub code: u8,
    pub duration_us: u32,
    pub upstream: Option<String>,
    pub reason: Option<Reason>,
    pub url: Option<String>,
}

impl Default for Sample {
    fn default() -> Self {
        Self {
            client: IpAddr::from([10, 0, 0, 1]),
            device: None,
            domain: String::new(),
            kind: Kind::Dns(1),
            outcome: Outcome::Cached,
            code: 0,
            duration_us: 1,
            upstream: None,
            reason: None,
            url: None,
        }
    }
}

impl Sample {
    pub(super) fn entry(&self) -> Entry<'_> {
        Entry {
            client: self.client,
            device: self.device.as_deref(),
            domain: &self.domain,
            kind: self.kind,
            outcome: self.outcome,
            code: self.code,
            duration_us: self.duration_us,
            upstream: self.upstream.as_deref(),
            reason: self.reason.as_ref(),
            url: self.url.as_deref(),
        }
    }

    /// Any entry. Texts are one of `distinct`, and now and then odd or long.
    pub(super) fn random(dice: &mut Dice, distinct: u64) -> Self {
        let number = |dice: &mut Dice| dice.below(distinct);
        let domain = match dice.below(40) {
            0 => String::new(),
            1 => "x".repeat(dice.pick(&[1, 190, 191, 192, 253])),
            2 => dice.pick(&["bücher.example", "\"q\".example", r"od\d.example", "\n"]).to_owned(),
            _ => format!("host{}.site{}.example", number(dice), dice.below(20)),
        };
        let rule = match dice.below(8) {
            0 => String::new(),
            1 => dice.pick(&["^", "|", "||^", "||*.^", "||other.example", "/banner/*$script"]).to_owned(),
            2 => format!("||{}.other.example^", number(dice)),
            other => {
                let start = domain.find('.').filter(|_| other > 4).map_or(0, |dot| dot + 1);
                format!("{}{}^", dice.pick(&["||", "|", "||*."]), &domain[start..])
            }
        };
        let lists = (0..dice.below(4)).map(|_| format!("list-{}", dice.below(distinct.min(9)))).collect();
        let has = |dice: &mut Dice, one_in| dice.below(one_in) == 0;
        #[cfg(feature = "proxy")]
        let kinds =
            [Kind::Dns(1), Kind::Dns(u16::MAX), Kind::Proxy(ProxyKind::Tls), Kind::Proxy(ProxyKind::Http)];
        #[cfg(not(feature = "proxy"))]
        let kinds = [Kind::Dns(1), Kind::Dns(u16::MAX)];
        Self {
            client: match dice.below(2) {
                0 => IpAddr::from([10, 0, 0, dice.below(5) as u8]),
                _ => IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, dice.below(5) as u16]),
            },
            device: has(dice, 2).then(|| format!("Gerät {}", number(dice) % 300)),
            domain,
            kind: dice.pick(&kinds),
            outcome: dice.pick(&[Outcome::Cached, Outcome::Blocked, Outcome::Forwarded, Outcome::Inspected]),
            code: dice.below(17) as u8,
            duration_us: dice.pick(&[0, 127, 128, 20_000, u32::MAX]),
            upstream: has(dice, 2).then(|| format!("https://{}.example/dns-query", dice.below(3))),
            reason: has(dice, 3).then_some(Reason { lists, rule }),
            url: has(dice, 30).then(|| "ü".repeat(dice.pick(&[0, 95, 96, 2_000]))),
        }
    }
}

pub(super) fn entry(id: u64, domain: &str) -> QueryEntry {
    Sample { domain: domain.into(), ..Sample::default() }.entry().to_api(id)
}

pub(super) fn line(entry: &QueryEntry) -> Vec<u8> {
    let mut line = serde_json::to_vec(entry).unwrap();
    line.push(b'\n');
    line
}

/// Compares without printing thousands of entries.
#[track_caller]
fn assert_same<T: PartialEq + std::fmt::Debug>(received: &[T], expected: &[T], when: &str) {
    let same = received.iter().zip(expected).take_while(|(a, b)| a == b).count();
    assert!(
        received == expected,
        "{when}: {} entries, the first {same} are right, then {:?} | expected: {} entries, then {:?}",
        received.len(),
        received.get(same),
        expected.len(),
        expected.get(same)
    );
}

#[test]
fn memory_limit_drops_the_oldest() {
    let test = TestJournal::new("memory", |c| c.limits.log_memory = ByteSize::kib(64));
    for n in 0..20_000 {
        test.add(&format!("host{n}.example"), Outcome::Forwarded);
        assert!(test.journal.memory_used() <= 64 << 10);
    }
    let found = test.all(QueryFilter::default());
    assert_eq!(found[0], "host19999.example");
    assert!((2_000..20_000).contains(&found.len()), "{}", found.len());
    assert!(!test.directory.exists(), "the memory log must not touch the disk");
}

/// The log compared with a list of everything that was reported.
#[test]
fn searches_pages_and_statistics_equal_those_of_a_simple_list() {
    let mut dice = Dice(0x51_3913);
    for (round, log_disk) in [0, 0, 0, 4 << 20, 64 << 20].into_iter().enumerate() {
        let mut test = TestJournal::new(&format!("model-{round}"), |c| {
            c.limits.log_memory = ByteSize::kib(64);
            c.limits.log_disk = ByteSize(log_disk);
        });
        let mut live = test.journal.subscribe();
        let mut reported: Vec<QueryEntry> = Vec::new();
        for step in 0..24 {
            let distinct = dice.pick(&[3, 50, 100_000]);
            for _ in 0..dice.pick(&[1, 40, 200, 1_500]) {
                test.add_sample(&Sample::random(&mut dice, distinct));
                reported.push(QueryEntry::clone(&live.try_recv().unwrap()));
            }
            match step % 8 {
                3 => {
                    test.config.limits.log_memory = ByteSize::kib(dice.pick(&[64, 100, 300]));
                    test.journal.configure(&test.config);
                }
                7 if dice.below(2) == 0 => {
                    test.journal.clear().unwrap();
                    reported.clear();
                }
                _ => {}
            }
            let when = format!("round {round}, step {step}");
            lock(&test.journal.recent).check(&when);
            let limit = dice.pick(&[1, 100, 500]).max(reported.len() / 50);
            let received = test.pages(QueryFilter { limit, ..Default::default() });
            // Old entries leave, but none in between.
            let kept = &reported[reported.len().saturating_sub(received.len())..];
            assert_same(&received, &kept.iter().rev().cloned().collect::<Vec<_>>(), &when);
            assert!(!received.is_empty() || reported.is_empty(), "{when}: the log is empty");
            if log_disk == 64 << 20 {
                assert_eq!(kept.len(), reported.len(), "{when}: entries in memory and on disk");
            }

            for _ in 0..12 {
                let before = kept.get(dice.below(kept.len().max(1) as u64) as usize).map(|entry| entry.id);
                let filter = QueryFilter {
                    limit: dice.pick(&[1, 7, 100, 500]).max(kept.len() / 50),
                    before: before.filter(|_| dice.below(2) == 0).map(|id| id + dice.below(2)),
                    search: dice.pick(&["", "7.site", "host1", "ü", "\"q", r"\d", "\n", "list-", "x"]).into(),
                    client: dice
                        .pick(&["", "", "10.0.0.3", "2001:db8::1", "2001:DB8::1", "Gerät 2", "no"])
                        .into(),
                    outcome: dice.pick(&[None, Some(Outcome::Blocked), Some(Outcome::Failed)]),
                };
                let is_found = |e: &&QueryEntry| {
                    filter.before.is_none_or(|before| e.id < before)
                        && matches(&filter, &e.domain, &e.client, e.device.as_deref(), e.outcome)
                };
                let expected: Vec<_> = kept.iter().rev().filter(is_found).cloned().collect();
                assert_same(&test.pages(filter.clone()), &expected, &format!("{when}, {filter:?}"));
            }

            if log_disk == 0 {
                let minute = unix_seconds() / 60;
                let received = tops(test.journal.stats_at(minute, 1440, || {}));
                assert_eq!(received, count_everything(kept, minute, 1440), "{when}");
            }
        }
    }
}

#[test]
fn memory_used_stays_exact_and_below_the_limit() {
    let mut test = TestJournal::new("exact", |c| c.limits.log_memory = ByteSize::kib(64));
    let mut dice = Dice(0x5eed);
    let mut most = 0;
    // Few different texts, many, and long ones.
    for phase in 0..12 {
        for n in 0..1_500 {
            let mut sample = Sample::random(&mut dice, if phase % 3 == 0 { 5 } else { 100_000 });
            if phase % 3 == 2 {
                sample.url = Some("u".repeat(dice.below(4_000) as usize));
            }
            test.add_sample(&sample);
            lock(&test.journal.recent).check(&format!("phase {phase}, entry {n}"));
            most = most.max(test.journal.memory_used());
        }
        match phase % 4 {
            1 => test.journal.clear().unwrap(),
            2 | 3 => {
                test.config.limits.log_memory = ByteSize::kib(if phase % 4 == 2 { 200 } else { 64 });
                test.journal.configure(&test.config);
            }
            _ => {}
        }
        lock(&test.journal.recent).check(&format!("after phase {phase}"));
    }
    assert!(most > 190 << 10, "{most} bytes used at most | expected: close to the limit of 200 KiB");
    test.journal.clear().unwrap();
    assert_eq!(test.journal.memory_used(), 0, "bytes used by an empty log");
}

#[test]
fn an_entry_larger_than_the_limit_leaves_nothing_behind() {
    let test = TestJournal::new("large", |c| c.limits.log_memory = ByteSize::kib(64));
    let large = "x".repeat(70_000);
    let reason = Reason { lists: vec![large.clone()], rule: "||example^".into() };
    for sample in [
        Sample { url: Some(large.clone()), ..Default::default() },
        Sample { device: Some(large), ..Default::default() },
        Sample { reason: Some(reason), ..Default::default() },
    ] {
        test.add("before.example", Outcome::Cached);
        test.add_sample(&sample);
        assert_eq!(test.journal.memory_used(), 0, "bytes used after an entry that does not fit");
        test.add("after.example", Outcome::Cached);
        lock(&test.journal.recent).check("after an entry that does not fit");
        assert_eq!(test.all(QueryFilter::default()), ["after.example"]);
    }
}

#[test]
fn entries_stay_small() {
    let test = TestJournal::new("small", |c| c.limits.log_memory = ByteSize::mib(1));
    for n in 0..60_000 {
        // A browser asks for A, AAAA and HTTPS.
        test.add_sample(&Sample {
            client: IpAddr::from([10, 0, 0, (n / 3 % 20) as u8]),
            domain: format!("host{}.site{}.example", n / 3 % 7, n / 3),
            kind: Kind::Dns([1, 28, 65][n % 3]),
            duration_us: 20_000,
            ..Default::default()
        });
    }
    let (used, count) =
        (test.journal.memory_used(), test.pages(QueryFilter { limit: 500, ..Default::default() }).len());
    assert!(used / count < 20, "an entry takes {} bytes | expected: less than 20", used / count);
}

/// The minute at which the logs of these tests end.
const NOW: u64 = 29_000_003;

/// A log with a sample at each age, in microseconds before the end of the minute `NOW`.
fn log_of(name: &str, samples: impl IntoIterator<Item = (u64, Sample)>) -> (TestJournal, Vec<QueryEntry>) {
    let test = TestJournal::new(name, |c| c.limits.log_memory = ByteSize::mib(4));
    let mut recent = lock(&test.journal.recent);
    let mut entries = Vec::new();
    for (age, sample) in samples {
        let id = ((NOW + 1) * 60_000_000 - age).max(recent.last_id + 1);
        recent.last_id = id;
        recent.push(id, &sample.entry());
        entries.push(sample.entry().to_api(id));
    }
    drop(recent);
    (test, entries)
}

fn visit(domain: impl Into<String>) -> (u64, Sample) {
    (1, Sample { domain: domain.into(), ..Default::default() })
}

/// Blocked names, other names, lists and clients, counted by text in one go.
fn count_everything(entries: &[QueryEntry], now: u64, minutes: u64) -> [Vec<Count>; 4] {
    let minutes = minutes.clamp(1, 1440);
    let step = minutes.div_ceil(60);
    let since = ((now / step + 1) - minutes / step) * step * 60_000_000;
    let mut names = [HashMap::new(), HashMap::new(), HashMap::new()];
    let mut clients = HashMap::<(&str, Option<&str>), u32>::new();
    for entry in entries.iter().filter(|e| e.id >= since) {
        *clients.entry((&entry.client, entry.device.as_deref())).or_default() += 1;
        let is_blocked = entry.outcome == Outcome::Blocked;
        *names[usize::from(!is_blocked)].entry(&*entry.domain).or_default() += 1;
        for list in entry.reason.iter().filter(|_| is_blocked).flat_map(|reason| &reason.lists) {
            *names[2].entry(&**list).or_default() += 1;
        }
    }
    let top = |counts: &mut dyn Iterator<Item = (&str, u32)>| {
        let mut counts: Vec<_> = counts.map(|(name, count)| Count { name: name.into(), count }).collect();
        counts.sort_by(|a, b| (Reverse(a.count), &a.name).cmp(&(Reverse(b.count), &b.name)));
        counts.truncate(10);
        counts
    };
    let [blocked, domains, lists] = names.map(|counts| top(&mut counts.into_iter()));
    let clients = clients.into_iter().map(|((address, device), count)| (device.unwrap_or(address), count));
    [blocked, domains, lists, top(&mut { clients })]
}

fn tops(stats: Stats) -> [Vec<Count>; 4] {
    [stats.top_blocked, stats.top_domains, stats.top_lists, stats.top_clients]
}

fn counts(expected: &[(&str, u32)]) -> Vec<Count> {
    expected.iter().map(|(name, count)| Count { name: (*name).into(), count: *count }).collect()
}

#[test]
fn stats_equal_a_simple_count() {
    let mut dice = Dice(0xc0_1217);
    for round in 0..40 {
        let size = dice.pick(&[0, 1, 700, 5_000]);
        // From few names with high counts to almost only names seen once.
        let distinct = dice.pick(&[1, 9, 11, 300, 100_000]);
        let mut ages: Vec<u64> = (0..size).map(|_| 1 + dice.below(1500 * 60_000_000)).collect();
        ages.sort_unstable_by_key(|age| Reverse(*age));
        let samples: Vec<_> =
            ages.into_iter().map(|age| (age, Sample::random(&mut dice, distinct))).collect();
        let (test, entries) = log_of(&format!("count-{round}"), samples);
        for minutes in [0, 1, 7, 60, 61, 100, 1440, 9_999] {
            let expected = count_everything(&entries, NOW, minutes);
            let received = tops(test.journal.stats_at(NOW, minutes as u32, || {}));
            assert_eq!(received, expected, "{minutes} minutes, {size} entries of {distinct} names");
        }
    }
}

#[test]
fn stats_keep_a_row_for_each_address_of_a_device() {
    let visit = |client: &str, device: Option<&str>| {
        let device = device.map(str::to_owned);
        (1, Sample { client: client.parse().unwrap(), device, ..Default::default() })
    };
    let (test, _) = log_of(
        "addresses",
        [
            visit("10.0.0.7", Some("phone")),
            visit("2001:db8::7", Some("phone")),
            visit("10.0.0.7", Some("phone")),
            visit("10.0.0.8", None),
        ],
    );
    let stats = test.journal.stats_at(NOW, 60, || {});
    assert_eq!(stats.top_clients, counts(&[("phone", 2), ("10.0.0.8", 1), ("phone", 1)]));
}

#[test]
fn stats_begin_exactly_at_the_first_bucket() {
    let minute = 60_000_000;
    let at = |age, name: &str| (age, visit(name).1);
    let (test, _) = log_of(
        "boundary",
        [
            at(60 * minute + 1, "before.example"),
            at(60 * minute, "first.example"),
            at(minute + 1, "second to last.example"),
            at(minute, "last.example"),
        ],
    );
    let names = |minutes| {
        let stats = test.journal.stats_at(NOW, minutes, || {});
        stats.top_domains.into_iter().map(|c| c.name).collect::<Vec<_>>()
    };
    assert_eq!(names(1), ["last.example"]);
    assert_eq!(names(60), ["first.example", "last.example", "second to last.example"]);
    assert_eq!(names(1440).len(), 4, "entries of the last day");
}

/// More blocks than readers get for one lock.
fn log_of_many_blocks(name: &str) -> (TestJournal, usize) {
    let (test, entries) =
        log_of(name, (0..80_000).map(|n| visit(format!("{n:06}.{}.example", "x".repeat(20)))));
    (test, entries.len())
}

#[test]
fn readers_lock_the_log_only_to_take_blocks() {
    let (test, _) = log_of_many_blocks("steps");
    let filter = QueryFilter { search: "nowhere".into(), limit: 100, ..Default::default() };
    for reader in ["statistics", "search"] {
        let mut pauses = 0;
        let pause = || {
            pauses += 1;
            assert!(
                test.journal.recent.try_lock().is_ok(),
                "{reader}: the log is locked during pause {pauses}"
            );
        };
        if reader == "search" {
            let page = test.journal.queries_with(&filter, pause);
            assert!(page.entries.is_empty() && page.next.is_none());
        } else {
            test.journal.stats_at(NOW, 60, pause);
        }
        assert!((2..=5).contains(&pauses), "{reader}: the log was locked {pauses} times | expected: 2 to 5");
    }
    test.journal.visit_blocks(
        || {},
        |_| {
            assert!(test.journal.recent.try_lock().is_ok(), "the log is locked while a block is read");
            true
        },
    );
}

#[test]
fn stats_end_when_the_log_is_cleared_or_replaced_meanwhile() {
    for refill in [0, 80_000] {
        let (test, count) = log_of_many_blocks(&format!("cleared-{refill}"));
        let mut pauses = 0;
        let stats = test.journal.stats_at(NOW, 60, || {
            pauses += 1;
            if pauses == 2 {
                test.journal.clear().unwrap();
                for _ in 0..refill {
                    test.add("later.example", Outcome::Cached);
                }
            }
        });
        assert_eq!(pauses, 2, "times that the log was locked");
        // What was read before still counts, with its names.
        let read = stats.top_clients[0].count as usize;
        assert!((1_000..count).contains(&read), "{read} entries counted | expected: a part of {count}");
        assert_eq!(stats.top_domains.len(), 10);
        assert!(stats.top_domains.iter().all(|c| c.count == 1), "{:?}", stats.top_domains);
    }
}

#[test]
fn entries_that_leave_the_memory_during_a_search_come_from_the_disk() {
    // The numbers of blocks that leave: none, a part of those not read yet, more
    // than those, and all.
    for leaving in [0, 3, 100, 100_000] {
        let test = TestJournal::new(&format!("search-leaving-{leaving}"), |c| {
            c.limits.log_memory = ByteSize::mib(4);
            c.limits.log_disk = ByteSize::mib(64);
        });
        let name = |n| format!("{n}.{}.example", "x".repeat(30));
        let count = 50_000;
        for n in 0..count {
            test.add(&name(n), Outcome::Forwarded);
        }
        let filter = QueryFilter { limit: 2 * count, ..Default::default() };
        let mut pauses = 0;
        let page = test.journal.queries_with(&filter, || {
            pauses += 1;
            if pauses == 2 {
                for _ in 0..leaving {
                    lock(&test.journal.recent).drop_oldest();
                }
                test.add("later.example", Outcome::Forwarded);
            }
        });
        assert!(pauses >= 2, "the search was over before anything left");
        let received: Vec<_> = page.entries.into_iter().map(|entry| entry.domain).collect();
        let expected: Vec<_> = (0..count).rev().map(name).collect();
        assert_same(&received, &expected, &format!("{leaving} blocks left the memory"));
    }
}

#[test]
fn stats_order_any_number_of_ties_by_name() {
    // The first names are neither the oldest nor the newest.
    let names = (0..5_000).map(|n| format!("{:04}.example", (n * 7 + 2_500) % 5_000));
    let twice = ["zz.example", "zz.example", "yy.example", "yy.example"].map(str::to_owned);
    let (test, _) = log_of("ties", names.chain(twice).map(visit));
    let expected = [
        ("yy.example", 2),
        ("zz.example", 2),
        ("0000.example", 1),
        ("0001.example", 1),
        ("0002.example", 1),
        ("0003.example", 1),
        ("0004.example", 1),
        ("0005.example", 1),
        ("0006.example", 1),
        ("0007.example", 1),
    ];
    assert_eq!(test.journal.stats_at(NOW, 60, || {}).top_domains, counts(&expected));
}

#[test]
fn stats_cover_the_requested_time() {
    let test = TestJournal::new("stats", |_| {});
    for _ in 0..3 {
        test.add("ads.example", Outcome::Blocked);
    }
    test.add("site.example", Outcome::Cached);
    for minutes in [1, 60, 1440, 99_999] {
        let stats = test.journal.stats(minutes);
        assert!((1..=61).contains(&stats.buckets.len()), "{minutes}: {}", stats.buckets.len());
        assert_eq!(stats.top_blocked, [Count { name: "ads.example".into(), count: 3 }]);
        assert_eq!(stats.top_clients[0].count, 4);
    }
}

#[test]
fn entries_come_back_as_they_were_reported() {
    let test = TestJournal::new("fields", |c| {
        c.filter.rules = vec!["||ads.example^".into()];
        c.device = vec![tipiti_protocol::config::DeviceConfig {
            id: "phone".into(),
            name: "Ana's phone".into(),
            matches: vec!["10.0.0.7".into()],
            policy: "default".into(),
            level: None,
        }];
    });
    let policy = tipiti_policy::PolicyEngine::new(&test.config);
    let filter = tipiti_dns::Filter { rules: policy.domain_rules(Arc::default()), policy, enabled: true };
    let mut live = test.journal.subscribe();
    let query = |client: &str, labels: &[&str], outcome, upstream| {
        let mut wire: Vec<u8> = Vec::new();
        for label in labels {
            wire.push(label.len() as u8);
            wire.extend(label.as_bytes());
        }
        wire.push(0);
        let (name, _) = wire::Name::read(&wire, 0).unwrap();
        let client = client.parse().unwrap();
        let who = filter.policy.identify(client, None);
        test.journal.query(&Event {
            client,
            who,
            name: &name,
            qtype: 28,
            outcome,
            code: 3,
            duration: std::time::Duration::from_micros(250),
            upstream,
            verdict: filter.decide(who, name.as_bytes()),
            matched: &name,
            filter: &filter,
        });
    };
    query("10.0.0.7", &["cdn", "ads", "example"], Outcome::Blocked, None);
    query("2001:db8::9", &["site", "example"], Outcome::Forwarded, Some("udp://192.0.2.1"));
    let common =
        QueryEntry { kind: "AAAA".into(), code: "NXDOMAIN".into(), duration_us: 250, ..entry(0, "") };
    #[cfg_attr(not(feature = "proxy"), expect(unused_mut, reason = "the proxy adds two entries"))]
    let mut expected = vec![
        QueryEntry {
            client: "10.0.0.7".into(),
            device: Some("Ana's phone".into()),
            domain: "cdn.ads.example".into(),
            outcome: Outcome::Blocked,
            reason: Some(Reason { lists: vec!["custom".into()], rule: "||ads.example^".into() }),
            ..common.clone()
        },
        QueryEntry {
            client: "2001:db8::9".into(),
            domain: "site.example".into(),
            outcome: Outcome::Forwarded,
            upstream: Some("udp://192.0.2.1".into()),
            ..common.clone()
        },
    ];
    #[cfg(feature = "proxy")]
    for (kind, name, reason, url) in [
        (ProxyKind::Tls, "TLS", None, None),
        (
            ProxyKind::Http,
            "HTTP",
            Some(Reason { lists: vec!["url".into()], rule: "/banner".into() }),
            Some("https://site.example/banner".to_owned()),
        ),
    ] {
        test.journal.proxy(ProxyEntry {
            client: "10.0.0.7".parse().unwrap(),
            device: Some("phone".into()),
            host: "site.example".into(),
            kind,
            outcome: Outcome::Passed,
            duration_us: 250,
            reason: reason.clone(),
            url: url.clone(),
        });
        expected.push(QueryEntry {
            client: "10.0.0.7".into(),
            device: Some("phone".into()),
            domain: "site.example".into(),
            kind: name.into(),
            outcome: Outcome::Passed,
            code: String::new(),
            reason,
            url,
            ..common.clone()
        });
    }
    let mut logged = test.journal.queries(&QueryFilter { limit: 10, ..Default::default() }).entries;
    logged.reverse();
    assert_eq!(logged.len(), expected.len(), "entries in the log");
    for (entry, expected) in logged.into_iter().zip(expected) {
        // Only the journal knows the time.
        let expected = QueryEntry { id: entry.id, time: entry.id / 1000, ..expected };
        assert_eq!(entry, expected);
        assert_eq!(*live.try_recv().unwrap(), expected, "the same entry for open panels");
    }
}

#[test]
fn buckets_ignore_minutes_of_the_day_before() {
    let test = TestJournal::new("buckets", |_| {});
    let day = BUCKETS as u64;
    let mut recent = lock(&test.journal.recent);
    for (minute, queries) in [(NOW - 1, 5), (NOW, 7), (NOW - 2 - day, 100)] {
        recent.minutes[(minute % day) as usize] = Minute { minute, queries, blocked: 2, cached: 1 };
    }
    drop(recent);
    let start = NOW - 3;
    let expected = [
        Bucket { start: start * 60, queries: 0, blocked: 0, cached: 0 },
        Bucket { start: (start + 2) * 60, queries: 12, blocked: 4, cached: 2 },
    ];
    assert_eq!(test.journal.buckets(start, NOW, 2), expected);
}

#[test]
fn anonymized_networks() {
    assert_eq!(network_of("192.168.1.77".parse().unwrap()).to_string(), "192.168.1.0");
    assert_eq!(network_of("2001:db8:1:2::9".parse().unwrap()).to_string(), "2001:db8:1::");
}
