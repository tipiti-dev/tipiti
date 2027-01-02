use super::*;
use std::collections::BTreeMap;

const SETTINGS: &str = "# my network\n[dns]\nport = 5353\n";

/// An installation in a directory of its own, with the CA inside the data.
struct Installation {
    root: PathBuf,
    paths: Paths,
}

impl Installation {
    fn empty(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ampulexd-backup-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let paths = Paths {
            config: root.join("etc/own.toml"),
            data: root.join("data"),
            panel: None,
            proxy: None,
            cache: None,
        };
        Self { root, paths }
    }

    /// One that was in use. `mark` is in all its files.
    fn used(name: &str, mark: &str) -> Self {
        let installation = Self::empty(name);
        for (file, content) in [
            ("etc/own.toml", format!("{SETTINGS}# {mark}\n")),
            ("data/auth.json", format!("{{\"tokens\":[],\"mark\":\"{mark}\"}}")),
            ("data/of-a-later-feature/accounts.json", mark.into()),
            ("data/proxy/root-cert.pem", mark.into()),
            ("data/proxy/root-key.pem", mark.into()),
            ("data/proxy/before-pairing/root-key.pem", mark.into()),
            ("data/log/queries-0000000000000001.blocks", mark.into()),
        ] {
            installation.write(file, &content);
        }
        for file in [
            "data/lists/ads.gz",
            "data/local.json",
            "data/dns.addr",
            "data/running.lock",
            "data/messages.log",
            "data/auth.json.tmp",
            "data/before-restore/auth.json",
            "data/proxy/url-rules/1.rules",
            "data/proxy/next.tmp/root-key.pem",
            "data/proxy/before-restore/root-key.pem",
        ] {
            installation.write(file, "made again");
        }
        installation
    }

    fn write(&self, file: &str, content: &str) {
        let path = self.root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.root.join(file)).unwrap_or_else(|e| format!("{file}: {e}"))
    }

    /// Every file with its content, except the lock.
    fn files(&self) -> BTreeMap<String, String> {
        let place = Place { part: Part::Log, directory: self.root.clone(), user: None, others: Vec::new() };
        let mut found = BTreeMap::new();
        let mut names = names_in(&self.root).unwrap();
        while let Some(name) = names.pop() {
            let path = place.join(&name);
            if path.is_dir() {
                names.extend(names_in(&path).unwrap().iter().map(|inside| format!("{name}/{inside}")));
            } else if !name.ends_with(LOCK) {
                found.insert(name, fs::read_to_string(path).unwrap_or_else(|_| "no text".into()));
            }
        }
        found
    }

    fn backup(&self, with_log: bool) -> PathBuf {
        let file = self.root.join("ampulex.backup");
        create(&self.paths, &file, with_log).unwrap();
        file
    }
}

impl Drop for Installation {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn names(backup: &Path) -> Vec<String> {
    let mut names = Vec::new();
    archive::read(BufReader::new(File::open(backup).unwrap()), |entry, _| {
        names.push(entry.name.clone());
        Ok(())
    })
    .unwrap();
    // The two that come first, and then those of each directory in any order.
    names[2..].sort();
    names
}

/// A backup with any files, as the command would never write it.
fn forged(at: &Path, files: &[(&str, &str)]) {
    let mut archive = Writer::new(File::create(at).unwrap());
    for (name, content) in files {
        let entry = Entry { name: (*name).into(), mode: 0o600, modified: 0, size: content.len() as u64 };
        archive.add(&entry, content.as_bytes()).unwrap();
    }
    archive.finish().unwrap();
}

#[test]
fn a_backup_has_all_that_cannot_be_made_again() {
    let used = Installation::used("content", "old");
    let kept = [
        MANIFEST,
        CONFIG,
        "data/auth.json",
        "data/of-a-later-feature/accounts.json",
        "proxy/before-pairing/root-key.pem",
        "proxy/root-cert.pem",
        "proxy/root-key.pem",
    ];
    assert_eq!(names(&used.backup(false)), kept);
    let (log, mut with_log) = ("log/queries-0000000000000001.blocks", kept.to_vec());
    with_log.insert(4, log);
    assert_eq!(names(&used.backup(true)), with_log, "with the log");
    assert!(!used.root.join("ampulex.backup.tmp").exists());
}

#[test]
fn the_report_says_how_secret_a_backup_is_and_what_it_lacks() {
    let used = Installation::used("report", "old");
    let file = used.root.join("ampulex.backup");
    let inside = used.paths.data.join("own.pem").display().to_string();
    let elsewhere = used.root.join("own.key").display().to_string();
    used.write("etc/own.toml", &format!("[panel]\ncert = '{inside}'\nkey = '{elsewhere}'\n"));
    let report = create(&used.paths, &file, false).unwrap();
    assert!(report.contains("the CA and its private key"), "{report}");
    assert!(report.contains(&format!("{elsewhere} (panel.key)")), "{report}");
    assert!(!report.contains("own.pem"), "{report} | expected: nothing about a file that is in it");

    fs::remove_file(used.root.join("data/proxy/root-key.pem")).unwrap();
    let report = create(&used.paths, &file, false).unwrap();
    assert!(report.contains("without its root key"), "{report}");

    fs::remove_dir_all(used.root.join("data/proxy")).unwrap();
    used.write("etc/own.toml", "[proxy]\nenabled = true\n");
    let report = create(&used.paths, &file, false).unwrap();
    assert!(!report.contains("private key") && report.contains("There is no CA in it"), "{report}");
}

#[test]
fn a_new_machine_gets_everything_back() {
    let used = Installation::used("source", "old");
    let mut new = Installation::empty("target");
    // The proxy of the new one has an account of its own, so its files are elsewhere.
    new.paths.proxy = Some(new.root.join("data-proxy"));
    let report = restore(&new.paths, &used.backup(true)).unwrap();
    assert!(report.contains("and the CA, and the query log. Start ampulexd now"), "{report}");
    let expected = [
        ("data-proxy/before-pairing/root-key.pem", "old"),
        ("data-proxy/root-cert.pem", "old"),
        ("data-proxy/root-key.pem", "old"),
        ("data/auth.json", "{\"tokens\":[],\"mark\":\"old\"}"),
        ("data/log/queries-0000000000000001.blocks", "old"),
        ("data/of-a-later-feature/accounts.json", "old"),
        ("etc/own.toml", "# my network\n[dns]\nport = 5353\n# old\n"),
    ];
    let expected = expected.map(|(name, content)| (name.to_owned(), content.to_owned()));
    assert_eq!(new.files(), BTreeMap::from(expected));
    #[cfg(unix)]
    for name in new.files().keys().filter(|name| !name.starts_with("etc")) {
        use std::os::unix::fs::MetadataExt;
        let path = new.root.join(name);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600, "{name}");
        assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777, 0o700, "above {name}");
    }
}

#[test]
fn what_a_restore_replaces_stays_until_the_next_one() {
    let used = Installation::used("first", "backup");
    let backup = used.backup(false);
    let here = Installation::used("here", "here");
    here.write("data/pair.json", "only here");
    let report = restore(&here.paths, &backup).unwrap();
    assert!(!here.root.join("data/pair.json").exists(), "a file that the backup does not have is gone");
    assert!(report.contains(&here.paths.data.join(BEFORE).display().to_string()), "{report}");
    for (file, content) in [
        ("etc/own.toml", "# my network\n[dns]\nport = 5353\n# backup\n"),
        ("data/of-a-later-feature/accounts.json", "backup"),
        ("data/proxy/root-key.pem", "backup"),
        ("data/before-restore/configuration.toml", "# my network\n[dns]\nport = 5353\n# here\n"),
        ("data/before-restore/of-a-later-feature/accounts.json", "here"),
        ("data/before-restore/pair.json", "only here"),
        ("data/proxy/before-restore/root-key.pem", "here"),
        // Not a part of the backup.
        ("data/log/queries-0000000000000001.blocks", "here"),
        ("data/lists/ads.gz", "made again"),
    ] {
        assert_eq!(here.read(file), content, "{file}");
    }
    restore(&here.paths, &backup).unwrap();
    assert_eq!(here.read("data/before-restore/of-a-later-feature/accounts.json"), "backup");
    assert!(!here.root.join("data/before-restore/pair.json").exists(), "from before the first restore");
}

#[test]
fn a_ca_stays_if_the_backup_has_none() {
    let used = Installation::used("without-ca", "backup");
    fs::remove_dir_all(used.root.join("data/proxy")).unwrap();
    let here = Installation::used("with-ca", "here");
    let report = restore(&here.paths, &used.backup(false)).unwrap();
    assert!(report.contains("the one of this machine stays"), "{report}");
    assert_eq!(here.read("data/proxy/root-key.pem"), "here");
}

#[test]
fn a_backup_that_is_not_right_changes_nothing() {
    let here = Installation::used("unchanged", "here");
    let bad = here.root.join("bad.backup");
    let own = format!("{{\"version\":\"{}\"}}", env!("CARGO_PKG_VERSION"));
    let (made_by, settings) = ((MANIFEST, own.as_str()), (CONFIG, SETTINGS));
    for (name, files, expected) in [
        ("empty", vec![], "the backup has no ampulex-backup.json"),
        ("no manifest", vec![settings], "does not begin with ampulex-backup.json"),
        ("newer", vec![(MANIFEST, "{\"version\":\"99.0.0\"}"), ("new", "")], "newer than this 0."),
        ("no settings", vec![made_by, ("data/auth.json", "{}")], "the backup has no ampulex.toml"),
        (
            "wrong settings",
            vec![made_by, (CONFIG, "[dns]\nport = 0\n")],
            "settings in the backup are not valid:\ndns.port",
        ),
        (
            "unknown settings",
            vec![made_by, (CONFIG, "[dns]\nhost = 1\n")],
            "settings in the backup are not valid",
        ),
        ("twice", vec![made_by, settings, settings], "invalid name in the backup: \"ampulex.toml\""),
        (
            "wrong passwords",
            vec![made_by, settings, ("data/auth.json", "[")],
            "passwords in the backup are not valid",
        ),
        ("a way out", vec![made_by, settings, ("data/../../x", "")], "invalid name in the backup"),
        ("a file as directory", vec![made_by, settings, ("data/a", ""), ("data/a/b", "")], "cannot create"),
    ] {
        forged(&bad, &files);
        let before = here.files();
        let error = restore(&here.paths, &bad).unwrap_err();
        assert!(error.contains(expected), "{name}: {error} | expected: {expected}");
        assert_eq!(here.files(), before, "files after {name}");
    }
    // Damage is found in all of the file, and the disk is not touched before.
    let whole = fs::read(Installation::used("whole", "x").backup(false)).unwrap();
    fs::write(&bad, &whole[..whole.len() - 1]).unwrap();
    let before = here.files();
    let error = restore(&here.paths, &bad).unwrap_err();
    assert!(error.contains("damaged or no backup"), "{error}");
    assert_eq!(here.files(), before);
}

#[test]
fn a_backup_of_an_older_version_works_and_one_of_a_newer_does_not() {
    let used = Installation::used("versions", "old");
    let (file, new) = (used.root.join("ampulex.backup"), Installation::empty("versions-target"));
    create_as(&used.paths, &file, false, "0.2.0").unwrap();
    let error = restore_as(&new.paths, &file, "0.1.0").unwrap_err();
    assert!(error.contains("0.2.0") && error.contains("0.1.0"), "{error} | expected: both versions");
    assert_eq!(new.files(), BTreeMap::new(), "after the refusal");
    restore_as(&new.paths, &file, "0.3.0").unwrap();
    assert_eq!(new.read("data/of-a-later-feature/accounts.json"), "old");
}

#[test]
fn a_restore_that_fails_late_is_undone() {
    let backup = Installation::used("late-source", "backup");
    let here = Installation::used("late", "here");
    // The settings can neither be replaced nor written where they are, so the
    // last step fails.
    here.write("etc/own.toml.tmp/in the way", "");
    let read_only = |is_set| {
        let mut permissions = fs::metadata(&here.paths.config).unwrap().permissions();
        permissions.set_readonly(is_set);
        fs::set_permissions(&here.paths.config, permissions).unwrap();
    };
    read_only(true);
    let mut before = here.files();
    let result = restore(&here.paths, &backup.backup(false));
    read_only(false);
    let error = result.unwrap_err();
    assert!(error.contains("back in place"), "{error}");
    before.retain(|name, _| !name.contains(BEFORE));
    assert_eq!(here.files(), before);
}

#[test]
fn a_restore_that_was_interrupted_is_finished_by_the_next() {
    let backup = Installation::used("interrupted-source", "backup");
    let here = Installation::used("interrupted", "here");
    fs::remove_dir_all(here.paths.data.join(BEFORE)).unwrap();
    // The power went off after the old passwords had moved and the new ones had
    // not, with the new settings in place.
    fs::create_dir_all(here.paths.data.join(BEFORE)).unwrap();
    let passwords = here.read("data/auth.json");
    fs::rename(here.root.join("data/auth.json"), here.root.join("data/before-restore/auth.json")).unwrap();
    here.write("data/before-restore/configuration.toml", "# from here\n");
    here.write("data/restore.next/auth.json", "{}");

    let error = claim(&here.paths.data).unwrap_err();
    assert!(error.contains("a restore ended in the middle"), "{error}");
    restore(&here.paths, &backup.backup(false)).unwrap();
    assert!(claim(&here.paths.data).is_ok(), "after the next restore");
    assert!(here.read("data/auth.json").contains("backup"));
    assert_eq!(here.read("data/before-restore/auth.json"), passwords, "what was there at first");
    assert_eq!(here.read("data/before-restore/configuration.toml"), "# from here\n");
}

/// The second backup does not have the part that the first restore left half done.
#[test]
fn another_backup_after_an_interrupted_restore_leaves_no_half_ca() {
    let backup = Installation::used("half-source", "backup");
    fs::remove_dir_all(backup.root.join("data/proxy")).unwrap();
    let here = Installation::used("half", "here");
    let ca = here.root.join("data/proxy");
    fs::rename(ca.join("root-key.pem"), ca.join("before-restore/root-key.pem")).unwrap();
    here.write("data/proxy/restore.next/root-key.pem", "of the first backup");
    restore(&here.paths, &backup.backup(false)).unwrap();
    assert_eq!(here.read("data/proxy/root-key.pem"), "here");
    assert!(!ca.join(NEXT).exists());
}

#[test]
fn a_running_daemon_can_be_backed_up_but_not_replaced() {
    let used = Installation::used("running", "old");
    let first = claim(&used.paths.data).unwrap();
    let second = claim(&used.paths.data).expect("two daemons, as before");
    let backup = used.backup(true);
    let before = used.files();
    let error = restore(&used.paths, &backup).unwrap_err();
    assert!(error.contains("ampulexd is running"), "{error}");
    assert_eq!(used.files(), before);
    drop((first, second));
    let restoring = lock_for_restore(&used.paths.data).unwrap();
    assert!(claim(&used.paths.data).unwrap_err().contains("is being restored"));
    drop(restoring);
    restore(&used.paths, &backup).unwrap();
}

#[test]
fn a_backup_is_written_only_where_it_does_no_harm() {
    let used = Installation::used("places", "old");
    let earlier = used.backup(false);
    create(&used.paths, &earlier, false).expect("in place of an earlier backup");
    for (file, expected) in [
        (used.root.join("etc"), "expected: a new file, or a backup to replace"),
        (used.paths.data.join("ampulex.backup"), "expected: outside"),
        (used.paths.data.join("proxy/ampulex.backup"), "expected: outside"),
        (used.root.join("missing/ampulex.backup"), "cannot write to"),
    ] {
        let error = create(&used.paths, &file, false).unwrap_err();
        assert!(error.contains(expected), "{error} | expected: {expected}");
    }
    used.write("other.backup.tmp/of the user", "");
    assert!(create(&used.paths, &used.root.join("other.backup"), false).is_err());
    assert!(used.root.join("other.backup.tmp/of the user").exists(), "a directory of the user");
}

#[test]
fn without_data_or_a_log_there_is_no_backup() {
    let used = Installation::used("nothing", "old");
    let file = used.root.join("ampulex.backup");
    let elsewhere = Paths { data: used.root.join("other"), ..used.paths.clone() };
    let error = create(&elsewhere, &file, false).unwrap_err();
    assert!(error.contains("Name it with --data"), "{error}");
    fs::remove_dir_all(used.paths.data.join("log")).unwrap();
    let error = create(&used.paths, &file, true).unwrap_err();
    assert!(error.contains("there is no query log in"), "{error}");
    used.write("etc/own.toml", "[dns]\nport = 0\n");
    assert!(create(&used.paths, &file, false).unwrap_err().contains("dns.port"), "settings of no use");
    assert!(!file.exists());
}

#[test]
fn directories_inside_the_data_are_not_taken_twice() {
    let mut used = Installation::used("nested", "old");
    used.paths.proxy = Some(used.paths.data.join("ca"));
    used.paths.cache = Some(used.paths.data.join("cache"));
    used.paths.config = used.paths.data.join("own.toml");
    fs::remove_dir_all(used.root.join("data/proxy")).unwrap();
    used.write("data/own.toml", SETTINGS);
    used.write("data/ca/root-cert.pem", "old");
    used.write("data/cache/lists/ads.gz", "");
    used.write("data/cache/log/queries-1.blocks", "");
    let expected = [
        MANIFEST,
        CONFIG,
        "data/auth.json",
        "data/of-a-later-feature/accounts.json",
        "log/queries-1.blocks",
        "proxy/root-cert.pem",
    ];
    let backup = used.root.join("ampulex.backup");
    create(&used.paths, &backup, true).unwrap();
    assert_eq!(names(&backup), expected);
    restore(&used.paths, &backup).unwrap();
    assert_eq!(used.read("data/own.toml"), SETTINGS);
}

#[test]
fn files_that_change_are_copied_again_a_few_times() {
    for (changes, is_written) in [(ATTEMPTS - 1, true), (ATTEMPTS, false)] {
        let mut copies = 0;
        let result = until_whole(|| {
            copies += 1;
            Ok(if copies > changes { Copied::Whole } else { Copied::Changed })
        });
        assert_eq!((result.is_ok(), copies), (is_written, ATTEMPTS), "after {changes} changes");
    }
}

#[test]
fn only_plain_names_of_known_parts_are_restored() {
    assert_eq!(place_of("data/auth.json"), Ok((Part::Data, "auth.json")));
    assert_eq!(place_of("proxy/next/root-key.pem"), Ok((Part::Proxy, "next/root-key.pem")));
    for name in [
        "auth.json",
        "data",
        "data/",
        "/data/x",
        "other/x",
        "data/../x",
        "data/./x",
        "data//x",
        "data/x/",
        "data/a\\b",
        "data/C:x",
        "data/x:stream",
        "data/x.",
        "data/x ",
        "data/a\nb",
        "data/lists/x",
        "data/running.lock",
        "data/before-restore/x",
        "proxy/url-rules/x",
        "log/restore.next/x",
    ] {
        assert!(place_of(name).is_err(), "{name:?} | expected: a refusal");
    }
}

#[test]
fn a_text_has_a_limit() {
    assert_eq!(read_text("text", &b"1234"[..], 4), Ok("1234".into()));
    let error = read_text("text", &b"12345"[..], 4).unwrap_err();
    assert_eq!(error, "text is too large | expected: at most 4 bytes");
}

/// A compromised daemon could leave links in its directories.
#[cfg(unix)]
#[test]
fn links_are_left_out_and_named() {
    let used = Installation::used("links", "old");
    used.write("secret", "of someone else");
    std::os::unix::fs::symlink(used.root.join("secret"), used.paths.data.join("planted")).unwrap();
    std::os::unix::fs::symlink(&used.root, used.paths.data.join("planted-directory")).unwrap();
    let file = used.root.join("ampulex.backup");
    let report = create(&used.paths, &file, false).unwrap();
    assert!(!names(&file).iter().any(|name| name.contains("planted")), "{:?}", names(&file));
    assert_eq!(report.matches("Left out, as it is no plain file").count(), 2, "{report}");
}

/// A configuration with a password in the address of a list may be private.
#[cfg(unix)]
#[test]
fn the_settings_are_as_private_as_they_were() {
    use std::os::unix::fs::PermissionsExt;
    let used = Installation::used("mode", "old");
    let new = Installation::used("mode-target", "here");
    let chmod = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    for (mode, restored) in [(0o600, 0o600), (0o644, 0o644), (0o666, 0o644), (0o640, 0o640)] {
        chmod(&used.paths.config, mode);
        chmod(&new.paths.config, 0o644);
        restore(&new.paths, &used.backup(false)).unwrap();
        let found = fs::metadata(&new.paths.config).unwrap().permissions().mode() & 0o777;
        assert_eq!(found, restored, "{found:o} from {mode:o} | expected: {restored:o}");
    }
}
