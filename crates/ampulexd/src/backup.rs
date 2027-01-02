//! `ampulexd backup` and `ampulexd restore`: one file with everything that an
//! installation cannot get again. The panel has no part in this, because the
//! process behind it must not read the key of the CA.

mod archive;
mod version;

use crate::{
    app::Paths,
    ca_place::{CA_FILES, ca_directory},
    config_file::{self, NamedFile},
};
use ampulex_platform::{
    files,
    privileges::{self, User},
};
use ampulex_protocol::{
    Config,
    paths::{DNS_ADDRESS, LOCAL_ACCESS},
};
use archive::{Entry, Writer};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, TryLockError},
    io::{self, BufReader, BufWriter, Read, Seek, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// The first file of a backup, which says what made it.
const MANIFEST: &str = "ampulex-backup.json";
/// The configuration in a backup, whatever its file is called on the machine.
const CONFIG: &str = "ampulex.toml";
/// Enough for the configuration with any number of rules that the panel can show.
const MAX_CONFIG: u64 = 16 << 20;
const MAX_MANIFEST: u64 = 4 << 10;

/// Holds the files of a backup until all of them are written and checked.
const STAGE: &str = "restore.tmp";
/// The same while they change places with those in use.
const NEXT: &str = "restore.next";
/// What the last restore replaced.
const BEFORE: &str = "before-restore";
/// The configuration in there.
const OLD_CONFIG: &str = "configuration.toml";
/// The running daemon holds a lock on this file.
const LOCK: &str = "running.lock";

/// How often to begin again when files change while they are copied.
const ATTEMPTS: usize = 5;

#[derive(Serialize, Deserialize)]
struct Manifest {
    /// Of the program that made the backup.
    version: String,
}

/// The directories of an installation. On another machine, or with other
/// accounts, they can be in another place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    /// Passwords, tokens, certificates, and what was learned.
    Data,
    /// The CA.
    Proxy,
    Log,
}

impl Part {
    const ALL: [Self; 3] = [Self::Data, Self::Proxy, Self::Log];

    /// The directory in a backup.
    fn name(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Proxy => "proxy",
            Self::Log => "log",
        }
    }

    /// Whether something in the directory is made again, or only counts while
    /// the daemon runs. Everything else is in a backup, known here or not.
    fn leaves_out(self, name: &str) -> bool {
        let own: &[&str] = match self {
            Self::Data => {
                &["lists", "log", "proxy", LOCAL_ACCESS, DNS_ADDRESS, LOCK, "messages.log", "messages.old"]
            }
            Self::Proxy => &["url-rules"],
            Self::Log => &[],
        };
        own.contains(&name) || [NEXT, BEFORE].contains(&name) || name.ends_with(".tmp")
    }
}

/// The accounts of the daemon that root starts. Without them, and for everyone
/// else, the files belong to whoever runs this.
#[derive(Clone, Copy, Default)]
struct Accounts {
    core: Option<User>,
    proxy: Option<User>,
}

impl Accounts {
    fn of_the_daemon() -> Self {
        if !cfg!(target_os = "linux") || !privileges::is_root() {
            return Self::default();
        }
        // As the supervisor does.
        let core = privileges::user("ampulex");
        Self { core, proxy: privileges::user("ampulex-proxy").filter(|_| core.is_some()) }
    }
}

/// Does `work` with the rights of the account that owns the files. That account
/// could plant links in its directories, which must lead root nowhere.
fn with_rights<T>(user: Option<User>, work: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    #[cfg(target_os = "linux")]
    let _acting = match user.map(|user| (user.uid, privileges::act_as(user))) {
        Some((uid, Err(error))) => return Err(format!("cannot act as user {uid}: {error}")),
        Some((_, Ok(acting))) => Some(acting),
        None => None,
    };
    let _ = user;
    work()
}

/// Turns an error into a sentence, which says what helps if it is about rights.
/// Not inlined, which would put the texts of it in many places of the program.
#[inline(never)]
fn explain(what: &str, path: &Path, error: &io::Error) -> String {
    let advice = match error.kind() {
        io::ErrorKind::PermissionDenied if cfg!(windows) => {
            " | expected: a run in a terminal of an administrator"
        }
        io::ErrorKind::PermissionDenied => " | expected: a run as root, or as the account of ampulexd",
        _ => "",
    };
    format!("cannot {what} {}: {error}{advice}", path.display())
}

fn cannot<'a>(what: &'a str, path: &'a Path) -> impl Fn(io::Error) -> String + 'a {
    move |error| explain(what, path, &error)
}

/// A missing file or directory is what the caller wanted.
fn unless_missing(result: io::Result<()>) -> io::Result<()> {
    result.or_else(|error| if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(error) })
}

/// A file in a place, and how to tell that it changed.
#[derive(Debug, PartialEq)]
struct Found {
    /// Below the directory, with `/`.
    name: String,
    size: u64,
    modified: Option<SystemTime>,
    /// Files are replaced by new ones, which have another number.
    inode: u64,
}

/// A directory of this installation.
struct Place {
    part: Part,
    directory: PathBuf,
    user: Option<User>,
    /// What can be inside the directory without being a part of it.
    others: Vec<PathBuf>,
}

impl Place {
    fn new(part: Part, directory: PathBuf, user: Option<User>, paths: &Paths) -> Self {
        let others = [paths.config.clone(), paths.cache().into(), paths.proxy(true), paths.proxy(false)];
        let others = others.into_iter().filter(|other| *other != directory).collect();
        Self { part, directory, user, others }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn leaves_out(&self, name: &str) -> bool {
        let path = self.join(name);
        self.part.leaves_out(name) || self.others.iter().any(|other| other.starts_with(&path))
    }

    /// The names directly in the directory that belong to a backup.
    fn names(&self) -> Result<Vec<String>, String> {
        let mut names = names_in(&self.directory)?;
        names.retain(|name| !self.leaves_out(name));
        Ok(names)
    }

    /// The files for a backup, and what is neither a file nor a directory.
    fn files(&self) -> Result<(Vec<Found>, Vec<PathBuf>), String> {
        let (mut files, mut strange) = (Vec::new(), Vec::new());
        let mut names = self.names()?;
        while let Some(name) = names.pop() {
            let path = self.join(&name);
            let metadata = match fs::symlink_metadata(&path) {
                // Gone since the directory was read.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                other => other.map_err(cannot("read", &path))?,
            };
            if metadata.is_dir() {
                names.extend(names_in(&path)?.into_iter().map(|inside| format!("{name}/{inside}")));
            } else if metadata.is_file() {
                #[cfg(unix)]
                let inode = std::os::unix::fs::MetadataExt::ino(&metadata);
                #[cfg(not(unix))]
                let inode = 0;
                let (size, modified) = (metadata.len(), metadata.modified().ok());
                files.push(Found { name, size, modified, inode });
            } else {
                strange.push(path);
            }
        }
        Ok((files, strange))
    }

    /// Creates the directory if it is missing, for the account that needs it.
    fn prepare(&self, paths: &Paths) -> Result<(), String> {
        // The directory of the log is in one that the daemon prepares.
        let own = if self.part == Part::Log { paths.cache() } else { &self.directory };
        let failed = cannot("prepare", own);
        #[cfg(target_os = "linux")]
        if let Some(user) = self.user {
            privileges::give_directory(own, user).map_err(&failed)?;
        }
        let is_inside = own.starts_with(&paths.data) && own != paths.data;
        if own.is_dir() {
            // The daemon has closed it to others. On Windows, doing so again here
            // would shut out the account of the service.
        } else if is_inside {
            fs::create_dir_all(own).map_err(&failed)?;
        } else {
            files::create_private_directory(own).map_err(&failed)?;
        }
        with_rights(self.user, || create_directories(&self.directory))
    }

    /// Puts things back that an interrupted restore had moved.
    fn recover(&self, config: &Path) -> Result<(), String> {
        let (next, before) = (self.join(NEXT), self.join(BEFORE));
        if next.try_exists().map_err(cannot("look for", &next))? {
            for name in names_in(&before)? {
                let (from, to) = (before.join(&name), self.join(&name));
                if self.part == Part::Data && name == OLD_CONFIG {
                    let old = fs::read(&from).map_err(cannot("read", &from))?;
                    files::write_atomic(config, &old).map_err(cannot("write", config))?;
                    continue;
                }
                remove(&to)?;
                fs::rename(&from, &to).map_err(cannot("move", &from))?;
            }
            remove(&next)?;
        }
        remove(&self.join(STAGE))
    }

    /// Writes one file of a backup beside those in use.
    fn stage(&self, name: &str, content: &mut dyn Read) -> Result<(), String> {
        let path = self.join(STAGE).join(name);
        create_directories(path.parent().unwrap_or(&self.directory))?;
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        // On Windows, it has the access list of the directory, which lets the
        // service in.
        let mut file = options.open(&path).map_err(cannot("create", &path))?;
        io::copy(content, &mut file).and_then(|_| file.sync_all()).map_err(cannot("write", &path))
    }
}

/// The names in a directory. None if it is missing.
fn names_in(directory: &Path) -> Result<Vec<String>, String> {
    let failed = cannot("read", directory);
    let entries = match fs::read_dir(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.map_err(&failed)?,
    };
    let name = |entry: io::Result<fs::DirEntry>| {
        let name = entry.map_err(&failed)?.file_name().into_string();
        name.map_err(|name| format!("invalid name in {}: {name:?} | expected: UTF-8", directory.display()))
    };
    entries.map(name).collect()
}

/// Creates a directory and those above it, for their owner only.
fn create_directories(path: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path).map_err(cannot("create", path))
}

/// Deletes a file, or a directory with its content. A link goes, not what it leads to.
fn remove(path: &Path) -> Result<(), String> {
    let is_directory = fs::symlink_metadata(path).is_ok_and(|found| found.is_dir());
    let removed = if is_directory { fs::remove_dir_all(path) } else { fs::remove_file(path) };
    unless_missing(removed).map_err(cannot("delete", path))
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// Reads a whole text that may have at most `limit` bytes.
fn read_text(name: &str, from: impl Read, limit: u64) -> Result<String, String> {
    let mut text = String::new();
    from.take(limit + 1).read_to_string(&mut text).map_err(|e| format!("cannot read {name}: {e}"))?;
    if text.len() as u64 > limit {
        return Err(format!("{name} is too large | expected: at most {limit} bytes"));
    }
    Ok(text)
}

/// The configuration file, with who may read it.
struct Settings {
    text: String,
    mode: u32,
    config: Config,
}

fn read_settings(path: &Path) -> Result<Settings, String> {
    let failed = cannot("read", path);
    let mut file = File::open(path).map_err(&failed)?;
    #[cfg(unix)]
    let mode = std::os::unix::fs::MetadataExt::mode(&file.metadata().map_err(&failed)?) & 0o777;
    // Windows has no such thing, and the directory there is closed to others.
    #[cfg(not(unix))]
    let mode = 0o600;
    let text = read_text(&path.display().to_string(), &mut file, MAX_CONFIG)?;
    let config = config_file::parse(&text).map_err(|e| format!("{}:\n{e}", path.display()))?;
    Ok(Settings { text, mode, config })
}

/// What a copy of all files came to.
enum Copied {
    Whole,
    /// Files changed meanwhile, so they may not belong together.
    Changed,
}

/// Writes an archive of all places. What is left out comes to `strange`.
fn copy(
    to: &mut File,
    places: &[Place],
    config: &Path,
    version: &str,
    strange: &mut Vec<PathBuf>,
) -> Result<Copied, String> {
    let failed = |e: io::Error| format!("cannot write the backup: {e}");
    to.rewind().and_then(|()| to.set_len(0)).map_err(failed)?;
    let mut archive = Writer::new(BufWriter::new(to));
    let now = seconds(SystemTime::now());
    let core = places.first().and_then(|place| place.user);
    let settings = with_rights(core, || read_settings(config))?;
    let manifest = serde_json::json!(Manifest { version: version.into() }).to_string();
    for (name, mode, text) in [(MANIFEST, 0o600, &manifest), (CONFIG, settings.mode, &settings.text)] {
        let entry = Entry { name: name.into(), mode, modified: now, size: text.len() as u64 };
        archive.add(&entry, text.as_bytes()).map_err(failed)?;
    }
    strange.clear();
    for place in places {
        let is_whole = with_rights(place.user, || {
            let (files, others) = place.files()?;
            strange.extend(others);
            for found in &files {
                let path = place.join(&found.name);
                let file = match File::open(&path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    other => other.map_err(cannot("read", &path))?,
                };
                // The log grows meanwhile, and its blocks count one by one.
                let size = file.metadata().map_err(cannot("read", &path))?.len();
                let entry = Entry {
                    name: format!("{}/{}", place.part.name(), found.name),
                    mode: 0o600,
                    modified: found.modified.map_or(now, seconds),
                    size,
                };
                match archive.add(&entry, file) {
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                    other => other.map_err(|e| format!("cannot copy {}: {e}", path.display()))?,
                }
            }
            Ok(place.part == Part::Log || place.files()?.0 == files)
        })?;
        if !is_whole {
            return Ok(Copied::Changed);
        }
    }
    if with_rights(core, || read_settings(config))?.text != settings.text {
        return Ok(Copied::Changed);
    }
    let mut buffer = archive.finish().map_err(failed)?;
    buffer.flush().and_then(|()| buffer.get_ref().sync_all()).map_err(failed)?;
    Ok(Copied::Whole)
}

/// Repeats a copy until no file changed meanwhile.
fn until_whole(mut copy: impl FnMut() -> Result<Copied, String>) -> Result<(), String> {
    for _ in 0..ATTEMPTS {
        if let Copied::Whole = copy()? {
            return Ok(());
        }
    }
    Err(format!("files changed during each of {ATTEMPTS} copies | expected: one copy without changes"))
}

/// Writes a backup of a daemon that may be running. Returns what to tell the user.
pub fn create(paths: &Paths, file: &Path, with_log: bool) -> Result<String, String> {
    create_as(paths, file, with_log, env!("CARGO_PKG_VERSION"))
}

fn create_as(paths: &Paths, file: &Path, with_log: bool, version: &str) -> Result<String, String> {
    let accounts = Accounts::of_the_daemon();
    let config = with_rights(accounts.core, || read_settings(&paths.config))?.config;
    let mut places = vec![Place::new(Part::Data, paths.data.clone(), accounts.core, paths)];
    let has_data = with_rights(accounts.core, || Ok(!places[0].files()?.0.is_empty()))?;
    if !has_data {
        return Err(format!(
            "there is nothing in {} | expected: the data directory of ampulexd. Name it with --data, as at \
             its start",
            paths.data.display()
        ));
    }
    let ca = ca_directory(paths)?;
    if let Some(directory) = &ca {
        // Inside the data directory, it belongs to the same account as that.
        let user = if directory.starts_with(&paths.data) { accounts.core } else { accounts.proxy };
        places.push(Place::new(Part::Proxy, directory.clone(), user.or(accounts.core), paths));
    }
    if with_log {
        let log = Place::new(Part::Log, paths.cache().join("log"), accounts.core, paths);
        if with_rights(log.user, || Ok(log.names()?.is_empty()))? {
            return Err(format!(
                "there is no query log in {} | expected: one on the disk. Name its directory with --cache, \
                 as at the start of ampulexd, or leave out --with-log",
                log.directory.display()
            ));
        }
        places.push(log);
    }

    let target = check_target(file, &places)?;
    let mut temporary = target.clone().into_os_string();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    unless_missing(fs::remove_file(&temporary)).map_err(cannot("replace", &temporary))?;
    let mut strange = Vec::new();
    let written = files::create_private_file(&temporary).map_err(cannot("create", &temporary)).and_then(
        |mut output| {
            until_whole(|| copy(&mut output, &places, &paths.config, version, &mut strange))?;
            drop(output);
            fs::rename(&temporary, &target).map_err(cannot("write", &target))
        },
    );
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written?;

    let mut report = format!("Wrote {} with the settings, passwords and API tokens", file.display());
    if let Some(directory) = &ca {
        let has_key = directory.join(CA_FILES[1]).is_file();
        report += if has_key { ", the CA and its private key" } else { ", and the CA without its root key" };
    }
    report += if with_log { ", and the query log.\n" } else { ".\n" };
    report += match ca {
        Some(_) => {
            "Keep it secret: with the keys in it, anyone can imitate every site for devices that trust this CA.\n"
        }
        None => "Keep it as secret as a password.\n",
    };
    if ca.is_none() && config.proxy.enabled {
        report += "There is no CA in it, although the proxy is on. If ampulexd runs with --proxy-data, name \
                   the same directory here.\n";
    }
    let named = config_file::named_files(&config).into_iter();
    let elsewhere: Vec<_> = named.filter(|named| !Path::new(&named.file).starts_with(&paths.data)).collect();
    report += &describe("These files of your settings are not in it. Copy them too:", &elsewhere);
    for path in strange {
        report += &format!("Left out, as it is no plain file: {}\n", path.display());
    }
    Ok(report)
}

/// Where to write a backup, once it is clear that nothing else is there.
fn check_target(file: &Path, places: &[Place]) -> Result<PathBuf, String> {
    let absolute = std::path::absolute(file).map_err(cannot("use", file))?;
    // Replacing a device, such as `/dev/stdout`, would harm the system.
    if fs::symlink_metadata(&absolute).is_ok_and(|found| !found.is_file()) {
        let shown = file.display();
        return Err(format!("invalid file: {shown} | expected: a new file, or a backup to replace"));
    }
    let parent = absolute.parent().unwrap_or(&absolute);
    let parent = fs::canonicalize(parent).map_err(cannot("write to", parent))?;
    for place in places {
        // The next backup would have this one in it.
        if fs::canonicalize(&place.directory).is_ok_and(|inside| parent.starts_with(inside)) {
            return Err(format!(
                "invalid place for a backup: {} | expected: outside {}",
                file.display(),
                place.directory.display()
            ));
        }
    }
    Ok(absolute)
}

fn describe(heading: &str, named: &[NamedFile]) -> String {
    if named.is_empty() {
        return String::new();
    }
    let lines = named.iter().map(|NamedFile { path, file }| format!("  {file} ({path})\n"));
    format!("{heading}\n{}", lines.collect::<String>())
}

/// What a backup has, once all of it was read.
struct Contents {
    settings: String,
    /// Who may read the settings.
    #[cfg_attr(not(unix), expect(dead_code, reason = "only Unix has modes"))]
    mode: u32,
    parts: Vec<Part>,
}

/// Which part a file of a backup belongs to, and its name there.
fn place_of(name: &str) -> Result<(Part, &str), String> {
    let refused = || format!("invalid name in the backup: {name:?} | expected: a file of Ampulex");
    let (part, rest) = name.split_once('/').ok_or_else(refused)?;
    let part = Part::ALL.into_iter().find(|known| known.name() == part).ok_or_else(refused)?;
    let is_plain = |piece: &str| {
        // Windows drops dots and spaces at the end, and `:` leads to a drive or a stream.
        !piece.is_empty()
            && !piece.ends_with(['.', ' '])
            && !piece.contains(['\\', ':'])
            && !piece.contains(char::is_control)
    };
    let first = rest.split('/').next().unwrap_or_default();
    if rest.split('/').all(is_plain) && !part.leaves_out(first) { Ok((part, rest)) } else { Err(refused()) }
}

/// Reads a whole backup without changing anything.
fn inspect(backup: &mut File, version: &str) -> Result<Contents, String> {
    let (mut made_by, mut settings, mut mode) = (None, None, 0);
    let mut parts = Vec::new();
    archive::read(BufReader::new(backup), |entry, content| {
        if made_by.is_none() {
            // Said first, because a later version may do the rest differently.
            let text = if entry.name == MANIFEST {
                read_text(MANIFEST, content, MAX_MANIFEST)?
            } else {
                String::new()
            };
            let manifest: Manifest = serde_json::from_str(&text).map_err(|_| {
                format!("the archive does not begin with {MANIFEST} | expected: a file that \"ampulexd backup\" wrote")
            })?;
            version::check(&manifest.version, version)?;
            made_by = Some(manifest.version);
        } else if entry.name == CONFIG && settings.is_none() {
            let text = read_text(CONFIG, content, MAX_CONFIG)?;
            config_file::parse(&text)
                .map_err(|e| format!("the settings in the backup are not valid:\n{e}"))?;
            (settings, mode) = (Some(text), entry.mode);
        } else {
            let (part, _) = place_of(&entry.name)?;
            if !parts.contains(&part) {
                parts.push(part);
            }
        }
        Ok(())
    })?;
    let missing =
        |what: &str| format!("the backup has no {what} | expected: a file that \"ampulexd backup\" wrote");
    made_by.ok_or_else(|| missing(MANIFEST))?;
    let settings = settings.ok_or_else(|| missing(CONFIG))?;
    Ok(Contents { settings, mode, parts })
}

/// Files that changed places, in their order.
#[derive(Default)]
struct Moves(Vec<(Option<User>, PathBuf, PathBuf)>);

impl Moves {
    fn rename(&mut self, user: Option<User>, from: PathBuf, to: PathBuf) -> Result<(), String> {
        fs::rename(&from, &to).map_err(cannot("move", &from))?;
        self.0.push((user, from, to));
        Ok(())
    }

    /// Moves everything back. Returns what could not be.
    fn undo(self) -> Vec<String> {
        let back = |(user, from, to): (Option<User>, PathBuf, PathBuf)| {
            with_rights(user, || fs::rename(&to, &from).map_err(cannot("move back", &to))).err()
        };
        self.0.into_iter().rev().filter_map(back).collect()
    }
}

/// Lets the files of a backup take the place of those in use. The old ones stay
/// in a directory of their own.
fn swap(place: &Place, moves: &mut Moves) -> Result<(), String> {
    let (next, before) = (place.join(NEXT), place.join(BEFORE));
    for name in place.names()? {
        moves.rename(place.user, place.join(&name), before.join(&name))?;
    }
    for name in names_in(&next)? {
        moves.rename(place.user, next.join(&name), place.join(&name))?;
    }
    Ok(())
}

/// Replaces the configuration file. It is as private as it was in the backup.
fn write_settings(config: &Path, contents: &Contents) -> Result<(), String> {
    let failed = cannot("write", config);
    files::write_atomic(config, contents.settings.as_bytes()).map_err(&failed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let wanted = contents.mode & 0o644 | 0o600;
        let found = fs::metadata(config).map_err(&failed)?.permissions().mode() & 0o777;
        if found != wanted {
            fs::set_permissions(config, fs::Permissions::from_mode(wanted)).map_err(&failed)?;
        }
    }
    Ok(())
}

/// Replaces the files of an installation with those of a backup. Returns what to
/// tell the user.
pub fn restore(paths: &Paths, file: &Path) -> Result<String, String> {
    restore_as(paths, file, env!("CARGO_PKG_VERSION"))
}

fn restore_as(paths: &Paths, file: &Path, version: &str) -> Result<String, String> {
    let mut backup = File::open(file).map_err(cannot("read", file))?;
    let contents = inspect(&mut backup, version)?;
    backup.rewind().map_err(cannot("read", file))?;

    let accounts = Accounts::of_the_daemon();
    let core = accounts.core;
    let proxy = paths.proxy(accounts.proxy.is_some());
    let all = [
        Place::new(Part::Data, paths.data.clone(), core, paths),
        Place::new(Part::Proxy, proxy, accounts.proxy.or(core), paths),
        Place::new(Part::Log, paths.cache().join("log"), core, paths),
    ];
    let is_in_it = |place: &&Place| place.part == Part::Data || contents.parts.contains(&place.part);
    let places: Vec<&Place> = all.iter().filter(is_in_it).collect();
    // The data directory comes first: it is the one that the daemon uses too.
    places[0].prepare(paths)?;
    let _lock = with_rights(core, || lock_for_restore(&paths.data))?;
    for place in &places[1..] {
        place.prepare(paths)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(user) = core {
        privileges::give_config(&paths.config, user).map_err(cannot("prepare", &paths.config))?;
    }
    if let Some(directory) = paths.config.parent() {
        fs::create_dir_all(directory).map_err(cannot("create", directory))?;
    }
    // Also those that only the interrupted restore had.
    for place in &all {
        with_rights(place.user, || place.recover(&paths.config))?;
    }

    let staged = archive::read(BufReader::new(&mut backup), |entry, content| {
        if [MANIFEST, CONFIG].contains(&entry.name.as_str()) {
            return Ok(());
        }
        let (part, name) = place_of(&entry.name)?;
        let place = places.iter().find(|place| place.part == part);
        let place = place.ok_or_else(|| format!("the backup changed while it was read: {name:?} is new"))?;
        with_rights(place.user, || place.stage(name, content))
    });
    // The program that reads the passwords knows best whether it can.
    let checked = staged.and_then(|()| {
        with_rights(core, || {
            let passwords = places[0].join(STAGE).join("auth.json");
            let opened = ampulex_api::Auth::open(passwords);
            opened.map(drop).map_err(|e| format!("the passwords in the backup are not valid: {e}"))
        })
    });
    if let Err(error) = checked {
        discard(&places, &[STAGE]);
        return Err(format!("{error}\nNothing was changed."));
    }

    let mut moves = Moves::default();
    if let Err(error) = replace_all(&places, paths, &contents, &mut moves) {
        let mut left = moves.undo();
        if left.is_empty() {
            discard(&places, &[STAGE, NEXT, BEFORE]);
            return Err(format!("{error}\nThe files from before are back in place."));
        }
        left.insert(0, error);
        return Err(left.join("\n"));
    }
    // That of the data comes last, as it is the one that keeps the daemon from starting.
    for place in places.iter().rev() {
        let done = with_rights(place.user, || remove(&place.join(NEXT)));
        done.map_err(|e| {
            format!("everything is restored, but {e} | expected: delete it, then start ampulexd")
        })?;
    }

    let what = |part, text| if contents.parts.contains(&part) { text } else { "" };
    let mut report = format!(
        "Restored the settings, passwords and API tokens{}{}. Start ampulexd now.\n",
        what(Part::Proxy, ", and the CA"),
        what(Part::Log, ", and the query log")
    );
    if !contents.parts.contains(&Part::Proxy) && ca_directory(paths).is_ok_and(|found| found.is_some()) {
        report += "The backup has no CA, so the one of this machine stays.\n";
    }
    report += "What was there before stays until the next restore. It has secrets too, so delete it once \
               everything works:\n";
    for place in &places {
        report += &format!("  {}\n", place.join(BEFORE).display());
    }
    let missing = with_rights(core, || {
        let config = config_file::parse(&contents.settings).map_err(|e| e.to_string())?;
        Ok(config_file::missing_files(&config))
    })?;
    Ok(report + &describe("ampulexd cannot read these files of the settings. Copy them here:", &missing))
}

/// The steps that change something. `moves` can undo them, and the configuration
/// comes last.
fn replace_all(
    places: &[&Place],
    paths: &Paths,
    contents: &Contents,
    moves: &mut Moves,
) -> Result<(), String> {
    let core = places[0].user;
    let old = with_rights(core, || match fs::read(&paths.config) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        other => other.map(Some).map_err(cannot("read", &paths.config)),
    })?;
    for place in places {
        with_rights(place.user, || {
            let (stage, next, before) = (place.join(STAGE), place.join(NEXT), place.join(BEFORE));
            remove(&before)?;
            create_directories(&before)?;
            // Without a file of this part, there is no such directory yet.
            create_directories(&stage)?;
            if let Some(old) = old.as_ref().filter(|_| place.part == Part::Data) {
                let copy = before.join(OLD_CONFIG);
                files::write_private(&copy, old).map_err(cannot("write", &copy))?;
            }
            // From here on, the daemon does not start and the next restore puts
            // the old files back first.
            fs::rename(&stage, &next).map_err(cannot("rename", &stage))
        })?;
    }
    for place in places {
        with_rights(place.user, || swap(place, moves))?;
    }
    with_rights(core, || {
        write_settings(&paths.config, contents).inspect_err(|_| {
            // It can have failed after the text was written.
            let _ = match &old {
                Some(old) => files::write_atomic(&paths.config, old),
                None => fs::remove_file(&paths.config),
            };
        })
    })?;
    Ok(())
}

/// Deletes what a restore that failed has made.
fn discard(places: &[&Place], names: &[&str]) {
    for place in places {
        for name in names {
            let _ = with_rights(place.user, || remove(&place.join(name)));
        }
    }
}

fn open_lock(data: &Path) -> io::Result<File> {
    File::options().create(true).truncate(false).write(true).open(data.join(LOCK))
}

/// Keeps the daemon from starting, if it does not run.
fn lock_for_restore(data: &Path) -> Result<Option<File>, String> {
    let file = open_lock(data).map_err(cannot("open", &data.join(LOCK)))?;
    match file.try_lock() {
        Err(TryLockError::WouldBlock) => {
            Err(format!("ampulexd is running with {} | expected: stop it first", data.display()))
        }
        // Not every file system has locks.
        Err(TryLockError::Error(_)) => Ok(None),
        Ok(()) => Ok(Some(file)),
    }
}

/// Keeps `data` from being restored while the daemon runs with it, for as long
/// as the file is open. Refuses to start in the middle of a restore.
pub fn claim(data: &Path) -> Result<Option<File>, String> {
    // Files on the disk that cannot be locked are no reason to have no DNS.
    let lock = open_lock(data).ok().map(|file| (file.try_lock_shared(), file));
    if let Some((Err(TryLockError::WouldBlock), _)) = lock {
        return Err("a backup is being restored | expected: a start after that".into());
    }
    if data.join(NEXT).exists() {
        return Err(format!(
            "a restore ended in the middle, so the files in {} do not belong together | expected: \
             \"ampulexd restore\" with the same backup again",
            data.display()
        ));
    }
    Ok(lock.map(|(_, file)| file))
}

#[cfg(test)]
mod tests;
