//! The TOML file: loading, validation, and edits that keep comments.

pub use ampulex_protocol::api::NamedFile;
use ampulex_protocol::{Config, config::ConfigIssue, net::is_web_address};
use std::{
    collections::{HashMap, VecDeque},
    io,
    path::{Path, PathBuf},
    sync::Arc,
};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, Value};
use xxhash_rust::xxh3::xxh3_64;

const HEADER: &str = "# Ampulex configuration. Settings that are not listed here use their defaults.\n\
# The control panel edits this file and keeps your comments.\n";

#[derive(Debug)]
pub enum ConfigError {
    /// The text is not valid TOML or has unknown settings.
    Parse(String),
    Invalid(Vec<ConfigIssue>),
    Io(io::Error),
    /// The file changed since the caller read it. Says who changed it.
    Conflict(&'static str),
    /// The settings come from the paired instance with this name.
    FromFirst(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(error) => write!(f, "{error}"),
            Self::Invalid(issues) => {
                for (n, issue) in issues.iter().enumerate() {
                    write!(f, "{}{}: {}", if n > 0 { "\n" } else { "" }, issue.path, issue.message)?;
                }
                Ok(())
            }
            Self::Io(error) => write!(f, "cannot access the configuration file: {error}"),
            Self::Conflict(what) => f.write_str(what),
            Self::FromFirst(name) => {
                write!(f, "these settings come from the paired instance {name:?}; change them there")
            }
        }
    }
}

/// Another change came through the daemon.
pub const STALE: &str = "the configuration changed in the meantime; reload it and try again";
/// Someone changed the file on disk, for example in an editor.
const EDITED: &str = "the file was edited; reload it first";

/// Parses and validates a configuration text.
pub fn parse(text: &str) -> Result<Config, ConfigError> {
    let config: Config = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
    match config.validate() {
        issues if issues.is_empty() => Ok(config),
        issues => Err(ConfigError::Invalid(issues)),
    }
}

/// The files that the settings name, which belong to the user.
pub fn named_files(config: &Config) -> Vec<NamedFile> {
    let (panel, encrypted) = (&config.panel, &config.dns.encrypted);
    let single = [
        ("panel.cert", &panel.cert),
        ("panel.key", &panel.key),
        ("dns.encrypted.cert", &encrypted.cert),
        ("dns.encrypted.key", &encrypted.key),
    ];
    let single = single.into_iter().filter(|(_, file)| !file.is_empty());
    let single = single.map(|(path, file)| NamedFile { path: path.into(), file: file.clone() });
    let authorities = config.server.extra_authorities.iter().enumerate();
    let authorities = authorities
        .map(|(n, file)| NamedFile { path: format!("server.extra_authorities.{n}"), file: file.clone() });
    let lists = config.filter.list.iter().enumerate().filter(|(_, list)| !is_web_address(&list.url));
    let lists =
        lists.map(|(n, list)| NamedFile { path: format!("filter.list.{n}.url"), file: list.url.clone() });
    single.chain(authorities).chain(lists).collect()
}

/// Those of them that are not here, or that this account cannot read.
pub fn missing_files(config: &Config) -> Vec<NamedFile> {
    // Not opened unless it is a file: a pipe would wait for its writer.
    let is_here = |file: &str| Path::new(file).is_file() && std::fs::File::open(file).is_ok();
    named_files(config).into_iter().filter(|named| !is_here(&named.file)).collect()
}

/// The current file content with its meaning.
#[derive(Clone, Debug)]
pub struct Document {
    pub text: String,
    pub config: Arc<Config>,
}

impl Document {
    pub fn parse(text: String) -> Result<Self, ConfigError> {
        Ok(Self { config: Arc::new(parse(&text)?), text })
    }

    pub fn revision(&self) -> String {
        format!("{:016x}", xxh3_64(self.text.as_bytes()))
    }

    /// The same file with only the changed settings rewritten.
    pub fn with_config(&self, config: Config) -> Result<Self, ConfigError> {
        let issues = config.validate();
        if !issues.is_empty() {
            return Err(ConfigError::Invalid(issues));
        }
        let document =
            |text: &str| text.parse::<DocumentMut>().map_err(|e| ConfigError::Parse(e.to_string()));
        let encode = |config: &Config| {
            document(&toml::to_string(config).map_err(|e| ConfigError::Parse(e.to_string()))?)
        };
        let mut document = document(&self.text)?;
        merge(document.as_table_mut(), encode(&config)?.as_table(), Some(encode(&self.config)?.as_table()));
        let text = document.to_string();
        // Guards against a merge mistake ever reaching the disk.
        let written = parse(&text)?;
        if written != config {
            return Err(ConfigError::Parse(
                "the edited file would not mean the same as the new settings".into(),
            ));
        }
        Ok(Self { text, config: Arc::new(config) })
    }
}

/// Makes `old` mean the same as `new` while touching as little as possible.
/// `current` is what `old` means with defaults filled in, so a setting that is
/// not in the file and does not change stays out of it.
fn merge(old: &mut Table, new: &Table, current: Option<&Table>) {
    let removed: Vec<String> =
        old.iter().map(|(key, _)| key.to_owned()).filter(|key| !new.contains_key(key)).collect();
    for key in removed {
        old.remove(&key);
    }
    for (key, value) in new {
        let current = current.and_then(|c| c.get(key));
        match (old.get_mut(key), as_tables(value)) {
            (Some(existing), _) => merge_item(existing, value, current),
            (None, _) if current.is_some_and(|c| same(c, value)) => {}
            // In a new entry, an empty list says nothing, except that a policy uses no lists.
            (None, _) if current.is_none() && is_empty_array(value) && key != "lists" => {}
            (None, Some(tables)) => drop(old.insert(key, Item::ArrayOfTables(tables))),
            (None, None) => match value.as_table_like() {
                Some(table) => {
                    let mut fresh = Table::new();
                    let source = to_table(table);
                    merge(&mut fresh, &source, current.and_then(Item::as_table_like).map(to_table).as_ref());
                    if !fresh.is_empty() {
                        // `[dns.cache]` alone is enough; an empty `[dns]` adds nothing.
                        let only_tables =
                            fresh.iter().all(|(_, item)| item.is_table() || item.is_array_of_tables());
                        fresh.set_implicit(only_tables);
                        old.insert(key, Item::Table(fresh));
                    }
                }
                None => drop(old.insert(key, value.clone())),
            },
        }
    }
}

fn merge_item(existing: &mut Item, value: &Item, current: Option<&Item>) {
    // The file can say the same in another way, as with `2048KiB`, or without
    // the defaults.
    if same(existing, value) || current.is_some_and(|current| same(current, value)) {
        return;
    }
    if let (Some(old), Some(new)) = (existing.as_table_mut(), value.as_table_like()) {
        return merge(old, &to_table(new), current.and_then(Item::as_table_like).map(to_table).as_ref());
    }
    if let Some(new) = as_tables(value) {
        if let Some(old) = existing.as_array_of_tables_mut() {
            return merge_tables(old, &new, current.and_then(as_tables).as_ref());
        }
        if !new.is_empty() {
            *existing = Item::ArrayOfTables(new);
            return;
        }
    }
    match (existing.as_value_mut(), value.clone().into_value()) {
        // Keep a comment on the same line.
        (Some(old), Ok(mut new)) => {
            *new.decor_mut() = old.decor().clone();
            *old = new;
        }
        (_, Ok(new)) => *existing = Item::Value(new),
        (_, Err(item)) => *existing = item,
    }
}

/// Matches entries by `name`, `id` or `domains`, so that reordering or
/// deleting one does not move comments to another.
fn merge_tables(old: &mut ArrayOfTables, new: &ArrayOfTables, current: Option<&ArrayOfTables>) {
    let identity = |table: &Table| ["id", "name", "domains"].iter().find_map(|key| table.get(key)).map(plain);
    let mut previous: Vec<Option<Table>> = old.iter().cloned().map(Some).collect();
    // Where the entries of each identity are, in their order.
    let mut places: HashMap<_, VecDeque<usize>> = HashMap::new();
    for (index, table) in old.iter().enumerate() {
        places.entry(identity(table)).or_default().push_back(index);
    }
    old.clear();
    for table in new {
        let found = places.get_mut(&identity(table)).and_then(VecDeque::pop_front);
        let mut entry = Table::new();
        let mut meaning = None;
        if let Some(index) = found {
            entry = previous[index].take().unwrap_or_default();
            // Two entries can have the same name, so only the place tells what
            // this one means.
            meaning = current.and_then(|c| c.get(index));
        }
        merge(&mut entry, table, meaning);
        old.push(entry);
    }
}

fn is_empty_array(item: &Item) -> bool {
    item.as_array().is_some_and(Array::is_empty)
}

/// A list of tables, whichever way it is written.
fn as_tables(item: &Item) -> Option<ArrayOfTables> {
    if let Some(tables) = item.as_array_of_tables() {
        return Some(tables.clone());
    }
    let array = item.as_array()?;
    if array.is_empty() || !array.iter().all(Value::is_inline_table) {
        return None;
    }
    let mut tables = ArrayOfTables::new();
    for value in array {
        tables.push(to_table(value.as_inline_table()?));
    }
    Some(tables)
}

fn to_table(table: &dyn toml_edit::TableLike) -> Table {
    let mut copy = Table::new();
    for (key, item) in table.iter() {
        copy.insert(key, as_tables(item).map_or_else(|| item.clone(), Item::ArrayOfTables));
    }
    copy
}

/// The value without comments and whitespace, for comparisons.
fn plain(item: &Item) -> String {
    match item {
        Item::Value(Value::Array(array)) => {
            format!(
                "[{}]",
                array.iter().map(|v| plain(&Item::Value(v.clone()))).collect::<Vec<_>>().join(",")
            )
        }
        Item::Value(Value::String(text)) => format!("{:?}", text.value()),
        Item::Value(Value::Integer(number)) => number.value().to_string(),
        Item::Value(Value::Boolean(flag)) => flag.value().to_string(),
        Item::Value(Value::Float(number)) => number.value().to_string(),
        Item::Value(Value::Datetime(date)) => date.value().to_string(),
        Item::ArrayOfTables(tables) => {
            format!(
                "[{}]",
                tables.iter().map(|t| plain(&Item::Table(t.clone()))).collect::<Vec<_>>().join(",")
            )
        }
        Item::None => String::new(),
        other => {
            let mut pairs: Vec<_> = other
                .as_table_like()
                .map(|t| t.iter().map(|(k, v)| format!("{k}={}", plain(v))).collect())
                .unwrap_or_default();
            pairs.sort();
            format!("{{{}}}", pairs.join(","))
        }
    }
}

fn same(a: &Item, b: &Item) -> bool {
    plain(a) == plain(b)
}

/// The configuration on disk.
pub struct ConfigFile {
    path: PathBuf,
}

impl ConfigFile {
    pub fn new(path: &Path) -> Self {
        Self { path: path.to_owned() }
    }

    /// Reads the file, creating it from `initial` on first start.
    pub fn load(&self, initial: &Config) -> Result<Document, ConfigError> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => Document::parse(text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let document = Document::parse(HEADER.into())?.with_config(initial.clone())?;
                if let Some(directory) = self.path.parent() {
                    std::fs::create_dir_all(directory).map_err(ConfigError::Io)?;
                }
                self.write(&document)?;
                Ok(document)
            }
            Err(error) => Err(ConfigError::Io(error)),
        }
    }

    /// Saves a changed document, unless the file no longer has the text `old` of
    /// the one it was made from. A file that is gone is written again.
    pub fn save(&self, document: &Document, old: &str) -> Result<(), ConfigError> {
        match std::fs::read(&self.path) {
            Ok(text) if text != old.as_bytes() => Err(ConfigError::Conflict(EDITED)),
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(ConfigError::Io(error)),
            _ => self.write(document),
        }
    }

    fn write(&self, document: &Document) -> Result<(), ConfigError> {
        ampulex_platform::files::write_atomic(&self.path, document.text.as_bytes()).map_err(ConfigError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampulex_protocol::{
        ByteSize,
        config::{ListConfig, Profile, RecordConfig, Strategy, UpstreamConfig},
    };

    const COMMENTED: &str = r#"# my network
[dns]
port = 5353 # not the default
bind = ["localhost"]

# resolvers
[[dns.pool]]
name = "main"
upstreams = [
    "udp://9.9.9.9", # quad9
    "udp://1.1.1.1",
]

# the router knows local names
[[dns.pool]]
name = "router"
upstreams = ["udp://192.168.1.1"]

[limits]
dns_cache = "2MiB"
"#;

    fn edit(text: &str, change: impl FnOnce(&mut Config)) -> String {
        let document = Document::parse(text.into()).unwrap();
        let mut config = Config::clone(&document.config);
        change(&mut config);
        let edited = document.with_config(config.clone()).unwrap();
        assert_eq!(*edited.config, config);
        edited.text
    }

    #[test]
    fn unchanged_settings_leave_the_file_untouched() {
        assert_eq!(edit(COMMENTED, |_| {}), COMMENTED);
    }

    #[test]
    fn settings_written_in_another_way_stay_as_they_are() {
        let text = concat!(
            "[limits]\ndns_cache = \"2048KiB\"\n\n",
            "[dns]\ncache = { min_ttl = 60 }\n\n",
            "[[dns.pool]]\nname = \"main\"\nupstreams = [\n",
            "  { url = \"tls://dns.quad9.net\", addresses = [\"9.9.9.9\"] }, # quad9\n",
            "  \"tls://dns.example\", # another\n]\n\n",
            "[panel]\nport = 9000\n",
        );
        let edited = edit(text, |c| c.panel.port = 9001);
        assert_eq!(edited, text.replace("9000", "9001"));
        // The list of a pool also stays when another setting of the pool changes.
        let edited = edit(text, |c| c.dns.pool[0].strategy = Strategy::Strict);
        assert!(edited.contains("}, # quad9\n") && edited.contains("strategy = \"strict\""), "{edited}");
        let edited = edit(text, |c| c.limits.dns_cache = ByteSize::mib(4));
        assert_eq!(edited, text.replace("2048KiB", "4MiB"));
    }

    #[test]
    fn one_change_is_one_changed_line() {
        let text = edit(COMMENTED, |c| c.dns.port = 53);
        assert_eq!(text, COMMENTED.replace("port = 5353 # not", "port = 53 # not"));
        let text = edit(COMMENTED, |c| c.limits.dns_cache = ByteSize::mib(4));
        assert_eq!(text, COMMENTED.replace("2MiB", "4MiB"));
    }

    #[test]
    fn deleting_a_pool_keeps_the_comments_of_the_others() {
        let text = edit(COMMENTED, |c| drop(c.dns.pool.remove(0)));
        assert!(
            !text.contains("quad9") && text.contains("# the router knows local names\n[[dns.pool]]"),
            "{text}"
        );
    }

    #[test]
    fn entries_with_the_same_name_keep_their_own_settings() {
        let text = concat!(
            "[[dns.record]]\nname = \"nas.lan\"\nvalue = \"192.168.1.2\"\nttl = 600\n\n",
            "# the second address\n[[dns.record]]\nname = \"nas.lan\"\nvalue = \"192.168.1.3\"\n",
        );
        // The second record gets the time of the first.
        let edited = edit(text, |c| c.dns.record[1].ttl = 600);
        assert_eq!(edited, format!("{text}ttl = 600\n"));
        // A change of the first writes no default into the second.
        let edited = edit(text, |c| c.dns.record[0].ttl = 900);
        assert_eq!(edited, text.replace("ttl = 600", "ttl = 900"));
    }

    #[test]
    fn saving_refuses_to_overwrite_an_edited_file() {
        let path = std::env::temp_dir().join(format!("ampulexd-edited-{}.toml", std::process::id()));
        let file = ConfigFile::new(&path);
        let old = Document::parse(COMMENTED.into()).unwrap();
        let mut config = Config::clone(&old.config);
        config.dns.port = 53;
        let new = old.with_config(config).unwrap();
        let edited = format!("{COMMENTED}# added by hand\n");
        std::fs::write(&path, &edited).unwrap();
        let error = file.save(&new, &old.text).unwrap_err();
        assert_eq!(error.to_string(), "the file was edited; reload it first");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        for existing in [Some(&old.text), None] {
            match existing {
                Some(text) => std::fs::write(&path, text).unwrap(),
                None => std::fs::remove_file(&path).unwrap(),
            }
            file.save(&new, &old.text).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), new.text, "from {existing:?}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn new_settings_are_added_and_defaults_stay_out() {
        let text = edit(COMMENTED, |c| {
            c.panel.port = 9000;
            c.dns.cache.min_ttl = 60;
            c.dns.record.push(RecordConfig { name: "nas.lan".into(), value: "192.168.1.2".into(), ttl: 300 });
            c.dns.pool[1].strategy = Strategy::Strict;
        });
        assert!(text.contains("[panel]\nport = 9000"), "{text}");
        assert!(text.contains("[dns.cache]\nmin_ttl = 60"), "{text}");
        assert!(text.contains("[[dns.record]]\nname = \"nas.lan\""), "{text}");
        assert!(!text.contains("max_ttl") && !text.contains("[proxy]"), "{text}");
    }

    #[test]
    fn a_policy_without_lists_is_not_one_with_all() {
        use ampulex_protocol::config::PolicyConfig;
        let mut text = String::new();
        // A new policy, and then changes of it.
        for (lists, line) in [(Some(Vec::new()), true), (None, false), (Some(Vec::new()), true)] {
            text = edit(&text, |c| {
                c.policy = vec![PolicyConfig { name: "kids".into(), lists, ..PolicyConfig::default() }];
            });
            assert_eq!(text.contains("lists = []"), line, "{text}");
        }
    }

    #[test]
    fn complex_upstreams_and_removed_lists_round_trip() {
        let text = edit("", |c| {
            c.filter.list.clear();
            c.dns.pool[0].upstreams.push(UpstreamConfig::Detail(ampulex_protocol::config::UpstreamDetail {
                url: "tls://dns.example".into(),
                addresses: vec!["192.0.2.1".into()],
                weight: 2,
            }));
        });
        let text = edit(&text, |c| {
            c.filter.list.push(ListConfig {
                id: "mine".into(),
                name: String::new(),
                url: "https://example.com/list".into(),
                enabled: false,
                kind: Default::default(),
            });
            c.dns.pool[0].upstreams.remove(0);
        });
        edit(&text, |c| *c = Config::default());
    }

    #[test]
    fn every_profile_survives_a_file() {
        for profile in [Profile::Minimal, Profile::Standard, Profile::Full] {
            edit("# note\n", |c| *c = Config::for_profile(profile));
        }
    }

    #[test]
    fn invalid_settings_never_produce_a_file() {
        let document = Document::parse(COMMENTED.into()).unwrap();
        let mut config = Config::clone(&document.config);
        config.limits.dns_cache = ByteSize(1);
        assert!(
            matches!(document.with_config(config), Err(ConfigError::Invalid(issues)) if issues.len() == 1)
        );
        assert!(matches!(parse("[dns]\nport = \"x\""), Err(ConfigError::Parse(e)) if e.contains("port")));
    }

    #[test]
    fn files_that_the_settings_name_are_found_and_missed() {
        let here = std::env::temp_dir().join(format!("ampulexd-named-{}.txt", std::process::id()));
        std::fs::write(&here, "x").unwrap();
        let here = here.display().to_string();
        let gone = format!("{here}.gone");
        let mut config = Config::default();
        assert_eq!(missing_files(&config), [], "the defaults need no files");
        (config.panel.cert, config.panel.key) = (here.clone(), gone.clone());
        (config.dns.encrypted.cert, config.dns.encrypted.key) = (gone.clone(), here.clone());
        config.server.extra_authorities = vec![here.clone(), gone.clone()];
        // The first list stays the one of the defaults, which is downloaded.
        for url in [&gone, &here] {
            config.filter.list.push(ListConfig { url: url.clone(), ..config.filter.list[0].clone() });
        }
        let count = config.filter.list.len();
        let paths = |files: Vec<NamedFile>| files.into_iter().map(|named| named.path).collect::<Vec<_>>();
        let (gone_list, here_list) =
            (format!("filter.list.{}.url", count - 2), format!("filter.list.{}.url", count - 1));
        let missing = ["panel.key", "dns.encrypted.cert", "server.extra_authorities.1", &gone_list];
        assert_eq!(paths(missing_files(&config)), missing);
        let mut named = paths(named_files(&config));
        named.retain(|path| !missing.contains(&path.as_str()));
        assert_eq!(named, ["panel.cert", "dns.encrypted.key", "server.extra_authorities.0", &here_list]);
        std::fs::remove_file(here).unwrap();
    }

    #[test]
    fn revision_follows_the_text() {
        let a = Document::parse(COMMENTED.into()).unwrap();
        let b = Document::parse(format!("{COMMENTED}# more\n")).unwrap();
        assert_ne!(a.revision(), b.revision());
    }

    /// A profile chooses limits only when there is no file, and the package has one.
    #[test]
    fn the_openwrt_package_has_the_minimal_limits() {
        let text = include_str!("../../../packaging/openwrt/ampulex/files/ampulex.toml");
        let packaged = parse(text).unwrap();
        assert_eq!(packaged.limits, Config::for_profile(Profile::Minimal).limits);
    }
}
