//! The TOML file: loading, validation, and edits that keep comments.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};
use tipiti_protocol::{Config, config::ConfigIssue};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, Value};
use xxhash_rust::xxh3::xxh3_64;

const HEADER: &str = "# Tipiti configuration. Settings that are not listed here use their defaults.\n\
# The control panel edits this file and keeps your comments.\n";

#[derive(Debug)]
pub enum ConfigError {
    /// The text is not valid TOML or has unknown settings.
    Parse(String),
    Invalid(Vec<ConfigIssue>),
    Io(io::Error),
    /// The file changed since the caller read it.
    Conflict,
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
            Self::Conflict => {
                f.write_str("the configuration changed in the meantime; reload it and try again")
            }
        }
    }
}

/// Parses and validates a configuration text.
pub fn parse(text: &str) -> Result<Config, ConfigError> {
    let config: Config = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
    match config.validate() {
        issues if issues.is_empty() => Ok(config),
        issues => Err(ConfigError::Invalid(issues)),
    }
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
            // In a new entry, an empty list says nothing.
            (None, _) if current.is_none() && is_empty_array(value) => {}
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
    if same(existing, value) {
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
    let identity = |table: &Table| {
        ["id", "name", "domains"].iter().find_map(|key| table.get(key)).map(|item| plain(item))
    };
    let mut previous: Vec<Option<Table>> = old.iter().cloned().map(Some).collect();
    old.clear();
    for table in new {
        let wanted = identity(table);
        let found = previous.iter_mut().find(|slot| slot.as_ref().is_some_and(|t| identity(t) == wanted));
        let mut entry = Table::new();
        let mut meaning = None;
        if let Some(found) = found.and_then(Option::take) {
            entry = found;
            meaning = current.and_then(|c| c.iter().find(|t| identity(t) == wanted));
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
                self.save(&document)?;
                Ok(document)
            }
            Err(error) => Err(ConfigError::Io(error)),
        }
    }

    pub fn save(&self, document: &Document) -> Result<(), ConfigError> {
        tipiti_platform::files::write_atomic(&self.path, document.text.as_bytes()).map_err(ConfigError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tipiti_protocol::{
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
    fn complex_upstreams_and_removed_lists_round_trip() {
        let text = edit("", |c| {
            c.filter.list.clear();
            c.dns.pool[0].upstreams.push(UpstreamConfig::Detail(tipiti_protocol::config::UpstreamDetail {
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
    fn revision_follows_the_text() {
        let a = Document::parse(COMMENTED.into()).unwrap();
        let b = Document::parse(format!("{COMMENTED}# more\n")).unwrap();
        assert_ne!(a.revision(), b.revision());
    }
}
