//! `(device, host, state) -> action`. Nothing here does I/O or reads a clock,
//! so the DNS core, the proxy and future clients decide alike.

use std::{collections::HashMap, fmt, net::IpAddr, sync::Arc};
use tipiti_filter::{Compiler, DomainSet, Hit, Rule, Scope, parse_line};
use tipiti_protocol::{
    api::Reason,
    config::{Config, DEFAULT_POLICY, Level, ListKind},
    net::{Cidr, canonical, parse_mac},
};

const DEFAULT_EXCLUSIONS: &str = include_str!("exclusions.txt");
/// Name shown for the user's own rules.
pub const CUSTOM_LIST: &str = "custom";

/// Lowercases a host and drops the trailing dot.
pub fn normalize_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

fn suffix_set<'a>(domains: impl IntoIterator<Item = &'a str>) -> DomainSet {
    let mut compiler = Compiler::new(0, vec![CUSTOM_LIST.into()]);
    for domain in domains {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        compiler.add_rule(0, Rule { domain, scope: Scope::Suffix, allow: false, important: false });
    }
    compiler.build().unwrap_or_default()
}

struct Policy {
    name: String,
    blocking: bool,
    /// Lists this policy uses; `None` means all of them.
    lists: Option<Vec<String>>,
    /// Those of them that are enabled and have URL rules for the proxy. `None`
    /// if that is all of the enabled ones.
    url_lists: Option<Vec<String>>,
    block: DomainSet,
    allow: DomainSet,
}

struct Device {
    id: String,
    name: String,
    policy: usize,
    level: Option<Level>,
}

/// Who is asking, resolved once for each client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client {
    device: Option<usize>,
    policy: usize,
    pub level: Level,
}

/// Domain rules in effect. Rebuilt when lists change, shared by all policies.
#[derive(Default)]
pub struct DomainRules {
    compiled: Arc<DomainSet>,
    custom: DomainSet,
    /// Lists each policy uses, as a mask of `compiled`; indexed like the policies.
    masks: Vec<u64>,
}

impl DomainRules {
    pub fn compiled(&self) -> &Arc<DomainSet> {
        &self.compiled
    }
}

/// Outcome for one domain. Copyable so the hot path never allocates; turn it
/// into text with [`PolicyEngine::reason`] only when it is logged or shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No rule matched, or blocking is off.
    Default,
    Allowed(Source, Hit),
    Blocked(Source, Hit),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Policy(usize),
    Custom,
    Lists,
}

impl Verdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked(..))
    }

    fn from_hit(source: Source, hit: Hit) -> Self {
        if hit.allow { Self::Allowed(source, hit) } else { Self::Blocked(source, hit) }
    }
}

/// What the proxy does with a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Block,
    Passthrough,
    Inspect,
}

pub struct PolicyEngine {
    policies: Vec<Policy>,
    devices: Vec<Device>,
    by_ip: HashMap<IpAddr, usize>,
    by_mac: HashMap<[u8; 6], usize>,
    /// Longest prefix first.
    by_network: Vec<(Cidr, usize)>,
    default_level: Level,
    exclusions: DomainSet,
    custom_rules: Arc<[String]>,
}

impl fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolicyEngine({} policies, {} devices)", self.policies.len(), self.devices.len())
    }
}

impl PolicyEngine {
    /// Expects a configuration that passed validation; invalid parts are ignored.
    pub fn new(config: &Config) -> Self {
        // The proxy does not use lists of exceptions.
        let has_urls = |id: &&str| {
            config.filter.list.iter().any(|l| l.id == **id && l.enabled && l.kind == ListKind::Block)
        };
        let all_url_lists = config.filter.list.iter().map(|l| l.id.as_str()).filter(has_urls).count();
        let url_lists = |lists: &[String]| {
            let ids = config.filter.list.iter().map(|l| l.id.as_str()).filter(has_urls);
            let chosen: Vec<_> = ids.filter(|id| lists.iter().any(|l| l == id)).map(str::to_owned).collect();
            (!lists.is_empty() && chosen.len() < all_url_lists).then_some(chosen)
        };
        let mut policies: Vec<Policy> = config
            .policy
            .iter()
            .map(|p| Policy {
                name: p.name.clone(),
                blocking: p.blocking,
                lists: (!p.lists.is_empty()).then(|| p.lists.clone()),
                url_lists: url_lists(&p.lists),
                block: suffix_set(p.block.iter().map(String::as_str)),
                allow: suffix_set(p.allow.iter().map(String::as_str)),
            })
            .collect();
        // Index 0 is always the default policy, configured or not.
        match policies.iter().position(|p| p.name == DEFAULT_POLICY) {
            Some(at) => policies.swap(0, at),
            None => policies.insert(
                0,
                Policy {
                    name: DEFAULT_POLICY.into(),
                    blocking: true,
                    lists: None,
                    url_lists: None,
                    block: DomainSet::default(),
                    allow: DomainSet::default(),
                },
            ),
        }

        let mut engine = Self {
            devices: Vec::with_capacity(config.device.len()),
            by_ip: HashMap::new(),
            by_mac: HashMap::new(),
            by_network: Vec::new(),
            // Without the proxy there is nothing beyond DNS to act on.
            default_level: if config.proxy.enabled { config.proxy.default_level } else { Level::Dns },
            exclusions: suffix_set(
                config.proxy.exclude.iter().map(String::as_str).chain(
                    DEFAULT_EXCLUSIONS
                        .lines()
                        .filter(|l| config.proxy.default_exclusions && !l.is_empty() && !l.starts_with('#')),
                ),
            ),
            custom_rules: config.filter.rules.clone().into(),
            policies,
        };
        for (index, device) in config.device.iter().enumerate() {
            for text in &device.matches {
                if let Some(mac) = parse_mac(text) {
                    engine.by_mac.insert(mac, index);
                } else if let Ok(net) = text.parse::<Cidr>() {
                    if net == Cidr::host(net.address) {
                        engine.by_ip.insert(net.address, index);
                    } else {
                        engine.by_network.push((net, index));
                    }
                }
            }
            engine.devices.push(Device {
                id: device.id.clone(),
                name: if device.name.is_empty() { device.id.clone() } else { device.name.clone() },
                policy: engine.policies.iter().position(|p| p.name == device.policy).unwrap_or(0),
                level: device.level.map(|level| if config.proxy.enabled { level } else { Level::Dns }),
            });
        }
        engine.by_network.sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix));
        engine
    }

    /// Whether MAC addresses are worth looking up at all.
    pub fn needs_mac(&self) -> bool {
        !self.by_mac.is_empty()
    }

    /// Addresses are hints: an exact one wins, then the MAC, then a network.
    pub fn identify(&self, ip: IpAddr, mac: Option<[u8; 6]>) -> Client {
        let ip = canonical(ip);
        let device =
            self.by_ip.get(&ip).or_else(|| self.by_mac.get(&mac?)).copied().or_else(|| {
                self.by_network.iter().find(|(net, _)| net.contains(ip)).map(|(_, index)| *index)
            });
        let configured = device.map(|index| &self.devices[index]);
        Client {
            device,
            policy: configured.map_or(0, |d| d.policy),
            level: configured.and_then(|d| d.level).unwrap_or(self.default_level),
        }
    }

    pub fn device_id(&self, client: Client) -> Option<&str> {
        client.device.map(|index| self.devices[index].id.as_str())
    }

    pub fn device_name(&self, client: Client) -> Option<&str> {
        client.device.map(|index| self.devices[index].name.as_str())
    }

    pub fn policy_name(&self, client: Client) -> &str {
        &self.policies[client.policy].name
    }

    /// Lists whose URL rules apply to the client; `None` means all of them.
    pub fn url_lists(&self, client: Client) -> &Option<Vec<String>> {
        &self.policies[client.policy].url_lists
    }

    /// The different choices of lists among clients that the proxy inspects.
    /// All lists come first, then the choices in the order of the devices.
    pub fn inspected_url_lists(&self) -> Vec<&Option<Vec<String>>> {
        let devices = self.devices.iter().map(|d| (d.policy, d.level.unwrap_or(self.default_level)));
        let inspected =
            devices.chain([(0, self.default_level)]).filter(|(_, level)| *level == Level::Inspect);
        let policies = inspected.map(|(policy, _)| &self.policies[policy]).filter(|p| p.blocking);
        let mut choices: Vec<_> = Vec::new();
        for policy in policies {
            if !choices.contains(&&policy.url_lists) {
                choices.push(&policy.url_lists);
            }
        }
        choices.sort_by_key(|lists| lists.is_some());
        choices
    }

    /// Combines a compiled set with this configuration's custom rules.
    pub fn domain_rules(&self, compiled: Arc<DomainSet>) -> DomainRules {
        let mut custom = Compiler::new(0, vec![CUSTOM_LIST.into()]);
        for line in self.custom_rules.iter() {
            parse_line(line, |rule| {
                // A bare name typed by a person means the whole domain.
                let typed_name = line.trim() == rule.domain;
                custom
                    .add_rule(0, Rule { scope: if typed_name { Scope::Suffix } else { rule.scope }, ..rule });
            });
        }
        let masks = self
            .policies
            .iter()
            .map(|p| compiled.mask(|id| p.lists.as_ref().is_none_or(|lists| lists.iter().any(|l| l == id))))
            .collect();
        DomainRules { compiled, custom: custom.build().unwrap_or_default(), masks }
    }

    /// The most specific source decides: policy domains, then custom rules, then lists.
    /// `name` must be lowercase, without a trailing dot.
    pub fn decide(&self, rules: &DomainRules, client: Client, name: &[u8]) -> Verdict {
        let policy = &self.policies[client.policy];
        if !policy.blocking {
            return Verdict::Default;
        }
        let own = Source::Policy(client.policy);
        if let Some(hit) = policy.allow.lookup(name, 1) {
            return Verdict::Allowed(own, Hit { allow: true, ..hit });
        }
        if let Some(hit) = policy.block.lookup(name, 1) {
            return Verdict::Blocked(own, hit);
        }
        if let Some(hit) = rules.custom.lookup(name, 1) {
            return Verdict::from_hit(Source::Custom, hit);
        }
        let mask = rules.masks.get(client.policy).copied().unwrap_or(u64::MAX);
        match rules.compiled.lookup(name, mask) {
            Some(hit) => Verdict::from_hit(Source::Lists, hit),
            None => Verdict::Default,
        }
    }

    pub fn reason(&self, rules: &DomainRules, verdict: Verdict, name: &str) -> Option<Reason> {
        let (source, hit) = match verdict {
            Verdict::Default => return None,
            Verdict::Allowed(source, hit) | Verdict::Blocked(source, hit) => (source, hit),
        };
        let lists = match source {
            Source::Policy(index) => {
                vec![format!("policy:{}", self.policies.get(index).map_or("", |p| p.name.as_str()))]
            }
            Source::Custom => vec![CUSTOM_LIST.into()],
            Source::Lists => {
                let ids = rules.compiled.lists().iter().enumerate();
                ids.filter(|(bit, _)| hit.lists >> bit & 1 == 1).map(|(_, id)| id.clone()).collect()
            }
        };
        Some(Reason { lists, rule: hit.rule(name) })
    }

    /// Decides a proxied connection. `failed_before` means that this client
    /// refused our certificate for this host.
    pub fn connection(&self, client: Client, verdict: Verdict, host: &[u8], failed_before: bool) -> Action {
        if client.level == Level::Dns {
            return Action::Passthrough;
        }
        if verdict.is_blocked() {
            return Action::Block;
        }
        // A policy that blocks nothing has no use for reading traffic either.
        let is_filtered = self.policies[client.policy].blocking;
        let is_excluded = failed_before || self.exclusions.lookup(host, 1).is_some();
        if client.level == Level::Inspect && is_filtered && !is_excluded {
            return Action::Inspect;
        }
        Action::Passthrough
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tipiti_protocol::config::{DeviceConfig, PolicyConfig};

    fn device(id: &str, matches: &str, policy: &str, level: Option<Level>) -> DeviceConfig {
        DeviceConfig {
            id: id.into(),
            name: String::new(),
            matches: vec![matches.into()],
            policy: policy.into(),
            level,
        }
    }

    fn config() -> Config {
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.proxy.exclude = vec!["private.example".into()];
        config.filter.rules = vec!["@@||fine.ads.com^".into(), "typed.com".into()];
        config.policy = vec![
            PolicyConfig {
                name: "kids".into(),
                lists: vec!["social".into()],
                block: vec!["games.com".into()],
                ..Default::default()
            },
            PolicyConfig { name: "off".into(), blocking: false, ..Default::default() },
            PolicyConfig { name: "work".into(), allow: vec!["ads.com".into()], ..Default::default() },
        ];
        config.device = vec![
            device("tablet", "aa:bb:cc:dd:ee:ff", "kids", None),
            device("lab", "10.0.0.0/8", "off", None),
            device("laptop", "10.0.0.5", "work", Some(Level::Inspect)),
            device("tv", "10.0.0.6", "default", Some(Level::Dns)),
        ];
        config
    }

    fn rules(engine: &PolicyEngine) -> DomainRules {
        let mut compiler = Compiler::new(9, vec!["ads".into(), "social".into()]);
        compiler.add_list(0, false, &b"||ads.com^\n"[..]).unwrap();
        compiler.add_list(1, false, &b"||social.com^\n"[..]).unwrap();
        engine.domain_rules(Arc::new(compiler.build().unwrap()))
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn identification_prefers_exact_address_then_mac_then_network() {
        let engine = PolicyEngine::new(&config());
        let id = |address: &str, mac| engine.device_id(engine.identify(ip(address), mac));
        let tablet = parse_mac("aa:bb:cc:dd:ee:ff");
        assert_eq!(id("10.0.0.5", tablet), Some("laptop"));
        assert_eq!(id("::ffff:10.0.0.5", None), Some("laptop"));
        assert_eq!(id("10.0.0.9", tablet), Some("tablet"));
        assert_eq!(id("fd00::77", tablet), Some("tablet"));
        assert_eq!(id("10.0.0.9", None), Some("lab"));
        assert_eq!(id("192.168.0.2", None), None);
    }

    #[test]
    fn policies_choose_lists_and_override_them() {
        let engine = PolicyEngine::new(&config());
        let rules = rules(&engine);
        let decide = |address: &str, mac, name: &str| {
            let verdict = engine.decide(&rules, engine.identify(ip(address), mac), name.as_bytes());
            (
                verdict.is_blocked(),
                engine.reason(&rules, verdict, name).map(|r| format!("{} {}", r.lists.join(","), r.rule)),
            )
        };
        let tablet = parse_mac("aa:bb:cc:dd:ee:ff");
        let text = |t: &str| Some(t.to_owned());
        assert_eq!(decide("192.168.0.2", None, "x.ads.com"), (true, text("ads ||ads.com^")));
        assert_eq!(decide("192.168.0.2", None, "fine.ads.com"), (false, text("custom @@||fine.ads.com^")));
        assert_eq!(decide("192.168.0.2", None, "www.typed.com"), (true, text("custom ||typed.com^")));
        assert_eq!(decide("192.168.0.2", tablet, "ads.com"), (false, None));
        assert_eq!(decide("192.168.0.2", tablet, "social.com"), (true, text("social ||social.com^")));
        assert_eq!(decide("192.168.0.2", tablet, "a.games.com"), (true, text("policy:kids ||games.com^")));
        assert_eq!(decide("10.0.0.5", None, "ads.com"), (false, text("policy:work @@||ads.com^")));
        assert_eq!(decide("10.0.0.9", None, "ads.com"), (false, None));
    }

    #[test]
    fn inspected_devices_choose_the_lists_of_their_url_rules() {
        let mut config = config();
        let list = |id: &str| tipiti_protocol::config::ListConfig {
            id: id.into(),
            name: String::new(),
            url: String::new(),
            enabled: true,
            kind: ListKind::Block,
        };
        config.filter.list = vec![list("ads"), list("social"), list("off"), list("exceptions")];
        config.filter.list[2].enabled = false;
        config.filter.list[3].kind = ListKind::Allow;
        let choice = |ids: &[&str]| Some(ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>());
        let choices = |config: &Config| -> Vec<_> {
            PolicyEngine::new(config).inspected_url_lists().into_iter().cloned().collect()
        };
        assert_eq!(choices(&config), [None], "only the laptop is inspected, and it has all lists");

        config.device[0].level = Some(Level::Inspect);
        assert_eq!(choices(&config), [None, choice(&["social"])]);
        let engine = PolicyEngine::new(&config);
        let tablet = engine.identify(ip("fd00::77"), parse_mac("aa:bb:cc:dd:ee:ff"));
        assert_eq!(engine.url_lists(tablet), &choice(&["social"]));
        assert_eq!(engine.url_lists(engine.identify(ip("10.0.0.5"), None)), &None);

        // Lists without URL rules for the proxy make no difference.
        for (lists, expected) in [
            (["social", "ads"], vec![None]),
            (["social", "off"], vec![None, choice(&["social"])]),
            (["off", "exceptions"], vec![None, choice(&[])]),
        ] {
            config.policy[0].lists = lists.map(str::to_owned).to_vec();
            assert_eq!(choices(&config), expected, "choices with {lists:?}");
        }
        config.policy[0].blocking = false;
        assert_eq!(choices(&config), [None], "nothing is inspected without blocking");
        config.proxy.enabled = false;
        assert_eq!(choices(&config), [], "nothing is inspected without the proxy");
    }

    #[test]
    fn connection_actions_follow_level_exclusions_and_failures() {
        let engine = PolicyEngine::new(&config());
        let rules = rules(&engine);
        let action = |address: &str, host: &str, failed| {
            let client = engine.identify(ip(address), None);
            engine.connection(client, engine.decide(&rules, client, host.as_bytes()), host.as_bytes(), failed)
        };
        assert_eq!(action("10.0.0.5", "news.com", false), Action::Inspect);
        assert_eq!(action("10.0.0.5", "news.com", true), Action::Passthrough);
        assert_eq!(action("10.0.0.5", "a.private.example", false), Action::Passthrough);
        assert_eq!(action("10.0.0.5", "www.paypal.com", false), Action::Passthrough);
        assert_eq!(action("10.0.0.5", "social.com", false), Action::Block);
        assert_eq!(action("10.0.0.6", "social.com", false), Action::Passthrough);
        assert_eq!(action("192.168.0.2", "news.com", false), Action::Passthrough);
        assert_eq!(action("192.168.0.2", "ads.com", false), Action::Block);
    }

    #[test]
    fn levels_collapse_to_dns_while_the_proxy_is_off() {
        let mut config = config();
        config.proxy.enabled = false;
        let engine = PolicyEngine::new(&config);
        assert_eq!(engine.identify(ip("10.0.0.5"), None).level, Level::Dns);
        assert_eq!(engine.identify(ip("192.168.0.2"), None).level, Level::Dns);
    }
}
