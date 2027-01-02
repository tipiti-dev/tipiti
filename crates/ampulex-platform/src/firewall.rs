//! Redirection of forwarded connections to the proxy, with nftables.
//!
//! All rules live in one table and depend on a set whose entries expire after
//! a few seconds. Whoever owns the rules has to renew them, so if the proxy,
//! the core or this process dies or hangs, traffic flows directly again.

use ampulex_protocol::net::{Cidr, format_mac, is_interface_name, parse_mac};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Write as _,
    io::{self, Write as _},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    process::{Command, Stdio},
};

/// How long the redirection survives without [`Firewall::apply`]. `gateway.sh`
/// tests the real time; the tests here would only wait longer with it.
pub const EXPIRY_SECONDS: u32 = if cfg!(test) { 1 } else { 5 };
const TABLE: &str = "inet ampulex";
/// The set of interfaces in [`TABLE`] whose entries expire.
const ACTIVE: &str = "active";
/// Local networks are never redirected, and neither are those of
/// [`Plan::attached`]. The proxy would connect to them from the router itself,
/// past the rules that separate them.
const LOCAL_V4: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3";
/// `::ffff:0:0/96` holds the IPv4 addresses: an IPv6 packet that is sent to one
/// matches no rule for IPv4, not even the one for this machine's own.
const LOCAL_V6: &str = "::/127, ::ffff:0:0/96, fc00::/7, fe80::/10, ff00::/8";

/// [`LOCAL_V6`] and [`LOCAL_V4`] as NAT64 writes them, below `64:ff9b::/96`.
/// Public addresses there are the way of IPv6-only devices to IPv4 sites.
fn local_v6() -> String {
    let translated = LOCAL_V4.split(", ").filter_map(|network| {
        let network: Cidr = network.parse().ok()?;
        let IpAddr::V4(address) = network.address else { return None };
        let [a, b, c, d] = address.octets().map(u16::from);
        let address = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, a << 8 | b, c << 8 | d);
        Some(format!(", {address}/{}", 96 + network.prefix))
    });
    std::iter::once(LOCAL_V6.to_owned()).chain(translated).collect()
}

/// Which devices are redirected. Rules apply in order; the first match counts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub interfaces: Vec<String>,
    pub port: u16,
    /// The machine of the paired proxy, as in [`DeviceRule::matches`]. What it
    /// sends has been filtered, and it could not trust certificates from here.
    pub other_proxy: Option<String>,
    pub rules: Vec<DeviceRule>,
    pub others: bool,
    /// Networks of this machine's interfaces that have public addresses, such
    /// as those of an IPv6 guest network.
    pub attached: Vec<String>,
    /// Without it, DNS is left alone.
    pub names: Option<NamePlan>,
}

/// Queries to other DNS servers, which are answered here instead. DNS over TLS
/// and QUIC to them is rejected, as is what has no target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamePlan {
    /// The address for each interface, at most one of each family.
    pub targets: Vec<(String, SocketAddr)>,
    /// Devices that may ask others, as in [`DeviceRule::matches`].
    pub exempt: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRule {
    /// Address, network or MAC address.
    pub matches: String,
    pub redirect: bool,
}

fn condition(matches: &str) -> Result<String, String> {
    if let Some(mac) = parse_mac(matches) {
        return Ok(format!("ether saddr {}", format_mac(mac)));
    }
    let network: Cidr = matches.parse().map_err(|_| {
        format!("invalid device: {matches:?} | expected: an address, a network or a MAC address")
    })?;
    Ok(address_match("saddr", network))
}

/// The condition on the source or destination address, `saddr` or `daddr`.
fn address_match(end: &str, network: Cidr) -> String {
    let family = if network.address.is_ipv4() { "ip" } else { "ip6" };
    format!("{family} {end} {}/{}", network.address, network.prefix)
}

fn renewal(plan: &Plan) -> String {
    let names: Vec<_> = plan.interfaces.iter().map(|i| format!("\"{i}\"")).collect();
    let names = names.join(", ");
    // Adding an entry again does not extend it, so it is replaced. The script
    // is one transaction: there is no moment without the entry.
    format!(
        "add element {TABLE} {ACTIVE} {{ {names} }}\n\
         delete element {TABLE} {ACTIVE} {{ {names} }}\n\
         add element {TABLE} {ACTIVE} {{ {names} }}\n"
    )
}

/// Restarts the timeout. This happens every second, so it asks the kernel
/// itself and starts `nft` only when that fails.
fn renew(plan: &Plan) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if crate::netlink::renew_interfaces("ampulex", ACTIVE, &plan.interfaces).is_ok() {
        return Ok(());
    }
    nft(&renewal(plan))
}

/// The chains that answer queries to other servers: one behind the rule for the
/// port, and one for what is forwarded nevertheless.
fn name_chains(plan: &Plan, names: &NamePlan, attached: &str) -> Result<[String; 2], String> {
    let mut exempt = String::new();
    for device in names.exempt.iter().chain(&plan.other_proxy) {
        let _ = writeln!(exempt, "    {} return", condition(device)?);
    }
    let mut targets = String::new();
    for (interface, address) in &names.targets {
        if !plan.interfaces.contains(interface) {
            return Err(format!(
                "invalid interface for DNS: {interface:?} | expected: {:?}",
                plan.interfaces
            ));
        }
        let (family, to) = if address.is_ipv4() { ("ipv4", "ip") } else { ("ipv6", "ip6") };
        // With the protocol in the rule, `nft` accepts a port in the target.
        for protocol in ["udp", "tcp"] {
            let _ = writeln!(
                targets,
                "    iifname \"{interface}\" meta nfproto {family} meta l4proto {protocol} dnat {to} to {address}"
            );
        }
    }
    let local_v6 = local_v6();
    let answered = format!("  chain names {{\n{exempt}{targets}  }}\n");
    let forwarded = format!(
        "  chain other_names {{
    type filter hook forward priority filter; policy accept;
    iifname != @active return
    meta l4proto != {{ tcp, udp }} return
    th dport != {{ 53, 853 }} return
    ip daddr {{ {LOCAL_V4} }} return
    ip6 daddr {{ {local_v6} }} return
{attached}{exempt}    goto rejected
  }}
"
    );
    Ok([answered, forwarded])
}

/// The complete rules for a plan.
pub fn script(plan: &Plan) -> Result<String, String> {
    if plan.interfaces.is_empty() {
        return Err("invalid interfaces: [] | expected: at least one".into());
    }
    if let Some(bad) = plan.interfaces.iter().find(|i| !is_interface_name(i)) {
        return Err(format!("invalid interface: {bad:?} | expected: a name such as br-lan"));
    }
    // One rule for each: a set of them would have to be free of overlaps.
    let mut attached = String::new();
    for text in &plan.attached {
        let network = text.parse().map_err(|_| {
            format!("invalid attached network: {text:?} | expected: a network such as 2001:db8::/64")
        })?;
        let _ = writeln!(attached, "    {} return", address_match("daddr", network));
    }
    let mut devices = String::new();
    if let Some(other) = &plan.other_proxy {
        let _ = writeln!(devices, "    {} return", condition(other)?);
    }
    for rule in &plan.rules {
        let action = if rule.redirect { "goto redirected" } else { "return" };
        let _ = writeln!(devices, "    {} {action}", condition(&rule.matches)?);
    }
    let others = if plan.others { "goto redirected" } else { "return" };
    let (port, local_v6) = (plan.port, local_v6());
    let (mut to_names, mut names, mut other_names) = Default::default();
    if let Some(plan_of_names) = &plan.names {
        to_names = "    meta l4proto { tcp, udp } th dport 53 goto names\n";
        [names, other_names] = name_chains(plan, plan_of_names, &attached)?;
    }
    let mut script = format!(
        "add table {TABLE}\ndelete table {TABLE}\n\
table {TABLE} {{
  set {ACTIVE} {{ type ifname; flags timeout; timeout {EXPIRY_SECONDS}s; }}
  chain redirected {{ meta l4proto tcp redirect to :{port}; }}
{names}  chain connections {{
    type nat hook prerouting priority dstnat; policy accept;
    iifname != @active return
    fib daddr type local return
    ip daddr {{ {LOCAL_V4} }} return
    ip6 daddr {{ {local_v6} }} return
{attached}{to_names}    tcp dport != {{ 80, 443 }} return
    meta l4proto != tcp return
{devices}    {others}
  }}
  chain rejected {{ reject; }}
{other_names}  chain quic {{
    type filter hook forward priority filter; policy accept;
    iifname != @active return
    ip daddr {{ {LOCAL_V4} }} return
    ip6 daddr {{ {local_v6} }} return
    meta l4proto != udp return
    udp dport != 443 return
{attached}"
    );
    // Without QUIC, browsers use TCP, which the proxy understands.
    script += &format!("{devices}    {others}\n").replace("goto redirected", "goto rejected");
    script += "  }\n}\n";
    script += &renewal(plan);
    Ok(script)
}

/// Whether only processes of `uid` listen on a TCP port, and at least one
/// does. The files list listening sockets first.
fn is_served_by(tables: &[String], port: u16, uid: u32) -> bool {
    let suffix = format!(":{port:04X}");
    let owners = tables.iter().flat_map(|table| {
        table.lines().skip(1).map(|line| line.split_ascii_whitespace().collect::<Vec<_>>()).filter_map(|f| {
            let is_listening = f.get(3) == Some(&"0A") && f.get(1)?.ends_with(&suffix);
            is_listening.then(|| f.get(7)?.parse::<u32>().ok())
        })
    });
    let owners: Vec<_> = owners.collect();
    !owners.is_empty() && owners.iter().all(|owner| *owner == Some(uid))
}

/// Like [`is_served_by`], for the sockets of this system.
fn is_served_according_to_files(port: u16, uid: u32) -> bool {
    let read = |path: &str| {
        let mut listening = String::new();
        let file = std::fs::File::open(path).map(std::io::BufReader::new);
        for line in file.into_iter().flat_map(std::io::BufRead::lines).map_while(Result::ok) {
            // Established connections, possibly thousands, come after these.
            if !listening.is_empty() && !line.contains(" 0A ") {
                break;
            }
            listening += &line;
            listening.push('\n');
        }
        listening
    };
    is_served_by(&[read("/proc/net/tcp"), read("/proc/net/tcp6")], port, uid)
}

fn nft(script: &str) -> io::Result<()> {
    run_with(Command::new("nft").args(["-f", "-"]), script)
}

/// Runs a program that reads `script`.
fn run_with(program: &mut Command, script: &str) -> io::Result<()> {
    let mut child = program.stdin(Stdio::piped()).stderr(Stdio::piped()).stdout(Stdio::null()).spawn()?;
    // A program that ends early breaks the pipe. It says why, and without
    // waiting for it, it would stay behind as a zombie.
    let written = child.stdin.take().map_or(Ok(()), |mut stdin| stdin.write_all(script.as_bytes()));
    let output = child.wait_with_output()?;
    if output.status.success() {
        return written;
    }
    let error = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(error.lines().next().unwrap_or("nft failed").to_owned()))
}

/// Owns the table. Dropping it removes the rules.
#[derive(Default)]
pub struct Firewall {
    active: Option<Plan>,
    /// The kernel does not tell the owners of ports, as on OpenWrt without
    /// `kmod-inet-diag`. Each question would make it look for the module.
    #[cfg(target_os = "linux")]
    has_no_socket_diagnosis: bool,
}

impl Firewall {
    /// Whether this process can change the firewall. Also removes rules that
    /// an earlier process left behind.
    pub fn open() -> Option<Self> {
        let is_supported = cfg!(target_os = "linux") && crate::privileges::is_root();
        (is_supported && Self::remove().is_ok()).then(Self::default)
    }

    fn remove() -> io::Result<()> {
        nft(&format!("add table {TABLE}\ndelete table {TABLE}\n"))
    }

    /// Checks that a redirection would really end at a process of `uid`.
    pub fn check_owner(&mut self, port: u16, uid: u32) -> Result<(), String> {
        if self.is_served(port, uid) {
            return Ok(());
        }
        Err(format!("port {port} does not belong to the proxy, so nothing is redirected to it"))
    }

    fn is_served(&mut self, port: u16, uid: u32) -> bool {
        #[cfg(target_os = "linux")]
        if !self.has_no_socket_diagnosis {
            match crate::netlink::listener_owners(port) {
                Ok(owners) => return !owners.is_empty() && owners.iter().all(|owner| *owner == uid),
                Err(_) => self.has_no_socket_diagnosis = true,
            }
        }
        is_served_according_to_files(port, uid)
    }

    /// Installs the plan, or renews it when it did not change.
    pub fn apply(&mut self, plan: Plan) -> Result<(), String> {
        let is_renewal = self.active.as_ref() == Some(&plan);
        // After a failure, the next call starts from the beginning.
        self.active = None;
        // A renewal also fails when someone else flushed the rules.
        if !is_renewal || renew(&plan).is_err() {
            nft(&script(&plan)?).map_err(|e| format!("cannot change the firewall: {e}"))?;
        }
        self.active = Some(plan);
        Ok(())
    }

    pub fn clear(&mut self) {
        if self.active.take().is_some()
            && let Err(error) = Self::remove()
        {
            eprintln!("ampulexd: cannot remove the firewall rules, which expire by themselves: {error}");
        }
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Plan {
        let rule = |matches: &str, redirect| DeviceRule { matches: matches.into(), redirect };
        Plan {
            interfaces: vec!["br-lan".into()],
            port: 8082,
            other_proxy: Some("aa:bb:cc:00:11:33".into()),
            rules: vec![rule("192.168.1.5", true), rule("AA:BB:CC:00:11:22", false), rule("fd00::/64", true)],
            others: false,
            attached: vec!["203.0.113.0/24".into(), "2001:db8:0:1::/64".into()],
            names: None,
        }
    }

    #[test]
    fn rules_follow_the_plan() {
        let script = script(&plan()).unwrap();
        // A port rule alone lets packets of other protocols fall through.
        let quic = script.split("chain quic").nth(1).unwrap();
        assert!(quic.find("meta l4proto != udp return") < quic.find("udp dport"), "{quic}");
        for expected in [
            "ip saddr 192.168.1.5/32 goto redirected",
            "ether saddr aa:bb:cc:00:11:22 return",
            "ip6 saddr fd00::/64 goto rejected",
            "redirect to :8082",
            "active { \"br-lan\" }",
        ] {
            assert!(script.contains(expected), "expected: {expected} | received:\n{script}");
        }
    }

    #[test]
    fn the_other_proxy_is_left_alone_before_any_device() {
        let all = vec![DeviceRule { matches: "0.0.0.0/0".into(), redirect: true }];
        let script = script(&Plan { rules: all, ..plan() }).unwrap();
        for (chain, action) in [("chain connections", "redirected"), ("chain quic", "rejected")] {
            let rules = script.split(chain).nth(1).unwrap();
            let expected =
                format!("ether saddr aa:bb:cc:00:11:33 return\n    ip saddr 0.0.0.0/0 goto {action}\n");
            assert!(rules.contains(&expected), "{chain} | expected: {expected} | received:\n{rules}");
        }
    }

    fn names() -> NamePlan {
        let target = |address: &str| ("br-lan".to_owned(), address.parse().unwrap());
        NamePlan {
            targets: vec![target("192.168.1.1:53"), target("[fd00::1]:53")],
            exempt: vec!["192.168.1.9".into()],
        }
    }

    #[test]
    fn queries_to_other_servers_are_answered_here_only_when_asked_for() {
        let without = script(&plan()).unwrap();
        assert!(!without.contains("dport 53") && !without.contains("names"), "{without}");

        let with = script(&Plan { names: Some(names()), ..plan() }).unwrap();
        let chain = |name: &str| with.split(name).nth(1).unwrap().split("  }\n").next().unwrap();
        let answered = chain("chain names {");
        for expected in [
            "iifname \"br-lan\" meta nfproto ipv4 meta l4proto udp dnat ip to 192.168.1.1:53",
            "iifname \"br-lan\" meta nfproto ipv6 meta l4proto tcp dnat ip6 to [fd00::1]:53",
        ] {
            assert!(answered.contains(expected), "expected: {expected} | received:\n{answered}");
        }
        for (name, decides) in [("chain names {", "dnat"), ("chain other_names {", "goto rejected")] {
            let rules = chain(name);
            for exempt in ["ip saddr 192.168.1.9/32 return", "ether saddr aa:bb:cc:00:11:33 return"] {
                assert!(rules.find(exempt) < rules.find(decides), "{name} {exempt} | received:\n{rules}");
                assert!(rules.contains(exempt), "{name} | expected: {exempt} | received:\n{rules}");
            }
        }
        // A device of level `dns` leaves the chain for its connections before that.
        let connections = chain("chain connections {");
        assert!(connections.find("goto names") < connections.find("ip saddr"), "{connections}");
    }

    #[test]
    fn a_target_for_queries_needs_an_interface_of_the_plan() {
        let targets = vec![("eth0\" accept".to_owned(), "192.168.1.1:53".parse().unwrap())];
        let error = script(&Plan { names: Some(NamePlan { targets, ..names() }), ..plan() }).unwrap_err();
        assert!(error.starts_with("invalid interface for DNS"), "{error}");
        let exempt = vec!["1.2.3.4; flush ruleset".to_owned()];
        let error = script(&Plan { names: Some(NamePlan { exempt, ..names() }), ..plan() }).unwrap_err();
        assert!(error.starts_with("invalid device"), "{error}");
    }

    /// TCP to local networks is left alone, so their QUIC is too.
    #[test]
    fn local_networks_are_left_alone_for_tcp_and_quic() {
        let script = script(&plan()).unwrap();
        for chain in ["chain connections", "chain quic"] {
            let rules = script.split(chain).nth(1).unwrap().split("  }\n").next().unwrap();
            let first_device = rules.find("saddr").unwrap();
            for exception in [
                format!("ip daddr {{ {LOCAL_V4} }} return"),
                format!("ip6 daddr {{ {} }} return", local_v6()),
                "ip daddr 203.0.113.0/24 return".into(),
                "ip6 daddr 2001:db8:0:1::/64 return".into(),
            ] {
                let is_first = rules.find(&exception).is_some_and(|at| at < first_device);
                assert!(is_first, "{chain} | expected before the devices: {exception} | received:\n{rules}");
            }
        }
        for mapped in script.match_indices("ip6 daddr {").map(|(at, _)| &script[at..]) {
            let set = mapped.split('}').next().unwrap();
            assert!(set.contains("::ffff:0:0/96"), "{set} | expected: the IPv4 addresses as IPv6 has them");
            // The local ones only: the others are how IPv6-only devices reach sites.
            let translated: Vec<_> = set.split(", ").filter(|n| n.starts_with("64:ff9b::")).collect();
            assert_eq!(translated.len(), LOCAL_V4.split(", ").count(), "{set}");
            for expected in ["64:ff9b::a00:0/104", "64:ff9b::6440:0/106", "64:ff9b::c0a8:0/112"] {
                assert!(translated.contains(&expected), "{translated:?} | expected: {expected}");
            }
        }
        // Every forwarded packet passes this chain, so few reach these rules.
        let quic = script.split("chain quic").nth(1).unwrap();
        let attached = quic.find("ip daddr 203.0.113.0/24 return");
        assert!(quic.find("udp dport != 443 return") < attached, "attached before the port: {quic}");
    }

    #[test]
    fn port_owner_is_read_from_the_socket_table() {
        let head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        let row = |port: u16, state: &str, uid: u32| {
            format!(
                "   0: 00000000:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 {uid:5}        0 1 1\n"
            )
        };
        let table = [head, &row(8443, "0A", 954), &row(53, "0A", 953), &row(8443, "01", 1000)].concat();
        let served = |tables: &[String], port| is_served_by(tables, port, 954);
        assert!(served(std::slice::from_ref(&table), 8443));
        assert!(!served(std::slice::from_ref(&table), 53), "another user's port");
        assert!(!served(std::slice::from_ref(&table), 80), "nobody listens");
        assert!(!served(&[table, head.to_owned() + &row(8443, "0A", 953)], 8443), "a second listener");
    }

    #[test]
    fn syntax_cannot_be_injected() {
        for bad in ["", "a b", "x\"; flush ruleset; \"", "a-name-that-is-too-long"] {
            let error = script(&Plan { interfaces: vec![bad.into()], ..plan() }).unwrap_err();
            assert!(error.starts_with("invalid interface"), "{error}");
        }
        let rules = vec![DeviceRule { matches: "1.2.3.4; flush ruleset".into(), redirect: true }];
        assert!(script(&Plan { rules, ..plan() }).unwrap_err().starts_with("invalid device"));
        let attached = vec!["2001:db8::/64 accept; flush ruleset".into()];
        let error = script(&Plan { attached, ..plan() }).unwrap_err();
        assert!(error.starts_with("invalid attached network"), "{error}");
    }

    #[test]
    fn addresses_are_matched_at_either_end() {
        for (end, network, expected) in [
            ("saddr", "192.0.2.7", "ip saddr 192.0.2.7/32"),
            ("daddr", "2001:db8::/64", "ip6 daddr 2001:db8::/64"),
        ] {
            assert_eq!(address_match(end, network.parse().unwrap()), expected, "{network}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn both_ways_to_find_the_owner_of_a_port_agree() {
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        for has_no_socket_diagnosis in [false, true] {
            let mut firewall = Firewall::default();
            firewall.has_no_socket_diagnosis = has_no_socket_diagnosis;
            let mut is_owner = |port, uid| firewall.check_owner(port, uid).is_ok();
            for address in ["127.0.0.1:0", "[::]:0"] {
                let listener = std::net::TcpListener::bind(address).unwrap();
                let port = listener.local_addr().unwrap().port();
                let found = (is_owner(port, me), is_owner(port, me + 1));
                assert_eq!(found, (true, false), "{address}, from files: {has_no_socket_diagnosis}");
                drop(listener);
                let is_closed = crate::netlink::tests::within_seconds(|| !is_owner(port, me));
                assert!(is_closed, "nobody listens, from files: {has_no_socket_diagnosis}");
            }
            assert_eq!(firewall.has_no_socket_diagnosis, has_no_socket_diagnosis);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_that_ends_early_tells_its_reason_and_is_gone() {
        // More than a pipe holds, so writing it fails.
        let script = "x".repeat(1 << 20);
        let mut program = Command::new("sh");
        program.args(["-c", "exec <&-; echo \"Error: $$\" >&2; exit 1"]);
        let error = run_with(&mut program, &script).unwrap_err().to_string();
        let pid = error.strip_prefix("Error: ");
        let pid = pid.unwrap_or_else(|| panic!("{error} | expected: what the program wrote"));
        let left = std::path::Path::new("/proc").join(pid);
        assert!(!left.exists(), "{} | expected: nothing is left of the program", left.display());
    }

    /// The set of active interfaces, as `nft` shows it.
    #[cfg(target_os = "linux")]
    fn list() -> String {
        let output = Command::new("nft").args(["list", "set", "inet", "ampulex", ACTIVE]).output().unwrap();
        String::from_utf8(output.stdout).unwrap()
    }

    /// The firewall is one for the whole system, so its tests take turns.
    #[cfg(target_os = "linux")]
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Waits for these tenths of the time after which rules expire.
    #[cfg(target_os = "linux")]
    fn wait_tenths(count: u32) {
        std::thread::sleep(std::time::Duration::from_secs(EXPIRY_SECONDS.into()) * count / 10);
    }

    /// Needs root and nftables, as in the development container.
    #[cfg(target_os = "linux")]
    #[test]
    fn renewal_without_nft_restarts_the_timeout() {
        let _turn = crate::lock(&TURN);
        let Some(mut firewall) = Firewall::open() else { return };
        let plan = Plan { interfaces: vec!["br-lan".into(), "a-name-15-chars".into()], ..plan() };
        let renew = || crate::netlink::renew_interfaces("ampulex", ACTIVE, &plan.interfaces);
        assert_eq!(renew().unwrap_err().kind(), io::ErrorKind::NotFound, "there is no table yet");
        firewall.apply(plan.clone()).unwrap();
        for _ in 0..4 {
            wait_tenths(4);
            renew().unwrap();
        }
        assert!(plan.interfaces.iter().all(|name| list().contains(name)), "renewed: {}", list());
        wait_tenths(12);
        assert!(!list().contains("br-lan"), "expired: {}", list());
        // Also when the entries are gone, but not the set.
        renew().unwrap();
        assert!(plan.interfaces.iter().all(|name| list().contains(name)), "again: {}", list());
    }

    /// Needs root and nftables, as in the development container.
    #[cfg(target_os = "linux")]
    #[test]
    fn nft_can_renew_the_same_entries() {
        let _turn = crate::lock(&TURN);
        let Some(mut firewall) = Firewall::open() else { return };
        firewall.apply(plan()).unwrap();
        for _ in 0..3 {
            wait_tenths(4);
            // What `renew` does when the kernel refuses the message.
            nft(&renewal(&plan())).unwrap();
        }
        assert!(list().contains("br-lan"), "renewed: {}", list());
    }

    /// Needs root and nftables, as in the development container.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_renewal_brings_flushed_rules_back() {
        let _turn = crate::lock(&TURN);
        let Some(mut firewall) = Firewall::open() else { return };
        firewall.apply(plan()).unwrap();
        Firewall::remove().unwrap();
        assert_eq!(list(), "", "someone flushed the rules");
        firewall.apply(plan()).unwrap();
        assert!(list().contains("br-lan"), "the renewal installs them: {}", list());
    }

    /// Needs root and nftables, as in the development container.
    #[cfg(target_os = "linux")]
    #[test]
    fn rules_expire_without_renewal() {
        let _turn = crate::lock(&TURN);
        let Some(mut firewall) = Firewall::open() else { return };
        firewall.apply(plan()).unwrap();
        for _ in 0..3 {
            wait_tenths(5);
            assert!(list().contains("br-lan"), "renewed rules stay");
            firewall.apply(plan()).unwrap();
        }
        wait_tenths(12);
        assert!(!list().contains("br-lan"), "expired: {}", list());
        drop(firewall);
        assert!(list().is_empty(), "nothing is left after the owner is gone");
    }
}
