//! Redirection of forwarded connections to the proxy, with nftables.
//!
//! All rules live in one table and depend on a set whose entries expire after
//! a few seconds. Whoever owns the rules has to renew them, so if the proxy,
//! the core or this process dies or hangs, traffic flows directly again.

use serde::{Deserialize, Serialize};
use std::{
    fmt::Write as _,
    io::{self, Write as _},
    process::{Command, Stdio},
};
use tipiti_protocol::net::{Cidr, parse_mac};

/// How long the redirection survives without [`Firewall::apply`].
pub const EXPIRY_SECONDS: u32 = 5;
const TABLE: &str = "inet tipiti";
/// The set of interfaces in [`TABLE`] whose entries expire.
const ACTIVE: &str = "active";
/// Local networks are never redirected. The proxy would connect to them from
/// the router itself, past the rules that separate them.
const LOCAL_V4: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3";
const LOCAL_V6: &str = "::/127, fc00::/7, fe80::/10, ff00::/8";

/// Which devices are redirected. Rules apply in order; the first match counts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub interfaces: Vec<String>,
    pub port: u16,
    pub rules: Vec<DeviceRule>,
    pub others: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRule {
    /// Address, network or MAC address.
    pub matches: String,
    pub redirect: bool,
}

/// Interface names go into the script, so they may not contain syntax.
pub fn is_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
}

fn condition(matches: &str) -> Result<String, String> {
    if let Some(mac) = parse_mac(matches) {
        let mac: Vec<_> = mac.iter().map(|b| format!("{b:02x}")).collect();
        return Ok(format!("ether saddr {}", mac.join(":")));
    }
    let network: Cidr = matches.parse().map_err(|_| {
        format!("invalid device: {matches:?} | expected: an address, a network or a MAC address")
    })?;
    let family = if network.address.is_ipv4() { "ip" } else { "ip6" };
    Ok(format!("{family} saddr {}/{}", network.address, network.prefix))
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
    if crate::netlink::renew_interfaces("tipiti", ACTIVE, &plan.interfaces).is_ok() {
        return Ok(());
    }
    nft(&renewal(plan))
}

/// The complete rules for a plan.
pub fn script(plan: &Plan) -> Result<String, String> {
    if plan.interfaces.is_empty() {
        return Err("invalid interfaces: [] | expected: at least one".into());
    }
    if let Some(bad) = plan.interfaces.iter().find(|i| !is_interface_name(i)) {
        return Err(format!("invalid interface: {bad:?} | expected: a name such as br-lan"));
    }
    let mut devices = String::new();
    for rule in &plan.rules {
        let action = if rule.redirect { "goto redirected" } else { "return" };
        let _ = writeln!(devices, "    {} {action}", condition(&rule.matches)?);
    }
    let others = if plan.others { "goto redirected" } else { "return" };
    let port = plan.port;
    let mut script = format!(
        "add table {TABLE}\ndelete table {TABLE}\n\
table {TABLE} {{
  set {ACTIVE} {{ type ifname; flags timeout; timeout {EXPIRY_SECONDS}s; }}
  chain redirected {{ meta l4proto tcp redirect to :{port}; }}
  chain connections {{
    type nat hook prerouting priority dstnat; policy accept;
    iifname != @active return
    fib daddr type local return
    ip daddr {{ {LOCAL_V4} }} return
    ip6 daddr {{ {LOCAL_V6} }} return
    tcp dport != {{ 80, 443 }} return
    meta l4proto != tcp return
{devices}    {others}
  }}
  chain rejected {{ reject; }}
  chain quic {{
    type filter hook forward priority filter; policy accept;
    iifname != @active return
    meta l4proto != udp return
    udp dport != 443 return
"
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
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        return Ok(());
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
            eprintln!("tipitid: cannot remove the firewall rules, which expire by themselves: {error}");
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
            rules: vec![rule("192.168.1.5", true), rule("AA:BB:CC:00:11:22", false), rule("fd00::/64", true)],
            others: false,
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

    /// The set of active interfaces, as `nft` shows it.
    #[cfg(target_os = "linux")]
    fn list() -> String {
        let output = Command::new("nft").args(["list", "set", "inet", "tipiti", ACTIVE]).output().unwrap();
        String::from_utf8(output.stdout).unwrap()
    }

    /// The firewall is one for the whole system, so its tests take turns.
    #[cfg(target_os = "linux")]
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Needs root and nftables, as in the development container.
    #[cfg(target_os = "linux")]
    #[test]
    fn renewal_without_nft_restarts_the_timeout() {
        let _turn = TURN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(mut firewall) = Firewall::open() else { return };
        let plan = Plan { interfaces: vec!["br-lan".into(), "a-name-15-chars".into()], ..plan() };
        let renew = || crate::netlink::renew_interfaces("tipiti", ACTIVE, &plan.interfaces);
        assert_eq!(renew().unwrap_err().kind(), io::ErrorKind::NotFound, "there is no table yet");
        firewall.apply(plan.clone()).unwrap();
        for _ in 0..4 {
            std::thread::sleep(std::time::Duration::from_secs(2));
            renew().unwrap();
        }
        assert!(plan.interfaces.iter().all(|name| list().contains(name)), "after 8 s: {}", list());
        std::thread::sleep(std::time::Duration::from_secs(u64::from(EXPIRY_SECONDS) + 1));
        assert!(!list().contains("br-lan"), "expired: {}", list());
        // Also when the entries are gone, but not the set.
        renew().unwrap();
        assert!(plan.interfaces.iter().all(|name| list().contains(name)), "again: {}", list());
    }

    /// Needs root and nftables, as in the development container.
    #[cfg(target_os = "linux")]
    #[test]
    fn nft_can_renew_the_same_entries() {
        let _turn = TURN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(mut firewall) = Firewall::open() else { return };
        firewall.apply(plan()).unwrap();
        for _ in 0..3 {
            std::thread::sleep(std::time::Duration::from_secs(2));
            // What `renew` does when the kernel refuses the message.
            nft(&renewal(&plan())).unwrap();
        }
        assert!(list().contains("br-lan"), "after 6 s: {}", list());
    }

    /// Needs root and nftables, as in the development container.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_renewal_brings_flushed_rules_back() {
        let _turn = TURN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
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
        let _turn = TURN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(mut firewall) = Firewall::open() else { return };
        firewall.apply(plan()).unwrap();
        for _ in 0..3 {
            std::thread::sleep(std::time::Duration::from_secs(3));
            assert!(list().contains("br-lan"), "renewed rules stay");
            firewall.apply(plan()).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_secs(u64::from(EXPIRY_SECONDS) + 1));
        assert!(!list().contains("br-lan"), "expired: {}", list());
        drop(firewall);
        assert!(list().is_empty(), "nothing is left after the owner is gone");
    }
}
