//! Address selectors shared by listeners, access lists and device matching.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

/// Turns `::ffff:a.b.c.d` into `a.b.c.d`, so one rule covers both forms.
pub fn canonical(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Loopback, RFC 1918, link-local and IPv6 unique-local addresses.
pub fn is_private(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn host(address: IpAddr) -> Self {
        let address = canonical(address);
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        Self { address, prefix }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.address, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid =
            || format!("invalid network: {text:?} | expected: an IP address or CIDR such as 192.168.1.0/24");
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.trim().parse().map_err(|_| invalid())?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.trim().parse::<u8>().map_err(|_| invalid())?,
            None => max,
        };
        if prefix > max {
            return Err(invalid());
        }
        Ok(Self { address, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// Which clients a listener answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Network {
    /// Loopback, private, link-local and unique-local ranges.
    Private,
    /// Networks directly attached to this machine, including public IPv6.
    OnLink,
    Any,
    Cidr(Cidr),
}

impl Network {
    /// `on_link` are the networks attached to this machine; loopback counts as
    /// one of them.
    pub fn contains(&self, ip: IpAddr, on_link: impl IntoIterator<Item = Cidr>) -> bool {
        match self {
            Self::Private => is_private(ip),
            Self::OnLink => ip.is_loopback() || on_link.into_iter().any(|net| net.contains(ip)),
            Self::Any => true,
            Self::Cidr(net) => net.contains(ip),
        }
    }
}

impl FromStr for Network {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        Ok(match text {
            "private" => Self::Private,
            "onlink" => Self::OnLink,
            "any" => Self::Any,
            other => Self::Cidr(other.parse().map_err(|_| {
                format!("invalid network: {text:?} | expected: \"private\", \"onlink\", \"any\", an IP address or a CIDR")
            })?),
        })
    }
}

/// Where a listener binds.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BindTarget {
    /// `127.0.0.1` and `::1` only.
    Localhost,
    /// Every address present on loopback interfaces.
    Loopback,
    /// Every private address of non-loopback interfaces, followed as it changes.
    Lan,
    /// Wildcard sockets: `0.0.0.0` and `[::]`.
    All,
    /// Every address of the named interface, followed as it changes.
    Interface(String),
    Address(IpAddr),
}

impl BindTarget {
    /// Whether the resolved addresses can change while the server runs.
    pub fn is_dynamic(&self) -> bool {
        matches!(self, Self::Loopback | Self::Lan | Self::Interface(_))
    }
}

impl FromStr for BindTarget {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Ok(match text {
            "localhost" => Self::Localhost,
            "loopback" => Self::Loopback,
            "lan" => Self::Lan,
            "all" => Self::All,
            _ => match text.strip_prefix("if:") {
                Some(name) if !name.trim().is_empty() => Self::Interface(name.trim().to_owned()),
                _ => Self::Address(text.parse().map_err(|_| {
                    format!("invalid bind target: {text:?} | expected: \"localhost\", \"loopback\", \"lan\", \"all\", \"if:<name>\" or an IP address")
                })?),
            },
        })
    }
}

/// One address on one interface, as reported by the operating system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceAddress {
    pub interface: String,
    pub address: IpAddr,
    pub prefix: u8,
    pub index: u32,
    pub up: bool,
}

/// A socket address to listen on. `scope` is set for IPv6 link-local addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub scope: u32,
}

/// Resolves bind targets against the current interfaces. Pure, so the
/// behaviour on any machine can be tested here.
pub fn resolve_bind(targets: &[BindTarget], interfaces: &[InterfaceAddress]) -> Vec<Endpoint> {
    let fixed = |ip: IpAddr| Endpoint { ip, scope: 0 };
    let on_interface = |i: &InterfaceAddress| Endpoint {
        ip: i.address,
        scope: match i.address {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => i.index,
            _ => 0,
        },
    };
    let mut endpoints = Vec::new();
    for target in targets {
        match target {
            BindTarget::Localhost => endpoints
                .extend([fixed(IpAddr::V4(Ipv4Addr::LOCALHOST)), fixed(IpAddr::V6(Ipv6Addr::LOCALHOST))]),
            BindTarget::All => endpoints
                .extend([fixed(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), fixed(IpAddr::V6(Ipv6Addr::UNSPECIFIED))]),
            BindTarget::Address(ip) => {
                // A link-local literal needs the interface it lives on.
                let known = interfaces.iter().find(|i| i.address == *ip);
                endpoints.push(known.map_or_else(|| fixed(*ip), on_interface));
            }
            BindTarget::Loopback => endpoints
                .extend(interfaces.iter().filter(|i| i.up && i.address.is_loopback()).map(on_interface)),
            BindTarget::Lan => endpoints.extend(
                interfaces
                    .iter()
                    .filter(|i| i.up && !i.address.is_loopback() && is_private(i.address))
                    .map(on_interface),
            ),
            BindTarget::Interface(name) => {
                endpoints.extend(interfaces.iter().filter(|i| i.up && i.interface == *name).map(on_interface))
            }
        }
    }
    // A wildcard socket already covers every address of its family.
    let wildcard_v4 = endpoints.iter().any(|e| e.ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let wildcard_v6 = endpoints.iter().any(|e| e.ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    endpoints.retain(|e| e.ip.is_unspecified() || !(if e.ip.is_ipv4() { wildcard_v4 } else { wildcard_v6 }));
    endpoints.sort();
    endpoints.dedup();
    endpoints
}

/// A network interface name as Linux allows it, without characters that mean
/// something in a firewall script, which such names go into.
pub fn is_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
}

/// Parses `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.split([':', '-']);
    for byte in &mut mac {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

pub fn format_mac(mac: [u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(name: &str, address: &str, index: u32) -> InterfaceAddress {
        InterfaceAddress {
            interface: name.into(),
            address: address.parse().unwrap(),
            prefix: 24,
            index,
            up: true,
        }
    }

    #[test]
    fn network_rules() {
        let allows = |rule: &str, ip: &str, on_link: &[Cidr]| {
            rule.parse::<Network>().unwrap().contains(ip.parse().unwrap(), on_link.iter().copied())
        };
        let attached = ["2001:db8::/64".parse().unwrap()];
        assert!(allows("private", "192.168.1.1", &[]) && !allows("private", "2001:db8::1", &attached));
        assert!(allows("onlink", "127.0.0.1", &[]) && allows("onlink", "2001:db8::1", &attached));
        assert!(!allows("onlink", "192.168.1.1", &attached));
        assert!(allows("any", "203.0.113.1", &[]));
        assert!(allows("10.0.0.0/8", "10.1.2.3", &[]) && !allows("10.0.0.0/8", "11.0.0.1", &[]));
    }

    #[test]
    fn interface_names() {
        for name in ["br-lan", "eth0.2", "wg_0", "veth@if2", "a-name-15-chars"] {
            assert!(is_interface_name(name), "{name:?} | expected: accepted");
        }
        for name in ["", "a-name-of-16-chs", "a b", "a\"b", "a;b"] {
            assert!(!is_interface_name(name), "{name:?} | expected: refused");
        }
    }

    fn machine() -> Vec<InterfaceAddress> {
        vec![
            interface("lo", "127.0.0.1", 1),
            interface("lo", "::1", 1),
            interface("eth0", "192.168.1.10", 2),
            interface("eth0", "fe80::10", 2),
            interface("eth0", "2001:db8::10", 2),
            interface("wg0", "10.8.0.1", 3),
            interface("wan", "203.0.113.7", 4),
        ]
    }

    fn resolve(targets: &[&str]) -> Vec<String> {
        let targets: Vec<_> = targets.iter().map(|t| t.parse().unwrap()).collect();
        resolve_bind(&targets, &machine())
            .into_iter()
            .map(|e| if e.scope == 0 { e.ip.to_string() } else { format!("{}%{}", e.ip, e.scope) })
            .collect()
    }

    #[test]
    fn lan_excludes_public_and_loopback_addresses() {
        assert_eq!(resolve(&["lan"]), ["10.8.0.1", "192.168.1.10", "fe80::10%2"]);
    }

    #[test]
    fn targets_combine_without_duplicates() {
        assert_eq!(
            resolve(&["localhost", "loopback", "if:eth0", "192.168.1.10"]),
            ["127.0.0.1", "192.168.1.10", "::1", "2001:db8::10", "fe80::10%2"]
        );
    }

    #[test]
    fn wildcard_absorbs_specific_addresses_of_its_family_only() {
        assert_eq!(resolve(&["all", "lan"]), ["0.0.0.0", "::"]);
        assert_eq!(resolve(&["0.0.0.0", "if:eth0"]), ["0.0.0.0", "2001:db8::10", "fe80::10%2"]);
    }

    #[test]
    fn invalid_bind_target_names_value_and_shape() {
        let error = "eth0".parse::<BindTarget>().unwrap_err();
        assert!(error.contains("\"eth0\"") && error.contains("if:<name>"), "{error}");
        assert!("if:".parse::<BindTarget>().is_err());
    }

    #[test]
    fn cidr_matches_both_families_and_mapped_addresses() {
        let net: Cidr = "192.168.1.0/24".parse().unwrap();
        assert!(net.contains("192.168.1.200".parse().unwrap()));
        assert!(net.contains("::ffff:192.168.1.200".parse().unwrap()));
        assert!(!net.contains("192.168.2.1".parse().unwrap()));
        assert!(!net.contains("fd00::1".parse().unwrap()));
        assert!("::/0".parse::<Cidr>().unwrap().contains("2001:db8::1".parse().unwrap()));
        assert!("0.0.0.0/0".parse::<Cidr>().unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
    }

    #[test]
    fn mac_accepts_both_separators() {
        let mac = parse_mac("AA-bb-cc-dd-ee-0f").unwrap();
        assert_eq!(format_mac(mac), "aa:bb:cc:dd:ee:0f");
        for bad in ["aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "a:b:c:d:e:f", "zz:bb:cc:dd:ee:ff"] {
            assert!(parse_mac(bad).is_none(), "{bad}");
        }
    }
}
