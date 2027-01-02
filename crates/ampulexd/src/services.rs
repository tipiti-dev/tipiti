//! Listeners of the core process and the addresses they follow.

use crate::app::App;
use ampulex_api::{Panel, serve};
#[cfg(feature = "https")]
use ampulex_dns::encrypted::serve_https;
use ampulex_dns::{
    Resolver,
    encrypted::{Certificate, serve_tls},
    server::{TcpSlots, serve_tcp, serve_udp},
};
use ampulex_platform::{
    interfaces,
    listen::{BindFailure, Listeners, release_claimed},
};
use ampulex_protocol::{
    api::ListenerStatus,
    config::{Config, ConfigIssue},
    net::{BindTarget, Cidr, InterfaceAddress, is_private, resolve_bind},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

#[derive(Default)]
pub struct Services {
    udp: Listeners,
    tcp: Listeners,
    tls: Listeners,
    https: Listeners,
    panel: Listeners,
}

/// Where a service should listen.
#[derive(Default)]
struct Target {
    /// Its `bind` setting. Empty while the service is off.
    bind: String,
    /// What that means with the current interfaces, which can be nothing.
    addresses: Vec<SocketAddr>,
}

/// Addresses each service should use with the current interfaces.
pub struct Plan {
    dns: Target,
    tls: Target,
    https: Target,
    panel: Target,
}

/// A service that listens nowhere although it is on.
pub struct Unbound {
    pub service: &'static str,
    pub issue: ConfigIssue,
    /// No interface has an address for it now, but one may get it later.
    pub is_waiting: bool,
}

pub fn targets(list: &[String]) -> Vec<BindTarget> {
    list.iter().filter_map(|t| t.parse().ok()).collect()
}

/// Socket addresses for a `bind` setting.
pub fn resolve(bind: &[String], port: u16, addresses: &[InterfaceAddress]) -> Vec<SocketAddr> {
    let found = resolve_bind(&targets(bind), addresses);
    found.into_iter().map(|e| interfaces::socket_address(e, port)).collect()
}

pub fn plan(config: &Config, addresses: &[InterfaceAddress]) -> Plan {
    let panel = &config.panel;
    let encrypted = &config.dns.encrypted;
    let target = |is_on: bool, bind: &[String], port| {
        if !is_on {
            return Target::default();
        }
        Target { bind: bind.join(", "), addresses: resolve(bind, port, addresses) }
    };
    // Ones that this machine holds now, whatever `bind` says.
    let is_here = |shared: &&String| {
        shared.parse().is_ok_and(|ip: IpAddr| addresses.iter().any(|own| own.up && own.address == ip))
    };
    let shared: Vec<_> = config.pair.addresses.iter().filter(is_here).cloned().collect();
    let dns = |is_on, port| {
        let mut target = target(is_on, &config.dns.bind, port);
        if is_on && !shared.is_empty() {
            target.addresses = resolve(&[&config.dns.bind[..], &shared].concat(), port, addresses);
        }
        target
    };
    Plan {
        dns: dns(true, config.dns.port),
        tls: dns(encrypted.tls, encrypted.tls_port),
        https: dns(encrypted.https && cfg!(feature = "https"), encrypted.https_port),
        panel: target(panel.enabled, &panel.bind, panel.port),
    }
}

/// Whether listeners or access rules depend on interface addresses.
pub fn follows_interfaces(config: &Config) -> bool {
    // The proxy must always know the addresses of this machine, which it
    // refuses to connect to.
    config.proxy.enabled
        || !config.pair.addresses.is_empty()
        || [&config.dns.bind, &config.panel.bind]
            .iter()
            .any(|bind| targets(bind).iter().any(BindTarget::is_dynamic))
        || config.dns.allow.iter().chain(&config.panel.allow).any(|n| n == "onlink")
}

/// Networks directly attached to this machine.
pub fn on_link(addresses: &[InterfaceAddress]) -> Vec<Cidr> {
    let networks = addresses.iter().filter(|a| a.up && !a.address.is_loopback());
    // A point-to-point address covers only itself, so it adds nothing here.
    let max = |a: &InterfaceAddress| if a.address.is_ipv4() { 32 } else { 128 };
    let mut networks: Vec<_> = networks
        .filter(|a| a.prefix > 0 && a.prefix < max(a))
        // Temporary IPv6 addresses change, their networks do not.
        .map(|a| Cidr { address: a.address, prefix: a.prefix }.network())
        .collect();
    networks.sort_unstable();
    networks.dedup();
    networks
}

pub const NO_ADDRESS: &str = "no matching address exists on this machine";

fn explain(failure: &BindFailure) -> String {
    let hint = match failure.error.kind() {
        io::ErrorKind::PermissionDenied if cfg!(unix) && failure.address.port() < 1024 => {
            " (ports below 1024 need extra privileges)"
        }
        io::ErrorKind::PermissionDenied => " (the system or another program reserves this port)",
        // Not only another program: the proxy process holds ports too.
        io::ErrorKind::AddrInUse => " (this port is already in use)",
        _ => "",
    };
    format!("{}{hint}", failure.error)
}

impl Services {
    /// Moves all listeners to the plan. Returns their status, which has each
    /// failure, and the services that have no address at all.
    pub async fn apply(
        &mut self,
        plan: &Plan,
        resolver: &Arc<Resolver>,
        slots: &Arc<TcpSlots>,
        certificate: &Arc<Certificate>,
        panel: &Arc<Panel<App>>,
    ) -> (Vec<ListenerStatus>, Vec<Unbound>) {
        // A port can pass from one service to another in one change.
        release_claimed([
            (&mut self.tcp, &plan.dns.addresses),
            (&mut self.tls, &plan.tls.addresses),
            (&mut self.https, &plan.https.addresses),
            (&mut self.panel, &plan.panel.addresses),
        ])
        .await;
        let udp = self.udp.apply(&plan.dns.addresses, |a| serve_udp(resolver.clone(), a)).await;
        let tcp =
            self.tcp.apply(&plan.dns.addresses, |a| serve_tcp(resolver.clone(), slots.clone(), a)).await;
        let secure = |a| serve_tls(resolver.clone(), slots.clone(), certificate.clone(), a);
        let tls = self.tls.apply(&plan.tls.addresses, secure).await;
        #[cfg(feature = "https")]
        let https = {
            let web = |a| serve_https(resolver.clone(), slots.clone(), certificate.clone(), a);
            self.https.apply(&plan.https.addresses, web).await
        };
        #[cfg(not(feature = "https"))]
        let https = Vec::new();
        let web = self.panel.apply(&plan.panel.addresses, |a| serve(panel.clone(), a)).await;
        let mut statuses = Vec::new();
        let mut unbound = Vec::new();
        for (service, path, target, listeners, failures) in [
            ("DNS (UDP)", "dns.bind", &plan.dns, &self.udp, udp),
            ("DNS (TCP)", "dns.bind", &plan.dns, &self.tcp, tcp),
            ("DNS (TLS)", "dns.encrypted.tls_port", &plan.tls, &self.tls, tls),
            ("DNS (HTTPS)", "dns.encrypted.https_port", &plan.https, &self.https, https),
            ("Panel", "panel.bind", &plan.panel, &self.panel, web),
        ] {
            let status = |address, error| ListenerStatus { service: service.into(), address, error };
            let wanted = &target.addresses;
            let active = listeners.addresses().filter(|a| wanted.contains(a));
            statuses.extend(active.map(|a| status(a.to_string(), None)));
            let failures: Vec<_> = failures.into_iter().filter(|f| !f.is_missing_loopback()).collect();
            let is_waiting = !target.bind.is_empty() && wanted.is_empty();
            if is_waiting {
                statuses.push(status(target.bind.clone(), Some(NO_ADDRESS.into())));
            }
            if !target.bind.is_empty() && !listeners.addresses().any(|a| wanted.contains(&a)) {
                let message = failures.first().map_or_else(
                    || format!("cannot listen on {}: {NO_ADDRESS}", target.bind),
                    |f| format!("cannot listen on {}: {}", f.address, explain(f)),
                );
                let issue = ConfigIssue { path: path.into(), message };
                unbound.push(Unbound { service, issue, is_waiting });
            }
            statuses.extend(failures.iter().map(|f| status(f.address.to_string(), Some(explain(f)))));
        }
        (statuses, unbound)
    }

    /// The addresses that answer DNS over UDP.
    pub fn dns_addresses(&self) -> Vec<SocketAddr> {
        self.udp.addresses().collect()
    }

    /// Where local tools should connect to the panel.
    pub fn local_panel(&self) -> Option<SocketAddr> {
        let mut addresses: Vec<_> = self.panel.addresses().collect();
        addresses.sort_by_key(|a| {
            (!a.ip().is_loopback(), !a.ip().is_unspecified(), !is_private(a.ip()), a.is_ipv6())
        });
        let first = addresses.first()?;
        Some(match first {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => ([127, 0, 0, 1], v4.port()).into(),
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                (std::net::Ipv6Addr::LOCALHOST, v6.port()).into()
            }
            other => *other,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(interface: &str, address: &str, prefix: u8) -> InterfaceAddress {
        InterfaceAddress {
            interface: interface.into(),
            address: address.parse().unwrap(),
            prefix,
            index: 1,
            up: true,
        }
    }

    #[test]
    fn on_link_networks_skip_loopback_and_point_to_point() {
        let networks = on_link(&[
            address("lo", "127.0.0.1", 8),
            address("eth0", "192.168.1.5", 24),
            address("eth0", "2001:db8::5", 64),
            address("wlan0", "192.168.1.6", 24),
            address("eth0", "2001:db8::aaaa:5", 64),
            address("ppp0", "100.64.0.9", 32),
        ]);
        let networks: Vec<_> = networks.iter().map(ToString::to_string).collect();
        assert_eq!(networks, ["192.168.1.0/24", "2001:db8::/64"], "expected: each network once");
    }

    #[test]
    fn dns_also_listens_on_shared_addresses_that_are_here() {
        let mut config = Config::default();
        config.dns.bind = vec!["192.168.1.5".into()];
        config.panel.bind = vec!["192.168.1.5".into()];
        assert!(!follows_interfaces(&config));
        config.pair.addresses = vec!["192.168.1.53".into(), "fd00::53".into()];
        assert!(follows_interfaces(&config), "expected: true, as the addresses come and go");
        let own = address("eth0", "192.168.1.5", 24);
        let listening = |addresses: &[InterfaceAddress], config: &Config| {
            let planned = plan(config, addresses);
            assert_eq!(planned.panel.addresses, ["192.168.1.5:8053".parse().unwrap()]);
            planned.dns.addresses.iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        assert_eq!(listening(std::slice::from_ref(&own), &config), ["192.168.1.5:53"]);
        let holder = [own, address("eth0", "192.168.1.53", 32)];
        assert_eq!(listening(&holder, &config), ["192.168.1.5:53", "192.168.1.53:53"]);
        config.dns.bind = vec!["all".into()];
        assert_eq!(listening(&holder, &config), ["0.0.0.0:53", "[::]:53"]);
    }

    #[test]
    fn a_vpn_that_starts_later_is_followed() {
        let mut config = Config::default();
        config.dns.bind = vec!["lan".into(), "if:tailscale0".into()];
        assert!(follows_interfaces(&config), "expected: true for a bind to an interface");
        let lan = address("eth0", "192.168.1.5", 24);
        let listening = |addresses: &[InterfaceAddress]| {
            let planned = plan(&config, addresses);
            let texts =
                |target: &Target| target.addresses.iter().map(ToString::to_string).collect::<Vec<_>>();
            (texts(&planned.dns), texts(&planned.panel))
        };
        assert_eq!(listening(std::slice::from_ref(&lan)).0, ["192.168.1.5:53"]);
        let v4 = address("tailscale0", "100.101.102.103", 32);
        let v6 = address("tailscale0", "fd7a:115c:a1e0::1", 128);
        let (dns, panel) = listening(&[lan, v4, v6]);
        assert_eq!(dns, ["100.101.102.103:53", "192.168.1.5:53", "[fd7a:115c:a1e0::1]:53"]);
        // `lan` of the panel has the IPv6 address, which is a private one.
        assert_eq!(panel, ["192.168.1.5:8053", "[fd7a:115c:a1e0::1]:8053"]);
    }

    #[test]
    fn plan_uses_each_service_port() {
        let mut config = Config::default();
        config.dns.bind = vec!["localhost".into()];
        config.panel.bind = vec!["if:eth0".into()];
        let addresses = [address("eth0", "192.168.1.5", 24)];
        let planned = plan(&config, &addresses);
        assert_eq!(planned.dns.addresses, ["127.0.0.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()]);
        assert_eq!(planned.panel.addresses, ["192.168.1.5:8053".parse().unwrap()]);
        for (target, bind) in [
            (&planned.dns, "localhost"),
            (&planned.panel, "if:eth0"),
            (&planned.tls, ""),
            (&planned.https, ""),
        ] {
            assert_eq!(target.bind, bind, "empty while a service is off, as encrypted DNS is by default");
        }
        assert!(planned.tls.addresses.is_empty() && planned.https.addresses.is_empty(), "off by default");
        config.dns.encrypted.tls = true;
        config.dns.encrypted.https = true;
        let encrypted = plan(&config, &addresses);
        assert_eq!(encrypted.tls.addresses, ["127.0.0.1:853".parse().unwrap(), "[::1]:853".parse().unwrap()]);
        let https: &[SocketAddr] = if cfg!(feature = "https") {
            &["127.0.0.1:443".parse().unwrap(), "[::1]:443".parse().unwrap()]
        } else {
            &[]
        };
        assert_eq!(encrypted.https.addresses, https);
        config.panel.enabled = false;
        assert!(plan(&config, &addresses).panel.addresses.is_empty());
        assert!(follows_interfaces(&config), "expected: true for a bind to an interface");
        config.panel.bind = vec!["localhost".into()];
        assert!(!follows_interfaces(&config), "expected: false for fixed addresses and {config:?}");
    }
}
