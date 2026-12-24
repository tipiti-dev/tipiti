//! Listeners of the core process and the addresses they follow.

use crate::app::App;
use std::{io, net::SocketAddr, sync::Arc};
use tipiti_api::{Panel, serve};
use tipiti_dns::{
    Resolver,
    server::{TcpSlots, serve_tcp, serve_udp},
};
use tipiti_platform::{
    interfaces,
    listen::{BindFailure, Listeners},
};
use tipiti_protocol::{
    api::ListenerStatus,
    config::{Config, ConfigIssue},
    net::{BindTarget, Cidr, InterfaceAddress, is_private, resolve_bind},
};

#[derive(Default)]
pub struct Services {
    udp: Listeners,
    tcp: Listeners,
    panel: Listeners,
}

/// Addresses each service should use with the current interfaces.
pub struct Plan {
    dns: Vec<SocketAddr>,
    panel: Vec<SocketAddr>,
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
    Plan {
        dns: resolve(&config.dns.bind, config.dns.port, addresses),
        panel: if panel.enabled { resolve(&panel.bind, panel.port, addresses) } else { Vec::new() },
    }
}

/// Whether listeners or access rules depend on interface addresses.
pub fn follows_interfaces(config: &Config) -> bool {
    // The proxy must always know the addresses of this machine, which it
    // refuses to connect to.
    let binds = config.dns.bind.iter().chain(&config.panel.bind);
    config.proxy.enabled
        || binds.filter_map(|t| t.parse::<BindTarget>().ok()).any(|t| t.is_dynamic())
        || config.dns.allow.iter().chain(&config.panel.allow).any(|n| n == "onlink")
}

/// Networks directly attached to this machine.
pub fn on_link(addresses: &[InterfaceAddress]) -> Vec<Cidr> {
    let networks = addresses.iter().filter(|a| a.up && !a.address.is_loopback());
    // A point-to-point address covers only itself, so it adds nothing here.
    let max = |a: &InterfaceAddress| if a.address.is_ipv4() { 32 } else { 128 };
    let mut networks: Vec<_> = networks
        .filter(|a| a.prefix > 0 && a.prefix < max(a))
        .map(|a| Cidr { address: a.address, prefix: a.prefix })
        .collect();
    networks.dedup();
    networks
}

fn is_missing_loopback(failure: &BindFailure) -> bool {
    // `localhost` includes `::1`, which does not exist where IPv6 is off.
    failure.address.is_ipv6()
        && (failure.address.ip().is_loopback() || failure.address.ip().is_unspecified())
        && matches!(failure.error.kind(), io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported)
        || failure.error.raw_os_error() == Some(97)
}

fn explain(failure: &BindFailure) -> String {
    let hint = match failure.error.kind() {
        io::ErrorKind::PermissionDenied if cfg!(unix) && failure.address.port() < 1024 => {
            " (ports below 1024 need extra privileges)"
        }
        io::ErrorKind::PermissionDenied => " (the system or another program reserves this port)",
        io::ErrorKind::AddrInUse => " (another program uses this port)",
        _ => "",
    };
    format!("{}{hint}", failure.error)
}

impl Services {
    /// Moves all listeners to the plan. Fails when a service would have no
    /// address at all; individual failures end up in the returned status.
    pub async fn apply(
        &mut self,
        plan: &Plan,
        resolver: &Arc<Resolver>,
        slots: &Arc<TcpSlots>,
        panel: &Arc<Panel<App>>,
    ) -> (Vec<ListenerStatus>, Vec<ConfigIssue>) {
        let udp = self.udp.apply(&plan.dns, |a| serve_udp(resolver.clone(), a)).await;
        let tcp = self.tcp.apply(&plan.dns, |a| serve_tcp(resolver.clone(), slots.clone(), a)).await;
        let web = self.panel.apply(&plan.panel, |a| serve(panel.clone(), a)).await;
        let mut statuses = Vec::new();
        let mut issues = Vec::new();
        for (service, path, wanted, listeners, failures) in [
            ("DNS (UDP)", "dns.bind", &plan.dns, &self.udp, udp),
            ("DNS (TCP)", "dns.bind", &plan.dns, &self.tcp, tcp),
            ("Panel", "panel.bind", &plan.panel, &self.panel, web),
        ] {
            let status = |address: SocketAddr, error| ListenerStatus {
                service: service.into(),
                address: address.to_string(),
                error,
            };
            statuses.extend(listeners.addresses().filter(|a| wanted.contains(a)).map(|a| status(a, None)));
            let failures: Vec<_> = failures.into_iter().filter(|f| !is_missing_loopback(f)).collect();
            if !wanted.is_empty() && !listeners.addresses().any(|a| wanted.contains(&a)) {
                let reason = failures.first().map_or_else(
                    || "no matching address exists on this machine".into(),
                    |f| format!("cannot listen on {}: {}", f.address, explain(f)),
                );
                issues.push(ConfigIssue { path: path.into(), message: reason });
            }
            statuses.extend(failures.iter().map(|f| status(f.address, Some(explain(f)))));
        }
        (statuses, issues)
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
            address("ppp0", "100.64.0.9", 32),
        ]);
        let networks: Vec<_> = networks.iter().map(ToString::to_string).collect();
        assert_eq!(networks, ["192.168.1.5/24", "2001:db8::5/64"]);
    }

    #[test]
    fn plan_uses_each_service_port() {
        let mut config = Config::default();
        config.dns.bind = vec!["localhost".into()];
        config.panel.bind = vec!["if:eth0".into()];
        let addresses = [address("eth0", "192.168.1.5", 24)];
        let planned = plan(&config, &addresses);
        assert_eq!(planned.dns, ["127.0.0.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()]);
        assert_eq!(planned.panel, ["192.168.1.5:8053".parse().unwrap()]);
        config.panel.enabled = false;
        assert!(plan(&config, &addresses).panel.is_empty());
        assert!(!follows_interfaces(&config) || config.panel.bind[0].starts_with("if:"));
    }
}
