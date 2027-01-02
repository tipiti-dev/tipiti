use ampulex_protocol::net::{Endpoint, InterfaceAddress};
use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6, UdpSocket},
};

/// Addresses of all interfaces, as the system reports them now.
pub fn addresses() -> io::Result<Vec<InterfaceAddress>> {
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .map(|interface| InterfaceAddress {
            address: interface.ip(),
            prefix: match &interface.addr {
                if_addrs::IfAddr::V4(v4) => v4.prefixlen,
                if_addrs::IfAddr::V6(v6) => v6.prefixlen,
            },
            index: interface.index.unwrap_or(0),
            // Tunnels often report "unknown", which still works.
            up: interface.is_oper_up() || !matches!(interface.oper_status, if_addrs::IfOperStatus::Down),
            interface: interface.name,
        })
        .collect())
}

/// The addresses from which this machine reaches other networks, IPv4 first.
/// They belong to its real network card and not to a bridge for containers.
pub fn outgoing() -> Vec<IpAddr> {
    // Connecting a UDP socket sends nothing, it only chooses the route. These
    // addresses are for documentation, so nobody has a route of their own there.
    let ways = [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")];
    let from = |(own, other): (&str, &str)| {
        let socket = UdpSocket::bind(own).ok()?;
        socket.connect(other).ok()?;
        Some(socket.local_addr().ok()?.ip())
    };
    ways.into_iter().filter_map(from).collect()
}

/// Tells when links or addresses of this machine change. Where the system
/// cannot tell, it never does.
pub struct Changes(#[cfg(target_os = "linux")] Option<tokio::io::unix::AsyncFd<socket2::Socket>>);

impl Changes {
    /// Call it inside a tokio runtime.
    pub fn watch() -> Self {
        #[cfg(target_os = "linux")]
        {
            let groups = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR;
            let socket = crate::netlink::subscribe(groups.cast_unsigned());
            // SAFETY: the socket owns its descriptor and keeps it as long as
            // it is registered.
            Self(socket.ok().and_then(|socket| unsafe { tokio::io::unix::AsyncFd::register(socket) }.ok()))
        }
        #[cfg(not(target_os = "linux"))]
        Self()
    }

    /// Waits for the next change, and costs nothing until then.
    pub async fn changed(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(socket) = &self.0
            && let Ok(mut ready) = socket.readable().await
        {
            // What changed does not matter: the addresses are all read again.
            let mut buffer = [0; 4096];
            while std::io::Read::read(&mut socket.get_ref(), &mut buffer).is_ok_and(|length| length > 0) {}
            ready.clear_ready();
            return;
        }
        std::future::pending().await
    }
}

pub fn socket_address(endpoint: Endpoint, port: u16) -> SocketAddr {
    match endpoint.ip {
        IpAddr::V6(v6) => SocketAddrV6::new(v6, port, 0, endpoint.scope).into(),
        ip => SocketAddr::new(ip, port),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs a network namespace of its own: unshare -rn <tests> --ignored"]
    async fn a_new_address_is_noticed() {
        let ip = |arguments: &[&str]| {
            std::process::Command::new("ip").args(arguments).output().is_ok_and(|done| done.status.success())
        };
        let real: Vec<_> =
            super::addresses().unwrap().into_iter().filter(|a| !a.address.is_loopback()).collect();
        assert!(real.is_empty(), "addresses: {real:?} | expected: a network namespace without any");
        let mut changes = super::Changes::watch();
        assert!(ip(&["address", "add", "192.0.2.9/32", "dev", "lo"]), "cannot add an address");
        let noticed = tokio::time::timeout(std::time::Duration::from_secs(5), changes.changed()).await;
        assert!(noticed.is_ok(), "expected: a change after an address was added");
    }

    #[test]
    fn outgoing_addresses_belong_to_this_machine() {
        let own: Vec<_> = super::addresses().unwrap().into_iter().map(|a| a.address).collect();
        let outgoing = super::outgoing();
        assert!(outgoing.len() <= 2 && outgoing.iter().all(|ip| own.contains(ip)), "{outgoing:?} | {own:?}");
    }

    #[test]
    fn this_machine_has_a_loopback_address() {
        let addresses = super::addresses().unwrap();
        assert!(addresses.iter().any(|a| a.address.is_loopback() && a.up), "{addresses:?}");
    }
}
