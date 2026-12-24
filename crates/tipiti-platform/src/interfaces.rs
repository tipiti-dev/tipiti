use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
};
use tipiti_protocol::net::{BindTarget, Endpoint, InterfaceAddress, resolve_bind};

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

pub fn socket_address(endpoint: Endpoint, port: u16) -> SocketAddr {
    match endpoint.ip {
        IpAddr::V6(v6) => SocketAddrV6::new(v6, port, 0, endpoint.scope).into(),
        ip => SocketAddr::new(ip, port),
    }
}

/// Socket addresses for the given bind targets.
pub fn resolve(targets: &[BindTarget], port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok(resolve_bind(targets, &addresses()?).into_iter().map(|e| socket_address(e, port)).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn this_machine_has_a_loopback_address() {
        let addresses = super::addresses().unwrap();
        assert!(addresses.iter().any(|a| a.address.is_loopback() && a.up), "{addresses:?}");
    }
}
