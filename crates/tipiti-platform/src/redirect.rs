//! Where a connection was going before the firewall redirected it here.

use std::net::SocketAddr;
use tokio::net::TcpStream;

/// `None` when the connection was made to this server directly, or when the
/// system has no redirection.
pub fn original_destination(stream: &TcpStream) -> Option<SocketAddr> {
    let original = imp::original_destination(stream)?;
    let original = SocketAddr::new(original.ip().to_canonical(), original.port());
    let local = stream.local_addr().ok()?;
    // Without this check, a direct connection would make the proxy call itself.
    (original != SocketAddr::new(local.ip().to_canonical(), local.port())).then_some(original)
}

#[cfg(target_os = "linux")]
mod imp {
    use socket2::SockRef;
    use std::net::SocketAddr;
    use tokio::net::TcpStream;

    pub fn original_destination(stream: &TcpStream) -> Option<SocketAddr> {
        let socket = SockRef::from(stream);
        let is_v4 = stream.local_addr().ok()?.ip().to_canonical().is_ipv4();
        let address = if is_v4 { socket.original_dst_v4() } else { socket.original_dst_v6() };
        address.ok()?.as_socket()
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub fn original_destination(_: &tokio::net::TcpStream) -> Option<std::net::SocketAddr> {
        None
    }
}
