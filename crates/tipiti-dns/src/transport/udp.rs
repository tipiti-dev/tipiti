use super::{Connector, TransportError, random, stream};
use crate::wire::{HEADER, Name, Query, UDP_PAYLOAD};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::net::UdpSocket;

pub async fn exchange(connector: &Connector, query: &Query) -> Result<Vec<u8>, TransportError> {
    let addresses = connector.addresses().await?;
    let server = *addresses.first().ok_or_else(|| TransportError("no address".into()))?;
    let answer = exchange_with(server, query).await?;
    if answer[2] & 0x02 == 0 {
        return Ok(answer);
    }
    // Truncated: the full answer needs TCP.
    stream::exchange_once(connector.tcp().await?, query).await
}

/// Each query uses its own socket, so an attacker has to guess the source
/// port as well as the id.
pub async fn exchange_with(server: SocketAddr, query: &Query) -> Result<Vec<u8>, TransportError> {
    let any: SocketAddr =
        if server.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = UdpSocket::bind(any).await?;
    socket.connect(server).await?;
    let id = random() as u16;
    socket.send(&query.encode(id, false)).await?;
    let mut buffer = vec![0; usize::from(UDP_PAYLOAD).max(4096)];
    loop {
        let length = socket.recv(&mut buffer).await?;
        let answer = &buffer[..length];
        // Anything that does not match may be forged, so keep listening.
        if length > HEADER
            && answer[..2] == id.to_be_bytes()
            && answer[2] & 0x80 != 0
            && Name::read(answer, HEADER).is_ok_and(|(name, _)| name == query.name)
        {
            buffer.truncate(length);
            return Ok(buffer);
        }
    }
}
