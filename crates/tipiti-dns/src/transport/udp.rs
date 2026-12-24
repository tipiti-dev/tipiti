use super::{Connector, TransportError, random, stream};
use crate::wire::{HEADER, Name, Query, UDP_PAYLOAD};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

/// UDP loses packets. Without a second try, one lost packet would cost the
/// whole timeout when there is no other upstream to ask.
const RESEND_AFTER: Duration = Duration::from_secs(1);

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
    let request = query.encode(id, false);
    socket.send(&request).await?;
    let mut buffer = vec![0; usize::from(UDP_PAYLOAD).max(4096)];
    let mut resend_after = RESEND_AFTER;
    loop {
        // The caller limits the whole exchange, so this ends in any case. The
        // socket stays the same, because the first answer may still arrive.
        let Ok(received) = timeout(resend_after, socket.recv(&mut buffer)).await else {
            socket.send(&request).await?;
            resend_after *= 2;
            continue;
        };
        let length = received?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{LocalData, qtype, rcode, write_local};

    #[tokio::test]
    async fn a_lost_packet_is_sent_again() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let query = Query::new("example.com".parse().unwrap(), qtype::A);
        let answer = tokio::spawn(async move { exchange_with(address, &query).await });
        let mut buffer = [0; 512];
        let (first, _) = server.recv_from(&mut buffer).await.unwrap();
        let lost = buffer[..first].to_vec();
        let mut out = Vec::new();
        write_local(
            &mut out,
            &lost,
            &Query::parse(&lost).unwrap(),
            rcode::NOERROR,
            LocalData::Empty,
            60,
            512,
        );
        while !answer.is_finished() {
            let (second, client) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(buffer[..second], lost, "the same query with the same id");
            server.send_to(&out, client).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(answer.await.unwrap().unwrap(), out);
    }
}
