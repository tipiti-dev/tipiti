use super::{Connector, TransportError, random, stream};
use crate::wire::{HEADER, Name, Query, UDP_PAYLOAD};
use std::{io, net::SocketAddr, time::Duration};
use tipiti_platform::udp::query_socket;
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

/// UDP loses packets. Without a second try, one lost packet would cost the
/// whole timeout when there is no other upstream to ask.
const RESEND_AFTER: Duration = Duration::from_secs(1);
/// Longer than any answer to a query that announces `UDP_PAYLOAD`.
const MAX_ANSWER: usize = 4096;
const _: () = assert!(MAX_ANSWER >= UDP_PAYLOAD as usize);

pub async fn exchange(connector: &Connector, query: &Query) -> Result<Vec<u8>, TransportError> {
    let addresses = connector.addresses().await?;
    let server = *addresses.first().ok_or_else(|| TransportError("no address".into()))?;
    let answer = exchange_with(server, query).await?;
    if answer[2] & 0x02 == 0 {
        return Ok(answer);
    }
    // Truncated: the full answer needs TCP.
    Box::pin(async { stream::exchange_once(connector.tcp().await?, query).await }).await
}

/// Each query uses its own socket, so an attacker has to guess the source
/// port as well as the id.
pub async fn exchange_with(server: SocketAddr, query: &Query) -> Result<Vec<u8>, TransportError> {
    let socket = query_socket(server)?;
    let id = random() as u16;
    let request = query.encode(id, false);
    socket.send(&request).await?;
    let mut resend_after = RESEND_AFTER;
    let mut resend_at = Instant::now() + resend_after;
    loop {
        // The caller limits the whole exchange, so this ends in any case. The
        // socket stays the same, because the first answer may still arrive.
        let Ok(ready) = timeout_at(resend_at, socket.readable()).await else {
            socket.send(&request).await?;
            resend_after *= 2;
            resend_at = Instant::now() + resend_after;
            continue;
        };
        ready?;
        if let Some(answer) = receive_answer(&socket, id, query)? {
            return Ok(answer);
        }
    }
}

/// Takes one datagram. The buffer lives only during this call, because
/// thousands of queries can wait for an answer during an outage.
fn receive_answer(socket: &UdpSocket, id: u16, query: &Query) -> io::Result<Option<Vec<u8>>> {
    let mut buffer = [0; MAX_ANSWER];
    let length = match socket.try_recv(&mut buffer) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        received => received?,
    };
    let answer = &buffer[..length];
    // Anything that does not match may be forged, so keep listening.
    let is_answer = length > HEADER
        && answer[..2] == id.to_be_bytes()
        && answer[2] & 0x80 != 0
        && Name::read(answer, HEADER).is_ok_and(|(name, _)| name == query.name);
    Ok(is_answer.then(|| answer.to_vec()))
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

    #[tokio::test]
    async fn forged_datagrams_do_not_delay_the_second_try() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let query = Query::new("example.com".parse().unwrap(), qtype::A);
        let started = Instant::now();
        let exchange = tokio::spawn(async move { exchange_with(address, &query).await });
        let mut buffer = [0; 512];
        let (first, client) = server.recv_from(&mut buffer).await.unwrap();
        let sent = buffer[..first].to_vec();
        let mut forged = sent.clone();
        forged[0] ^= 0xff;
        let repeated = async {
            loop {
                tokio::select! {
                    received = server.recv_from(&mut buffer) => return received.unwrap().0,
                    () = tokio::time::sleep(Duration::from_millis(100)) => {
                        server.send_to(&forged, client).await.unwrap();
                    }
                }
            }
        };
        let length = tokio::time::timeout(Duration::from_secs(4), repeated).await.expect("a second try");
        assert_eq!(buffer[..length], sent);
        let waited = started.elapsed();
        assert!(waited < RESEND_AFTER * 2, "second try after {waited:?} | expected: {RESEND_AFTER:?}");
        assert!(!exchange.is_finished(), "a forged datagram was taken as the answer");
        exchange.abort();
    }
}
