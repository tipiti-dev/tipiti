//! DNS over QUIC (RFC 9250): one stream per query.

use super::{CONNECT_TIMEOUT, Connector, IDLE, TransportError};
use crate::wire::{HEADER, MAX_MESSAGE, Query};
use quinn::{ClientConfig, Connection, Endpoint, crypto::rustls::QuicClientConfig};
use rustls::RootCertStore;
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use tokio::{sync::Mutex, time::timeout};

#[derive(Default)]
pub struct Shared {
    /// The endpoint owns the socket, so it lives as long as its connection.
    current: Mutex<Option<(Endpoint, Connection)>>,
}

impl Shared {
    /// No while someone else connects, too: that takes just as long.
    pub fn is_open(&self) -> bool {
        let is_open = |(_, c): &(Endpoint, Connection)| c.close_reason().is_none();
        self.current.try_lock().is_ok_and(|current| current.as_ref().is_some_and(is_open))
    }
}

pub fn client_config(roots: Arc<RootCertStore>) -> ClientConfig {
    let mut tls = super::client_tls(roots, &[b"doq"]);
    // Early data could be replayed.
    tls.enable_early_data = false;
    let crypto =
        QuicClientConfig::try_from(tls).unwrap_or_else(|_| unreachable!("aws-lc-rs supports TLS 1.3"));
    let mut config = ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(IDLE.try_into().ok())
        .max_concurrent_bidi_streams(0u8.into())
        .max_concurrent_uni_streams(0u8.into())
        .stream_receive_window((MAX_MESSAGE as u32 + 2).into())
        .receive_window((1u32 << 20).into())
        .send_window(256 << 10)
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    config
}

async fn connect(connector: &Connector) -> Result<(Endpoint, Connection), TransportError> {
    let mut last_error = TransportError("no address to connect to".into());
    for address in connector.addresses().await? {
        let any: SocketAddr = if address.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let endpoint = Endpoint::client(any)?;
        let connecting = match endpoint.connect_with(connector.quic_config(), address, &connector.url.host) {
            Ok(connecting) => connecting,
            Err(error) => {
                last_error = TransportError::new("QUIC", error);
                continue;
            }
        };
        match timeout(CONNECT_TIMEOUT / 2, connecting).await {
            Ok(Ok(connection)) => return Ok((endpoint, connection)),
            Ok(Err(error)) => last_error = TransportError::new("QUIC", error),
            Err(_) => last_error = TransportError("QUIC handshake timed out".into()),
        }
    }
    Err(last_error)
}

pub async fn exchange(
    connector: &Connector,
    shared: &Shared,
    query: &Query,
) -> Result<Vec<u8>, TransportError> {
    for _ in 0..2 {
        let (connection, reused) = {
            let mut current = shared.current.lock().await;
            match current.as_ref().filter(|(_, c)| c.close_reason().is_none()) {
                Some((_, connection)) => (connection.clone(), true),
                None => {
                    let (endpoint, connection) = Box::pin(connector.measured(connect(connector))).await?;
                    *current = Some((endpoint, connection.clone()));
                    (connection, false)
                }
            }
        };
        match request(&connection, query).await {
            Err(_) if reused && connection.close_reason().is_some() => {}
            result => return result,
        }
    }
    Err(TransportError("connection closed".into()))
}

async fn request(connection: &Connection, query: &Query) -> Result<Vec<u8>, TransportError> {
    let (mut send, mut receive) = connection.open_bi().await.map_err(|e| TransportError::new("QUIC", e))?;
    // The stream identifies the query, so its id must be 0.
    let message = query.encode(0, true);
    let mut frame = Vec::with_capacity(message.len() + 2);
    frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
    frame.extend_from_slice(&message);
    send.write_all(&frame).await.map_err(|e| TransportError::new("QUIC", e))?;
    let _ = send.finish();
    let answer = receive.read_to_end(MAX_MESSAGE + 2).await.map_err(|e| TransportError::new("QUIC", e))?;
    match answer.split_first_chunk::<2>() {
        Some((length, body))
            if usize::from(u16::from_be_bytes(*length)) == body.len() && body.len() >= HEADER =>
        {
            Ok(body.to_vec())
        }
        _ => Err(TransportError("answer has the wrong length".into())),
    }
}
