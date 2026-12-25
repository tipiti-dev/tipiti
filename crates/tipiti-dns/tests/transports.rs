//! Every transport against a real server on the loopback interface.

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tipiti_dns::{
    Resources,
    transport::Transport,
    wire::{Query, qtype},
};
use tipiti_protocol::config::UpstreamDetail;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

const HOST: &str = "dns.test";

struct Identity {
    certified: CertifiedKey<rcgen::KeyPair>,
}

impl Identity {
    fn new() -> Self {
        Self { certified: generate_simple_self_signed(vec![HOST.to_owned()]).unwrap() }
    }

    fn server(&self, alpn: &[u8]) -> ServerConfig {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.certified.signing_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![self.certified.cert.der().clone()], key)
            .unwrap();
        config.alpn_protocols = vec![alpn.to_vec()];
        config
    }

    fn resources(&self, bootstrap: Vec<SocketAddr>) -> Resources {
        let mut roots = RootCertStore::empty();
        roots.add(self.certified.cert.der().clone()).unwrap();
        Resources::new(bootstrap, roots)
    }
}

/// Turns a query into its answer: one A record, 192.0.2.1.
fn answer(query: &[u8]) -> Vec<u8> {
    let parsed = Query::parse(query).unwrap();
    let mut out = Vec::new();
    let addresses = ["192.0.2.1".parse().unwrap()];
    let data = tipiti_dns::wire::LocalData::Addresses(&addresses);
    tipiti_dns::wire::write_local(&mut out, query, &parsed, 0, data, 60, 65_535);
    out
}

fn transport(url: &str, resources: &Resources) -> Transport {
    let addresses = vec!["127.0.0.1".into()];
    Transport::new(&UpstreamDetail { url: url.into(), addresses, weight: 1 }, resources).unwrap()
}

async fn check(transport: &Transport) {
    let query = Query::new("example.com".parse().unwrap(), qtype::A);
    let raw =
        tokio::time::timeout(Duration::from_secs(5), transport.exchange(&query)).await.unwrap().unwrap();
    assert_eq!(raw[raw.len() - 15..raw.len() - 11], [192, 0, 2, 1], "{raw:?}");
}

async fn serve_frames(mut stream: impl AsyncRead + AsyncWrite + Unpin, queries: usize) {
    for _ in 0..queries {
        let Ok(length) = stream.read_u16().await else { return };
        let mut query = vec![0; length.into()];
        stream.read_exact(&mut query).await.unwrap();
        let answer = answer(&query);
        stream.write_u16(answer.len() as u16).await.unwrap();
        stream.write_all(&answer).await.unwrap();
        stream.flush().await.unwrap();
    }
}

/// Sockets with the same port. Windows reserves ranges of hundreds of ports for
/// one protocol and hands out neighbours one after the other, so this tries
/// ports from everywhere.
async fn udp_and_tcp() -> (UdpSocket, TcpListener) {
    let mut last_error = None;
    for _ in 0..50 {
        let port = 10_000 + (tipiti_dns::transport::random() % 50_000) as u16;
        let sockets =
            tokio::try_join!(UdpSocket::bind(("127.0.0.1", port)), TcpListener::bind(("127.0.0.1", port)));
        match sockets {
            Ok(sockets) => return sockets,
            Err(error) => last_error = Some(error),
        }
    }
    panic!("no port is free for both UDP and TCP after 50 attempts | last error: {last_error:?}");
}

#[tokio::test]
async fn udp_falls_back_to_tcp_when_truncated() {
    let (udp, tcp) = udp_and_tcp().await;
    let address = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 1500];
        loop {
            let (length, peer) = udp.recv_from(&mut buffer).await.unwrap();
            // A forged answer with the wrong id must be ignored.
            let mut forged = answer(&buffer[..length]);
            forged[0] ^= 0xff;
            udp.send_to(&forged, peer).await.unwrap();
            let mut truncated = answer(&buffer[..length]);
            truncated[2] |= 0x02;
            udp.send_to(&truncated, peer).await.unwrap();
        }
    });
    tokio::spawn(async move {
        loop {
            serve_frames(tcp.accept().await.unwrap().0, 1).await;
        }
    });
    let identity = Identity::new();
    check(&transport(&format!("udp://{address}"), &identity.resources(vec![]))).await;
}

#[tokio::test]
async fn tls_reuses_its_connection_and_survives_a_close() {
    let identity = Identity::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(identity.server(b"dot")));
    let connections = Arc::new(AtomicU32::new(0));
    let counter = connections.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::Relaxed);
            let acceptor = acceptor.clone();
            // The server closes each connection after three queries.
            tokio::spawn(async move { serve_frames(acceptor.accept(stream).await.unwrap(), 3).await });
        }
    });
    let transport = transport(&format!("tls://{HOST}:{port}"), &identity.resources(vec![]));
    assert_eq!(transport.expected_handshake(), None, "nobody knows before the first");
    for n in 1..=6 {
        check(&transport).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let is_closed = n % 3 == 0;
        assert_eq!(transport.expected_handshake().is_some(), is_closed, "handshake expected after query {n}");
    }
    assert_eq!(connections.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn https_shares_one_connection() {
    let identity = Identity::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(identity.server(b"h2")));
    let connections = Arc::new(AtomicU32::new(0));
    let counter = connections.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::Relaxed);
            let stream = acceptor.accept(stream).await.unwrap();
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(stream).await.unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    tokio::spawn(async move {
                        assert_eq!(request.uri().path(), "/dns-query");
                        assert_eq!(request.headers()["content-type"], "application/dns-message");
                        let mut body = request.into_body();
                        let mut query = Vec::new();
                        while let Some(chunk) = body.data().await {
                            query.extend_from_slice(&chunk.unwrap());
                        }
                        let mut send = respond.send_response(http::Response::new(()), false).unwrap();
                        send.send_data(answer(&query).into(), true).unwrap();
                    });
                }
            });
        }
    });
    let transport = transport(&format!("https://{HOST}:{port}/dns-query"), &identity.resources(vec![]));
    tokio::join!(check(&transport), check(&transport), check(&transport));
    check(&transport).await;
    assert_eq!(connections.load(Ordering::Relaxed), 1);
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn quic_uses_one_stream_per_query() {
    let identity = Identity::new();
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(identity.server(b"doq")).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = server.local_addr().unwrap().port();
    let connections = Arc::new(AtomicU32::new(0));
    let counter = connections.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let connection = incoming.await.unwrap();
                while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                    let frame = receive.read_to_end(4096).await.unwrap();
                    assert_eq!(frame[2..4], [0, 0], "the id must be zero");
                    let answer = answer(&frame[2..]);
                    send.write_all(&(answer.len() as u16).to_be_bytes()).await.unwrap();
                    send.write_all(&answer).await.unwrap();
                    send.finish().unwrap();
                }
            });
        }
    });
    let transport = transport(&format!("quic://{HOST}:{port}"), &identity.resources(vec![]));
    tokio::join!(check(&transport), check(&transport));
    check(&transport).await;
    assert_eq!(connections.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn untrusted_certificates_are_refused() {
    let (server, stranger) = (Identity::new(), Identity::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server.server(b"dot")));
    tokio::spawn(async move {
        loop {
            let _ = acceptor.accept(listener.accept().await.unwrap().0).await;
        }
    });
    let transport = transport(&format!("tls://{HOST}:{port}"), &stranger.resources(vec![]));
    let query = Query::new("example.com".parse().unwrap(), qtype::A);
    let error = transport.exchange(&query).await.unwrap_err().to_string();
    assert!(error.contains("certificate"), "{error}");
}

#[tokio::test]
async fn bootstrap_finds_the_address_of_a_named_upstream() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let lookups = Arc::new(AtomicU32::new(0));
    let counter = lookups.clone();
    tokio::spawn(async move {
        let mut buffer = [0; 1500];
        loop {
            let (length, peer) = bootstrap.recv_from(&mut buffer).await.unwrap();
            let query = Query::parse(&buffer[..length]).unwrap();
            assert_eq!(query.name.as_str(), HOST);
            counter.fetch_add(1, Ordering::Relaxed);
            let mut out = Vec::new();
            let addresses = ["127.0.0.1".parse().unwrap()];
            let data = tipiti_dns::wire::LocalData::Addresses(&addresses);
            tipiti_dns::wire::write_local(&mut out, &buffer[..length], &query, 0, data, 60, 1232);
            bootstrap.send_to(&out, peer).await.unwrap();
        }
    });
    tokio::spawn(async move {
        let mut buffer = [0; 1500];
        loop {
            let (length, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            upstream.send_to(&answer(&buffer[..length]), peer).await.unwrap();
        }
    });
    let identity = Identity::new();
    let detail = UpstreamDetail { url: format!("udp://{HOST}:{port}"), addresses: vec![], weight: 1 };
    let transport = Transport::new(&detail, &identity.resources(vec![bootstrap_address])).unwrap();
    check(&transport).await;
    check(&transport).await;
    assert_eq!(lookups.load(Ordering::Relaxed), 2, "one A and one AAAA lookup, then remembered");
}
