//! Load generator for a DNS server. Prints throughput, latency and errors.
//!
//!     cargo run --release -p tipiti-dns --example load -- 127.0.0.1:53 names.txt 10 64
//!
//! Arguments: server, file with one name per line, seconds, queries in flight.

use std::{
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};
use tipiti_dns::wire::{Name, Query, qtype};

const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Outcome {
    latencies: Vec<u32>,
    lost: u32,
    failed: u32,
}

/// One client: sends a query, waits for the answer, repeats.
fn client(server: SocketAddr, names: &[Name], mut next: usize, step: usize, until: Instant) -> Outcome {
    let local = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(local).expect("a free UDP port");
    socket.connect(server).expect("a reachable server");
    socket.set_read_timeout(Some(TIMEOUT)).expect("a timeout above zero");
    let mut outcome = Outcome::default();
    let mut buffer = [0; 4096];
    let mut id = 0u16;
    while Instant::now() < until {
        id = id.wrapping_add(1);
        let request = Query::new(names[next % names.len()], qtype::A).encode(id, true);
        next += step;
        let started = Instant::now();
        let answered = socket.send(&request).is_ok()
            && loop {
                match socket.recv(&mut buffer) {
                    // A late answer to an earlier query is skipped.
                    Ok(length) if length >= 12 && buffer[..2] == id.to_be_bytes() => break true,
                    Ok(_) if started.elapsed() < TIMEOUT => {}
                    _ => break false,
                }
            };
        if answered {
            outcome.latencies.push(started.elapsed().as_micros() as u32);
            // SERVFAIL and REFUSED are failures; NXDOMAIN is an answer.
            outcome.failed += u32::from(matches!(buffer[3] & 15, 2 | 5));
        } else {
            outcome.lost += 1;
        }
    }
    outcome
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [server, file, seconds, clients] = arguments.as_slice() else {
        eprintln!("usage: load <server:port> <names file> <seconds> <queries in flight>");
        std::process::exit(2);
    };
    let server = server.parse().expect("a server such as 127.0.0.1:53");
    let text = std::fs::read_to_string(file).expect("a readable names file");
    let names: Arc<Vec<Name>> = Arc::new(text.lines().filter_map(|l| l.trim().parse().ok()).collect());
    assert!(!names.is_empty(), "the names file has no valid name");
    let seconds: u64 = seconds.parse().expect("a number of seconds");
    let clients: usize = clients.parse().expect("a number of clients");
    let until = Instant::now() + Duration::from_secs(seconds);
    let threads: Vec<_> = (0..clients)
        .map(|n| {
            let names = names.clone();
            std::thread::spawn(move || client(server, &names, n, clients, until))
        })
        .collect();
    let mut total = Outcome::default();
    for thread in threads {
        let part = thread.join().expect("a client that did not panic");
        total.latencies.extend(part.latencies);
        total.lost += part.lost;
        total.failed += part.failed;
    }
    total.latencies.sort_unstable();
    let at = |share: f64| {
        let index = (total.latencies.len() as f64 * share) as usize;
        total.latencies.get(index.min(total.latencies.len().saturating_sub(1))).copied().unwrap_or(0)
    };
    println!(
        "queries/s {} | p50 {} us | p99 {} us | p99.9 {} us | lost {} | failed {}",
        total.latencies.len() as u64 / seconds.max(1),
        at(0.5),
        at(0.99),
        at(0.999),
        total.lost,
        total.failed
    );
}
