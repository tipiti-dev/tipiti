# Decisions

## Where the implementation differs from the first plan

| Planned | Built | Reason |
|---|---|---|
| `hickory` for DNS | Own message parser and transports on `rustls`, `h2` and `quinn` | The core forwards messages almost unchanged. A cached or blocked answer needs no allocation, and memory stays far below the budget. The parser is tested with mutated messages. |
| `rama` for the proxy | `hyper` and `tokio-rustls` | Both are needed anyway for the API and upstreams. |
| `axum`, `rust-embed` | `hyper` with a route table | The table also generates the OpenAPI description. |
| React | Preact 11 | Same programming model at a fraction of the size: the whole panel is 26 KB compressed. |
| SQLite for logs | Encoded blocks in segments | Appends and deletes whole files; reads only on request. No C library, no write amplification on flash. |
| `ring` | `aws-lc-rs` | rustls prefers it, and it supports post-quantum key exchange. Costs about 1 MB. |
| TPROXY | `redirect` in nftables | One table and no policy routing, so there is less to clean up. The original address comes from connection tracking. |
| Argon2 for the password | PBKDF2-SHA256, 600,000 rounds | Argon2 needs tens of megabytes per login, more than the whole daemon uses. |
| Non-root container | Root supervisor that splits into two users | One non-root user could not protect the CA key from the DNS process. `docker run --user 953` still works, without that protection. |

The *Decided* items of the plan are unchanged: DNS and proxy in one product, `hedged` by default, one full build with
runtime switches, a minimal OpenWrt build, configurable limits, and an enrollment page served by Tipiti.

## Choices worth knowing

- **DNSSEC** is validated by the upstream. Tipiti passes the results on and does not retry a bogus answer elsewhere.
- **SERVFAIL** gives way to an expired answer, as when no upstream can be reached. First, the upstreams that sent it are
  asked again without validation, because many do not say why they fail. If one then has an answer, its validation failed,
  and the expired answer stays unused.
- **Encrypted Client Hello** keys are removed from DNS answers for devices at level `connection` or `inspect`; otherwise the
  proxy could not see the server name. Devices at level `dns` keep them.
- **Certificates for inspected hosts use P-256**, because the proxy signs every handshake with that key and P-384 needs
  several times the work. P-256 has a strength of 128 bits, like the X25519 key exchange, and is common on public sites.
  Root and intermediate stay on P-384. The key is new at each start and never written to disk.
- **Randomness** for keys comes from the system. aws-lc also gathers some from the timing of the CPU, which takes nine
  tenths of the CPU time at startup. The OpenWrt package is built without that: OpenWrt starts `urngd`, which feeds the
  kernel from the same kind of source, before anything else, and the kernel gives out nothing until it has enough. CPUs with
  `RDRAND` or `RNDR` still add theirs. Builds with the proxy keep the second source, because they create the key of a CA.
- **The proxy never connects** to loopback, link-local or this server's own addresses, so it is no way to reach services
  that listen only locally.
- **Invalid origin certificates**: Tipiti connects to the origin first. If the certificate is not valid, it passes the
  connection through, and the browser shows the original error.
- **TLS sessions with origins** are kept in memory for the 128 hosts used last, with 256 tickets for all of them together.
  All inspected devices share them, so a site can tell by a ticket that two connections come through the same proxy, even
  if they belong to two devices. The common public address shows the same in most homes, and a store for each device would
  need more memory and more full handshakes. A TLS 1.3 ticket is used once, as RFC 8446 recommends.
- **A blocked name is blocked in the proxy too**, whatever the device's level, because the proxy resolves names for it.
- **The redirection of transparent mode is renewed every second**, so the supervisor sends the two messages to the kernel
  itself: one transaction that restarts the timeout, and the question who listens on the proxy's port. `nft` still
  installs and removes the rules, and it renews them when the kernel refuses the message. Without the kernel's
  `inet_diag`, which OpenWrt has as `kmod-inet-diag`, `/proc/net/tcp` names the owner of the port.
- **Domain sets** store 54-bit hashes with list bits in a memory-mapped file. Buckets stand for the first bits of a hash,
  so a domain takes about 5 bytes in sets of 200,000 domains, and one more when several lists share the set. A name that
  no list has matches such a set once in about 10 billion names. The secret seed keeps others from preparing such names.
- **The query log in memory** consists of encoded blocks of 16 KiB that need nothing from outside. The oldest block leaves
  as a whole. Full blocks never change, so statistics and searches share them and read without the lock that DNS needs. A
  block that leaves meanwhile stays in memory, outside `limits.log_memory`, until its last reader is done.
- **Lists that did not change** go from the previous domain set into the next one without being read. Hashes then keep the
  seed of that set, until no list can be taken over or the set is unreadable. The seed is random, stays in the private data
  directory and only has to be unknown to the authors of lists, so its age does not matter.
- **Downloaded lists** stay on disk as gzip, with the bytes that the server sent.
  The checksum of gzip also finds damage. A list that comes uncompressed is compressed with the fastest level.
- **On a RAM disk, no downloaded list stays**, unless the proxy is on, which reads rules of its own from it. There the text
  would take more memory than everything else together. Lists are downloaded and compiled one by one. The text
  goes while it is read and the hashes go while they are written, unless the set could exceed `limits.lists`. The next set
  takes all other lists from the one in use. The price is a download when a
  list is enabled again, changes between block and allow, or after an update of Tipiti that reads lists differently; until
  then the previous set stays, or the list is missing.
- **An update on a RAM disk leaves 4 MiB of memory free**, or it is refused and that list keeps its previous rules.
  Otherwise the kernel would end Tipiti, which would start again and run out of memory again, without DNS in between.
- **The query log on disk** (`queries-*.blocks`) has the same blocks, each with its length and a checksum. Every write is a
  block of its own, so a crash costs the last one at most. An entry takes 13 to 40 bytes instead of about 214 as JSON, and
  half of what `gzip` for each write would take. Files with JSON lines from older versions stay readable until the limit
  removes them. An older version ignores the new files after a downgrade: it does not show, count or delete them.
- **Compiled URL rules** are a memory-mapped file too. `adblock` does not check the offsets in it, and a checksum finds
  damage but no forgery, so the file is only as trustworthy as its place: a directory that only the proxy's user can enter,
  next to the CA key. The key of the file covers the lists, the user's rules, the resources, the included scriptlets and the
  program's version.
- **URL rules use two engines**, one for requests and one for page elements, built one after the other. This lowers the
  highest memory use of the proxy, which is at a build. The first engine also has the rules that make exceptions for page
  elements. The proxy asks it when a page adds elements and remembers nothing about visited pages: with a cache, a page
  could measure whether another site was visited before.
- **Bulk data of tunnels** stays in the kernel on Linux: `splice` moves it from one connection to the other through a pipe.
  A pipe that still holds data when its connection ends is closed and never used again, or the bytes of one user would
  reach another. There are at most 64 pipes, and fewer when the process may open less than 4,096 files. Without a pipe, or
  when the system or a system call filter refuses `splice`, the proxy copies the data as on other systems.
- **Steady streams in tunnels are collected** on Linux. A line slower than the machine delivers single packets, and each of
  them would wake the proxy. From about 33 Mbit/s it looks once a millisecond instead, which can delay data by one or two
  milliseconds. Requests and answers in turn do not count as steady, because each of them would have to wait.

## Dependencies

All licenses are compatible with GPL-3.0; `deny.toml` enforces the list, and CI fails on new ones.

| Crate | License | Used for | Alternative |
|---|---|---|---|
| `tokio` | MIT | Asynchronous I/O | Threads; too much memory per connection |
| `hyper`, `h2`, `hyper-util` | MIT | HTTP | None of comparable maturity |
| `rustls`, `tokio-rustls` | Apache-2.0, ISC or MIT | TLS | OpenSSL; harder to build statically |
| `aws-lc-rs` | ISC and Apache-2.0 | Cryptography | `ring`; no post-quantum key exchange |
| `quinn`, `quinn-udp` | MIT or Apache-2.0 | DNS over QUIC, batched UDP | Leaving out QUIC, as the minimal build does |
| `webpki-roots` | CDLA-Permissive-2.0 | Public authorities | The system's store; often missing on routers |
| `adblock` | MPL-2.0 | URL and cosmetic rules, only in the proxy | Own engine; years of compatibility work |
| `lol_html` | BSD-3-Clause | Streaming HTML changes | Parsing whole pages in memory |
| `encoding_rs` | (Apache-2.0 or MIT) and BSD-3-Clause | Character sets, already part of `lol_html` | None |
| `rcgen`, `x509-parser` | MIT or Apache-2.0 | Certificates | Own encoder |
| `qrcodegen` | MIT | QR code of the enrollment page | Leaving it out |
| `flate2` | MIT or Apache-2.0 | gzip | None |
| `memchr` | MIT or Unlicense | Ends of lines in lists; already part of `adblock`, `rcgen` and others | The standard library, a tenth more instructions for a list |
| `memmap2`, `xxhash-rust`, `hashbrown`, `arc-swap` | MIT, Apache-2.0, BSL-1.0 | Domain sets, compiled URL rules, cache, shared state | Standard library, slower or larger |
| `toml`, `toml_edit`, `serde`, `serde_json` | MIT or Apache-2.0 | Configuration and API | None |
| `if-addrs`, `socket2`, `libc`, `windows-sys` | MIT, BSD-3-Clause or Apache-2.0 | System interfaces | Own bindings |
| `utoipa` | MIT or Apache-2.0 | OpenAPI; not part of the program | Writing the description by hand |
| `preact` | MIT | Panel | Svelte, React |
