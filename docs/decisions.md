# Decisions

## Planned and built

| Planned | Built | Reason |
|---|---|---|
| `hickory` for DNS | Own message parser and transports on `rustls`, `h2` and `quinn` | The core forwards messages almost unchanged. A cached or blocked answer needs no allocation, and memory stays far below the budget. The parser is tested with mutated messages. |
| `rama` for the proxy | `hyper` and `tokio-rustls` | Both are needed anyway for the API and upstreams. |
| `axum`, `rust-embed` | `hyper` with a route table | The table also generates the OpenAPI description. |
| React | Preact 11 | Same programming model at a fraction of the size: the whole panel is 46 KB compressed. |
| SQLite for logs | Encoded blocks in segments | Appends and deletes whole files; reads only on request. No C library, no write amplification on flash. |
| `ring` | `aws-lc-rs` | rustls prefers it, and it supports post-quantum key exchange. Costs about 1 MB. |
| TPROXY | `redirect` in nftables | One table and no policy routing, so there is less to clean up. The original address comes from connection tracking. |
| Argon2 for the password | PBKDF2-SHA256, 600,000 rounds | Argon2 needs tens of megabytes per login, more than the whole daemon uses. |
| Non-root container | Root supervisor that splits into two users | One non-root user could not protect the CA key from the DNS process. `docker run --user 953` still works, without that protection. |

Built as decided at the start: DNS and proxy in one product, `hedged` by default, one full build with runtime switches, a
minimal OpenWrt build, configurable limits, and an enrollment page served by Ampulex.

## Choices worth knowing

- **DNSSEC** is validated by the upstream. Ampulex passes the results on and does not retry a bogus answer elsewhere.
- **SERVFAIL** gives way to an expired answer, as when no upstream can be reached. First, the upstreams that sent it are
  asked again without validation, because many do not say why they fail. If one then has an answer, its validation failed,
  and the expired answer stays unused.
- **A recently expired address** is sent at once and refreshed afterwards (`dns.cache.stale_first`), so that the first
  client after a TTL ran out does not wait for the upstream. Only one client gets it, with a TTL of 30 seconds. The others
  wait for the refresh, up to the 400 ms after which every expired answer is used, so they notice a validation that fails
  now. Names with a route, names that had no IPv4 address and records such as TXT always wait.
- **Failures are remembered** for 5 seconds (RFC 9520), so that a name that cannot be resolved does not reach the upstreams
  with every retry. Only a name without an expired answer is affected, and not one that no upstream replied for.
- **The pool of a policy is part of the key of an answer** in the cache, among the queries in progress and among the
  remembered failures. An answer of the first pool, or for a name with a route, has the key and the size that it had
  without this. One of another pool takes 4 bytes more.
- **Paired instances** share settings in one direction. Changes on both sides would need rules for conflicts, which nobody
  wants to think about at home. The second instance fetches, so the first needs no address of it, and one that was off
  catches up. The API refuses a change of a shared setting on the second instead of passing it on, so it is always clear
  where a setting lives. Defaults are left out of what is sent: two versions then agree until someone uses a new setting.
  The connection has its own certificate, chosen by server name on the port of the panel. It never changes, while the one of
  the panel is replaced or can be turned off. No other port has to be opened, and no CA key leaves its machine: the first
  instance signs an intermediate certificate for a key that the second made.
- **A shared address** moves between two instances with a rule of a few lines in place of VRRP. Both know each other already,
  and what each says every second decides: the preferred one that is able has the address, and nobody takes it before the
  other has released it. The supervisor sets it for 10 seconds at a time, so an instance that is killed or hangs cannot
  keep it. Listeners follow, as with every change of addresses.
- **Two proxies** are divided by the automatic proxy configuration, because browsers already go on to the next proxy in it.
  A balancer in front would be one more machine that can fail. Sites are divided by name and not by connection, so that a
  login does not change its address in the middle.
- **A clock that is behind** does not stop encrypted upstreams or list downloads. Routers and small boards start with an old
  date after a power cut, and correcting it needs DNS. Authorities do not issue certificates for the future, so Ampulex checks
  a chain that is not valid yet at the time from which it is, and never at a time before this was written. Wrong names still
  fail, and so do expired certificates, except one that ended later than that while the clock is behind.
- **Encrypted Client Hello** keys are removed from DNS answers for devices at level `connection` or `inspect`; otherwise the
  proxy could not see the server name. Devices at level `dns` keep them.
- **Discovery of encrypted resolvers** (`resolver.arpa`, RFC 9462) gets an answer without data. The upstream would name its
  own endpoints, and clients that go there are no longer filtered.
  The same holds with Ampulex's own encrypted DNS turned on. A client that follows such a designation checks that the
  certificate covers the address it asked, and public authorities issue none for private addresses, so devices are given
  the name by hand.
- **A backup** is made by a command of its own and not by the panel, because the process that serves the panel must not read
  the key of the CA. Started as root, the command takes the rights of the account that owns a directory while it reads or
  writes there, so links that a compromised process left there lead nowhere new. It takes every file that it does not know to
  be made again, so a new feature cannot be forgotten. Ampulex does not encrypt the file, because `age` and GPG do that
  well, and makes none by itself. The archive is `tar` in gzip, written by 200 lines instead of a dependency.
  Builds for routers leave the commands out: they take about 110 KB there, and `tar` copies the one directory that matters.
- **Encrypted DNS** shares the connection limits of plain DNS over TCP, and a connection over HTTPS has at most 32 streams
  and 256 KiB of answers that its client has not taken. One that leaves an answer for 10 seconds is closed. A connection
  costs a token of the rate limit before the TLS handshake, which can need a signature.
  A device is known by its address, so there are no names or paths for single devices. Only `/dns-query` exists, without
  cookies and CORS headers. An answer is padded to blocks of 468 bytes (RFC 8467) when the query was padded. Builds without
  the default features leave out DNS over HTTPS: it adds HTTP server code, while DNS over TLS adds almost nothing.
- **Certificates for inspected hosts use P-256**, because the proxy signs every handshake with that key and P-384 needs
  several times the work. P-256 has a strength of 128 bits, like the X25519 key exchange, and is common on public sites.
  Root and intermediate stay on P-384. The key is new at each start and never written to disk.
- **Randomness** for keys comes from the system. aws-lc also gathers some from the timing of the CPU, which takes nine
  tenths of the CPU time at startup. The OpenWrt package is built without that: OpenWrt starts `urngd`, which feeds the
  kernel from the same kind of source, before anything else, and the kernel gives out nothing until it has enough. CPUs with
  `RDRAND` or `RNDR` still add theirs. Builds with the proxy keep the second source, because they create the key of a CA.
- **The proxy never connects** to loopback, link-local or this server's own addresses, so it is no way to reach services
  that listen only locally.
- **Invalid origin certificates**: Ampulex connects to the origin first. If the certificate is not valid, it passes the
  connection through, and the browser shows the original error.
- **Own certificate authorities** (`server.extra_authorities`) count for upstreams and list downloads, not for sites behind
  the proxy. There, every inspected device would accept them through Ampulex's CA, also one that never installed them. They
  only add to the public ones, and nothing turns the check of certificates off.
- **TLS sessions with origins** are kept in memory for the 128 hosts used last, with 256 tickets for all of them together.
  All inspected devices share them, so a site can tell by a ticket that two connections come through the same proxy, even
  if they belong to two devices. The common public address shows the same in most homes, and a store for each device would
  need more memory and more full handshakes. A TLS 1.3 ticket is used once, as RFC 8446 recommends.
- **HTTP/2 origins may send 1 MiB per stream and 2 MiB per connection ahead of the client**, or a quarter of that while
  less than 256 MiB of memory are free (`proxy.download_buffer`). With a round trip of
  100 ms, one stream reaches 53 Mbit/s instead of 15 with 256 KiB and 1 MiB. Slow clients can make the proxy hold that
  much: 35 MiB for 32 connections with one stalled download each, and 3 MiB for one connection with 32. Origins that send
  small frames, such as nginx with 8 KB, make it almost twice as much, because of the buffers around them. A larger
  connection window makes no single download faster. Twice the stream window doubles the speed and the 35 MiB. Windows
  that adapt to the path are faster still, but may grow to 16 MiB per connection.
- **Changed pages are sent as `private, no-cache`** without validators, so the browser asks again each time and can
  still show them when the user goes back. `no-store` would prevent the latter.
- **A blocked name is blocked in the proxy too**, whatever the device's level, because the proxy resolves names for it.
- **The redirection of transparent mode is renewed every second**, so the supervisor sends the two messages to the kernel
  itself: one transaction that restarts the timeout, and the question who listens on the proxy's port. `nft` still
  installs and removes the rules, and it renews them when the kernel refuses the message. Without the kernel's
  `inet_diag`, which OpenWrt has as `kmod-inet-diag`, `/proc/net/tcp` names the owner of the port.
- **Domain sets** store 54-bit hashes with list bits in a memory-mapped file. Buckets stand for the first bits of a hash,
  so a domain takes about 5 bytes in sets of 200,000 domains, and one more when several lists share the set. A name that
  no list has matches such a set once in about 10 billion names. The secret seed keeps others from preparing such names.
- **The catalog of services** is built in at a fixed version, so it works offline and changes what is blocked only with an
  update of the program. It is compressed to 14 KB in the program and read only when a policy names services or the panel
  asks. All 150 services together take less than 64 KiB of memory for a policy. `bun run services` in `ui` takes a new
  version: it treats the download as untrusted, leaves out rules that Ampulex cannot apply, and names them in
  `crates/ampulex-policy/src/services.txt`, whose diff is read before a commit. The data is GPL-3.0, so it stays out of
  `ampulex-protocol`. That crate checks only the form of an id, and the daemon warns about unknown ones.
- **Time zones** are a table of 597 names with the POSIX rule that each has now, 8.6 KB in the program. Minimal systems
  such as OpenWrt have no zone files, and schedules need no times of the past. `bun run time-zones` in `ui` takes a new version
  of the IANA database and names the zones in `crates/ampulex-protocol/src/time_zones.txt` that do not follow their rule yet.
- **Schedules** change which policy counts only when a time begins or ends. The daemon reads the clock and tells
  `ampulex-policy`, so a query looks up its policy as before. Only answers for devices with a schedule need the time, to
  limit their TTL. The release date of the time zone table is the earliest time that a clock can show: it is the same in
  each build of a version.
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
  goes while it is read and the hashes go while they are written, unless the set could exceed `limits.lists` or the limit for regular expressions. The next set
  takes all other lists from the one in use. The price is a download when a
  list is enabled again, changes between block and allow, or after an update of Ampulex that reads lists differently; until
  then the previous set stays, or the list is missing.
- **An update on a RAM disk leaves 4 MiB of memory free**, or it is refused and that list keeps its previous rules.
  Otherwise the kernel would end Ampulex, which would start again and run out of memory again, without DNS in between.
- **The query log on disk** (`queries-*.blocks`) has the same blocks, each with its length and a checksum. Every write is a
  block of its own, so a crash costs the last one at most. An entry takes 13 to 40 bytes instead of about 214 as JSON, and
  half of what `gzip` for each write would take. After a start, the log in memory and the counts of the last day are
  filled from these files while DNS already answers. The counts stay empty if the log lacks queries of any
  device because of `log.queries` or a policy: too low for some devices would look like a quiet day.
- **The query log goes to other systems over syslog**, because most log servers take it, also through a program in between.
  Loki and Elastic each want their own format over HTTP. The content is JSON with the field names of the API and written in
  ASCII, as RFC 5424 wants a byte order mark before other text, which JSON parsers refuse. Entries missed during an outage
  are only counted: to send them later, Ampulex would have to remember what arrived, and syslog does not say. The minimal
  build can do this too, as routers have the least room for a log of their own. It adds 57 KB there.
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
| `regex-automata` | MIT or Apache-2.0 | Regular expressions in lists and own rules; already part of `adblock` | `regex-lite`; its time grows with every rule |
| `memmap2`, `xxhash-rust`, `hashbrown`, `arc-swap` | MIT, Apache-2.0, BSL-1.0 | Domain sets, compiled URL rules, cache, shared state | Standard library, slower or larger |
| `toml`, `toml_edit`, `serde`, `serde_json` | MIT or Apache-2.0 | Configuration and API | None |
| `if-addrs`, `socket2`, `libc`, `windows-sys` | MIT, BSD-3-Clause or Apache-2.0 | System interfaces | Own bindings |
| `utoipa` | MIT or Apache-2.0 | OpenAPI; not part of the program | Writing the description by hand |
| `preact` | MIT | Panel | Svelte, React |
| `happy-dom` | MIT | Tests of panel components; not part of the program | `linkedom`; smaller, but it lacks much of how forms and events behave |
