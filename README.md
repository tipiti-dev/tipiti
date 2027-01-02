# Ampulex

A small, self-hosted filter for a whole network. Ampulex answers DNS queries, blocks ads and trackers with ordinary filter
lists, and has a control panel for every setting. An optional proxy filters connections and, on devices you choose,
inspects HTTPS to block single URLs, hide page elements and run scriptlets.

Everything is one program. DNS needs about 16 MiB of memory with 500,000 blocked domains, and nothing you leave off runs.
[Compared with AdGuard Home, Pi-hole, Blocky and other proxies](docs/comparison.md), it needs the least memory and CPU in
almost every measurement.

## Start

The [releases](https://github.com/ampulex-dev/ampulex/releases) have programs for Linux on x86-64 and ARM64 and for Windows.
Until the first one is published, [build Ampulex yourself](#build).

**Linux with systemd**

```sh
curl -fsSL https://raw.githubusercontent.com/ampulex-dev/ampulex/main/packaging/get.sh | sudo sh
```

[This script](packaging/get.sh) downloads the newest release, compares its checksum and runs the installer in it, which
prints the address for the setup and, if a firewall is in the way, the commands that open it. Run it again to upgrade.
To do the same by hand, extract the archive and run `sudo ./install.sh` in its directory.

**Docker**

```sh
docker run -d --name ampulex --restart unless-stopped \
  -p 53:53/udp -p 53:53/tcp -p 8053:8053 -p 8080-8082:8080-8082 \
  -v ampulex-config:/etc/ampulex -v ampulex-data:/var/lib ghcr.io/ampulex-dev/ampulex
docker logs ampulex
```

Until the first stable release, add the version of a candidate to the image, such as `:0.1.0-rc.1`.

Or with [`compose.yaml`](packaging/compose.yaml) in the current directory: `docker compose up -d`.

If port 53 is already in use, as on Ubuntu and Fedora, where systemd-resolved listens on 127.0.0.53, publish it on the
address of the server only: `-p 192.168.1.2:53:53/udp -p 192.168.1.2:53:53/tcp`.

**Windows**, as a service: extract the archive, then in its directory, in a terminal of an administrator:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

To only try it, run `ampulexd.exe` in a terminal. Configuration and data are in `C:\ProgramData\Ampulex`.

**OpenWrt**: the package in [`packaging/openwrt`](packaging/openwrt/ampulex) contains DNS, lists, API and command line, and
`ampulex-panel` adds the panel. By default dnsmasq keeps port 53. For policies per device, [give Ampulex that port](docs/configuration.md#openwrt).

To check a download, `gh attestation verify <file> --repo ampulex-dev/ampulex` shows that this repository built it.

The installer or the daemon prints an address with a one-time token. Open it, choose a password, and point your router's DHCP settings or a
device at the server's address. The panel's certificate is self-signed, so browsers warn once.

## What it does

- **DNS upstreams** over UDP, TCP, TLS, HTTPS and QUIC, in pools with five strategies. By default the best upstream is
  asked first and a second one only when it is unusually slow. Domains can have their own pool that is never left,
  and a policy can use another pool than the network.
- **Lists** in hosts, domain and AdBlock syntax. Every blocked query shows the list and rule responsible.
- **Encrypted DNS for devices**, off by default: DNS over TLS and DNS over HTTPS. See
  [docs/configuration.md](docs/configuration.md#encrypted-queries).
- **Policies per device**, by address, network or MAC address. They can block well-known services such as YouTube by name,
  or every name that is not allowed, and change by [time of day](docs/configuration.md#schedules).
- **Two instances** on two machines, so that the network has DNS while one of them restarts or fails. Pair them with a code,
  and both filter with the settings of the first. See [docs/configuration.md](docs/configuration.md#two-instances).
- **Listening** on loopback, the local network, everything, or chosen interfaces and addresses. It follows address changes.
- **Limits** for every cache, log and queue, with current use beside each one in the panel.
- **Proxy**, off by default: an explicit proxy with automatic configuration, or transparent on a Linux router. A page for
  devices to install the certificate comes with it. See [docs/proxy.md](docs/proxy.md).
- **API** with an [OpenAPI description](crates/ampulex-protocol/openapi.json), and the `ampulex` command. Live logs and
  statistics need no extra service. Prometheus can read [metrics](docs/configuration.md#metrics), and
  a syslog server can get a [copy of the query log](docs/configuration.md#sending-it-to-a-log-server).

| Level | Filters by | Needs on the device |
|---|---|---|
| `dns` | Domain | DNS setting, usually through DHCP |
| `connection` | Server name of proxied connections | Proxy setting, or a router in transparent mode |
| `inspect` | URL, page elements, scriptlets | The same, and the certificate of this server |

The configuration is one TOML file, by default `/etc/ampulex/ampulex.toml`. The panel edits the same file and keeps your
comments. [docs/configuration.md](docs/configuration.md) lists every setting.

## Build

Needs Rust and, for the panel, [Bun](https://bun.sh).

```sh
cd ui && bun install && bun run build && cd ..
cargo build --release -p ampulexd -p ampulex-cli
```

The installers take the directory with the programs: `sudo packaging/systemd/install.sh target/release`, or
`packaging\windows\install.ps1 target\release`. The image is `docker build -f packaging/Dockerfile -t ampulex .`

`cargo build --release -p ampulexd --no-default-features` leaves out the proxy, the panel, QUIC and DNS over HTTPS.
With `AWS_LC_SYS_NO_JITTER_ENTROPY=1` in the environment, as in the OpenWrt package, that build also starts with a tenth of
the CPU time, see "Randomness" in the [design decisions](docs/decisions.md). `CARGO_PROFILE_RELEASE_OPT_LEVEL=z`, which
OpenWrt sets for all packages, makes the program a third smaller.

## Documentation

- [Configuration](docs/configuration.md), with how to [back up and move](docs/configuration.md#back-up-and-move)
- [Proxy, certificate and transparent mode](docs/proxy.md)
- [Devices on Tailscale and WireGuard](docs/vpn.md)
- [Design decisions and dependencies](docs/decisions.md)
- [Design of the control panel](docs/design.md)
- [What is verified, and what is not yet](docs/acceptance.md)
- [Contributing](CONTRIBUTING.md) and [reporting security problems](SECURITY.md)

## The name

*Ampulex* is a genus of wasps that hunt cockroaches. The best known, the emerald cockroach wasp (*Ampulex compressa*), finds
them where they hide, stings them so that they stop running, and leads them away by an antenna. It is small, works alone and
leaves everyone else in the house in peace, which is what this program tries to do with ads and trackers.

## License

[GPL-3.0](LICENSE). The `ampulex-protocol` crate, which describes the API, is MIT or Apache-2.0.
