# Configuration

One TOML file holds every setting: `/etc/tipiti/tipiti.toml`, or `C:\ProgramData\Tipiti\tipiti.toml` on Windows. The panel,
the API and `tipiti set` edit it and keep comments and order. A change is checked as a whole: if anything is invalid or
cannot start, the running configuration stays. After editing by hand, use `tipiti reload` or `systemctl reload tipitid`.
`tipitid check` only validates the file.

You only need to write what differs from the defaults.

## Defaults

```toml
[server]
name = "Tipiti"
workers = 0

[dns]
bind = ["loopback", "lan"]
port = 53
allow = ["private"]
rate_limit = 200
bootstrap = ["9.9.9.9", "1.1.1.1", "2620:fe::fe"]
timeout_ms = 5000
local_names = ["lan", "local", "internal", "home.arpa", "localhost", "onion", "invalid", "test"]
block_ipv6 = false
keep_browsers_local = true
route = []
record = []

[dns.cache]
min_ttl = 0
max_ttl = 86400
negative_ttl = 900
stale = 86400
prefetch = true

[dns.block]
mode = "null"
addresses = []
ttl = 60

[[dns.pool]]
name = "main"
strategy = "hedged"
upstreams = ["https://dns.quad9.net/dns-query", "https://cloudflare-dns.com/dns-query"]
fallback = "reserve"

[[dns.pool]]
name = "reserve"
strategy = "strict"
upstreams = ["tls://9.9.9.9", "tls://1.1.1.1"]

[filter]
enabled = true
update_hours = 24
rules = []

[[filter.list]]
id = "adguard-dns"
name = "AdGuard DNS filter"
url = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"
enabled = true
kind = "block"

[limits]
dns_cache = "5MiB"
lists = "16MiB"
list_download = "48MiB"
log_memory = "1MiB"            # about 55,000 to 75,000 entries
log_disk = "0"
tcp_connections = 256
inflight = 2048

[log]
queries = "all"
anonymize = false
full_urls = false

[panel]
enabled = true
bind = ["loopback", "lan"]
port = 8053
allow = ["private"]
tls = "auto"
cert = ""
key = ""
hosts = []
session_hours = 168

[proxy]
enabled = false
bind = ["loopback", "lan"]
port = 8080
max_connections = 512
body_buffer = "1MiB"
over_limit = "passthrough"
default_level = "connection"
exclude = []
default_exclusions = true
cosmetics = true
scriptlets = true

[enroll]
enabled = true
bind = ["loopback", "lan"]
port = 8081
test_port = 8082

[transparent]
enabled = false
interfaces = []
port = 8443
```

## Where to listen

`bind` lists accept these values, in any combination. Tipiti follows changes of addresses, such as a new DHCP lease.

| Value | Listens on |
|---|---|
| `localhost` | `127.0.0.1` and `::1` |
| `loopback` | Every address of the loopback interface |
| `lan` | Every private address of this machine |
| `all` | Everything, now and later |
| `if:eth0` | The addresses of one interface |
| `192.168.1.2` | One address |

`dns.allow` and `panel.allow` say which clients get an answer: `private`, `onlink` (networks attached to this machine),
`any`, or a network such as `203.0.113.0/24`. The proxy follows `dns.allow`.

## DNS

**Upstreams** are URLs: `udp://9.9.9.9`, `tcp://`, `tls://`, `https://dns.quad9.net/dns-query`, `quic://`. The long form
pins addresses, which avoids the bootstrap lookup, and sets a weight:

```toml
[[dns.pool]]
name = "main"
strategy = "weighted"
fallback = "reserve"
upstreams = [
    "quic://dns.adguard-dns.com",
    { url = "https://dns.quad9.net/dns-query", addresses = ["9.9.9.9"], weight = 3 },
]
```

| Strategy | Behavior |
|---|---|
| `hedged` | The best upstream first; a second one when the answer takes unusually long |
| `strict` | In the listed order; the next one only after a failure |
| `weighted` | Random, in proportion to the weights |
| `parallel` | All at once; the first answer wins |
| `sticky` | Each client keeps its upstream |

The `fallback` pool gets a query when no upstream of the first pool answers within half of `dns.timeout_ms`. After several
failures, queries go to the fallback at once until the first pool works again.

**Routes** send domains to another pool. With `fallback = "none"`, these names never leave that pool, even when it is down:

```toml
[[dns.route]]
domains = ["corp.example", "168.192.in-addr.arpa"]
pool = "office"
fallback = "none"
```

**Records** answer locally. The value is an address or another name; `*.` covers all subdomains:

```toml
[[dns.record]]
name = "*.apps.lan"
value = "192.168.1.3"
```

`dns.block.mode` is `null` (`0.0.0.0` and `::`), `nxdomain`, `nodata`, `refused` or `address` with `addresses`.

## Lists, policies and devices

List URLs are `https://`, `http://` or a file path. `kind = "allow"` makes a list of exceptions. A download that fails, is
damaged or exceeds `limits.list_download` leaves the previous version active and shows a warning. A saved list that lost its
end, for example in a power loss, is downloaded again at the next start or change. Removing a list deletes its file; a
disabled list keeps it, except on a RAM disk.

The most specific source decides: the policy's own domains, then `filter.rules`, then the lists.

```toml
[filter]
rules = ["ads.example.com", "@@||shop.example.com^"]

[[policy]]
name = "kids"
blocking = true
lists = ["adguard-dns"]        # empty: all lists
block = ["video.example"]
allow = ["school.example"]

[[device]]
id = "tablet"
name = "Tablet"
match = ["192.168.1.40", "aa:bb:cc:dd:ee:ff"]
policy = "kids"
level = "connection"           # dns, connection or inspect
```

A policy named `default` applies to every device without one. Networks are valid in `match`, but not for `inspect`.

## Limits

Sizes are written as `256KiB`, `8MiB` or `1GiB`. Each limit has a minimum, so that DNS cannot be made unusable.

| Setting | When it is reached |
|---|---|
| `limits.dns_cache` | Names that were not used lately leave |
| `limits.lists` | The previous lists stay, with a warning |
| `limits.log_memory`, `limits.log_disk` | The oldest entries leave |
| `limits.tcp_connections` | New TCP connections close at once; UDP is not affected. One client gets a quarter |
| `limits.inflight` | New queries get SERVFAIL |
| `proxy.max_connections` | `over_limit`: connect without filtering, or refuse. One client gets half |
| `proxy.body_buffer` | The rest of that page passes unchanged |

With lists on a RAM disk, as on OpenWrt, an update also has to leave 4 MiB of memory free. If it cannot, the list
keeps its previous rules, with a warning, and Tipiti tries again after a minute, then after twice the time up to 6 hours.
Other lists are still updated.

DNS never waits for the disk log. If the disk is so slow that more than 1 MiB of entries waits for it (or a quarter of
`limits.log_disk`, if that is less), new entries are not written to it, and Tipiti prints how many.

`tipitid --profile minimal|standard|full` chooses initial limits on the first start.

## Panel access

`panel.tls` is `auto` (HTTPS, and plain HTTP from this machine only), `required`, or `off` behind a reverse proxy that adds
HTTPS. `cert` and `key` are PEM files; without them Tipiti creates a certificate. A host name other than the machine's own
addresses has to be in `panel.hosts`.

A forgotten password: `echo 'new password' | sudo tipitid set-password`, then restart.

## Files

| Path | Option, variable | Content |
|---|---|---|
| `/etc/tipiti/tipiti.toml` | `--config`, `TIPITI_CONFIG` | Configuration |
| `/var/lib/tipiti` | `--data`, `TIPITI_DATA` | Password hash, API tokens, lists, logs |
| same | `--cache`, `TIPITI_CACHE` | Another place for lists and logs, such as a RAM disk |
| `/var/lib/tipiti-proxy` | `--proxy-data`, `TIPITI_PROXY_DATA` | Certificate authority, compiled URL rules |
| `/usr/share/tipiti/panel` | `--panel`, `TIPITI_PANEL` | Panel files for builds without an embedded panel |
