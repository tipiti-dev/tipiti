# Configuration

One TOML file holds every setting: `/etc/ampulex/ampulex.toml`, or `C:\ProgramData\Ampulex\ampulex.toml` on Windows. The
panel, the API and `ampulex set` edit it and keep comments and order. A change is checked as a whole: if anything is
invalid or cannot start, the running configuration stays. After editing by hand, use `ampulex reload` or `systemctl reload
ampulexd`. Until then the panel and the API save nothing, so that the edit is not lost. `ampulexd check` only validates
the file. A symbolic link to the file stays a link, and the user `ampulex` must be able to write to the file that it leads
to. Under the systemd unit, the directory of that file also needs a `ReadWritePaths=` line (`systemctl edit ampulexd`),
and it cannot be below `/home`. The file keeps its mode, so `chmod 600` stays. A file that cannot be replaced, such as one
mounted into a container on its own, is written in place.

You only need to write what differs from the defaults.

## Defaults

```toml
[server]
name = "Ampulex"
workers = 0
extra_authorities = []
time_zone = ""                 # for the schedules of policies

[dns]
bind = ["loopback", "lan"]
port = 53
allow = ["private"]
rate_limit = 200
rate_limit_exempt = []
bootstrap = ["9.9.9.9", "1.1.1.1", "2620:fe::fe"]
timeout_ms = 5000
local_names = ["lan", "local", "internal", "home.arpa", "localhost", "onion", "invalid", "test"]
block_ipv6 = false
keep_browsers_local = true
block_private_relay = true
rebind_protection = false
rebind_exceptions = []
route = []
record = []

[dns.encrypted]
tls = false
tls_port = 853
https = false
https_port = 443
cert = ""                      # empty: the certificate of the panel
key = ""

[dns.cache]
min_ttl = 0
max_ttl = 86400
negative_ttl = 900
stale = 86400
stale_first = true
stale_first_for = 3600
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
upstreams = [
    { url = "tls://dns.quad9.net", addresses = ["9.9.9.9", "2620:fe::fe"] },
    { url = "tls://one.one.one.one", addresses = ["1.1.1.1", "2606:4700:4700::1111"] },
]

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
keep_days = 0
exclude = []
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
download_buffer = "auto"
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
redirect_dns = false
dns_exempt = []

[pair]
prefer = "auto"
other_share = 0
dhcp = true
```

## Where to listen

`bind` lists accept these values, in any combination. Ampulex follows changes of addresses, such as a new DHCP lease.

| Value | Listens on |
|---|---|
| `localhost` | `127.0.0.1` and `::1` |
| `loopback` | Every address of the loopback interface |
| `lan` | Every private address of this machine |
| `all` | Everything, now and later |
| `if:eth0` | The addresses of one interface |
| `192.168.1.2` | One address |

A change that would leave a service without any address is refused. At a start, Ampulex waits for the address, for example
until a VPN is up, and the overview page shows what cannot listen.

`dns.allow` and `panel.allow` say which clients get an answer: `private`, `onlink` (networks attached to this machine),
`any`, or a network such as `203.0.113.0/24`. The proxy follows `dns.allow`.

`private` is loopback, link-local, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and unique-local IPv6. The IPv4
addresses that Tailscale gives its devices, `100.64.0.0/10`, are not part of it, and `onlink` does not cover them either.
For the same reason, `lan` does not listen on the IPv4 address that this machine has in Tailscale. To answer these devices,
set both under `dns`, or turn on **Answer devices on Tailscale** on the DNS page, which does the same:

```toml
[dns]
bind = ["loopback", "lan", "if:tailscale0"]
allow = ["private", "100.64.0.0/10"]
```

The IPv6 addresses of Tailscale are private, so the defaults already include them, for the panel too. [vpn.md](vpn.md) is
the guide for Tailscale and WireGuard.

`dns.rate_limit` is the number of queries per second for each client; an IPv6 network of the size `/64` counts as one. A
router or server that forwards for many devices is a single client to Ampulex. `dns.rate_limit_exempt` takes its address or
network, such as `["192.168.1.2", "fd00:1::/64"]`. Queries over loopback never have a limit.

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
| `sticky` | Each device keeps its upstream. Ampulex knows it by its MAC address if it can tell, otherwise by its address |

Ampulex tries the addresses of an upstream in the listed order and does not wait for a slow one before it starts the
next. The default `reserve` pool has an IPv4 and an IPv6 address for each server, so that it works on either network.

The `fallback` pool gets a query when no upstream of a pool answers within half of `dns.timeout_ms`. After several
failures, queries go to the fallback at once until the pool works again. Ampulex tests an upstream with a question
about the root of the DNS. The first pool and those of [policies](#lists-policies-and-devices) have to answer it. For
other pools any reply counts, because servers for single zones refuse the question.

**`server.extra_authorities`** names PEM files with certificate authorities of your own, for encrypted upstreams and lists
on servers at home:

```toml
[server]
extra_authorities = ["/etc/ampulex/home-ca.pem"]
```

They count in addition to the public authorities, and a certificate still needs the right name and must not have expired.
The user `ampulex` must be able to read the files, up to 16 of at most 1 MiB each; under the systemd unit they cannot be
below `/home`. A file that cannot be used is refused when you add it. If one stops loading later, its previous version
stays in use until a restart. A start leaves it out, so that DNS works. The panel names it in both cases. Changed files
are read again within an hour, or at once with `ampulex reload`. This is not for sites that inspected devices visit: one
with a private certificate is passed through, and the browser checks it.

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

A record comes before blocking, in the proxy too. It says where its name leads: Ampulex answers A and AAAA queries from
it, and HTTPS and SVCB queries get no data, so that no other address gets past it. Other types, such as MX and TXT, are
asked upstream for the name, unless the name stays on this network, as one without a dot does unless a route names it. A
name with a record always exists, so it gets an answer without data instead of "no such name". Reverse lookups find the
names of exact records, not of wildcards. A name may lead to another name with a record, over up to eight such steps.
Aliases that go in a circle, and longer chains, give an answer without addresses.

`dns.cache.stale_first` sends an address that expired at most `dns.cache.stale_first_for` seconds ago to the first client
that asks, with a TTL of 30 seconds, and refreshes it afterwards. That client does not wait for the upstream only because
a TTL ran out, but it can get the old address of a site that moved. Others wait for the refresh. So do queries for names
with a route, names that had no IPv4 address, and records that are not for connecting, such as TXT.

`dns.cache.stale` is how long an expired answer may be used at all: by everybody when the upstream takes more than 400 ms or
is down, and first for one client as above. With `0`, neither happens.

`dns.block_ipv6` answers AAAA queries without data and removes the IPv6 hints from HTTPS and SVCB answers.

**Services with their own DNS** ask the network first. `dns.keep_browsers_local` keeps Firefox on Ampulex, unless its user
turned on DNS over HTTPS. `dns.block_private_relay` tells Apple devices that iCloud Private Relay is not available. With
`false`, those that use it are no longer filtered in Safari.

**`dns.rebind_protection`** refuses public names that lead to an address of the local network, with which a web page could
reach your router or other devices (DNS rebinding). It is off by default, because some services use such names on purpose:
Plex, for example, or a public name for a server at home. Names with a route or record still work, and
`dns.rebind_exceptions` takes other domains, with their subdomains:

```toml
[dns]
rebind_protection = true
rebind_exceptions = ["plex.direct", "home.example.com"]
```

A mail server that uses DNS blocklists needs their zones there, such as `zen.spamhaus.org`. They say "listed" with an
address like `127.0.0.2`, and without it every sender looks clean.

The query log shows a refused name as blocked, with the address. `0.0.0.0` or `::` usually means that the upstream server
blocked the name. Exceptions to blocking and a pause do not turn this off. Addresses of Tailscale (`100.64.0.0/10`) count
as local, too. The protection cannot know which public IPv6 addresses belong to your network.

`dns.block.mode` is `null` (`0.0.0.0` and `::`), `nxdomain`, `nodata`, `refused` or `address` with `addresses`.

## Encrypted queries

Ampulex can also answer over DNS over TLS and DNS over HTTPS, so that others on the network cannot read the queries. Both
are off until you turn them on, listen on the addresses of `dns.bind`, and follow the same access list, rate limit,
connection limits, policies and query log as plain DNS. A new connection counts against the rate limit like a query.
Turning one off closes its connections. A device is known by its address here too.

```toml
[dns.encrypted]
tls = true                     # DNS over TLS on port 853
https = true                   # DNS over HTTPS on port 443, at /dns-query
cert = "/etc/ampulex/dns.pem"   # the full chain
key = "/etc/ampulex/dns.key"
```

Without `cert` and `key`, Ampulex uses the certificate of the panel: `panel.cert` and `panel.key`, or else its self-signed
one. Most clients accept only a certificate of a public authority, issued for the name that they are given. Get one for a
name of your own, for example from Let's Encrypt with a DNS challenge, and let that name lead to this server in your
network with a `[[dns.record]]`. Renewed files are loaded within an hour, without a restart. An idle connection is closed
after 10 seconds, and clients open a new one, which costs little because they resume the session.

If another web server has port 443, choose another `https_port`. Do not set `dns.allow` to `any` to reach Ampulex from
outside your network, because that opens plain DNS to everyone too; use a VPN.

**Android** (9 and later): turn on `tls`, then under Settings, Network & internet, Private DNS, give the name of the
certificate. Android uses port 853 only. It accepts no self-signed certificate there, and a phone with a public server as
its Private DNS skips the filter. Left on "Automatic", Android uses DNS over TLS with the DNS server of the network when
port 853 answers, and then does not check the certificate.

**Browsers**: turn on `https` and enter `https://dns.example.com/dns-query`, with your name. Firefox has it under Privacy &
Security, DNS over HTTPS; Chrome and Edge under Security, Use secure DNS.

**iOS and macOS** have no setting to type this in. A configuration profile with a DNS settings payload sets it: the
protocol `TLS` with `ServerName`, or `HTTPS` with `ServerURL`.

The OpenWrt and other minimal builds have DNS over TLS only.

## OpenWrt

The package is for ARMv6 and newer, x86, 64-bit MIPS, PowerPC and RISC-V, and LoongArch. Processors without 64-bit atomic
operations, such as the 32-bit MIPS of many older routers, are not supported.

As installed, Ampulex listens on port 5354 of the router itself, and dnsmasq can send its queries there. Ampulex then sees
only the router as client:

```sh
uci set dhcp.@dnsmasq[0].noresolv='1'
uci add_list dhcp.@dnsmasq[0].server='127.0.0.1#5354'
uci commit dhcp && /etc/init.d/dnsmasq restart
```

The package `ampulex-panel` adds the control panel, which takes about 45 KB. It is then at `https://192.168.1.1:8053` with
the address of your router, once `/etc/ampulex/ampulex.toml` lets the local network reach it:

```toml
[panel]
bind = ["localhost", "lan"]
```

`/etc/init.d/ampulexd reload` applies this, and `logread | grep setup` shows the address for the first login.

For policies per device, Ampulex takes port 53 instead, and dnsmasq keeps DHCP and the names of the local network. If you
ran the commands above, [go back](#going-back) first.

```sh
uci set dhcp.@dnsmasq[0].port='54'
uci set dhcp.@dnsmasq[0].noresolv='1'
uci set dhcp.@dnsmasq[0].cachesize='0'
uci add_list dhcp.lan.dhcp_option='6,0.0.0.0'
uci commit dhcp && /etc/init.d/dnsmasq restart
```

On another port, dnsmasq no longer tells devices over DHCP which DNS server to use, so the line with `dhcp_option` does.
`0.0.0.0` stands for the address of the router in that network. Every other network with DHCP needs the line too, with its
own name, such as `dhcp.guest.dhcp_option` for a guest network. A network whose options already have a `6,` entry, as
`uci get dhcp.lan.dhcp_option` shows them, names its own servers: leave it, or remove that entry with `uci del_list` first.

In `/etc/ampulex/ampulex.toml`, set `bind = ["loopback", "lan"]` and `port = 53` below `[dns]`, and add a pool and a route.
Without the route, names such as `printer.lan` and reverse lookups of private addresses do not exist:

```toml
[[dns.pool]]
name = "main"
upstreams = ["https://dns.quad9.net/dns-query", "https://cloudflare-dns.com/dns-query"]

[[dns.pool]]
name = "dnsmasq"
upstreams = ["udp://127.0.0.1:54"]

[[dns.route]]
domains = ["lan", "10.in-addr.arpa", "168.192.in-addr.arpa", "d.f.ip6.arpa"]
pool = "dnsmasq"
fallback = "none"
```

If your network is in `172.16.0.0/12`, also add its reverse zone to `domains`, such as `20.172.in-addr.arpa` for
`172.20.x.x`.

Then `/etc/init.d/ampulexd restart`. dnsmasq refuses public names that lead to private addresses, and this ends when Ampulex
takes the port. For the same in Ampulex, set `rebind_protection = true` below `[dns]` and copy the domains of dnsmasq's
`rebind_domain` to `rebind_exceptions`. Unlike dnsmasq there, Ampulex also refuses `127.0.0.0/8`.

Some devices and apps ask a DNS server of their own, such as 8.8.8.8. These commands let the firewall of OpenWrt send such
queries to the router, and refuse DNS over TLS and QUIC to other servers. A phone with a provider as its private DNS then
has no internet until that is off:

```sh
uci set firewall.ampulex_dns=redirect
uci set firewall.ampulex_dns.name='DNS-to-Ampulex'
uci set firewall.ampulex_dns.family='any'
uci set firewall.ampulex_dns.proto='tcp udp'
uci set firewall.ampulex_dns.src='lan'
uci set firewall.ampulex_dns.src_dport='53'
uci set firewall.ampulex_dns.target='DNAT'
uci set firewall.ampulex_dot=rule
uci set firewall.ampulex_dot.name='No-DNS-over-TLS'
uci set firewall.ampulex_dot.proto='tcp udp'
uci set firewall.ampulex_dot.src='lan'
uci set firewall.ampulex_dot.dest='wan'
uci set firewall.ampulex_dot.dest_port='853'
uci set firewall.ampulex_dot.target='REJECT'
uci commit firewall
/etc/init.d/firewall restart
```

`uci delete firewall.ampulex_dns` and `uci delete firewall.ampulex_dot`, with the last two commands again, undo it.

A firmware upgrade with `sysupgrade` that keeps settings also keeps `/etc/ampulex`, with the password, API tokens and
certificate. Lists and logs are not kept.

With a [second instance](#two-instances) on another machine, the router uses both without more commands. Where dnsmasq sends
its queries to Ampulex, it also gets the other one as a server. Where Ampulex has port 53, a `dhcp_option` with `6,0.0.0.0`
becomes `6,0.0.0.0,` and the address of the other one, in networks that this address is in. Other entries stay as they
are. The other instance has to answer DNS on port 53 of a private IPv4 address. This changes `/etc/config/dhcp` and restarts
dnsmasq when the address changes. `option ampulex_pair` marks a section that it changed. It is undone at the end of the
pairing, by `dhcp = false` below `[pair]`, and when the package is removed. While you have changes of these settings that
are not saved, it waits, and also for a minute or more after each change of its own. Devices learn of the second server
when they renew their address.

### Going back

Do this before you remove the package or flash an image without Ampulex. Otherwise dnsmasq still relies on Ampulex, and
neither your devices nor the router can look up names. The commands assume the defaults of OpenWrt: if you had set one of
these options yourself, set your value again instead.

If dnsmasq sends its queries to Ampulex:

```sh
uci del_list dhcp.@dnsmasq[0].server='127.0.0.1#5354'
uci delete dhcp.@dnsmasq[0].noresolv
uci commit dhcp && /etc/init.d/dnsmasq restart
```

The server of a paired instance goes by itself about a minute later.

If Ampulex has port 53, with the last `dhcp_option` line once for every network that you added it to:

```sh
/etc/init.d/ampulexd disable
/etc/init.d/ampulexd stop
/usr/lib/ampulex/pair-dhcp undo
uci delete dhcp.@dnsmasq[0].port
uci delete dhcp.@dnsmasq[0].noresolv
uci set dhcp.@dnsmasq[0].cachesize='1000'
uci del_list dhcp.lan.dhcp_option='6,0.0.0.0'
uci commit dhcp && /etc/init.d/dnsmasq restart
```

Removing the package leaves the settings, the password and the lists. `rm -r /etc/ampulex /var/lib/ampulex` deletes them. The
user `ampulex` also stays, as with every package of OpenWrt.

## Lists, policies and devices

List URLs are `https://`, `http://` or a file path. `kind = "allow"` makes a list of exceptions. A user and password in
the URL, as in `https://user:password@example.com/list`, are sent as Basic authentication to that server only; write
characters such as `@` as `%40`. A download that fails, is damaged or exceeds `limits.list_download` leaves the previous
version active and shows a warning. It is tried again after a minute, then after twice the time, up to 6 hours; a list
that never arrived is tried again after 5 seconds. A saved list that lost its
end, for example in a power loss, is downloaded again at the next start or change. Removing a list deletes its file; a
disabled list keeps it, except on a RAM disk.

The most specific source decides: the policy's own domains and services, then `filter.rules`, then the lists.

```toml
[filter]
rules = ["ads.example.com", "@@||shop.example.com^"]

[[policy]]
name = "kids"
blocking = true
block_all = false              # true: block every name that is not in `allow`
lists = ["adguard-dns"]        # without this line: all lists; []: none
block = ["video.example"]
services = ["youtube", "tiktok"]
allow = ["school.example"]
refused_certificate = "block"  # default: "pass"
safe_search = true             # default: false
youtube = "strict"             # or "moderate"; without this line, unchanged
pool = "reserve"               # without this line, the first pool
block_mode = "nxdomain"        # this and the next three: without the line, as for the network
block_ipv6 = true
block_private_relay = false
log_queries = "off"

[[device]]
id = "tablet"
name = "Tablet"
match = ["192.168.1.40", "aa:bb:cc:dd:ee:ff"]
policy = "kids"
level = "connection"           # dns, connection or inspect
```

Four settings of a policy take the place of one for the network, for its devices only: `block_mode` of `dns.block.mode`,
`block_ipv6` of `dns.block_ipv6`, `block_private_relay` of `dns.block_private_relay` and `log_queries` of `log.queries`.
They count for connections of the proxy, too. Addresses for the mode `address` and the TTL of blocked answers are always
those in `[dns.block]`. Without blocking (`blocking = false`), the other settings still apply.

**Safe search.** Some services have a host name that always hides adult results. With `safe_search` and `youtube`, devices
get the addresses of that name instead of the usual ones, which works without a certificate on the device:

| Setting | Names | Lead to |
|---|---|---|
| `safe_search` | `www.google.com` and the country domains of Google | `forcesafesearch.google.com` |
| | `www.bing.com`, `edgeservices.bing.com` | `strict.bing.com` |
| | `duckduckgo.com`, `www.duckduckgo.com`, `start.duckduckgo.com` | `safe.duckduckgo.com` |
| | `search.brave.com` | `safesearch.brave.com` |
| | `www.ecosia.org` | `strict-safe-search.ecosia.org` |
| | `pixabay.com` | `safesearch.pixabay.com` |
| | `api.qwant.com` | `safeapi.qwant.com` |
| | `ya.ru`, `yandex.ru` and its country domains, also with `www.` | `familysearch.yandex.ru` |
| `youtube` | `www.youtube.com`, `m.youtube.com`, `www.youtube-nocookie.com`, `youtube.googleapis.com`, `youtubei.googleapis.com` | `restrict.youtube.com` with `strict`, `restrictmoderate.youtube.com` with `moderate` |

- HTTPS and SVCB queries for these names get no data. If the safe name cannot be resolved, the query fails.
- A blocked name stays blocked, and a name with a `[[dns.record]]` leads where the record says.
- Both settings also work with `blocking = false` and during a pause. In the policy `default`, they are for every device
  without another policy.
- The query log gives safe search as the reason, and the name whose address the device got. The proxy uses the same addresses.
- Other search engines are not covered. Add their domains to `block` of the policy.
- A VPN, or DNS over HTTPS in the browser, gets past both settings, as it does past all DNS filtering.

**Only allowed names.** With `block_all = true`, a policy blocks every name except those in its `allow`, for DNS and for
the proxy. The log gives the reason as `block_all`. Names of your own network still work: those with a `[[dns.record]]`,
without a dot or below `dns.local_names`, and private addresses. A name that is only in a `[[dns.route]]` is blocked.
`block_all` has no effect with `blocking = false` or during a pause.

**Upstreams by policy.** `pool` names the pool that resolves names for the devices of a policy, such as one whose servers
filter adult sites:

```toml
[[dns.pool]]
name = "main"
upstreams = ["https://dns.quad9.net/dns-query"]

[[dns.pool]]
name = "family"
upstreams = ["https://family.cloudflare-dns.com/dns-query"]

[[policy]]
name = "kids"
pool = "family"
```

- Routes come first, then the pool of the policy, then the first pool. Names that stay on this network still do.
- The proxy uses the same pool for the device. What the server looks up for itself, such as the addresses of lists, comes
  from the first pool.
- With a `fallback`, its servers answer while the pool is down. If they do not filter, everything gets through then.
  Without one, names that are not in the cache fail.
- Each such pool has its own answers, which policies with the same pool share. Names that several pools resolved are in
  the cache several times, within the same `limits.dns_cache`. Answers for names with a route are shared by all.

`refused_certificate` says what happens to a host once an inspected device refuses Ampulex's certificate for it, see
[proxy.md](proxy.md#set-up-a-device).

Blocking can be paused for the network on the overview page, and for one device under **Devices**, in the API with
`{"seconds": 300, "device": "tablet"}` or with `ampulex pause 5 tablet`. Such a pause covers all addresses of the device and
its connections through the proxy, and ends with a restart or when the device is removed. A client that is not configured
has none of its own, because only its current address is known: add it as a device first. `dns.rebind_protection` and
`block_private_relay` stay in effect.

A policy named `default` applies to every device without one. Networks are valid in `match`, but not for `inspect`. A device
matched by MAC address is recognized on a new address within about a second of its first query there. Until then
it counts as an unknown device, also in the log: with `log_queries = "off"` in its policy, a few names can still get there.
If none may, match its addresses or the network that such devices are in.

### Schedules

A schedule puts another policy in the place of this one at certain times:

```toml
[server]
time_zone = "Europe/Paris"

[[policy]]
name = "kids"

[[policy.schedule]]
days = ["sun", "mon", "tue", "wed", "thu"]  # without this line: every day
from = "21:00"
to = "07:00"                   # on the next day, as it is not later than `from`
policy = "kids-night"

[[policy]]
name = "kids-night"
block_all = true
allow = ["school.example"]
```

- `days` are the days on which a time begins, so the one of Thursday above ends on Friday morning. The same `from` and
  `to` make 24 hours.
- Where several times overlap, the first one in the file counts. The policy that is put in place counts with all of its
  settings except its own schedule.
- Under **Devices**, the panel shows the policy that a device has now and until when. `POST /api/v1/check` uses that policy, and
  `GET /api/v1/schedules` lists all policies with a schedule.
- DNS answers for these devices expire at the next change, or after 10 seconds if that is later. Apps can keep addresses for
  longer.
- The proxy closes the connections of a device when its policy changes. Connections past the proxy go on.
- Ampulex compares the clock with the schedules at each change and at least once a minute, so it notices within a minute when
  someone sets the clock.
- While the clock is earlier than the release of the time zone table, as on a router without a battery after it starts,
  schedules wait and the status has a warning. Each policy counts with its own settings until then.

`server.time_zone` is the name of a zone or a POSIX rule. The names are part of the program, with the rule that each zone has
now, so a country that changes its clocks needs an update of Ampulex or a rule: `<-03>3` is 3 hours behind UTC, and
`CET-1CEST,M3.5.0,M10.5.0/3` is the one of Paris. Gaza and Hebron change their clocks on other days than their rule says, and
Cuba does until November 2027: write a rule there, and change it when the clocks change.

When clocks go back, the repeated hour counts twice: a time from 02:30 to 03:30 is then open from 02:30 to 03:00, and
again from 02:30 to 03:30. When they go forward, a time within the hour that is left out does not open on that day.

### Services

`services` of a policy blocks well-known services by name, as if their domains were in `block`; `allow` still comes
first. To block a service for the whole network, set it in the policy `default`. The panel has the names to choose from,
and `GET /api/v1/services` lists them with their ids. The query log then says "YouTube, for policy kids".

The catalog is part of the program and changes only with a new version. It comes from AdGuard's
[HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry) and has 150 services. For a service that it lacks, use
`block` or a list from a file. An id that it does not have, perhaps since an update, blocks nothing and gives a warning.
Two of its rules are left out. Without the one for all of `amazonaws.com`, `amazon` blocks Amazon's own sites and not every
site that is hosted there.

This blocks names, so some ways around it stay open:

- a VPN
- DNS over HTTPS inside an app, or another DNS server that the device uses
- an app that connects to fixed addresses without asking for a name

A device also goes on using an address that it looked up before, until the TTL of that answer ends.

### Names of devices

The panel shows the name of a client beside its address when your network knows one. Ampulex asks for it with a reverse
lookup, and only over a route, so the address of a device never goes to a public server. Most routers
know the names that devices gave them over DHCP. This asks a router at `192.168.1.1`; the [setup with port 53 of an OpenWrt
router](#openwrt) has the same for dnsmasq:

```toml
[[dns.pool]]
name = "router"
upstreams = ["udp://192.168.1.1"]

[[dns.route]]
domains = ["lan", "168.192.in-addr.arpa"]
pool = "router"
fallback = "none"
```

If that gives no name, Ampulex asks the device itself with multicast DNS, in a packet to UDP port 5353 of its address
alone. It does so only for private addresses on a network that this machine is attached to. Many printers, televisions
and computers answer, and phones often do not.

An own `[[dns.record]]` for the address comes first. The fallback of a route is not asked for these names. Ampulex asks
only while a page that shows them is open, four addresses at a time, and again after the TTL of the answer, at least a
minute. The lookups are not in the query log or the counters of queries.

A device can claim any name. So a name is only shown, and never decides which policy or device applies. Names that are
longer than 63 characters or not valid for a host are left out. `tv.lan` becomes `tv` if its domain is in
`dns.local_names` and no other client would then have the same name. The log does not store names: the panel shows the one
that the address has now, and none with `log.anonymize`.

### Rules

`filter.rules` and lists take the same rules. A bare name in `filter.rules` includes its subdomains. Lines of a hosts
file block their names only with an address that leads nowhere, such as `0.0.0.0`, `::` or `127.0.0.1`. One with another
address has no effect: give a name an address with `[[dns.record]]`.

Lines for dnsmasq block a name and its subdomains: `address=/example.com/` with nothing, `#`, `0.0.0.0`, `::` or
`127.0.0.1` behind it, and `local=/example.com/` or `server=/example.com/` with nothing behind it. `server=/example.com/#`
and `local=/example.com/#`, which ask the usual servers, are exceptions. With another server or address, they have no
effect.

| Rule | Names |
|---|---|
| `\|\|example.com^` | `example.com` and its subdomains |
| `\|example.com^` | only `example.com` |
| `\|\|*.example.com^` | only its subdomains |
| `\|\|api*.example.com^` | those with any text in place of the `*` |
| `\|\|metrics.` | those with a label `metrics` that another one follows |
| `-ads1.` | those with this text anywhere |
| `/^ads?[0-9]*[.-]/` | those that match the regular expression |
| `\|\|192.0.2.1^` | those whose answer has this address |
| `@@\|\|example.com^` | an exception; every other rule can have `@@` too |

`$important` makes a rule win over exceptions, and `$badfilter` removes the same rule from its own list. Rules with
other options, which depend on the page that sends a request, only apply in the proxy.

A text needs four characters in a row, where the start and end of a name and of a label count as one. Regular expressions
have the [syntax of Rust](https://docs.rs/regex/latest/regex/#syntax), without Unicode, look-around and back-references.
None of them can take time that grows faster than the name.

A list can have 1,024 rules with parts of names and 256 regular expressions. Those of all lists may take 64 KiB, and own
rules have another 64 KiB: enough for about a hundred usual ones, but only a few such as `/.{500}/`. Rules of a list that
are beyond its limits, or that Ampulex cannot apply, count as skipped.

## Limits

Sizes are written as `256KiB`, `8MiB` or `1GiB`. Each limit has a minimum, so that DNS cannot be made unusable.

| Setting | When it is reached |
|---|---|
| `limits.dns_cache` | Names that were not used lately leave |
| `limits.lists` | The previous lists stay, with a warning |
| `limits.log_memory`, `limits.log_disk` | The oldest entries leave |
| `limits.tcp_connections` | New TCP connections close at once; UDP is not affected. One address gets a quarter, one IPv6 `/64` half |
| `limits.inflight` | New queries get SERVFAIL |
| `proxy.max_connections` | `over_limit`: connect without filtering, or refuse. One client gets half |
| `proxy.body_buffer` | The rest of that page passes unchanged |

`proxy.download_buffer` says how much of a download from an HTTP/2 site waits in the proxy when an inspected device takes
it slowly or pauses it. `large` is about 2 MiB for each such download, `small` about 0.6 MiB. `small` slows down fast
downloads from distant servers, to about 35 instead of 138 Mbit/s with a round trip of 40 ms. `auto` chooses `small` for
new connections while less than 256 MiB of memory are free.

With lists on a RAM disk, as on OpenWrt, an update also has to leave 4 MiB of memory free. If it cannot, the list
keeps its previous rules, with a warning, and Ampulex tries again after a minute, then after twice the time up to 6 hours.
Other lists are still updated. In a container or a service with a memory limit, what the limit leaves counts as free.

DNS never waits for the disk log. If the disk is so slow that more than 1 MiB of entries waits for it (or a quarter of
`limits.log_disk`, if that is less), new entries are not written to it, and Ampulex prints how many. If the disk refuses
them, for example because it is full, the panel shows a warning until a write works again.

`ampulexd --profile minimal|standard|full` chooses initial limits on the first start. It changes nothing when there
is a configuration file already. The one of the OpenWrt package contains the minimal limits.

## Query log

`log.queries` is `all`, `blocked` or `off`, and a policy can have its own `log_queries`. Names in `log.exclude` and their
subdomains never get an entry, neither for DNS queries nor for connections of the proxy, which can also have an address
instead of a name. If another name is blocked because it is an alias of such a name, its entry has no rule. Counters and
the chart still count them, but a restart restores the chart from the log, which lacks them, so it is then lower for the
time before. Entries from before a change stay, and the proxy page still shows hosts for which a device refused its
certificate.

`log.keep_days` is the longest time that entries stay; with `0`, only the limits below `limits` remove them. Older ones
are hidden at once. They leave memory and disk in groups, up to an eighth of that time and an hour later, and those from
before this was turned on or lowered when their newest entry is too old. Clearing the log deletes everything at once. An
entry that came while the clock was ahead counts as new until then, and so do later ones.

The log and the statistics are there again after a restart only with `limits.log_disk` set, and the chart only if
every device has all its queries in the log: with `log.queries` or the `log_queries` of a policy in use, also by a
schedule, at `blocked` or `off`, the counts for the time before would be too low.

`log.anonymize` stores the network of a client instead of its address and device.

### Sending it to a log server

Ampulex can send each new entry to a syslog server as well, for example rsyslog, syslog-ng, Vector or Grafana Alloy, which
pass it on to Loki, Elastic and others:

```toml
[log.export]
url = "tls://logs.example.com:6514"
```

| Address | Protocol | Usual port |
|---|---|---|
| `tls://` | RFC 5425. The certificate has to be valid for the name in the address. One of your own authority needs its file in `server.extra_authorities` | 6514 |
| `tcp://` | RFC 6587 with the length before each message ("octet counting"). Not encrypted | 514 |
| `udp://` | RFC 5426. Not encrypted, and entries can get lost without a word | 514 |

Everyone on the way can read entries over `tcp://` and `udp://`. Ampulex has no client certificate to show.

The log server gets what the log gets and nothing else: `log.queries`, `log_queries` of policies, `log.exclude`,
`log.anonymize` and `log.full_urls` count for both. **It has its own rules for how long it keeps entries.** `log.keep_days`
and clearing the log do not reach it.

A message follows RFC 5424, with facility `daemon`, severity `informational`, the host name of the machine and the program
`ampulex`. The message ID is `query` for entries of the log, and `test` for the made-up one that **Send a test entry** on the
Settings page sends. Ignore IDs that you do not know: later versions may send other things. The text is one JSON object:

```
<30>1 2027-01-02T15:04:05.123456Z router ampulex 812 query - {"id":1798902245123456,"time":1798902245123,"client":"192.168.1.20","device":"TV","domain":"ads.example.com","kind":"A","outcome":"blocked","code":"NOERROR","duration_us":85,"reason":{"lists":["adguard-dns"],"rule":"||ads.example.com^"}}
```

| Field | Meaning |
|---|---|
| `id` | Different for each entry of an instance, and larger for later ones |
| `time` | Unix time in milliseconds |
| `client` | Address, or network with `log.anonymize` |
| `device` | Name of the configured device. Missing if there is none, or with `log.anonymize` |
| `domain` | The name, or the address of a connection without one |
| `kind` | Record type such as `AAAA`, or `TLS` and `HTTP` for connections and requests of the proxy |
| `outcome` | `forwarded`, `cached`, `stale`, `local`, `blocked`, `failed` or `refused`; for the proxy also `passed` and `inspected` |
| `code` | Response code of DNS, such as `NXDOMAIN`. Empty for the proxy |
| `duration_us` | Microseconds until the answer |
| `upstream` | The server that answered, if one was asked |
| `reason` | Why it was blocked or allowed: `lists` with their ids, and the `rule`. Missing if nothing decided |
| `url` | Only for requests that were inspected, with `log.full_urls` |

DNS never waits for the log server. Entries wait in memory, up to 512 KiB or about 1,500 of them; while that is full, new
ones are dropped and counted. They are not sent later, but the log of Ampulex has them. A lost connection is tried again
after 1 second, and then after pauses that grow to a minute. The Settings page and the [metrics](#metrics) show the state and
the number of dropped entries. Syslog has no confirmation, so entries sent just before a connection broke can be lost without
being counted, or arrive twice with the same `id`. Those that wait are lost when Ampulex stops.

Ampulex finds the server with its own upstream servers, records and routes, and no list can block it. A name below
`dns.local_names`, such as `logs.lan`, needs a record or a route.

A program can also fetch the log. Create a token on the Settings page that can only read the query log:
`GET /api/v1/queries` has the entries, newest first, and `GET /api/v1/events?only=query` sends new ones as they come. A
program that connects again has missed those in between. Such a token sees the names of devices and everything they asked for.

## Panel access

`panel.tls` is `auto` (HTTPS, and plain HTTP from this machine only), `required`, or `off` behind a reverse proxy that
adds HTTPS. `cert` and `key` are PEM files; without them Ampulex creates a certificate. A host name other than the
machine's own addresses has to be in `panel.hosts`. A reverse proxy also has to pass on the original `Host` header, or
every login is refused as a request from another site; nginx needs `proxy_set_header Host $http_host;` for that. Within an
hour after the files of `cert` or `key` change, for example after an ACME client renewed them, Ampulex loads them without
a restart; if it cannot, it keeps the previous certificate and shows a warning. With every setting, the `ampulex` command
reaches the daemon over plain HTTP from the same machine; it needs the panel to be enabled.

A change of `panel.allow` or `panel.tls` also counts for connections that are open: their next request is refused or sent
to HTTPS, and live events stop within seconds.

`ampulexd health` exits successfully if the running daemon answers DNS, with or without the panel. The container uses it as
its health check. The command asks where the running daemon says in its data directory, not where the configuration file
says, so it needs the same `--data` as the daemon.

A forgotten password: `echo 'new password' | sudo ampulexd set-password`, then restart.

## Two instances

While the machine with Ampulex restarts or fails, the network has no DNS. A second instance on another machine, for example
one on the router and one on a small server, keeps it working. Pair them, so that both filter alike:

1. On the instance where you want to change settings, choose **Settings → Pairing → Show a code**, or run `ampulex pair code`.
2. On the other one, enter the code there, or run `ampulex pair <code>`. Its filters, policies, devices and DNS settings are
   replaced. `before-pairing.toml` in its data directory has the configuration from before.
3. In the DHCP settings of your router, give devices the addresses of both as DNS servers. If one of the two is the
   [OpenWrt package](#openwrt) on the router, it does this itself.

With both on Linux, one [address that they share](#a-shared-address) can take the place of two servers.

Devices use either server as they like, and go to the other one when it does not answer. So do not enter a public server as
the second one: devices would use it at any time, and nothing would be filtered then.

The first instance has the settings for both. The second asks it every three seconds, or every second with a shared address,
and keeps what it gets in its own
configuration file, so it also starts and works while the first is away. The file is written only when a setting changed.

| Same on both | Of each instance |
|---|---|
| `filter`, `policy`, `device`, `log`, `pair`, `server.time_zone` | the rest of `server`, `limits`, `panel`, `enroll`, `transparent` |
| `dns`: pools, routes, records, blocking, cache times and everything that is not on the right | `dns`: `bind`, `port`, `allow`, `rate_limit`, `rate_limit_exempt`, `encrypted` |
| `proxy`: `default_level`, `exclude`, `default_exclusions`, `cosmetics`, `scriptlets` | `proxy`: everything else |
| A pause of blocking | Query log, counters, password, API tokens |

- On the second instance, the panel shows shared settings without letting you change them, and the API answers such a change
  with status 403. A change in its file is undone. Blocking can be paused there only while the first does not answer.
- Settings are taken completely or not at all. If the second cannot use them, for example because a list is a file that only
  the first has, or because its version is older and does not know a setting, it keeps the previous ones and its panel says
  why. It tries again every minute.
- An upstream server on the first machine itself, such as `udp://127.0.0.1:54` for the dnsmasq of a router, is asked at the
  address of that machine by the second. It has to accept queries from there. An instance without DNS over QUIC asks the same
  server over TLS.
- Each instance sends its own entries to the same log server, and the host name in each message tells them apart. An address
  such as `127.0.0.1` is the machine of each instance itself.
- Each instance downloads its own lists, and each panel counts only its own queries.
- The two have to reach each other on a private address: the panel of the first needs `lan` or its address in `panel.bind`,
  and the address of the second in `panel.allow`. This also works with `panel.tls = "off"`, because the connection of a pair
  is always encrypted.

A code works once, for 10 minutes. It contains the fingerprint of the first instance's certificate for pairing, so the
second sends nothing to another machine. What the second gets for it is a token that can read the shared settings, let the
first certify its proxy and end the pairing, and nothing else. Lists with a password in their address are among the settings.

### A shared address

Some devices wait for seconds before they try the second server, and some routers can only name one. Two instances can
share an address instead. The one that works has it:

```toml
[pair]
addresses = ["192.168.1.53"]      # and one of IPv6, if devices use that for DNS
```

Choose a free address in the network of both machines, outside the range of the DHCP server, and give devices only this
one. While both work, the instance that `prefer` names has it, see below. When its machine fails, the other one takes the
address within about five seconds, and gives it back later. It can take 15 seconds when only the service was killed or
hangs, because the address stays with the machine for that long. Ampulex listens there for DNS whatever `dns.bind` says.

Both have to be the full build on Linux, started as root, as its systemd service does. In a container, that takes the
network of the host and the capabilities `NET_ADMIN` and `NET_RAW`. An instance that cannot take the address says why in
its panel, and the other one has it. If only one of the two can take the address, because the other is the package for
OpenWrt, give devices that one as a second server. Without the pairing, each instance tries to have the address, and only
one gets it: remove the setting on the other.

With several addresses, each is held for itself: one that nobody can take does not affect the others.

Before an instance takes an address, it asks the network whether another machine has it. If so, it leaves the address alone
and tries again later. Some clouds and Wi-Fi bridges do not let an address move between
machines.

### Both proxies

`proxy.enabled` is set on each instance. With the proxy on both, the automatic proxy configuration of either one names both,
and a browser goes to the other when one does not answer.

```toml
[pair]
prefer = "auto"      # the machine with more memory; or "first", "second"
other_share = 0      # percent of the sites that go over the other proxy, up to 50
```

"First" is the instance with the settings. A site always goes over the same proxy while both work. Transparent mode is not
divided: it is for connections that pass through the machine itself.

Devices that have the certificate of the first instance can also use the proxy of the second. That one makes a key, and
the first signs a certificate for it, so no private key leaves its machine. Both use the same CA from then on, the second
renews its part by itself, and a new CA is made on the first. This begins as soon as the proxy runs on both. If the second
already had its proxy on when it was paired, it keeps its own CA until you choose **Use the same CA** under **Proxy**,
because devices may trust that one; its files move to `before-pairing` in the directory of the proxy.

Whoever takes over the second machine can then also read connections of inspected devices. Without the proxy on the first
one, or with its [root key kept offline](proxy.md), nothing is signed.

**End the pairing** in either panel, or `ampulex unpair`, leaves both with the settings that they have. If the other one is
gone for good, end the pairing on the one that is left.

## Metrics

`GET /api/v1/metrics` has the counters in the text format of Prometheus, on the address of the panel and with its access
rules. The machine with Prometheus has to be in `panel.allow`, and a name that it uses for Ampulex in `panel.hosts`.
Create a token on the Settings page that can only read metrics. Every other route that needs a login refuses it.

The generated certificate names `localhost` and the names in `panel.hosts`, but no IP address. Save it on the machine with
Prometheus. Do not copy `panel-tls.pem` from the data directory instead, because that file also has the key:

```sh
openssl s_client -connect 192.168.1.2:8053 </dev/null | openssl x509 > /etc/prometheus/ampulex.crt
```

```yaml
scrape_configs:
  - job_name: ampulex
    scheme: https
    metrics_path: /api/v1/metrics
    authorization:
      credentials_file: /etc/prometheus/ampulex.token
    tls_config:
      ca_file: /etc/prometheus/ampulex.crt
      server_name: localhost
    static_configs:
      - targets: ["192.168.1.2:8053"]
```

`ampulex.token` contains only the token. Ampulex replaces the generated certificate after 790 days and when `panel.hosts`
changes; save it again then. With a certificate of your own in `panel.cert`, set `ca_file` to its authority, or leave it
out for a public one, and `server_name` to a name in the certificate.

| Metric | Labels | Meaning |
|---|---|---|
| `ampulex_dns_queries_total` | `outcome` | Queries that were `blocked`, `cached`, `forwarded`, `local` or `failed`. Each counts once |
| `ampulex_dns_refused_total` | | Queries refused by rate limits, access rules or a full queue. They are in no outcome |
| `ampulex_dns_duration_seconds` | `outcome` | Histogram of the time to answer |
| `ampulex_upstream_queries_total`, `ampulex_upstream_failures_total` | `pool`, `upstream` | Failures include failed health checks |
| `ampulex_upstream_healthy` | `pool`, `upstream` | 0 after repeated failures, until a check succeeds |
| `ampulex_list_domains`, `ampulex_list_updated_timestamp_seconds`, `ampulex_list_failed` | `list` | Lists that are on. The time is 0 before the first download |
| `ampulex_limit_used`, `ampulex_limit` | `setting` | Bytes or a number, as in [Limits](#limits) |
| `ampulex_proxy_connections`, `ampulex_proxy_inspected_total`, `ampulex_proxy_passed_total`, `ampulex_proxy_blocked_total` | | Only with the proxy on |
| `ampulex_log_export_connected`, `ampulex_log_export_sent_total`, `ampulex_log_export_dropped_total` | | Only with a [log server](#sending-it-to-a-log-server) |
| `ampulex_resident_memory_bytes`, `ampulex_blocking`, `ampulex_start_time_seconds` | | `ampulex_blocking` is 0 while blocking is off or paused |
| `ampulex_build_info` | `version` | Always 1 |

Counters start at 0 with the daemon. No label names a client, a device or a domain that somebody asked for. The label
`upstream` is the address without its path, where some providers put an account id. A provider that puts the id in the host
name shows it there. If upstreams of a pool differ only in the path, the later ones in the configuration get a number, as
in `https://dns.example #2`. An upstream in several pools has the same counters in each.

[`grafana-dashboard.json`](grafana-dashboard.json) is a dashboard for these metrics. Import it in Grafana and choose the
data source.

## Files

| Path | Option, variable | Content |
|---|---|---|
| `/etc/ampulex/ampulex.toml` | `--config`, `AMPULEX_CONFIG` | Configuration |
| `/var/lib/ampulex`, on OpenWrt `/etc/ampulex/data` | `--data`, `AMPULEX_DATA` | Password hash, API tokens, lists, logs |
| same | `--cache`, `AMPULEX_CACHE` | Another place for lists and logs, such as a RAM disk |
| `/var/lib/ampulex-proxy` | `--proxy-data`, `AMPULEX_PROXY_DATA` | Certificate authority, compiled URL rules |
| `/usr/share/ampulex/panel` | `--panel`, `AMPULEX_PANEL` | Panel files for builds without an embedded panel |

Only the account that runs Ampulex can enter the data directories, on Windows also administrators and the system. Ampulex
sets this at every start, so use directories that nothing else needs. On Windows it refuses one that belongs to another
account. FAT and exFAT cannot protect files from other users.

### Windows

The files are in `C:\ProgramData\Ampulex`, and `install.ps1` from the release or `packaging\windows` installs the service
`ampulexd`. It copies the programs to `C:\Program Files\Ampulex`, so run the one of a new release to upgrade. The service
starts with Windows, comes back after a crash and runs as `NT SERVICE\ampulexd`, an account of its own without rights
elsewhere. What it prints, such as the setup address, is in `data\messages.log`. The script also opens the firewall for
Ampulex in private and domain networks, not in public ones. `-Uninstall` removes all of that and keeps
`C:\ProgramData\Ampulex`.

Use `ampulex.exe` in a terminal of an administrator.

Any user may create directories in `C:\ProgramData`, so the script refuses a `C:\ProgramData\Ampulex` that it did not make,
such as the one of `ampulexd.exe` in a terminal. To move your settings from there, in a terminal of an administrator:

```powershell
Rename-Item C:\ProgramData\Ampulex Ampulex.old
powershell -ExecutionPolicy Bypass -File install.ps1
Stop-Service ampulexd
Copy-Item C:\ProgramData\Ampulex.old\* C:\ProgramData\Ampulex -Recurse -Force
powershell -ExecutionPolicy Bypass -File install.ps1 -Repair
```

`-Repair` gives the service all files in its directory.

## Back up and move

One command writes everything that Ampulex cannot get again into a file, also while it runs. Another one puts it back,
on the same machine or a new one where Ampulex is installed. Ampulex has to be stopped for that.

| System | Back up | Restore |
|---|---|---|
| Linux | `sudo ampulexd backup ampulex.backup` | `sudo systemctl stop ampulexd`<br>`sudo ampulexd restore ampulex.backup`<br>`sudo systemctl start ampulexd` |
| Windows, in a terminal of an administrator | `& "$env:ProgramFiles\Ampulex\ampulexd.exe" backup ampulex.backup` | `Stop-Service ampulexd`<br>`& "$env:ProgramFiles\Ampulex\ampulexd.exe" restore ampulex.backup`<br>`Start-Service ampulexd` |
| Docker | `docker run --rm --volumes-from ampulex -v "$PWD":/backup ampulex backup /backup/ampulex.backup` | `docker stop ampulex`<br>`docker run --rm --volumes-from ampulex -v "$PWD":/backup ampulex restore /backup/ampulex.backup`<br>`docker start ampulex` |
| OpenWrt | `(umask 077; tar -czf /tmp/ampulex.backup -C / etc/ampulex)` | `/etc/init.d/ampulexd stop`<br>`tar -xzpf /tmp/ampulex.backup -C /`<br>`/etc/init.d/ampulexd start` |

In the commands for Docker, the first `ampulex` is the container and the second the image, such as
`ghcr.io/ampulex-dev/ampulex` with its version if you did not build it.

Builds for routers do not have the commands of Ampulex, which would make them 2% larger. There, `tar` copies the one
directory that matters, and the rest of this section is not about that copy. `/tmp` is in memory, so copy the file to
another machine, for example with `scp -O root@192.168.1.1:/tmp/ampulex.backup .`. A firmware upgrade with `sysupgrade`
that keeps settings needs no backup, as it keeps `/etc/ampulex`. To move from a router to another system, take the
[settings only](#settings-only).

**What is in it.** The configuration, the password hash, API tokens, certificates, the pairing and, with the proxy, the
CA with its private key. Lists and compiled rules are made again. `--with-log` adds the query log on the disk. Files that
the configuration names in other places, such as your own certificates and lists, are not in it. The command names them,
and a restore names those that are missing.

**Keep it secret.** Only the account that made the file can read it. Whoever gets it can use your tokens and, with the key
of the CA, imitate every site for the devices that trust it. To store it elsewhere, encrypt it, for example with
[age](https://age-encryption.org):

```sh
age -p -o ampulex.backup.age ampulex.backup
age -d -o ampulex.backup ampulex.backup.age
```

**How a restore works.** It checks the whole file first, and changes nothing if something is wrong. A backup of an older
version works. One of a newer version is refused: update Ampulex first. What the backup replaces stays in `before-restore`
until the next restore: in the data directory, and for the CA in the directory of the proxy. These files have secrets too,
so delete them once everything works. A CA stays if the backup has none. After a power failure in the middle of a restore,
Ampulex does not start until you run the same restore again.

If Ampulex runs with `--config`, `--data`, `--cache` or `--proxy-data`, or with their variables, give the commands the same.
A location in the configuration has to be valid on the new system: `C:\lists\own.txt` is refused on Linux. The file is a `tar` archive in gzip, so `tar -tzf ampulex.backup` shows its content.

### Settings only

In the panel, **Download** under Settings, Configuration file, saves the configuration as a file, and **Upload** opens
one. The panel then shows what the file changes and which files the server lacks, and nothing changes before **Save
file**. On a new machine, **Restore from a file** in the first setup does the same once the password is set.

This file does not have the password of the panel, the API tokens or the CA. The panel never gets the key of the CA. If the
address of a list has a password in it, the file is called `ampulex-private.toml`.
