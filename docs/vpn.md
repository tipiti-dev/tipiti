# Devices on Tailscale and WireGuard

Phones and laptops that reach your home over a VPN can use Ampulex as their DNS server from anywhere. This guide covers
what to set in Ampulex and in the VPN. Ampulex does not create tunnels, keys or peers.

Ampulex has to see the VPN's interface, so run it on the machine itself. In a container, use the network of the host
(`--network host`). Behind published ports, it often sees the address of a bridge instead of the device's.

## Tailscale

### 1. Let Ampulex answer

On the **DNS** page, under **Listening**, turn on **Answer devices on Tailscale** and save. The switch is there when this
machine has an interface of Tailscale. It writes two settings, and turning it off removes them:

```toml
[dns]
bind = ["loopback", "lan", "if:tailscale0"]
allow = ["private", "100.64.0.0/10"]
```

The name of the interface differs: `tailscale0` on Linux, `Tailscale` on Windows. If Tailscale starts after Ampulex, Ampulex
listens there as soon as the interface has its addresses.

- **IPv6 needs no switch.** The IPv6 addresses of Tailscale are in `fd7a:115c:a1e0::/48`. They count as private, and the
  defaults include private addresses.
- **The panel** has its own `panel.bind` and `panel.allow`, which the switch leaves alone. With the defaults, the tailnet
  reaches the login of the panel over IPv6 but not over IPv4. To open it over IPv4, add the same two entries under `panel`. To
  close it over IPv6, list your own networks in `panel.allow` instead of `private`.
- **The proxy** also follows `dns.allow`, but listens on `proxy.bind`. To offer it to the tailnet, add `if:tailscale0` there
  and to `enroll.bind`. If `proxy.bind` is `all`, the switch already opens the proxy to the tailnet.
- **Providers** use `100.64.0.0/10` for their customers, too. If another interface has such an address, the panel shows a
  warning. Do not listen on that interface, and do not use `all`, or Ampulex also answers the network of the provider.

### 2. Keep this machine off the tailnet's DNS

On the machine with Ampulex:

```sh
sudo tailscale set --accept-dns=false
```

Without this, the machine asks Tailscale for names, and Tailscale asks Ampulex. The machine then has no DNS while Ampulex is
stopped. If an upstream of Ampulex is the resolver of the machine, such as `udp://100.100.100.100`, each query goes in a
circle until it fails after five seconds.

### 3. Tell the tailnet

`tailscale ip` on the machine with Ampulex shows its addresses. In the admin console of Tailscale, on the page **DNS**:

1. Under **Nameservers**, add a custom nameserver with the IPv4 address, such as `100.101.102.103`.
2. Turn on **Override DNS servers**, so that devices use it for all names.
3. Remove other global nameservers. Devices may ask any of them, and only Ampulex filters.

If you restrict access in the tailnet, its rules have to allow port 53 of this machine over UDP and TCP.

With Headscale, the same is `dns.nameservers.global` and `dns.override_local_dns` in its configuration.

A device with a server of its own under Private DNS (Android), or DNS over HTTPS in the browser, asks that server instead.

### Exit nodes

A device that uses an exit node sends its queries to that exit node, whatever the nameservers of the tailnet are. Ampulex is
then skipped, also when it runs on the exit node. There are two ways to change that:

| | Nameserver with **Use with exit node** | Ampulex as the resolver of the exit node |
|---|---|---|
| Where | In the admin console, in the menu of the nameserver, **Edit nameserver** | On the exit node, which has to run Ampulex: `nameserver 127.0.0.1` in `/etc/resolv.conf` |
| The query log shows | The address of each device | `127.0.0.1` for all devices |
| Policies | One for each device | One for all of them, which the machine itself gets too |
| Rate limit | For each device | None, as for all queries over loopback |

Use the first one if you can. Headscale 0.29 does not have this option. For the second one, keep `--accept-dns=false`
from step 2 and restart `tailscaled` after you change the resolver. If systemd-resolved or NetworkManager manages
`/etc/resolv.conf`, set the server there.

### Names

Devices with MagicDNS find each other by themselves. To let devices of the local network find them too, and to see their
names in the panel, send the names and addresses of the tailnet to Tailscale's own resolver:

```toml
[[dns.pool]]
name = "tailnet"
upstreams = ["udp://100.100.100.100"]

[[dns.route]]
domains = ["example.ts.net", "100.in-addr.arpa", "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"]
pool = "tailnet"
fallback = "none"
```

Put your tailnet's own name in the place of `example.ts.net`, and keep this pool below your first one.

## WireGuard

Peers have fixed private addresses, such as `10.8.0.2`, so the defaults of Ampulex already fit: `lan` listens on the address
of the tunnel, `private` answers the peers, and Ampulex follows when `wg0` starts later. If you changed these settings, add
`if:wg0` to `dns.bind` and the network of the tunnel to `dns.allow`. The panel has the same defaults, so peers can reach its
login.

On each peer, set the address of this machine in the tunnel as the DNS server, and make sure that `AllowedIPs` includes it:

```ini
[Interface]
PrivateKey = ...
Address = 10.8.0.2/32, fd00:8::2/128
DNS = 10.8.0.1

[Peer]
PublicKey = ...
Endpoint = home.example.com:51820
AllowedIPs = 10.8.0.1/32, fd00:8::1/128
```

This sends only DNS through the tunnel. With `AllowedIPs = 0.0.0.0/0, ::/0`, all traffic goes through it, and DNS works the
same way. If WireGuard runs on another machine, such as the router, do not translate the addresses of the peers
(masquerading) on the way to Ampulex, or they all look like that machine.

If this machine has a firewall, allow port 53 over UDP and TCP on `wg0`.

## A policy for a device

Each device keeps its addresses, so they are enough to recognize it. A device on Tailscale has an IPv4 and an IPv6 address:
list both. `tailscale status` shows the first one for every device, and `tailscale ip <device>` shows both.

```toml
[[device]]
id = "phone"
name = "Phone"
match = ["100.101.102.104", "fd7a:115c:a1e0::4"]
policy = "kids"

[[device]]
id = "vpn"
name = "Other peers of WireGuard"
match = ["10.8.0.0/24", "fd00:8::/64"]
policy = "guests"
```

There are no MAC addresses in a VPN. A phone that is also in your local network has another address there; add that one to the
same `match`.

## Check that it works

1. On the device, turn on the VPN and mobile data, and turn off Wi-Fi.
2. Open a site that you have not visited today.
3. In the panel, open **Queries**. The name is there, with the device or its address in the VPN.

| What you see | Reason |
|---|---|
| Nothing, and sites open | The device asks another server: an exit node, a second nameserver, or its own Private DNS |
| Nothing, and sites do not open | Ampulex does not listen on the address, or `dns.allow` does not include the device. The overview shows where it listens |
| `127.0.0.1` | The exit node asks for the device, or `tailscaled` runs in userspace mode |
| The address of this machine in the tailnet | This machine takes its own DNS from the tailnet, see [step 2](#2-keep-this-machine-off-the-tailnets-dns) |

In userspace mode (`--tun=userspace-networking`, the default of Tailscale's container image), there is no interface, and all
devices arrive as `127.0.0.1`. Give `tailscaled` its own interface to tell them apart.

Queries from addresses outside `dns.allow` are refused and are not in the log.
