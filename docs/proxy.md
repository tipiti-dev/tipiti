# Proxy, certificate and transparent mode

The proxy is off by default and runs as its own process. If it fails, DNS keeps working, and devices that use the
automatic configuration address or transparent mode connect directly.

The proxy looks names up for the devices that use it, and refuses what DNS refuses the same device: blocked names, also
behind an alias, blocked server addresses, and with `dns.rebind_protection` public names that lead to the local network.

When the proxy cannot listen on an address, for example because another program uses the port, the panel says so, and
the proxy tries again every 15 seconds.

## Set up a device

1. Turn on the proxy in the panel, under **Proxy**.
2. For HTTPS inspection, add the device under **Devices** with the level **Inspect HTTPS**. Skip this for `connection`.
3. On the device, open `http://<server>:8081`. The page shows how to install the certificate and enter the proxy settings,
   and tests whether the browser trusts the certificate. Compare the fingerprint with the one in the panel first.

The automatic configuration sends names in `dns.local_names` and `dns.record`, and addresses of private networks, past
the proxy, which connects neither to this server nor to other private networks. It holds those names only when it is
asked for under an address, a name without dots or one of those names, so a website that leads its own name to this
server (DNS rebinding) cannot read them. For names that lead to Tailscale addresses, add the suffix, such as `ts.net`, to
`dns.local_names` with a `[[dns.route]]` to the server that knows them.

Inspection means that this server can read the HTTPS traffic of that device. Banks, health, government and update services
are left out by default; add your own under **Never inspect**.

What will not work: apps with built-in certificates, and most Android apps other than browsers, reject the certificate.
When a device rejects the certificate for a host twice, a few seconds or up to ten minutes apart, Ampulex stops inspecting
that host for it and lists it in the panel. With `refused_certificate = "block"` in the policy of the device, for example
of a child's tablet, it goes on inspecting instead: the app gets no connection unless it accepts the certificate, and the
panel lists the host apart. This also counts for hosts that were passed on before. A device without the certificate then
loses all inspected HTTPS sites, so install it first. When a device ends the handshake, the query log has an entry
`failed` after the one of the decision. A single one can also be a page that was closed early. What is passed on for another reason stays so: hosts that are never inspected, sites that ask for a
client certificate or have an invalid one, and connections above the limit with `proxy.over_limit`. A server that asks for a client certificate is never inspected, because only the
device has one. Any site can avoid URL and page rules this way, so the query log records each such connection as passed,
after the entry of the decision, and the panel lists the host. HTTP/3 is turned off for inspected devices, so browsers use
HTTP/2.

If one site breaks, open the entry in the query log and choose **Never inspect**.

## Certificate authority

Each installation creates its own root certificate (10 years), an intermediate (1 year, renewed 45 days before its end)
and leaves for single hosts (14 days, in memory). The keys are in `/var/lib/ampulex-proxy`, which only the proxy's user can
enter.

If a new intermediate cannot be made, for example because the root key cannot be read, is the key of another CA or the
disk is full, the current one stays in use while it is valid, the panel says why, and Ampulex tries again every minute.

Intermediate files that do not fit each other or the root, for example after a partial restore, are replaced by a new
intermediate. When the root key is offline, the proxy does not start, and the panel names the file to put back. The same
holds for a lost root certificate: Ampulex does not create a new root in its place.

A certificate made while the server's clock was ahead is not valid until that time comes. Ampulex replaces such an
intermediate or leaf itself. It never replaces the root, because devices trust it: the panel says that the root is not valid, and
you decide whether to replace the CA.

- **Keep the root key offline.** The root signs only the intermediate, so inspection works without it:

  ```sh
  sudo ampulexd export-ca-key > ampulex-root-key.pem    # store it somewhere safe
  sudo ampulexd remove-ca-key
  ```

  `export-ca-key` and `remove-ca-key` work on the CA of this installation. When both `/var/lib/ampulex-proxy` and
  `/var/lib/ampulex/proxy` hold one, for example after the proxy's user was added later, they stop: name the directory
  that the daemon uses with `--proxy-data`.

  From 45 days before the intermediate ends, the panel says so. Then put the key back, readable by the proxy's user only:

  ```sh
  sudo install -o ampulex-proxy -g ampulex-proxy -m 600 ampulex-root-key.pem /var/lib/ampulex-proxy/root-key.pem
  ```

  The running proxy renews the intermediate within a minute. Then you can delete the key again. In a container, use
  `docker cp ampulex-root-key.pem ampulex:/var/lib/ampulex-proxy/root-key.pem`, then `docker restart ampulex`.
- **Replace the CA** in the panel. Every device has to install the new certificate; until then its inspected sites fail.
- **Remove it completely:** turn off the proxy, delete the certificate from each device as the enrollment page describes,
  and delete `/var/lib/ampulex-proxy`.

## Ports

The explicit proxy opens whatever port of a public address a client asks for, and connects from this server, past the
rules for forwarded traffic. When your firewall allows a network only some ports, such as 80 and 443 for guests, close the
proxy's port (8080) to that network.

## Rules

The proxy uses the enabled block lists and your own rules, in AdBlock syntax. DNS lists contain mostly domains, so add a
browser list such as EasyList for URLs and page elements. The engine loads only while a device has the level `inspect`.
If a list file cannot be read, the proxy uses the other lists, and the log names the one that is missing.

The compiled rules are in `url-rules` below the proxy's directory, a few megabytes that the system can drop from memory and
read again. The next start uses them if nothing changed. You can delete the directory while Ampulex is stopped. When it
cannot be written, for example because the disk is full, the rules stay in memory and every start compiles them again.

A policy with `blocking = false` turns off inspection for its devices. The `lists` of a policy choose URL rules as well as
domains. Each choice with other URL rules needs an engine of its own, so choices that differ only in lists without URL rules
cost nothing. Engines are built one after the other. Until a new choice has its engine, its devices use the first one.

Ampulex includes a few scriptlets: `set-constant`, `abort-on-property-read`, `abort-on-property-write`,
`abort-current-script`, `no-setTimeout-if`, `no-setInterval-if`, `no-fetch-if`, `no-window-open-if`,
`addEventListener-defuser`, `remove-attr`, `remove-class` and `set-cookie`, with their usual short names. For uBlock
Origin's set, which is GPL-3.0 code of its own authors, put a resource file in the JSON format of Brave's
[adblock-rust](https://github.com/brave/adblock-rust) at `/var/lib/ampulex/resources.json`. Its entries win over the
included ones: each takes its own names, and one with the name of an included scriptlet takes all of its names. A file that cannot be read is left out, and the log says where it is wrong.

## Transparent mode

For a Linux router with nftables. Devices need no proxy setting:

```toml
[proxy]
enabled = true

[transparent]
enabled = true
interfaces = ["br-lan"]
```

`ampulexd` has to start as root. TCP ports 80 and 443 of devices above level `dns` go to the proxy, and QUIC is rejected for
them. Devices without the certificate work at level `connection`: Ampulex reads only the server name. Other protocols than
HTTP and TLS on these ports are forwarded, also those in which the server speaks first. A redirected request goes to
port 80, whatever port its `Host` header names. DNS answers to these devices do not mention HTTP/3, so that browsers do
not try it first: Firefox would wait 50 ms for it on the first visit to a site.

The proxy connects from the router itself, past the rules for forwarded traffic. So traffic to private networks and to the
networks of the router's interfaces, also those with public addresses such as an IPv6 guest network, is never redirected,
and QUIC to them is not rejected: your firewall rules between networks keep working. This follows the addresses as they
change. An explicit proxy, too, connects to such addresses only in the client's own network. That is judged by addresses:
a device that reaches the proxy by IPv4 cannot reach a public IPv6 address of the local network through it.

**Devices with a DNS server of their own.** Some devices and apps ask 8.8.8.8 or another server, whatever DHCP says. With
`redirect_dns`, Ampulex answers these queries:

```toml
[transparent]
enabled = true
interfaces = ["br-lan"]
redirect_dns = true
dns_exempt = ["192.168.1.5"]   # addresses, networks or MAC addresses that may ask others
```

- This counts for all devices behind the interfaces, also at level `dns`, and for devices with public IPv6 addresses whatever
  `dns.allow` says. Put a DNS server of your own in this network, such as Unbound, into `dns_exempt`, or it asks Ampulex.
- DNS over TLS and DNS over QUIC to other servers (port 853) are refused. A phone that has a provider as its private DNS has
  no internet until that is off or automatic.
- Ampulex has to listen on an address of the interface, as it does by default. Otherwise the queries are refused, and the
  overview says so.
- Servers in private networks stay reachable, such as that of a company over a VPN.
- DNS over HTTPS looks like any other website. Lists with the names of such servers block most of it.
- If Ampulex stops or dies, devices reach their own servers again, as they reach sites.

On a router with the minimal build, [the firewall of OpenWrt](configuration.md#openwrt) does the same.

The machine of a [paired instance](configuration.md#two-instances) is not redirected either while its proxy runs, whatever the
level of its device: what it sends has been filtered already.

A public network behind another router is not attached to this one, so it counts as the internet.

A connection that the daemon does not decide on within 10 seconds is closed.

All rules are in the nftables table `inet ampulex` and depend on an entry that expires after five seconds unless Ampulex
renews it. If the proxy or the daemon dies or freezes, traffic flows directly again in less than ten seconds. Stopping the
daemon removes the table. After a crash an inactive table can remain until the next start or reboot; `nft delete table inet
ampulex` removes it at once.

## Processes on Linux

| Process | User | Can |
|---|---|---|
| Supervisor | root | Start the other two, change the table `inet ampulex` |
| Core: DNS, API, panel, lists | `ampulex` | Use ports below 1024 |
| Proxy | `ampulex-proxy` | Read the CA key |

The package creates both users. Without them, or without root, everything runs as one user, and the panel says that the key
is not isolated.
