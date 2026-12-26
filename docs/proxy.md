# Proxy, certificate and transparent mode

The proxy is off by default and runs as its own process. If it fails, DNS keeps working, and devices that use the
automatic configuration address or transparent mode connect directly.

## Set up a device

1. Turn on the proxy in the panel, under **Proxy**.
2. For HTTPS inspection, add the device under **Devices** with the level **Inspect HTTPS**. Skip this for `connection`.
3. On the device, open `http://<server>:8081`. The page shows how to install the certificate and enter the proxy settings,
   and tests whether the browser trusts the certificate. Compare the fingerprint with the one in the panel first.

Inspection means that this server can read the HTTPS traffic of that device. Banks, health, government and update services
are left out by default; add your own under **Never inspect**.

What will not work: apps with built-in certificates, and most Android apps other than browsers, reject the certificate.
After two failed handshakes with a host, Tipiti stops inspecting it for that device and lists it in the panel. HTTP/3 is
turned off for inspected devices, so browsers use HTTP/2.

If one site breaks, open the entry in the query log and choose **Never inspect**.

## Certificate authority

Each installation creates its own root certificate (10 years), an intermediate (1 year, renewed 45 days before its end)
and leaves for single hosts (14 days, in memory). The keys are in `/var/lib/tipiti-proxy`, which only the proxy's user can
enter.

- **Keep the root key offline.** The root signs only the intermediate, so inspection works without it:

  ```sh
  sudo tipitid export-ca-key > tipiti-root-key.pem    # store it somewhere safe
  sudo tipitid remove-ca-key
  ```

  Put it back as `/var/lib/tipiti-proxy/root-key.pem` when the panel shows that the intermediate is about to expire.
- **Replace the CA** in the panel. Every device has to install the new certificate; until then its inspected sites fail.
- **Remove it completely:** turn off the proxy, delete the certificate from each device as the enrollment page describes,
  and delete `/var/lib/tipiti-proxy`.

## Rules

The proxy uses the enabled block lists and your own rules, in AdBlock syntax. DNS lists contain mostly domains, so add a
browser list such as EasyList for URLs and page elements. The engine loads only while a device has the level `inspect`.
If a list file cannot be read, the proxy uses the other lists, and the log names the one that is missing.

The compiled rules are in `url-rules` below the proxy's directory, a few megabytes that the system can drop from memory and
read again. The next start uses them if nothing changed. You can delete the directory while Tipiti is stopped. When it
cannot be written, for example because the disk is full, the rules stay in memory and every start compiles them again.

A policy with `blocking = false` turns off inspection for its devices. The `lists` of a policy choose URL rules as well as
domains. Each choice with other URL rules needs an engine of its own, so choices that differ only in lists without URL rules
cost nothing. Engines are built one after the other. Until a new choice has its engine, its devices use the first one.

Tipiti includes a few scriptlets: `set-constant`, `abort-on-property-read`, `abort-on-property-write`,
`abort-current-script`, `no-setTimeout-if`, `no-setInterval-if`, `no-fetch-if`, `no-window-open-if`,
`addEventListener-defuser`, `remove-attr`, `remove-class` and `set-cookie`, with their usual short names. For uBlock
Origin's set, which is GPL-3.0 code of its own authors, put a resource file in the JSON format of Brave's
[adblock-rust](https://github.com/brave/adblock-rust) at `/var/lib/tipiti/resources.json`. Its entries win over the
included ones.

## Transparent mode

For a Linux router with nftables. Devices need no proxy setting:

```toml
[proxy]
enabled = true

[transparent]
enabled = true
interfaces = ["br-lan"]
```

`tipitid` has to start as root. TCP ports 80 and 443 of devices above level `dns` go to the proxy, and QUIC is rejected for
them. Devices without the certificate work at level `connection`: Tipiti reads only the server name. Traffic to private
networks is never redirected, so your firewall rules between networks keep working. An explicit proxy, too, connects to
private addresses only in the client's own network.

All rules are in the nftables table `inet tipiti` and depend on an entry that expires after five seconds unless Tipiti
renews it. If the proxy or the daemon dies or freezes, traffic flows directly again in less than ten seconds. Stopping the
daemon removes the table. After a crash an inactive table can remain until the next start or reboot; `nft delete table inet
tipiti` removes it at once.

## Processes on Linux

| Process | User | Can |
|---|---|---|
| Supervisor | root | Start the other two, change the table `inet tipiti` |
| Core: DNS, API, panel, lists | `tipiti` | Use ports below 1024 |
| Proxy | `tipiti-proxy` | Read the CA key |

The package creates both users. Without them, or without root, everything runs as one user, and the panel says that the key
is not isolated.
