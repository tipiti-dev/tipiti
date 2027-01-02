# What is verified

What Ampulex has to meet, with the evidence for each criterion. A criterion is checked only when a test covers it or a
measurement is recorded here. The open ones need hardware, devices or time that no automated test provides.

Measured on 2026-12-24, the first table below on 2026-12-28, and the router on 2026-12-30. "CI" means GitHub's x86-64 and ARM64 Linux runners; ARM64 there is a server, not a router.

## Assumptions

- [x] RAM, CPU, latency and size on a real ARM64 router, see [below](#on-a-router).
- [x] AdGuard Home on the same hardware: on x86-64 in [comparison.md](comparison.md), on the router [below](#on-a-router).
- [x] The proxy tried on 50 real sites (`bench/sites.sh`). 47 answered with the same status as without it. The other three
  (`nytimes.com`, `theguardian.com`, `amazon.com`) treat `curl` as a bot and gave the *fuller* page through Ampulex. Two
  sites were also loaded in Chromium: elements were hidden and scriptlets ran, also under GitHub's strict content policy.
  The trial found one defect, a 16 KB limit for HTTP/2 headers, which is fixed.
- [x] Budgets confirmed. `bench/budgets.sh` runs in CI and fails when one is exceeded.
- [x] Go for `hyper` with `rustls` and `aws-lc-rs`, see [decisions.md](decisions.md).

| 500,000 domains | Budget | x86-64 | ARM64 |
|---|---|---|---|
| Program, minimal / standard | 10 / 30 MB | 10 / 16 MB | 8 / 14 MB |
| Resident memory, minimal | 40 MiB | 11 MiB | 10 MiB |
| Resident memory, standard | 60 MiB | 16 MiB | 14 MiB |
| Resident memory, everything on, plus 60,000 browser rules | 150 MiB | 32 MiB | 28 MiB |
| Disk writes at idle | 0 | 0 | 0 |
| Local answers per second, standard, 32 in flight | | 206,000 | 84,000 to 182,000 |
| Latency, median / 99th percentile | | 0.15 / 0.21 ms | 0.37 / 0.46 ms |

The ARM64 runners are of two kinds, one twice as fast as the other; the latency is from the slower one.

[comparison.md](comparison.md) has the numbers of AdGuard Home, Pi-hole, Blocky and other filtering proxies.

### On a router

The OpenWrt package beside the AdGuard Home 1.0.1 that already served a home, on a router with two Cortex-A53 and 256 MB (MediaTek
Filogic, OpenWrt 25.12.5). Both had the AdGuard DNS list; AdGuard Home had two more with 1,500 lines together. A computer
in the network asked for 50 popular and 50 blocked names, 400 queries per second for 20 seconds, twice for each:

| | Ampulex | AdGuard Home |
|---|---|---|
| Resident memory before the load | 6.5 MiB | 77 MiB |
| Resident memory under load | 6.7 MiB | 111 MiB |
| CPU for each query | 0.23 ms | 1.17 ms |
| Latency, median | 0.57 ms | 1.27 ms |
| 95th percentile | 0.97 ms | 1.69 ms |
| 99th percentile | 13.2 ms | 7.5 ms |

AdGuard Home had run for a day and Ampulex for a minute, so the memory before the load favors Ampulex. The 99th percentile
is names whose answer had just expired: Ampulex asked the upstream, 10 ms away, while AdGuard Home sends the expired answer
and asks afterwards. Since #261, Ampulex does that too for the first client. The same names at 40 queries per second, closer
to a home, for 60 seconds, twice for each:

| | `stale_first` off | on |
|---|---|---|
| Latency, median | 0.70 ms | 0.66 ms |
| 95th percentile | 1.02 ms | 0.82 ms |
| 99th percentile | 14.9 ms | 0.94 ms |

At 400 per second, the 99th percentile stays between 4 and 13 ms with both, because of one site whose answers may be kept for
a second at most.

Without a limit, Ampulex answered 6,900 queries per second from that computer, with 7.1 MiB. It was
idle with 10 ms of CPU in a minute, and the program takes 4.7 MB of storage.

## DNS core

- [x] Outage, packet loss, slow upstream, recovery and total failure in simulated time: `ampulex-dns`, `upstream` tests.
- [x] Losing the active upstream under load fails no query:
  `losing_the_active_upstream_under_load_fails_no_query`.
- [x] NXDOMAIN never triggers fallback and `fallback = "none"` never leaks: `negative_answers_never_trigger_fallback`,
  `fallback_follows_pool_route_and_never_leaks`.
- [x] Queries from other networks are refused: `clients_outside_allowed_networks_are_refused`.
- [x] 24-hour soak with the static x86-64 release build of December 29 (`bench/soak.sh`, four processors): 1,440 rounds of
  58 seconds, 23 h 16 min in total, with about 600 million queries and 200,000 new names per round. No query was lost or
  failed, 25 descriptors in every round, memory between 16.8 and 18.7 MiB, 18.5 MiB after the first tenth and
  16.9 MiB at the end. The rate fell from 8,200 to about 7,000 queries per second after the first hour; a fresh daemon
  started after the run was no faster, so the machine had slowed down, not the daemon.

## Tailscale and WireGuard

- [x] The [guide](vpn.md) was followed on 2027-01-02, with Ampulex as root on Linux. The tailnet was Headscale 0.29.9 with
  clients of Tailscale 1.104.7, and the switch in the panel was used: IPv4 and IPv6, a policy by address, Ampulex started before
  the VPN, both ways with an exit node, the names of devices, and the loop that the guide warns about. WireGuard had a server
  and one client, over both families.
- [ ] The service of Tailscale itself and a phone. Headscale does not have "Use with exit node", so the test used a build that
  sends this option to the clients.

## Filtering, API and panel

- [x] Every block shows list and rule: `resolves_blocks_explains_and_pauses`.
- [x] Bad, oversized and interrupted updates keep the previous version: `bad_updates_keep_the_previous_version`,
  `oversized_sets_and_downloads_are_rejected_with_a_warning`, `bad_transfers_are_errors`.
- [x] Limits hold at their boundary, including minimums: `minimums_are_enforced_at_the_boundary` and the tests of each cache,
  queue and slot counter.
- [x] The panel works without internet access: its content policy forbids every external request, and a test compares the
  settings with the controls.
- [x] OpenWrt minimal installs, upgrades and uninstalls on reference hardware. On the router [above](#on-a-router), the
  packages installed in 2 seconds, came back after a crash, kept settings over an upgrade and started the new program.
  After removing them and the leftovers that the guide names, every file of the system was as before. Not tried there: a
  reboot, `sysupgrade`, and Ampulex on port 53. `packaging/openwrt/test-service.sh` checks boot, upgrade, new settings,
  crash, stop, what `sysupgrade` keeps and the dnsmasq commands of the guide in an OpenWrt container in CI.
- [x] All three budget scenarios pass in CI.

## Explicit proxy and CA

- [x] Killing the proxy does not affect DNS: `runs_beside_dns_and_only_when_enabled`.
- [ ] Enrollment on Windows, macOS, Linux, Android and iOS. Done on Linux: in Debian and Fedora, following the page's steps
  makes `curl` accept inspected sites, and following the removal steps undoes it. *The other systems are open: they need the
  devices.* The page, all file formats and the trust test are covered by `enrollment_page_and_trust_test`.
- [x] Invalid, expired and self-signed origin certificates fail for the client:
  `invalid_origin_certificates_still_fail_for_the_client`.
- [x] The core cannot read the CA key: `tests/gateway.sh`, on Linux when started as root with both users. Not on Windows or
  without root, which the panel shows.
- [x] Without the proxy there is no process or listener: `runs_beside_dns_and_only_when_enabled`.

## Cosmetics and compatibility

- [x] Pinned apps recover without user action, after two failures: `refused_certificates_are_reported`,
  `repeated_failures_stop_inspection`, `pairs_survive_a_restart_without_waiting_for_the_disk`. *Not tried with a real pinned app.*
- [x] Downloads and streaming do not grow memory: `slow_clients_do_not_make_the_proxy_buffer`,
  `a_page_above_the_memory_limit_passes_unchanged`.
- [x] No regression against the recorded site suite. `bench/render-sites.mjs` renders 50 sites in Chromium, directly and with
  every connection inspected, and compares status, title, text and images. 41 work, none is broken, and 9 refuse the
  headless browser with and without Ampulex. The result is recorded in `bench/sites-rendered.json`, and a second run matched
  it. Run by hand, because it contacts the sites.
- [x] Filtering can be turned off for one site: **Never inspect** in the query log and on the proxy page.

## Transparent mode

`crates/ampulexd/tests/gateway.sh` runs in CI on a simulated network and covers all of these.

- [x] IPv4 and IPv6 behave the same.
- [x] A killed or frozen proxy, core or supervisor restores direct connections within 10 seconds. Measured: 4 to 9.
- [x] Stopping removes every rule. After a crash, rules are inactive and disappear at the next start or reboot.
- [x] Devices without the CA work at level 0 or 1.

## Parsers

- [x] Parsers for DNS, lists, ClientHello and HTML are fuzzed (`fuzz/`, weekly in CI). First runs of 20 minutes each: 45
  million inputs for ClientHello, 7 for lists, 4 for compiled lists and 4 for pages without a finding. DNS messages had three
  defects that produced broken replies; they are fixed with regression tests, and 5.6 million inputs since then found no more.

## Not done

- Clients are not part of this repository yet.
