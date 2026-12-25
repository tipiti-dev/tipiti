# What is verified

State of the acceptance criteria of the plan, with the evidence for each. A criterion is checked only when a test covers it
or a measurement is recorded here. The open ones need hardware, devices or time that no automated test provides.

Measured on 2026-12-24. "CI" means GitHub's x86-64 and ARM64 Linux runners; ARM64 there is a server, not a router.

## Phase 0: assumptions

- [ ] RAM, CPU, latency and size on a real ARM64 router. *Open: needs the router.* On x86-64 and ARM64 servers, see below.
- [ ] AdGuard Home on the same hardware. Done on x86-64, see below. *Open on a router.*
- [x] The proxy tried on 50 real sites (`bench/sites.sh`). 47 answered with the same status as without it. The other three
  (`nytimes.com`, `theguardian.com`, `amazon.com`) treat `curl` as a bot and gave the *fuller* page through Tipiti. Two
  sites were also loaded in Chromium: elements were hidden and scriptlets ran, also under GitHub's strict content policy.
  The trial found one defect, a 16 KB limit for HTTP/2 headers, which is fixed.
- [x] Budgets confirmed. `bench/budgets.sh` runs in CI and fails when one is exceeded.
- [x] Go for `hyper` with `rustls` and `aws-lc-rs`, see [decisions.md](decisions.md).

| 500,000 domains | Budget | x86-64 | ARM64 |
|---|---|---|---|
| Program, minimal / standard | 10 / 30 MB | 9 / 14 MB | 7 / 12 MB |
| Resident memory, minimal | 40 MiB | 27 MiB | 24 MiB |
| Resident memory, standard | 60 MiB | 27 MiB | 28 MiB |
| Resident memory, everything on, plus 60,000 browser rules | 150 MiB | 62 MiB | 63 MiB |
| Disk writes at idle | 0 | 0 | 0 |
| Local answers per second, 32 in flight | | 126,000 | 135,000 |
| Latency, median / 99th percentile | | 0.22 / 0.52 ms | 0.23 / 0.36 ms |

Compared with AdGuard Home 1.0.3 (`bench/compare-adguard-home.sh`, same machine under WSL2, whose slow system calls limit
both):

| | Tipiti | AdGuard Home |
|---|---|---|
| Resident memory, idle | 16 MiB | 129 MiB |
| Resident memory, after load | 23 MiB | 293 MiB |
| Median latency, one query at a time | 0.12 ms | 0.35 ms |
| Queries per second, 32 in flight | 13,400 at 115% CPU | 18,300 at 317% CPU |

## Phase 1: DNS core

- [x] Outage, packet loss, slow upstream, recovery and total failure in simulated time: `tipiti-dns`, `upstream` tests.
- [x] Losing the active upstream under load fails no query:
  `losing_the_active_upstream_under_load_fails_no_query`.
- [x] NXDOMAIN never triggers fallback and `fallback = "none"` never leaks: `negative_answers_never_trigger_fallback`,
  `fallback_follows_pool_route_and_never_leaks`.
- [x] Queries from other networks are refused: `clients_outside_allowed_networks_are_refused`.
- [ ] 24-hour soak. *Open: passed on the build of December 24, to be repeated on the release candidate*, because the
  filter, the log and the proxy changed since (#20 to #35). That run had 1,440 rounds of 58 seconds, 23 h 46 min in
  total, with 386 million queries and 200,000 new names per round (`bench/soak.sh`): no query lost or failed, 24
  descriptors in every round, memory between 14.9 and 26.9 MiB, 24.7 MiB after the first tenth and 14.9 MiB at the end.

## Phase 2: filtering, API and panel

- [x] Every block shows list and rule: `resolves_blocks_explains_and_pauses`.
- [x] Bad, oversized and interrupted updates keep the previous version: `bad_updates_keep_the_previous_version`,
  `oversized_sets_and_downloads_are_rejected_with_a_warning`, `bad_transfers_are_errors`.
- [x] Limits hold at their boundary, including minimums: `minimums_are_enforced_at_the_boundary` and the tests of each cache,
  queue and slot counter.
- [x] The panel works without internet access: its content policy forbids every external request, and a test compares the
  settings with the controls.
- [ ] OpenWrt minimal installs, upgrades and uninstalls on reference hardware. *Open: needs the router.* Without it: the
  OpenWrt 25.12.7 SDK builds the package for `aarch64_cortex-a53` (2.4 MB). In an emulated ARM64 OpenWrt 25.12 it installs,
  serves, upgrades with settings and data kept, and uninstalls. `packaging/openwrt/test-service.sh` checks boot, upgrade,
  new settings, crash and stop in an OpenWrt container in CI. These trials found that the service did not start at boot and
  that an upgrade left the old program running; both are fixed.
- [x] All three budget scenarios pass in CI.

## Phase 3: explicit proxy and CA

- [x] Killing the proxy does not affect DNS: `runs_beside_dns_and_only_when_enabled`.
- [ ] Enrollment on Windows, macOS, Linux, Android and iOS. Done on Linux: in Debian and Fedora, following the page's steps
  makes `curl` accept inspected sites, and following the removal steps undoes it. *The other systems are open: they need the
  devices.* The page, all file formats and the trust test are covered by `enrollment_page_and_trust_test`.
- [x] Invalid, expired and self-signed origin certificates fail for the client:
  `invalid_origin_certificates_still_fail_for_the_client`.
- [x] The core cannot read the CA key: `tests/gateway.sh`, on Linux when started as root with both users. Not on Windows or
  without root, which the panel shows.
- [x] Without the proxy there is no process or listener: `runs_beside_dns_and_only_when_enabled`.

## Phase 4: cosmetics and compatibility

- [x] Pinned apps recover without user action, after two failures: `refused_certificates_are_reported`,
  `repeated_failures_stop_inspection_and_survive_a_restart`. *Not tried with a real pinned app.*
- [x] Downloads and streaming do not grow memory: `slow_clients_do_not_make_the_proxy_buffer`,
  `a_page_above_the_memory_limit_passes_unchanged`.
- [x] No regression against the recorded site suite. `bench/render-sites.mjs` renders 50 sites in Chromium, directly and with
  every connection inspected, and compares status, title, text and images. 41 work, none is broken, and 9 refuse the
  headless browser with and without Tipiti. The result is recorded in `bench/sites-rendered.json`, and a second run matched
  it. Run by hand, because it contacts the sites.
- [x] Filtering can be turned off for one site: **Never inspect** in the query log and on the proxy page.

## Phase 5: transparent mode

`crates/tipitid/tests/gateway.sh` runs in CI on a simulated network and covers all of these.

- [x] IPv4 and IPv6 behave the same.
- [x] A killed or frozen proxy, core or supervisor restores direct connections within 10 seconds. Measured: 4 to 9.
- [x] Stopping removes every rule. After a crash, rules are inactive and disappear at the next start or reboot.
- [x] Devices without the CA work at level 0 or 1.

## Tests required for every phase

- [x] Parsers for DNS, lists, ClientHello and HTML are fuzzed (`fuzz/`, weekly in CI). First runs of 20 minutes each: 45
  million inputs for ClientHello, 7 for lists, 4 for compiled lists and 4 for pages without a finding. DNS messages had three
  defects that produced broken replies; they are fixed with regression tests, and 5.6 million inputs since then found no more.

## Not done

- Clients (phase 6) are not part of this repository yet.
