# Security

Report problems privately through [GitHub security advisories](https://github.com/juliopolycarpo/tipiti/security/advisories/new),
not in public issues. Tipiti has no stable release yet, so only the latest version gets fixes.

## What Tipiti protects against

- **The internet.** DNS answers only clients from private networks unless you allow others, and limits queries per client.
  Origin certificates are always verified; Tipiti never hides an invalid one behind its own.
- **Other websites in your browser.** The panel checks host names, origins and a token for every change, so a website
  cannot use your session or reach the panel through DNS rebinding.
- **A compromised DNS process.** On Linux, DNS runs without root and cannot read the key of the certificate authority.

## What it does not protect against

- **Whoever runs the server.** With level `inspect`, the server can read the HTTPS traffic of that device. This is why
  inspection is chosen per device and never for a whole network.
- **Someone with root on the server**, who can read the CA key. You can keep the root key offline, see
  [docs/proxy.md](docs/proxy.md).
- **A compromised DNS process on enrolled devices.** It cannot take the CA key, but it decides what the proxy inspects and
  which rules and scriptlets run in pages. Isolation keeps the key safe, not the pages, while such a process is active.
- **On Windows and without root**, DNS and proxy run as the same user, so the DNS process could read the CA key. The panel
  says which case applies.
