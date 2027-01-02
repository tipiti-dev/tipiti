// The steps from a fresh installation to the first filtered device.
import type { ListenerStatus, SeenDevice } from './api.gen.ts';
import { isLoopback } from './format.ts';
import { usePolling } from './store.ts';
import { Card } from './ui.tsx';

/**
 * The addresses of this server that devices can use for DNS, and the port.
 * A container only knows its wildcard address, so the address that reaches the
 * panel counts first. Otherwise the daemon names the best one first, and the
 * others are often bridges for containers.
 */
export function dnsServer(listeners: ListenerStatus[], hostname: string) {
  const dns = listeners.filter((l) => l.service === 'DNS (UDP)' && !l.error);
  const split = dns.map(({ address }) => {
    const colon = address.lastIndexOf(':');
    return { host: address.slice(0, colon).replace(/^\[|\]$/g, ''), port: Number(address.slice(colon + 1)) };
  });
  const own = hostname.replace(/^\[|\]$/g, '');
  const isAddress = own.includes(':') || /^\d+(\.\d+){3}$/.test(own);
  const isWildcard = (host: string) => host === '0.0.0.0' || host === '::';
  const reaches = split.some(({ host }) => host === own || isWildcard(host));
  const addresses =
    isAddress && !isLoopback(own) && reaches
      ? [own]
      : split
          .map(({ host }) => host)
          .filter((h) => !isWildcard(h) && !isLoopback(h) && !/^fe80:/i.test(h))
          .slice(0, 1);
  return { addresses, port: split[0]?.port ?? 53 };
}

/** What to do while no device asks yet, and the word that one does. */
export function FirstSteps(props: { listeners: ListenerStatus[]; onDone: () => void }) {
  // The server may ask itself, which says nothing about the network.
  const { data } = usePolling<SeenDevice[]>('/devices', 3);
  const first = data?.find(({ address }) => !isLoopback(address));
  const { addresses, port } = dnsServer(props.listeners, location.hostname);
  const server = addresses[0];
  return (
    <Card title={first ? 'Your network uses Ampulex' : 'Let your devices use Ampulex'}>
      {!first && (
        <>
          <ol class="steps">
            <li>
              Open the settings of your router and find the DNS server. It is usually under DHCP or LAN, and
              not under Internet.
            </li>
            <li>
              Enter {server ? <code>{server}</code> : 'the IP address of this machine'} as the only one. With
              a second server, devices pass by the filter whenever they ask that one.
            </li>
            <li>
              Turn Wi-Fi off and on again on a device, so that it takes the new setting, and open a website.
            </li>
          </ol>
          {port !== 53 && (
            <p class="issue">
              Ampulex listens on port {port}, but most devices can only use port 53. You can change it under{' '}
              <a href="#dns">DNS</a>.
            </p>
          )}
          <details>
            <summary>Only one device, or it does not work?</summary>
            <ul>
              <li>
                To try it on one device, enter the same address as the DNS server in its network settings.
              </li>
              <li>
                If nothing arrives, a firewall on this machine may keep queries out. Devices need port {port},
                UDP and TCP.
              </li>
              <li>
                If some ads stay, the router may also announce a DNS server of its own over IPv6. Turn that
                off, or enter the IPv6 address of this machine there.
              </li>
              <li>
                A browser or phone with "secure" or "private" DNS set to a provider asks that one. Set it to
                automatic.
              </li>
            </ul>
          </details>
        </>
      )}
      {/* The region is there before its text changes, or screen readers miss it. */}
      <p role="status">
        {first ? (
          <>
            <strong>{first.name ? `${first.name} (${first.address})` : first.address}</strong> asked its first
            queries. Give devices other rules under <a href="#devices">Devices</a>, or choose what is blocked
            under <a href="#filters">Filters</a>.
          </>
        ) : (
          <span class="muted">Waiting for the first query of a device…</span>
        )}
      </p>
      {first && (
        <button type="button" onClick={props.onDone}>
          Done
        </button>
      )}
    </Card>
  );
}
