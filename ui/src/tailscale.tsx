// Notices Tailscale on this machine and offers one switch for its devices. The
// switch only edits `dns.bind` and `dns.allow`, and keeps no setting of its own.
import type { Config, Interface } from './api.gen.ts';
import { resolveBind, useInterfaces } from './bind.tsx';
import { LabeledSwitch } from './fields.tsx';
import { store, useStore } from './store.ts';
import { Badge } from './ui.tsx';

/** What Tailscale gives its devices. Providers use the IPv4 network for their customers, too. */
const NETWORKS = { IPv4: '100.64.0.0/10', IPv6: 'fd7a:115c:a1e0::/48' } as const;
type Family = keyof typeof NETWORKS;

/** Settings of a service that say where it listens and whom it answers. */
interface Access {
  bind: string[];
  allow: string[];
}

/** An IPv4 address, or the first 48 bits of an IPv6 address, as binary digits. */
function binary(address: string): string {
  const digits = (parts: string[], radix: number, width: number) =>
    parts.map((part) => (Number.parseInt(part, radix) || 0).toString(2).padStart(width, '0')).join('');
  if (!address.includes(':')) return digits(address.split('.'), 10, 8);
  const groups = (address.split('::')[0] ?? '').split(':');
  return digits(
    [0, 1, 2].map((n) => groups[n] ?? ''),
    16,
    16,
  );
}

/** Whether `outer`, an address or a network, has all of the network `inner` in it. */
function covers(outer: string, inner: string): boolean {
  const [address = '', length] = outer.split('/');
  const [network = '', innerLength] = inner.split('/');
  if (address.includes(':') !== network.includes(':')) return false;
  const bits = length === undefined ? Number.POSITIVE_INFINITY : Number(length);
  return bits <= Number(innerLength) && binary(address).slice(0, bits) === binary(network).slice(0, bits);
}

const familiesOf = (i: Interface) =>
  (Object.keys(NETWORKS) as Family[]).filter((family) => addressesIn(i, family).length > 0);

const addressesIn = (i: Interface, family: Family) => {
  const length = NETWORKS[family].split('/')[1];
  const addresses = i.addresses.map((address) => address.replace(/\/\d+$/, ''));
  return addresses.filter((address) => covers(NETWORKS[family], `${address}/${length}`));
};

/**
 * The interface of Tailscale. Its name differs between systems, and only its
 * IPv6 network belongs to Tailscale alone. Without IPv6, the name has to help.
 */
export const tailscaleInterface = (interfaces: Interface[]) =>
  interfaces.find((i) => i.up && familiesOf(i).includes('IPv6')) ??
  interfaces.find((i) => i.up && /^tailscale/i.test(i.name) && familiesOf(i).length > 0);

const allows = (allow: string[], family: Family) =>
  allow.some(
    (entry) =>
      entry === 'any' || (entry === 'private' && family === 'IPv6') || covers(entry, NETWORKS[family]),
  );

const listens = (bind: string[], i: Interface, family: Family, interfaces: Interface[]) => {
  const found = resolveBind(bind, interfaces);
  return (
    found.includes(family === 'IPv4' ? '0.0.0.0' : '::') ||
    addressesIn(i, family).some((address) => found.includes(address))
  );
};

/** The kinds of addresses with which devices of Tailscale reach a service. */
export function answered({ bind, allow }: Access, tailscale: Interface, interfaces: Interface[]): Family[] {
  return familiesOf(tailscale).filter(
    (family) => listens(bind, tailscale, family, interfaces) && allows(allow, family),
  );
}

const isOn = (access: Access, tailscale: Interface, interfaces: Interface[]) =>
  answered(access, tailscale, interfaces).length === familiesOf(tailscale).length;

/** Adds only what is missing. */
export function turnOn({ bind, allow }: Access, tailscale: Interface, interfaces: Interface[]): Access {
  const families = familiesOf(tailscale);
  const isListening = families.every((family) => listens(bind, tailscale, family, interfaces));
  const missing = families.filter((family) => !allows(allow, family)).map((family) => NETWORKS[family]);
  return { bind: isListening ? bind : [...bind, `if:${tailscale.name}`], allow: [...allow, ...missing] };
}

/**
 * Takes out what {@link turnOn} adds. What the saved settings had before the
 * switch was on stays.
 */
export function turnOff(
  access: Access,
  saved: Access,
  tailscale: Interface,
  interfaces: Interface[],
): Access {
  const before = isOn(saved, tailscale, interfaces) ? [] : [...saved.bind, ...saved.allow];
  const own = [`if:${tailscale.name}`, ...Object.values(NETWORKS)].filter((entry) => !before.includes(entry));
  const others = (list: string[]) => list.filter((entry) => !own.includes(entry));
  return { bind: others(access.bind), allow: others(access.allow) };
}

/** Other interfaces with an address from the network that Tailscale shares with providers. */
const sharing = (tailscale: Interface, interfaces: Interface[]) =>
  interfaces.filter(
    (i) => i.up && !i.loopback && i.name !== tailscale.name && addressesIn(i, 'IPv4').length > 0,
  );

function panelNote(panel: Config['panel'], tailscale: Interface, interfaces: Interface[]) {
  const open = panel.enabled ? answered(panel, tailscale, interfaces) : [];
  if (open.length === 0) return 'The panel stays closed to them.';
  const how = open.length < familiesOf(tailscale).length ? `, over ${open[0]} only` : '';
  return (
    <>
      The panel has <a href="#settings/panel">its own settings</a>, which let these devices reach it{how}.
    </>
  );
}

/** Shows nothing on a machine without Tailscale. */
export function Tailscale() {
  const interfaces = useInterfaces();
  const bind = useStore((s) => s.value<string[]>('dns.bind'));
  const allow = useStore((s) => s.value<string[]>('dns.allow'));
  const saved = useStore((s) => s.saved?.dns);
  const panel = useStore((s) => s.value<Config['panel']>('panel'));
  const tailscale = tailscaleInterface(interfaces);
  if (!tailscale) return null;
  const now = { bind, allow };
  const on = isOn(now, tailscale, interfaces);
  const without = turnOff(now, saved ?? now, tailscale, interfaces);
  // Entries such as `all` and `any` are not of this switch.
  const isCovered = on && isOn(without, tailscale, interfaces);
  const partly = answered(now, tailscale, interfaces)[0];
  const then = on ? now : turnOn(now, tailscale, interfaces);
  const change = (next: Access) => {
    store.set('dns.bind', next.bind);
    store.set('dns.allow', next.allow);
  };
  return (
    <LabeledSwitch
      label="Answer devices on Tailscale"
      value={on}
      disabled={isCovered}
      onChange={(value) => change(value ? then : without)}
      help={
        <>
          {isCovered
            ? 'The addresses and clients chosen here already include them. '
            : `Listens on ${tailscale.name} and answers the addresses that Tailscale gives to devices. `}
          {!on && partly && `Now they get answers over ${partly} only. `}
          {panelNote(panel, tailscale, interfaces)}
          {sharing(tailscale, interfaces).map((other) => (
            <span class="help block" key={other.name}>
              <Badge kind="warning">Shared addresses</Badge> {other.name} has an address from{' '}
              <code>{NETWORKS.IPv4}</code> too, as customers of some providers do.{' '}
              {listens(then.bind, other, 'IPv4', interfaces)
                ? 'Ampulex listens there, so with this switch it also answers that network.'
                : 'With this switch, Ampulex would also answer that network if it listened there.'}
            </span>
          ))}
        </>
      }
    />
  );
}
