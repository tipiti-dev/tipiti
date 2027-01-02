// Chooses where a service listens and shows which addresses that means.
import { useEffect, useId, useState } from 'preact/hooks';
import type { Interface } from './api.gen.ts';
import { get, whileVisible } from './api.ts';
import { describedBy, noteBelow } from './fields.tsx';
import { same, store, useStore } from './store.ts';
import { Chip } from './ui.tsx';

const CHOICES: [value: string, label: string, help: string][] = [
  ['localhost', 'This machine', '127.0.0.1 and ::1'],
  ['loopback', 'Loopback interface', 'every address of the loopback interface'],
  ['lan', 'Local network', 'every private address, followed as it changes'],
  ['all', 'All interfaces', '0.0.0.0 and [::], including public addresses'],
];

const withoutPrefix = (address: string) => address.replace(/\/\d+$/, '');

function isPrivate(address: string) {
  return /^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|f[cd]|fe[89ab])/i.test(address);
}

/** The addresses a selection means on this machine. */
export function resolveBind(targets: string[], interfaces: Interface[]): string[] {
  const up = interfaces.filter((i) => i.up);
  const addresses = (list: Interface[]) => list.flatMap((i) => i.addresses.map(withoutPrefix));
  const found = targets.flatMap((target) => {
    if (target === 'localhost') return ['127.0.0.1', '::1'];
    if (target === 'loopback') return addresses(up.filter((i) => i.loopback));
    if (target === 'lan') return addresses(up.filter((i) => !i.loopback)).filter(isPrivate);
    if (target === 'all') return ['0.0.0.0', '::'];
    if (target.startsWith('if:')) return addresses(up.filter((i) => i.name === target.slice(3)));
    return [target];
  });
  return [...new Set(found)];
}

// One answer for all controls of a page.
let known: Interface[] = [];
let asking = false;
const readers = new Set<(found: Interface[]) => void>();

function askForInterfaces() {
  if (asking) return;
  asking = true;
  get<Interface[]>('/interfaces')
    .then((found) => {
      if (same(found, known)) return;
      known = found;
      for (const reader of readers) reader(found);
    })
    .catch(() => {})
    .finally(() => {
      asking = false;
    });
}

/** The interfaces of the server, asked when the page opens or becomes visible. */
export function useInterfaces(): Interface[] {
  const [found, setFound] = useState(known);
  useEffect(() => {
    readers.add(setFound);
    setFound(known);
    const end = whileVisible(() => {
      askForInterfaces();
      return () => {};
    });
    return () => {
      readers.delete(setFound);
      end();
    };
  }, []);
  return found;
}

/** What the lists of clients that may use a service accept. */
export const AccessHelp = () => (
  <>
    <code>private</code> is every private address, <code>onlink</code> the networks that this server is
    attached to, and <code>any</code> everyone. Addresses and networks such as <code>192.168.1.0/24</code>{' '}
    work too.
  </>
);

export function Bind(props: { path: string; label: string }) {
  const interfaces = useInterfaces();
  const [address, setAddress] = useState('');
  const id = useId();
  const targets = useStore((s) => s.value<string[]>(props.path));
  const toggle = (target: string) => store.toggle(props.path, target);
  const known = new Set([...CHOICES.map(([value]) => value), ...interfaces.map((i) => `if:${i.name}`)]);
  const custom = targets.filter((target) => !known.has(target));
  const issue = useStore((s) => s.issueWithin(props.path));
  const add = () => {
    const value = address.trim();
    if (value && !targets.includes(value)) store.append(props.path, value);
    setAddress('');
  };
  return (
    <fieldset
      class={`field wide bind${issue ? ' invalid' : ''}`}
      data-path={props.path}
      aria-describedby={describedBy(!!issue && `${id}-issue`, `${id}-help`)}
    >
      <legend>{props.label}</legend>
      <div class="chips">
        {CHOICES.map(([value, label, help]) => (
          <Chip key={value} on={targets.includes(value)} title={help} onClick={() => toggle(value)}>
            {label}
          </Chip>
        ))}
        {interfaces
          .filter((i) => !i.loopback)
          .map((i) => (
            <Chip
              key={i.name}
              on={targets.includes(`if:${i.name}`)}
              title={i.addresses.join('\n')}
              onClick={() => toggle(`if:${i.name}`)}
            >
              {i.name}
            </Chip>
          ))}
        {custom.map((target) => (
          <Chip key={target} on title="Remove" onClick={() => toggle(target)}>
            {target}
          </Chip>
        ))}
        <input
          class="chip-input"
          aria-label="Add an IP address"
          placeholder="IP address"
          value={address}
          onInput={(e) => setAddress(e.currentTarget.value)}
          onBlur={add}
          onKeyDown={(e) => e.key === 'Enter' && add()}
        />
      </div>
      {noteBelow('issue', `${id}-issue`, issue)}
      <p class="help" id={`${id}-help`}>
        Listens on {resolveBind(targets, interfaces).join(', ') || 'nothing'}.
      </p>
    </fieldset>
  );
}
