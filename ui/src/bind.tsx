// Chooses where a service listens and shows which addresses that means.
import { useState } from 'preact/hooks';
import type { Interface } from './api.gen.ts';
import { usePolling, useStore } from './store.ts';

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

export function Bind(props: { path: string; label: string }) {
  const store = useStore();
  const { data } = usePolling<Interface[]>('/interfaces', 15);
  const [address, setAddress] = useState('');
  const interfaces = data ?? [];
  const targets = store.value<string[]>(props.path);
  const toggle = (target: string) =>
    store.set(
      props.path,
      targets.includes(target) ? targets.filter((t) => t !== target) : [...targets, target],
    );
  const known = new Set([...CHOICES.map(([value]) => value), ...interfaces.map((i) => `if:${i.name}`)]);
  const custom = targets.filter((target) => !known.has(target));
  const issue = store.issues.find((i) => i.path.startsWith(props.path))?.message;
  const add = () => {
    const value = address.trim();
    if (value && !targets.includes(value)) store.set(props.path, [...targets, value]);
    setAddress('');
  };
  return (
    <fieldset class={`field wide bind${issue ? ' invalid' : ''}`}>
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
      {issue && <p class="issue">{issue}</p>}
      <p class="help">Listens on {resolveBind(targets, interfaces).join(', ') || 'nothing'}.</p>
    </fieldset>
  );
}

function Chip(props: {
  on: boolean;
  title: string;
  onClick: () => void;
  children: preact.ComponentChildren;
}) {
  return (
    <button type="button" class="chip" aria-pressed={props.on} title={props.title} onClick={props.onClick}>
      {props.children}
    </button>
  );
}
