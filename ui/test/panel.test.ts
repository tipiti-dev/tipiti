import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Interface, QueryEntry } from '../src/api.gen.ts';
import { whileVisible } from '../src/api.ts';
import { resolveBind } from '../src/bind.tsx';
import { ticks } from '../src/chart.tsx';
import { ago, bytes, duration, milliseconds, parseBytes, percent } from '../src/format.ts';
import { fromDetail, toDetail } from '../src/pages/dns.tsx';
import { uniqueId } from '../src/pages/filters.tsx';
import { passes, withArrivals, withRule } from '../src/pages/queries.tsx';
import { getPath, normalizePath, setPath } from '../src/store.ts';

const root = join(import.meta.dir, '../..');

/** Every setting of the configuration, with `*` for list positions. */
function settings(): string[] {
  const { schemas } = JSON.parse(
    readFileSync(join(root, 'crates/tipiti-protocol/openapi.json'), 'utf8'),
  ).components;
  // The editor of a pool handles its upstreams as one value.
  const whole = new Set(['UpstreamConfig']);
  const walk = (name: string, prefix: string): string[] =>
    Object.entries<Record<string, never>>(schemas[name].properties).flatMap(([key, property]) => {
      const path = prefix + key;
      const reference = JSON.stringify(property).match(/schemas\/(\w+)/)?.[1];
      if (!reference || whole.has(reference) || !schemas[reference].properties) return [path];
      return walk(reference, `${path}.${(property as { type?: string }).type === 'array' ? '*.' : ''}`);
    });
  return walk('Config', '');
}

function sources(): string {
  const directory = join(root, 'ui/src');
  return readdirSync(directory, { recursive: true, encoding: 'utf8' })
    .filter((file) => file.endsWith('.tsx'))
    .map((file) => readFileSync(join(directory, file), 'utf8'))
    .join('\n');
}

test('the panel has a control for every setting', () => {
  // `path` constants inside a component stand for one list entry.
  const code = sources();
  const found = new Set<string>();
  for (const [, , text] of code.matchAll(/(?:data-)?path=\{?(["'`])([^"'`]+)\1/g)) found.add(text ?? '');
  const bases = [...code.matchAll(/const path = `([^`]+)`/g)].map(([, base]) => base ?? '');
  const covered = new Set(
    [...found].flatMap((path) =>
      (path.startsWith('${path}') ? bases.map((base) => base + path.slice('${path}'.length)) : [path]).map(
        (full) => full.replace(/\$\{[^}]+\}/g, '*'),
      ),
    ),
  );
  expect(settings().length).toBeGreaterThan(70);
  expect(settings().filter((path) => !covered.has(path))).toEqual([]);
});

describe('settings paths', () => {
  const config = { dns: { pool: [{ name: 'a' }, { name: 'b' }], port: 53 } };
  test('read and replace without touching the original', () => {
    const next = setPath(config, 'dns.pool.1.name', 'c');
    expect(getPath(next, 'dns.pool.1.name')).toBe('c');
    expect(config.dns.pool[1]?.name).toBe('b');
    expect(next.dns.pool[0]).toBe(config.dns.pool[0] as { name: string });
    expect(Array.isArray(next.dns.pool)).toBe(true);
    expect(getPath(config, 'dns.nothing.here')).toBeUndefined();
  });
  test('daemon paths match panel paths', () => {
    expect(normalizePath('dns.pool[0].upstreams[2]')).toBe('dns.pool.0.upstreams.2');
  });
});

test('sizes and times', () => {
  for (const [text, value] of [
    ['8MiB', 8 << 20],
    ['512 kib', 512 << 10],
    ['0', 0],
    ['1g', 2 ** 30],
  ] as const)
    expect(parseBytes(text)).toBe(value);
  for (const text of ['', 'MiB', '1.5MiB', '1TiB', '-1']) expect(parseBytes(text)).toBeNull();
  expect([bytes(900), bytes(2 << 20), bytes(64 << 20)]).toEqual(['900 B', '2.0 MiB', '64 MiB']);
  expect([duration(0), duration(59), duration(3700), duration(90_000)]).toEqual([
    '0 s',
    '59 s',
    '1 h 1 min',
    '1 d 1 h',
  ]);
  expect([milliseconds(0), milliseconds(900), milliseconds(1500), milliseconds(42_000)]).toEqual([
    '–',
    '900 µs',
    '1.5 ms',
    '42 ms',
  ]);
  expect([percent(0, 0), percent(1, 3), percent(1, 200)]).toEqual(['0%', '33%', '0.5%']);
  expect([ago(0), ago(1000, 1002), ago(1000, 4700)]).toEqual(['never', 'now', '1 h ago']);
});

test('chart ticks are round and cover the maximum', () => {
  for (const max of [0, 1, 7, 99, 1234, 1_000_000]) {
    const lines = ticks(max);
    expect(lines.at(-1)).toBeGreaterThanOrEqual(Math.max(1, max));
    expect(lines.length).toBeLessThanOrEqual(5);
    expect(lines.every(Number.isInteger)).toBe(true);
  }
});

test('bind preview follows the daemon', () => {
  const interfaces: Interface[] = [
    { name: 'lo', addresses: ['127.0.0.1/8', '::1/128'], loopback: true, up: true },
    {
      name: 'eth0',
      addresses: ['192.168.1.10/24', '2001:db8::1/64', 'fe80::1/64'],
      loopback: false,
      up: true,
    },
    { name: 'eth1', addresses: ['10.0.0.1/24'], loopback: false, up: false },
  ];
  expect(resolveBind(['lan'], interfaces)).toEqual(['192.168.1.10', 'fe80::1']);
  expect(resolveBind(['localhost', 'loopback'], interfaces)).toEqual(['127.0.0.1', '::1']);
  expect(resolveBind(['if:eth0', '192.168.1.10'], interfaces)).toHaveLength(3);
  expect(resolveBind(['if:eth1'], interfaces)).toEqual([]);
});

test('upstreams stay plain URLs when possible', () => {
  expect(fromDetail(toDetail('tls://1.1.1.1'))).toBe('tls://1.1.1.1');
  expect(fromDetail({ url: 'tls://a.b', weight: 2, addresses: [] })).toEqual({ url: 'tls://a.b', weight: 2 });
});

test('custom rules replace their opposite', () => {
  expect(withRule(['||a.com^', 'other'], 'a.com', true)).toEqual(['other', '@@||a.com^']);
  expect(withRule(['@@||a.com^'], 'a.com', false)).toEqual(['||a.com^']);
});

test('ids are unique and never reserved', () => {
  expect(uniqueId('My List!', ['my-list'])).toBe('my-list-2');
  expect(uniqueId('custom', [])).toBe('custom-2');
  expect(uniqueId('日本', [])).toBe('item');
});

test('live entries respect the filters', () => {
  const entry = {
    domain: 'ads.example.com',
    client: '10.0.0.2',
    device: 'tv',
    outcome: 'blocked',
  } as QueryEntry;
  expect(passes(entry, 'EXAMPLE', 'tv', 'blocked')).toBe(true);
  expect(passes(entry, '', '10.0.0.2', '')).toBe(true);
  expect(passes(entry, '', 'phone', '')).toBe(false);
  expect(passes(entry, '', '', 'cached')).toBe(false);
});

test('entries that arrive while the log loads stay', () => {
  const entries = (...ids: number[]) => ids.map((id) => ({ id }) as QueryEntry);
  const ids = (page: number[], shown: number[], newestBefore: number) =>
    withArrivals(entries(...page), entries(...shown), newestBefore).map((entry) => entry.id);
  expect(ids([5, 4], [7, 6, 5, 3], 5)).toEqual([7, 6, 5, 4]);
  expect(ids([7, 6], [7, 6, 5], 5)).toEqual([7, 6]);
  // Other filters or a cleared log: what was shown before goes.
  expect(ids([2], [6, 5], 6)).toEqual([2]);
  expect(ids([], [7, 6, 5], 6)).toEqual([7]);
});

test('work stops while the page is hidden and starts again', () => {
  const page = Object.assign(new EventTarget(), { hidden: true });
  const show = (visible: boolean) => {
    page.hidden = !visible;
    page.dispatchEvent(new Event('visibilitychange'));
  };
  const original = globalThis.document;
  globalThis.document = page as unknown as Document;
  try {
    const calls: string[] = [];
    const end = whileVisible(() => {
      calls.push('start');
      return () => calls.push('stop');
    });
    expect(calls).toEqual([]);
    show(true);
    show(true);
    expect(calls).toEqual(['start']);
    show(false);
    show(false);
    show(true);
    expect(calls).toEqual(['start', 'stop', 'start']);
    end();
    show(false);
    show(true);
    expect(calls).toEqual(['start', 'stop', 'start', 'stop']);
  } finally {
    globalThis.document = original;
  }
});
