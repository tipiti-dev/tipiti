import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Interface, ListConfig, QueryEntry } from '../src/api.gen.ts';
import { messageOf, whileVisible } from '../src/api.ts';
import { resolveBind } from '../src/bind.tsx';
import { roundTimes, ticks } from '../src/chart.tsx';
import {
  ago,
  bytes,
  calendarDate,
  clock,
  duration,
  inLargerUnits,
  milliseconds,
  parseBytes,
  percent,
  queries,
  reverseName,
  upcoming,
} from '../src/format.ts';
import { pageOf } from '../src/lead.ts';
import { fromDetail, toDetail } from '../src/pages/dns.tsx';
import { uniqueId } from '../src/pages/filters.tsx';
import {
  isAnonymized,
  isBlockedUpstream,
  isRebinding,
  passes,
  withArrivals,
  withRule,
} from '../src/pages/queries.tsx';
import { sourceName, sourceNames, sourceTitle } from '../src/sources.tsx';
import { getPath, setPath } from '../src/store.ts';
import { answered, tailscaleInterface, turnOff, turnOn } from '../src/tailscale.tsx';

const root = join(import.meta.dir, '../..');

/** Every setting of the configuration, with `*` for list positions. */
function settings(): string[] {
  const { schemas } = JSON.parse(
    readFileSync(join(root, 'crates/ampulex-protocol/openapi.json'), 'utf8'),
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

/** The source of each page by its name. */
function pages(): [name: string, code: string][] {
  const directory = join(root, 'ui/src/pages');
  return readdirSync(directory).map((file) => [
    file.replace('.tsx', ''),
    readFileSync(join(directory, file), 'utf8'),
  ]);
}

/** The settings that a page has a control for. */
function controls(code: string): Set<string> {
  // `path` constants inside a component stand for one list entry.
  const found = new Set<string>();
  for (const [, , text] of code.matchAll(/(?:data-)?path=\{?(["'`])([^"'`]+)\1/g)) found.add(text ?? '');
  const bases = [...code.matchAll(/const path = `([^`]+)`/g)].map(([, base]) => base ?? '');
  return new Set(
    [...found].flatMap((path) =>
      (path.startsWith('${path}') ? bases.map((base) => base + path.slice('${path}'.length)) : [path]).map(
        (full) => full.replace(/\$\{[^}]+\}/g, '*'),
      ),
    ),
  );
}

test('the panel has a control for every setting, where an error about it leads', () => {
  const covered = new Map(pages().map(([name, code]) => [name, controls(code)]));
  expect(settings().length).toBeGreaterThan(70);
  expect(settings().filter((path) => !covered.get(pageOf(path))?.has(path))).toEqual([]);
});

test('texts and the edges of controls stand out in light and dark', () => {
  const css = readFileSync(join(root, 'ui/src/style.css'), 'utf8');
  const [light = '', dark = ''] = css.split('@media (prefers-color-scheme: dark)');
  /** The brightness of a color, from 0 to 1, as WCAG defines it. */
  const luminance = (rgb: number[]) => {
    const [r = 0, g = 0, b = 0] = rgb
      .map((value) => value / 255)
      .map((value) => (value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const contrast = (a: number[], b: number[]) => {
    const [dim = 0, bright = 0] = [luminance(a), luminance(b)].sort((x, y) => x - y);
    return (bright + 0.05) / (dim + 0.05);
  };
  const tooLow: string[] = [];
  for (const [mode, rules] of Object.entries({ light, dark })) {
    const color = (name: string) => {
      const hex = new RegExp(`--${name}: #([0-9a-f]{6});`).exec(rules)?.[1];
      if (!hex) throw new Error(`--${name} in ${mode}: expected six hex digits`);
      return [0, 2, 4].map((at) => Number.parseInt(hex.slice(at, at + 2), 16));
    };
    const check = (what: string, a: number[], b: number[], least: number) => {
      const found = contrast(a, b);
      if (found < least) tooLow.push(`${mode}, ${what}: ${found.toFixed(2)} | expected: at least ${least}`);
    };
    const surface = color('surface');
    for (const name of ['text', 'muted', 'accent', 'good', 'warning', 'bad']) {
      check(`${name} on a card`, color(name), surface, 4.5);
      // The background of a badge has 11% of the color of its text.
      const tint = color(name).map((value, n) => value * 0.11 + (surface[n] ?? 0) * 0.89);
      check(`${name} in a badge`, color(name), tint, 4.5);
    }
    check('text on the accent', color('accent-text'), color('accent'), 4.5);
    check('control on a card', color('control'), surface, 3);
  }
  expect(tooLow).toEqual([]);
  expect(css).toMatch(/\ntextarea \{[^}]*border-color: var\(--control\);/);
  expect(css).toMatch(/::placeholder \{\s*color: var\(--muted\);/);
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
  const afternoon = new Date(2027, 0, 15, 13, 5).getTime() / 1000;
  expect(clock(afternoon)).toBe('13:05');
  expect(calendarDate(afternoon)).toContain('2027');
});

test('numbers have a larger unit beside them when it is exact', () => {
  const cases: [number, string, string | null][] = [
    [300, 's', '5 min'],
    [86_400, 's', '1 d'],
    [5400, 's', '1 h 30 min'],
    [86_401, 's', null],
    [30, 's', null],
    [0, 's', null],
    [168, 'hours', '7 d'],
    [12, 'hours', null],
    [5000, 'ms', '5 s'],
    [250, 'ms', null],
    [7, 'days', null],
  ];
  for (const [value, unit, text] of cases)
    expect([value, unit, inLargerUnits(value, unit)]).toEqual([value, unit, text]);
});

test('what was thrown is said by its message', () => {
  expect([messageOf(new Error('refused')), messageOf('refused')]).toEqual(['refused', 'refused']);
});

test('chart ticks are round and cover the maximum', () => {
  for (const max of [0, 1, 7, 99, 1234, 1_000_000]) {
    const lines = ticks(max);
    expect(lines.at(-1)).toBeGreaterThanOrEqual(Math.max(1, max));
    expect(lines.length).toBeLessThanOrEqual(5);
    expect(lines.every(Number.isInteger)).toBe(true);
  }
});

test('the chart has round times of the local day', () => {
  const hour = 3600;
  expect(roundTimes(9 * hour + 120, 10 * hour + 120, 4, 0).map((time) => time / 60)).toEqual([
    555, 570, 585, 600,
  ]);
  const times = (start: number, end: number, offset = 0) =>
    roundTimes(start, end, 8, offset).map((time) => (time + offset) / hour);
  expect(times(0, 24 * hour)).toEqual([0, 3, 6, 9, 12, 15, 18, 21]);
  // India is five and a half hours ahead.
  expect(times(0, 6 * hour, 5.5 * hour)).toEqual([6, 7, 8, 9, 10, 11]);
  expect(roundTimes(0, 0, 8, 0)).toEqual([]);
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

describe('the switch for Tailscale', () => {
  const on = (name: string, ...addresses: string[]): Interface => ({
    name,
    addresses,
    loopback: false,
    up: true,
  });
  const lan = on('eth0', '192.168.1.2/24', 'fe80::1/64');
  const tailnet = on('tailscale0', '100.101.102.103/32', 'fd7a:115c:a1e0::1234/128', 'fe80::2/64');
  const defaults = { bind: ['loopback', 'lan'], allow: ['private'] };

  test('finds the interface by its addresses, and by its name only without IPv6', () => {
    for (const [interfaces, expected] of [
      [[lan, on('utun4', '100.101.102.103/32', 'fd7a:115c:a1e0::1/128')], 'utun4'],
      [[on('wan', '100.70.1.2/10'), tailnet], 'tailscale0'],
      [[on('Tailscale', '100.101.102.103/32')], 'Tailscale'],
      [[on('ppp0', '100.70.1.2/32')], undefined],
      [[on('tailscale0', 'fe80::2/64')], undefined],
      [[on('wg0', '10.8.0.1/24', 'fd7a:115c:a1e1::1/64')], undefined],
      [[{ ...tailnet, up: false }], undefined],
    ] as [Interface[], string | undefined][])
      expect(tailscaleInterface(interfaces)?.name).toBe(expected as string);
  });

  test('adds only what is missing, and takes out only that', () => {
    const all = [lan, tailnet];
    for (const [before, bind, allow] of [
      [defaults, ['loopback', 'lan', 'if:tailscale0'], ['private', '100.64.0.0/10']],
      [
        { ...defaults, allow: ['private', '100.64.0.0/10'] },
        ['loopback', 'lan', 'if:tailscale0'],
        ['private', '100.64.0.0/10'],
      ],
      [{ ...defaults, bind: ['all'] }, ['all'], ['private', '100.64.0.0/10']],
      [{ ...defaults, allow: ['any'] }, ['loopback', 'lan', 'if:tailscale0'], ['any']],
      [
        { bind: ['192.168.1.2'], allow: ['192.168.1.0/24', '100.64.0.0/16'] },
        ['192.168.1.2', 'if:tailscale0'],
        ['192.168.1.0/24', '100.64.0.0/16', '100.64.0.0/10', 'fd7a:115c:a1e0::/48'],
      ],
    ] as [typeof defaults, string[], string[]][]) {
      const after = turnOn(before, tailnet, all);
      expect(after).toEqual({ bind, allow });
      expect(answered(after, tailnet, all)).toEqual(['IPv4', 'IPv6']);
      expect(turnOff(after, before, tailnet, all)).toEqual(before);
    }
    const saved = turnOn(defaults, tailnet, all);
    expect(turnOff(saved, saved, tailnet, all)).toEqual(defaults);
  });

  test('knows which devices get answers', () => {
    for (const [bind, allow, expected] of [
      [['lan'], ['private'], ['IPv6']],
      [['all'], ['private'], ['IPv6']],
      [['all'], ['0.0.0.0/0'], ['IPv4']],
      [['all'], ['::/0'], ['IPv6']],
      [['all'], ['fd00::/8', '100.0.0.0/8'], ['IPv4', 'IPv6']],
      [['100.101.102.103'], ['any'], ['IPv4']],
      [['if:tailscale0'], ['onlink', '100.64.0.0/11', '100.101.102.103', 'fd7a:115c:a1e0:1::/64'], []],
      [['192.168.1.2'], ['any'], []],
    ] as [string[], string[], string[]][])
      expect([bind, allow, answered({ bind, allow }, tailnet, [lan, tailnet])]).toEqual([
        bind,
        allow,
        expected,
      ]);
  });
});

test('upstreams stay plain URLs when possible', () => {
  expect(fromDetail(toDetail('tls://1.1.1.1'))).toBe('tls://1.1.1.1');
  expect(fromDetail({ url: 'tls://a.b', weight: 2, addresses: [] })).toEqual({ url: 'tls://a.b', weight: 2 });
});

test('what decided has a name that people know', () => {
  const lists = [{ id: 'adguard-dns', name: 'AdGuard DNS filter' }, { id: 'nameless' }] as ListConfig[];
  const names = ['adguard-dns', 'nameless', 'gone', 'custom', 'policy:kids', 'proxy.url_rules'];
  expect(names.map((id) => sourceName(id, lists))).toEqual([
    'AdGuard DNS filter',
    'nameless',
    'gone',
    'your rules',
    'policy “kids”',
    'the URL rules of your lists',
  ]);
  const titles = ['policy:kids', 'custom', 'oisd'].map((id) =>
    sourceTitle(id, [{ id: 'oisd', name: 'oisd big' }] as ListConfig[]),
  );
  expect(titles).toEqual(['Policy “kids”', 'Your rules', 'oisd big']);
  expect(sourceTitle('service:YouTube', [])).toBe('YouTube');
  expect(sourceNames(['policy:kids', 'service:YouTube'], lists)).toBe('YouTube, for policy “kids”');
  expect(sourceNames(['policy:kids', 'service:A', 'service:B'], lists)).toBe('A, B, for policy “kids”');
  expect(sourceNames(['adguard-dns', 'custom'], lists)).toBe('AdGuard DNS filter, your rules');
});

test('custom rules replace their opposite', () => {
  expect(withRule(['||a.com^', 'other'], 'a.com', true)).toEqual(['other', '@@||a.com^']);
  expect(withRule(['@@||a.com^'], 'a.com', false)).toEqual(['||a.com^']);
});

test('a refused private address is told from a blocked name', () => {
  const entry = (lists: string[]) => ({ reason: { lists, rule: '192.168.1.1' } }) as QueryEntry;
  expect(isRebinding(entry(['dns.rebind_protection']))).toBe(true);
  expect(isRebinding(entry(['custom']))).toBe(false);
  expect(isRebinding({} as QueryEntry)).toBe(false);
  const refused = (rule: string) => ({ reason: { lists: ['dns.rebind_protection'], rule } }) as QueryEntry;
  expect(['0.0.0.0', '::', '192.168.1.1'].map((rule) => isBlockedUpstream(refused(rule)))).toEqual([
    true,
    true,
    false,
  ]);
});

test('an entry with only the network of its client is told apart', () => {
  const entry = (client: string, device?: string) => ({ client, device }) as QueryEntry;
  // What the daemon writes for a /24 and a /48.
  for (const client of ['10.0.0.0', '127.0.0.0', '2001:db8:1::', '2001:db8::', '::'])
    expect([client, isAnonymized(entry(client))]).toEqual([client, true]);
  for (const client of ['10.0.0.2', '2001:db8:1::2', '::1', 'fd00:1:2:3::', 'fd00:1:2:3:4:5::'])
    expect([client, isAnonymized(entry(client))]).toEqual([client, false]);
  expect(isAnonymized(entry('10.0.0.0', 'tv'))).toBe(false);
});

test('ids are unique and never reserved', () => {
  expect(uniqueId('My List!', ['my-list'])).toBe('my-list-2');
  expect(uniqueId('custom', [])).toBe('custom-2');
  expect(uniqueId('日本', [])).toBe('item');
  // Ids of lists may differ in more than case only.
  expect(uniqueId('ads', ['Ads'])).toBe('ads-2');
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

test('one query is not plural', () => {
  expect([0, 1, 2, 12_345].map(queries)).toEqual(['0 queries', '1 query', '2 queries', '12K queries']);
});

test('reverse names are those that the daemon asks for', () => {
  const zeros = (count: number) => '0.'.repeat(count);
  for (const [address, name] of [
    ['192.168.1.20', '20.1.168.192.in-addr.arpa'],
    ['fd00::1', `1.${zeros(29)}d.f.ip6.arpa`],
    ['::1', `1.${zeros(31)}ip6.arpa`],
    ['fd12:3456::', `${zeros(24)}6.5.4.3.2.1.d.f.ip6.arpa`],
    ['1:2:3:4:5:6:7:8', '8.0.0.0.7.0.0.0.6.0.0.0.5.0.0.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.ip6.arpa'],
  ] as const)
    expect(reverseName(address)).toBe(name);
});

test('a time to come has its weekday when it is more than a day away', () => {
  const now = new Date(2027, 2, 1, 12, 0).getTime() / 1000; // a Monday
  expect(upcoming(now + 86_399, undefined, now)).toBe(clock(now + 86_399));
  const wednesday = new Intl.DateTimeFormat('en', { weekday: 'short' }).format((now + 2 * 86_400) * 1000);
  expect(upcoming(now + 2 * 86_400, undefined, now)).toBe(`${wednesday} ${clock(now)}`);
  const sunday = Date.UTC(2027, 0, 3, 21) / 1000;
  expect(upcoming(sunday, 'Europe/Lisbon', sunday - 60)).toBe('21:00');
  expect(upcoming(sunday, 'Asia/Tokyo', sunday - 2 * 86_400)).toBe('Mon 06:00');
  expect(upcoming(sunday, 'Europe/Lisb', sunday - 60)).toBe(clock(sunday));
  expect(upcoming(sunday, '', sunday - 60)).toBe(clock(sunday));
});
