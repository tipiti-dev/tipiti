import { expect, test } from 'bun:test';
import type { Config } from '../src/api.gen.ts';
import { changesBetween, hasPasswords, MAX_FILE, readSettings } from '../src/transfer.ts';

test('a file of settings is a text of at most 1 MiB', async () => {
  const text = `# ${'x'.repeat(MAX_FILE - 2)}`;
  expect(await readSettings(new File([text], 'own.toml'))).toEqual({ name: 'own.toml', text });
  for (const [content, expected] of [
    [`${text}x`, 'own.toml is too large for settings. Expected: at most 1 MiB.'],
    [new Uint8Array([0x1f, 0x8b]), 'own.toml is a full backup.'],
    [new Uint8Array([0xff, 0xfe]), 'own.toml is no text.'],
  ] as const) {
    expect(readSettings(new File([content], 'own.toml'))).rejects.toThrow(expected);
  }
});

test('only a login in the address of a list is a password', () => {
  const has = (url: string) => hasPasswords({ filter: { list: [{ url }] } } as unknown as Config);
  for (const url of ['https://me:secret@example.com/list', 'HTTP://token@example.com'])
    expect([url, has(url)]).toEqual([url, true]);
  for (const url of ['https://example.com/@me', 'https://example.com/?a=b@c', '/etc/lists/a@b.txt'])
    expect([url, has(url)]).toEqual([url, false]);
});

test('each setting that differs is named once', () => {
  const before = {
    dns: { port: 53, bind: ['lan', 'localhost'], pool: [{ name: 'main', upstreams: ['a', 'b'] }] },
    filter: { list: [{ id: 'ads', enabled: true }, { id: 'gone' }], rules: ['a', 'b'] },
    policy: [{ name: 'kids', pool: null }],
    dhcp: true,
  };
  expect(changesBetween(before, structuredClone(before))).toEqual([]);
  const after = {
    dns: { port: 5353, bind: ['localhost', 'lan'], pool: [{ name: 'main', upstreams: ['a', 'c', 'd'] }] },
    filter: { list: [{ id: 'new' }, { id: 'ads', enabled: false }], rules: ['a', 'b', 'c'] },
    policy: [{ name: 'kids', pool: 'main' }],
    dhcp: false,
  };
  expect(changesBetween(before, after)).toEqual([
    'dns.port: 53 → 5353',
    'dns.bind: another order',
    'dns.pool “main”.upstreams: 2 added, 1 removed',
    'filter.list “new”: added',
    'filter.list “ads”.enabled: true → false',
    'filter.list “gone”: removed',
    'filter.rules: 1 added',
    'policy “kids”.pool: nothing → main',
    'dhcp: true → false',
  ]);
});

test('entries with the same name are compared one by one', () => {
  const records = (...values: string[]) => ({ record: values.map((value) => ({ name: 'nas.lan', value })) });
  expect(changesBetween(records('1', '2'), records('1', '3', '4'))).toEqual([
    'record “nas.lan”.value: 2 → 3',
    'record “nas.lan”: added',
  ]);
});
