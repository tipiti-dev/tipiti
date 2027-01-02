import { beforeEach, describe, expect, jest, test } from 'bun:test';
import { options, type VNode } from 'preact';
import { act } from 'preact/test-utils';
import type {
  Capabilities,
  Config,
  ListenerStatus,
  PassthroughReason,
  QueryEntry,
  ScheduleConfig,
} from '../src/api.gen.ts';
import { listen, post, Reachability } from '../src/api.ts';
import { App, SaveBar } from '../src/app.tsx';
import { Bind } from '../src/bind.tsx';
import { Lines, Num, Size } from '../src/fields.tsx';
import { dnsServer } from '../src/first.tsx';
import { clock, moment } from '../src/format.ts';
import { showSetting } from '../src/lead.ts';
import { Devices } from '../src/pages/devices.tsx';
import { Dns } from '../src/pages/dns.tsx';
import { Filters } from '../src/pages/filters.tsx';
import { Overview } from '../src/pages/overview.tsx';
import { ProxyPage } from '../src/pages/proxy.tsx';
import { Queries } from '../src/pages/queries.tsx';
import { Settings } from '../src/pages/settings.tsx';
import { hostOf, Pairing, SameCa } from '../src/pairing.tsx';
import { panelAddress, setPath, store, usePolling } from '../src/store.ts';
import { Action, Ago, Copy, Meter, sectionAt, sectionAtEnd } from '../src/ui.tsx';
import {
  browser,
  button,
  click,
  confirms,
  FakeEventSource,
  find,
  never,
  Refusal,
  retype,
  settle,
  show,
  type,
  upload,
} from './dom.ts';

const page = browser();

const config = () =>
  ({
    server: { name: 'ampulex' },
    panel: { enabled: true, port: 8053, tls: 'auto', hosts: [], bind: ['lan'], allow: [] },
    dns: {
      port: 53,
      pool: [{ name: 'main', strategy: 'weighted', upstreams: ['udp://9.9.9.9'] }],
      route: [],
      record: [],
      block: { mode: 'null', ttl: 10, addresses: [] },
      cache: {},
      bind: ['lan'],
      allow: ['private'],
      rate_limit_exempt: [],
      bootstrap: [],
      local_names: [],
      rebind_exceptions: [],
    },
    filter: {
      enabled: true,
      update_hours: 24,
      rules: [],
      list: [{ id: 'ads', name: 'Ads', url: 'https://ads.example/list', enabled: true, kind: 'block' }],
    },
    limits: { dns_cache: '8MiB' },
    log: { exclude: [] },
    policy: [],
    device: [],
    proxy: { exclude: [] },
  }) as unknown as Config;

/** With the settings that the proxy page needs. */
const withProxy = () =>
  ({
    ...config(),
    proxy: { exclude: [], bind: [] },
    enroll: { bind: [] },
    transparent: { interfaces: [] },
  }) as unknown as Config;

/** A document as the daemon sends it. */
const document_ = (value: Config, revision = 'r1') => ({ config: value, defaults: config(), revision });

beforeEach(() => {
  const draft = config();
  Object.assign(store, {
    saved: draft,
    draft,
    defaults: config(),
    issues: [],
    error: '',
    conflict: false,
    warnings: [],
    moved: null,
    file: null,
    last: null,
    first: null,
  });
});

const input = (selector = 'input') => find<HTMLInputElement>(page.root, selector);

/** The control of the first field with this label. */
function control(label: string) {
  const found = [...page.root.querySelectorAll('label')].find((l) => l.textContent === label);
  const element = page.window.document.getElementById(found?.getAttribute('for') ?? '') as unknown;
  return element as HTMLInputElement;
}

/** Chooses an option of a select by its value. */
async function choose(select: HTMLElement, value: string) {
  (select as HTMLSelectElement).value = value;
  await act(() => void select.dispatchEvent(new Event('change', { bubbles: true })));
}

/** A client as the daemon reports it. */
const client = (address: string, name?: string) => ({ address, name, last_seen: 1, queries: 1, blocked: 0 });

/** What the settings page asks for besides the configuration. */
function emptySettings() {
  page.daemon.on('GET /status', never);
  page.daemon.empty('/tokens', '/interfaces');
}

/** A daemon that takes each save, and then has the configuration it had. */
function acceptsSaves(warnings: () => string[] = () => []) {
  page.daemon.on('PUT /config', () => ({ revision: 'r2', warnings: warnings() }));
  page.daemon.on('GET /config', () => document_(config(), 'r2'));
}

/** A daemon with a session for the panel. */
function loggedIn(csrf = 'c') {
  page.daemon.on('GET /info', () => ({
    name: 'Ampulex',
    version: '1',
    setup_required: false,
    authenticated: true,
    capabilities: {},
  }));
  page.daemon.on('GET /session', () => ({ csrf }));
  page.daemon.on('GET /config', () => document_(config()));
}

/** Whether closing the page would ask first. */
function asksBeforeLeaving() {
  const event = new Event('beforeunload', { cancelable: true });
  dispatchEvent(event);
  return event.defaultPrevented;
}

const policy = (name: string, lists?: string[]) => ({
  name,
  blocking: true,
  lists,
  block: [],
  services: [] as string[],
  allow: [],
  refused_certificate: 'pass' as const,
  safe_search: false,
  block_all: false,
  schedule: [] as ScheduleConfig[],
});

const entry = (id: number, over: Partial<QueryEntry> = {}) =>
  ({
    id,
    time: 0,
    client: '10.0.0.2',
    domain: `d${id}.example`,
    kind: 'A',
    outcome: 'forwarded',
    duration_us: 1,
    ...over,
  }) as QueryEntry;

describe('number fields', () => {
  test('can be emptied and typed again', async () => {
    await show(page, <Num path="dns.port" label="Port" min={1} />);
    await type(input(), '');
    expect(input().value).toBe('');
    expect(input().getAttribute('aria-invalid')).toBe('true');
    expect(page.root.textContent).toContain('Write a whole number.');
    expect(store.value('dns.port')).toBe(53);
    await type(input(), '5353');
    expect(store.value('dns.port')).toBe(5353);
    expect(input().getAttribute('aria-invalid')).toBe('false');
  });

  test('follow the default and a discarded draft again', async () => {
    await show(page, <Num path="dns.port" label="Port" />);
    await type(input(), '54');
    // Leaving the field and coming back keeps the 54.
    await act(() => void input().dispatchEvent(new Event('focus')));
    await type(input(), '');
    await click(button(page.root, 'Use default'));
    expect(input().value).toBe('53');
    await type(input(), '');
    await act(() => store.discard());
    expect(input().value).toBe('53');
  });

  test('the weight of a server can be emptied', async () => {
    page.daemon.empty('/upstreams', '/interfaces');
    await show(page, <Dns />);
    const weight = () => input('.items input[type="number"]');
    await type(weight(), '');
    expect(weight().value).toBe('');
    await type(weight(), '3');
    expect(store.value('dns.pool.0.upstreams.0')).toEqual({ url: 'udp://9.9.9.9', weight: 3 });
  });
});

describe('the switch for Tailscale', () => {
  const TAILSCALE = {
    name: 'tailscale0',
    addresses: ['100.101.102.103/32', 'fd7a:115c:a1e0::1/128'],
    loopback: false,
    up: true,
  };
  const LABEL = 'Answer devices on Tailscale';
  /** The DNS page on a machine with these interfaces. */
  async function opened(...interfaces: (typeof TAILSCALE)[]) {
    page.daemon.empty('/upstreams');
    page.daemon.on('GET /interfaces', () => interfaces);
    await show(page, <Dns />);
  }
  const help = () => control(LABEL).closest('.field')?.textContent;
  const dns = () => [store.value('dns.bind'), store.value('dns.allow')];

  test('is there only with Tailscale, and changes nothing by itself', async () => {
    await opened({ ...TAILSCALE, name: 'wg0', addresses: ['10.8.0.1/24'] });
    expect(page.root.textContent).not.toContain('Tailscale');
    await show(page, null);
    await opened(TAILSCALE);
    expect(control(LABEL).checked).toBe(false);
    expect(help()).toContain('over IPv6 only');
    expect(store.dirty).toBe(false);
  });

  test('edits the two settings, and both ways leave the rest alone', async () => {
    await opened(TAILSCALE);
    await click(control(LABEL));
    expect(dns()).toEqual([
      ['lan', 'if:tailscale0'],
      ['private', '100.64.0.0/10'],
    ]);
    expect(control(LABEL).checked).toBe(true);
    await click(control(LABEL));
    expect(dns()).toEqual([['lan'], ['private']]);
    expect(store.dirty).toBe(false);
  });

  test('cannot take out what `all` and `any` include', async () => {
    store.set('dns.bind', ['all']);
    store.set('dns.allow', ['any']);
    await opened(TAILSCALE);
    expect([control(LABEL).checked, control(LABEL).disabled]).toEqual([true, true]);
    expect(help()).toContain('already include them');
  });

  test('says whether the panel is open to the tailnet', async () => {
    await opened(TAILSCALE);
    expect(help()).toContain('The panel stays closed to them.');
    await act(() => store.set('panel.allow', ['private']));
    expect(help()).toContain('which let these devices reach it, over IPv6 only.');
    await act(() => store.set('panel.bind', ['all']));
    await act(() => store.set('panel.allow', ['any']));
    expect(help()).toContain('which let these devices reach it.');
    await act(() => store.set('panel.enabled', false));
    expect(help()).toContain('The panel stays closed to them.');
  });

  test('warns of a provider that uses the same addresses', async () => {
    await opened(TAILSCALE, { ...TAILSCALE, name: 'wan', addresses: ['100.70.1.2/24'] });
    expect(page.root.textContent).toContain('would also answer that network if it listened there');
    await act(() => store.set('dns.bind', ['all']));
    expect(page.root.textContent).toContain('with this switch it also answers that network');
  });
});

describe('a field that cannot be read', () => {
  /** Types 853 over the port, erases it, and changes another setting. */
  async function halfErase() {
    await show(
      page,
      <>
        <main>
          <details>
            <Num path="dns.port" label="Port" />
          </details>
        </main>
        <SaveBar />
      </>,
    );
    for (const text of ['853', '85', '8', '']) await type(input(), text);
    await act(() => store.set('server.name', 'x'));
  }

  test('leaves no half erased number in the draft', async () => {
    await halfErase();
    expect(store.value('dns.port')).toBe(53);
    expect(input().value).toBe('');
  });

  test('a size gets its value back too', async () => {
    await show(page, <Size path="limits.dns_cache" label="DNS cache" minimum="256KiB" />);
    for (const text of ['16M', '16', '']) await type(input(), text);
    expect(store.value('limits.dns_cache')).toBe('8MiB');
  });

  test('keeps the save from going out and is shown', async () => {
    await halfErase();
    await click(button(page.root, 'Save'));
    expect(page.daemon.requests).toEqual([]);
    expect(find<HTMLDetailsElement>(page.root, 'details').open).toBe(true);
    expect(page.window.document.activeElement as unknown).toBe(input());
  });
});

test('a new device stays open while its address is typed', async () => {
  page.daemon.empty('/devices');
  await show(page, <Devices capabilities={{} as never} />);
  await click(button(page.root, 'Add device'));
  await type(find(page.root, 'textarea'), '192.168.1.20');
  expect(find<HTMLDetailsElement>(page.root, 'details').open).toBe(true);
});

test('the first setup says that the password is set, though the profile was not saved', async () => {
  page.daemon.on('GET /info', () => ({ name: 'Ampulex', setup_required: true, authenticated: false }));
  const warning = 'the memory profile was not saved: disk full';
  page.daemon.on('POST /setup', () => ({ csrf: 'c', warning }));
  await show(page, <App />);
  await settle(1000);
  await type(find(page.root, 'input[autocomplete="one-time-code"], form input'), 'abc');
  for (const field of page.root.querySelectorAll('input[type="password"]')) {
    await type(field as HTMLInputElement, 'a long password');
  }
  await act(async () => {
    find(page.root, 'form').dispatchEvent(new page.window.Event('submit') as never);
  });
  await settle(1000);
  expect(store.warnings).toEqual([`The password is set, but ${warning}`]);
});

describe('the setup form', () => {
  const needed = () =>
    [...page.root.querySelectorAll('input')].filter((field) => !field.hidden).map((field) => field.type);
  beforeEach(() => {
    page.daemon.on('GET /info', () => ({ name: 'Ampulex', setup_required: true, authenticated: false }));
  });

  test('asks for the token when it was not opened from the link', async () => {
    await show(page, <App />);
    expect(needed()).toEqual(['text', 'password', 'password']);
    expect(page.root.textContent).toContain('journalctl');
  });

  test('shows what a chosen file changes once the password is set', async () => {
    location.hash = '#setup=abc123';
    let sent: unknown;
    page.daemon.on('POST /setup', (body) => {
      sent = body;
      loggedIn();
      return { csrf: 'c' };
    });
    page.daemon.on('GET /config', () => document_(config()));
    page.daemon.on('GET /config/raw', () => ({ revision: 'r1', toml: '' }));
    page.daemon.on('POST /config/check', () => ({
      config: setPath(config(), 'dns.port', 5353),
      missing: [],
    }));
    emptySettings();
    await show(page, <App />);
    await choose(find(page.root, 'select'), 'full');
    expect(button(page.root, 'Restore from a file').type).toBe('button');
    await upload(page, new File(['# old'], 'old.toml'));
    expect(page.root.textContent).toContain('the panel shows what old.toml changes');
    for (const field of page.root.querySelectorAll<HTMLInputElement>('input[type="password"]'))
      await type(field, 'a long password');
    await act(async () => {
      find(page.root, 'form').dispatchEvent(new page.window.Event('submit') as never);
    });
    await settle();
    expect(sent).toEqual({ token: 'abc123', password: 'a long password' });
    expect(location.hash).toBe('#settings/file');
    // The fake browser does not say so by itself.
    await act(() => void dispatchEvent(new Event('hashchange')));
    await settle();
    expect(page.root.textContent).toContain('dns.port: 53 → 5353');
  });

  test('takes the token from the link, and shows it when it is refused', async () => {
    location.hash = '#setup=abc123';
    let sent: unknown;
    page.daemon.on('POST /setup', (body) => {
      sent = body;
      return new Refusal(403, 'wrong setup token');
    });
    await show(page, <App />);
    expect(needed()).toEqual(['password', 'password']);
    expect(page.window.document.activeElement).toBe(input('input[type="password"]') as never);
    for (const field of page.root.querySelectorAll<HTMLInputElement>('input[type="password"]'))
      await type(field, 'a long password');
    await act(async () => {
      find(page.root, 'form').dispatchEvent(new page.window.Event('submit') as never);
    });
    await settle();
    expect(sent).toMatchObject({ token: 'abc123' });
    expect(page.root.textContent).toContain('wrong setup token');
    expect(needed()).toEqual(['text', 'password', 'password']);
  });
});

test('a default is offered only where there is one to go back to', async () => {
  store.defaults = { ...config(), filter: { ...config().filter, rules: [] } };
  store.draft = setPath(setPath(config(), 'filter.rules', ['||ads.example^']), 'dns.port', 5353);
  await show(page, <Lines path="filter.rules" label="Rules" />);
  expect(page.root.textContent).not.toContain('Use default');
  await show(page, <Num path="dns.port" label="Port" />);
  expect(button(page.root, 'Use default').title).toBe('53');
});

test('a token can be copied where the browser lets the page', async () => {
  const copied: string[] = [];
  const clipboard = { writeText: async (text: string) => void copied.push(text) };
  const original = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
  try {
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true });
    await show(page, <Copy text="secret" />);
    expect(page.root.textContent).toBe('');
    Object.defineProperty(navigator, 'clipboard', { value: clipboard, configurable: true });
    await show(page, <Copy key="allowed" text="secret" />);
    await click(button(page.root, 'Copy'));
    expect(copied).toEqual(['secret']);
    expect(page.root.textContent).toBe('Copied');
  } finally {
    if (original) Object.defineProperty(navigator, 'clipboard', original);
    else Reflect.deleteProperty(navigator, 'clipboard');
  }
});

test('the enrollment page is a link where other devices can open it', async () => {
  page.daemon.empty('/interfaces');
  page.daemon.on('GET /proxy', never);
  store.draft = store.saved = setPath(withProxy(), 'enroll.port', 8081);
  await show(page, <ProxyPage capabilities={{} as Capabilities} />);
  expect(page.root.querySelector('[href="http://192.168.1.2:8081"]')).not.toBeNull();
  page.window.happyDOM.setURL('http://127.0.0.1:8053/');
  await show(page, <ProxyPage key="local" capabilities={{} as Capabilities} />);
  expect(page.root.textContent).toContain('http://<address of this server>:8081');
});

test('what a save could not do is said as such, until a save that has none', async () => {
  let warnings = ['the port is taken'];
  acceptsSaves(() => warnings);
  await show(page, <SaveBar />);
  await act(() => store.set('server.name', 'x'));
  await click(button(page.root, 'Save'));
  expect(page.root.textContent).toContain('Saved, but: the port is taken');
  warnings = [];
  await act(() => store.set('server.name', 'y'));
  await click(button(page.root, 'Save'));
  expect(page.root.textContent).not.toContain('the port is taken');
});

test('what the save bar says scrolls, also with the keyboard', async () => {
  await show(page, <SaveBar />);
  await act(() => store.set('server.name', 'x'));
  expect(find(page.root, '.savebar .said').getAttribute('tabindex')).toBe('0');
});

describe('changes that save at once', () => {
  /** A daemon that refuses a revision that is not the current one, as the real one does. */
  function revisions() {
    const daemon = { saved: config(), revision: 1 };
    page.daemon.on('PUT /config', (body) => {
      const { revision, config } = body as { revision: string; config: Config };
      if (revision !== `r${daemon.revision}`) return new Refusal(409, 'the file was edited; reload it first');
      daemon.saved = config;
      return { revision: `r${++daemon.revision}`, warnings: [] };
    });
    page.daemon.on('GET /config', () => document_(daemon.saved, `r${daemon.revision}`));
    return daemon;
  }
  const block = (rule: string) => (config: Config) => ({
    ...config,
    filter: { ...config.filter, rules: [...config.filter.rules, rule] },
  });
  /** Makes the store know the daemon's revision. */
  const loaded = async () => {
    const daemon = revisions();
    await store.load();
    return daemon;
  };

  test('wait for each other', async () => {
    const daemon = await loaded();
    const both = [store.apply(block('a.example')), store.apply(block('b.example'))];
    await settle();
    expect(await Promise.all(both)).toEqual([true, true]);
    expect(daemon.saved.filter.rules).toEqual(['a.example', 'b.example']);
    expect([store.error, store.conflict, store.dirty]).toEqual(['', false, false]);
  });

  test('wait for the save of the save bar too', async () => {
    const daemon = await loaded();
    store.set('server.name', 'one');
    const both = [store.save(), store.apply(block('a.example'))];
    await settle();
    expect(await Promise.all(both)).toEqual([true, true]);
    expect([daemon.saved.server.name, daemon.saved.filter.rules]).toEqual(['one', ['a.example']]);
  });

  test('keep unsaved edits, also those typed meanwhile', async () => {
    const daemon = await loaded();
    store.set('server.name', 'not saved');
    const both = [store.apply(block('a.example')), store.apply(block('b.example'))];
    store.set('dns.port', 5353);
    await settle();
    await Promise.all(both);
    expect(daemon.saved.filter.rules).toEqual(['a.example', 'b.example']);
    expect([daemon.saved.server.name, daemon.saved.dns.port]).toEqual(['ampulex', 53]);
    expect([store.value('server.name'), store.value('dns.port')]).toEqual(['not saved', 5353]);
    expect(store.value<string[]>('filter.rules')).toEqual(['a.example', 'b.example']);
  });

  test('keeps what is typed while one change is on its way', async () => {
    await loaded();
    store.set('server.name', 'not saved');
    const done = store.apply(block('a.example'));
    store.set('dns.port', 5353);
    await settle();
    await done;
    expect([store.value('server.name'), store.value('dns.port')]).toEqual(['not saved', 5353]);
  });

  test('go on after one that was refused', async () => {
    await loaded();
    const failing = () => {
      throw new Error('cannot make the change');
    };
    const first = store.apply(failing).catch((error: Error) => error.message);
    const second = store.apply(block('b.example'));
    await settle();
    expect(await first).toBe('cannot make the change');
    expect(await second).toBe(true);
  });
});

describe('the configuration file as text', () => {
  let questions: ReturnType<typeof confirms>;
  async function edit() {
    page.daemon.on('GET /config/raw', () => ({ revision: 'r1', toml: '# old' }));
    page.daemon.on('GET /config', () => document_(config(), 'r2'));
    emptySettings();
    await show(
      page,
      <>
        <Settings />
        <SaveBar />
      </>,
    );
    questions = confirms(page, false);
    await click(button(page.root, 'Edit as text'));
  }
  const text = () => find<HTMLTextAreaElement>(page.root, 'textarea.code');
  const warned = () => find(page.root, '.savebar').textContent;

  test('says what the daemon could not do with a saved file', async () => {
    await edit();
    const warnings = ['cannot load the certificate'];
    page.daemon.on('PUT /config/raw', () => ({ revision: 'r2', warnings }));
    await type(text(), '# new');
    await click(button(page.root, 'Save file'));
    expect(warned()).toContain('Saved, but: cannot load the certificate');
  });

  test('says what the daemon could not do with a reloaded file', async () => {
    await edit();
    page.daemon.on('POST /config/reload', () => ({ revision: 'r2', warnings: ['the port is taken'] }));
    await click(button(page.root, 'Reload from disk'));
    expect(warned()).toContain('Saved, but: the port is taken');
  });

  test('asks before edited text is dropped', async () => {
    await edit();
    await type(text(), '# new');
    await click(button(page.root, 'Close'));
    await click(button(page.root, 'Reload from disk'));
    expect(questions.asked).toEqual(Array(2).fill('Unsaved changes of the text are lost. Continue?'));
    expect(text().value).toBe('# new');
    expect(page.daemon.requests).not.toContain('POST /config/reload');
    questions.agree = true;
    await click(button(page.root, 'Close'));
    expect(page.root.querySelector('textarea.code')).toBeNull();
    // Nothing to lose, so nothing to ask.
    await click(button(page.root, 'Edit as text'));
    await click(button(page.root, 'Close'));
    expect(questions.asked).toHaveLength(3);
  });

  test('is what Ctrl+S saves while it is edited, also with other changes', async () => {
    await edit();
    page.daemon.on('PUT /config/raw', () => ({ revision: 'r2', warnings: [] }));
    const press = async () => {
      const event = new page.window.Event('keydown', { bubbles: true, cancelable: true });
      Object.assign(event, { key: 's', ctrlKey: true });
      await act(() => void text().dispatchEvent(event as never));
      await settle();
      return event.defaultPrevented;
    };
    const puts = () => page.daemon.requests.filter((r) => r.startsWith('PUT'));
    expect([await press(), puts()]).toEqual([true, []]);
    await act(() => store.set('server.name', 'x'));
    await type(text(), '# new');
    questions.agree = true;
    await press();
    expect(questions.asked).toEqual([expect.stringContaining('settings above are lost')]);
    expect(puts()).toEqual(['PUT /config/raw']);
  });

  test('asks before it drops unsaved settings', async () => {
    await edit();
    await act(() => store.set('server.name', 'x'));
    await type(text(), '# new');
    await click(button(page.root, 'Save file'));
    await click(button(page.root, 'Reload from disk'));
    expect(questions.asked).toHaveLength(2);
    expect(page.daemon.requests.filter((r) => r.startsWith('PUT') || r.startsWith('POST'))).toEqual([]);
  });

  for (const [name, route, press] of [
    ['a saved file', 'PUT /config/raw', 'Save file'],
    ['a reload', 'POST /config/reload', 'Reload from disk'],
  ] as const) {
    test(`links to the new address when ${name} moves the panel`, async () => {
      await edit();
      questions.agree = true;
      page.daemon.on(route, () => ({
        revision: 'r2',
        warnings: [],
        panel: { ...config().panel, port: 9000 },
      }));
      // Nothing answers at the old address any more.
      page.daemon.on('GET /config', () => {
        throw new TypeError('connection refused');
      });
      await act(() => store.set('server.name', 'given up'));
      await type(text(), '# new');
      await click(button(page.root, press));
      expect(find(page.root, '.savebar a').getAttribute('href')).toBe('https://192.168.1.2:9000/');
      expect(page.root.querySelector('[role="alert"]')).toBeNull();
      expect([store.dirty, store.fileEdited]).toEqual([false, false]);
    });
  }

  test('a reload asks about the text and the settings when both would be lost', async () => {
    await edit();
    await type(text(), '# new');
    await act(() => store.set('server.name', 'not saved'));
    await click(button(page.root, 'Reload from disk'));
    expect(questions.asked).toEqual([
      'Unsaved changes of the text and of the settings above are lost. Continue?',
    ]);
    expect([text().value, store.value('server.name')]).toEqual(['# new', 'not saved']);
  });

  test('stays while another page is shown', async () => {
    await edit();
    await type(text(), '# new');
    await show(page, <p />);
    await show(page, <Settings />);
    expect(text().value).toBe('# new');
  });
});

describe('settings as a file', () => {
  /** The settings page with a daemon that says what a file means. */
  async function opened(checked: unknown, now = config()) {
    page.daemon.on('GET /config/raw', () => ({ revision: 'r1', toml: '# in use' }));
    page.daemon.on('GET /config', () => document_(now));
    page.daemon.on('POST /config/check', () => checked);
    emptySettings();
    store.saved = store.draft = now;
    await show(page, <Settings />);
    await upload(page, new File(['# uploaded'], 'old.toml'));
  }
  const text = () => find<HTMLTextAreaElement>(page.root, 'textarea.code');
  const review = () => find(page.root, '#settings\\/file [role="status"]').textContent;

  test('an upload says what it changes, and only a save uses it', async () => {
    const next = setPath(config(), 'dns.port', 5353);
    await opened({ config: next, missing: [{ path: 'panel.cert', file: '/etc/own.pem' }] });
    expect(review()).toContain('old.toml changes these settings once you save it:dns.port: 53 → 5353');
    expect(review()).toContain('/etc/own.pem panel.cert');
    expect(text().value).toBe('# uploaded');
    expect(page.daemon.requests.filter((request) => request.startsWith('PUT'))).toEqual([]);

    let sent: unknown;
    page.daemon.on('PUT /config/raw', (body) => {
      sent = body;
      return { revision: 'r2', warnings: [] };
    });
    await click(button(page.root, 'Save file'));
    expect(sent).toEqual({ revision: 'r1', toml: '# uploaded' });
    expect(page.root.textContent).not.toContain('once you save it');
  });

  test('the command for backups is named only where there is one', async () => {
    emptySettings();
    for (const proxy of [true, false]) {
      await show(page, <Settings capabilities={{ proxy } as Capabilities} />);
      const card = find(page.root, '#settings\\/file').textContent ?? '';
      expect([proxy, card.includes('ampulexd backup')]).toEqual([proxy, proxy]);
      expect(card).toContain('The login and the API tokens are not in it');
    }
  });

  test('a file that is not valid can be corrected', async () => {
    const issues = [
      { path: 'dns.port', message: 'invalid port: 0' },
      { path: 'panel.port', message: 'invalid port: 0' },
    ];
    await opened(new Refusal(422, '2 settings are invalid', issues));
    expect(review()).toContain('dns.port: invalid port: 0\npanel.port: invalid port: 0');
    await type(text(), '# corrected');
    expect(page.root.textContent).not.toContain('cannot be used as it is');
    expect(button(page.root, 'Save file').disabled).toBe(false);
  });

  test('the settings in use change nothing', async () => {
    await opened({ config: config(), missing: [] });
    expect(review()).toBe('old.toml has the settings that are in use.');
  });

  test('a long list of changes ends with their number', async () => {
    const limits = (size: number) =>
      Object.fromEntries(Array.from({ length: size }, (_, n) => [`limit${n}`, 1]));
    for (const [size, last] of [
      [30, 'limits.limit29: nothing → 1'],
      [31, '1 more'],
    ] as const) {
      const now = setPath(config(), 'limits', {});
      await opened({ config: setPath(now, 'limits', limits(size)), missing: [] }, now);
      const lines = [...page.root.querySelectorAll('#settings\\/file li')].map((line) => line.textContent);
      expect(lines.at(-1)).toBe(last);
    }
  });

  test('an upload asks before it replaces edited text, and says what is wrong with a file', async () => {
    await opened({ config: config(), missing: [] });
    await type(text(), '# edited');
    const questions = confirms(page, false);
    await click(button(page.root, 'Upload'));
    expect(questions.asked).toEqual(['Unsaved changes of the text are lost. Continue?']);
    await upload(page, new File([new Uint8Array([0x1f, 0x8b, 8])], 'ampulex.backup'));
    expect(page.root.textContent).toContain('ampulexd restore ampulex.backup');
    expect(text().value).toBe('# edited');
  });

  test('a download is marked as private when a list has a password', async () => {
    const names: string[] = [];
    const blobs: Blob[] = [];
    const original = [URL.createObjectURL, URL.revokeObjectURL] as const;
    URL.createObjectURL = (blob: Blob) => `blob:${blobs.push(blob)}`;
    URL.revokeObjectURL = () => {};
    page.window.document.addEventListener('click', (event) => {
      const link = event.target as unknown as HTMLAnchorElement;
      if (link.download) names.push(link.download);
    });
    const create = page.window.document.createElement.bind(page.window.document);
    // A link that is in no document tells nobody else of its click.
    page.window.document.createElement = ((name: string) => {
      const element = create(name);
      if (name === 'a')
        element.click = () => void names.push((element as unknown as HTMLAnchorElement).download);
      return element;
    }) as typeof create;
    try {
      const secret = setPath(config(), 'filter.list.0.url', 'https://me:secret@ads.example/list');
      for (const now of [config(), secret]) {
        await opened({ config: now, missing: [] }, now);
        await click(button(page.root, 'Download'));
      }
      expect(page.root.textContent).toContain('Keep a download private');
    } finally {
      [URL.createObjectURL, URL.revokeObjectURL] = original;
    }
    expect(names).toEqual(['ampulex.toml', 'ampulex-private.toml']);
    expect(await blobs[0]?.text()).toBe('# in use');
  });
});

test('leaving asks first while the text of the file is edited', async () => {
  loggedIn();
  emptySettings();
  page.daemon.on('GET /config/raw', () => ({ revision: 'r1', toml: '# old' }));
  location.hash = '#settings';
  await show(page, <App />);
  await click(button(page.root, 'Edit as text'));
  expect(asksBeforeLeaving()).toBe(false);
  await type(find(page.root, 'textarea.code'), '# new');
  expect(asksBeforeLeaving()).toBe(true);
});

describe('lists that policies use', () => {
  const list = (id: string, name: string) =>
    ({ id, name, url: `https://${id}.example/list`, enabled: true, kind: 'block' }) as const;
  const policies = () => store.value<{ lists?: string[] }[]>('policy').map((p) => p.lists);

  async function filters(...used: (string[] | undefined)[]) {
    const draft = config();
    draft.filter.list = [list('ads', 'Ads'), list('adult', 'Adult')];
    draft.policy = used.map((lists, n) => policy(`p${n}`, lists));
    store.draft = store.saved = draft;
    page.daemon.empty('/lists');
    await show(page, <Filters />);
  }

  test('a removed list leaves them', async () => {
    await filters(['ads', 'adult'], ['ads'], undefined);
    await click(button(page.root, 'Remove'));
    // Without its only list, a policy uses none, not all of them.
    expect(policies()).toEqual([['adult'], [], undefined]);
  });

  test('all of them is another choice than none', async () => {
    await filters(undefined);
    const chip = (name: string) => button(find(page.root, '[data-path="policy.0.lists"]'), name);
    await click(chip('Ads'));
    expect(policies()).toEqual([['ads']]);
    await click(chip('Ads'));
    expect(policies()).toEqual([[]]);
    await click(chip('All'));
    expect(store.value<{ lists: unknown }[]>('policy')[0]?.lists).toBeNull();
  });

  test('a new id reaches them once it is typed', async () => {
    await filters(['ads', 'adult']);
    // On the way it is the id of the other list, which must stay apart.
    await retype(control('Id'), 'adul', 'adult', 'adult-ads');
    expect(policies()).toEqual([['adult-ads', 'adult']]);
  });

  test('an id of another list takes nothing over', async () => {
    await filters(['ads']);
    await retype(control('Id'), 'adult');
    expect(policies()).toEqual([['ads']]);
  });

  test('a policy says which of its settings are those of the network', async () => {
    await filters(undefined);
    const shown = (label: string) => {
      const select = control(label) as unknown as HTMLSelectElement;
      return [...select.options].find((option) => option.value === select.value)?.textContent;
    };
    const own = () => store.value<{ block_ipv6: unknown; block_mode: unknown }[]>('policy')[0];
    expect(shown('Answer blocked names with')).toBe('As the network: 0.0.0.0 and ::');
    await act(() => store.set('dns.block_ipv6', true));
    expect(shown('Hide IPv6 addresses')).toBe('As the network: Yes');
    await choose(control('Hide IPv6 addresses'), 'false');
    expect([shown('Hide IPv6 addresses'), own()?.block_ipv6]).toEqual(['No', false]);
    await choose(control('Answer blocked names with'), 'nxdomain');
    expect(own()?.block_mode).toBe('nxdomain');
    await choose(control('Hide IPv6 addresses'), '');
    expect([shown('Hide IPv6 addresses'), own()?.block_ipv6]).toEqual(['As the network: Yes', null]);
  });

  test('a policy turns on safe search and the restricted mode of YouTube', async () => {
    await filters(undefined);
    const own = () => store.value<{ safe_search: boolean; youtube: unknown }[]>('policy')[0];
    await click(control('Safe search'));
    expect(own()?.safe_search).toBe(true);
    for (const [value, expected] of [
      ['strict', 'strict'],
      ['', null],
    ] as const) {
      await choose(control('Restricted mode of YouTube'), value);
      expect(own()?.youtube).toBe(expected);
    }
  });

  test('a policy that blocks refused certificates warns about devices without one', async () => {
    await filters(undefined);
    const warning = 'loses all inspected HTTPS sites';
    expect(page.root.textContent).not.toContain(warning);
    await choose(control('Apps that refuse the inspection certificate'), 'block');
    expect(page.root.textContent).toContain(warning);
  });

  test('an id that no list has can be removed from a policy', async () => {
    await filters(['gone', 'ads']);
    const chip = button(page.root, 'gone (no such list)');
    expect(chip.getAttribute('aria-pressed')).toBe('true');
    await click(chip);
    expect(policies()).toEqual([['ads']]);
    expect(page.root.textContent).not.toContain('no such list');
  });
});

describe('a list', () => {
  const row = () => find(page.root, '.switched');

  test('is turned off in its row, without being opened', async () => {
    page.daemon.empty('/lists');
    await show(page, <Filters />);
    await click(find(row(), '[aria-label="Use Ads"]'));
    expect(store.value('filter.list.0.enabled')).toBe(false);
    expect(row().textContent).toContain('Off');
    expect(find<HTMLDetailsElement>(row(), 'details').open).toBe(false);
  });

  test('says that it waits for the save before it is downloaded', async () => {
    page.daemon.empty('/lists');
    await show(page, <Filters />);
    expect(row().textContent).toContain('Not downloaded yet');
    await act(() => store.set('filter.list.0.url', 'https://ads.example/other'));
    expect(row().textContent).toContain('Not saved yet');
    expect(row().textContent).toContain('Downloaded once you save');
  });

  test('that was off when it was saved is not waiting for a download before the save', async () => {
    page.daemon.empty('/lists');
    const saved = config();
    for (const list of saved.filter.list) list.enabled = false;
    store.draft = store.saved = saved;
    await show(page, <Filters />);
    expect(row().textContent).toContain('OffNot downloaded');
    await click(find(row(), '[aria-label="Use Ads"]'));
    expect(row().textContent).toContain('Not saved yetDownloaded once you save');
  });

  test('that is well known is added without losing the place of the keyboard', async () => {
    page.daemon.empty('/lists');
    await show(page, <Filters />);
    const known = () => [...page.root.querySelectorAll<HTMLElement>('button[aria-label^="Add "]')];
    const [first, second] = known() as [HTMLElement, HTMLElement];
    await act(() => first.focus());
    await click(first);
    expect(store.value<unknown[]>('filter.list')).toHaveLength(2);
    expect(page.window.document.activeElement as unknown).toBe(second);
    expect(known()[0]).toBe(second);
  });

  test('names rules that DNS cannot use only when it has some', async () => {
    let skipped = 0;
    page.daemon.on('GET /lists', () => [
      { id: 'ads', url: 'https://ads.example/list', domains: 1200, skipped, bytes: 2048, updated: 1 },
    ]);
    await show(page, <Filters />);
    expect(row().textContent).toContain('1,200 domains, 2 KiB');
    skipped = 7;
    await settle(5000);
    expect(row().textContent).toContain('1,200 domains and 7 rules that DNS cannot use');
  });
});

describe('the services of a policy', () => {
  const catalog = [
    { id: 'steam', name: 'Steam', group: 'gaming' },
    { id: 'tiktok', name: 'TikTok', group: 'social_network' },
    { id: 'youtube', name: 'YouTube', group: 'streaming' },
  ];
  const part = () => find<HTMLDetailsElement>(page.root, 'details[data-path="policy.0.services"]');
  const chips = () => [...part().querySelectorAll('.chip')].map((chip) => chip.textContent);
  const chosen = () => store.value<string[]>('policy.0.services');

  async function open(...services: string[]) {
    page.daemon.empty('/lists');
    store.draft = store.saved = { ...config(), policy: [{ ...policy('kids'), services }] } as Config;
    await show(page, <Filters />);
    await toggle(true);
  }

  async function toggle(isOpen: boolean) {
    await act(() => {
      part().open = isOpen;
      part().dispatchEvent(new Event('toggle'));
    });
    await settle();
  }

  const asked = () => page.daemon.requests.filter((request) => request === 'GET /services').length;

  test('are loaded only once that part is opened', async () => {
    page.daemon.on('GET /services', () => catalog);
    page.daemon.empty('/lists');
    store.draft = store.saved = {
      ...config(),
      policy: [{ ...policy('kids'), services: ['youtube'] }],
    } as Config;
    await show(page, <Filters />);
    expect(asked()).toBe(0);
    expect(part().querySelector('summary')?.textContent).toBe('Blocked services1 service');
    expect(page.root.textContent).toContain('All lists, 1 service');
    await toggle(true);
    expect(asked()).toBe(1);
    expect(chips()).toEqual(['YouTube', 'Steam', 'TikTok']);
    await toggle(false);
    expect(chips()).toEqual([]);
  });

  test('are found by name or kind, and chosen with a press', async () => {
    page.daemon.on('GET /services', () => catalog);
    await open();
    expect(part().querySelector('summary')?.textContent).toBe('Blocked servicesNone');
    for (const [text, expected] of [
      ['TUBE', ['YouTube']],
      ['social net', ['TikTok']],
      ['nothing', []],
      ['', ['Steam', 'TikTok', 'YouTube']],
    ] as const) {
      await type(find(part(), 'input'), text);
      expect(chips()).toEqual([...expected]);
      expect(part().textContent?.includes('No service matches.')).toBe(expected.length === 0);
    }
    await click(button(part(), 'TikTok'));
    await click(button(part(), 'Steam'));
    expect(chosen()).toEqual(['tiktok', 'steam']);
    expect(button(part(), 'TikTok').getAttribute('aria-pressed')).toBe('true');
    // They keep their places, or the next press would meet another one.
    expect(chips()).toEqual(['Steam', 'TikTok', 'YouTube']);
    await click(button(part(), 'TikTok'));
    expect(chosen()).toEqual(['steam']);
  });

  test('that the catalog does not have can be removed', async () => {
    page.daemon.on('GET /services', () => catalog);
    await open('gone', 'youtube');
    expect(chips()).toEqual(['gone (unknown service)', 'YouTube', 'Steam', 'TikTok']);
    await click(button(part(), 'gone'));
    expect(chosen()).toEqual(['youtube']);
  });

  test('say why they cannot be shown', async () => {
    page.daemon.on('GET /services', () => new Refusal(500, 'no catalog'));
    await open();
    expect(find(part(), '[role="alert"]').textContent).toBe('no catalog');
  });
});

test('the further settings of a policy are open when one is set', async () => {
  page.daemon.empty('/lists');
  store.draft = {
    ...config(),
    policy: [
      policy('default'),
      { ...policy('kids'), block_ipv6: true },
      { ...policy('teens'), safe_search: true },
      { ...policy('guests'), youtube: 'strict' },
      { ...policy('work'), pool: 'main' },
    ],
  } as Config;
  await show(page, <Filters />);
  const inner = [...page.root.querySelectorAll<HTMLDetailsElement>('details details')];
  const further = inner.filter((details) => details.textContent?.startsWith('More settings'));
  expect(further.map((details) => details.open)).toEqual([false, true, true, true, true]);
});

describe('the pool of a policy', () => {
  async function open(pools: [name: string, fallback?: string][], pool?: string) {
    const draft = config();
    draft.dns.pool = pools.map(([name, fallback = null]) => ({
      name,
      strategy: 'strict',
      upstreams: ['udp://9.9.9.9'],
      fallback,
    }));
    store.draft = store.saved = { ...draft, policy: [{ ...policy('kids'), pool }] } as Config;
    page.daemon.empty('/lists');
    await show(page, <Filters />);
  }
  const field = () => page.root.querySelector<HTMLElement>('[data-path="policy.0.pool"]');
  const options = () => [...(field()?.querySelectorAll('option') ?? [])].map((o) => o.textContent);

  test('can be chosen once there are two', async () => {
    await open([['main']]);
    expect(field()).toBeNull();
    await open([['main'], ['family']]);
    expect(options()).toEqual(['As the network: main', 'main', 'family']);
    await choose(control('Upstream pool'), 'family');
    expect(store.value('policy.0.pool')).toBe('family');
    await choose(control('Upstream pool'), '');
    expect(store.value('policy.0.pool')).toBeNull();
  });

  test('comes with a warning about a fallback that does not filter', async () => {
    const warning =
      'When family fails, pool main answers. What only the servers of family block gets through';
    for (const [pools, pool, isWarned] of [
      [[['main'], ['family', 'main']], 'family', true],
      [[['main'], ['family']], 'family', false],
      [
        [
          ['main', 'family'],
          ['family', 'main'],
        ],
        undefined,
        false,
      ],
    ] as const) {
      await open(pools as unknown as [string, string?][], pool);
      expect(field()?.textContent?.includes(warning)).toBe(isWarned);
    }
  });

  test('that does not exist is named', async () => {
    await open([['main']], 'gone');
    expect(options()).toEqual(['As the network: main', 'main', 'gone (no such pool)']);
    expect(control('Upstream pool').value).toBe('gone');
  });
});

test('a device is paused and resumed, also one that was never seen', async () => {
  page.daemon.empty('/devices');
  const device = [{ id: 'tv', name: 'TV', match: ['10.0.0.9'], policy: 'default', level: null }];
  store.draft = store.saved = { ...config(), device } as unknown as Config;
  const sent: unknown[] = [];
  let seconds = 0;
  page.daemon.on('GET /pause', () => ({ seconds: 0, devices: seconds ? [{ device: 'tv', seconds }] : [] }));
  page.daemon.on('POST /pause', (body) => {
    sent.push(body);
    seconds = (body as { seconds: number }).seconds;
    return {};
  });
  await show(page, <Devices capabilities={{} as never} />);
  await click(button(page.root, '5 min'));
  await settle();
  expect(find(page.root, 'summary').textContent).toContain('Paused for 5 min');
  await click(button(page.root, 'Resume blocking'));
  await settle();
  expect(find(page.root, 'summary').textContent).not.toContain('Paused');
  expect(sent).toEqual([300, 0].map((seconds) => ({ seconds, device: 'tv' })));
  // The daemon does not know a device that is not saved.
  await act(() => store.set('device.0.id', 'television'));
  expect(page.root.textContent).not.toContain('Pause for');
});

test('a device says what its level still needs', async () => {
  page.daemon.empty('/devices');
  const device = [{ id: 'tv', name: 'TV', match: ['10.0.0.9'], policy: 'default', level: 'inspect' }];
  store.draft = store.saved = { ...withProxy(), device } as unknown as Config;
  await show(page, <Devices capabilities={{ proxy: true } as Capabilities} />);
  const help = () => page.root.querySelector('[data-path="device.0.level"] .help')?.textContent;
  const expectHelp = async (path: string, value: unknown, text: string) => {
    await act(() => store.set(path, value));
    expect(help()).toContain(text);
  };
  await expectHelp('proxy.enabled', false, 'The proxy is off, so only DNS is filtered.');
  await expectHelp('proxy.enabled', true, 'has to use the proxy and trust its certificate');
  await expectHelp('transparent.enabled', true, 'The device has to trust its certificate');
  await expectHelp('device.0.level', 'dns', 'only refuses blocked names');
  // The log still has the name from before.
  await act(() => store.set('device.0.name', 'Television'));
  expect(page.root.querySelector('a.button')?.getAttribute('href')).toBe('#queries/client=TV');
});

describe('policies that devices use', () => {
  let questions: ReturnType<typeof confirms>;

  async function policies(names: string[], ...used: string[]) {
    const draft = config();
    // Lists have a “Name” too, which would come first.
    draft.filter.list = [];
    draft.policy = names.map((name) => policy(name));
    draft.device = used.map((policy, n) => ({
      id: `d${n}`,
      name: n === 0 ? 'TV' : '',
      match: [`10.0.0.${n}`],
      policy,
      level: null,
    }));
    store.draft = store.saved = draft;
    page.daemon.empty('/lists');
    await show(page, <Filters />);
    questions = confirms(page, true);
  }
  const used = () => store.value<{ policy: string }[]>('device').map((d) => d.policy);
  const count = () => store.value<unknown[]>('policy').length;

  test('a new name reaches them once it is typed', async () => {
    await policies(['kid', 'kids-old'], 'kid', 'kid', 'kids-old');
    // On the way it is the name of the other policy.
    await retype(control('Name'), 'kids-ol', 'kids-old', 'children');
    expect(used()).toEqual(['children', 'children', 'kids-old']);
  });

  test('devices on “default” stay there when that policy gets another name', async () => {
    await policies(['default'], 'default');
    await retype(control('Name'), 'kids');
    expect(used()).toEqual(['default']);
  });

  test('removing one in use names the devices and moves them to the default', async () => {
    await policies(['kids'], 'kids', 'kids', 'default');
    questions.agree = false;
    await click(button(page.root, 'Remove policy'));
    expect(questions.asked).toEqual(['Used by: TV, d1. They move to the policy “default”. Remove it?']);
    expect([used(), count()]).toEqual([['kids', 'kids', 'default'], 1]);
    questions.agree = true;
    await click(button(page.root, 'Remove policy'));
    expect([used(), count()]).toEqual([['default', 'default', 'default'], 0]);
  });

  test('removing the default in use says what applies then', async () => {
    await policies(['default'], 'default');
    await click(button(page.root, 'Remove policy'));
    expect(questions.asked).toEqual([
      'Used by: TV. Without it, the built-in “default” applies every list to them. Remove it?',
    ]);
    expect([used(), count()]).toEqual([['default'], 0]);
  });

  test('removing one that nothing uses asks nothing', async () => {
    await policies(['kids'], 'default');
    await click(button(page.root, 'Remove policy'));
    expect([questions.asked, count()]).toEqual([[], 0]);
  });

  /** Gives the first policy a schedule with these policies. */
  const schedule = (...names: string[]) =>
    act(() =>
      store.set(
        'policy.0.schedule',
        names.map((name) => time(name)),
      ),
    );
  const scheduled = () => store.value<ScheduleConfig[]>('policy.0.schedule').map((time) => time.policy);

  test('a new name reaches the schedules too', async () => {
    await policies(['kids', 'night'], 'kids');
    await schedule('night', 'kids', 'default');
    const names = [...page.root.querySelectorAll<HTMLInputElement>('[data-path$=".name"] input')];
    await retype(names[1] as HTMLInputElement, 'evening');
    expect(scheduled()).toEqual(['evening', 'kids', 'default']);
    await retype(names[0] as HTMLInputElement, 'children');
    expect([scheduled(), used()]).toEqual([['evening', 'children', 'default'], ['children']]);
  });

  test('removing one that a schedule uses asks first and takes its times', async () => {
    await policies(['kids', 'night'], 'kids', 'night');
    await schedule('night', 'default', 'night');
    const remove = () => {
      const buttons = [...page.root.querySelectorAll<HTMLElement>('button')];
      const last = buttons.filter((b) => b.textContent === 'Remove policy').at(-1);
      return click(last as HTMLElement);
    };
    questions.agree = false;
    await remove();
    expect(questions.asked).toEqual([
      'Used by: d1, the schedule of “kids”. They move to the policy “default”. Its times leave the schedule. Remove it?',
    ]);
    expect([scheduled(), count()]).toEqual([['night', 'default', 'night'], 2]);
    questions.agree = true;
    await remove();
    expect([scheduled(), used(), count()]).toEqual([['default'], ['kids', 'default'], 1]);
    // A schedule does not keep its own policy.
    await act(() => store.set('device', []));
    await schedule('kids');
    questions.asked.length = 0;
    await click(button(page.root, 'Remove policy'));
    expect([questions.asked, count()]).toEqual([[], 0]);
  });
});

const time = (name: string): ScheduleConfig => ({
  days: ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'],
  from: '21:00',
  to: '07:00',
  policy: name,
});

describe('the schedule of a policy', () => {
  const zone = () => page.root.querySelector('[data-path="server.time_zone"] input');
  const part = () => find(page.root, '[data-path="policy.0.schedule.0.from"]').closest('li') as HTMLElement;

  beforeEach(async () => {
    page.daemon.empty('/lists');
    const server = { ...config().server, time_zone: '' };
    const policy_ = [policy('kids'), policy('night')];
    store.draft = store.saved = { ...config(), server, policy: policy_ } as Config;
    await show(page, <Filters />);
  });

  test('begins with the nights and the time zone of the browser', async () => {
    expect(zone()).toBeNull();
    await click(button(page.root, 'Add time'));
    expect(store.value<ScheduleConfig[]>('policy.0.schedule')).toEqual([time('night')]);
    expect(store.value<string>('server.time_zone')).toBe(Intl.DateTimeFormat().resolvedOptions().timeZone);
    expect(zone()).not.toBeNull();
    expect(page.root.textContent).toContain('night from 21:00 to 07:00');
    // One that is set stays.
    await act(() => store.set('server.time_zone', 'Asia/Tokyo'));
    await click(button(page.root, 'Add time'));
    expect(store.value<string>('server.time_zone')).toBe('Asia/Tokyo');
    expect(page.root.textContent).toContain('2 times of the week');
  });

  test('has days and times that can be changed', async () => {
    await click(button(page.root, 'Add time'));
    await click(button(part(), 'Mon'));
    expect(store.value<string[]>('policy.0.schedule.0.days')).toEqual([
      'tue',
      'wed',
      'thu',
      'fri',
      'sat',
      'sun',
    ]);
    await click(button(part(), 'Mon'));
    expect(store.value<string[]>('policy.0.schedule.0.days')).toContain('mon');
    expect(part().textContent).toContain('On the next day.');
    await type(find(part(), '[data-path$=".to"] input'), '22:00');
    expect(store.value<string>('policy.0.schedule.0.to')).toBe('22:00');
    expect(part().textContent).not.toContain('On the next day.');
    await click(button(part(), 'Remove'));
    expect(store.value<unknown[]>('policy.0.schedule')).toEqual([]);
  });

  test('shows the time zone when the daemon asks for it', async () => {
    await act(() => store.set('server', { ...store.value<object>('server') }));
    await act(() => {
      store.issues = [{ path: 'server.time_zone', message: 'expected: a time zone' }];
      store.set('policy.0.name', 'children');
    });
    expect(zone()).not.toBeNull();
  });
});

test('a device says which policy it has now, and until when', async () => {
  page.daemon.empty('/devices');
  page.daemon.on('GET /pause', () => ({ seconds: 0, devices: [] }));
  const device = [{ id: 'tv', name: 'TV', match: ['10.0.0.9'], policy: 'kids', level: null }];
  store.draft = store.saved = { ...config(), device } as unknown as Config;
  const soon = Math.floor(Date.now() / 1000) + 3600;
  for (const [now, expected] of [
    [[], 'Policy kids'],
    [[{ policy: 'kids', in_effect: 'kids', until: soon }], `Policy kids until ${clock(soon)}`],
    [
      [{ policy: 'kids', in_effect: 'night', until: soon }],
      `Policy night until ${clock(soon)} (instead of kids)`,
    ],
    [[{ policy: 'kids', in_effect: 'night' }], 'Policy night (instead of kids)'],
    [[{ policy: 'guests', in_effect: 'night', until: soon }], 'Policy kids'],
  ] as const) {
    page.daemon.on('GET /schedules', () => now);
    await show(page, null);
    await show(page, <Devices capabilities={{} as never} />);
    await settle();
    expect(find(page.root, 'summary .help').textContent?.trim()).toBe(expected);
  }
});

describe('pools that are used', () => {
  const pool = (name: string, fallback: string | null = null) => ({
    name,
    strategy: 'strict' as const,
    upstreams: ['udp://9.9.9.9'],
    fallback,
  });

  async function pools() {
    const draft = config();
    draft.dns.pool = [pool('main', 'lan'), pool('lan'), pool('spare')];
    draft.dns.route = [
      { domains: ['home.arpa', 'lan'], pool: 'lan', fallback: 'none' },
      { domains: ['corp.example'], pool: 'main', fallback: 'lan' },
    ];
    draft.policy = [
      { ...policy('kids'), pool: 'lan' },
      { ...policy('work'), pool: null },
    ] as unknown as Config['policy'];
    store.draft = store.saved = draft;
    page.daemon.empty('/upstreams', '/interfaces');
    await show(page, <Dns />);
  }
  const references = () => {
    const { pool, route } = store.draft?.dns ?? { pool: [], route: [] };
    return [
      pool.map((p) => p.fallback),
      route.map((r) => [r.pool, r.fallback]),
      store.draft?.policy.map((p) => p.pool),
    ];
  };
  /** The button of the pool at `index`. */
  const remove = (index: number) =>
    button(page.root.querySelectorAll('.pool')[index] as HTMLElement, 'Remove pool');
  const names = () => store.value<{ name: string }[]>('dns.pool').map((p) => p.name);

  /** Renames the second pool. */
  async function rename(...values: string[]) {
    const second = page.root.querySelectorAll('.pool')[1] as HTMLElement;
    await retype(find(second, 'input'), ...values);
  }

  test('a new name reaches the routes, both kinds of fallback and the policies', async () => {
    await pools();
    // On the way it is the name of another pool.
    await rename('spar', 'spare', 'home');
    expect(references()).toEqual([
      ['home', null, null],
      [
        ['home', 'none'],
        ['main', 'home'],
      ],
      ['home', null],
    ]);
  });

  test('the reserved name takes nothing over', async () => {
    await pools();
    const before = references();
    await rename('none');
    await rename('lan2');
    expect(references()).toEqual(before);
  });

  test('one in use is not removed, and what uses it is named', async () => {
    await pools();
    const before = references();
    await click(remove(1));
    expect(names()).toEqual(['main', 'lan', 'spare']);
    expect(references()).toEqual(before);
    expect(find(page.root, '.pool [role="alert"]').textContent).toBe(
      'Not removed. Still used by: the route for home.arpa, lan; the route for corp.example; the fallback of pool main; policy kids.',
    );
    // Freed, it goes.
    await act(() => {
      store.set('dns.route', []);
      store.set('dns.pool.0.fallback', null);
    });
    expect(find(page.root, '.pool [role="alert"]').textContent).toBe(
      'Not removed. Still used by: policy kids.',
    );
    await act(() => store.set('policy.0.pool', null));
    expect(page.root.querySelector('.pool [role="alert"]')).toBeNull();
    await click(remove(1));
    expect(names()).toEqual(['main', 'spare']);
  });

  test('one that nothing uses is removed', async () => {
    await pools();
    await click(remove(2));
    expect(names()).toEqual(['main', 'lan']);
  });

  test('the first one is removed only after a question that names the next', async () => {
    await pools();
    await act(() => {
      store.set('dns.route', []);
      store.set('policy', []);
    });
    const questions = confirms(page, false);
    await click(remove(0));
    expect(names()).toEqual(['main', 'lan', 'spare']);
    expect(questions.asked).toEqual([
      'Names without a route go to the first pool. That would be “lan” instead of “main”. Remove it?',
    ]);
    questions.agree = true;
    await click(remove(0));
    expect(names()).toEqual(['lan', 'spare']);
    // The others answer only what names them.
    await click(remove(1));
    expect([names(), questions.asked.length]).toEqual([['lan'], 2]);
  });
});

describe('the answer of a server test', () => {
  async function tested(...upstreams: string[]) {
    const draft = config();
    draft.dns.pool = [{ name: 'main', strategy: 'strict', upstreams }];
    store.draft = store.saved = draft;
    page.daemon.empty('/upstreams', '/interfaces');
    await show(page, <Dns />);
    await click(button(page.root, 'Test'));
  }
  const address = () => input('input[aria-label="Server address"]');

  test('goes when the server is edited', async () => {
    page.daemon.on('POST /upstreams/test', () => ({ ok: true, latency_us: 1500 }));
    await tested('udp://9.9.9.9');
    expect(page.root.textContent).toContain('Answered in 1.5 ms');
    await type(address(), 'udp://9.9.9.10');
    expect(page.root.textContent).not.toContain('Answered in');
  });

  test('does not move to the next server when its own is removed', async () => {
    page.daemon.on('POST /upstreams/test', () => ({ ok: true, latency_us: 1500 }));
    await tested('udp://9.9.9.9', 'udp://1.1.1.1');
    await click(button(page.root, 'Remove'));
    expect(address().value).toBe('udp://1.1.1.1');
    expect(page.root.textContent).not.toContain('Answered in');
  });

  test('looks like a problem when the server did not answer', async () => {
    page.daemon.on('POST /upstreams/test', () => ({ ok: false, latency_us: 0, error: 'timed out' }));
    await tested('udp://9.9.9.9');
    expect(find(page.root, '.issue[role="status"]').textContent).toBe('Failed: timed out');
  });

  test('a failure of the request goes too', async () => {
    page.daemon.on('POST /upstreams/test', () => new Refusal(500, 'no answer from the daemon'));
    await tested('udp://9.9.9.9', 'udp://1.1.1.1');
    expect(page.root.textContent).toContain('no answer from the daemon');
    await click(button(page.root, 'Remove'));
    expect(page.root.textContent).not.toContain('no answer from the daemon');
  });
});

test('a conflict offers to load the file again', async () => {
  page.daemon.on('PUT /config', () => new Refusal(409, 'the file was edited; reload it first'));
  page.daemon.on('POST /config/reload', () => ({ revision: 'r2', warnings: [] }));
  page.daemon.on('GET /config', () => document_(config(), 'r2'));
  await show(page, <SaveBar />);
  await act(() => store.set('server.name', 'x'));
  await click(button(page.root, 'Save'));
  expect(page.root.textContent).toContain('the file was edited; reload it first');
  expect([...page.root.querySelectorAll('button')].map((b) => b.textContent)).toEqual([
    'Reload the configuration',
  ]);
  const questions = confirms(page, true);
  await click(button(page.root, 'Reload'));
  expect(questions.asked).toEqual([expect.stringContaining('Unsaved changes are lost')]);
  expect(page.daemon.requests.slice(1)).toEqual(['POST /config/reload', 'GET /config']);
  expect([store.dirty, store.error, store.conflict]).toEqual([false, '', false]);
});

test('a token has the scope that was chosen for it, and the list shows it', async () => {
  emptySettings();
  const tokens = [
    { id: 'a', name: 'script', created: 1, scope: 'full' },
    { id: 'b', name: 'of a later version', created: 1 },
  ];
  page.daemon.on('GET /tokens', () => [...tokens]);
  page.daemon.on('POST /tokens', (body) => {
    tokens.push({ id: 'c', created: 1, ...(body as { name: string; scope: string }) });
    return { id: 'c', token: 'ampulex_new' };
  });
  await show(page, <Settings />);
  const card = find(page.root, '[id="settings/tokens"]');
  const rows = () => [...card.querySelectorAll('li')].map((row) => row.textContent);
  expect(rows()[0]).toContain('Everything the panel can');
  expect(rows()[1]).toContain('Refused: unknown scope');
  const scope = find<HTMLSelectElement>(card, 'select');
  expect(scope.value).toBe('full');
  await type(find(card, 'input'), 'prometheus');
  await act(() => {
    scope.value = 'metrics';
    scope.dispatchEvent(new Event('change', { bubbles: true }));
  });
  await click(button(card, 'Create token'));
  await settle();
  expect(tokens[2]).toMatchObject({ name: 'prometheus', scope: 'metrics' });
  expect(rows()[2]).toContain('Only read metrics');
  expect(card.textContent).toContain('ampulex_new');
  expect(scope.value).toBe('full');
});

describe('the log server', () => {
  const card = () => find(page.root, '[id="settings/log-server"]');
  const address = () => find<HTMLInputElement>(card(), 'input');

  test('is asked about only while there is one, and goes with its address', async () => {
    emptySettings();
    await show(page, <Settings />);
    expect(page.daemon.requests).not.toContain('GET /log/export');
    expect(card().querySelector('button')).toBeNull();
    await type(address(), 'tcp://logs.lan');
    expect(store.draft?.log.export).toEqual({ url: 'tcp://logs.lan' });
    expect(card().textContent).toContain('Not encrypted');
    await type(address(), 'tls://logs.lan');
    expect(card().textContent).not.toContain('Not encrypted');
    await type(address(), '');
    expect([store.draft?.log.export, store.dirty]).toEqual([undefined, false]);
  });

  test('shows its state and what was dropped', async () => {
    emptySettings();
    const draft = setPath(config(), 'log.export', { url: 'udp://logs.lan' });
    Object.assign(store, { saved: draft, draft });
    let status: object = { state: 'connected', sent: 1200, waiting: 0, dropped: 0 };
    page.daemon.on('GET /log/export', () => status);
    await show(page, <Settings />);
    expect(card().textContent).toContain('Sending 1,200 sent, 0 waiting, 0 dropped');
    status = { state: 'failed', error: 'connection refused', sent: 1200, waiting: 4, dropped: 3 };
    await settle(5000);
    expect(card().textContent).toContain('Not connected 1,200 sent, 4 waiting, 3 dropped');
    expect(card().textContent).toContain('connection refused');
  });

  test('gets a test entry, also before the address is saved', async () => {
    emptySettings();
    const sent: unknown[] = [];
    let answer: object = { ok: true, message: '<30>1 the entry' };
    page.daemon.on('POST /log/export/test', (body) => {
      sent.push(body);
      return answer;
    });
    await show(page, <Settings />);
    await type(address(), 'tls://logs.lan');
    await click(button(card(), 'Send a test entry'));
    expect(sent).toEqual([{ url: 'tls://logs.lan' }]);
    expect(card().textContent).toContain('<30>1 the entry');
    answer = { ok: false, message: '', error: 'cannot resolve logs.lan' };
    await click(button(card(), 'Send a test entry'));
    expect(card().textContent).toContain('Failed: cannot resolve logs.lan');
    await type(address(), 'tls://logs2.lan');
    expect(card().textContent).not.toContain('Failed');
  });
});

test('password managers see the change of the password as a form', async () => {
  emptySettings();
  await show(page, <Settings />);
  const fields = [...page.root.querySelectorAll('form input[type=password]')];
  expect(fields.map((field) => field.getAttribute('autocomplete'))).toEqual([
    'current-password',
    'new-password',
  ]);
  expect(button(page.root, 'Change password').getAttribute('type')).toBe('submit');
});

test('a change leaves the errors of settings whose names begin the same', () => {
  const issue = { path: 'dns.rate_limit_exempt.0', message: 'not a network' };
  store.issues = [issue, { path: 'dns.rate_limit', message: 'too many' }];
  store.set('dns.rate_limit', 5);
  expect(store.issues).toEqual([issue]);
});

test('lists of the draft grow, shrink and toggle, and errors inside them go', () => {
  store.issues = [{ path: 'filter.rules.0', message: 'not a rule' }];
  store.append('filter.rules', 'a');
  expect(store.issues).toEqual([]);
  store.toggle('filter.rules', 'b');
  store.removeAt('filter.rules', 0);
  expect(store.value<string[]>('filter.rules')).toEqual(['b']);
  store.toggle('filter.rules', 'b');
  expect(store.value<string[]>('filter.rules')).toEqual([]);
});

test('controls point at their help and errors', async () => {
  store.issues = [{ path: 'dns.port', message: 'in use' }];
  await show(page, <Num path="dns.port" label="Port" help="Where DNS listens." />);
  const described = (input().getAttribute('aria-describedby') ?? '').split(' ');
  const texts = described.map((id) => page.window.document.getElementById(id)?.textContent);
  expect(texts).toEqual(['in use', 'Where DNS listens.']);
});

test('a size points at what it says below', async () => {
  await show(page, <Size path="limits.dns_cache" label="DNS cache" minimum="256KiB" />);
  const id = input().getAttribute('aria-describedby') ?? '';
  expect(page.window.document.getElementById(id)?.textContent).toContain('Minimum 256KiB.');
});

test('errors of single lines appear below their field', async () => {
  store.issues = [{ path: 'filter.list.0.rules.1', message: 'not a rule' }];
  await show(page, <Lines path="filter.rules" label="Rules" />);
  expect(page.root.textContent).not.toContain('not a rule');
  store.issues = [{ path: 'filter.rules.1', message: 'not a rule' }];
  await show(page, <Lines path="filter.rules" label="Rules" />);
  expect(page.root.textContent).toContain('not a rule');
  // A field inside a list, which the panel names with dots.
  store.draft = { policy: [{ block: ['x'] }] } as unknown as Config;
  store.issues = [{ path: 'policy.0.block.0', message: 'not a name' }];
  await show(page, <Lines path="policy.0.block" label="Always block" />);
  expect(page.root.textContent).toContain('not a name');
});

test('a list stays the same element while its id is typed', async () => {
  page.daemon.empty('/lists');
  await show(page, <Filters />);
  const item = find(page.root, '.items li');
  await act(() => store.set('filter.list.0.id', 'ads2'));
  expect(find(page.root, '.items li')).toBe(item);
});

describe('saving', () => {
  test('keeps what is typed while the request is on its way', async () => {
    let answer = (_: unknown) => {};
    page.daemon.on('PUT /config', () => new Promise((done) => (answer = done)));
    page.daemon.on('GET /config', () => document_({ ...config(), server: { name: 'one' } } as Config, 'r2'));
    store.set('server.name', 'one');
    const saved = store.save();
    store.set('server.name', 'one and two');
    answer({ revision: 'r2', warnings: [] });
    expect(await saved).toBe(true);
    expect(store.value('server.name')).toBe('one and two');
    expect(store.dirty).toBe(true);
  });

  test('a save counts also when it cannot be read back', async () => {
    const sent: unknown[] = [];
    page.daemon.on('PUT /config', (body) => {
      sent.push((body as { revision: string }).revision);
      return { revision: 'r2', warnings: [] };
    });
    page.daemon.on('GET /config', () => new Refusal(503, 'The server cannot be reached.'));
    store.set('server.name', 'one');
    expect([await store.save(), store.dirty, store.error]).toEqual([true, false, '']);
    // The next one starts from it, or it would end in a conflict.
    await store.save();
    expect(sent[1]).toBe('r2');
  });

  test('links to the new address after a change of port or encryption', async () => {
    const next = config();
    next.panel.port = 9000;
    page.daemon.on('PUT /config', () => ({ revision: 'r2', warnings: [] }));
    // The old listener is gone, so the configuration cannot be read back.
    store.set('panel.port', 9000);
    await show(page, <SaveBar />);
    await act(async () => void (await store.save()));
    expect(store.error).toBe('');
    expect(find(page.root, '.savebar a').getAttribute('href')).toBe('https://192.168.1.2:9000/');
    await click(button(page.root, 'Dismiss'));
    expect(page.root.querySelector('.savebar')).toBeNull();
  });

  test('knows when the panel stays where it is', () => {
    const { panel } = config();
    expect(panelAddress(panel, panel)).toBeNull();
    expect(panelAddress(panel, { ...panel, tls: 'off' })).toBe('http://192.168.1.2:8053/');
    expect(panelAddress(panel, { ...panel, port: 1, enabled: false })).toBeNull();
  });

  test('every error is listed, and the region waits for them', async () => {
    await show(page, <SaveBar />);
    const region = find(page.root, '[role="status"]');
    expect(region.textContent).toBe('');
    await act(() => {
      // Another field with an error does not hide this one.
      page.root.insertAdjacentHTML('beforeend', '<div class="invalid"></div>');
      store.issues = [{ path: 'dns.port', message: 'in use' }];
      store.set('server.name', 'x');
    });
    expect(find(page.root, '[role="status"]')).toBe(region);
    expect(region.textContent).toContain('dns.port: in use');
  });
});

describe('the whole panel', () => {
  function daemon() {
    loggedIn();
    page.daemon.empty('/devices', '/lists');
  }

  test('a login does not load over unsaved changes', async () => {
    daemon();
    location.hash = '#devices';
    store.set('server.name', 'not saved');
    await show(page, <App />);
    expect(page.daemon.requests).not.toContain('GET /config');
    expect(store.value('server.name')).toBe('not saved');
  });

  test('leaving asks first while there are unsaved changes', async () => {
    daemon();
    location.hash = '#devices';
    await show(page, <App />);
    expect(asksBeforeLeaving()).toBe(false);
    await act(() => store.set('server.name', 'x'));
    expect(asksBeforeLeaving()).toBe(true);
  });

  test('each page has a link with its name and an icon that is not read out', async () => {
    daemon();
    location.hash = '#devices';
    await show(page, <App />);
    const links = [...page.root.querySelectorAll('nav li a')];
    const names = ['Overview', 'Queries', 'Filters', 'Devices', 'DNS', 'Settings'];
    expect(links.map((link) => link.textContent)).toEqual(names);
    const icons = links.map((link) => link.querySelector('svg[aria-hidden="true"]')?.innerHTML);
    expect(new Set(icons).size).toBe(names.length);
  });

  test('each page has its title and takes the focus', async () => {
    daemon();
    location.hash = '#devices';
    await show(page, <App />);
    expect(page.window.document.title).toBe('Devices · Ampulex');
    expect(page.window.document.activeElement).toBe(page.window.document.body);
    location.hash = '#filters';
    await act(() => void dispatchEvent(new Event('hashchange')));
    await settle();
    expect(page.window.document.title).toBe('Filters · Ampulex');
    expect(page.window.document.activeElement?.textContent).toBe('Filters');
  });
});

describe('the sections of a long page', () => {
  let shown: string[] = [];
  beforeEach(() => {
    shown = [];
    page.window.Element.prototype.scrollIntoView = function () {
      shown.push((this as unknown as Element).id);
    };
  });

  for (const [name, content] of [
    ['dns', <Dns key="dns" />],
    ['proxy', <ProxyPage key="proxy" capabilities={{} as Capabilities} />],
    ['settings', <Settings key="settings" />],
    ['filters', <Filters key="filters" />],
  ] as const) {
    test(`each link of ${name} leads to a card, and no card is left out`, async () => {
      page.daemon.empty('/interfaces', '/upstreams', '/tokens', '/lists');
      page.daemon.on('GET /proxy', never);
      page.daemon.on('GET /status', never);
      store.draft = store.saved = withProxy();
      await show(page, content);
      const links = [...page.root.querySelectorAll('.sections a')].map((link) => link.getAttribute('href'));
      const cards = [...page.root.querySelectorAll('.card')].map((card) => `#${card.id}`);
      expect(links).toEqual(cards);
    });
  }

  test('a link from another page leads to the section', async () => {
    loggedIn();
    page.daemon.empty('/devices', '/interfaces', '/tokens');
    page.daemon.on('GET /status', never);
    location.hash = '#devices';
    await show(page, <App />);
    location.hash = '#settings/limits';
    await act(() => void dispatchEvent(new Event('hashchange')));
    await settle();
    expect(shown).toEqual(['settings/limits']);
  });

  test('a section is current once it begins in the upper part of the window', () => {
    expect(sectionAt([80, 600, 1200], 1000)).toBe(0);
    expect(sectionAt([-500, 250, 900], 1000)).toBe(1);
    expect(sectionAt([400, 900], 1000)).toBe(0);
  });

  test('at the end of a page, the section that a link led to is current while it can be seen', () => {
    const tops = [-900, 300, 500, 800];
    expect(sectionAtEnd(tops, 1000, 2)).toBe(2);
    expect(sectionAtEnd(tops, 1000, 0)).toBe(3);
    // No link led here.
    expect(sectionAtEnd(tops, 1000, -1)).toBe(3);
  });
});

describe('what needs attention', () => {
  const focused = () => page.window.document.activeElement as unknown as HTMLInputElement;
  /** Presses Ctrl+S, and tells whether the browser was kept from saving the page. */
  const pressSave = () => {
    const event = new Event('keydown', { bubbles: true, cancelable: true });
    Object.assign(event, { key: 's', ctrlKey: true });
    dispatchEvent(event);
    return event.defaultPrevented;
  };
  const go = async (hash: string) => {
    location.hash = hash;
    await act(() => void dispatchEvent(new Event('hashchange')));
    await settle();
  };
  beforeEach(() => page.daemon.empty('/interfaces', '/upstreams', '/devices', '/lists'));

  for (const [name, content, path] of [
    ['Add device', <Devices key="device" capabilities={{} as Capabilities} />, 'device.0.name'],
    ['Add policy', <Filters key="policy" />, 'policy.0.name'],
    ['Add pool', <Dns key="pool" />, 'dns.pool.1.name'],
    ['Add route', <Dns key="route" />, 'dns.route.0.domains'],
    ['Add record', <Dns key="record" />, 'dns.record.0.name'],
  ] as const) {
    test(`“${name}” goes on in the first field of the new entry`, async () => {
      await show(page, content);
      await click(button(page.root, name));
      const field = focused().closest<HTMLElement>('[data-path]');
      expect(field?.dataset.path).toBe(path);
      expect(field?.closest('details')?.open ?? true).toBe(true);
    });
  }

  test('a client becomes a device with its details open, ready for a name', async () => {
    page.daemon.on('GET /devices', () => [{ address: '10.0.0.7', last_seen: 1, queries: 1, blocked: 0 }]);
    await show(page, <Devices capabilities={{} as Capabilities} />);
    await click(button(page.root, 'Configure'));
    expect(focused().value).toBe('10.0.0.7');
    expect(focused().closest('details')?.open).toBe(true);
  });

  test('a known server is added without leaving the list of servers, and another address is asked for', async () => {
    await show(page, <Dns />);
    const servers = find<HTMLSelectElement>(page.root, '[aria-label="Add a server"]');
    await choose(servers, 'https://dns.google/dns-query');
    expect(focused().tagName).toBe('BODY');
    await choose(servers, 'other');
    expect(focused().value).toBe('https://');
    // Without its beginning, what is typed would mean plain DNS.
    expect([focused().selectionStart, focused().selectionEnd]).toEqual([8, 8]);
  });

  test('an error of another page is a link to its field', async () => {
    loggedIn();
    store.draft = {
      ...config(),
      device: [{ id: 'tv', name: 'TV', match: ['x'], policy: 'default' }],
    } as Config;
    store.issues = [{ path: 'device.0.match.0', message: 'not an address' }];
    store.error = '1 setting is invalid';
    location.hash = '#filters';
    await show(page, <App />);
    await click(button(page.root, 'device.0.match.0'));
    await go(location.hash);
    expect(location.hash).toBe('#devices');
    expect(focused().closest<HTMLElement>('[data-path]')?.dataset.path).toBe('device.0.match');
    expect(focused().closest('details')?.open).toBe(true);
  });

  test('a single error is said once, until its setting changes', async () => {
    const issue = { path: 'dns.port', message: 'too large' };
    page.daemon.on('PUT /config', () => new Refusal(422, 'dns.port: too large', [issue]));
    await show(page, <SaveBar />);
    const said = () => find(page.root, '.savebar .said').textContent;
    await act(() => store.set('dns.port', 99999));
    await click(button(page.root, 'Save'));
    expect(said()).toBe('dns.port: too large');
    await act(() => store.set('server.name', 'x'));
    expect(said()).toBe('dns.port: too large');
    await act(() => store.set('dns.port', 53));
    expect(said()).toBe('You have unsaved changes.');
  });

  test('several errors have a line that counts them, until the last one is gone', async () => {
    const issues = ['dns.port', 'panel.port'].map((path) => ({ path, message: 'in use' }));
    page.daemon.on('PUT /config', () => new Refusal(422, '2 settings are invalid', issues));
    await show(page, <SaveBar />);
    const said = () => find(page.root, '.savebar .said').textContent;
    await act(() => store.set('dns.port', 1));
    await click(button(page.root, 'Save'));
    expect(said()).toBe('2 settings are invaliddns.port: in usepanel.port: in use');
    await act(() => store.set('dns.port', 2));
    await act(() => store.set('panel.port', 3));
    expect(said()).toBe('You have unsaved changes.');
  });

  test('an error about a whole entry leads to its first field', async () => {
    store.draft = {
      ...config(),
      device: [{ id: 'tv', name: 'TV', match: ['x'], policy: 'default' }],
    } as Config;
    const content = (
      <main>
        <Devices capabilities={{} as Capabilities} />
      </main>
    );
    await show(page, content);
    expect(showSetting('device.0')).toBe(true);
    expect(focused().value).toBe('TV');
    expect(showSetting('dns.port')).toBe(false);
  });

  test('a save that is refused goes to the first error, and one that is not says so for a moment', async () => {
    const issues = [{ path: 'dns.port', message: 'too large' }];
    page.daemon.on('PUT /config', () => new Refusal(422, '1 setting is invalid', issues));
    const content = (
      <>
        <main>
          <Num path="dns.port" label="Port" />
        </main>
        <SaveBar />
      </>
    );
    await show(page, content);
    await type(input(), '99999');
    await click(button(page.root, 'Save'));
    expect(page.root.textContent).toContain('1 setting is invalid');
    expect(focused()).toBe(input());
    acceptsSaves();
    await click(button(page.root, 'Save'));
    expect(page.root.textContent).toContain('Saved.');
    await settle(3000);
    expect(page.root.textContent).not.toContain('Saved.');
    // A change that is given up is not what was saved.
    await type(input(), '54');
    await click(button(page.root, 'Save'));
    await type(input(), '55');
    await settle();
    await click(button(page.root, 'Discard'));
    expect(page.root.textContent).not.toContain('Saved.');
  });

  test('Ctrl+S finishes the edit of a name first, so that what uses it follows', async () => {
    const policies = [policy('kids')];
    const device = [{ id: 'tv', name: 'TV', match: ['10.0.0.9'], policy: 'kids' }];
    store.draft = store.saved = { ...config(), policy: policies, device } as unknown as Config;
    let sent: { config?: Config } = {};
    page.daemon.on('GET /config', () => document_(sent.config as Config, 'r2'));
    page.daemon.on('PUT /config', (body) => {
      sent = body as typeof sent;
      return { revision: 'r2', warnings: [] };
    });
    const content = (
      <>
        <main>
          <Filters />
        </main>
        <SaveBar />
      </>
    );
    await show(page, content);
    const name = find<HTMLInputElement>(page.root, '[data-path="policy.0.name"] input');
    await act(() => name.focus());
    await type(name, 'children');
    // A browser reports the change when the field is left.
    name.addEventListener('blur', () => name.dispatchEvent(new Event('change', { bubbles: true })), {
      once: true,
    });
    await act(() => void pressSave());
    await settle();
    expect(sent.config?.device[0]?.policy).toBe('children');
    expect(focused()).toBe(name);
  });

  test('a new server does not open its further settings', async () => {
    await show(page, <Dns />);
    await choose(find(page.root, '[aria-label="Add a server"]'), 'other');
    expect([...page.root.querySelectorAll('details')].map((details) => details.open)).toEqual([false, false]);
  });

  test('Ctrl+S saves what was changed', async () => {
    acceptsSaves();
    await show(page, <SaveBar />);
    expect(pressSave()).toBe(true);
    expect(page.daemon.requests).toEqual([]);
    await act(() => store.set('server.name', 'x'));
    pressSave();
    await settle();
    expect(page.daemon.requests).toContain('PUT /config');
  });
});

describe('a daemon that does not answer', () => {
  /** Timers that run when the test says so. */
  class ManualTimers {
    waiting: (() => void)[] = [];
    later = (run: () => void) => this.waiting.push(run);
    cancel = () => {
      this.waiting = [];
    };
    async run() {
      for (const run of this.waiting.splice(0)) run();
      for (let turn = 0; turn < 5; turn++) await Promise.resolve();
    }
  }

  test('is reported after a second failure, until it answers', async () => {
    const timers = new ManualTimers();
    let up = true;
    const probe = async () => {
      if (!up) throw new Error('down');
    };
    const reachability = new Reachability(probe, timers.later, timers.cancel);
    const seen: boolean[] = [];
    reachability.watch((down) => seen.push(down));
    // A short interruption: it answers again when asked.
    reachability.failed();
    await timers.run();
    up = false;
    reachability.failed();
    expect(seen).toEqual([false]);
    await timers.run();
    await timers.run();
    expect(seen).toEqual([false, true]);
    up = true;
    await timers.run();
    expect(seen).toEqual([false, true, false]);
    expect(timers.waiting).toEqual([]);
  });

  test('a refused event stream asks why and connects again', async () => {
    page.daemon.on('GET /session', () => ({ csrf: 'c' }));
    const stop = listen('status', () => {});
    const source = FakeEventSource.opened[0] as FakeEventSource;
    source.readyState = FakeEventSource.CLOSED;
    source.onerror?.();
    await settle();
    expect(page.daemon.requests).toEqual(['GET /session']);
    await settle(3000);
    expect(FakeEventSource.opened).toHaveLength(2);
    stop();
  });
});

describe('sessions', () => {
  /** A logged-in panel on the settings page. */
  async function settings() {
    loggedIn('first');
    emptySettings();
    location.hash = '#settings';
    await show(page, <App />);
  }
  const loggedOut = () => !page.root.querySelector('nav');

  async function changePassword() {
    await type(find(page.root, 'input[autocomplete="current-password"]'), 'not the password');
    await type(find(page.root, 'input[autocomplete="new-password"]'), 'a new password');
    await click(button(page.root, 'Change password'));
  }

  test('a wrong current password is said on the page', async () => {
    await settings();
    page.daemon.on('POST /password', () => new Refusal(401, 'wrong password or token'));
    await changePassword();
    expect(loggedOut()).toBe(false);
    expect(find(page.root, '[role="alert"]').textContent).toBe('wrong password or token');
  });

  test('an error that points at a place in the file keeps its lines', async () => {
    const lines = 'TOML parse error at line 5\n5 | port = "x"\n  |        ^^^';
    await show(page, <Action run={() => Promise.reject(new Error(lines))}>Save file</Action>);
    await click(button(page.root, 'Save file'));
    expect(find(page.root, '.issue.code').textContent).toBe(lines);
  });

  test('a session that ended while the password changes leads to the login', async () => {
    await settings();
    page.daemon.on('POST /password', () => new Refusal(401, 'login required'));
    page.daemon.on('GET /session', () => new Refusal(401, 'login required'));
    await changePassword();
    expect(loggedOut()).toBe(true);
    expect(button(page.root, 'Log in')).toBeDefined();
  });

  test('a logout that fails keeps the session and the button', async () => {
    await settings();
    page.daemon.on('POST /logout', () => new Refusal(500, 'the daemon is busy'));
    await click(button(page.root, 'Log out'));
    expect(loggedOut()).toBe(false);
    expect(find(page.root, 'nav [role="alert"]').textContent).toBe('the daemon is busy');
    for (const answer of [() => ({}), () => new Refusal(401, 'login required')]) {
      page.daemon.on('POST /logout', answer);
      await click(button(page.root, 'Log out'));
      expect(loggedOut()).toBe(true);
      await show(page, <p />);
      await settings();
    }
  });

  const stale = () => new Refusal(403, 'missing or wrong X-Ampulex-CSRF header');

  test('a change with a token of an older login is repeated with the new one', async () => {
    await settings();
    page.daemon.on('GET /session', () => ({ csrf: 'second' }));
    const sent: string[] = [];
    const answer = page.daemon.fetch;
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      const token = new Headers(init?.headers).get('x-ampulex-csrf');
      if (init?.method === 'POST') sent.push(`${token}`);
      return answer(url, init);
    }) as typeof fetch;
    page.daemon.on('POST /pause', () => (sent.at(-1) === 'second' ? {} : stale()));
    await post('/pause', { seconds: 1 });
    expect(sent).toEqual(['first', 'second']);
  });

  test('a change that is refused twice is not sent again', async () => {
    page.daemon.on('GET /session', () => ({ csrf: 'second' }));
    page.daemon.on('POST /pause', stale);
    await expect(post('/pause')).rejects.toThrow('X-Ampulex-CSRF');
    expect(page.daemon.requests).toEqual(['POST /pause', 'GET /session', 'POST /pause']);
    // Another refusal says something else, so it is not repeated.
    page.daemon.on('POST /pause', () => new Refusal(403, 'requests from other sites are not accepted'));
    await expect(post('/pause')).rejects.toThrow('other sites');
    expect(page.daemon.requests).toHaveLength(4);
  });
});

test('a panel opened while the daemon is down keeps trying', async () => {
  let asked = 0;
  page.daemon.on('GET /info', () => {
    asked++;
    return new Refusal(503, 'The server cannot be reached.');
  });
  await show(page, <App />);
  for (let retry = 0; retry < 3; retry++) await settle(3000);
  expect(asked).toBe(4);
});

describe('names that the network knows', () => {
  const showClients = async (...clients: unknown[]) => {
    page.daemon.on('GET /devices', () => clients);
    await show(page, <Devices key={clients.length} capabilities={{} as Capabilities} />);
    return page.root.textContent ?? '';
  };

  test('are beside the address and fill in a new device', async () => {
    expect(await showClients(client('10.0.0.7', 'tv'))).toContain('10.0.0.7 tv');
    await click(button(page.root, 'Configure'));
    expect(store.value('device.0')).toMatchObject({ id: 'tv', name: 'tv', match: ['10.0.0.7'] });
  });

  test('without any, the page says which route is missing', async () => {
    const route = (...domains: string[]) => {
      const dns = { ...config().dns, route: [{ domains, pool: 'main' }] };
      store.draft = store.saved = { ...config(), dns } as Config;
    };
    const hint = 'Your router may know the names';
    const text = await showClients(client('127.0.0.1'), client('192.168.1.7'));
    expect(text).toContain(hint);
    expect(text).toContain('168.192.in-addr.arpa');
    expect(await showClients(client('fd12:3456:789a::7'))).toContain(' a.9.8.7.6.5.4.3.2.1.d.f.ip6.arpa');
    expect(await showClients(client('192.168.1.7', 'tv'), client('10.0.0.1'), client('::1'))).not.toContain(
      hint,
    );
    expect(await showClients(client('127.0.0.1'))).not.toContain(hint);
    expect(await showClients()).not.toContain(hint);
    // Another network has a route, and then this one.
    route('lan', '10.in-addr.arpa');
    expect(await showClients(client('127.0.0.1'), client('192.168.1.7'))).toContain(hint);
    route('168.192.IN-ADDR.arpa.');
    expect(await showClients(client('192.168.1.7'))).not.toContain(hint);
  });

  test('are in the log beside an address that is not hidden', async () => {
    let clients = [client('10.0.0.2')];
    page.daemon.on('GET /devices', () => clients);
    page.daemon.on('GET /queries', () => ({
      entries: [entry(3), entry(2, { device: 'Phone' }), entry(1, { client: '10.0.1.0' })],
    }));
    await show(page, <Queries />);
    await settle(200);
    const cells = () => [...page.root.querySelectorAll('td.client')].map((cell) => cell.textContent);
    expect(cells()).toEqual(['10.0.0.2', 'Phone', '10.0.1.0']);
    // The router has answered when the page looks again.
    clients = [client('10.0.0.2', 'tv'), client('10.0.1.0', 'nas')];
    await settle(15_000);
    expect(cells()).toEqual(['10.0.0.2 tv', 'Phone', '10.0.1.0']);
    await click(find(page.root, 'td.domain button'));
    expect(page.root.querySelector('tr.details')?.textContent).toContain('10.0.0.2, now called tv');
  });

  test('are not looked at while the log is anonymized', async () => {
    store.draft = store.saved = { ...config(), log: { exclude: [], anonymize: true } } as unknown as Config;
    page.daemon.on('GET /devices', () => [client('10.0.0.2', 'tv')]);
    page.daemon.on('GET /queries', () => ({ entries: [entry(1)] }));
    await show(page, <Queries />);
    await settle(200);
    expect(page.root.querySelector('td.client')?.textContent).toBe('10.0.0.2');
  });
});

describe('the query log', () => {
  /** The page with a log that holds `entries`. */
  async function showLog(...entries: QueryEntry[]) {
    page.daemon.on('GET /queries', () => ({ entries }));
    await show(page, <Queries />);
    await settle(200);
  }
  const ids = () =>
    [...page.root.querySelectorAll('td.domain')].map((cell) => Number(cell.textContent?.match(/\d+/)?.[0]));
  const stream = () => FakeEventSource.opened.at(-1) as FakeEventSource;
  const range = (from: number, to: number) =>
    Array.from({ length: from - to + 1 }, (_, n) => entry(from - n));

  test('loads again on each connection of the stream', async () => {
    let log = [entry(1)];
    page.daemon.on('GET /queries', () => ({ entries: log, next: null }));
    await show(page, <Queries />);
    await settle(200);
    expect(ids()).toEqual([1]);
    // The connection was lost for a while.
    log = [entry(2), entry(1)];
    await act(() => stream().onopen?.());
    await settle(200);
    expect(ids()).toEqual([2, 1]);
  });

  test('rows that live entries push out stay reachable', async () => {
    let log = range(500, 1);
    page.daemon.on('GET /queries', (path) =>
      String(path).includes('before=') ? { entries: [entry(1)] } : { entries: log, next: null },
    );
    await show(page, <Queries />);
    await settle(200);
    log = [];
    await act(() => stream().send('query', entry(501)));
    await settle(500);
    expect(ids()).toHaveLength(500);
    await click(button(page.root, 'Show older'));
    expect(page.daemon.requests.at(-1)).toContain('before=2');
    expect(ids().slice(-2)).toEqual([2, 1]);
  });

  describe('older entries', () => {
    let log: QueryEntry[] = [];
    let older = (_: unknown) => {};

    async function askForOlder() {
      log = range(600, 101);
      page.daemon.on('GET /queries', (path) =>
        String(path).includes('before=')
          ? new Promise((done) => (older = done))
          : { entries: log, next: 101 },
      );
      await show(page, <Queries />);
      await settle(200);
      await click(button(page.root, 'Show older'));
    }

    test('leave no gap when entries arrive meanwhile', async () => {
      await askForOlder();
      await act(() => stream().send('query', entry(601)));
      await settle(500);
      older({ entries: range(100, 1), next: null });
      await settle();
      const shown = ids();
      expect(shown).toEqual(range(shown[0] ?? 0, shown.at(-1) ?? 0).map((e) => e.id));
      expect(shown.at(-1)).toBe(1);
    });

    test('are dropped when the log is loaded again meanwhile', async () => {
      await askForOlder();
      log = [entry(700)];
      await act(() => stream().onopen?.());
      await settle(200);
      older({ entries: range(100, 1), next: null });
      await settle();
      // Nothing from the older page after what was loaded again.
      expect(ids()[0]).toBe(700);
      expect(ids()).not.toContain(1);
    });
  });

  test('says that a rule was saved and may take a while', async () => {
    acceptsSaves();
    page.daemon.on('POST /check', () => ({ blocked: false, policy: 'default' }));
    await showLog(entry(1, { outcome: 'blocked' }));
    await click(button(page.root, 'd1.example'));
    await click(button(page.root, 'Always allow'));
    expect(page.root.textContent).toContain('Saved. Devices may remember the old answer for up to 10 s.');
  });

  test('an entry says that safe search changed the answer', async () => {
    const reason = { rule: 'strict.bing.com', lists: ['policy.safe_search'] };
    await showLog(entry(1, { reason }));
    await click(button(page.root, 'd1.example'));
    expect(page.root.textContent).toContain('safe search, with the address of strict.bing.com');
  });

  test('an entry names the policy that blocks every other name', async () => {
    await showLog(entry(1, { reason: { rule: 'block_all', lists: ['policy:night'] } }));
    await click(button(page.root, 'd1.example'));
    expect(page.root.textContent).toContain('policy “night”, which blocks every name that it does not allow');
  });

  test('a domain check names the policy once', async () => {
    let answer: object = {
      blocked: true,
      policy: 'kids',
      reason: { rule: '||a.example^', lists: ['policy:kids'] },
    };
    page.daemon.on('POST /check', () => answer);
    await showLog();
    const checked = async () => {
      await type(find(page.root, '[aria-label="Domain to check"]'), 'a.example');
      const submitted = new page.window.Event('submit', { bubbles: true, cancelable: true });
      await act(() => void find(page.root, 'form').dispatchEvent(submitted as never));
      await settle();
      return find(page.root, 'p[role="status"]').textContent?.trim();
    };
    expect(await checked()).toBe('✕ Blocked by ||a.example^ from policy “kids”');
    answer = { blocked: false, policy: 'kids' };
    expect(await checked()).toContain('because no rule matches (policy kids)');
    answer = { blocked: false, policy: 'kids', safe_name: 'strict.bing.com' };
    expect(await checked()).toContain(
      'because no rule matches, with the address of strict.bing.com for safe search (policy kids)',
    );
  });

  test('says what still decides when a rule changes nothing', async () => {
    acceptsSaves();
    const asked: unknown[] = [];
    let answer: object = {
      blocked: false,
      policy: 'kids',
      reason: { rule: '@@||example^', lists: ['policy:kids'] },
    };
    page.daemon.on('POST /check', (body) => {
      asked.push(body);
      return answer;
    });
    await showLog(entry(1));
    await click(button(page.root, 'd1.example'));
    await click(button(page.root, 'Always block'));
    expect(asked).toEqual([{ domain: 'd1.example', client: '10.0.0.2' }]);
    const note = () => find(page.root, 'tr.details [role="status"]').textContent;
    expect(note()).toBe(
      'Saved, but d1.example is still allowed for this client: @@||example^ from policy “kids” decides.',
    );
    answer = { blocked: false, policy: 'guests' };
    await click(button(page.root, 'Always block'));
    expect(note()).toContain('filtering is off or paused, or policy guests blocks nothing.');
  });

  for (const [family, network] of [
    ['IPv4', '10.0.0.0'],
    ['IPv6', '2001:db8:1::'],
  ]) {
    test(`does not judge another device for an anonymized ${family} entry`, async () => {
      acceptsSaves();
      page.daemon.on('POST /check', () => ({ blocked: true, policy: 'default' }));
      await showLog(entry(1, { client: network as string }));
      await click(button(page.root, 'd1.example'));
      await click(button(page.root, 'Always block'));
      expect(page.daemon.requests).not.toContain('POST /check');
      expect(find(page.root, 'tr.details [role="status"]').textContent).toBe(
        'Saved. The log hides which device this was, so it cannot tell whether the rule changes anything there. “Check a domain” can, with the address of the device.',
      );
    });
  }

  test('opens and closes an entry with a press anywhere on its row, but not while text is selected', async () => {
    await showLog(entry(1));
    const isOpen = () => page.root.querySelector('tr.details') !== null;
    await click(find(page.root, 'tr.entry td.time'));
    expect(isOpen()).toBe(true);
    await click(button(page.root, 'd1.example'));
    expect(isOpen()).toBe(false);
    Object.assign(page.window, { getSelection: () => 'd1.example' });
    const mouse = new page.window.MouseEvent('click', { bubbles: true, detail: 1 });
    await act(() => void find(page.root, 'tr.entry td.time').dispatchEvent(mouse as never));
    expect(isOpen()).toBe(false);
    // The button is no text to select.
    const pressed = new page.window.MouseEvent('click', { bubbles: true, detail: 1 });
    await act(() => void button(page.root, 'd1.example').dispatchEvent(pressed as never));
    expect(isOpen()).toBe(true);
  });

  test('leads from an entry to all entries of its client, and back to all', async () => {
    await showLog(entry(1, { device: 'Kids & co' }));
    await click(button(page.root, 'd1.example'));
    const link = find<HTMLAnchorElement>(page.root, 'tr.details a');
    expect(link.getAttribute('href')).toBe('#queries/client=Kids%20%26%20co');
    location.hash = link.getAttribute('href') ?? '';
    await act(() => void dispatchEvent(new Event('hashchange')));
    await settle(200);
    expect(page.daemon.requests.at(-1)).toContain('client=Kids+%26+co');
    await click(button(page.root, 'Show all'));
    await settle(200);
    expect(page.daemon.requests.at(-1)).toContain('client=&');
    expect(location.hash).toBe('#queries');
  });

  test('a link to a client works again after its filter was cleared by hand', async () => {
    location.hash = '#queries/client=TV';
    await showLog();
    await type(find(page.root, '[aria-label="Client address or device"]'), '');
    expect(location.hash).toBe('#queries');
  });

  test('a filter that is cleared does not make the log look empty while it loads', async () => {
    location.hash = '#queries/domain=nowhere';
    await showLog();
    page.daemon.on('GET /queries', never);
    await click(button(page.root, 'Show all'));
    await settle(200);
    expect(page.root.textContent).not.toContain('Nothing yet');
  });

  describe('that is empty says why', () => {
    const said = () => page.root.querySelector('.empty')?.textContent;

    test('once it has loaded', async () => {
      page.daemon.on('GET /queries', never);
      await show(page, <Queries />);
      await settle(200);
      expect(said()).toBeUndefined();
    });

    for (const [mode, text] of [
      ['all', 'Nothing yet. Queries appear here as soon as a device uses this server for DNS.'],
      ['blocked', 'as soon as a device uses this server for DNS and something is blocked.'],
      ['off', 'The log is off. You can turn it on under Settings.'],
    ] as const) {
      test(`when it keeps ${mode}`, async () => {
        store.saved = setPath(config(), 'log.queries', mode);
        await showLog();
        expect(said()).toContain(text);
      });
    }

    test('when nothing matches', async () => {
      location.hash = '#queries/domain=nowhere';
      await showLog();
      expect(said()).toBe('Nothing in the log matches.');
    });
  });

  test('offers no rule for a name that none can express', async () => {
    await showLog(entry(1, { domain: 'my printer.lan' }), entry(2, { domain: 'ads.example' }));
    await click(button(page.root, 'my printer.lan'));
    expect(page.root.textContent).not.toContain('Always block');
    await click(button(page.root, 'ads.example'));
    expect(page.root.textContent).toContain('Always block ads.example');
  });

  test('gives the date of entries that are not from today', () => {
    const now = new Date(2027, 0, 15, 12).getTime();
    expect(moment(new Date(2027, 0, 15, 1, 2, 3).getTime(), now)).toBe('01:02:03');
    // The date is written as the language of the browser does it.
    const yesterday = moment(new Date(2027, 0, 14, 23, 0, 0).getTime(), now);
    expect(yesterday).toContain('14');
    expect(yesterday).toEndWith(', 23:00:00');
  });
});

test('only limits that refuse something turn red', async () => {
  const meter = (mayRunOut: boolean) => (
    <Meter label="x" used={99} limit={100} show={String} mayRunOut={mayRunOut} />
  );
  await show(page, meter(false));
  expect(find(page.root, 'progress').className).toBe('');
  await show(page, meter(true));
  expect(find(page.root, 'progress').className).toBe('full');
});

test('hosts that are not inspected are listed by reason', async () => {
  const pair = (host: string, reason: PassthroughReason) => ({ device: 'tv', host, since: 0, reason });
  let passthrough = [pair('bank.example', 'client-certificate')];
  let refused: typeof passthrough = [];
  page.daemon.on('GET /proxy', () => ({ running: false, passthrough, refused }));
  store.draft = store.saved = withProxy();
  const capabilities = { transparent: true, isolated_ca: true } as Capabilities;
  await show(page, <ProxyPage capabilities={capabilities} />);
  const listed = () => [...page.root.querySelectorAll('ul.plain')].map((list) => list.textContent);
  expect(page.root.textContent).toContain('Asking for a client certificate');
  expect(page.root.textContent).not.toContain('refused the certificate');
  // Each connection asks again, so there is nothing to try again.
  expect(page.root.textContent).not.toContain('Try inspecting them again');
  expect(listed()).toEqual([expect.stringContaining('bank.example on tv')]);

  passthrough = [pair('pinned.example', 'certificate-refused'), ...passthrough];
  await settle(3000);
  expect(button(page.root, 'Try inspecting them again')).toBeDefined();
  expect(listed()).toEqual([
    expect.stringContaining('pinned.example on tv'),
    expect.stringContaining('bank.example on tv'),
  ]);
  expect(listed()[0]).not.toContain('bank.example');

  // Those of a policy that goes on inspecting do not connect at all.
  [passthrough, refused] = [[], [pair('game.example', 'certificate-refused')]];
  await settle(3000);
  expect(page.root.textContent).toContain('these apps get no connection');
  expect(page.root.textContent).not.toContain('Try inspecting them again');
  expect(listed()).toEqual([expect.stringContaining('game.example on tv')]);
});

test('the address for devices is one that they can reach', () => {
  const listeners = (...addresses: string[]) =>
    addresses.map((address) => ({ service: 'DNS (UDP)', address }) as ListenerStatus);
  // A container knows only its wildcard address.
  expect(dnsServer(listeners('0.0.0.0:53', '[::]:53'), '192.168.1.2').addresses).toEqual(['192.168.1.2']);
  expect(dnsServer(listeners('0.0.0.0:53'), 'dns.home.example').addresses).toEqual([]);
  expect(dnsServer(listeners('127.0.0.1:53', '10.0.0.1:5353'), 'localhost')).toEqual({
    addresses: ['10.0.0.1'],
    port: 53,
  });
  const two = listeners('192.168.1.2:53', '172.17.0.1:53');
  expect(dnsServer(two, 'localhost').addresses).toEqual(['192.168.1.2']);
  expect(dnsServer(listeners('[fd00::1]:53'), '[fd00::1]').addresses).toEqual(['fd00::1']);
});

/** The names of the components that render while `work` runs. */
async function rendered(work: () => unknown): Promise<string[]> {
  const names: string[] = [];
  const hooks = options as { diffed?: (vnode: VNode) => void };
  const previous = hooks.diffed;
  hooks.diffed = (vnode) => {
    if (typeof vnode.type === 'function' && vnode.type.name !== 'Fragment') names.push(vnode.type.name);
    previous?.(vnode);
  };
  try {
    await act(async () => void (await work()));
  } finally {
    hooks.diffed = previous;
  }
  return names;
}

describe('work that is not needed', () => {
  const status = {
    blocking: true,
    paused_seconds: 0,
    uptime_seconds: 1,
    blocked_domains: 1,
    counters: { queries: 1, blocked: 0, cached: 0, forwarded: 1, failed: 0, refused: 0, upstream_us: 0 },
    memory: { resident: 1, available: 1, limits: [] },
    listeners: [],
    warnings: [],
  };

  test('a typed character renders only its field', async () => {
    const records = Array.from({ length: 100 }, (_, n) => ({
      name: `n${n}.lan`,
      value: '10.0.0.1',
      ttl: 300,
    }));
    store.draft = store.saved = { ...config(), dns: { ...config().dns, record: records } } as Config;
    page.daemon.empty('/upstreams', '/interfaces');
    await show(page, <Dns />);
    const name = find(page.root, '.record input');
    // The first one also turns "Use default" and the save bar on.
    await type(name, 'x');
    const names = await rendered(() => type(name, 'xy'));
    expect(names.sort()).toEqual(['Field', 'Text']);
    // An error still shows, and goes with the next character.
    await act(() => {
      store.issues = [{ path: 'dns.record.0.name', message: 'not a name' }];
      store.set('server.name', 'other');
    });
    expect(page.root.textContent).toContain('not a name');
    await type(name, 'xyz');
    expect(page.root.textContent).not.toContain('not a name');
  });

  test('the settings ask for the status now and then, and after a save', async () => {
    page.daemon.on('GET /status', () => ({ memory: { limits: [], available: 1, resident: 1 } }));
    page.daemon.empty('/interfaces', '/tokens');
    const asked = () => page.daemon.requests.filter((r) => r === 'GET /status').length;
    await show(page, <Settings />);
    expect([asked(), FakeEventSource.opened.length]).toEqual([1, 0]);
    await settle(30_000);
    expect(asked()).toBe(2);
    // What a save does to the store.
    await act(() => {
      store.saved = config();
      store.set('server.name', 'x');
    });
    await settle();
    expect(asked()).toBe(3);
  });

  test('an answer like the last one renders nothing', async () => {
    let answer = { n: 1 };
    // A new object each time, as a parsed answer is.
    page.daemon.on('GET /lists', () => ({ ...answer }));
    let renders = 0;
    function Probe() {
      const { data } = usePolling<{ n: number }>('/lists', 5);
      renders++;
      return <p>{data?.n}</p>;
    }
    await show(page, <Probe />);
    const before = renders;
    await settle(5000);
    expect(renders).toBe(before);
    answer = { n: 2 };
    await settle(5000);
    expect(page.root.textContent).toBe('2');
  });

  test('ages still move while the answer stays the same', async () => {
    jest.setSystemTime(1_000_000_000_000);
    await show(page, <Ago at={1_000_000_000 - 60} />);
    expect(page.root.textContent).toBe('1 min ago');
    await settle(60_000);
    expect(page.root.textContent).toBe('2 min ago');
  });

  test('one answer serves all address choices', async () => {
    page.daemon.on('GET /interfaces', () => [{ name: 'eth7', addresses: [], loopback: false, up: true }]);
    await show(
      page,
      <>
        <Bind path="dns.bind" label="a" />
        <Bind path="dns.bind" label="b" />
      </>,
    );
    expect(page.daemon.requests).toEqual(['GET /interfaces']);
    expect(page.root.textContent?.match(/eth7/g)).toHaveLength(2);
    await settle(60_000);
    expect(page.daemon.requests).toHaveLength(1);
  });

  test('typing a filter keeps the live stream and gives up the older search', async () => {
    const answers: (() => void)[] = [];
    page.daemon.on(
      'GET /queries',
      () => new Promise((done) => answers.push(() => done({ entries: [], next: null }))),
    );
    await show(page, <Queries />);
    await settle(200);
    const search = find(page.root, 'input[aria-label="Domain"]');
    await type(search, 'ads');
    await settle(200);
    expect(FakeEventSource.opened).toHaveLength(1);
    expect(page.daemon.aborted).toEqual(['GET /queries?limit=100&search=&client=&outcome=']);
    for (const answer of answers) answer();
    await settle();
    // The stream is older than the filter, which counts all the same.
    await act(() => {
      FakeEventSource.opened[0]?.send('query', entry(1, { domain: 'ads.example' }));
      FakeEventSource.opened[0]?.send('query', entry(2, { domain: 'other.example' }));
    });
    await settle(500);
    expect(page.root.querySelectorAll('td.domain')).toHaveLength(1);
    // Waiting entries are checked again when they are shown.
    await act(() => FakeEventSource.opened[0]?.send('query', entry(3, { domain: 'ads.net' })));
    await type(search, 'ads.example');
    await settle(500);
    expect(page.root.textContent).not.toContain('ads.net');
  });

  test('new entries render new rows only', async () => {
    page.daemon.on('GET /queries', () => ({ entries: [entry(2), entry(1)], next: null }));
    await show(page, <Queries />);
    await settle(200);
    await act(() => FakeEventSource.opened[0]?.send('query', entry(3)));
    const names = await rendered(() => jest.advanceTimersByTime(500));
    expect(names.filter((name) => name === 'Row')).toHaveLength(1);
    // Opening a row renders that row.
    const opened = await rendered(() => click(button(page.root, 'd1.example')));
    expect(opened.filter((name) => name === 'Row')).toHaveLength(1);
  });

  test('a logged-in start asks for the session and the configuration at once', async () => {
    page.daemon.on('GET /info', () => ({ name: 'T', authenticated: true, capabilities: {} }));
    page.daemon.on('GET /session', never);
    page.daemon.on('GET /config', never);
    await show(page, <App />);
    expect(page.daemon.requests).toEqual(['GET /info', 'GET /session', 'GET /config']);
  });

  test('the overview shows the first steps only above an empty chart', async () => {
    const idle = { ...status, counters: { ...status.counters, queries: 0 } };
    for (const queries of [0, 3]) {
      page.daemon.on('GET /stats', () => ({
        bucket_seconds: 60,
        buckets: [{ start: 0, queries, blocked: 0, cached: 0 }],
        top_blocked: [],
        top_domains: [],
        top_clients: [],
        top_lists: [],
      }));
      page.daemon.on('GET /status', () => idle);
      await show(page, <Overview />);
      await act(() => FakeEventSource.opened.at(-1)?.send('status', idle));
      await settle(1000);
      expect(page.root.textContent).toContain('Blocking is on');
      expect(page.root.textContent?.includes('Let your devices use Ampulex')).toBe(queries === 0);
      await show(page, <p />);
    }
  });

  test('the first steps say when a device uses this server', async () => {
    const quiet = { ...status, counters: { ...status.counters, queries: 0 } };
    const stats = {
      bucket_seconds: 60,
      buckets: [],
      top_blocked: [],
      top_domains: [],
      top_clients: [],
      top_lists: [],
    };
    const seen = [client('127.0.0.1', 'server')];
    page.daemon.on('GET /stats', () => stats);
    page.daemon.on('GET /devices', () => [...seen]);
    await show(page, <Overview />);
    await act(() => FakeEventSource.opened.at(-1)?.send('status', quiet));
    await settle(3000);
    expect(page.root.textContent).toContain('Waiting for the first query');
    // Its queries end the quiet time, but not the card.
    seen.push(client('10.0.0.2', 'desk'));
    await act(() => FakeEventSource.opened.at(-1)?.send('status', status));
    await settle(3000);
    expect(page.root.textContent).toContain('desk (10.0.0.2) asked its first queries');
    expect(page.root.textContent).not.toContain('Waiting for');
    await click(button(page.root, 'Done'));
    expect(page.root.textContent).not.toContain('asked its first');
  });

  test('the overview names what blocked and keeps the colors of the chart', async () => {
    store.draft = {
      ...config(),
      filter: { ...config().filter, list: [{ id: 'ads', name: 'All ads' }] },
    } as Config;
    const count = (name: string) => [{ name, count: 1 }];
    page.daemon.on('GET /devices', () => [client('10.0.0.2', 'desk')]);
    page.daemon.on('GET /stats', () => ({
      bucket_seconds: 60,
      buckets: [],
      top_blocked: count('ads.example'),
      top_domains: count('good.example'),
      top_clients: [...count('TV'), ...count('10.0.0.2')],
      top_lists: [...count('ads'), ...count('custom')],
    }));
    await show(page, <Overview />);
    await act(() => FakeEventSource.opened.at(-1)?.send('status', status));
    await settle();
    const rows = [...page.root.querySelectorAll('.ranking li')];
    expect(
      rows.map((row) => [row.firstElementChild?.textContent, row.querySelector('i')?.className]),
    ).toEqual([
      ['ads.example', 'blocked'],
      ['good.example', 'allowed'],
      ['TV', ''],
      ['10.0.0.2 desk', ''],
      ['All ads', 'blocked'],
      ['Your rules', 'blocked'],
    ]);
  });

  test('the overview takes its status from the stream alone', async () => {
    page.daemon.on('GET /stats', never);
    await show(page, <Overview />);
    expect(page.daemon.requests.filter((r) => r.includes('/status'))).toEqual([]);
    expect(FakeEventSource.opened.map((source) => source.url)).toEqual(['/api/v1/events?only=status']);
    await act(() => FakeEventSource.opened[0]?.send('status', status));
    await settle(1000);
    expect(page.daemon.requests.filter((r) => r.includes('/status'))).toEqual([]);
  });

  test('the overview asks for the status once when the stream brings none', async () => {
    page.daemon.on('GET /stats', never);
    page.daemon.on('GET /status', () => status);
    await show(page, <Overview />);
    await settle(1000);
    expect(page.root.textContent).toContain('Blocking is on');
    await settle(10_000);
    expect(page.daemon.requests.filter((r) => r.includes('/status'))).toHaveLength(1);
  });
});

describe('pairing', () => {
  const peer = (over = {}) => ({
    hello: {
      name: 'router',
      version: '1.2.3',
      panel: ['10.0.0.1:8053'],
      dns: ['10.0.0.1:53', '[fd00::1]:53'],
    },
    reachable: true,
    ...over,
  });

  test('a code is shown here or entered from the other instance', async () => {
    page.daemon.on('GET /pair', () => ({ role: 'alone' }));
    page.daemon.on('POST /pair/code', () => ({ code: 'the-code', seconds: 600 }));
    const sent: unknown[] = [];
    page.daemon.on('POST /pair', (body) => {
      sent.push(body);
      return { role: 'second', peer: peer() };
    });
    page.daemon.on('GET /config', () => ({ ...document_(config(), 'r2'), first: 'router' }));
    await show(page, <Pairing />);
    await click(button(page.root, 'Show a code'));
    await settle();
    expect(find(page.root, '[role=status]').textContent).toContain('the-code');
    await type(input(), ' other-code ');
    confirms(page, false);
    await click(button(page.root, 'Pair'));
    expect(sent).toEqual([]);
    confirms(page, true);
    await click(button(page.root, 'Pair'));
    await settle();
    expect(sent).toEqual([{ code: ' other-code ' }]);
    expect(store.first).toBe('router');
  });

  test('the other instance is shown with its state, and the pairing can end', async () => {
    let answer: object = { role: 'second', peer: peer() };
    page.daemon.on('GET /pair', () => answer);
    page.daemon.on('DELETE /pair', () => {
      answer = { role: 'alone' };
      return {};
    });
    page.daemon.on('GET /config', () => document_(config(), 'r2'));
    store.first = 'router';
    await show(page, <Pairing />);
    await settle();
    expect(find(page.root, '.badge').textContent).toContain('Connected');
    expect(find(page.root, 'a').getAttribute('href')).toBe('http://10.0.0.1:8053/');
    expect(page.root.textContent).toContain('10.0.0.1, fd00::1');
    confirms(page, true);
    await click(button(page.root, 'End the pairing'));
    await settle();
    expect(button(page.root, 'Show a code')).toBeDefined();
    expect(store.first).toBeNull();
  });

  test('a problem and an absence are told apart', async () => {
    for (const [over, badge, kind] of [
      [{ problem: 'a list is missing' }, 'Connected', 'warning'],
      [{ reachable: false, seen_seconds: 300 }, 'No answer', 'bad'],
    ] as const) {
      page.daemon.on('GET /pair', () => ({ role: 'first', peer: peer(over) }));
      await show(page, <Pairing key={badge} />);
      await settle();
      expect(find(page.root, `.badge.${kind}`).textContent).toContain(badge);
      expect(page.root.textContent?.includes('last answer')).toBe(kind === 'bad');
    }
  });

  test('the card says who has the shared address', async () => {
    const both = ['10.0.0.53', 'fd00::53'];
    for (const [holds, over, expected] of [
      [both, {}, 'This instance answers there now'],
      [[], { hello: { ...peer().hello, holds: both, can_hold: both } }, '“router” answers there now'],
      [[], { hello: { ...peer().hello, holds: both, can_hold: [] } }, 'No instance answers there now.'],
      [[], { hello: { ...peer().hello, holds: both }, reachable: false }, 'No instance answers there now'],
      [
        ['10.0.0.53'],
        { hello: { ...peer().hello, holds: ['fd00::53'], can_hold: both } },
        'This instance answers at 10.0.0.53. “router” answers at fd00::53.',
      ],
    ] as const) {
      page.daemon.on('GET /pair', () => ({ role: 'first', holds, peer: peer(over) }));
      await show(page, <Pairing key={expected} />);
      await settle();
      expect(page.root.textContent).toContain('Devices need both DNS servers');
      await act(() => store.set('pair.addresses', ['10.0.0.53', 'fd00::53']));
      expect(page.root.textContent).toContain(`10.0.0.53, fd00::53. ${expected}`);
      expect(page.root.textContent).not.toContain('both DNS servers');
      await act(() => store.set('pair.addresses', []));
    }
  });

  test('the second instance shows shared settings without letting anyone change them', async () => {
    emptySettings();
    page.daemon.empty('/lists', '/devices', '/pause', '/upstreams', '/pair');
    const isDisabled = (label: string) =>
      control(label).closest('fieldset.shared')?.hasAttribute('disabled') ?? false;
    for (const [first, expected] of [
      ['router', true],
      [null, false],
    ] as const) {
      store.first = first;
      await show(page, <Filters key={String(first)} />);
      expect(isDisabled('Rules')).toBe(expected);
      expect(page.root.textContent?.includes('Changed on “router”')).toBe(expected);
      expect(button(page.root, 'Update all now').closest('fieldset')).toBe(null);
      expect(button(page.root, 'Add policy').closest('fieldset')?.hasAttribute('disabled')).toBe(expected);
      await show(page, <Dns key={String(first)} />);
      expect(isDisabled('Names that never leave this network')).toBe(expected);
      // What belongs to this machine can be changed.
      expect(isDisabled('Port')).toBe(false);
    }
  });

  test('the second instance can use the CA of the first', async () => {
    page.daemon.on('GET /pair', () => ({
      role: 'second',
      peer: peer({ hello: { ...peer().hello, ca: 'AA' } }),
    }));
    let asked = 0;
    page.daemon.on('POST /pair/ca', () => {
      asked++;
      return {};
    });
    let reloads = 0;
    const reload = () => reloads++;
    await show(page, <SameCa first="router" own="AA" reload={reload} />);
    await settle();
    expect(page.root.textContent).toBe('');
    await show(page, <SameCa key="other" first="router" own="BB" reload={reload} />);
    await settle();
    confirms(page, true);
    await click(button(page.root, 'Use the same CA'));
    await settle();
    expect([asked, reloads]).toEqual([1, 1]);
  });

  test('addresses are shown as routers want them', () => {
    expect(['10.0.0.1:53', '[fd00::1]:53'].map(hostOf)).toEqual(['10.0.0.1', 'fd00::1']);
  });
});
