import { useEffect, useState } from 'preact/hooks';
import type { ApiToken, Applied, CreatedToken, RawConfig } from '../api.gen.ts';
import { call, get, post, startSession } from '../api.ts';
import { Bind } from '../bind.tsx';
import { Lines, Num, Select, Size, Text, Toggle } from '../fields.tsx';
import { bytes, parseBytes } from '../format.ts';
import { usePolling, useStore } from '../store.ts';
import { Action, Card, Empty } from '../ui.tsx';
import { useStatus } from './overview.tsx';

export function Settings() {
  const { status } = useStatus();
  const store = useStore();
  const used = (path: string) => status?.memory.limits.find((l) => l.path === path)?.used;
  const total = ['limits.dns_cache', 'limits.lists', 'limits.log_memory']
    .map((path) => parseBytes(store.value<string>(path)) ?? 0)
    .reduce((sum, size) => sum + size, 0);
  const free = (status?.memory.available ?? 0) + (status?.memory.resident ?? 0);
  return (
    <>
      <Card
        title="Control panel"
        help="Changing the address takes effect at once. If the new one cannot be used, the old one stays."
      >
        <Toggle
          path="panel.enabled"
          label="Serve the panel and API"
          help="When off, only the configuration file can turn it on again."
        />
        <Bind path="panel.bind" label="Open the panel on" />
        <div class="grid">
          <Num path="panel.port" label="Port" min={1} max={65535} />
          <Select
            path="panel.tls"
            label="Encryption"
            options={[
              ['auto', 'HTTPS, and plain HTTP on this machine'],
              ['required', 'HTTPS only'],
              ['off', 'None: behind a reverse proxy with HTTPS'],
            ]}
          />
          <Text path="panel.cert" label="Certificate file" placeholder="Self-signed" />
          <Text path="panel.key" label="Key file" placeholder="Self-signed" />
          <Num path="panel.session_hours" label="Stay logged in for" unit="hours" min={1} />
          <Text path="server.name" label="Name of this server" />
        </div>
        <Lines
          path="panel.allow"
          label="Clients that may open the panel"
          help="private, onlink, any, an address or a network."
        />
        <Lines
          path="panel.hosts"
          label="Host names of the panel"
          placeholder="dns.home.example"
          help="IP addresses and localhost always work. Other names must be listed, which stops attacks through DNS."
        />
      </Card>

      <Card
        title="Limits"
        id="limits"
        help={`The memory limits add up to ${bytes(total)}. ${status ? `${bytes(status.memory.available)} are free on this machine.` : ''}`}
      >
        {free > 0 && total > free && (
          <p class="issue">These limits allow more memory than this machine has free.</p>
        )}
        <div class="grid">
          <Size path="limits.dns_cache" label="DNS cache" used={used('limits.dns_cache')} minimum="256KiB" />
          <Size
            path="limits.lists"
            label="Compiled lists"
            used={used('limits.lists')}
            minimum="1MiB"
            help="About 7 MB for each million domains."
          />
          <Size path="limits.list_download" label="Largest list download" minimum="256KiB" />
          <Size
            path="limits.log_memory"
            label="Query log in memory"
            used={used('limits.log_memory')}
            minimum="64KiB"
          />
          <Size
            path="limits.log_disk"
            label="Query log on disk"
            used={used('limits.log_disk')}
            minimum="1MiB, or 0 to never write to disk"
          />
          <Num path="limits.tcp_connections" label="TCP connections" min={16} />
          <Num path="limits.inflight" label="Queries waiting for an answer" min={64} />
          <Num
            path="server.workers"
            label="Worker threads"
            max={255}
            help="0 means one, enough for a home network. Needs a restart."
          />
        </div>
      </Card>

      <Card title="Privacy">
        <Select
          path="log.queries"
          label="Queries in the log"
          options={[
            ['all', 'All'],
            ['blocked', 'Only blocked ones'],
            ['off', 'None'],
          ]}
          help="Counters and charts work in every case."
        />
        <Toggle
          path="log.anonymize"
          label="Hide clients"
          help="Stores the network instead of the address, and no device name."
        />
        <Toggle
          path="log.full_urls"
          label="Log full URLs of inspected requests"
          help="URLs can contain private information. Normally only the domain is kept."
        />
      </Card>

      <Password />
      <Tokens />
      <Raw />
    </>
  );
}

function Password() {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [done, setDone] = useState(false);
  return (
    <Card title="Password" help="Changing it ends all other sessions.">
      <div class="filters">
        <input
          type="password"
          placeholder="Current password"
          aria-label="Current password"
          autocomplete="current-password"
          value={current}
          onInput={(e) => setCurrent(e.currentTarget.value)}
        />
        <input
          type="password"
          placeholder="New password"
          aria-label="New password"
          autocomplete="new-password"
          value={next}
          onInput={(e) => setNext(e.currentTarget.value)}
        />
        <Action
          disabled={!current || next.length < 8}
          run={async () => {
            await startSession('/password', { current, new: next });
            setCurrent('');
            setNext('');
            setDone(true);
          }}
        >
          Change password
        </Action>
      </div>
      {done && <p role="status">Password changed.</p>}
    </Card>
  );
}

function Tokens() {
  const { data, reload } = usePolling<ApiToken[]>('/tokens', 60);
  const [name, setName] = useState('');
  const [created, setCreated] = useState('');
  return (
    <Card title="API tokens" help="For scripts. A token can do everything the panel can.">
      {data?.length === 0 && <Empty>No tokens.</Empty>}
      <ul class="plain">
        {data?.map((token) => (
          <li key={token.id} class="row">
            <span class="grow">
              {token.name}{' '}
              <span class="muted">since {new Date(token.created * 1000).toLocaleDateString()}</span>
            </span>
            <Action
              kind="danger"
              confirm={`Revoke the token “${token.name}”?`}
              run={() => call('DELETE', `/tokens/${token.id}`).then(reload)}
            >
              Revoke
            </Action>
          </li>
        ))}
      </ul>
      {created && (
        <p role="status">
          Copy it now; it is not shown again: <code class="wrap">{created}</code>
        </p>
      )}
      <div class="filters">
        <input
          placeholder="Name"
          aria-label="Name of the token"
          value={name}
          onInput={(e) => setName(e.currentTarget.value)}
        />
        <Action
          disabled={!name.trim()}
          run={async () => {
            setCreated((await post<CreatedToken>('/tokens', { name: name.trim() })).token);
            setName('');
            reload();
          }}
        >
          Create token
        </Action>
      </div>
    </Card>
  );
}

/** The configuration file itself, comments included. */
function Raw() {
  const store = useStore();
  const [raw, setRaw] = useState<RawConfig | null>(null);
  const [text, setText] = useState('');
  const load = async () => {
    const next = await get<RawConfig>('/config/raw');
    setRaw(next);
    setText(next.toml);
  };
  useEffect(() => {
    if (raw && text === raw.toml) load().catch(() => {});
  }, [store.saved]);
  return (
    <Card title="Configuration file" help="Everything above in one file. Invalid content is never applied.">
      {raw === null ? (
        <Action run={load}>Edit as text</Action>
      ) : (
        <>
          <textarea
            class="code"
            aria-label="Configuration file"
            rows={24}
            spellcheck={false}
            value={text}
            onInput={(e) => setText(e.currentTarget.value)}
          />
          <div class="actions">
            <Action
              kind="primary"
              disabled={text === raw.toml}
              run={async () => {
                await call<Applied>('PUT', '/config/raw', { revision: raw.revision, toml: text });
                await store.load();
                await load();
              }}
            >
              Save file
            </Action>
            <button type="button" onClick={() => setRaw(null)}>
              Close
            </button>
            <Action
              run={async () => {
                await post('/config/reload');
                await store.load();
                await load();
              }}
            >
              Reload from disk
            </Action>
          </div>
        </>
      )}
    </Card>
  );
}
