import { useId, useState } from 'preact/hooks';
import type {
  Config,
  HealthState,
  PolicyConfig,
  PoolConfig,
  RecordConfig,
  RouteConfig,
  UpstreamConfig,
  UpstreamDetail,
  UpstreamStatus,
  UpstreamTestResult,
} from '../api.gen.ts';
import { post } from '../api.ts';
import { AccessHelp, Bind } from '../bind.tsx';
import { Lines, Num, NumberInput, noteBelow, Select, Text, Toggle } from '../fields.tsx';
import { milliseconds, number, queries } from '../format.ts';
import { useAdding } from '../lead.ts';
import { BLOCK_MODES } from '../options.ts';
import { store, usePolling, useStore, useStoreCopy } from '../store.ts';
import { Tailscale } from '../tailscale.tsx';
import { Action, Badge, Card, Empty, Sections } from '../ui.tsx';
import { uniqueId } from './filters.tsx';

const STATES: Record<HealthState, [label: string, kind: 'good' | 'warning' | 'bad']> = {
  healthy: ['Healthy', 'good'],
  degraded: ['Slow or failing', 'warning'],
  open: ['Down', 'bad'],
  'half-open': ['Checking', 'warning'],
};
const PROVIDERS: [name: string, url: string][] = [
  ['Quad9 (HTTPS)', 'https://dns.quad9.net/dns-query'],
  ['Cloudflare (HTTPS)', 'https://cloudflare-dns.com/dns-query'],
  ['Google (HTTPS)', 'https://dns.google/dns-query'],
  ['AdGuard (QUIC)', 'quic://unfiltered.adguard-dns.com'],
  ['Mullvad (HTTPS)', 'https://dns.mullvad.net/dns-query'],
  ['Unbound on this machine', 'udp://127.0.0.1:5335'],
];

export const toDetail = (upstream: UpstreamConfig): UpstreamDetail =>
  typeof upstream === 'string' ? { url: upstream, addresses: [], weight: 1 } : upstream;

/** A plain URL when nothing else is set, so the file stays easy to read. */
export function fromDetail(detail: UpstreamDetail): UpstreamConfig {
  const { url, addresses = [], weight } = detail;
  if (addresses.length === 0 && weight === 1) return url;
  return addresses.length === 0 ? { url, weight } : { url, addresses, weight };
}

/** As a fallback it means none, so it is never the name of a pool. */
const NO_FALLBACK = 'none';

/** Whether a pool other than the one at `index` has this name. */
const sharedPool = (name: string, index: number) =>
  store.value<PoolConfig[]>('dns.pool').some((p, n) => n !== index && p.name === name);

/** Points the routes, fallbacks and policies that name the pool `before` at its new name. */
function renamePool(index: number, before: string, after: string) {
  if ([before, after].includes(NO_FALLBACK) || sharedPool(before, index) || sharedPool(after, index)) return;
  const renamed = <T extends string | null | undefined>(name: T) => (name === before ? after : name);
  store.set(
    'dns.pool',
    store.value<PoolConfig[]>('dns.pool').map((p) => ({ ...p, fallback: renamed(p.fallback) })),
  );
  store.set(
    'dns.route',
    store
      .value<RouteConfig[]>('dns.route')
      .map((r) => ({ ...r, pool: renamed(r.pool), fallback: renamed(r.fallback) })),
  );
  store.set(
    'policy',
    store.value<PolicyConfig[]>('policy').map((p) => ({ ...p, pool: renamed(p.pool) })),
  );
}

/** What would be left without a pool if the one at `index` were removed. */
function poolUsers({ dns, policy }: Config, index: number): string[] {
  const name = dns.pool[index]?.name;
  if (name === undefined || dns.pool.some((p, n) => n !== index && p.name === name)) return [];
  const routes = dns.route.filter((r) => r.pool === name || r.fallback === name);
  const pools = dns.pool.filter((p, n) => n !== index && p.fallback === name);
  return [
    ...routes.map((r) => `the route for ${r.domains.join(', ')}`),
    ...pools.map((p) => `the fallback of pool ${p.name}`),
    ...policy.filter((p) => p.pool === name).map((p) => `policy ${p.name}`),
  ];
}

const SECTIONS: [id: string, label: string][] = [
  ['dns/listening', 'Listening'],
  ['dns/encrypted', 'Encryption'],
  ['dns/upstreams', 'Upstreams'],
  ['dns/routes', 'Routes'],
  ['dns/records', 'Records'],
  ['dns/blocked', 'Blocked answers'],
  ['dns/cache', 'Cache'],
  ['dns/names', 'Names'],
];

export function Dns() {
  return (
    <>
      <Sections items={SECTIONS} />
      <Card
        title="Listening"
        id="dns/listening"
        help="Give one of these addresses to your devices, or to your router as its DNS server."
      >
        <Bind path="dns.bind" label="Answer DNS queries on" />
        <Tailscale />
        <div class="grid">
          <Num path="dns.port" label="Port" min={1} max={65535} />
          <Num path="dns.rate_limit" label="Rate limit" unit="queries/s per client" help="0 turns it off." />
        </div>
        <div class="halves">
          <Lines
            path="dns.allow"
            label="Clients that get answers"
            help={
              <>
                <AccessHelp /> Never allow <code>any</code> on a server that the internet can reach.
              </>
            }
          />
          <Lines
            path="dns.rate_limit_exempt"
            label="Clients without a rate limit"
            placeholder="192.168.1.2"
            help="Addresses or networks, for example of a router or server that forwards the queries of many devices."
          />
        </div>
      </Card>

      <Encrypted />

      <Upstreams />
      <Routes />
      <Records />
      <BlockedAnswers />

      <Card
        title="Cache"
        id="dns/cache"
        shared="content"
        help={
          <>
            Its size is under <a href="#settings/limits">Settings</a>.
          </>
        }
        actions={<Action run={() => post('/cache/flush')}>Empty the cache</Action>}
      >
        <div class="grid">
          <Num path="dns.cache.min_ttl" label="Keep answers at least" unit="s" />
          <Num path="dns.cache.max_ttl" label="Keep answers at most" unit="s" />
          <Num path="dns.cache.negative_ttl" label="Remember missing names for" unit="s" />
          <Num
            path="dns.cache.stale"
            label="Use expired answers for"
            unit="s"
            help="While the upstream servers are slow or down. 0 turns this off, and the early answers below too."
          />
          <Num
            path="dns.cache.stale_first_for"
            label="Recently expired means up to"
            unit="s"
            help="For “Send recently expired addresses at once”."
          />
        </div>
        <Toggle
          path="dns.cache.stale_first"
          label="Send recently expired addresses at once"
          help="The first device to ask does not wait for the refresh. It may get the old address of a site that moved."
        />
        <Toggle path="dns.cache.prefetch" label="Refresh popular names before they expire" />
      </Card>

      <Card title="Names" id="dns/names" shared="all">
        <Toggle
          path="dns.keep_browsers_local"
          label="Keep Firefox on this server"
          help="Tells it not to switch to its own DNS."
        />
        <Toggle
          path="dns.block_private_relay"
          label="Turn off iCloud Private Relay"
          help="Apple devices that use it are not filtered in Safari. They say that it is not available in this network."
        />
        <Toggle
          path="dns.block_ipv6"
          label="Hide IPv6 addresses"
          help="For networks whose IPv6 connection does not work."
        />
        <div class="halves">
          <Lines
            path="dns.local_names"
            label="Names that never leave this network"
            help="Answered with “no such name” unless a record or route covers them."
          />
        </div>
      </Card>
    </>
  );
}

/** Choices of a pool, which change only with its names. */
function usePoolNames(): [string, string][] {
  const names = useStoreCopy((s) => s.value<PoolConfig[]>('dns.pool').map((p) => p.name));
  return names.map((name) => [name, name]);
}

function Upstreams() {
  const pools = useStore((s) => s.value<PoolConfig[]>('dns.pool'));
  const { data } = usePolling<UpstreamStatus[]>('/upstreams', 3);
  const [list, adding] = useAdding<HTMLDivElement>(pools.length);
  return (
    <Card
      title="Upstream servers"
      id="dns/upstreams"
      shared="all"
      help="The first pool answers everything that no route or policy sends elsewhere. When a pool fails, its fallback takes over."
      actions={
        <button
          type="button"
          onClick={() =>
            adding(() =>
              store.append('dns.pool', {
                name: uniqueId(
                  'pool',
                  pools.map((p) => p.name),
                ),
                strategy: 'strict',
                upstreams: ['udp://192.168.1.1'],
                fallback: null,
              }),
            )
          }
        >
          Add pool
        </button>
      }
    >
      <div ref={list}>
        {pools.map((pool, index) => (
          <Pool
            key={index}
            index={index}
            pool={pool}
            others={pools.map((p) => p.name).filter((name) => name !== pool.name)}
            status={data?.filter((s) => s.pool === pool.name) ?? []}
            remove={
              pools.length > 1
                ? () => {
                    // If the first one is in this network, its names would go to the next one.
                    const question = `Names without a route go to the first pool. That would be “${pools[1]?.name}” instead of “${pool.name}”. Remove it?`;
                    if (index === 0 && !window.confirm(question)) return;
                    store.removeAt('dns.pool', index);
                  }
                : undefined
            }
          />
        ))}
      </div>
      <div class="grid">
        <Num path="dns.timeout_ms" label="Give up after" unit="ms" min={250} max={60000} />
      </div>
      <div class="halves">
        <Lines
          path="dns.bootstrap"
          label="Bootstrap servers"
          help="Plain DNS servers used only to find the addresses of the servers above."
        />
      </div>
    </Card>
  );
}

function BlockedAnswers() {
  const byAddress = useStore(
    (s) =>
      s.value<string>('dns.block.mode') === 'address' ||
      s.value<PolicyConfig[]>('policy').some((p) => p.block_mode === 'address'),
  );
  return (
    <Card title="Blocked answers" id="dns/blocked" shared="all">
      <div class="grid">
        <Select path="dns.block.mode" label="Answer blocked names with" options={BLOCK_MODES} />
        <Num path="dns.block.ttl" label="Devices remember it for" unit="s" />
        {byAddress && <Lines path="dns.block.addresses" label="Addresses" placeholder="192.168.1.2" />}
      </div>
    </Card>
  );
}

function Pool(props: {
  index: number;
  pool: PoolConfig;
  others: string[];
  status: UpstreamStatus[];
  remove: (() => void) | undefined;
}) {
  const path = `dns.pool.${props.index}`;
  const { upstreams, strategy } = props.pool;
  const issue = useStore((s) => s.issueWithin(`${path}.upstreams`));
  const users = useStore((s) => (s.draft ? poolUsers(s.draft, props.index).join('; ') : ''));
  // The pool whose removal was refused. Another one may take its place here.
  const [refused, setRefused] = useState('');
  const [list, adding] = useAdding<HTMLUListElement>(upstreams.length);
  return (
    <div class={`pool${issue ? ' invalid' : ''}`}>
      <div class="grid">
        <Text
          path={`${path}.name`}
          label="Pool"
          onCommit={(before, after) => renamePool(props.index, before, after)}
        />
        <Select
          path={`${path}.strategy`}
          label="Strategy"
          options={[
            ['hedged', 'Fastest, with a backup when it is slow'],
            ['strict', 'In this order'],
            ['weighted', 'Random, by weight'],
            ['parallel', 'All at once, first answer wins'],
            ['sticky', 'Each device keeps its server'],
          ]}
        />
        <Select
          path={`${path}.fallback`}
          label="When the pool fails"
          empty="Answer with an error"
          options={props.others.map((name) => [name, `Use pool ${name}`])}
        />
      </div>
      <ul class="items" ref={list} data-path={`${path}.upstreams`}>
        {upstreams.map((upstream, index) => (
          <Upstream
            key={index}
            path={`${path}.upstreams.${index}`}
            detail={toDetail(upstream)}
            weighted={strategy === 'weighted'}
            status={props.status.find((s) => s.url === toDetail(upstream).url)}
            // The whole list, so that the errors of all its entries go.
            change={(next) =>
              store.set(
                `${path}.upstreams`,
                upstreams.map((u, n) => (n === index ? fromDetail(next) : u)),
              )
            }
            remove={() => store.removeAt(`${path}.upstreams`, index)}
          />
        ))}
      </ul>
      {issue && <p class="issue">{issue}</p>}
      <div class="actions">
        <select
          aria-label="Add a server"
          value=""
          onChange={(e) => {
            const url = e.currentTarget.value;
            e.currentTarget.value = '';
            const add = () => store.append(`${path}.upstreams`, url === 'other' ? 'https://' : url);
            // Only the address of another one is still to be typed.
            if (url === 'other') adding(add);
            else add();
          }}
        >
          <option value="" disabled>
            Add server…
          </option>
          {PROVIDERS.map(([name, url]) => (
            <option key={url} value={url}>
              {name}
            </option>
          ))}
          <option value="other">Another address</option>
        </select>
        {props.remove && (
          <button
            type="button"
            class="danger"
            // Another pool in its place could send private names to a public server.
            onClick={() => (users ? setRefused(props.pool.name) : props.remove?.())}
          >
            Remove pool
          </button>
        )}
      </div>
      {users && refused === props.pool.name && (
        <p class="issue" role="alert">
          Not removed. Still used by: {users}.
        </p>
      )}
    </div>
  );
}

function Upstream(props: {
  path: string;
  detail: UpstreamDetail;
  weighted: boolean;
  status: UpstreamStatus | undefined;
  change: (next: UpstreamDetail) => void;
  remove: () => void;
}) {
  const { detail, status } = props;
  const weightId = useId();
  // What the daemon was asked about. An answer belongs to that server only.
  const server = JSON.stringify([detail.url, detail.addresses ?? []]);
  const [result, setResult] = useState({ server: '', text: '', isGood: true });
  // Nothing is known about a server that was never asked.
  const unused = status?.state === 'healthy' && status.queries === 0 && status.latency_us === 0;
  const [label, kind] = unused ? (['Not used yet', 'plain'] as const) : STATES[status?.state ?? 'healthy'];
  const test = async () => {
    const answer = await post<UpstreamTestResult>('/upstreams/test', {
      url: detail.url,
      addresses: detail.addresses ?? [],
    });
    const text = answer.ok ? `Answered in ${milliseconds(answer.latency_us)}` : `Failed: ${answer.error}`;
    setResult({ server, text, isGood: answer.ok });
  };
  return (
    <li data-path={props.path}>
      <div class="row address">
        <input
          class="grow"
          aria-label="Server address"
          spellcheck={false}
          value={detail.url}
          placeholder="https://, quic://, tls://, tcp:// or udp://"
          onInput={(e) => props.change({ ...detail, url: e.currentTarget.value })}
        />
        <Action key={server} run={test}>
          Test
        </Action>
        <button type="button" class="danger" onClick={props.remove} aria-label={`Remove ${detail.url}`}>
          Remove
        </button>
      </div>
      <div class="row wrap">
        {status && (
          <span class="help">
            <Badge kind={kind}>{label}</Badge>
            {status.queries > 0 &&
              ` ${queries(status.queries)}, ${milliseconds(status.latency_us)} on average, ${number(status.failures)} failed`}
          </span>
        )}
        {result.server === server && (
          <span class={result.isGood ? 'help' : 'issue'} role="status">
            {result.text}
          </span>
        )}
        {status?.last_error && status.state !== 'healthy' && <span class="issue">{status.last_error}</span>}
      </div>
      <details>
        <summary>More</summary>
        <div class="grid">
          <label class="field">
            Fixed addresses
            <input
              value={(detail.addresses ?? []).join(', ')}
              placeholder="Skips the bootstrap lookup"
              onChange={(e) =>
                props.change({ ...detail, addresses: e.currentTarget.value.split(/[\s,]+/).filter(Boolean) })
              }
            />
          </label>
          <div class="field">
            <label for={weightId}>Weight</label>
            <NumberInput
              id={weightId}
              value={detail.weight ?? 1}
              min={1}
              max={65535}
              least={1}
              describedBy={props.weighted ? undefined : `${weightId}-help`}
              onValue={(weight) => props.change({ ...detail, weight })}
            />
            {noteBelow(
              'help',
              `${weightId}-help`,
              !props.weighted && 'Used only by the strategy “Random, by weight”.',
            )}
          </div>
        </div>
      </details>
    </li>
  );
}

function Routes() {
  const pools = usePoolNames();
  const count = useStore((s) => s.value<RouteConfig[]>('dns.route').length);
  const [list, adding] = useAdding<HTMLDivElement>(count);
  return (
    <Card
      title="Routes"
      id="dns/routes"
      shared="all"
      help="Send some domains to another pool, for example names of your router or company."
      actions={
        <button
          type="button"
          onClick={() =>
            adding(() =>
              store.append('dns.route', {
                domains: ['lan'],
                pool: pools[0]?.[0] ?? 'main',
                fallback: NO_FALLBACK,
              }),
            )
          }
        >
          Add route
        </button>
      }
    >
      {count === 0 && <Empty>All domains use the first pool, or that of the device’s policy.</Empty>}
      <div ref={list}>
        {Array.from({ length: count }, (_, index) => (
          <div class="pool" key={index}>
            <div class="halves">
              <Lines path={`dns.route.${index}.domains`} label="Domains, with their subdomains" />
            </div>
            <div class="grid">
              <Select path={`dns.route.${index}.pool`} label="Pool" options={pools} />
              <Select
                path={`dns.route.${index}.fallback`}
                label="When the pool fails"
                empty="Follow the pool’s fallback"
                options={[
                  [NO_FALLBACK, 'Fail; never ask anyone else'],
                  ...pools.map(([n]): [string, string] => [n, `Use pool ${n}`]),
                ]}
              />
            </div>
            <button type="button" class="danger" onClick={() => store.removeAt('dns.route', index)}>
              Remove route
            </button>
          </div>
        ))}
      </div>
    </Card>
  );
}

function Records() {
  const count = useStore((s) => s.value<RecordConfig[]>('dns.record').length);
  const [list, adding] = useAdding<HTMLUListElement>(count);
  return (
    <Card
      title="Local records"
      id="dns/records"
      shared="all"
      help="Names of your own machines. *.apps.lan covers all subdomains. The value is an address or another name."
      actions={
        <button
          type="button"
          onClick={() => adding(() => store.append('dns.record', { name: '', value: '', ttl: 300 }))}
        >
          Add record
        </button>
      }
    >
      {count === 0 && <Empty>No records.</Empty>}
      <ul class="items" ref={list}>
        {Array.from({ length: count }, (_, index) => (
          <li key={index} class="record">
            <Text path={`dns.record.${index}.name`} label="Name" placeholder="nas.lan" />
            <Text path={`dns.record.${index}.value`} label="Address or name" placeholder="192.168.1.10" />
            <Num path={`dns.record.${index}.ttl`} label="Remember for" unit="s" />
            <button type="button" class="danger" onClick={() => store.removeAt('dns.record', index)}>
              Remove
            </button>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function Encrypted() {
  const isOn = useStore(
    (s) => s.value<boolean>('dns.encrypted.tls') || s.value<boolean>('dns.encrypted.https'),
  );
  const hasFiles = useStore(
    (s) => !!(s.value<string>('dns.encrypted.cert') || s.value<string>('panel.cert')),
  );
  const selfSigned = isOn && !hasFiles;
  return (
    <Card
      title="Encrypted queries"
      id="dns/encrypted"
      help="DNS over TLS and DNS over HTTPS, on the addresses above. Others on the network cannot read these queries."
    >
      <Toggle path="dns.encrypted.tls" label="DNS over TLS" help="For Android’s Private DNS." />
      <Toggle path="dns.encrypted.https" label="DNS over HTTPS" help="For browsers, at /dns-query." />
      <div class="grid">
        <Num path="dns.encrypted.tls_port" label="TLS port" min={1} max={65535} />
        <Num path="dns.encrypted.https_port" label="HTTPS port" min={1} max={65535} />
      </div>
      <div class="halves">
        <Text path="dns.encrypted.cert" label="Certificate file" placeholder="That of the panel" />
        <Text path="dns.encrypted.key" label="Key file" placeholder="That of the panel" />
      </div>
      {selfSigned && (
        <p class="help">
          The certificate is self-signed. Android’s Private DNS and browsers accept only one of a public
          authority, for a name that leads to this server.
        </p>
      )}
    </Card>
  );
}
