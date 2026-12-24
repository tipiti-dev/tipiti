import { useState } from 'preact/hooks';
import type {
  HealthState,
  PoolConfig,
  RecordConfig,
  RouteConfig,
  UpstreamConfig,
  UpstreamDetail,
  UpstreamStatus,
  UpstreamTestResult,
} from '../api.gen.ts';
import { post } from '../api.ts';
import { Bind } from '../bind.tsx';
import { Lines, Num, Select, Text, Toggle } from '../fields.tsx';
import { milliseconds, number } from '../format.ts';
import { usePolling, useStore } from '../store.ts';
import { Action, Badge, Card, Empty } from '../ui.tsx';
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

export function Dns() {
  const store = useStore();
  const pools = store.value<PoolConfig[]>('dns.pool');
  const { data } = usePolling<UpstreamStatus[]>('/upstreams', 3);
  const poolNames = pools.map((p): [string, string] => [p.name, p.name]);
  return (
    <>
      <Card
        title="Listening"
        help="Give one of these addresses to your devices, or to your router as its DNS server."
      >
        <Bind path="dns.bind" label="Answer DNS queries on" />
        <div class="grid">
          <Num path="dns.port" label="Port" min={1} max={65535} />
          <Num path="dns.rate_limit" label="Rate limit" unit="queries/s per client" help="0 turns it off." />
        </div>
        <Lines
          path="dns.allow"
          label="Clients that get answers"
          help="private, onlink, any, an address or a network such as 192.168.1.0/24. Never allow “any” on a server that the internet can reach."
        />
      </Card>

      <Card
        title="Upstream servers"
        help="The first pool answers everything that no route covers. When a pool fails, its fallback takes over."
        actions={
          <button
            type="button"
            onClick={() =>
              store.set('dns.pool', [
                ...pools,
                {
                  name: uniqueId(
                    'pool',
                    pools.map((p) => p.name),
                  ),
                  strategy: 'strict',
                  upstreams: ['udp://192.168.1.1'],
                  fallback: null,
                },
              ])
            }
          >
            Add pool
          </button>
        }
      >
        {pools.map((pool, index) => (
          <Pool
            key={index}
            index={index}
            pool={pool}
            others={poolNames.filter(([name]) => name !== pool.name)}
            status={data?.filter((s) => s.pool === pool.name) ?? []}
            remove={
              pools.length > 1
                ? () =>
                    store.set(
                      'dns.pool',
                      pools.filter((p) => p !== pool),
                    )
                : undefined
            }
          />
        ))}
        <div class="grid">
          <Num path="dns.timeout_ms" label="Give up after" unit="ms" min={250} max={60000} />
        </div>
        <Lines
          path="dns.bootstrap"
          label="Bootstrap servers"
          help="Plain DNS servers used only to find the addresses of the servers above."
        />
      </Card>

      <Routes pools={poolNames} />
      <Records />

      <Card title="Blocked answers">
        <div class="grid">
          <Select
            path="dns.block.mode"
            label="Answer blocked names with"
            options={[
              ['null', '0.0.0.0 and :: (recommended)'],
              ['nxdomain', 'No such name'],
              ['nodata', 'An empty answer'],
              ['refused', 'A refusal'],
              ['address', 'The addresses below'],
            ]}
          />
          <Num path="dns.block.ttl" label="Devices remember it for" unit="s" />
          {store.value<string>('dns.block.mode') === 'address' && (
            <Lines path="dns.block.addresses" label="Addresses" placeholder="192.168.1.2" />
          )}
        </div>
      </Card>

      <Card
        title="Cache"
        help={
          <>
            Its size is under <a href="#settings">Settings</a>.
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
            help="Only while the upstream servers are slow or down. 0 turns it off."
          />
          <Toggle path="dns.cache.prefetch" label="Refresh popular names before they expire" />
        </div>
      </Card>

      <Card title="Names">
        <Toggle
          path="dns.keep_browsers_local"
          label="Keep browsers on this server"
          help="Tells Firefox and iCloud Private Relay not to switch to their own DNS."
        />
        <Toggle
          path="dns.block_ipv6"
          label="Hide IPv6 addresses"
          help="For networks whose IPv6 connection does not work."
        />
        <Lines
          path="dns.local_names"
          label="Names that never leave this network"
          help="Answered with “no such name” unless a record or route covers them."
        />
      </Card>
    </>
  );
}

function Pool(props: {
  index: number;
  pool: PoolConfig;
  others: [string, string][];
  status: UpstreamStatus[];
  remove: (() => void) | undefined;
}) {
  const store = useStore();
  const path = `dns.pool.${props.index}`;
  const { upstreams, strategy } = props.pool;
  const setUpstreams = (next: UpstreamConfig[]) => store.set(`${path}.upstreams`, next);
  const issue = store.issues.find((i) => i.path.startsWith(`dns.pool[${props.index}].upstreams`))?.message;
  return (
    <div class={`pool${issue ? ' invalid' : ''}`} data-path="dns.pool.*.upstreams">
      <div class="grid">
        <Text path={`${path}.name`} label="Pool" />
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
          options={props.others.map(([name]) => [name, `Use pool ${name}`])}
        />
      </div>
      <ul class="items">
        {upstreams.map((upstream, index) => (
          <Upstream
            key={index}
            detail={toDetail(upstream)}
            weighted={strategy === 'weighted'}
            status={props.status.find((s) => s.url === toDetail(upstream).url)}
            change={(next) => setUpstreams(upstreams.map((u, n) => (n === index ? fromDetail(next) : u)))}
            remove={() => setUpstreams(upstreams.filter((_, n) => n !== index))}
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
            setUpstreams([...upstreams, url === 'other' ? 'https://' : url]);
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
          <button type="button" class="danger" onClick={props.remove}>
            Remove pool
          </button>
        )}
      </div>
    </div>
  );
}

function Upstream(props: {
  detail: UpstreamDetail;
  weighted: boolean;
  status: UpstreamStatus | undefined;
  change: (next: UpstreamDetail) => void;
  remove: () => void;
}) {
  const { detail, status } = props;
  const [result, setResult] = useState('');
  // Nothing is known about a server that was never asked.
  const unused = status?.state === 'healthy' && status.queries === 0 && status.latency_us === 0;
  const [label, kind] = unused ? (['Not used yet', 'plain'] as const) : STATES[status?.state ?? 'healthy'];
  const test = async () => {
    const answer = await post<UpstreamTestResult>('/upstreams/test', {
      url: detail.url,
      addresses: detail.addresses ?? [],
    });
    setResult(answer.ok ? `Answered in ${milliseconds(answer.latency_us)}` : `Failed: ${answer.error}`);
  };
  return (
    <li>
      <div class="row">
        <input
          class="grow"
          aria-label="Server address"
          spellcheck={false}
          value={detail.url}
          placeholder="https://, quic://, tls://, tcp:// or udp://"
          onInput={(e) => props.change({ ...detail, url: e.currentTarget.value })}
        />
        <Action run={test}>Test</Action>
        <button type="button" class="danger" onClick={props.remove} aria-label={`Remove ${detail.url}`}>
          Remove
        </button>
      </div>
      <div class="row wrap">
        {status && (
          <span class="help">
            <Badge kind={kind}>{label}</Badge>
            {status.queries > 0 &&
              ` ${number(status.queries)} queries, ${milliseconds(status.latency_us)} on average, ${number(status.failures)} failed`}
          </span>
        )}
        {result && (
          <span class="help" role="status">
            {result}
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
          <label class="field">
            Weight
            <input
              type="number"
              min={1}
              max={65535}
              value={detail.weight}
              onInput={(e) =>
                props.change({ ...detail, weight: Math.max(1, e.currentTarget.valueAsNumber || 1) })
              }
            />
            {!props.weighted && <span class="help">Used only by the strategy “Random, by weight”.</span>}
          </label>
        </div>
      </details>
    </li>
  );
}

function Routes({ pools }: { pools: [string, string][] }) {
  const store = useStore();
  const routes = store.value<RouteConfig[]>('dns.route');
  return (
    <Card
      title="Routes"
      help="Send some domains to another pool, for example names of your router or company."
      actions={
        <button
          type="button"
          onClick={() =>
            store.set('dns.route', [
              ...routes,
              { domains: ['lan'], pool: pools[0]?.[0] ?? 'main', fallback: 'none' },
            ])
          }
        >
          Add route
        </button>
      }
    >
      {routes.length === 0 && <Empty>All domains use the first pool.</Empty>}
      {routes.map((route, index) => (
        <div class="pool" key={index}>
          <Lines path={`dns.route.${index}.domains`} label="Domains, with their subdomains" />
          <div class="grid">
            <Select path={`dns.route.${index}.pool`} label="Pool" options={pools} />
            <Select
              path={`dns.route.${index}.fallback`}
              label="When the pool fails"
              empty="Follow the pool’s fallback"
              options={[
                ['none', 'Fail; never ask anyone else'],
                ...pools.map(([n]): [string, string] => [n, `Use pool ${n}`]),
              ]}
            />
          </div>
          <button
            type="button"
            class="danger"
            onClick={() =>
              store.set(
                'dns.route',
                routes.filter((r) => r !== route),
              )
            }
          >
            Remove route
          </button>
        </div>
      ))}
    </Card>
  );
}

function Records() {
  const store = useStore();
  const records = store.value<RecordConfig[]>('dns.record');
  return (
    <Card
      title="Local records"
      help="Names of your own machines. *.apps.lan covers all subdomains. The value is an address or another name."
      actions={
        <button
          type="button"
          onClick={() => store.set('dns.record', [...records, { name: '', value: '', ttl: 300 }])}
        >
          Add record
        </button>
      }
    >
      {records.length === 0 && <Empty>No records.</Empty>}
      <ul class="items">
        {records.map((_, index) => (
          <li key={index} class="grid record">
            <Text path={`dns.record.${index}.name`} label="Name" placeholder="nas.lan" />
            <Text path={`dns.record.${index}.value`} label="Address or name" placeholder="192.168.1.10" />
            <Num path={`dns.record.${index}.ttl`} label="Remember for" unit="s" />
            <button
              type="button"
              class="danger"
              onClick={() =>
                store.set(
                  'dns.record',
                  records.filter((_, n) => n !== index),
                )
              }
            >
              Remove
            </button>
          </li>
        ))}
      </ul>
    </Card>
  );
}
