import { useEffect, useMemo, useState } from 'preact/hooks';
import type { Count, ListenerStatus, Stats, Status } from '../api.gen.ts';
import { get, listen, post, whileVisible } from '../api.ts';
import { QueryChart } from '../chart.tsx';
import { bytes, compact, duration, isLoopback, milliseconds, number, percent, queries } from '../format.ts';
import { sourceTitle } from '../sources.tsx';
import { useClientNames, usePolling } from '../store.ts';
import { Action, Badge, Card, Empty, Meter, PauseButtons } from '../ui.tsx';

const RANGES: [minutes: number, label: string][] = [
  [60, '1 hour'],
  [360, '6 hours'],
  [1440, '24 hours'],
];

function useStatus() {
  const [status, setStatus] = useState<Status | null>(null);
  const reload = () => get<Status>('/status').then(setStatus);
  // The stream sends a status as soon as it opens. A proxy that holds streams
  // back would leave the page blank, so then it is asked for once.
  useEffect(() => {
    let isHeard = false;
    const end = whileVisible(() =>
      listen('status', (next) => {
        isHeard = true;
        setStatus(next);
      }),
    );
    const timer = setTimeout(() => {
      if (!isHeard) reload().catch(() => {});
    }, 1000);
    return () => {
      clearTimeout(timer);
      end();
    };
  }, []);
  return { status, reload };
}

export function Overview() {
  const { status, reload } = useStatus();
  const [minutes, setMinutes] = useState(60);
  // The daemon reads its whole log for this. A column of the chart covers one
  // minute, or 6 and 24 for the longer ranges.
  const { data: stats } = usePolling<Stats>(`/stats?minutes=${minutes}`, minutes > 60 ? 60 : 30);
  // The status changes every two seconds. The same elements as before let
  // Preact skip the chart and its table until new statistics arrive.
  const chart = useMemo(
    () => stats && <QueryChart buckets={stats.buckets} bucketSeconds={stats.bucket_seconds} />,
    [stats],
  );
  const names = useClientNames();
  const rankings = useMemo(
    () =>
      stats && (
        <div class="columns">
          <Top title="Blocked domains" counts={stats.top_blocked} link="domain" color="blocked" />
          <Top title="Allowed domains" counts={stats.top_domains} link="domain" color="allowed" />
          <Top title="Clients" counts={stats.top_clients} link="client" alsoKnown={names} />
          <Top title="What blocked" counts={stats.top_lists} nameOf={sourceTitle} color="blocked" />
        </div>
      ),
    [stats, names],
  );
  if (!status) return null;
  const { counters, memory } = status;
  const pause = (seconds: number) => async () => {
    await post('/pause', { seconds });
    await reload();
  };
  const paused = status.paused_seconds > 0;
  return (
    <>
      <section class={`card hero ${status.blocking ? 'on' : 'off'}`}>
        <div>
          <strong>
            {status.blocking ? 'Blocking is on' : paused ? 'Blocking is paused' : 'Blocking is off'}
          </strong>
          <p class="help">
            {paused ? (
              `Resumes in ${duration(status.paused_seconds)}.`
            ) : status.blocking ? (
              `${number(status.blocked_domains)} rules in effect. Running for ${duration(status.uptime_seconds)}.`
            ) : (
              <>
                You can turn it on under <a href="#filters">Filters</a>.
              </>
            )}
          </p>
        </div>
        <div class="actions">
          {status.blocking && <PauseButtons pause={pause} />}
          {paused && (
            <Action kind="primary" run={pause(0)}>
              Resume
            </Action>
          )}
        </div>
      </section>

      {status.warnings.length > 0 && (
        <section class="card notice">
          <ul>
            {status.warnings.map((warning) => (
              <li key={warning}>
                <Badge kind="warning">Warning</Badge> {warning}
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* The counters start anew with the daemon, the restored chart does not. */}
      {counters.queries === 0 && stats?.buckets.every((bucket) => bucket.queries === 0) && (
        <FirstSteps listeners={status.listeners} />
      )}

      <dl class="tiles">
        <Tile label="Queries" value={compact(counters.queries)} detail="since the start" />
        <Tile
          label="Blocked"
          value={percent(counters.blocked, counters.queries)}
          detail={queries(counters.blocked)}
        />
        <Tile
          label="From cache"
          value={percent(counters.cached, counters.queries)}
          detail={queries(counters.cached)}
        />
        <Tile
          label="Upstream time"
          value={milliseconds(counters.upstream_us)}
          detail={`${number(counters.failed)} failed`}
        />
      </dl>

      <Card
        title="Queries"
        actions={
          <fieldset class="segmented" aria-label="Time range">
            {RANGES.map(([value, label]) => (
              <button
                key={value}
                type="button"
                aria-pressed={minutes === value}
                onClick={() => setMinutes(value)}
              >
                {label}
              </button>
            ))}
          </fieldset>
        }
      >
        {/* The space is there before the chart, so that nothing below moves. */}
        <div class="chart-space">{chart}</div>
      </Card>

      {rankings}

      <div class="columns">
        <Card
          title="Limits"
          help={`Ampulex uses ${bytes(memory.resident)} of memory. ${bytes(memory.available)} are free.`}
        >
          {memory.limits.map((limit) => (
            <Meter
              key={limit.path}
              label={LIMIT_NAMES[limit.path] ?? limit.path}
              used={limit.used}
              limit={limit.limit}
              show={COUNTED.has(limit.path) ? number : bytes}
              mayRunOut={COUNTED.has(limit.path) || limit.path === 'limits.lists'}
            />
          ))}
          <p>
            <a href="#settings/limits">Change limits</a>
          </p>
        </Card>
        <Card title="Listening on">
          <ul class="plain">
            {status.listeners.map((listener) => (
              <li key={listener.service + listener.address}>
                <Badge kind={listener.error ? 'bad' : 'good'}>{listener.service}</Badge>{' '}
                <code>{listener.address}</code>
                {listener.error && <p class="issue">{listener.error}</p>}
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  );
}

const LIMIT_NAMES: Record<string, string> = {
  'limits.dns_cache': 'DNS cache',
  'limits.lists': 'Compiled lists',
  'limits.log_memory': 'Query log in memory',
  'limits.log_disk': 'Query log on disk',
  'limits.tcp_connections': 'TCP connections',
  'limits.inflight': 'Queries waiting for an answer',
  'proxy.max_connections': 'Proxy connections',
};
const COUNTED = new Set(['limits.tcp_connections', 'limits.inflight', 'proxy.max_connections']);

/**
 * The addresses of this server that devices can use for DNS, and the port.
 * A container only knows its wildcard address, so the address that reaches the
 * panel counts first. Otherwise the daemon names the best one first, and the
 * others are often bridges for containers.
 */
export function dnsServer(listeners: ListenerStatus[], hostname: string) {
  const dns = listeners.filter((l) => l.service === 'DNS (UDP)' && !l.error);
  const split = dns.map(({ address }) => {
    const colon = address.lastIndexOf(':');
    return { host: address.slice(0, colon).replace(/^\[|\]$/g, ''), port: Number(address.slice(colon + 1)) };
  });
  const own = hostname.replace(/^\[|\]$/g, '');
  const isAddress = own.includes(':') || /^\d+(\.\d+){3}$/.test(own);
  const isWildcard = (host: string) => host === '0.0.0.0' || host === '::';
  const reaches = split.some(({ host }) => host === own || isWildcard(host));
  const addresses =
    isAddress && !isLoopback(own) && reaches
      ? [own]
      : split
          .map(({ host }) => host)
          .filter((h) => !isWildcard(h) && !isLoopback(h) && !/^fe80:/i.test(h))
          .slice(0, 1);
  return { addresses, port: split[0]?.port ?? 53 };
}

/** What to do while no device asks yet. */
function FirstSteps({ listeners }: { listeners: ListenerStatus[] }) {
  const { addresses, port } = dnsServer(listeners, location.hostname);
  return (
    <Card title="No queries yet">
      <p>
        Devices are filtered once they use this server for DNS. Set it as the DNS server in the DHCP settings
        of your router, or on a single device. Its address is{' '}
        {addresses.length === 0 ? 'the IP address of this machine' : <code>{addresses.join(' or ')}</code>}
        {port === 53 ? '.' : `, port ${port}. Most devices can only use port 53.`}
      </p>
    </Card>
  );
}

function Tile(props: { label: string; value: string; detail: string }) {
  return (
    <div>
      <dt>{props.label}</dt>
      <dd>
        <strong>{props.value}</strong>
        <span class="muted">{props.detail}</span>
      </dd>
    </div>
  );
}

function Top(props: {
  title: string;
  counts: Count[];
  link?: 'domain' | 'client';
  nameOf?: (id: string) => string;
  /** Names to show beside those of the entries. */
  alsoKnown?: Map<string, string>;
  /** As in the chart. Without one, the counts have both kinds. */
  color?: 'allowed' | 'blocked';
}) {
  const most = props.counts[0]?.count ?? 1;
  return (
    <Card title={props.title}>
      {props.counts.length === 0 ? (
        <Empty>Nothing in this period.</Empty>
      ) : (
        <ol class="ranking">
          {props.counts.map((item) => (
            <li key={item.name}>
              {props.link ? (
                <a href={`#queries/${props.link}=${encodeURIComponent(item.name)}`} title={item.name}>
                  {item.name}
                  {props.alsoKnown?.has(item.name) && (
                    <span class="muted"> {props.alsoKnown.get(item.name)}</span>
                  )}
                </a>
              ) : (
                <span title={item.name}>{props.nameOf?.(item.name) ?? item.name}</span>
              )}
              <span class="num">{number(item.count)}</span>
              <i class={props.color} style={{ width: `${(item.count * 100) / most}%` }} />
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}
