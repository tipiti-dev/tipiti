import { useEffect, useMemo, useState } from 'preact/hooks';
import type { Count, Stats, Status } from '../api.gen.ts';
import { get, listen, post, whileVisible } from '../api.ts';
import { QueryChart } from '../chart.tsx';
import { bytes, compact, duration, milliseconds, number, percent } from '../format.ts';
import { usePolling } from '../store.ts';
import { Action, Badge, Card, Empty, Meter } from '../ui.tsx';

const RANGES: [minutes: number, label: string][] = [
  [60, '1 hour'],
  [360, '6 hours'],
  [1440, '24 hours'],
];

export function useStatus() {
  const [status, setStatus] = useState<Status | null>(null);
  const reload = () => get<Status>('/status').then(setStatus);
  useEffect(() => {
    reload().catch(() => {});
    return whileVisible(() => listen('status', setStatus));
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
  const rankings = useMemo(
    () =>
      stats && (
        <div class="columns">
          <Top title="Blocked domains" counts={stats.top_blocked} link="domain" />
          <Top title="Allowed domains" counts={stats.top_domains} link="domain" />
          <Top title="Clients" counts={stats.top_clients} link="client" />
          <Top title="Lists that blocked" counts={stats.top_lists} />
        </div>
      ),
    [stats],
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
            {paused
              ? `Resumes in ${duration(status.paused_seconds)}.`
              : status.blocking
                ? `${number(status.blocked_domains)} rules in effect. Running for ${duration(status.uptime_seconds)}.`
                : 'Turn filtering on under Filters.'}
          </p>
        </div>
        <div class="actions">
          {status.blocking && (
            <>
              <span class="muted">Pause for</span>
              <Action run={pause(300)}>5 min</Action>
              <Action run={pause(1800)}>30 min</Action>
              <Action run={pause(7200)}>2 h</Action>
            </>
          )}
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

      <dl class="tiles">
        <Tile label="Queries" value={compact(counters.queries)} detail="since the start" />
        <Tile
          label="Blocked"
          value={percent(counters.blocked, counters.queries)}
          detail={`${compact(counters.blocked)} queries`}
        />
        <Tile
          label="From cache"
          value={percent(counters.cached, counters.queries)}
          detail={`${compact(counters.cached)} queries`}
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
        {chart}
      </Card>

      {rankings}

      <div class="columns">
        <Card
          title="Limits"
          help={`Tipiti uses ${bytes(memory.resident)} of memory. ${bytes(memory.available)} are free on this machine.`}
        >
          {memory.limits.map((limit) => (
            <Meter
              key={limit.path}
              label={LIMIT_NAMES[limit.path] ?? limit.path}
              used={limit.used}
              limit={limit.limit}
              show={COUNTED.has(limit.path) ? number : bytes}
            />
          ))}
          <p>
            <a href="#settings">Change limits</a>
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

function Top(props: { title: string; counts: Count[]; link?: 'domain' | 'client' }) {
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
                </a>
              ) : (
                <span title={item.name}>{item.name}</span>
              )}
              <span class="num">{number(item.count)}</span>
              <i style={{ width: `${(item.count * 100) / most}%` }} />
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}
