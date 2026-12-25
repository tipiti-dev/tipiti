import { useEffect, useRef, useState } from 'preact/hooks';
import type { CheckResult, Outcome, QueryEntry, QueryPage } from '../api.gen.ts';
import { call, get, listen, post, whileVisible } from '../api.ts';
import { clock, milliseconds } from '../format.ts';
import { store } from '../store.ts';
import { Action, Badge, Card, Empty } from '../ui.tsx';

export const OUTCOMES: Record<Outcome, [label: string, kind: 'good' | 'warning' | 'bad' | 'plain']> = {
  forwarded: ['Allowed', 'plain'],
  cached: ['Cached', 'plain'],
  stale: ['Stale', 'warning'],
  local: ['Local', 'plain'],
  blocked: ['Blocked', 'bad'],
  failed: ['Failed', 'warning'],
  refused: ['Refused', 'warning'],
  passed: ['Passed', 'plain'],
  inspected: ['Inspected', 'plain'],
};
const MAX_ROWS = 500;

/** Reads `#queries/client=tv` from links on other pages. */
function fromHash() {
  const [, key, value] = /^#queries\/(\w+)=(.*)$/.exec(location.hash) ?? [];
  const text = decodeURIComponent(value ?? '');
  return { search: key === 'domain' ? text : '', client: key === 'client' ? text : '' };
}

/** Whether a live entry passes the filters that the server applied to the page. */
export function passes(entry: QueryEntry, search: string, client: string, outcome: string): boolean {
  return (
    (!search || entry.domain.includes(search.toLowerCase())) &&
    (!client || entry.client === client || entry.device === client) &&
    (!outcome || entry.outcome === outcome)
  );
}

/** A page from the server below the live entries that arrived after it was asked for. */
export function withArrivals(page: QueryEntry[], shown: QueryEntry[], newestBefore: number): QueryEntry[] {
  const newest = Math.max(newestBefore, page[0]?.id ?? 0);
  return [...shown.filter((entry) => entry.id > newest), ...page];
}

/** Adds a custom rule, replacing the opposite one for the same domain. */
export function withRule(rules: string[], domain: string, allow: boolean): string[] {
  const [block, exception] = [`||${domain}^`, `@@||${domain}^`];
  const [wanted, opposite] = allow ? [exception, block] : [block, exception];
  return [...rules.filter((rule) => rule !== opposite && rule !== wanted), wanted];
}

const setRule = (domain: string, allow: boolean) =>
  store.apply((config) => ({
    ...config,
    filter: { ...config.filter, rules: withRule(config.filter.rules, domain, allow) },
  }));

/** Leaves a site alone: no URL rules, hidden elements or scriptlets. */
const stopInspecting = (host: string) =>
  store.apply((config) => ({
    ...config,
    proxy: { ...config.proxy, exclude: [...new Set([...config.proxy.exclude, host])] },
  }));

export function Queries() {
  const [{ search, client }, setText] = useState(fromHash);
  const [outcome, setOutcome] = useState('');
  const [live, setLive] = useState(true);
  const [entries, setEntries] = useState<QueryEntry[]>([]);
  const [next, setNext] = useState<number | null>(null);
  const [open, setOpen] = useState<number | null>(null);

  const query = (before?: number | null) => {
    const parameters = new URLSearchParams({ limit: '100', search, client, outcome });
    if (before) parameters.set('before', String(before));
    return get<QueryPage>(`/queries?${parameters}`);
  };
  const newest = useRef(0);
  newest.current = entries[0]?.id ?? 0;
  const reloads = useRef(0);
  const reload = async () => {
    const [turn, newestBefore] = [++reloads.current, newest.current];
    const page = await query();
    // A slow answer for earlier filters must not replace a later one.
    if (turn !== reloads.current) return;
    setEntries((shown) => withArrivals(page.entries, shown, newestBefore));
    setNext(page.next ?? null);
  };

  useEffect(() => {
    const navigate = () => location.hash.startsWith('#queries') && setText(fromHash());
    addEventListener('hashchange', navigate);
    return () => removeEventListener('hashchange', navigate);
  }, []);
  useEffect(() => {
    // Waits for a pause in typing.
    const timer = setTimeout(() => reload().catch(() => {}), 200);
    return () => clearTimeout(timer);
  }, [search, client, outcome]);
  useEffect(() => {
    if (!live) return;
    let missed = false;
    return whileVisible(() => {
      // Queries that arrived while the page was hidden are only in the log.
      if (missed) reload().catch(() => {});
      missed = true;
      // Collects bursts, so a busy network does not redraw the table for each query.
      let waiting: QueryEntry[] = [];
      let timer: ReturnType<typeof setTimeout> | undefined;
      const show = () => {
        const fresh = waiting.reverse();
        waiting = [];
        setEntries((old) => {
          const newest = old[0]?.id ?? 0;
          return [...fresh.filter((e) => e.id > newest), ...old].slice(0, MAX_ROWS);
        });
      };
      const stop = listen('query', (entry) => {
        if (passes(entry, search, client, outcome) && waiting.push(entry) === 1)
          timer = setTimeout(show, 500);
      });
      return () => {
        stop();
        clearTimeout(timer);
      };
    });
  }, [live, search, client, outcome]);

  return (
    <>
      <Check />
      <Card
        title="Log"
        actions={
          <>
            <button type="button" aria-pressed={live} class="chip" onClick={() => setLive(!live)}>
              Live
            </button>
            <Action
              kind="danger"
              confirm="Delete the whole query log?"
              run={async () => {
                await call('DELETE', '/queries');
                await reload();
              }}
            >
              Clear
            </Action>
          </>
        }
      >
        <div class="filters">
          <input
            type="search"
            placeholder="Domain"
            aria-label="Domain"
            value={search}
            onInput={(e) => setText({ client, search: e.currentTarget.value })}
          />
          <input
            type="search"
            placeholder="Client address or device"
            aria-label="Client address or device"
            value={client}
            onInput={(e) => setText({ search, client: e.currentTarget.value })}
          />
          <select aria-label="Result" value={outcome} onChange={(e) => setOutcome(e.currentTarget.value)}>
            <option value="">All results</option>
            {Object.entries(OUTCOMES).map(([value, [label]]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </div>
        {entries.length === 0 ? (
          <Empty>No queries match. If the log stays empty, check that devices use this server for DNS.</Empty>
        ) : (
          <div class="scroll">
            <table class="log">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Client</th>
                  <th>Domain</th>
                  <th>Type</th>
                  <th>Result</th>
                  <th class="num">Took</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <Row
                    key={entry.id}
                    entry={entry}
                    open={open === entry.id}
                    toggle={() => setOpen(open === entry.id ? null : entry.id)}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
        {next !== null && (
          <Action
            run={async () => {
              const page = await query(entries.at(-1)?.id);
              setLive(false);
              setEntries([...entries, ...page.entries]);
              setNext(page.next ?? null);
            }}
          >
            Show older
          </Action>
        )}
      </Card>
    </>
  );
}

function Row({ entry, open, toggle }: { entry: QueryEntry; open: boolean; toggle: () => void }) {
  const [label, kind] = OUTCOMES[entry.outcome];
  const blocked = entry.outcome === 'blocked';
  return (
    <>
      <tr class={blocked ? 'blocked' : ''}>
        <td class="nowrap">{clock(entry.time)}</td>
        <td class="nowrap" title={entry.client}>
          {entry.device ?? entry.client}
        </td>
        <td class="domain">
          <button type="button" class="link" aria-expanded={open} onClick={toggle}>
            {entry.domain || '(root)'}
          </button>
        </td>
        <td>{entry.kind}</td>
        <td>
          <Badge kind={kind}>{label}</Badge>
        </td>
        <td class="num nowrap">{milliseconds(entry.duration_us)}</td>
      </tr>
      {open && (
        <tr class="details">
          <td colSpan={6}>
            <dl>
              {entry.reason && (
                <>
                  <dt>Rule</dt>
                  <dd>
                    <code>{entry.reason.rule}</code> from {entry.reason.lists.join(', ')}
                  </dd>
                </>
              )}
              {entry.upstream && (
                <>
                  <dt>Answered by</dt>
                  <dd>{entry.upstream}</dd>
                </>
              )}
              {entry.url && (
                <>
                  <dt>URL</dt>
                  <dd>{entry.url}</dd>
                </>
              )}
              {entry.code && (
                <>
                  <dt>Response</dt>
                  <dd>{entry.code}</dd>
                </>
              )}
              <dt>Client</dt>
              <dd>{entry.client}</dd>
            </dl>
            <Action run={() => setRule(entry.domain, blocked)}>
              {blocked ? 'Always allow' : 'Always block'} {entry.domain}
            </Action>{' '}
            {(entry.outcome === 'inspected' || entry.url) && (
              <Action run={() => stopInspecting(entry.domain)}>Never inspect {entry.domain}</Action>
            )}
          </td>
        </tr>
      )}
    </>
  );
}

/** Explains what would happen to a domain, without sending a query. */
function Check() {
  const [domain, setDomain] = useState('');
  const [client, setClient] = useState('');
  const [result, setResult] = useState<CheckResult | null>(null);
  const [error, setError] = useState('');
  const submit = async (event: Event) => {
    event.preventDefault();
    try {
      setResult(await post<CheckResult>('/check', { domain, client: client || null }));
      setError('');
    } catch (failure) {
      setResult(null);
      setError(failure instanceof Error ? failure.message : String(failure));
    }
  };
  return (
    <Card title="Check a domain">
      <form class="filters" onSubmit={submit}>
        <input
          placeholder="example.com"
          aria-label="Domain to check"
          required
          value={domain}
          onInput={(e) => setDomain(e.currentTarget.value)}
        />
        <input
          placeholder="As client (optional IP address)"
          aria-label="Client address"
          value={client}
          onInput={(e) => setClient(e.currentTarget.value)}
        />
        <button type="submit">Check</button>
      </form>
      {error && <p class="issue">{error}</p>}
      {result && (
        <p role="status">
          <Badge kind={result.blocked ? 'bad' : 'good'}>{result.blocked ? 'Blocked' : 'Allowed'}</Badge>{' '}
          {result.reason ? (
            <>
              by <code>{result.reason.rule}</code> from {result.reason.lists.join(', ')}
            </>
          ) : (
            'because no rule matches'
          )}{' '}
          <span class="muted">(policy {result.policy})</span>
        </p>
      )}
    </Card>
  );
}
