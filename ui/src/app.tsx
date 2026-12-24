import type { FunctionComponent } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import type { Capabilities, Info, Profile } from './api.gen.ts';
import { ApiFailure, connect, post, setUnauthorizedHandler, startSession } from './api.ts';
import { Devices } from './pages/devices.tsx';
import { Dns } from './pages/dns.tsx';
import { Filters } from './pages/filters.tsx';
import { Overview } from './pages/overview.tsx';
import { ProxyPage } from './pages/proxy.tsx';
import { Queries } from './pages/queries.tsx';
import { Settings } from './pages/settings.tsx';
import { store, useStore } from './store.ts';

export interface PageProps {
  capabilities: Capabilities;
}

const PAGES: [path: string, title: string, page: FunctionComponent<PageProps>][] = [
  ['overview', 'Overview', Overview],
  ['queries', 'Queries', Queries],
  ['filters', 'Filters', Filters],
  ['dns', 'DNS', Dns],
  ['devices', 'Devices', Devices],
  ['proxy', 'Proxy', ProxyPage],
  ['settings', 'Settings', Settings],
];

const currentPath = () => location.hash.slice(1).split(/[/?=]/)[0] || 'overview';

export function App() {
  const [info, setInfo] = useState<Info | null>(null);
  const [error, setError] = useState('');
  const [path, setPath] = useState(currentPath);

  const start = async () => {
    try {
      const next = await connect();
      if (next.authenticated) await store.load();
      document.title = next.name;
      setInfo(next);
      setError('');
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    }
  };
  useEffect(() => {
    const navigate = () => setPath(currentPath());
    addEventListener('hashchange', navigate);
    setUnauthorizedHandler(() => setInfo((old) => old && { ...old, authenticated: false }));
    void start();
    return () => removeEventListener('hashchange', navigate);
  }, []);
  // The daemon may be restarting; keep trying quietly.
  useEffect(() => {
    if (!error) return;
    const timer = setTimeout(start, 3000);
    return () => clearTimeout(timer);
  }, [error]);

  if (error)
    return (
      <main class="gate">
        <p role="alert">{error} Trying again…</p>
      </main>
    );
  if (!info) return <main class="gate" aria-busy="true" />;
  if (!info.authenticated) return <Gate info={info} onDone={start} />;

  const [, title, Page] = PAGES.find(([name]) => name === path) ?? ['', 'Overview', Overview];
  return (
    <div class="shell">
      <nav aria-label="Main">
        <a class="brand" href="#overview">
          <img src="/icon.svg" alt="" width="28" height="28" />
          {info.name}
        </a>
        <ul>
          {PAGES.filter(([name]) => name !== 'proxy' || info.capabilities.proxy).map(([name, label]) => (
            <li key={name}>
              <a href={`#${name}`} aria-current={name === path ? 'page' : undefined}>
                {label}
              </a>
            </li>
          ))}
        </ul>
        <button
          type="button"
          class="link logout"
          onClick={async () => {
            await post('/logout').catch(() => {});
            setInfo({ ...info, authenticated: false });
          }}
        >
          Log out
        </button>
        <p class="version">Tipiti {info.version}</p>
      </nav>
      <main>
        <h1>{title}</h1>
        <Page capabilities={info.capabilities} />
      </main>
      <SaveBar />
    </div>
  );
}

function SaveBar() {
  const store = useStore();
  const [warnings, setWarnings] = useState<string[]>([]);
  useEffect(() => {
    if (store.warnings.length > 0) setWarnings(store.warnings);
  }, [store.warnings]);
  if (!store.dirty && !store.error && warnings.length === 0) return null;
  const elsewhere = store.issues.filter((issue) => !document.querySelector('.invalid') && issue.path);
  return (
    <div class="savebar" role="status">
      <div>
        {store.error ? <span class="issue">{store.error}</span> : store.dirty && 'You have unsaved changes.'}
        {elsewhere.map((issue) => (
          <p key={issue.path} class="issue">
            {issue.path}: {issue.message}
          </p>
        ))}
        {!store.dirty &&
          warnings.map((warning) => (
            <p key={warning} class="help">
              Saved, but: {warning}
            </p>
          ))}
      </div>
      {store.dirty || store.error ? (
        <>
          <button type="button" onClick={() => (store.error ? store.load() : store.discard())}>
            Discard
          </button>
          <button type="button" class="primary" disabled={store.saving} onClick={() => store.save()}>
            Save
          </button>
        </>
      ) : (
        <button
          type="button"
          onClick={() => {
            store.warnings = [];
            setWarnings([]);
          }}
        >
          Dismiss
        </button>
      )}
    </div>
  );
}

/** Login, or the first setup with the one-time token. */
function Gate({ info, onDone }: { info: Info; onDone: () => Promise<void> }) {
  const setup = info.setup_required;
  const [token, setToken] = useState(() => /^#setup=([0-9a-f]+)$/.exec(location.hash)?.[1] ?? '');
  const [password, setPassword] = useState('');
  const [repeated, setRepeated] = useState('');
  const [profile, setProfile] = useState<Profile | ''>('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (event: Event) => {
    event.preventDefault();
    if (setup && password !== repeated) {
      setError('The passwords are different.');
      return;
    }
    setBusy(true);
    try {
      if (setup) await startSession('/setup', { token, password, ...(profile ? { profile } : {}) });
      else await startSession('/login', { password });
      if (location.hash.startsWith('#setup')) location.hash = '#overview';
      await onDone();
    } catch (failure) {
      setError(failure instanceof ApiFailure ? failure.message : String(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <main class="gate">
      <form onSubmit={submit}>
        <img src="/icon.svg" alt="" width="48" height="48" />
        <h1>{setup ? 'Welcome to Tipiti' : info.name}</h1>
        {setup && (
          <>
            <p class="help">
              The daemon printed a setup token when it started. On Linux, find it with{' '}
              <code>journalctl -u tipitid</code> or <code>docker logs</code>.
            </p>
            <label>
              Setup token
              <input
                value={token}
                required
                autocomplete="off"
                onInput={(e) => setToken(e.currentTarget.value)}
              />
            </label>
          </>
        )}
        <label>
          Password
          <input
            type="password"
            value={password}
            required
            minLength={8}
            autocomplete={setup ? 'new-password' : 'current-password'}
            onInput={(e) => setPassword(e.currentTarget.value)}
          />
        </label>
        {setup && (
          <>
            <label>
              Repeat the password
              <input
                type="password"
                value={repeated}
                required
                autocomplete="new-password"
                onInput={(e) => setRepeated(e.currentTarget.value)}
              />
            </label>
            <label>
              Memory use
              <select value={profile} onChange={(e) => setProfile(e.currentTarget.value as Profile | '')}>
                <option value="">Keep the current limits</option>
                <option value="minimal">Minimal: routers with little memory</option>
                <option value="standard">Standard: most homes</option>
                <option value="full">Full: larger cache and a query log on disk</option>
              </select>
            </label>
          </>
        )}
        {error && (
          <p class="issue" role="alert">
            {error}
          </p>
        )}
        <button type="submit" class="primary" disabled={busy}>
          {setup ? 'Set password' : 'Log in'}
        </button>
      </form>
    </main>
  );
}
