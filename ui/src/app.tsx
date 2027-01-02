import type { FunctionComponent } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import type { Capabilities, Info, Profile } from './api.gen.ts';
import {
  ApiFailure,
  connect,
  messageOf,
  post,
  reachability,
  setUnauthorizedHandler,
  startSession,
} from './api.ts';
import { Icon, type IconName } from './icons.tsx';
import { isSaveShortcut, leadTo, showField, showSetting, showWanted } from './lead.ts';
import { Devices } from './pages/devices.tsx';
import { Dns } from './pages/dns.tsx';
import { Filters } from './pages/filters.tsx';
import { Overview } from './pages/overview.tsx';
import { ProxyPage } from './pages/proxy.tsx';
import { Queries } from './pages/queries.tsx';
import { Settings } from './pages/settings.tsx';
import { store, useStore } from './store.ts';
import { readSettings, type SettingsFile } from './transfer.ts';
import { Action, ChooseFile } from './ui.tsx';

export interface PageProps {
  capabilities: Capabilities;
}

const PAGES: [path: IconName, title: string, page: FunctionComponent<PageProps>][] = [
  ['overview', 'Overview', Overview],
  ['queries', 'Queries', Queries],
  ['filters', 'Filters', Filters],
  ['devices', 'Devices', Devices],
  ['dns', 'DNS', Dns],
  ['proxy', 'Proxy', ProxyPage],
  ['settings', 'Settings', Settings],
];

const currentPath = () => location.hash.slice(1).split(/[/?=]/)[0] || 'overview';

export function App() {
  const [info, setInfo] = useState<Info | null>(null);
  // An object for each failure, so that the same one again starts a new timer.
  const [error, setError] = useState<{ message: string } | null>(null);
  const [path, setPath] = useState(currentPath);
  const [down, setDown] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const shown = useRef(path);

  const start = async () => {
    try {
      // A session can end while something is being edited. That stays.
      const next = await connect(async () => {
        if (!store.dirty) await store.load();
      });
      setInfo(next);
      setError(null);
    } catch (failure) {
      setError({ message: messageOf(failure) });
    }
  };
  useEffect(() => {
    const navigate = () => setPath(currentPath());
    addEventListener('hashchange', navigate);
    setUnauthorizedHandler(() => setInfo((old) => old && { ...old, authenticated: false }));
    const stopWatching = reachability.watch(setDown);
    const warn = (event: Event) => {
      if (store.dirty || store.fileEdited) event.preventDefault();
    };
    addEventListener('beforeunload', warn);
    void start();
    return () => {
      removeEventListener('hashchange', navigate);
      removeEventListener('beforeunload', warn);
      stopWatching();
    };
  }, []);
  // The daemon may be restarting; keep trying quietly.
  useEffect(() => {
    if (!error) return;
    const timer = setTimeout(start, 3000);
    return () => clearTimeout(timer);
  }, [error]);
  const [, title, Page] = PAGES.find(([name]) => name === path) ?? ['', 'Overview', Overview];
  useEffect(() => {
    if (info) document.title = info.authenticated ? `${title} · ${info.name}` : info.name;
  }, [info, title]);
  // The next key press or screen reader goes on from the new page. The browser
  // leads to a section itself, but not to one of a page that was not there yet.
  const isReady = info?.authenticated ?? false;
  useEffect(() => {
    if (!isReady) return;
    if (shown.current !== path) heading.current?.focus();
    shown.current = path;
    if (showWanted()) return;
    const section = document.getElementById(location.hash.slice(1));
    if (section !== heading.current) section?.scrollIntoView();
  }, [path, isReady]);

  if (error)
    return (
      <main class="gate">
        <p role="alert">{error.message} Trying again…</p>
      </main>
    );
  if (!info) return <main class="gate" aria-busy="true" />;
  if (!info.authenticated) return <Gate info={info} onDone={start} />;

  return (
    <div class="shell">
      <nav class="menu" aria-label="Main">
        <a class="brand" href="#overview">
          <img src="/icon.svg" alt="" width="28" height="28" />
          {info.name}
        </a>
        <ul>
          {PAGES.filter(([name]) => name !== 'proxy' || info.capabilities.proxy).map(([name, label]) => (
            <li key={name}>
              <a href={`#${name}`} aria-current={name === path ? 'page' : undefined}>
                <Icon name={name} />
                {label}
              </a>
            </li>
          ))}
        </ul>
        <div class="logout">
          <Action
            kind="link"
            run={async () => {
              try {
                await post('/logout');
              } catch (failure) {
                // Without a session there is nothing left to end.
                if (!(failure instanceof ApiFailure && failure.status === 401)) throw failure;
              }
              setInfo({ ...info, authenticated: false });
            }}
          >
            Log out
          </Action>
        </div>
        <p class="version">Ampulex {info.version}</p>
      </nav>
      <main>
        <div role="status">{down && <p class="card issue">The server cannot be reached.</p>}</div>
        {/* With the id, the link to the page that is open leads back to its top. */}
        <h1 ref={heading} id={path} tabIndex={-1}>
          {title}
        </h1>
        <Page capabilities={info.capabilities} />
      </main>
      <SaveBar />
    </div>
  );
}

export function SaveBar() {
  const dirty = useStore((s) => s.dirty);
  const error = useStore((s) => s.error);
  const saving = useStore((s) => s.saving);
  const conflict = useStore((s) => s.conflict);
  const issues = useStore((s) => s.issues);
  const moved = useStore((s) => s.moved);
  const warnings = useStore((s) => s.warnings);
  const [isDone, setDone] = useState(false);
  const isPending = dirty || !!error || warnings.length > 0 || moved !== null;
  const visible = isPending || isDone;
  // The daemon words a single error with its setting. The link below says the same.
  const isSaidBelow = issues.length === 1 && error === `${issues[0]?.path}: ${issues[0]?.message}`;
  const save = async () => {
    // Its value is not in the draft, so saving would send another one.
    const invalid = document.querySelector<HTMLElement>('main [aria-invalid="true"]');
    if (invalid) return void showField(invalid);
    if (await store.save()) return setDone(true);
    // On another page, the link in the bar leads there.
    const first = store.issues.find((issue) => issue.path);
    if (first) showSetting(first.path);
  };
  useEffect(() => {
    if (!isDone) return;
    // The next change is not saved, also once it is discarded.
    if (dirty) return setDone(false);
    const timer = setTimeout(() => setDone(false), 3000);
    return () => clearTimeout(timer);
  }, [isDone, dirty]);
  useEffect(() => {
    const press = (event: KeyboardEvent) => {
      if (!isSaveShortcut(event)) return;
      // A page of the panel is nothing to keep as a file.
      event.preventDefault();
      // As a press on "Save" does: some fields finish an edit when they are left.
      const field = document.activeElement as HTMLElement | null;
      field?.blur();
      field?.focus({ preventScroll: true });
      if (store.dirty && !store.saving) void save();
    };
    addEventListener('keydown', press);
    return () => removeEventListener('keydown', press);
  }, []);
  const reload = () => {
    if (window.confirm('Load the configuration file again? Unsaved changes are lost.')) void store.reload();
  };
  // The region is there before its text, or screen readers miss the first one.
  return (
    <div class={visible ? `savebar${isPending ? '' : ' done'}` : undefined} role="status">
      {visible && (
        <>
          {/* biome-ignore lint/a11y/noNoninteractiveTabindex: it scrolls, also with the keyboard. */}
          <div class="said" tabIndex={0}>
            {error
              ? !isSaidBelow && <span class="issue">{error}</span>
              : dirty
                ? 'You have unsaved changes.'
                : isDone && !isPending && 'Saved.'}
            {issues
              .filter((issue) => issue.path)
              .map((issue) => (
                <p key={issue.path} class="issue">
                  <button type="button" class="link" onClick={() => leadTo(issue.path)}>
                    {issue.path}
                  </button>
                  : {issue.message}
                </p>
              ))}
            {!dirty &&
              warnings.map((warning) => (
                <p key={warning} class="help">
                  {warning}
                </p>
              ))}
            {moved && (
              <p>
                The panel is now at <a href={moved}>{moved}</a>
              </p>
            )}
          </div>
          {conflict ? (
            <button type="button" class="primary" onClick={reload}>
              Reload the configuration
            </button>
          ) : dirty || error ? (
            <>
              <button type="button" onClick={() => (error ? store.load() : store.discard())}>
                Discard
              </button>
              <button type="button" class="primary" disabled={saving} onClick={save}>
                Save
              </button>
            </>
          ) : (
            isPending && (
              <button type="button" onClick={() => store.dismiss()}>
                Dismiss
              </button>
            )
          )}
        </>
      )}
    </div>
  );
}

/** Login, or the first setup with the one-time token. */
function Gate({ info, onDone }: { info: Info; onDone: () => Promise<void> }) {
  const setup = info.setup_required;
  const [token, setToken] = useState(() => /^#setup=([0-9a-f]+)$/.exec(location.hash)?.[1] ?? '');
  // The link that the daemon prints has it, so there is nothing to ask unless it is refused.
  const [asksToken, setAsksToken] = useState(!token);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => form.current?.querySelector('input')?.focus(), []);
  const [password, setPassword] = useState('');
  const [repeated, setRepeated] = useState('');
  const [profile, setProfile] = useState<Profile | ''>('');
  const [settings, setSettings] = useState<SettingsFile | null>(null);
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
      if (setup) {
        // A file has limits of its own.
        const limits = profile && !settings ? { profile } : {};
        const warning = await startSession('/setup', { token, password, ...limits });
        // The save bar shows it.
        if (warning) store.warnings = [`The password is set, but ${warning}`];
      } else await startSession('/login', { password });
      if (settings) location.hash = '#settings/file';
      else if (location.hash.startsWith('#setup')) location.hash = '#overview';
      await onDone();
      // Opens it there. This form is gone by now, so the save bar has the error.
      if (settings)
        await store.reviewFile(settings).catch((failure) => {
          store.warn(`${settings.name} was not opened: ${messageOf(failure)}`);
        });
      // The cards above it have grown since the page was opened.
      if (settings) document.getElementById('settings/file')?.scrollIntoView();
    } catch (failure) {
      setError(messageOf(failure));
      setAsksToken(true);
    } finally {
      setBusy(false);
    }
  };
  return (
    <main class="gate">
      <form ref={form} onSubmit={submit}>
        <img src="/icon.svg" alt="" width="48" height="48" />
        <h1>{setup ? 'Welcome to Ampulex' : info.name}</h1>
        {setup && <p class="help">Choose a password for this control panel.</p>}
        {setup && asksToken && (
          <>
            <p class="help">
              Ampulex printed a setup token when it started. Find it with <code>journalctl -u ampulexd</code>,{' '}
              <code>docker logs</code> or, on OpenWrt, <code>logread</code>. On Windows, it is in{' '}
              <code>data\messages.log</code>.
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
            // At a login, only the daemon knows what it accepted.
            minLength={setup ? 8 : undefined}
            placeholder={setup ? 'At least 8 characters' : undefined}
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
            {!settings && (
              <label>
                Memory use
                <select value={profile} onChange={(e) => setProfile(e.currentTarget.value as Profile | '')}>
                  <option value="">Keep the current limits</option>
                  <option value="minimal">Minimal: routers with little memory</option>
                  <option value="standard">Standard: most homes</option>
                  <option value="full">Full: larger cache and a query log on disk</option>
                </select>
              </label>
            )}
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
        {setup && settings && (
          <p class="help" role="status">
            Next, the panel shows what {settings.name} changes.{' '}
            <button type="button" class="link" onClick={() => setSettings(null)}>
              Do not use it
            </button>
          </p>
        )}
        {setup && !settings && (
          <ChooseFile
            accept=".toml"
            kind="link"
            run={async (chosen) => setSettings(await readSettings(chosen))}
          >
            Restore from a file
          </ChooseFile>
        )}
      </form>
    </main>
  );
}
