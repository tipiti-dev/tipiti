// The configuration being edited. Every page changes one shared draft, and the
// save bar sends all changes together.
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import type {
  Applied,
  CheckedConfig,
  Config,
  ConfigDocument,
  ConfigIssue,
  NamedFile,
  RawConfig,
  SeenDevice,
} from './api.gen.ts';
import { ApiFailure, call, get, post, whileVisible } from './api.ts';
import { changesBetween, type SettingsFile } from './transfer.ts';

/** Whether the path of an issue is that of a setting, or of a line or an entry inside it. */
const isWithin = (issue: string, path: string) => `${issue}.`.startsWith(`${path}.`);

export function getPath(value: unknown, path: string): unknown {
  let current = value;
  for (const key of path.split('.')) {
    if (current === null || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

/** A copy of `value` with one setting replaced. Unchanged parts are shared. */
export function setPath<T>(value: T, path: string, next: unknown): T {
  const [key = '', ...rest] = path.split('.');
  const copy = (Array.isArray(value) ? [...value] : { ...value }) as Record<string, unknown>;
  copy[key] = rest.length > 0 ? setPath(copy[key], rest.join('.'), next) : next;
  return copy as T;
}

export const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** How the save bar words what a save could not do. */
const saidAfterSave = (warnings: string[]) => warnings.map((warning) => `Saved, but: ${warning}`);

/** The new address of the panel, when its port or encryption changed. */
export function panelAddress(before?: Config['panel'], after?: Config['panel']): string | null {
  if (!before || !after?.enabled || (before.port === after.port && before.tls === after.tls)) return null;
  return `${after.tls === 'off' ? 'http' : 'https'}://${location.hostname}:${after.port}/`;
}

/** What an uploaded file would do. Nothing is changed before it is saved. */
export interface Review {
  name: string;
  /** What it says, as long as nobody edits it. */
  text: string;
  changes: string[];
  missing: NamedFile[];
  /** Why it cannot be used. */
  error: string;
}

class Store {
  saved: Config | null = null;
  draft: Config | null = null;
  defaults: Config | null = null;
  /** The name of the paired instance that the shared settings come from. */
  first: string | null = null;
  issues: ConfigIssue[] = [];
  error = '';
  /** The daemon refused the draft because the configuration moved on. */
  conflict = false;
  warnings: string[] = [];
  saving = false;
  /** Counts the times the draft was replaced, for inputs that keep their own text. */
  resets = 0;
  /** Where the panel is after a change of its port or encryption. */
  moved: string | null = null;
  /** The file as edited as text. It is here, so that other pages keep it. */
  file: { raw: RawConfig; text: string; review?: Review } | null = null;
  /** The last save under way or waiting. */
  private last: Promise<unknown> | null = null;
  private revision = '';
  private listeners = new Set<() => void>();

  subscribe(listener: () => void) {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private changed() {
    for (const listener of this.listeners) listener();
  }

  get dirty() {
    return this.draft !== this.saved && !same(this.draft, this.saved);
  }

  /** With `sent`, edits made since it was sent stay in the draft. */
  async load(sent?: Config | null) {
    const document = await get<ConfigDocument>('/config');
    this.moved = panelAddress(this.saved?.panel, document.config.panel) ?? this.moved;
    this.saved = document.config;
    if (sent === undefined || this.draft === sent) {
      this.draft = document.config;
      this.resets++;
    }
    this.defaults = document.defaults ?? null;
    this.first = document.first ?? null;
    this.revision = document.revision;
    this.issues = [];
    this.error = '';
    this.conflict = false;
    this.changed();
  }

  /**
   * {@link load} after a change that left the panel with these settings. Tells
   * whether it moved: nothing answers here then, and the link is all that helps.
   */
  private async loadUnlessMoved(panel: Config['panel'] | undefined, sent?: Config | null): Promise<boolean> {
    const moved = panelAddress(this.saved?.panel, panel);
    try {
      await this.load(sent);
      return false;
    } catch (error) {
      if (!moved) throw error;
      this.moved = moved;
      return true;
    }
  }

  /**
   * Loads what a change of the whole file left, and says what the daemon could
   * not do. Tells whether the panel is out of reach, because it moved.
   */
  private async replaced({ warnings, panel }: Applied): Promise<boolean> {
    this.warnings = saidAfterSave(warnings);
    if (!(await this.loadUnlessMoved(panel))) return false;
    // The change gave up what was not saved.
    this.saved = this.saved && { ...this.saved, panel };
    this.draft = this.saved;
    this.resets++;
    this.changed();
    return true;
  }

  /** Reads the file again, which may have been edited by hand, and drops the draft. */
  async reload() {
    try {
      await this.replaced(await post<Applied>('/config/reload'));
    } catch (error) {
      if (!(error instanceof ApiFailure)) throw error;
      this.error = error.message;
      this.changed();
    }
  }

  get fileEdited() {
    return this.file !== null && this.file.text !== this.file.raw.toml;
  }

  /** Opens the file as text, or reads it again. Text typed before is dropped. */
  async openFile() {
    const raw = await get<RawConfig>('/config/raw');
    this.file = { raw, text: raw.toml };
    this.changed();
  }

  /** Opens an uploaded file in place of the one in use, and says what it would change. */
  async reviewFile({ name, text }: SettingsFile) {
    const [raw, current] = await Promise.all([get<RawConfig>('/config/raw'), get<ConfigDocument>('/config')]);
    const review: Review = { name, text, changes: [], missing: [], error: '' };
    try {
      const { config, missing } = await post<CheckedConfig>('/config/check', { toml: text });
      Object.assign(review, { missing, changes: changesBetween(current.config, config) });
    } catch (error) {
      // It can be corrected in the editor. Without an answer, there is nothing to say about it.
      if (!(error instanceof ApiFailure) || error.status === 0) throw error;
      const issues = error.body.issues ?? [];
      review.error =
        issues.length > 1 ? issues.map((i) => `${i.path}: ${i.message}`).join('\n') : error.message;
    }
    this.file = { raw, text, review };
    this.changed();
  }

  /** Shows a change that was made elsewhere, unless there is text of one's own. */
  async followFile() {
    const before = this.file;
    if (!before || this.fileEdited) return;
    const raw = await get<RawConfig>('/config/raw');
    // Typed or closed meanwhile.
    if (this.file !== before) return;
    this.file = { raw, text: raw.toml };
    this.changed();
  }

  editFile(text: string) {
    if (this.file) this.file = { ...this.file, text };
    this.changed();
  }

  closeFile() {
    this.file = null;
    this.changed();
  }

  async saveFile() {
    if (!this.file) return;
    const { raw, text } = this.file;
    const applied = await call<Applied>('PUT', '/config/raw', { revision: raw.revision, toml: text });
    // What was sent is the file now. Text typed meanwhile is an edit of it.
    if (this.file) this.file = { raw: { revision: applied.revision, toml: text }, text: this.file.text };
    await this.replaced(applied);
  }

  /** Has the daemon read the file, and shows it as it is there. */
  async reloadFile() {
    const isGone = await this.replaced(await post<Applied>('/config/reload'));
    // Out of reach, the editor could only show the text that was given up.
    if (isGone) this.closeFile();
    else await this.openFile();
  }

  value<T>(path: string): T {
    return getPath(this.draft, path) as T;
  }

  set(path: string, next: unknown) {
    this.draft = setPath(this.draft, path, next);
    // An error stays until its setting, or something around it, changes.
    const kept = this.issues.filter((issue) => !isWithin(issue.path, path));
    // The same array while nothing left it, or each character would look like a change.
    if (kept.length !== this.issues.length) {
      this.issues = kept;
      // It was about them. Whether all is right now, the next save tells.
      if (kept.length === 0) this.error = '';
    }
    this.changed();
  }

  append(path: string, item: unknown) {
    this.set(path, [...this.value<unknown[]>(path), item]);
  }

  removeAt(path: string, index: number) {
    this.set(
      path,
      this.value<unknown[]>(path).filter((_, n) => n !== index),
    );
  }

  /** Puts an item into a list, or takes it out. */
  toggle(path: string, item: unknown) {
    const list = this.value<unknown[] | null | undefined>(path) ?? [];
    this.set(path, list.includes(item) ? list.filter((other) => other !== item) : [...list, item]);
  }

  discard() {
    this.draft = this.saved;
    this.resets++;
    this.issues = [];
    this.error = '';
    this.conflict = false;
    this.changed();
  }

  /** The message for a setting itself. */
  issue(path: string): string | undefined {
    return this.issues.find(({ path: p }) => p === path)?.message;
  }

  /** The first message for a setting or for a line or an entry inside it. */
  issueWithin(path: string): string | undefined {
    return this.issues.find((issue) => isWithin(issue.path, path))?.message;
  }

  /** Says something in the save bar. */
  warn(warning: string) {
    this.warnings = [...this.warnings, warning];
    this.changed();
  }

  /** Closes the notes about the last save. */
  dismiss() {
    this.warnings = [];
    this.moved = null;
    this.changed();
  }

  /**
   * Runs `work` after the saves before it, so that each one starts from the
   * configuration and revision that the last one left. Two at once would end in
   * a conflict with nobody else.
   */
  private inTurn<T>(work: () => Promise<T>): Promise<T> {
    const result = this.last ? this.last.then(work) : work();
    const done = () => {
      if (this.last === settled) this.last = null;
    };
    const settled: Promise<void> = result.then(done, done);
    this.last = settled;
    return result;
  }

  save(): Promise<boolean> {
    return this.inTurn(() => this.put(this.draft));
  }

  private async put(sent: Config | null): Promise<boolean> {
    this.saving = true;
    this.changed();
    try {
      const applied = await call<Applied>('PUT', '/config', { revision: this.revision, config: sent });
      this.warnings = saidAfterSave(applied.warnings);
      let isRead = false;
      try {
        isRead = !(await this.loadUnlessMoved(sent?.panel, sent));
      } catch {
        // What was sent is saved, also when it cannot be read back.
      }
      if (!isRead) {
        this.saved = sent;
        this.revision = applied.revision;
        this.issues = [];
        this.error = '';
        this.conflict = false;
      }
      return true;
    } catch (error) {
      if (!(error instanceof ApiFailure)) throw error;
      this.issues = error.body.issues ?? [];
      this.error = error.message;
      this.conflict = error.status === 409;
      return false;
    } finally {
      this.saving = false;
      this.changed();
    }
  }

  /** Changes one setting and saves at once, keeping other unsaved edits. */
  apply(change: (config: Config) => Config): Promise<boolean> {
    return this.inTurn(async () => {
      if (!this.saved || !this.draft) return false;
      const sent = change(this.saved);
      // The change shows at once, beside the edits that are not saved yet.
      this.draft = this.dirty ? change(this.draft) : sent;
      const saved = await this.put(sent);
      // A change that was refused does not stay to be saved later.
      if (!saved && this.draft === sent) this.draft = this.saved;
      this.changed();
      return saved;
    });
  }
}

export const store = new Store();

/**
 * A part of the store. The component renders again only when `select` returns
 * something else, compared with `===`.
 */
export function useStore<T>(select: (store: Store) => T): T {
  const [, render] = useState(0);
  const selected = select(store);
  const latest = useRef({ select, selected });
  latest.current = { select, selected };
  useEffect(() => {
    const check = () => {
      if (latest.current.select(store) !== latest.current.selected) render((n) => n + 1);
    };
    const unsubscribe = store.subscribe(check);
    // It may have changed between the first render and now.
    check();
    return unsubscribe;
  }, []);
  return selected;
}

/**
 * {@link useStore} for a part that `select` builds anew each time. The component
 * renders again only when the JSON of it changes.
 */
export function useStoreCopy<T>(select: (store: Store) => T): T {
  return JSON.parse(useStore((store) => JSON.stringify(select(store)))) as T;
}

/**
 * Loads a value now, every `seconds`, when `changes` does and when the page
 * becomes visible again. An answer like the last one renders nothing.
 */
export function usePolling<T>(
  path: string,
  seconds: number,
  changes?: unknown,
): { data: T | null; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [turn, setTurn] = useState(0);
  const shown = useRef('');
  useEffect(
    () =>
      whileVisible(() => {
        let stopped = false;
        const load = () => {
          get<T>(path)
            .then((value) => {
              const text = path + JSON.stringify(value);
              if (stopped || text === shown.current) return;
              shown.current = text;
              setData(value);
            })
            .catch(() => {});
        };
        load();
        const timer = setInterval(load, seconds * 1000);
        return () => {
          stopped = true;
          clearInterval(timer);
        };
      }),
    [path, seconds, turn, changes],
  );
  return { data, reload: () => setTurn((n) => n + 1) };
}

/**
 * What the network calls the addresses of clients now. Empty while the log
 * keeps only their networks, whose addresses could be those of a device.
 */
export function useClientNames(): Map<string, string> {
  const { data } = usePolling<SeenDevice[]>('/devices', 15);
  const isAnonymized = useStore((s) => s.saved?.log.anonymize);
  const named = isAnonymized ? [] : (data ?? []).filter((client) => client.name);
  const text = JSON.stringify(named.map(({ address, name }) => [address, name]));
  // The same map while no name changes, or each answer would render the page again.
  return useMemo(() => new Map<string, string>(JSON.parse(text)), [text]);
}
