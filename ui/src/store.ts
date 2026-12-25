// The configuration being edited. Every page changes one shared draft, and the
// save bar sends all changes together.
import { useEffect, useState } from 'preact/hooks';
import type { Applied, Config, ConfigDocument, ConfigIssue } from './api.gen.ts';
import { ApiFailure, call, get, whileVisible } from './api.ts';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** `dns.pool[0].name` and `dns.pool.0.name` are the same setting. */
export const normalizePath = (path: string) => path.replace(/\[(\d+)\]/g, '.$1');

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

class Store {
  saved: Config | null = null;
  draft: Config | null = null;
  defaults: Config | null = null;
  issues: ConfigIssue[] = [];
  error = '';
  warnings: string[] = [];
  saving = false;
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

  async load() {
    const document = await get<ConfigDocument>('/config');
    this.saved = this.draft = document.config;
    this.defaults = document.defaults ?? null;
    this.revision = document.revision;
    this.issues = [];
    this.error = '';
    this.changed();
  }

  value<T>(path: string): T {
    return getPath(this.draft, path) as T;
  }

  set(path: string, next: unknown) {
    this.draft = setPath(this.draft, path, next);
    // An error stays until its setting, or something around it, changes.
    this.issues = this.issues.filter((issue) => !normalizePath(issue.path).startsWith(path));
    this.changed();
  }

  discard() {
    this.draft = this.saved;
    this.issues = [];
    this.error = '';
    this.changed();
  }

  /** The message for a setting, or for something inside it. */
  issue(path: string): string | undefined {
    return this.issues.find(({ path: p }) => normalizePath(p) === path)?.message;
  }

  async save(): Promise<boolean> {
    this.saving = true;
    this.changed();
    try {
      const applied = await call<Applied>('PUT', '/config', { revision: this.revision, config: this.draft });
      this.warnings = applied.warnings;
      await this.load();
      return true;
    } catch (error) {
      if (!(error instanceof ApiFailure)) throw error;
      this.issues = error.body.issues ?? [];
      this.error =
        error.status === 409
          ? 'The configuration changed somewhere else. Discard your changes to load it.'
          : error.message;
      return false;
    } finally {
      this.saving = false;
      this.changed();
    }
  }

  /** Changes one setting and saves at once, keeping other unsaved edits. */
  async apply(change: (config: Config) => Config): Promise<boolean> {
    if (!this.saved || !this.draft) return false;
    const pending = this.dirty ? this.draft : null;
    this.draft = change(this.saved);
    const saved = await this.save();
    if (pending) this.draft = change(pending);
    else if (!saved) this.draft = this.saved;
    this.changed();
    return saved;
  }
}

export const store = new Store();
export type { Json };

/** Re-renders the component whenever the store changes. */
export function useStore(): Store {
  const [, render] = useState(0);
  useEffect(() => store.subscribe(() => render((n) => n + 1)), []);
  return store;
}

/** Loads a value now, every `seconds`, and when the page becomes visible again. */
export function usePolling<T>(path: string, seconds: number): { data: T | null; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [turn, setTurn] = useState(0);
  useEffect(
    () =>
      whileVisible(() => {
        let stopped = false;
        const load = () => {
          get<T>(path)
            .then((value) => stopped || setData(value))
            .catch(() => {});
        };
        load();
        const timer = setInterval(load, seconds * 1000);
        return () => {
          stopped = true;
          clearInterval(timer);
        };
      }),
    [path, seconds, turn],
  );
  return { data, reload: () => setTurn((n) => n + 1) };
}
