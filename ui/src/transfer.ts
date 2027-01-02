// Settings as a file: what is in one, and what using it would change.
import type { Config } from './api.gen.ts';

/** As much as the daemon takes. */
export const MAX_FILE = 1 << 20;

export interface SettingsFile {
  name: string;
  text: string;
}

/** Reads a file that somebody chose, unless it cannot be the settings. */
export async function readSettings(file: File): Promise<SettingsFile> {
  if (file.size > MAX_FILE)
    throw new Error(`${file.name} is too large for settings. Expected: at most 1 MiB.`);
  const bytes = new Uint8Array(await file.arrayBuffer());
  // That of gzip.
  if (bytes[0] === 0x1f && bytes[1] === 0x8b)
    throw new Error(`${file.name} is a full backup. Restore it on the server: ampulexd restore ${file.name}`);
  try {
    return { name: file.name, text: new TextDecoder('utf-8', { fatal: true }).decode(bytes) };
  } catch {
    throw new Error(`${file.name} is no text. Expected: a configuration file of Ampulex.`);
  }
}

/** Whether the address of a list has a login in it. */
export const hasPasswords = (config: Config) =>
  config.filter.list.some(({ url }) => /^https?:\/\/[^/?#]*@/i.test(url));

/** Hands a text to the browser to keep as a file. */
export function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/toml' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  // The browser has begun to read it by then.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

type Fields = Record<string, unknown>;

const isFields = (value: unknown): value is Fields =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** What an entry of a list is called, as the daemon tells entries apart. */
function nameOf(entry: Fields): string {
  const name = entry.id ?? entry.name ?? entry.domains;
  return Array.isArray(name) ? name.join(', ') : String(name);
}

const shown = (value: unknown) =>
  value === null || value === undefined || value === '' ? 'nothing' : String(value);

/** One line for each setting that differs, with what happens to it. */
export function changesBetween(before: unknown, after: unknown, path = ''): string[] {
  if (JSON.stringify(before) === JSON.stringify(after)) return [];
  if (isFields(before) && isFields(after)) {
    const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])];
    return keys.flatMap((key) => changesBetween(before[key], after[key], path ? `${path}.${key}` : key));
  }
  if (Array.isArray(before) || Array.isArray(after)) {
    const [old, next] = [before, after].map((list) => (Array.isArray(list) ? list : [])) as [
      unknown[],
      unknown[],
    ];
    const lines = [...old, ...next].every(isFields)
      ? changedEntries(old as Fields[], next as Fields[], path)
      : changedValues(old, next, path);
    return lines.length > 0 ? lines : [`${path}: another order`];
  }
  return [`${path}: ${shown(before)} → ${shown(after)}`];
}

/** Entries with the same name are compared in their order. */
function changedEntries(before: Fields[], after: Fields[], path: string): string[] {
  const left = [...before];
  const lines = after.flatMap((entry) => {
    const name = `${path} “${nameOf(entry)}”`;
    const at = left.findIndex((other) => nameOf(other) === nameOf(entry));
    if (at < 0) return [`${name}: added`];
    return changesBetween(left.splice(at, 1)[0], entry, name);
  });
  return [...lines, ...left.map((entry) => `${path} “${nameOf(entry)}”: removed`)];
}

function changedValues(before: unknown[], after: unknown[], path: string): string[] {
  const [old, next] = [before, after].map((list) => new Set(list.map((value) => JSON.stringify(value))));
  const count = (values?: Set<string>, others?: Set<string>) =>
    [...(values ?? [])].filter((value) => !others?.has(value)).length;
  const [added, removed] = [count(next, old), count(old, next)];
  const parts = [added && `${added} added`, removed && `${removed} removed`].filter(Boolean);
  return parts.length > 0 ? [`${path}: ${parts.join(', ')}`] : [];
}
