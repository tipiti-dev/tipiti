export const number = (value: number) => value.toLocaleString('en');

export function compact(value: number): string {
  return value < 10_000 ? number(value) : Intl.NumberFormat('en', { notation: 'compact' }).format(value);
}

export function bytes(value: number): string {
  if (value >= 2 ** 30) return `${(value / 2 ** 30).toFixed(1)} GiB`;
  if (value >= 2 ** 20) return `${(value / 2 ** 20).toFixed(value < 10 * 2 ** 20 ? 1 : 0)} MiB`;
  if (value >= 2 ** 10) return `${Math.round(value / 2 ** 10)} KiB`;
  return `${value} B`;
}

/** Reads sizes the way the daemon does; `null` when it would refuse them. */
export function parseBytes(text: string): number | null {
  const match = /^\s*(\d+)\s*([kmg]?)(i?b)?\s*$/i.exec(text);
  if (!match) return null;
  const power = { '': 0, k: 1, m: 2, g: 3 }[(match[2] ?? '').toLowerCase()] ?? 0;
  return Number(match[1]) * 1024 ** power;
}

export const percent = (part: number, whole: number) =>
  whole === 0 ? '0%' : `${((part * 100) / whole).toFixed(part * 10 < whole ? 1 : 0)}%`;

export function milliseconds(us: number): string {
  if (us === 0) return '–';
  return us < 1000 ? `${us} µs` : `${(us / 1000).toFixed(us < 10_000 ? 1 : 0)} ms`;
}

export function duration(seconds: number): string {
  const units: [number, string][] = [
    [86_400, 'd'],
    [3600, 'h'],
    [60, 'min'],
    [1, 's'],
  ];
  const at = units.findIndex(([size]) => seconds >= size);
  const [first, second] = [units[at], units[at + 1]];
  if (!first) return '0 s';
  const rest = second ? Math.floor((seconds % first[0]) / second[0]) : 0;
  return `${Math.floor(seconds / first[0])} ${first[1]}${rest && second ? ` ${rest} ${second[1]}` : ''}`;
}

export function ago(unixSeconds: number, now = Date.now() / 1000): string {
  if (unixSeconds === 0) return 'never';
  const seconds = Math.max(0, Math.floor(now - unixSeconds));
  return seconds < 5 ? 'now' : `${duration(seconds).split(' ').slice(0, 2).join(' ')} ago`;
}

export const clock = (unixMs: number) => new Date(unixMs).toLocaleTimeString([], { hour12: false });
