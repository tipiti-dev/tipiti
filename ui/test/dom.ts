// A browser for component tests: a DOM from happy-dom, a daemon and its event
// streams that live in memory, and timers that only move when a test says so.
import { afterAll, afterEach, beforeEach, jest } from 'bun:test';
import { Window } from 'happy-dom';
import { type ComponentChild, render } from 'preact';
import { act } from 'preact/test-utils';
import type { ConfigIssue } from '../src/api.gen.ts';

type Handler = (body: unknown) => unknown;

/** What a handler returns for an answer with a status other than 200. */
export class Refusal {
  constructor(
    readonly status: number,
    readonly error: string,
    readonly issues?: ConfigIssue[],
  ) {}
}

/** Answers `fetch` from a table of `METHOD /path`, without the query. */
export class FakeDaemon {
  requests: string[] = [];
  /** Requests that their sender gave up. */
  aborted: string[] = [];
  private routes = new Map<string, Handler>();

  on(route: string, handler: Handler) {
    this.routes.set(route, handler);
  }

  /** Paths that have nothing to list. */
  empty(...paths: string[]) {
    for (const path of paths) this.on(`GET ${path}`, () => []);
  }

  fetch = async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET';
    const path = url.replace('/api/v1', '');
    this.requests.push(`${method} ${path}`);
    const handler = this.routes.get(`${method} ${path.split('?')[0]}`);
    if (!handler) throw new TypeError(`no fake answer for ${method} ${path}`);
    init?.signal?.addEventListener('abort', () => this.aborted.push(`${method} ${path}`));
    const content = await handler(init?.body === undefined ? path : JSON.parse(String(init.body)));
    if (init?.signal?.aborted) throw new DOMException('aborted', 'AbortError');
    if (content instanceof Refusal)
      return {
        ok: false,
        status: content.status,
        json: async () => ({ error: content.error, issues: content.issues }),
      };
    return { ok: true, status: 200, json: async () => content };
  };
}

/** A handler whose answer does not come. */
export const never = () => new Promise<never>(() => {});

export class FakeEventSource {
  static readonly CLOSED = 2;
  static opened: FakeEventSource[] = [];
  readyState = 1;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  private listeners = new Map<string, (event: { data: string }) => void>();

  constructor(readonly url: string) {
    FakeEventSource.opened.push(this);
  }

  addEventListener(name: string, listener: (event: { data: string }) => void) {
    this.listeners.set(name, listener);
  }

  send(name: string, data: unknown) {
    // Nothing arrives on a closed stream.
    if (this.readyState === FakeEventSource.CLOSED) return;
    this.listeners.get(name)?.({ data: JSON.stringify(data) });
  }

  close() {
    this.readyState = FakeEventSource.CLOSED;
  }
}

const GLOBALS = [
  'window',
  'document',
  'location',
  'history',
  'addEventListener',
  'removeEventListener',
  'dispatchEvent',
  'Event',
  'ResizeObserver',
  'EventSource',
  'fetch',
] as const;

/** Installs the fake browser around each test of a file. */
export function browser() {
  const original = new Map(GLOBALS.map((name) => [name, Reflect.get(globalThis, name)]));
  const page = {} as { daemon: FakeDaemon; window: Window; root: HTMLElement };

  beforeEach(() => {
    jest.useFakeTimers();
    const window = new Window({ url: 'http://192.168.1.2:8053/' });
    page.window = window;
    page.daemon = new FakeDaemon();
    FakeEventSource.opened = [];
    Object.assign(globalThis, {
      window,
      document: window.document,
      location: window.location,
      history: window.history,
      addEventListener: window.addEventListener.bind(window),
      removeEventListener: window.removeEventListener.bind(window),
      dispatchEvent: window.dispatchEvent.bind(window),
      Event: window.Event,
      ResizeObserver: window.ResizeObserver,
      EventSource: FakeEventSource,
      fetch: page.daemon.fetch,
    });
    page.root = window.document.body as unknown as HTMLElement;
  });
  afterEach(async () => {
    await act(() => render(null, page.root));
    jest.useRealTimers();
  });
  afterAll(() => {
    for (const [name, value] of original) Reflect.set(globalThis, name, value);
  });
  return page;
}

/** Lets answers arrive and the page follow them, after `ms` on the fake clock. */
export async function settle(ms = 0) {
  await act(async () => {
    if (ms > 0) jest.advanceTimersByTime(ms);
    for (let turn = 0; turn < 20; turn++) await Promise.resolve();
  });
}

export async function show(page: { root: HTMLElement }, content: ComponentChild) {
  await act(() => render(content, page.root));
  await settle();
}

export function find<T extends HTMLElement = HTMLElement>(root: HTMLElement, selector: string): T {
  const element = root.querySelector<T>(selector);
  if (!element) throw new Error(`nothing matches ${selector} | page: ${root.innerHTML.slice(0, 2000)}`);
  return element;
}

export const button = (root: HTMLElement, text: string) => {
  const found = [...root.querySelectorAll('button')].find((b) => b.textContent?.trim().startsWith(text));
  if (!found) throw new Error(`no button "${text}" | page: ${root.innerHTML.slice(0, 2000)}`);
  return found;
};

export async function type(input: HTMLElement, value: string) {
  await act(() => {
    (input as HTMLInputElement).value = value;
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

export async function click(element: HTMLElement) {
  await act(() => element.click());
  await settle();
}

/** Types into an input and leaves it, as a browser reports it. */
export async function retype(input: HTMLElement, ...values: string[]) {
  await act(() => void input.dispatchEvent(new Event('focus')));
  for (const value of values) await type(input, value);
  await act(() => void input.dispatchEvent(new Event('change', { bubbles: true })));
}

/** Answers what the page asks with `agree`, which may be changed later, and keeps the questions. */
export function confirms(page: { window: Window }, agree: boolean) {
  const questions = { asked: [] as string[], agree };
  Object.assign(page.window, {
    confirm: (message: string) => {
      questions.asked.push(message);
      return questions.agree;
    },
  });
  return questions;
}

/** Chooses a file, as the dialog of the browser does. */
export async function upload(page: { root: HTMLElement }, file: File) {
  const input = find<HTMLInputElement>(page.root, 'input[type="file"]');
  Object.defineProperty(input, 'files', { value: [file], configurable: true });
  await act(async () => void input.dispatchEvent(new Event('change', { bubbles: true })));
  // Reading it takes longer than a microtask, and the clock of the page stands still.
  await act(async () => {
    await new Promise((resolve) => setImmediate(resolve));
  });
  await settle();
}
