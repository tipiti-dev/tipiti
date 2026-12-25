import type { ApiError, Info, QueryEntry, Session, Status } from './api.gen.ts';

let csrf = '';
let onUnauthorized = () => {};

export class ApiFailure extends Error {
  constructor(
    readonly status: number,
    readonly body: ApiError,
  ) {
    super(body.error);
  }
}

export function setUnauthorizedHandler(handler: () => void) {
  onUnauthorized = handler;
}

export async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (method !== 'GET') headers['x-tipiti-csrf'] = csrf;
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  } catch {
    throw new ApiFailure(0, { error: 'The server cannot be reached.' });
  }
  const content = await response.json().catch(() => ({ error: `HTTP status ${response.status}` }));
  if (!response.ok) {
    if (response.status === 401 && path !== '/login' && path !== '/setup') onUnauthorized();
    throw new ApiFailure(response.status, content as ApiError);
  }
  return content as T;
}

export const get = <T>(path: string) => call<T>('GET', path);
export const post = <T = unknown>(path: string, body: unknown = {}) => call<T>('POST', path, body);

/** Loads the public facts and, with a valid cookie, the CSRF token. */
export async function connect(): Promise<Info> {
  const info = await get<Info>('/info');
  if (info.authenticated) csrf = (await get<Session>('/session')).csrf;
  return info;
}

export async function startSession(path: '/login' | '/setup' | '/password', body: unknown) {
  csrf = (await post<Session>(path, body)).csrf;
}

type Events = { query: QueryEntry; status: Status };

/**
 * Runs `start` while the page is visible. It returns the function that stops
 * its work. Returns the function that ends both.
 */
export function whileVisible(start: () => () => void): () => void {
  let stop: (() => void) | null = null;
  const follow = () => {
    if (!document.hidden) stop ??= start();
    else {
      stop?.();
      stop = null;
    }
  };
  follow();
  document.addEventListener('visibilitychange', follow);
  return () => {
    document.removeEventListener('visibilitychange', follow);
    stop?.();
  };
}

/** Subscribes to one kind of live event. Returns the function that ends it. */
export function listen<K extends keyof Events>(name: K, handler: (event: Events[K]) => void): () => void {
  const source = new EventSource(`/api/v1/events?only=${name}`);
  source.addEventListener(name, (event) => handler(JSON.parse((event as MessageEvent<string>).data)));
  return () => source.close();
}
