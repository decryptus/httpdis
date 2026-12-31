/** A session belongs to one client and one trusted HTTPS origin. */
export type Session =
  | {kind: 'anonymous'}
  | {kind: 'cookie'; csrf?: string}
  | {kind: 'bearer'; token: string};

export type Transport = (url: string, init: RequestInit) =>
  Promise<Pick<Response, 'status' | 'json'>>;
export type Failure = 'cancelled' | 'unauthorized' | 'forbidden' | 'conflict' | 'limited' |
  'http_error' | 'transport_unknown' | 'invalid_response' | 'stale_session';

export class ClientError extends Error {
  constructor(readonly code: Failure, readonly status?: number) {
    super(code);
    this.name = 'ClientError';
  }
}

const STATUS = new Map<number, Failure>([
  [401, 'unauthorized'], [403, 'forbidden'], [409, 'conflict'], [429, 'limited']
]);
const SECRET = /^[\x21-\x7e]{1,4096}$/;
const ROUTE = /^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*\/?$/;
const DEFAULT_TIMEOUT = 15000;

function checked(session: Session): Session {
  if (session.kind === 'anonymous') return {kind:'anonymous'};
  if (session.kind === 'cookie' && session.csrf === undefined) return {kind:'cookie'};
  const value = session.kind === 'cookie' ? session.csrf : session.token;
  if (typeof value !== 'string' || !SECRET.test(value)) throw new TypeError('invalid_session');
  if (session.kind === 'bearer') return {kind:'bearer', token:value};
  if (session.kind === 'cookie') return {kind:'cookie', csrf:value};
  throw new TypeError('invalid_session');
}

export function createClient<K extends string>(
  origin: string, routes: Readonly<Record<K,string>>, transport: Transport,
  timeoutMs = DEFAULT_TIMEOUT
) {
  const base = new URL(origin);
  if (base.protocol !== 'https:' || base.origin !== origin) throw new TypeError('invalid_origin');
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000) {
    throw new TypeError('invalid_timeout');
  }
  const paths = new Map<K,string>();
  for (const key of Object.keys(routes) as K[]) {
    const path = routes[key];
    if (typeof path !== 'string' || !ROUTE.test(path)) throw new TypeError('invalid_route');
    paths.set(key, origin + path);
  }

  let session: Session = {kind:'anonymous'};
  let revision = 0;
  const pending = new Set<AbortController>();

  function setSession(next: Session) {
    session = checked(next);
    revision++;
    const previous = [...pending];
    pending.clear();
    for (const controller of previous) controller.abort();
  }

  async function request<T>(
    method: 'GET' | 'POST', route: K, payload: unknown,
    decode: (raw: unknown) => T, signal?: AbortSignal
  ): Promise<Awaited<T>> {
    const url = paths.get(route);
    if (!url) throw new TypeError('invalid_route');
    if (signal?.aborted) throw new ClientError('cancelled');
    const current = revision;
    const headers: Record<string,string> = {Accept:'application/json'};
    const credentials = session.kind === 'cookie' ? 'same-origin' : 'omit';
    if (session.kind === 'bearer') headers.Authorization = 'Bearer ' + session.token;
    const controller = new AbortController();
    const init: RequestInit = {method, headers, credentials,
      cache:'no-store', redirect:'error', signal:controller.signal};
    if (method === 'POST') {
      if (session.kind === 'cookie' && session.csrf) headers['X-CSRF-Token'] = session.csrf;
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(payload);
      if (!init.body) throw new TypeError('invalid_json');
    }

    function checkActive() {
      if (revision !== current) throw new ClientError('stale_session');
      if (signal?.aborted) throw new ClientError('cancelled');
      if (controller.signal.aborted) throw new ClientError('transport_unknown');
    }
    checkActive();
    const abort = () => controller.abort();
    const interrupted = new Promise<never>((_, reject) => {
      controller.signal.addEventListener('abort', () => reject(new ClientError('transport_unknown')),
        {once:true});
    });
    pending.add(controller);
    signal?.addEventListener('abort', abort, {once:true});
    const timer = setTimeout(abort, timeoutMs);
    // Race every asynchronous boundary, including adapters that ignore cancellation.
    async function wait<R>(operation: () => Promise<R>, failure: Failure, status?: number) {
      try {
        const value = await Promise.race([interrupted, (async () => operation())()]);
        checkActive();
        return value;
      } catch {
        checkActive();
        throw new ClientError(failure, status);
      }
    }
    try {
      const response = await wait(() => transport(url, init), 'transport_unknown');
      checkActive();
      const status = response.status;
      if (!Number.isInteger(status) || status < 100 || status > 599) {
        throw new ClientError('transport_unknown');
      }
      if (status < 200 || status >= 300) {
        if (status === 401) {
          pending.delete(controller);
          setSession({kind:'anonymous'});
        }
        throw new ClientError(STATUS.get(status) ?? 'http_error', status);
      }
      const raw: unknown = status === 204 ? undefined :
        await wait(() => response.json(), 'invalid_response', status);
      checkActive();
      const result = await wait(async () => decode(raw), 'invalid_response', status);
      checkActive();
      return result;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
      pending.delete(controller);
    }
  }

  function get<T>(route: K, decode: (raw: unknown) => T, signal?: AbortSignal) {
    return request('GET', route, undefined, decode, signal);
  }

  function post<T>(route: K, payload: unknown, decode: (raw: unknown) => T, signal?: AbortSignal) {
    return request('POST', route, payload, decode, signal);
  }

  return {get, post, setSession, clear: () => setSession({kind:'anonymous'})};
}
