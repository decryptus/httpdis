/** A session belongs to one client and one trusted HTTPS origin. */
export type Session =
  | {kind: 'anonymous'}
  | {kind: 'cookie'; csrf?: string}
  | {kind: 'bearer'; token: string};

export type Transport = (url: string, init: RequestInit) =>
  Promise<Pick<Response, 'status' | 'json'>>;
type Failure = 'unauthorized' | 'forbidden' | 'conflict' | 'limited' |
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
    for (const controller of pending) controller.abort();
    pending.clear();
  }

  async function post<T>(route: K, payload: unknown, decode: (raw: unknown) => T): Promise<T> {
    const url = paths.get(route);
    if (!url) throw new TypeError('invalid_route');
    const body = JSON.stringify(payload);
    if (!body) throw new TypeError('invalid_json');
    const headers: Record<string,string> = {'Content-Type':'application/json', Accept:'application/json'};
    if (session.kind === 'bearer') headers.Authorization = 'Bearer ' + session.token;
    if (session.kind === 'cookie' && session.csrf) headers['X-CSRF-Token'] = session.csrf;
    const credentials = session.kind === 'cookie' ? 'same-origin' : 'omit';
    const current = revision;
    const controller = new AbortController();
    pending.add(controller);
    const timer = setTimeout(()=>controller.abort(), timeoutMs);
    function checkActive() {
      if (revision !== current) throw new ClientError('stale_session');
      if (controller.signal.aborted) throw new ClientError('transport_unknown');
    }
    try {
      let response: Awaited<ReturnType<Transport>>;
      try {
        response = await transport(url, {method:'POST', headers, body, credentials,
          cache:'no-store', redirect:'error', signal:controller.signal});
      } catch {
        checkActive();
        throw new ClientError('transport_unknown');
      }
      checkActive();
      const status = response.status;
      if (status < 200 || status >= 300) {
        if (status === 401) setSession({kind:'anonymous'});
        throw new ClientError(STATUS.get(status) ?? 'http_error', status);
      }
      try {
        const raw: unknown = status === 204 ? undefined : await response.json();
        checkActive();
        const result = await decode(raw);
        checkActive();
        return result;
      } catch {
        checkActive();
        throw new ClientError('invalid_response', status);
      }
    } finally {
      clearTimeout(timer);
      pending.delete(controller);
    }
  }

  return {post, setSession, clear: () => setSession({kind:'anonymous'})};
}
