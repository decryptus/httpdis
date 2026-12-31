# @decryptus/httpdis

Private development package for JSON GET and POST requests. Supply an HTTPS origin
without trailing slash, a fixed route map and a fetch-compatible transport.

```ts
import {createClient} from '@decryptus/httpdis';
const api = createClient('https://portal.example.org', {list:'/api/v1/list'}, fetch);
api.setSession({kind:'cookie', csrf:marker});
const items = await api.post('list', {page:1}, decodeItems);
api.clear();
```

Use same-origin cookie mode for browser sessions, including login. Use bearer
mode only for APIs explicitly supporting that credential. The application
owns authentication flows, secure storage and server logout. Changing sessions
invalidates pending responses. A 401 clears the in-memory session.

The adapter must honor AbortSignal and reject redirects before forwarding
credentials. Verify those capabilities on each native platform. No request
is automatically repeated. Reconcile failed or interrupted writes on the server
before attempting another submission, including after client cancellation.

Pass an optional AbortSignal as the last argument to `get(route, decode, signal)`
or `post(route, payload, decode, signal)`. GET omits the body and CSRF header.
Caller cancellation rejects with `cancelled`, a session change with
`stale_session`, and a timeout with `transport_unknown`. The deadline covers
transport, JSON parsing and asynchronous decoding. Keep decoders free of side
effects since an interrupted operation may still finish in the background.
