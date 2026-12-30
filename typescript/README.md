# @decryptus/httpdis

Private development package for JSON POST requests. Supply an HTTPS origin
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
