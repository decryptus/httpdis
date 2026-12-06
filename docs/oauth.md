# OAuth provider (development)

`httpdis.oauth.OAuthServer` is an optional, reusable authorization server for
pre-registered **public clients**, using Authorization Code with mandatory PKCE
S256. It is development code, not included in the published HTTPdis 0.7.2 package.
Install the development checkout with `pip install '.[auth,oauth]'` on Python
3.10 or later. Existing HTTPdis imports and legacy interpreter support are unchanged.

OAuthlib handles the OAuth protocol. HTTPdis supplies transactional storage and
the account, permission, expiry and revocation checks. The host supplies login,
consent presentation, HTTP routes and application permissions. Nothing enables
OAuth automatically or changes existing Basic, browser-session or API-key behavior.

## Configure a provider

```python
from httpdis.oauth import OAuthServer

# Use the SAME explicitly owned store as LocalAuthService.
oauth = OAuthServer(
    store=store,
    issuer='https://monitor.example',
    resource='https://monitor.example/mcp',
    scopes=['status:read', 'audit:read'],
    clients=[{
        'client_id': 'my-assistant',
        'name': 'My assistant',
        'redirect_uris': ['https://assistant.example/callback'],
        'scopes': ['status:read'],
    }],
)
```

Issuer must be a canonical HTTPS origin without a trailing slash. Resource must
be an HTTPS URL without query or fragment. Redirect URIs match **exactly**,
including port and path. HTTPS is required except literal `127.0.0.1`/`::1` HTTP
callbacks. Wildcards, user information, fragments and callback queries are refused.
Clients are trusted deployment configuration, never request-provided registrations.
This profile does not support client secrets, dynamic registration, client-ID
metadata documents, OpenID Connect, JWT, implicit/password grants or federation.
Clients requiring those capabilities cannot use this profile.

## Mount the HTTP endpoints

| Route | Host behavior |
| --- | --- |
| `GET /.well-known/oauth-authorization-server` | JSON from `metadata()` |
| `GET /.well-known/oauth-protected-resource` | JSON from `resource_metadata()` |
| `GET /oauth/authorize` | Display login/consent UI; never approve on GET |
| `POST /oauth/token` | Form body to `token(body)` |
| `POST /oauth/revoke` | Form body to `revoke(body)` |

`token` and `revoke` return `(headers, body, status)`; preserve the no-store headers.
Require TLS, exact configured Host, one Content-Type, POST with
`application/x-www-form-urlencoded`, bounded headers and body (8192 characters
maximum), and no credential query parameters. Reject cookies and Authorization
headers on these public-client machine endpoints. Rate-limit them before storage
work. Do not trust forwarded origins without an explicit trusted proxy policy.
Never log bodies, credentials, authorization query strings or redirect Locations.
Keep OAuthlib DEBUG logging disabled: its diagnostic logs may contain credentials.

For consent, authenticate the browser session, then call
`prepare(raw_authorization_query, identity)`. It validates client, redirect,
resource, scope and PKCE before returning a five-minute `request_id`, client name,
redirect, resource and permissions. Render names and URLs as text, not markup.
The requested scopes must be permitted by the client, server and account.

On an explicit **CSRF-protected same-origin POST**, call
`consent(request_id, identity, approved=True/False)`. Only the same authenticated
owner can consume the handle, once. Redirect to the returned URL after approval
or denial. Invalid requests raise `OAuthError` with a stable error code and must
be shown locally, never redirected. Reauthentication after a password/role change
requires a new consent request. Do not log or persist consent handles in browser storage.

## Access and revocation

Require `resource` equal to the configured URL on authorization and token requests.
Use `authenticate_token(secret)` only on that resource; it returns an `Identity`
with method `oauth`. Application scope checks remain mandatory. Never pass an
OAuth access token to another upstream API. An API-key provider may coexist, but
must not reinterpret OAuth credentials as sessions or broaden their rights.
Use `challenge` in a 401 `WWW-Authenticate` response for resource discovery.

Access tokens are opaque, valid for at most ten minutes. Refresh tokens rotate
on every exchange. Authorization codes last two minutes and are single-use.
Reuse of a successfully exchanged code or rotated refresh token revokes the
entire associated grant, including newer access/refresh tokens. Clients must
serialize refresh requests and replace their stored refresh token atomically.
An authorization has a fixed thirty-day maximum life; refresh never extends it.

Only SHA-256 digests of codes, consent handles and tokens are stored. Shared
account revisions make password/role changes and account disabling effective
on the next OAuth request. Removing a client or its granted scopes also rejects
existing grants. Revocation does not cancel application work already authorized.

`grants(principal)` and `revoke_grant(principal, id)` support a connected-applications
screen. These are **trusted host APIs**: derive the principal from the authenticated
session, enforce CSRF for revocation, and never accept another owner from a request.
The returned grant ID is a management identifier, not an access credential.

Use `SQLiteAuthStore` for restart/multi-process durability. The existing schema
stores new `oauth_*` namespaces without changing account/session/API-key rows.
Each protocol operation has a single serialized transaction, including replay
revocation on an error response. `MemoryAuthStore` is single-process and volatile.
There is a 4096-record limit per OAuth namespace; expired records are reclaimed
on prepare/token operations. Exhaustion raises `AuthenticationUnavailable` and
must produce a generic 503, never an anonymous or legacy-auth fallback.

See the [contributor implementation notes](oauth-design.md) for validation and placement.
