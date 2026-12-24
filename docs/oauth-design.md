# OAuth implementation notes

The generic provider belongs in HTTPdis beside its authentication contracts.
DWho and Sonicprobe were inspected: neither supplies an OAuth authorization
server. Sonicprobe's existing AnySQL adapter remains the SQLite dependency.
Product permissions, login/consent UI, deployment client policy and Docker/MCP
tools stay in consumers. No global routes or mutable OAuth state are introduced.

The optional maintained OAuthlib 4.x dependency owns code/refresh protocol
validation, PKCE verification, standard responses and token generation dispatch.
HTTPdis owns the storage callbacks. A fresh validator/server per operation holds
the transaction; it is never shared between worker threads. Token entropy uses
the existing OS-random opaque credential helper. No JWT signing or custom crypto
is introduced. Python 3.10+ enables this extra without changing base support.

Four additive namespaces use the existing SQLite schema. Used codes and refresh
token hashes remain until the grant expires so replay detection survives restart.
Revocation deletes the grant, making all its tokens unusable. Failed OAuthlib
validation returns an error response *inside* the transaction, so replay
revocation commits; storage exceptions roll the operation back. Never move token
validation or rotation outside that transaction.

Validation covers an OAuthlib client round trip, PKCE/redirect/client/resource
binding, scope escalation, consent owner/CSRF-host contract, single use, concurrent
code exchange, refresh replay, expiry, account changes, revocation ownership,
no plaintext credentials in storage, and SQLite restart. Browser CSRF/TLS/rate
limits are the host adapter's responsibility and require consumer integration tests.
The normal unittest collection gate and modern installed-package CI exercise
these tests. Legacy CI skips only this optional feature.

The provider was merged in #57 and is included in the 0.8.0 release sources.
The release workflow verifies the distributions and publishes only after its
checks pass. Registry publication is verified separately from a source merge.
Consumer integration must install HTTPdis 0.8.1 or later before enabling OAuth
(0.8.1 requires the OAuthlib release fixing CVE-2026-49272).
Applications own their images, demos and deployed consent flows; publishing the
library does not deploy or enable OAuth in those consumers.

References: [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749),
[PKCE](https://www.rfc-editor.org/rfc/rfc7636),
[security BCP](https://www.rfc-editor.org/rfc/rfc9700),
[resource indicators](https://www.rfc-editor.org/rfc/rfc8707),
[resource metadata](https://www.rfc-editor.org/rfc/rfc9728),
[MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization).
