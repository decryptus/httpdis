"""Optional OAuth authorization-code provider (Python 3.10+, httpdis[oauth]).

No routes, login UI, product permissions or implicit storage. The host supplies
authenticated resource owners and protects consent with its session/CSRF policy.
Each OAuthlib validator is request-owned and runs inside one store transaction.
"""
import json
import re
import time
from collections import namedtuple
from urllib.parse import parse_qsl, urlencode, urlsplit

from oauthlib.oauth2 import RequestValidator, WebApplicationServer, OAuth2Error

from .auth_backend import _opaque, _digest
from .auth_browser import browser_origin
from .authentication import Identity, AuthenticationDenied, AuthenticationUnavailable

_TABLES = ('oauth_pending', 'oauth_codes', 'oauth_grants', 'oauth_tokens')
_CAPACITY = 4096
_CODE_TTL = 120
_CONSENT_TTL = 300
_ACCESS_TTL = 600
_GRANT_TTL = 2592000
_MAX_FORM = 8192
_SCOPE = re.compile(r'[\x21\x23-\x5b\x5d-\x7e]{1,128}\Z')
_CHALLENGE = re.compile(r'[A-Za-z0-9_-]{43}\Z')
_VERIFIER = re.compile(r'[A-Za-z0-9._~-]{43,128}\Z')
_CLIENT_ID = re.compile(r'[A-Za-z0-9._~-]{1,128}\Z')
_NO_STORE = {'Cache-Control': 'no-store', 'Pragma': 'no-cache'}
_Client = namedtuple('_Client', 'client_id name redirect_uris scopes')


class OAuthError(ValueError):
    """Stable error code, never request/credential values."""


def _url(value, loopback=False):
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ValueError('invalid OAuth URL')
    if any(ord(c) <= 32 or ord(c) >= 127 for c in value) or '\\' in value:
        raise ValueError('invalid OAuth URL')
    parsed = urlsplit(value)
    if (not parsed.hostname or parsed.username or parsed.password or parsed.fragment
            or (parsed.scheme != 'https' and not (loopback and parsed.scheme == 'http'
                 and parsed.hostname in ('127.0.0.1', '::1')))):
        raise ValueError('invalid OAuth URL')
    browser_origin(parsed.scheme + '://' + parsed.netloc)
    # Validate malformed ports before any redirect can be constructed.
    parsed.port
    return value


def _scopes(values):
    if not isinstance(values, (list, tuple, set, frozenset)) or not 1 <= len(values) <= 128:
        raise ValueError('invalid OAuth scopes')
    if any(not isinstance(s, str) or not _SCOPE.fullmatch(s) for s in values):
        raise ValueError('invalid OAuth scopes')
    return frozenset(values)


def _form(value):
    if not isinstance(value, str) or len(value) > _MAX_FORM:
        raise OAuthError('invalid_request')
    try:
        pairs = parse_qsl(value, keep_blank_values=True, strict_parsing=True,
                          encoding='utf-8', errors='strict', max_num_fields=32)
    except (ValueError, UnicodeError):
        raise OAuthError('invalid_request')
    if len(dict(pairs)) != len(pairs) or any(len(v) > 2048 for _, v in pairs):
        raise OAuthError('invalid_request')
    return dict(pairs)


def _error(code, status=400):
    return dict(_NO_STORE, **{'Content-Type': 'application/json'}), json.dumps({'error': code}), status


class OAuthServer:
    """Pre-registered public clients with mandatory S256 PKCE.

    ``clients`` is trusted configuration: mappings with client_id, name,
    redirect_uris and scopes. HTTPS redirects (or literal loopback HTTP) are
    matched exactly, including their ports. OAuth grants have a fixed 30-day
    maximum life, rotating refresh tokens, and 10-minute opaque access tokens.
    Store must be shared with LocalAuthService for atomic account revision checks.
    """
    def __init__(self, store, issuer, resource, scopes, clients, clock=time.time):
        self.store, self.clock = store, clock
        self.issuer = _url(issuer)
        if browser_origin(issuer) != issuer:
            raise ValueError('OAuth issuer must use its canonical origin')
        parsed = urlsplit(issuer)
        if parsed.path or parsed.query:
            raise ValueError('OAuth issuer must be an HTTPS origin without trailing slash')
        self.resource = _url(resource)
        if urlsplit(resource).query:
            raise ValueError('OAuth resource must not contain a query')
        self.scopes = _scopes(scopes)
        if not isinstance(clients, (tuple, list)) or not 1 <= len(clients) <= 128:
            raise ValueError('invalid OAuth clients')
        self.clients = {}
        for item in clients:
            cid, name = item['client_id'], item['name']
            if not isinstance(cid, str) or not _CLIENT_ID.fullmatch(cid) or cid in self.clients:
                raise ValueError('invalid OAuth client identifier')
            if not isinstance(name, str) or not 1 <= len(name) <= 80 or any(ord(c) < 32 for c in name):
                raise ValueError('invalid OAuth client name')
            redirects = item['redirect_uris']
            if not isinstance(redirects, (tuple, list)) or not 1 <= len(redirects) <= 16:
                raise ValueError('invalid OAuth redirect URIs')
            redirects = tuple(_url(uri, loopback=True) for uri in redirects)
            if any(urlsplit(uri).query for uri in redirects):
                raise ValueError('OAuth redirect query strings are unsupported')
            allowed = _scopes(item['scopes'])
            if not allowed <= self.scopes:
                raise ValueError('invalid OAuth client scopes')
            self.clients[cid] = _Client(cid, name, redirects, allowed)

    def metadata(self):
        return {'issuer': self.issuer, 'authorization_endpoint': self.issuer + '/oauth/authorize',
                'token_endpoint': self.issuer + '/oauth/token',
                'revocation_endpoint': self.issuer + '/oauth/revoke',
                'response_types_supported': ['code'],
                'grant_types_supported': ['authorization_code', 'refresh_token'],
                'token_endpoint_auth_methods_supported': ['none'],
                'revocation_endpoint_auth_methods_supported': ['none'],
                'code_challenge_methods_supported': ['S256'],
                'scopes_supported': sorted(self.scopes),
                'authorization_response_iss_parameter_supported': True}

    def resource_metadata(self):
        return {'resource': self.resource, 'authorization_servers': [self.issuer],
                'scopes_supported': sorted(self.scopes), 'bearer_methods_supported': ['header']}

    @property
    def challenge(self):
        return 'Bearer resource_metadata="%s/.well-known/oauth-protected-resource", scope="%s"' % (
            self.issuer, ' '.join(sorted(self.scopes)))

    def _account(self, tx, principal, revision=None):
        account = tx.get('accounts', principal)
        if not account or not account['enabled'] or (revision and account['revision'] != revision):
            raise OAuthError('access_denied')
        return account

    def _put(self, tx, table, key, record):
        if tx.get(table, key) is None and len(tx.items(table)) >= _CAPACITY:
            raise AuthenticationUnavailable('OAuth capacity exceeded')
        tx.put(table, key, record)

    def _purge(self, tx):
        for table in _TABLES:
            for key, record in tx.items(table):
                if record['expires'] <= self.clock():
                    tx.delete(table, key)

    def _server(self, tx):
        return WebApplicationServer(_Validator(self, tx), token_expires_in=_ACCESS_TTL,
                                    token_generator=lambda request: _opaque(),
                                    refresh_token_generator=lambda request: _opaque())

    def prepare(self, query, identity):
        """Validate a request and issue a single-use, owner-bound consent handle.

        Only call after authenticating the user's browser session. Return data
        must be rendered as text; client names and redirect URIs are untrusted.
        No redirect occurs for invalid requests.
        """
        params = _form(query)
        if (params.get('resource') != self.resource or params.get('response_type') != 'code'
                or params.get('code_challenge_method') != 'S256'
                or not _CHALLENGE.fullmatch(params.get('code_challenge', ''))
                or not params.get('redirect_uri') or not params.get('scope')
                or params.get('response_mode', 'query') != 'query'):
            raise OAuthError('invalid_request')
        with self.store.transaction() as tx:
            account = self._account(tx, identity.principal)
            try:
                scopes, _ = self._server(tx).validate_authorization_request(
                    self.issuer + '/oauth/authorize?' + urlencode(params))
            except OAuth2Error as exc:
                raise OAuthError(exc.error)
            if not set(scopes) <= (set(account['scopes']) & identity.scopes):
                raise OAuthError('invalid_scope')
            self._purge(tx)
            secret = _opaque()
            self._put(tx, 'oauth_pending', _digest(secret), {
                'params': params, 'principal': identity.principal, 'revision': account['revision'],
                'scopes': scopes, 'expires': self.clock() + _CONSENT_TTL})
        client = self.clients[params['client_id']]
        return {'request_id': secret, 'client_id': client.client_id, 'name': client.name,
                'redirect_uri': params['redirect_uri'], 'scopes': scopes, 'resource': self.resource}

    def consent(self, request_id, identity, approved):
        """Consume an owner-bound request after a CSRF-protected consent POST."""
        if type(approved) is not bool:
            raise OAuthError('invalid_request')
        with self.store.transaction() as tx:
            key = _digest(request_id)
            pending = tx.get('oauth_pending', key)
            if not pending or pending['expires'] <= self.clock() or pending['principal'] != identity.principal:
                raise OAuthError('invalid_request')
            account = self._account(tx, identity.principal, pending['revision'])
            if not set(pending['scopes']) <= (set(account['scopes']) & identity.scopes):
                raise OAuthError('invalid_scope')
            params = pending['params']
            # Revalidate configuration on approval (client removal/scope changes).
            server = self._server(tx)
            uri = self.issuer + '/oauth/authorize?' + urlencode(params)
            try:
                server.validate_authorization_request(uri)
                if approved:
                    headers, _, status = server.create_authorization_response(uri,
                        scopes=pending['scopes'], credentials={'user': identity.principal})
                    if status != 302:
                        raise OAuthError('invalid_request')
                    location = headers['Location'] + '&' + urlencode({'iss': self.issuer})
                else:
                    values = {'error': 'access_denied', 'iss': self.issuer}
                    if 'state' in params:
                        values['state'] = params['state']
                    location = params['redirect_uri'] + '?' + urlencode(values)
            except OAuth2Error as exc:
                raise OAuthError(exc.error)
            tx.delete('oauth_pending', key)
        return location

    def token(self, body):
        """Form body to (headers, JSON body, status); host enforces POST/TLS."""
        try:
            params = _form(body)
            if params.get('resource') != self.resource:
                return _error('invalid_target')
            if params.get('grant_type') not in ('authorization_code', 'refresh_token'):
                return _error('unsupported_grant_type')
            if params['grant_type'] == 'authorization_code' and (
                    not _VERIFIER.fullmatch(params.get('code_verifier', ''))
                    or not params.get('redirect_uri')):
                return _error('invalid_request')
            if 'client_secret' in params:
                return _error('invalid_client')
            with self.store.transaction() as tx:
                self._purge(tx)
                # OAuthlib returns protocol errors rather than raising: replay
                # revocations must commit even when the response is invalid_grant.
                return self._server(tx).create_token_response(self.issuer + '/oauth/token',
                    body=urlencode(params), headers={'Content-Type': 'application/x-www-form-urlencoded'})
        except OAuthError as exc:
            return _error(str(exc))
        except OAuth2Error as exc:
            return _error(exc.error)

    def _grant(self, tx, key):
        grant = tx.get('oauth_grants', key)
        if not grant or grant['expires'] <= self.clock() or grant['client_id'] not in self.clients:
            return None
        try:
            account = self._account(tx, grant['principal'], grant['revision'])
        except OAuthError:
            return None
        allowed = set(account['scopes']) & self.clients[grant['client_id']].scopes & self.scopes
        if grant['resource'] != self.resource or not set(grant['scopes']) <= allowed:
            return None
        return grant

    def authenticate_token(self, secret):
        with self.store.transaction() as tx:
            record = tx.get('oauth_tokens', _digest(secret))
            if not record or record['kind'] != 'access' or record['expires'] <= self.clock():
                raise AuthenticationDenied()
            grant = self._grant(tx, record['grant'])
            if not grant:
                raise AuthenticationDenied()
            return Identity(grant['principal'], 'oauth', record['scopes'])

    def revoke(self, body):
        try:
            params = _form(body)
            if params.get('client_id') not in self.clients or 'client_secret' in params:
                return _error('invalid_client')
            key = _digest(params.get('token'))
            with self.store.transaction() as tx:
                token = tx.get('oauth_tokens', key)
                grant = tx.get('oauth_grants', token['grant']) if token else None
                if grant and grant['client_id'] == params['client_id']:
                    tx.delete('oauth_grants', token['grant'])
            return dict(_NO_STORE), '', 200
        except (OAuthError, AuthenticationDenied):
            return _error('invalid_request')

    def grants(self, principal):
        """Trusted host API: list only the authenticated owner's connections."""
        with self.store.transaction() as tx:
            return [dict(id=key, client_id=g['client_id'], name=self.clients[g['client_id']].name,
                         scopes=g['scopes'], created_at=g['created'], expires_at=g['expires'])
                    for key, g in tx.items('oauth_grants')
                    if g['principal'] == principal and self._grant(tx, key)]

    def revoke_grant(self, principal, grant_id):
        with self.store.transaction() as tx:
            grant = tx.get('oauth_grants', grant_id)
            if grant and grant['principal'] == principal:
                tx.delete('oauth_grants', grant_id)


class _Validator(RequestValidator):
    def __init__(self, service, tx):
        self.service, self.tx = service, tx

    def validate_client_id(self, client_id, request, *args, **kwargs):
        request.client = self.service.clients.get(client_id)
        return request.client is not None

    authenticate_client_id = validate_client_id

    def client_authentication_required(self, request, *args, **kwargs):
        return False

    def validate_redirect_uri(self, client_id, redirect_uri, request, *args, **kwargs):
        return redirect_uri in request.client.redirect_uris

    def get_default_redirect_uri(self, client_id, request, *args, **kwargs):
        return None

    def validate_response_type(self, client_id, response_type, client, request, *args, **kwargs):
        return response_type == 'code'

    def validate_grant_type(self, client_id, grant_type, client, request, *args, **kwargs):
        return grant_type in ('authorization_code', 'refresh_token')

    def validate_scopes(self, client_id, scopes, client, request, *args, **kwargs):
        return bool(scopes) and set(scopes) <= client.scopes

    def get_default_scopes(self, client_id, request, *args, **kwargs):
        return []

    def is_pkce_required(self, client_id, request):
        return True

    def save_authorization_code(self, client_id, code, request, *args, **kwargs):
        s, tx = self.service, self.tx
        account = s._account(tx, request.user)
        grant_id = _opaque()
        expires = s.clock() + _GRANT_TTL
        s._put(tx, 'oauth_grants', grant_id, {'client_id': client_id, 'principal': request.user,
            'revision': account['revision'], 'scopes': list(request.scopes), 'resource': s.resource,
            'created': s.clock(), 'expires': expires})
        s._put(tx, 'oauth_codes', _digest(code['code']), {'grant': grant_id,
            'challenge': request.code_challenge, 'redirect_uri': request.redirect_uri,
            'usable_until': s.clock() + _CODE_TTL, 'used': False, 'expires': expires})

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        try:
            record = self.tx.get('oauth_codes', _digest(code))
        except AuthenticationDenied:
            return False
        grant = self.service._grant(self.tx, record['grant']) if record else None
        if not grant or grant['client_id'] != client_id:
            return False
        if record['used']:
            self.tx.delete('oauth_grants', record['grant'])
            return False
        if record['usable_until'] <= self.service.clock():
            return False
        request.oauth_record, request.oauth_grant = record, grant
        request.user, request.scopes = grant['principal'], grant['scopes']
        return True

    def get_code_challenge(self, code, request):
        return request.oauth_record['challenge']

    def get_code_challenge_method(self, code, request):
        return 'S256'

    def confirm_redirect_uri(self, client_id, code, redirect_uri, client, request, *args, **kwargs):
        return redirect_uri == request.oauth_record['redirect_uri']

    def invalidate_authorization_code(self, client_id, code, request, *args, **kwargs):
        record = request.oauth_record
        record['used'] = True
        self.tx.put('oauth_codes', _digest(code), record)

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        try:
            record = self.tx.get('oauth_tokens', _digest(refresh_token))
        except AuthenticationDenied:
            return False
        if not record or record['kind'] != 'refresh' or record['expires'] <= self.service.clock():
            return False
        grant = self.service._grant(self.tx, record['grant'])
        if not grant or grant['client_id'] != client.client_id:
            return False
        if record['used']:
            self.tx.delete('oauth_grants', record['grant'])
            return False
        request.oauth_record, request.oauth_grant = record, grant
        request.user = grant['principal']
        return True

    def get_original_scopes(self, refresh_token, request, *args, **kwargs):
        return request.oauth_record['scopes']

    def save_bearer_token(self, token, request, *args, **kwargs):
        s, tx = self.service, self.tx
        grant = request.oauth_grant
        grant_id = request.oauth_record['grant']
        for name, kind, expiry in (('access_token', 'access', s.clock() + _ACCESS_TTL),
                                   ('refresh_token', 'refresh', grant['expires'])):
            s._put(tx, 'oauth_tokens', _digest(token[name]), {'grant': grant_id, 'kind': kind,
                'scopes': list(request.scopes), 'used': False, 'expires': min(expiry, grant['expires'])})
        if request.grant_type == 'refresh_token':
            old = request.oauth_record
            old['used'] = True
            tx.put('oauth_tokens', _digest(request.refresh_token), old)
