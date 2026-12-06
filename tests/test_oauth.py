"""OAuth protocol, durable state and hostile request regression coverage."""
import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from six.moves.urllib.parse import urlencode, urlsplit, parse_qs

from httpdis import auth_backend as b
from httpdis.authentication import Identity, AuthenticationDenied

AVAILABLE = False
if sys.version_info >= (3, 10):
    try:
        from httpdis.oauth import OAuthServer, OAuthError
        from oauthlib.oauth2 import WebApplicationClient
        AVAILABLE = True
    except ImportError:
        if os.environ.get('HTTPDIS_REQUIRE_OAUTH'):
            raise

ISSUER = 'https://monitor.example'
RESOURCE = ISSUER + '/mcp'
REDIRECT = 'https://client.example/callback'
CLIENTS = [{'client_id': 'assistant', 'name': 'Assistant', 'redirect_uris': [REDIRECT], 'scopes': ['read']},
           {'client_id': 'other', 'name': 'Other', 'redirect_uris': [REDIRECT], 'scopes': ['read']}]
VERIFIER = 'a' * 43
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip('=')


@unittest.skipUnless(AVAILABLE, 'optional OAuth requires Python 3.10+ and httpdis[oauth]')
class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.store = b.MemoryAuthStore()
        self.identity = Identity('alice', 'session', ['read', 'write'])
        with self.store.transaction() as tx:
            tx.put('accounts', 'alice', {'revision': 'one', 'enabled': True, 'scopes': ['read', 'write']})
            tx.put('accounts', 'bob', {'revision': 'one', 'enabled': True, 'scopes': ['read']})
        self.server = self.make_server()

    def make_server(self):
        return OAuthServer(self.store, ISSUER, RESOURCE, ['read'], CLIENTS, clock=lambda: self.now)

    def params(self, **changes):
        values = dict(client_id='assistant', response_type='code', redirect_uri=REDIRECT,
                      scope='read', state='client-state', code_challenge=CHALLENGE,
                      code_challenge_method='S256', resource=RESOURCE)
        values.update(changes)
        return values

    def prepare(self, **changes):
        return self.server.prepare(urlencode(self.params(**changes)), self.identity)

    def code(self):
        request = self.prepare()
        location = self.server.consent(request['request_id'], self.identity, True)
        query = parse_qs(urlsplit(location).query)
        self.assertEqual(query['state'], ['client-state'])
        self.assertEqual(query['iss'], [ISSUER])
        return query['code'][0]

    def exchange(self, code, **changes):
        values = dict(grant_type='authorization_code', client_id='assistant', code=code,
                      code_verifier=VERIFIER, redirect_uri=REDIRECT, resource=RESOURCE)
        values.update(changes)
        headers, body, status = self.server.token(urlencode(values))
        self.assertEqual(headers['Cache-Control'], 'no-store')
        return status, json.loads(body)

    def refresh(self, token, **changes):
        values = dict(grant_type='refresh_token', client_id='assistant', refresh_token=token, resource=RESOURCE)
        values.update(changes)
        _, body, status = self.server.token(urlencode(values))
        return status, json.loads(body)

    def test_oauthlib_client_interoperability_and_audience(self):
        client = WebApplicationClient('assistant')
        uri = client.prepare_request_uri(ISSUER + '/oauth/authorize', redirect_uri=REDIRECT,
              scope=['read'], state='client-state', code_challenge=CHALLENGE,
              code_challenge_method='S256', resource=RESOURCE)
        pending = self.server.prepare(urlsplit(uri).query, self.identity)
        result = self.server.consent(pending['request_id'], self.identity, True)
        client.parse_request_uri_response(result, state='client-state')
        body = client.prepare_request_body(redirect_uri=REDIRECT, code_verifier=VERIFIER, resource=RESOURCE)
        headers, response, status = self.server.token(body)
        self.assertEqual(status, 200, response)
        client.parse_request_body_response(response)
        token = json.loads(response)
        self.assertEqual(self.server.authenticate_token(token['access_token']).scopes, frozenset(['read']))
        other = OAuthServer(self.store, ISSUER, ISSUER + '/other', ['read'], CLIENTS)
        with self.assertRaises(AuthenticationDenied):
            other.authenticate_token(token['access_token'])
        for secret in (token['access_token'], token['refresh_token'], client.code):
            with self.store.transaction() as tx:
                self.assertNotIn(secret, repr([tx.items(table) for table in b.STORE_TABLES]))

    def test_invalid_authorization_never_redirects_or_creates_grants(self):
        for changes in (dict(redirect_uri='https://evil.example/'), dict(client_id='unknown'),
                        dict(code_challenge_method='plain'), dict(code_challenge='short'),
                        dict(scope='write'), dict(resource=ISSUER + '/other'),
                        dict(response_type='token'), dict(response_mode='fragment')):
            with self.assertRaises(OAuthError):
                self.prepare(**changes)
        with self.store.transaction() as tx:
            self.assertEqual(tx.items('oauth_grants'), [])

    def test_owner_bound_consent_single_use_and_denial(self):
        pending = self.prepare()
        with self.assertRaises(OAuthError):
            self.server.consent(pending['request_id'], Identity('bob', 'session', ['read']), True)
        location = self.server.consent(pending['request_id'], self.identity, False)
        self.assertEqual(parse_qs(urlsplit(location).query)['error'], ['access_denied'])
        with self.assertRaises(OAuthError):
            self.server.consent(pending['request_id'], self.identity, True)
        self.assertEqual(self.server.grants('alice'), [])

    def test_pkce_redirect_client_resource_and_expired_code(self):
        code = self.code()
        for changes in (dict(code_verifier='b' * 43), dict(redirect_uri=REDIRECT + '/evil'),
                        dict(client_id='other'), dict(resource=ISSUER + '/other'), dict(code_verifier='')):
            self.assertNotEqual(self.exchange(code, **changes)[0], 200)
        self.assertEqual(self.exchange(code)[0], 200)
        code = self.code()
        self.now += 120
        self.assertNotEqual(self.exchange(code)[0], 200)

    def test_code_replay_revokes_issued_family(self):
        code = self.code()
        _, token = self.exchange(code)
        self.assertEqual(self.exchange(code)[1]['error'], 'invalid_grant')
        with self.assertRaises(AuthenticationDenied):
            self.server.authenticate_token(token['access_token'])
        self.assertNotEqual(self.refresh(token['refresh_token'])[0], 200)

    def test_rotation_and_replay_revoke_new_access_and_refresh(self):
        _, first = self.exchange(self.code())
        status, second = self.refresh(first['refresh_token'])
        self.assertEqual(status, 200)
        self.assertNotEqual(first['refresh_token'], second['refresh_token'])
        self.assertEqual(self.refresh(first['refresh_token'])[1]['error'], 'invalid_grant')
        with self.assertRaises(AuthenticationDenied):
            self.server.authenticate_token(second['access_token'])
        self.assertNotEqual(self.refresh(second['refresh_token'])[0], 200)

    def test_scope_escalation_and_wrong_client_do_not_consume_refresh(self):
        _, token = self.exchange(self.code())
        self.assertEqual(self.refresh(token['refresh_token'], scope='write')[1]['error'], 'invalid_scope')
        self.assertEqual(self.refresh(token['refresh_token'], client_id='other')[1]['error'], 'invalid_grant')
        self.assertEqual(self.refresh(token['refresh_token'])[0], 200)

    def test_revocation_and_grants_are_owner_bound(self):
        _, token = self.exchange(self.code())
        grant = self.server.grants('alice')[0]
        self.assertEqual(self.server.grants('bob'), [])
        self.server.revoke_grant('bob', grant['id'])
        self.server.authenticate_token(token['access_token'])
        self.server.revoke(urlencode(dict(token=token['access_token'], client_id='other')))
        self.server.authenticate_token(token['access_token'])
        self.server.revoke_grant('alice', grant['id'])
        with self.assertRaises(AuthenticationDenied):
            self.server.authenticate_token(token['access_token'])
        _, token = self.exchange(self.code())
        self.assertEqual(self.server.revoke(urlencode(dict(token=token['refresh_token'], client_id='assistant')))[2], 200)
        self.assertNotEqual(self.refresh(token['refresh_token'])[0], 200)

    def test_password_revision_disable_and_scope_changes_invalidate(self):
        for changes in ({'revision': 'two'}, {'enabled': False}, {'scopes': []}):
            with self.store.transaction() as tx:
                original = tx.get('accounts', 'alice')
            _, token = self.exchange(self.code())
            pending = self.prepare()
            with self.store.transaction() as tx:
                tx.put('accounts', 'alice', dict(original, **changes))
            with self.assertRaises(AuthenticationDenied):
                self.server.authenticate_token(token['access_token'])
            with self.assertRaises(OAuthError):
                self.server.consent(pending['request_id'], self.identity, True)
            self.assertNotEqual(self.refresh(token['refresh_token'])[0], 200)
            with self.store.transaction() as tx:
                tx.put('accounts', 'alice', original)

    def test_expiry_pending_access_and_absolute_grant(self):
        pending = self.prepare()
        _, token = self.exchange(self.code())
        self.now += 600
        with self.assertRaises(OAuthError):
            self.server.consent(pending['request_id'], self.identity, True)
        with self.assertRaises(AuthenticationDenied):
            self.server.authenticate_token(token['access_token'])
        status, rotated = self.refresh(token['refresh_token'])
        self.assertEqual(status, 200)
        self.now = 1000 + 2592000
        self.assertNotEqual(self.refresh(rotated['refresh_token'])[0], 200)

    def test_duplicate_fields_and_unsupported_grants(self):
        for extra in ('&resource=another', '&code_challenge=second', '&scope=read'):
            with self.assertRaises(OAuthError):
                self.server.prepare(urlencode(self.params()) + extra, self.identity)
        for body in ('x' * 9000, 'grant_type=password', 'grant_type=client_credentials',
                     'grant_type=refresh_token&grant_type=refresh_token', 'x=%FF'):
            self.assertEqual(self.server.token(body)[2], 400)

    def test_concurrent_code_exchange_is_atomic(self):
        code = self.code()
        results = []
        threads = [threading.Thread(target=lambda: results.append(self.exchange(code)[0])) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(results), [200, 400])

    def test_discovery_and_configuration(self):
        self.assertEqual(self.server.metadata()['code_challenge_methods_supported'], ['S256'])
        self.assertEqual(self.server.resource_metadata()['resource'], RESOURCE)
        self.assertIn('resource_metadata=', self.server.challenge)
        for issuer in ('http://monitor.example', ISSUER + '/', ISSUER + '?x=y', 'https://u:p@monitor.example'):
            with self.assertRaises(ValueError):
                OAuthServer(self.store, issuer, RESOURCE, ['read'], CLIENTS)

    def test_sqlite_restart_and_cross_instance_rotation(self):
        from httpdis.auth_sqlite import SQLiteAuthStore
        directory = tempfile.mkdtemp()
        try:
            path = os.path.join(directory, 'auth.sqlite')
            with self.store.transaction() as tx:
                account = tx.get('accounts', 'alice')
            self.store = SQLiteAuthStore(path)
            with self.store.transaction() as tx:
                tx.put('accounts', 'alice', account)
            self.server = self.make_server()
            _, first = self.exchange(self.code())
            self.store.close()
            self.store = SQLiteAuthStore(path)
            self.server = self.make_server()
            self.server.authenticate_token(first['access_token'])
            self.assertEqual(self.refresh(first['refresh_token'])[0], 200)
            self.store.close()
            self.store = SQLiteAuthStore(path)
            self.server = self.make_server()
            self.assertEqual(self.refresh(first['refresh_token'])[1]['error'], 'invalid_grant')
            self.store.close()
        finally:
            shutil.rmtree(directory)
