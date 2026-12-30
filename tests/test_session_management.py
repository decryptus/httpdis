# -*- coding: utf-8 -*-
"""In-memory and durable session inventories with synthetic accounts."""
import os
import shutil
import tempfile
import unittest

from httpdis.auth_backend import LocalAuthService, MemoryAuthStore
from httpdis.auth_sqlite import SQLiteAuthStore
from httpdis.authentication import AuthenticationDenied


class StubPasswords(object):
    def hash(self, value):
        return 'test-only'

    def verify(self, encoded, supplied):
        return supplied == 'fixture-password'


class OwnSessions(unittest.TestCase):
    def setUp(self):
        self.now = 20
        self.audit = []
        self.service = self.make(MemoryAuthStore())

    def make(self, store):
        def audit(event, principal=None):
            self.audit.append((event, principal))
        return LocalAuthService(store, StubPasswords(), clock=lambda: self.now,
                                idle_ttl=60, session_ttl=180, audit=audit)

    def pair(self, account):
        self.service.provision(account, 'fixture-password')
        return [self.service.login(account, 'fixture-password', 'local') for _ in range(2)]

    def test_only_own_sessions_and_no_secrets(self):
        a, b = self.pair('A')
        x, y = self.pair('B')
        entries = self.service.list_sessions(a.secret, a.csrf)
        foreign = self.service.list_sessions(x.secret, x.csrf)
        self.assertEqual([item.current for item in entries], [True, False])
        self.assertEqual(entries, self.service.list_sessions(a.secret, a.csrf))
        for item in (a, b, x, y):
            for secret in (item.secret, item.csrf):
                self.assertNotIn(secret, repr(entries) + repr(self.audit))
        for handle in (entries[0].session_id, foreign[1].session_id, None, 'unlisted'):
            self.assertRaises(AuthenticationDenied, self.service.revoke_session, a.secret, a.csrf, handle)
        self.service.revoke_session(a.secret, a.csrf, entries[1].session_id)
        self.assertRaises(AuthenticationDenied, self.service.authenticate_session, b.secret)
        self.assertEqual(self.service.authenticate_session(y.secret).principal, 'B')
        self.assertEqual(len(self.service.list_sessions(a.secret, a.csrf)), 1)
        self.assertIn(('session.revoked', 'A'), self.audit)
        self.assertIn(('session.revoke_denied', None), self.audit)

    def test_csrf_expiry_and_disabled_account(self):
        a, b = self.pair('A')
        self.assertRaises(AuthenticationDenied, self.service.list_sessions, a.secret, b.csrf)
        self.now += 40
        entries = self.service.list_sessions(a.secret, a.csrf)
        self.assertRaises(AuthenticationDenied, self.service.revoke_session,
                          a.secret, b.csrf, entries[1].session_id)
        self.assertEqual(len(self.service.list_sessions(a.secret, a.csrf)), 2)
        self.now += 20
        self.assertEqual(len(self.service.list_sessions(a.secret, a.csrf)), 1)
        self.service.disable('A')
        self.assertRaises(AuthenticationDenied, self.service.list_sessions, a.secret, a.csrf)

    def test_existing_rows_do_not_expose_storage_ids(self):
        a, b = self.pair('A')
        with self.service.store.transaction() as tx:
            records = tx.items('sessions')
            for key, row in records:
                row.pop('created')
                tx.put('sessions', key, row)
        entries = self.service.list_sessions(a.secret, a.csrf)
        for item in entries:
            self.assertIsNone(item.created_at)
            self.assertNotIn(item.session_id, dict(records))
            self.assertRaises(AuthenticationDenied, self.service.authenticate_session, item.session_id)

    def test_revoke_across_sqlite_connections(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        path = os.path.join(folder, 'sessions.db')
        first = SQLiteAuthStore(path)
        self.addCleanup(first.close)
        self.service = self.make(first)
        a, b = self.pair('demo')
        other = self.service.list_sessions(a.secret, a.csrf)[1]
        second = SQLiteAuthStore(path)
        self.addCleanup(second.close)
        alternate = self.make(second)
        alternate.revoke_session(a.secret, a.csrf, other.session_id)
        self.assertRaises(AuthenticationDenied, self.service.authenticate_session, b.secret)
        self.assertRaises(AuthenticationDenied, alternate.revoke_session,
                          a.secret, a.csrf, other.session_id)
        self.assertEqual(self.service.authenticate_session(a.secret).principal, 'demo')
