"""Disposable SQLite and actual checkpoint-client integration tests."""

import base64
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from imortal_custody import I_Mortal_checkpoint_client as checkpoint
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS
from membership_replay_journal import AnchoredMembershipJournal
from test_membership_replay_checkpoint import (
    _REQUEST, _STREAM, CheckpointVerificationDouble, ReceiptTransport,
)


class MembershipReplaySQLiteCheckpointTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / 'membership.sqlite3'
        self.transport = ReceiptTransport()
        self.transport.head = {'sequence': 0, 'head': GENESIS}
        self.verifier = CheckpointVerificationDouble(self.transport)
        self.enterContext(patch.object(
            checkpoint, 'Ed25519PublicKey',
            SimpleNamespace(from_public_bytes=lambda _public: self.verifier),
        ))
        self.nonces = iter(range(1, 100))
        self.enterContext(patch.object(
            checkpoint, 'secrets',
            SimpleNamespace(token_hex=lambda _size: f'{next(self.nonces):064x}'),
        ))
        self.open(bootstrap=True)

    def open(self, *, bootstrap=False):
        self.client = checkpoint.SignedCheckpointClient(
            transport=self.transport, public_key=bytes(32), clock=lambda: 100,
        )
        self.journal = AuthorizationJournal(
            self.path, stream=_STREAM, anchor=self.client, bootstrap=bootstrap,
        )
        self.addCleanup(self.journal.close)
        self.adapter = AnchoredMembershipJournal(
            journal=self.journal, expected_stream=_STREAM, trusted_clock=lambda: 100,
        )

    def state(self):
        return self.journal.current(_REQUEST.nonce_id)['state']

    def test_verified_burn_remains_spent_after_reopen(self):
        self.adapter.reserve(_REQUEST)
        self.adapter.burn(_REQUEST)
        self.journal.close()
        self.open()
        self.assertEqual(self.state(), 'burned')
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_REQUEST)
        self.assertEqual(self.transport.head['sequence'], 2)

    def test_wrong_stream_receipt_denies_before_sqlite_or_checkpoint_advance(self):
        calls_before = len(self.verifier.receipts)

        def wrong_stream(response):
            response['payload']['stream'] = '8' * 64
            return response

        self.transport.transform = wrong_stream
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_REQUEST)
        self.assertEqual(len(self.verifier.receipts), calls_before)
        self.assertFalse(self.journal.db.in_transaction)
        self.assertEqual(self.journal.db.execute('SELECT count(*) FROM events').fetchone(), (0,))
        self.assertEqual(self.transport.head['sequence'], 0)

    def test_lost_cas_response_preserves_burn_after_reopen(self):
        self.adapter.reserve(_REQUEST)

        def lose_cas(response):
            if response['payload']['operation'] == 'cas':
                raise OSError('synthetic lost CAS response')
            return response

        self.transport.transform = lose_cas
        with self.assertRaises(CustodyDenied):
            self.adapter.burn(_REQUEST)
        self.assertEqual(self.transport.head['sequence'], 2)
        self.transport.transform = lambda response: response
        self.journal.close()
        self.open()
        self.assertEqual(self.state(), 'burned')
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_REQUEST)

    def test_invalid_cas_signature_does_not_release_burn(self):
        self.adapter.reserve(_REQUEST)

        def bad_cas_signature(response):
            if response['payload']['operation'] == 'cas':
                response['signature'] = base64.urlsafe_b64encode(b'S' * 64).decode('ascii').rstrip('=')
            return response

        self.transport.transform = bad_cas_signature
        with self.assertRaises(CustodyDenied):
            self.adapter.burn(_REQUEST)
        with self.assertRaises(CustodyDenied):
            self.client.read(_STREAM)
        self.transport.transform = lambda response: response
        self.journal.close()
        self.open()
        self.assertEqual(self.state(), 'burned')

    def test_stale_checkpoint_cannot_reopen_newer_sqlite_journal(self):
        self.adapter.reserve(_REQUEST)
        self.adapter.burn(_REQUEST)
        self.journal.close()
        self.transport.head = {'sequence': 0, 'head': GENESIS}
        with self.assertRaisesRegex(CustodyDenied, '^JOURNAL_ANCHOR_MISMATCH$'):
            self.open()

    def test_local_rollback_conflicts_with_newer_checkpoint(self):
        self.adapter.reserve(_REQUEST)
        self.adapter.burn(_REQUEST)
        self.journal.db.execute('DELETE FROM events WHERE seq = 2')
        self.journal.close()
        with self.assertRaisesRegex(CustodyDenied, '^JOURNAL_ANCHOR_MISMATCH$'):
            self.open()
