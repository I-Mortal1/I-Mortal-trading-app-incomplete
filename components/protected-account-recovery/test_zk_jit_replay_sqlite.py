"""Offline replay accounting regression with disposable SQLite and public doubles."""

from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from imortal_custody import I_Mortal_checkpoint_client as checkpoint
from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.treasury_jit_intent import parse_public_signing_intent
from imortal_custody.zk_replay_candidate import ZkJitReplayCandidate
from test_membership_replay_checkpoint import (
    _STREAM, CheckpointVerificationDouble, ReceiptTransport,
)


def statements(*, nonce='a', nullifier='b', account='public-account', issued_at=100):
    shared = dict(network='test-network', audience='public-audience', authority_epoch=3,
                  issued_at=issued_at, expiry=issued_at + 50)
    intent = canonical(dict(
        shared, protocol='imortal-treasury-jit-intent-v1', role='recovery',
        tenant='public-tenant', account=account, device='public-device',
        session='public-session', provider='public-provider', immutable_key_version='1' * 64,
        exact_operation_digest='2' * 64, consent='3' * 64, nonce=nonce * 64,
    ))
    statement = canonical(dict(
        shared, protocol='imortal-zk-authorization-statement-v1',
        tenant_commitment='4' * 64, account_commitment='5' * 64,
        device_identity_digest='6' * 64, session_commitment='7' * 64,
        event_id='8' * 64, operation_digest='2' * 64, key_fingerprint='9' * 64,
        policy_commitment='a' * 64, consent_commitment='b' * 64,
        jit_commitment=parse_public_signing_intent(intent, now=issued_at).digest(),
        nullifier=nullifier * 64, circuit_digest='c' * 64, verification_key_digest='d' * 64,
    ))
    return statement, statement, intent


class ZkJitReplaySQLiteTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / 'zk-replay.sqlite3'
        self.now = 100
        self.transport = ReceiptTransport()
        self.transport.head = {'sequence': 0, 'head': GENESIS}
        verifier = CheckpointVerificationDouble(self.transport)
        self.enterContext(patch.object(checkpoint, 'Ed25519PublicKey',
                                      SimpleNamespace(from_public_bytes=lambda _: verifier)))
        nonces = iter(range(1, 100))
        self.enterContext(patch.object(checkpoint, 'secrets', SimpleNamespace(
            token_hex=lambda _: f'{next(nonces):064x}',
        )))
        self.journal, self.replay = self.open(bootstrap=True)

    def open(self, *, bootstrap=False, clock=None):
        anchor = checkpoint.SignedCheckpointClient(
            transport=self.transport, public_key=bytes(32), clock=lambda: 100,
        )
        journal = AuthorizationJournal(self.path, stream=_STREAM, anchor=anchor, bootstrap=bootstrap)
        self.addCleanup(journal.close)
        return journal, ZkJitReplayCandidate(
            journal=journal, expected_stream=_STREAM, clock=clock or (lambda: self.now),
        )

    def assert_rows(self, count):
        self.assertEqual(self.journal.db.execute('SELECT count(*) FROM events').fetchone(), (count,))
        self.assertEqual(self.transport.head['sequence'], count)

    def assert_denied(self, replay, arguments):
        with self.assertRaisesRegex(CustodyDenied, '^ZK_JIT_REPLAY_DENIED_OR_UNCERTAIN$'):
            replay.burn(*arguments)

    def assert_pair_spent(self, replay):
        self.assert_denied(replay, statements(nullifier='c'))
        self.assert_denied(replay, statements(nonce='d'))

    def test_each_identifier_remains_spent_after_reopen(self):
        self.assertIsNone(self.replay.burn(*statements()))
        self.journal.close()
        self.journal, reopened = self.open()
        self.assert_pair_spent(reopened)
        self.assert_rows(1)
        self.assertIsNone(reopened.burn(*statements(nonce='d', nullifier='c')))
        self.assert_rows(2)

    def test_nonce_is_account_scoped_and_nullifier_spans_accounts(self):
        self.replay.burn(*statements())
        self.assert_denied(self.replay, statements(account='other-account'))
        self.assertIsNone(self.replay.burn(*statements(account='other-account', nullifier='c')))
        self.assert_rows(2)

    def test_overlapping_attempts_deny_through_a_second_connection(self):
        _, competing = self.open()
        clock_reads = 0

        def clock():
            nonlocal clock_reads
            clock_reads += 1
            if clock_reads == 3:
                self.assert_pair_spent(competing)
            return self.now

        _, first = self.open(clock=clock)
        self.assertIsNone(first.burn(*statements()))
        self.assertGreaterEqual(clock_reads, 3)
        self.assert_rows(1)

    def test_lost_checkpoint_acknowledgement_burns_both_identifiers(self):
        def lose_ack(response):
            if response['payload']['operation'] == 'cas':
                raise OSError('synthetic lost acknowledgement')
            return response

        self.transport.transform = lose_ack
        self.assert_denied(self.replay, statements())
        self.assert_rows(1)
        self.transport.transform = lambda response: response
        self.journal.close()
        self.journal, reopened = self.open()
        self.assert_pair_spent(reopened)
        self.assert_rows(1)

    def test_expiry_after_checkpoint_commit_burns_both_identifiers(self):
        def expire(response):
            if response['payload']['operation'] == 'cas':
                self.now = 150
            return response

        self.transport.transform = expire
        self.assert_denied(self.replay, statements())
        self.assert_rows(1)
        self.assert_denied(self.replay, statements(nullifier='c', issued_at=150))
        self.assert_denied(self.replay, statements(nonce='d', issued_at=150))
        self.assert_rows(1)

    def test_clock_rollback_after_persisted_event_denies_fresh_pair(self):
        self.now = 101
        self.replay.burn(*statements())
        self.now = 100
        self.assert_denied(self.replay, statements(nonce='d', nullifier='c'))
        self.assert_rows(1)

    def test_statement_substitution_denies_before_checkpoint_access(self):
        actual, _, intent = statements()
        expected, _, _ = statements(nullifier='c')
        calls = len(self.transport.calls)
        self.assert_denied(self.replay, (actual, expected, intent))
        self.assertEqual(len(self.transport.calls), calls)
        self.assert_rows(0)
