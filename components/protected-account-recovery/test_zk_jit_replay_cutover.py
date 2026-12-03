"""Public regression fixtures for frozen legacy nonce history at JIT/ZK cutover."""

import base64
from types import SimpleNamespace
from unittest.mock import patch

import test_zk_jit_replay_sqlite as fixture
from imortal_custody.common import canonical, digest
from imortal_custody.treasury_jit_reservations import TreasuryJitReservationLedger
from imortal_custody.zk_replay_cutover_candidate import FrozenLegacyZkJitReplayCandidate
from test_membership_replay_checkpoint import CheckpointVerificationDouble


LEGACY_STREAM = 'f' * 64


class LegacyCheckpoint:
    def __init__(self):
        self.head = {'sequence': 0, 'head': fixture.GENESIS}
        self.verifier_inputs = []

    def exchange(self, request):
        if request['stream'] != LEGACY_STREAM:
            raise AssertionError('unexpected legacy stream')
        if request['operation'] == 'read':
            result = self.head.copy()
        else:
            result = request['expected'] == self.head
            if result:
                self.head = request['next'].copy()
        payload = {
            **{field: request[field] for field in ('operation', 'stream', 'nonce')},
            'protocol': 'imortal-checkpoint-receipt-v1', 'request_digest': digest(request),
            'issued_at': 100, 'expires_at': 110, 'result': result,
        }
        self.verifier_inputs.append(canonical(payload))
        signature = base64.urlsafe_b64encode(b'R' * 64).decode('ascii').rstrip('=')
        return {'payload': payload, 'signature': signature}


class ZkJitReplayCutoverTests(fixture.ZkJitReplaySQLiteTests):
    def setUp(self):
        super().setUp()
        self.legacy_transport = LegacyCheckpoint()
        verifier = CheckpointVerificationDouble(self.legacy_transport)
        with patch.object(fixture.checkpoint, 'Ed25519PublicKey',
                          SimpleNamespace(from_public_bytes=lambda _: verifier)):
            anchor = fixture.checkpoint.SignedCheckpointClient(
                transport=self.legacy_transport, public_key=bytes(32), clock=lambda: 100,
            )
        self.legacy = fixture.AuthorizationJournal(
            self.path.with_name('legacy.sqlite3'), stream=LEGACY_STREAM, anchor=anchor, bootstrap=True,
        )
        self.addCleanup(self.legacy.close)
        self.old_writer = TreasuryJitReservationLedger(journal=self.legacy, clock=lambda: 100)

    def adapter(self):
        head = self.legacy_transport.head
        return FrozenLegacyZkJitReplayCandidate(
            legacy_journal=self.legacy, legacy_stream=LEGACY_STREAM,
            legacy_checkpoint=(head['sequence'], head['head']),
            paired_journal=self.journal, paired_stream=fixture._STREAM, clock=lambda: self.now,
        )

    def deny_cutover(self, adapter, arguments):
        with self.assertRaisesRegex(fixture.CustodyDenied, '^ZK_JIT_REPLAY_CUTOVER_DENIED_OR_UNCERTAIN$'):
            adapter.burn(*arguments)

    def test_legacy_nonce_reuse_denies_before_paired_write(self):
        self.old_writer.reserve(fixture.statements()[2])
        adapter = self.adapter()
        self.deny_cutover(adapter, fixture.statements(nullifier='c'))
        self.assert_rows(0)
        self.assertIsNone(adapter.burn(*fixture.statements(nonce='d', nullifier='c')))
        self.assert_rows(1)
        self.assertEqual(self.legacy_transport.head['sequence'], 1)

    def test_changed_legacy_checkpoint_denies_before_paired_write(self):
        adapter = self.adapter()
        self.old_writer.reserve(fixture.statements(nonce='d')[2])
        self.deny_cutover(adapter, fixture.statements())
        self.assert_rows(0)

    def test_legacy_checkpoint_drift_after_paired_commit_keeps_burn(self):
        adapter = self.adapter()

        def advance_legacy(response):
            if response['payload']['operation'] == 'cas':
                self.old_writer.reserve(fixture.statements(nonce='d')[2])
            return response

        self.transport.transform = advance_legacy
        self.deny_cutover(adapter, fixture.statements())
        self.assert_rows(1)
        self.assert_pair_spent(self.replay)
        self.assert_rows(1)

    def test_same_journal_cannot_serve_both_replay_domains(self):
        with self.assertRaisesRegex(fixture.CustodyDenied, '^ZK_JIT_REPLAY_CUTOVER_DENIED_OR_UNCERTAIN$'):
            FrozenLegacyZkJitReplayCandidate(
                legacy_journal=self.journal, legacy_stream=fixture._STREAM,
                legacy_checkpoint=(0, fixture.GENESIS), paired_journal=self.journal,
                paired_stream=fixture._STREAM, clock=lambda: 100,
            )
        self.assert_rows(0)
