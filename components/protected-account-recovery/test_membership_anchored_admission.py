"""Verify separate registry and replay streams through the protected caller."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from imortal_custody import I_Mortal_checkpoint_client as checkpoint
from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.journal import AuthorizationJournal, GENESIS
import membership_admission_candidate as admission
from membership_anchored_admission import attempt_anchored_membership_admission
from membership_replay import describe_membership_reservation
from membership_role_registry_journal import membership_role_slot
from test_membership_intent_binding import MembershipIntentTests
import test_membership_replay_checkpoint as receipts
from test_membership_replay_sqlite_checkpoint import MembershipReplaySQLiteCheckpointTests


REGISTRY_STREAM = '3' * 64


class RegistryTransport(receipts.ReceiptTransport):
    def exchange(self, request):
        with patch.object(receipts, '_STREAM', REGISTRY_STREAM):
            return super().exchange(request)


class MembershipAnchoredAdmissionTests(unittest.TestCase):
    open = MembershipReplaySQLiteCheckpointTests.open

    def setUp(self):
        MembershipReplaySQLiteCheckpointTests.setUp(self)
        transport = RegistryTransport()
        transport.head = {'sequence': 0, 'head': GENESIS}
        verifier = receipts.CheckpointVerificationDouble(transport)
        with patch.object(checkpoint, 'Ed25519PublicKey',
                          SimpleNamespace(from_public_bytes=lambda _: verifier)):
            client = checkpoint.SignedCheckpointClient(
                transport=transport, public_key=bytes(32), clock=lambda: 100,
            )
        self.registry = AuthorizationJournal(self.path.with_name('role-registry.sqlite3'),
                                             stream=REGISTRY_STREAM, anchor=client, bootstrap=True)
        self.addCleanup(self.registry.close)
        self.registry_transport = transport
        fixture = MembershipIntentTests()
        fixture.setUp()
        args = fixture.actor_proof_fixture()
        key = args['key_record']
        raw = canonical({**json.loads(args['raw']), 'issued_at': 90, 'expiry': 150})
        self.binding = dict(raw=raw, expected_raw=raw, subject=args['subject'], plan=args['plan'])
        self.reservation = describe_membership_reservation(
            **self.binding, key_record=key, expected_key_record=key, now=100,
        )
        scope = {name: key[name] for name in ('account_ref', 'device_ref', 'registration_ref', 'role')}
        self.event = dict(protocol='imortal-membership-role-enrollment-v1',
                          request_id=membership_role_slot(**scope), key_record=key,
                          public_spki_hex=args['enrolled_public_spki'].hex(),
                          status='active', issued_at=90, expires_at=145)
        self.registry._append(lambda _rows: self.event)
        self.options = dict(**self.binding, signature=args['signature'], registry_journal=self.registry,
                            registry_stream=REGISTRY_STREAM, replay_journal=self.journal,
                            replay_stream=receipts._STREAM, trusted_clock=lambda: 100)

    def deny(self, **updates):
        with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN$'):
            attempt_anchored_membership_admission(**{**self.options, **updates})

    def test_anchored_enrollment_is_read_only_while_replay_nonce_burns(self):
        with patch.object(admission, 'verify_membership_actor_proof',
                          return_value=self.reservation.transcript_sha256) as proof, \
                patch.object(admission, 'require_accepted_treasury_jit_signing',
                             wraps=admission.require_accepted_treasury_jit_signing) as gate:
            self.deny()
            proof.assert_called_once()
            gate.assert_called_once_with()
        self.assertEqual(self.registry_transport.head['sequence'], 1)
        self.assertEqual(self.transport.head['sequence'], 2)
        self.assertEqual(self.journal.current(self.reservation.nonce_id)['state'], 'burned')

    def test_shared_stream_denies_before_registry_or_replay_access(self):
        before = len(self.registry_transport.calls)
        self.deny(replay_journal=self.registry, replay_stream=REGISTRY_STREAM)
        self.assertEqual(len(self.registry_transport.calls), before)
        self.assertEqual(self.transport.head['sequence'], 0)

    def test_revoked_anchored_enrollment_denies_before_replay_or_proof(self):
        self.registry._append(lambda _rows: {**self.event, 'status': 'revoked'})
        with patch.object(admission, 'verify_membership_actor_proof') as proof:
            self.deny()
            proof.assert_not_called()
        self.assertEqual(self.registry_transport.head['sequence'], 2)
        self.assertEqual(self.transport.head['sequence'], 0)
