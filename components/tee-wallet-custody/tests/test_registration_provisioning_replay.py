"""Disposable SQLite checks with checkpoint and receipt verification doubles."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from imortal_custody import registration_provisioning_replay as replay
from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.registration_provisioning_binding import (
    RegistrationProvisioningBinding,
    bind_registration_provisioning_receipt,
)
from imortal_custody.registration_provisioning_receipt import SignatureCheckedProvisioningReceipt


class RegistrationProvisioningReplayTests(unittest.TestCase):
    expected = RegistrationProvisioningBinding(
        'linux', 'linux-tpm', '01' * 32, '02' * 32, '03' * 32, '04' * 32,
        '05' * 32, '06' * 32, '07' * 32, '08' * 32, 2, 100, 120,
    )
    stream = '10' * 32

    def setUp(self):
        self.now = 102
        self.head = {'sequence': 0, 'head': GENESIS}
        self.cas_attempts = 0
        self.lose_ack = False
        self.expire_on_commit = False
        self.expire_before_write = False
        self.checkpoint = object.__new__(SignedCheckpointClient)
        folder = self.enterContext(tempfile.TemporaryDirectory(prefix='imortal-provisioning-replay-'))
        self.path = Path(folder).resolve() / 'replay.sqlite'
        self.enterContext(patch.object(SignedCheckpointClient, 'read', lambda _, stream: self.read(stream)))
        self.enterContext(patch.object(
            SignedCheckpointClient, 'compare_and_swap', lambda _, stream, old, new: self.cas(stream, old, new),
        ))
        self.enterContext(patch.object(replay, 'check_registration_provisioning_receipt', self.verify))
        self.storage = self.open_storage(bootstrap=True)
        self.gate = self.make_gate(self.storage)

    def open_storage(self, *, bootstrap=False):
        storage = AuthorizationJournal(self.path, stream=self.stream, anchor=self.checkpoint, bootstrap=bootstrap)
        self.addCleanup(storage.close)
        return storage

    def make_gate(self, storage):
        return replay.AnchoredRegistrationProvisioningReplay(
            journal=storage, expected_stream=self.stream, membership_spki=b'A' * 91,
            hardware_spki=b'B' * 91, trusted_clock=lambda: self.now,
        )

    def read(self, stream):
        self.assertEqual(stream, self.stream)
        return dict(self.head)

    def cas(self, stream, old, new):
        self.assertEqual(stream, self.stream)
        self.cas_attempts += 1
        if old != self.head:
            return False
        self.head = dict(new)
        if self.expire_on_commit:
            self.now = 115
        return not self.lose_ack

    def verify(self, receipt_wire, *, expected, membership_spki, hardware_spki, trusted_clock):
        binding = bind_registration_provisioning_receipt(asdict(expected), expected=expected, now=trusted_clock())
        if self.expire_before_write:
            self.now = 115
        return SignatureCheckedProvisioningReceipt(binding, sha256(receipt_wire).hexdigest(), 115)

    def use(self, gate=None, receipt=b'fixture-one'):
        return (self.gate if gate is None else gate).verify_and_consume(receipt_wire=receipt, expected=self.expected)

    def readback(self, gate, receipt=b'fixture-one'):
        binding = bind_registration_provisioning_receipt(
            asdict(self.expected), expected=self.expected, now=102,
        )
        return gate.verify_burn_readback(
            challenge_ref=self.expected.challenge_ref, binding_sha256=binding,
            receipt_sha256=sha256(receipt).hexdigest(), expires_at=115,
        )

    def test_same_challenge_denied_after_reopening_with_another_receipt(self):
        checked = self.use()
        self.assertEqual(checked.receipt_sha256, sha256(b'fixture-one').hexdigest())
        self.assertEqual(self.head['sequence'], 1)
        reopened = self.make_gate(self.open_storage())
        with self.assertRaises(CustodyDenied):
            self.use(gate=reopened, receipt=b'fixture-two')
        self.assertEqual(self.cas_attempts, 1)

    def test_lost_checkpoint_ack_denies_and_leaves_spent_challenge(self):
        self.lose_ack = True
        with self.assertRaisesRegex(CustodyDenied, 'REPLAY_DENIED_OR_UNCERTAIN'):
            self.use()
        self.assertEqual(self.head['sequence'], 1)
        with self.assertRaisesRegex(CustodyDenied, 'REPLAY_UNAVAILABLE'):
            self.use()
        reopened = self.make_gate(self.open_storage())
        self.assertTrue(self.readback(reopened))
        with self.assertRaises(CustodyDenied):
            self.use(gate=reopened)
        self.assertEqual(self.cas_attempts, 1)

    def test_expiry_before_write_does_not_append_a_burn(self):
        self.expire_before_write = True
        with self.assertRaises(CustodyDenied):
            self.use()
        self.assertEqual(self.head['sequence'], 0)
        self.assertEqual(self.cas_attempts, 0)

    def test_expiry_at_checkpoint_denies_after_burn(self):
        self.expire_on_commit = True
        with self.assertRaises(CustodyDenied):
            self.use()
        self.assertEqual(self.head['sequence'], 1)
        self.assertEqual(self.cas_attempts, 1)
        self.assertTrue(self.readback(self.make_gate(self.open_storage())))

    def test_readback_denies_missing_and_mismatched_burn(self):
        with self.assertRaisesRegex(CustodyDenied, 'BURN_READBACK_DENIED'):
            self.readback(self.make_gate(self.storage))
        self.use()
        with self.assertRaisesRegex(CustodyDenied, 'BURN_READBACK_DENIED'):
            self.readback(self.make_gate(self.open_storage()), receipt=b'fixture-two')
        self.assertEqual(self.cas_attempts, 1)
