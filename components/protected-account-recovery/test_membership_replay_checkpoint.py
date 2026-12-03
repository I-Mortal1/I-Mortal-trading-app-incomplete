"""Membership replay and checkpoint receipt binding with public test doubles."""

import base64
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from imortal_custody import I_Mortal_checkpoint_client as checkpoint
from imortal_custody.common import CustodyDenied, canonical, digest
from membership_replay import MembershipReservation
import membership_replay_journal as replay


_STREAM = '4' * 64
_REQUEST = MembershipReservation('5' * 64, '6' * 64, 150)
_INITIAL = {'sequence': 0, 'head': '7' * 64}
_FIXTURE_SIGNATURE = b'R' * 64


class ReceiptTransport:
    def __init__(self):
        self.head = _INITIAL.copy()
        self.calls = []
        self.verifier_inputs = []
        self.transform = lambda response: response

    def exchange(self, request):
        self.calls.append((request['operation'], request['nonce']))
        if request['stream'] != _STREAM:
            raise AssertionError('unexpected stream')
        if request['operation'] == 'read':
            result = self.head.copy()
        else:
            result = request['expected'] == self.head
            if result:
                self.head = request['next'].copy()
        payload = {
            **{field: request[field] for field in ('operation', 'stream', 'nonce')},
            'protocol': 'imortal-checkpoint-receipt-v1',
            'request_digest': digest(request),
            'issued_at': 100, 'expires_at': 110, 'result': result,
        }
        self.verifier_inputs.append(canonical(payload))
        return self.transform({
            'payload': payload,
            'signature': base64.urlsafe_b64encode(_FIXTURE_SIGNATURE).decode('ascii').rstrip('='),
        })


class CheckpointVerificationDouble:
    def __init__(self, transport):
        self.transport = transport
        self.receipts = []

    def verify(self, signature, message):
        self.receipts.append(message)
        if signature != _FIXTURE_SIGNATURE or message != self.transport.verifier_inputs[-1]:
            raise ValueError('invalid synthetic receipt')


class MembershipJournalDouble:
    """In-memory storage with real client calls for every anchor operation."""

    def __init__(self, anchor):
        self.anchor = anchor
        self.stream = _STREAM
        self.head = _INITIAL.copy()
        self.rows = {}

    def _append(self, update):
        if self.anchor.read(self.stream) != self.head:
            raise CustodyDenied('fixture anchor mismatch')
        event = update(self.rows)
        new = {'sequence': self.head['sequence'] + 1, 'head': digest(event)}
        if not self.anchor.compare_and_swap(self.stream, self.head, new):
            raise CustodyDenied('fixture CAS rejected')
        self.head = new
        self.rows[event['request_id']] = event.copy()
        return event

    def current(self, request_id):
        if self.anchor.read(self.stream) != self.head:
            raise CustodyDenied('fixture anchor mismatch')
        return self.rows.get(request_id)


class MembershipReplayCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.transport = ReceiptTransport()
        self.verifier = CheckpointVerificationDouble(self.transport)
        public_key = SimpleNamespace(from_public_bytes=lambda _public: self.verifier)
        self.enterContext(patch.object(checkpoint, 'Ed25519PublicKey', public_key))
        self.nonce = 0

        def next_nonce(size):
            self.assertEqual(size, 32)
            self.nonce += 1
            return f'{self.nonce:064x}'

        self.enterContext(patch.object(checkpoint, 'secrets', SimpleNamespace(token_hex=next_nonce)))
        self.enterContext(patch.object(replay, 'AuthorizationJournal', MembershipJournalDouble))
        self.client = checkpoint.SignedCheckpointClient(
            transport=self.transport, public_key=bytes(32), clock=lambda: 100,
        )
        self.journal = MembershipJournalDouble(self.client)
        self.adapter = replay.AnchoredMembershipJournal(
            journal=self.journal, expected_stream=_STREAM, trusted_clock=lambda: 100,
        )

    def test_reserve_and_burn_verify_read_cas_and_readback(self):
        self.adapter.reserve(_REQUEST)
        self.adapter.burn(_REQUEST)
        self.assertEqual(self.journal.rows[_REQUEST.nonce_id]['state'], 'burned')
        self.assertEqual(self.transport.head['sequence'], 2)
        self.assertEqual([operation for operation, _ in self.transport.calls], ['read', 'cas', 'read'] * 2)
        self.assertEqual(len({nonce for _, nonce in self.transport.calls}), 6)
        self.assertEqual(self.verifier.receipts, self.transport.verifier_inputs)

    def require_early_denial(self, field, value):
        def substitute(response):
            response['payload'][field] = value
            return response

        self.transport.transform = substitute
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_REQUEST)
        self.assertEqual(self.verifier.receipts, [])
        self.assertEqual(self.journal.rows, {})
        self.assertEqual(self.transport.head, _INITIAL)

    def test_wrong_stream_denied_before_verification(self):
        self.require_early_denial('stream', '8' * 64)

    def test_wrong_request_digest_denied_before_verification(self):
        self.require_early_denial('request_digest', '8' * 64)

    def test_expired_receipt_denies_writes(self):
        # Let the verifier accept this exact synthetic payload so expiry is
        # the sole reason for denial in the real client.
        def expired(response):
            response['payload'].update(issued_at=90, expires_at=100)
            self.transport.verifier_inputs[-1] = canonical(response['payload'])
            return response

        self.transport.transform = expired
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_REQUEST)
        self.assertEqual(len(self.verifier.receipts), 1)
        self.assertEqual(self.journal.rows, {})

    def test_old_receipt_cannot_be_replayed_under_new_nonce(self):
        captured = []
        self.transport.transform = lambda response: captured.append(response) or response
        self.client.read(_STREAM)
        self.transport.transform = lambda _response: captured[0]
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_REQUEST)
        self.assertEqual(len(self.verifier.receipts), 1)
        self.assertEqual(self.journal.rows, {})

    def test_bad_signature_retires_client_before_any_write(self):
        self.transport.transform = lambda response: {
            **response, 'signature': base64.urlsafe_b64encode(b'S' * 64).decode('ascii').rstrip('='),
        }
        with self.assertRaises(CustodyDenied):
            self.adapter.reserve(_REQUEST)
        with self.assertRaises(CustodyDenied):
            self.client.read(_STREAM)
        self.assertEqual(len(self.transport.calls), 1)
        self.assertEqual(len(self.verifier.receipts), 1)
        self.assertEqual(self.journal.rows, {})
