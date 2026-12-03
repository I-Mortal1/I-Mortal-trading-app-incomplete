"""Public receipt bindings and verification controls for initial login."""
from dataclasses import FrozenInstanceError
import hashlib
import json
from unittest import TestCase
from unittest.mock import patch

from imortal_custody import authentication_login_currentness as currentness
from imortal_custody.common import CustodyDenied, canonical


# Public points from the authentication snapshot verification fixture.
HEADER = '3059301306072a8648ce3d020106082a8648ce3d03010703420004'
REGISTRY = bytes.fromhex(HEADER +
    '7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978'
    '07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1')
TRUST = bytes.fromhex(HEADER +
    '5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c'
    '8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032')
INVALID_SIGNATURE = ('0' * 63 + '1') * 2


class InitialLoginCurrentnessTests(TestCase):
    def setUp(self):
        self.key = {
            'protocol': 'imortal-authentication-key-record-v1', 'role': 'account_authentication',
            'platform': 'linux', 'account_ref': '01' * 32, 'device_ref': '02' * 32,
            'registration_ref': '03' * 32, 'key_fingerprint': '04' * 32,
            'original_anchor_fingerprint': '05' * 32, 'other_role_fingerprints': ['06' * 32],
            'immutable_key_version_ref': '07' * 32, 'provenance_digest': '08' * 32,
            'policy_digest': '09' * 32, 'enrollment_operation_ref': '0a' * 32, 'authority_epoch': 1,
        }
        self.challenge = {
            'protocol': 'imortal-authentication-initial-login-challenge-v1',
            'audience': 'imortal-protected-registration-issuer',
            'subject': {'account_ref': self.key['account_ref'], 'device_ref': self.key['device_ref'],
                        'session_ref': '0b' * 32, 'grant_ref': '0c' * 32},
            'challenge_ref': '0d' * 32, 'nonce': '0e' * 32, 'policy_digest': self.key['policy_digest'],
            'workload_digest': '0f' * 32, 'credential_revision': 1, 'device_revision': 1,
            'registry_revision': 1, 'authorization_epoch': 1, 'authority_epoch': 1,
            'policy_revision': 1, 'grant_revision': 1, 'issued_at': 1000, 'expires_at': 1030,
        }
        self.nonce = 'ab' * 32
        self.request = self.make_request()
        self.receipt = {
            'protocol': 'imortal-initial-login-currentness-receipt-v1',
            'audience': 'imortal-protected-registration-issuer', 'status': 'current',
            'request_sha256': hashlib.sha256(self.request).hexdigest(),
            'issued_at': 1000, 'expires_at': 1010,
            'registry_signature': INVALID_SIGNATURE, 'trust_signature': INVALID_SIGNATURE,
        }

    def make_request(self, **changes):
        args = {'key_record': self.key, 'outstanding_challenge': self.challenge,
                'request_nonce': self.nonce, 'now': 1001}
        return currentness.initial_login_currentness_request(**(args | changes))

    def check(self, **changes):
        args = {'key_record': self.key, 'outstanding_challenge': self.challenge,
                'request_nonce': self.nonce, 'receipt_wire': canonical(self.receipt),
                'registry_spki': REGISTRY, 'trust_spki': TRUST, 'trusted_clock': lambda: 1001}
        return currentness.check_initial_login_currentness(**(args | changes))

    def test_request_rejects_missing_zero_or_reused_nonce(self):
        for nonce in (None, '0' * 64, self.challenge['nonce']):
            with self.subTest(nonce=nonce), self.assertRaises(CustodyDenied):
                self.make_request(request_nonce=nonce)

    def test_exact_request_and_role_separated_signature_messages(self):
        with patch.object(currentness, '_verify') as verify:
            response = self.check()
        messages = [call.args[2] for call in verify.call_args_list]
        statement = canonical({key: value for key, value in self.receipt.items() if not key.endswith('_signature')})
        self.assertEqual(messages, [b'I-MORTAL:INITIAL-LOGIN-CURRENTNESS:REGISTRY:V1\n' + statement,
                                    b'I-MORTAL:INITIAL-LOGIN-CURRENTNESS:TRUST:V1\n' + statement])
        self.assertEqual(response.request_sha256, self.receipt['request_sha256'])
        self.assertEqual(response.transcript_sha256, json.loads(self.request)['transcript_sha256'])
        self.assertEqual(response.expires_at, 1006)
        with self.assertRaises(FrozenInstanceError):
            response.expires_at = 1010

    def test_substituted_nonce_or_challenge_rejected_before_verification(self):
        with patch.object(currentness, '_verify') as verify:
            for change in ({'request_nonce': 'ad' * 32},
                           {'outstanding_challenge': self.challenge | {'registry_revision': 2}}):
                with self.subTest(change=change), self.assertRaises(CustodyDenied):
                    self.check(**change)
            verify.assert_not_called()

    def test_shared_or_device_role_signing_key_rejected_before_verification(self):
        self.key['other_role_fingerprints'] = [hashlib.sha256(TRUST).hexdigest()]
        self.receipt['request_sha256'] = hashlib.sha256(self.make_request()).hexdigest()
        with patch.object(currentness, '_verify') as verify:
            with self.assertRaises(CustodyDenied):
                self.check(trust_spki=REGISTRY)
            with self.assertRaises(CustodyDenied):
                self.check()
            verify.assert_not_called()

    def test_duplicate_fields_and_revoked_status_rejected(self):
        duplicate = b'{"status":"current",' + canonical(self.receipt)[1:]
        revoked = canonical(self.receipt | {'status': 'revoked'})
        with patch.object(currentness, '_verify') as verify:
            for wire in (duplicate, revoked):
                with self.assertRaises(CustodyDenied):
                    self.check(receipt_wire=wire)
            verify.assert_not_called()

    def test_clock_rollback_and_expiry_during_verification_rejected(self):
        for after in (1000, 1006, 1010):
            reads = iter((1001, after))
            with self.subTest(after=after), patch.object(currentness, '_verify'):
                with self.assertRaises(CustodyDenied):
                    self.check(trusted_clock=lambda: next(reads))

    def test_receipt_cannot_extend_past_login_challenge(self):
        self.challenge['expires_at'] = 1004
        self.receipt['request_sha256'] = hashlib.sha256(self.make_request()).hexdigest()
        with patch.object(currentness, '_verify') as verify, self.assertRaises(CustodyDenied):
            self.check()
        verify.assert_not_called()

    def test_real_public_verification_rejects_invalid_signature(self):
        with self.assertRaisesRegex(CustodyDenied, '^INITIAL_LOGIN_CURRENTNESS_RECEIPT_DENIED$'):
            self.check()
