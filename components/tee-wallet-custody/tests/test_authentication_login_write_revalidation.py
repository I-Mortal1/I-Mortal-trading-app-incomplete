"""Public write revalidation checks without a writer or private signing keys."""
from dataclasses import replace
import hashlib
import json
from unittest import TestCase
from unittest.mock import Mock, patch

from imortal_custody import authentication_login_currentness as currentness
from imortal_custody import authentication_login_write_revalidation as revalidation
from imortal_custody.common import CustodyDenied, canonical
import test_authentication_login_currentness as receipt_fixture
import test_authentication_login_write_binding as write_fixture


class SessionWriteRevalidationTests(TestCase):
    def setUp(self):
        self.fixture = write_fixture.SessionWriteBindingTests()
        self.fixture.setUp()
        self.binding = self.fixture.describe()
        self.reader = Mock(side_effect=self.receipt)

    def receipt(self, request, **changes):
        statement = {'protocol': 'imortal-initial-login-currentness-receipt-v1',
                     'audience': 'imortal-protected-registration-issuer', 'status': 'current',
                     'request_sha256': hashlib.sha256(request).hexdigest(),
                     'issued_at': 1001, 'expires_at': 1010,
                     'registry_signature': receipt_fixture.INVALID_SIGNATURE,
                     'trust_signature': receipt_fixture.INVALID_SIGNATURE}
        return canonical(statement | changes)

    def check(self, **changes):
        args = {'expected_binding': self.binding, 'evidence': self.fixture.evidence,
                'key_record': self.fixture.key, 'login_challenge': self.fixture.login,
                'write_plan': self.fixture.plan, 'operation_challenge': self.fixture.operation,
                'registry_spki': receipt_fixture.REGISTRY, 'trust_spki': receipt_fixture.TRUST,
                'trusted_clock': lambda: 1001, 'read_currentness_receipt': self.reader}
        return revalidation.revalidate_initial_login_session_write(**(args | changes))

    def test_fresh_request_nonce_commits_to_exact_binding_and_caps_expiry(self):
        entropy = b'public fixture entropy'.ljust(32, b'0')
        with patch.object(revalidation.secrets, 'token_bytes', return_value=entropy) as random:
            with patch.object(currentness, '_verify') as verifier:
                checked = self.check()
        wire = self.reader.call_args.args[0]
        request = json.loads(wire)
        self.assertEqual(request['nonce'], hashlib.sha256(
            b'I-MORTAL:INITIAL-LOGIN:SESSION-WRITE-CURRENTNESS:V1\x00'
            + bytes.fromhex(self.binding.binding_sha256) + entropy,
        ).hexdigest())
        self.assertEqual(checked.binding_sha256, self.binding.binding_sha256)
        self.assertEqual(checked.request_sha256, hashlib.sha256(wire).hexdigest())
        self.assertEqual(checked.expires_at, self.binding.expires_at)
        random.assert_called_once_with(32)
        self.assertEqual(verifier.call_count, 2)

    def test_substituted_binding_or_write_plan_denies_before_reader(self):
        for changes in ({'expected_binding': replace(self.binding, binding_sha256='aa' * 32)},
                        {'write_plan': self.fixture.plan | {'state_digest': 'aa' * 32}}):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.check(**changes)
        self.reader.assert_not_called()

    def test_prior_receipt_request_digest_is_rejected(self):
        request_digest = self.fixture.evidence.currentness.request_sha256
        self.reader.side_effect = lambda request: self.receipt(request, request_sha256=request_digest)
        with patch.object(currentness, '_verify') as verifier, self.assertRaises(CustodyDenied):
            self.check()
        self.reader.assert_called_once()
        verifier.assert_not_called()

    def test_original_deadline_during_verification_denies_fresh_receipt(self):
        ticks = iter((1001, 1001, 1005, 1006))
        with patch.object(currentness, '_verify') as verifier, self.assertRaises(CustodyDenied):
            self.check(trusted_clock=lambda: next(ticks))
        self.reader.assert_called_once()
        self.assertEqual(verifier.call_count, 2)

    def test_clock_rollback_after_reader_is_denied(self):
        ticks = iter((1001, 1000))
        with patch.object(currentness, '_verify') as verifier, self.assertRaises(CustodyDenied):
            self.check(trusted_clock=lambda: next(ticks))
        self.reader.assert_called_once()
        verifier.assert_not_called()

    def test_real_verifier_denies_invalid_receipt(self):
        with self.assertRaisesRegex(CustodyDenied, '^INITIAL_LOGIN_SESSION_WRITE_REVALIDATION_DENIED$'):
            self.check()
        self.reader.assert_called_once()
