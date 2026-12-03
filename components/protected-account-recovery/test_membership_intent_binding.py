"""I_Mortal public intent comparison fixtures without keys or authority."""

import hashlib
import json
import unittest
from dataclasses import FrozenInstanceError
from unittest.mock import patch

from imortal_custody.account_devices import ProtectedAccountDevices
from imortal_custody.common import CustodyDenied, canonical, digest
from membership_intent_binding import membership_proof_message, require_membership_intent


class MembershipIntentTests(unittest.TestCase):
    def setUp(self):
        self.subject = dict(account_ref='a' * 64, device_ref='b' * 64,
                            session_ref='c' * 64, grant_ref='d' * 64)

    def fixture(self, action='link', role='device_linking', **plan_updates):
        fields = dict(registration_ref='1' * 64, action=action, revision=7,
                      target_device_ref='2' * 64, intent_ref='3' * 64,
                      evidence_ref='4' * 64, policy_digest='5' * 64)
        fields.update(plan_updates)
        plan = ProtectedAccountDevices.describe(subject=self.subject, **fields)
        intent = dict(protocol='imortal-treasury-jit-intent-v1', tenant='fixture',
                      account=self.subject['account_ref'], device=self.subject['device_ref'],
                      session=self.subject['session_ref'], provider='fixture', network='fixture',
                      audience='imortal-protected-account-device-membership', role=role,
                      immutable_key_version='6' * 64, exact_operation_digest=digest(plan),
                      consent='7' * 64, nonce='8' * 64, authority_epoch=3,
                      issued_at=1000, expiry=1060)
        return plan, intent

    def check(self, plan, intent, expected=None, *, now=1010, subject=None):
        return require_membership_intent(
            canonical(intent), expected_raw=canonical(intent if expected is None else expected),
            subject=self.subject if subject is None else subject, plan=plan, now=now,
        )

    def test_six_actions_bind_to_candidate_role(self):
        for action, role in (
            ('initialize', 'device_linking'), ('link', 'device_linking'), ('revoke', 'device_linking'),
            ('request-recovery', 'recovery'), ('complete-recovery', 'recovery'),
            ('cancel-recovery', 'recovery'),
        ):
            with self.subTest(action=action):
                self.assertIsNone(self.check(*self.fixture(action, role)))

    def test_wrong_role_or_audience_denied_even_when_both_intents_match(self):
        plan, intent = self.fixture()
        for changes in (
            {'role': 'account_authentication'}, {'role': 'recovery'}, {'role': 'shared_custody'},
            {'audience': 'imortal-protected-registration-issuer'},
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    CustodyDenied, '^MEMBERSHIP_INTENT_BINDING_REQUIRED$'):
                self.check(plan, {**intent, **changes})

    def test_recovery_cannot_use_linking_role(self):
        plan, intent = self.fixture('complete-recovery')
        with self.assertRaises(CustodyDenied):
            self.check(plan, intent)

    def test_current_request_binding_and_expected_metadata_required(self):
        plan, intent = self.fixture()
        for changes in (
            {'account': 'e' * 64}, {'device': 'e' * 64}, {'session': 'e' * 64},
            {'exact_operation_digest': 'e' * 64},
        ):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.check(plan, {**intent, **changes})
        for changes in ({'tenant': 'other'}, {'nonce': 'e' * 64}, {'authority_epoch': 4},
                        {'consent': 'e' * 64}, {'immutable_key_version': 'e' * 64}):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.check(plan, {**intent, **changes}, expected=intent)

    def test_plan_and_subject_substitution_denied(self):
        plan, intent = self.fixture()
        for change in ({'target_device_ref': 'e' * 64}, {'revision': 8},
                       {'policy_digest': 'e' * 64}, {'extra': 'unexpected'}):
            with self.subTest(change=change), self.assertRaises(CustodyDenied):
                self.check({**plan, **change}, intent)
        with self.assertRaises(CustodyDenied):
            self.check(plan, intent, subject={**self.subject, 'grant_ref': 'e' * 64})

    def test_zero_target_and_expired_intent_denied(self):
        with self.assertRaises(CustodyDenied):
            self.check(*self.fixture(target_device_ref='0' * 64))
        with self.assertRaises(CustodyDenied):
            self.check(*self.fixture(), now=1060)

    def key_record(self, plan, intent):
        return dict(protocol='imortal-membership-key-record-v1',
                    account_ref=intent['account'], device_ref=intent['device'],
                    registration_ref=plan['registration_ref'], role=intent['role'],
                    key_fingerprint='9' * 64, original_anchor_fingerprint='a' * 64,
                    authentication_key_fingerprint='b' * 64,
                    immutable_key_version_ref=intent['immutable_key_version'],
                    provenance_digest='c' * 64, authority_epoch=intent['authority_epoch'])

    def proof(self, plan, intent, key, expected=None):
        return membership_proof_message(
            canonical(intent), expected_raw=canonical(intent), subject=self.subject,
            plan=plan, key_record=key, expected_key_record=key if expected is None else expected,
            now=1010,
        )

    def test_proof_bytes_bind_the_intent_and_role_key_record(self):
        plan, intent = self.fixture()
        key = self.key_record(plan, intent)
        proof = self.proof(plan, intent, key)
        self.assertTrue(proof.startswith(b'I-MORTAL:ACCOUNT-DEVICE-MEMBERSHIP:V1\n'))
        self.assertEqual(proof, self.proof(plan, dict(reversed(tuple(intent.items()))), key))
        target, target_intent = self.fixture(target_device_ref='e' * 64)
        self.assertNotEqual(proof, self.proof(target, target_intent, key))
        self.assertNotEqual(proof, self.proof(plan, intent, {**key, 'key_fingerprint': 'e' * 64}))

    def test_proof_requires_matching_independent_enrollment_record(self):
        plan, intent = self.fixture()
        key = self.key_record(plan, intent)
        for change in ({'provenance_digest': 'e' * 64}, {'key_fingerprint': 'e' * 64}):
            with self.subTest(change=change), self.assertRaisesRegex(
                    CustodyDenied, '^MEMBERSHIP_PROOF_BINDING_REQUIRED$'):
                self.proof(plan, intent, {**key, **change}, expected=key)

    def test_proof_rejects_wrong_key_context_even_when_both_records_match(self):
        plan, intent = self.fixture()
        key = self.key_record(plan, intent)
        for change in (
            {'account_ref': 'e' * 64}, {'device_ref': 'e' * 64}, {'registration_ref': 'e' * 64},
            {'immutable_key_version_ref': 'e' * 64}, {'authority_epoch': 4}, {'authority_epoch': True},
            {'role': 'account_authentication'}, {'provenance_digest': '0' * 64},
        ):
            with self.subTest(change=change), self.assertRaises(CustodyDenied):
                self.proof(plan, intent, {**key, **change})

    def test_proof_rejects_original_anchor_and_login_fingerprint_reuse(self):
        plan, intent = self.fixture()
        key = self.key_record(plan, intent)
        for name in ('original_anchor_fingerprint', 'authentication_key_fingerprint'):
            with self.subTest(name=name), self.assertRaises(CustodyDenied):
                self.proof(plan, intent, {**key, 'key_fingerprint': key[name]})

    def actor_proof_fixture(self):
        plan, intent = self.fixture()
        public_spki = bytes.fromhex(
            '3059301306072a8648ce3d020106082a8648ce3d03010703420004'
            '7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978'
            '07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1'
        )
        key = self.key_record(plan, intent)
        key['key_fingerprint'] = hashlib.sha256(public_spki).hexdigest()
        return dict(raw=canonical(intent), expected_raw=canonical(intent),
                    subject=self.subject, plan=plan, key_record=key, expected_key_record=key,
                    enrolled_public_spki=public_spki, signature=b'\x00' * 31 + b'\x01' + b'\x00' * 31 + b'\x01',
                    now=1010)

    def test_actor_verifier_consumes_exact_public_proof_and_returns_only_digest(self):
        import membership_proof_verification as verifier

        args = self.actor_proof_fixture()
        intent = json.loads(args['raw'])
        message = self.proof(args['plan'], intent, args['key_record'])
        with patch.object(verifier, '_public', return_value=object()) as load_key, \
                patch.object(verifier, '_signature', return_value=b'public-signature-fixture') as decode, \
                patch.object(verifier, '_verify') as verify:
            result = verifier.verify_membership_actor_proof(**args)
        self.assertEqual(result, hashlib.sha256(message).hexdigest())
        load_key.assert_called_once_with(args['enrolled_public_spki'])
        decode.assert_called_once_with(args['signature'].hex())
        verify.assert_called_once_with(load_key.return_value, decode.return_value, message)

    def test_actor_verifier_rejects_substituted_key_before_crypto(self):
        import membership_proof_verification as verifier

        args = self.actor_proof_fixture()
        with patch.object(verifier, '_public') as load_key, self.assertRaisesRegex(
                CustodyDenied, '^MEMBERSHIP_ACTOR_PROOF_DENIED$'):
            verifier.verify_membership_actor_proof(**{**args, 'enrolled_public_spki': b'x' * 91})
        load_key.assert_not_called()

    def test_actor_verifier_rejects_invalid_signature_without_error_details(self):
        import membership_proof_verification as verifier

        with patch.object(verifier, '_public', return_value=object()), \
                patch.object(verifier, '_signature', return_value=b'public-signature-fixture'), \
                patch.object(verifier, '_verify', side_effect=verifier.InvalidSignature('fixture detail')), \
                self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ACTOR_PROOF_DENIED$'):
            verifier.verify_membership_actor_proof(**self.actor_proof_fixture())

    def test_actor_verifier_rejects_wrong_intent_before_crypto(self):
        import membership_proof_verification as verifier

        args = self.actor_proof_fixture()
        with patch.object(verifier, '_public') as load_key, self.assertRaises(CustodyDenied):
            verifier.verify_membership_actor_proof(**{**args, 'now': 1060})
        load_key.assert_not_called()

    def reserve(self, plan, intent, key, *, now=1010, expected_intent=None):
        from membership_replay import describe_membership_reservation

        return describe_membership_reservation(
            canonical(intent), expected_raw=canonical(intent if expected_intent is None else expected_intent),
            subject=self.subject, plan=plan, key_record=key, expected_key_record=key, now=now,
        )

    def test_reservation_binds_exact_proof_and_expiry(self):
        plan, intent = self.fixture()
        key = self.key_record(plan, intent)
        reservation = self.reserve(plan, intent, key)
        self.assertEqual(reservation.transcript_sha256, hashlib.sha256(self.proof(plan, intent, key)).hexdigest())
        self.assertEqual(reservation.expires_at, intent['expiry'])
        with self.assertRaises(FrozenInstanceError):
            reservation.expires_at = 1200

    def test_same_nonce_has_one_slot_across_roles_and_accounts(self):
        plan, intent = self.fixture()
        original = self.reserve(plan, intent, self.key_record(plan, intent))
        self.subject['account_ref'] = 'e' * 64
        recovery, recovery_intent = self.fixture('request-recovery', 'recovery')
        changed = self.reserve(recovery, recovery_intent, self.key_record(recovery, recovery_intent))
        self.assertEqual(original.nonce_id, changed.nonce_id)
        self.assertNotEqual(original.transcript_sha256, changed.transcript_sha256)

    def test_membership_nonce_is_separate_from_login_and_changes_with_nonce(self):
        plan, intent = self.fixture()
        key = self.key_record(plan, intent)
        first = self.reserve(plan, intent, key)
        changed = self.reserve(plan, {**intent, 'nonce': 'e' * 64}, key)
        login_nonce_id = hashlib.sha256(
            b'I-MORTAL:ACCOUNT-AUTHENTICATION:INITIAL-LOGIN-NONCE:V1\x00' + bytes.fromhex(intent['nonce']),
        ).hexdigest()
        self.assertNotEqual(first.nonce_id, login_nonce_id)
        self.assertNotEqual(first.nonce_id, changed.nonce_id)

    def test_reservation_denies_expired_or_substituted_intent(self):
        plan, intent = self.fixture()
        key = self.key_record(plan, intent)
        with self.assertRaises(CustodyDenied):
            self.reserve(plan, intent, key, now=1060)
        with self.assertRaises(CustodyDenied):
            self.reserve(plan, {**intent, 'nonce': 'e' * 64}, key, expected_intent=intent)
