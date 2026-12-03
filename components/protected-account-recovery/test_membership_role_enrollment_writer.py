"""Public enrollment validation and the real production-denial guard."""

from dataclasses import replace
import hashlib
import json
import unittest
from unittest.mock import Mock

from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.treasury_jit_intent import parse_public_signing_intent
from imortal_custody.zk_authorization import parse_zk_statement
from membership_role_enrollment_writer import (
    MembershipEnrollmentStatements, _authorization_window, _bind_authorization_statements,
    _commit_role_event, _prepare_enrollment, _prepare_transition,
    change_membership_role_enrollment, enroll_initial_membership_role,
)
from membership_role_registry_journal import membership_role_slot
from test_membership_intent_binding import MembershipIntentTests


class MembershipRoleEnrollmentWriterTests(unittest.TestCase):
    def setUp(self):
        fixture = MembershipIntentTests()
        fixture.setUp()
        args = fixture.actor_proof_fixture()
        self.key = args['key_record']
        self.spki = args['enrolled_public_spki']

    def event(self, key=None, spki=None, issued_at=1000, expires_at=1050):
        return _prepare_enrollment(self.key if key is None else key, self.spki if spki is None else spki,
                                   issued_at=issued_at, expires_at=expires_at)

    def test_prepared_record_matches_read_slot_and_detaches_key_metadata(self):
        scope = {name: self.key[name] for name in ('account_ref', 'device_ref', 'registration_ref', 'role')}
        event = self.event()
        self.assertEqual(event, dict(protocol='imortal-membership-role-enrollment-v1',
                                     request_id=membership_role_slot(**scope), key_record=self.key,
                                     public_spki_hex=self.spki.hex(), status='active', issued_at=1000, expires_at=1050))
        self.key['role'] = 'recovery'
        self.assertEqual(event['key_record']['role'], 'device_linking')

    def test_rejects_non_membership_role_and_key_reuse(self):
        for changes in ({'role': 'account_authentication'}, {'authority_epoch': True},
                        {'original_anchor_fingerprint': self.key['key_fingerprint']},
                        {'authentication_key_fingerprint': self.key['key_fingerprint']}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.event(key={**self.key, **changes})

    def test_rejects_unknown_fields_and_wrong_fingerprint(self):
        for changes in ({'unexpected': 'public metadata'}, {'key_fingerprint': '9' * 64}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.event(key={**self.key, **changes})

    def test_malformed_public_key_denies_with_matching_digest(self):
        invalid = bytes(91)
        with self.assertRaises(ValueError):
            self.event(key={**self.key, 'key_fingerprint': hashlib.sha256(invalid).hexdigest()}, spki=invalid)

    def test_empty_or_untyped_validity_period_denies(self):
        for issued, expires in ((1000, 1000), (True, 1050), (1000, 2**63)):
            with self.subTest(issued=issued, expires=expires), self.assertRaises(ValueError):
                self.event(issued_at=issued, expires_at=expires)

    def test_real_gate_denies_before_clock_authority_or_journal_use(self):
        authority = Mock(side_effect=AssertionError('authority reached'))
        clock = Mock(side_effect=AssertionError('clock reached'))
        journal = Mock()
        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            enroll_initial_membership_role(
                journal=journal, expected_stream='1' * 64,
                key_record=self.key, public_spki=self.spki, issued_at=1000, expires_at=1050,
                authorize_enrollment=authority, trusted_clock=clock,
                statements=None,
                authorization_issued_at=1001, authorization_expires_at=1030,
            )
        authority.assert_not_called()
        clock.assert_not_called()
        self.assertEqual(journal.mock_calls, [])

    def replacement(self, **changes):
        spki = bytes.fromhex(
            '3059301306072a8648ce3d020106082a8648ce3d03010703420004'
            '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
            '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'
        )
        key = {**self.key, 'immutable_key_version_ref': 'e' * 64, 'authority_epoch': 4,
               'key_fingerprint': hashlib.sha256(spki).hexdigest(), **changes}
        return self.event(key=key, spki=spki, issued_at=1010, expires_at=1100)

    def test_rotation_advances_epoch_and_preserves_scope_slot(self):
        prior = self.event()
        replacement = self.replacement()
        expected, next_event = _prepare_transition(prior, replacement)
        self.assertEqual(expected, prior)
        self.assertIsNot(expected, prior)
        self.assertEqual(next_event['request_id'], prior['request_id'])
        self.assertEqual(next_event['key_record']['authority_epoch'], 4)

    def test_rotation_rejects_same_version_stale_epoch_and_scope_change(self):
        prior = self.event()
        for changes in ({'immutable_key_version_ref': self.key['immutable_key_version_ref']},
                        {'authority_epoch': self.key['authority_epoch']}, {'role': 'recovery'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                _prepare_transition(prior, self.replacement(**changes))
        reused = self.event(key={**self.key, 'immutable_key_version_ref': 'e' * 64, 'authority_epoch': 4})
        with self.assertRaises(ValueError):
            _prepare_transition(prior, reused)

    def test_revocation_preserves_slot_and_revoked_record_cannot_be_reused(self):
        prior = self.event()
        expected, revoked = _prepare_transition(prior, None)
        self.assertEqual(expected, prior)
        self.assertEqual(revoked, {**prior, 'status': 'revoked'})
        with self.assertRaises(ValueError):
            _prepare_transition(revoked, self.replacement())

    def test_real_gate_denies_change_before_clock_authority_or_journal_use(self):
        authority, clock, journal = Mock(), Mock(), Mock()
        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            change_membership_role_enrollment(
                journal=journal, expected_stream='1' * 64, previous=self.event(),
                authorization_issued_at=1010, authorization_expires_at=1030,
                authorize_enrollment=authority, trusted_clock=clock,
                statements=None,
            )
        authority.assert_not_called()
        clock.assert_not_called()
        self.assertEqual(journal.mock_calls, [])

    def test_authorization_window_is_exact_and_at_most_sixty_seconds(self):
        _authorization_window(1000, 1060)
        for window in ((1000, 1061), (1000, 1000), (1001, 1000), (True, 20), (0, 2**63)):
            with self.subTest(window=window), self.assertRaises(ValueError):
                _authorization_window(*window)

    def test_direct_commit_helper_denies_before_clock_authority_or_journal_use(self):
        authority, clock, journal = Mock(), Mock(), Mock()
        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            _commit_role_event(
                journal=journal, expected_stream=None, previous=None, replacement=None,
                authorize_enrollment=authority, trusted_clock=clock,
                statements=None,
                authorization_issued_at=None, authorization_expires_at=None,
            )
        authority.assert_not_called()
        clock.assert_not_called()
        self.assertEqual(journal.mock_calls, [])

    def statements(self):
        fixture = MembershipIntentTests()
        fixture.setUp()
        _, intent = fixture.fixture()
        jit = canonical(intent)
        zk = canonical({
            'protocol': 'imortal-zk-authorization-statement-v1',
            **dict.fromkeys(('tenant_commitment', 'account_commitment', 'device_identity_digest',
                             'session_commitment', 'event_id', 'key_fingerprint', 'policy_commitment',
                             'consent_commitment', 'nullifier', 'circuit_digest', 'verification_key_digest'), 'e' * 64),
            'operation_digest': intent['exact_operation_digest'],
            'jit_commitment': parse_public_signing_intent(jit, now=1010).digest(),
            **{name: intent[name] for name in ('audience', 'network', 'authority_epoch', 'issued_at', 'expiry')},
        })
        return intent, MembershipEnrollmentStatements(jit, jit, zk, zk)

    def bind(self, statements, intent, **changes):
        args = dict(operation=intent['exact_operation_digest'], issued_at=intent['issued_at'],
                    expires_at=intent['expiry'], now=1010)
        return _bind_authorization_statements(statements, **{**args, **changes})

    def test_public_statement_pair_binds_operation_and_exact_window(self):
        intent, statements = self.statements()
        self.assertEqual(self.bind(statements, intent), (
            parse_public_signing_intent(statements.jit, now=1010).digest(),
            parse_zk_statement(statements.zk, now=1010).digest(),
        ))

    def test_statements_for_another_operation_or_window_deny(self):
        intent, statements = self.statements()
        for changed in ({'operation': 'f' * 64}, {'issued_at': 1001}, {'expires_at': 1059}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.bind(statements, intent, **changed)

    def test_independent_jit_comparison_and_zk_commitment_deny_substitution(self):
        intent, statements = self.statements()
        substituted = replace(statements, jit=canonical({**intent, 'nonce': 'f' * 64}))
        with self.assertRaises(ValueError):
            self.bind(substituted, intent)
        zk = canonical({**json.loads(statements.zk), 'jit_commitment': 'f' * 64})
        with self.assertRaises(CustodyDenied):
            self.bind(replace(statements, zk=zk, expected_zk=zk), intent)

    def test_statement_pair_denies_at_exact_expiry(self):
        intent, statements = self.statements()
        with self.assertRaises(CustodyDenied):
            self.bind(statements, intent, now=intent['expiry'])
