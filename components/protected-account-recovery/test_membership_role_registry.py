"""Public fixtures for the protected membership-role lookup contract."""

import hashlib
import unittest
from unittest.mock import Mock

from imortal_custody.common import CustodyDenied, canonical
from membership_role_registry import MembershipRoleEnrollment, lookup_membership_role_key
from test_membership_intent_binding import MembershipIntentTests


class MembershipRoleRegistryTests(unittest.TestCase):
    def setUp(self):
        fixture = MembershipIntentTests()
        fixture.setUp()
        args = fixture.actor_proof_fixture()
        self.key = args['key_record']
        self.spki = args['enrolled_public_spki']
        self.row = dict(key_record=self.key, public_spki=self.spki,
                        status='active', issued_at=1001, expires_at=1050)
        self.read = Mock(return_value=self.row)
        self.clock = Mock(return_value=1010)
        self.args = dict(expected_raw=args['expected_raw'], subject=args['subject'],
                         plan=args['plan'], read_enrollment=self.read, trusted_clock=self.clock)

    def denied(self):
        with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ROLE_ENROLLMENT_DENIED_OR_UNCERTAIN$'):
            lookup_membership_role_key(**self.args)

    def test_lookup_binds_exact_role_and_returns_immutable_public_record(self):
        expected = canonical(self.key)
        result = lookup_membership_role_key(**self.args)
        self.read.assert_called_once_with(**{name: self.key[name] for name in (
            'account_ref', 'device_ref', 'registration_ref', 'role',
            'immutable_key_version_ref', 'authority_epoch',
        )})
        self.key['role'] = 'recovery'
        self.assertEqual(result, MembershipRoleEnrollment(expected, self.spki, 1050))

    def test_invalid_request_denies_before_registry_lookup(self):
        self.args['plan'] = {**self.args['plan'], 'revision': 8}
        self.denied()
        self.read.assert_not_called()

    def test_revoked_unavailable_or_unexpected_record_denies(self):
        for row in (None, {**self.row, 'status': 'revoked'}, {**self.row, 'extra': True}):
            with self.subTest(row=row):
                self.read.return_value = row
                self.denied()

    def test_rejects_role_epoch_and_public_key_substitution(self):
        for key in ({'role': 'recovery'}, {'authority_epoch': 4}, {'key_fingerprint': '9' * 64},
                    {'authentication_key_fingerprint': self.key['key_fingerprint']}):
            with self.subTest(key=key):
                self.read.return_value = {**self.row, 'key_record': {**self.key, **key}}
                self.denied()

    def test_clock_rollback_or_expiry_during_lookup_denies(self):
        for after in (1009, 1050, True):
            with self.subTest(after=after):
                self.clock.side_effect = (1010, after)
                self.denied()

    def test_malformed_public_key_denies_even_when_fingerprint_matches(self):
        invalid = bytes(91)
        self.read.return_value = {
            **self.row, 'public_spki': invalid,
            'key_record': {**self.key, 'key_fingerprint': hashlib.sha256(invalid).hexdigest()},
        }
        self.denied()

    def test_enrollment_cannot_extend_intent_deadline(self):
        self.read.return_value = {**self.row, 'expires_at': 1200}
        self.assertEqual(lookup_membership_role_key(**self.args).expires_at, 1060)
        self.clock.side_effect = (1010, 1060)
        self.denied()
