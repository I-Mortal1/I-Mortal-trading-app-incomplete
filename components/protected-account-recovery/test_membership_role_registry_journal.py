"""Exercise a membership-role read boundary with a disposable anchored journal."""

import unittest

from imortal_custody.common import CustodyDenied, canonical
from membership_role_registry import MembershipRoleEnrollment, lookup_membership_role_key
from membership_role_registry_journal import AnchoredMembershipRoleRegistry, membership_role_slot
from test_membership_intent_binding import MembershipIntentTests
from test_membership_replay_checkpoint import _STREAM
from test_membership_replay_sqlite_checkpoint import MembershipReplaySQLiteCheckpointTests


class MembershipRoleRegistryJournalTests(unittest.TestCase):
    open = MembershipReplaySQLiteCheckpointTests.open

    def setUp(self):
        MembershipReplaySQLiteCheckpointTests.setUp(self)
        fixture = MembershipIntentTests()
        fixture.setUp()
        args = fixture.actor_proof_fixture()
        self.key = args['key_record']
        self.spki = args['enrolled_public_spki']
        self.scope = {name: self.key[name] for name in ('account_ref', 'device_ref', 'registration_ref', 'role')}
        self.query = {**self.scope, 'immutable_key_version_ref': self.key['immutable_key_version_ref'],
                      'authority_epoch': self.key['authority_epoch']}
        self.binding = {name: args[name] for name in ('expected_raw', 'subject', 'plan')}
        self.event = dict(protocol='imortal-membership-role-enrollment-v1',
                          request_id=membership_role_slot(**self.scope), key_record=self.key,
                          public_spki_hex=self.spki.hex(), status='active', issued_at=1000, expires_at=1050)
        self.journal._append(lambda _rows: self.event)
        self.registry = AnchoredMembershipRoleRegistry(journal=self.journal, expected_stream=_STREAM)

    def deny(self, **updates):
        with self.assertRaisesRegex(CustodyDenied, '^MEMBERSHIP_ROLE_REGISTRY_DENIED_OR_UNCERTAIN$'):
            self.registry.read_enrollment(**{**self.query, **updates})

    def test_current_anchored_record_feeds_the_protected_lookup(self):
        self.assertEqual(lookup_membership_role_key(
            **self.binding, read_enrollment=self.registry.read_enrollment, trusted_clock=lambda: 1010,
        ), MembershipRoleEnrollment(canonical(self.key), self.spki, 1050))
        self.assertEqual(self.transport.head['sequence'], 1)

    def test_new_key_version_and_epoch_replace_the_same_slot(self):
        replacement = {'immutable_key_version_ref': 'e' * 64, 'authority_epoch': 4}
        updated_key = {**self.key, **replacement}
        self.journal._append(lambda _rows: {**self.event, 'key_record': updated_key})
        self.deny()
        self.deny(immutable_key_version_ref=replacement['immutable_key_version_ref'])
        self.deny(authority_epoch=replacement['authority_epoch'])
        self.assertEqual(self.registry.read_enrollment(**{**self.query, **replacement})['key_record'], updated_key)

    def test_revoked_record_remains_unavailable_after_reopen(self):
        self.journal._append(lambda _rows: {**self.event, 'status': 'revoked'})
        self.journal.close()
        self.open()
        self.registry = AnchoredMembershipRoleRegistry(journal=self.journal, expected_stream=_STREAM)
        self.deny()
        self.assertEqual(self.transport.head['sequence'], 2)

    def test_stale_checkpoint_denies_the_local_record(self):
        self.transport.head = {'sequence': 0, 'head': '0' * 64}
        self.deny()
