"""Pure public-data tests for the pending account lifecycle state machine."""
import copy
import unittest

from imortal_custody.account_lifecycle_state import (
    REQUIRED_REVOCATIONS,
    begin_account_deletion,
    begin_account_recovery,
    complete_account_recovery,
    complete_account_deletion,
    describe_account_deletion,
    new_active_account_state,
    record_account_revocation,
    require_active_account_state,
)
from imortal_custody.common import CustodyDenied, digest


class AccountLifecycleStateTests(unittest.TestCase):
    account = '11' * 32
    request = '22' * 32
    auth = '33' * 32
    receipt = '44' * 32
    registration_commit = '88' * 32

    def active(self):
        return new_active_account_state(account_ref=self.account,
            registration_commit_ref=self.registration_commit,
            device_authorization_epoch=1, now=100)

    def pending(self):
        return begin_account_deletion(
            self.active(), expected_revision=1, expected_epoch=1, expected_device_epoch=1,
            deletion_request_ref=self.request, authorization_receipt_ref=self.auth, now=101)

    def describe_deletion(self, state=None, **changes):
        fields = dict(challenge_ref=self.request, owner_device_ref=self.auth,
                      session_binding_ref=self.receipt, issued_at=100,
                      expires_at=160, now=101)
        return describe_account_deletion(self.active() if state is None else state,
                                         **(fields | changes))

    def test_deletion_intent_binds_every_authorization_field(self):
        expected = digest({
            'protocol': 'imortal-account-deletion-intent-v1',
            'account_ref': self.account,
            'registration_commit_ref': self.registration_commit,
            'lifecycle_revision': 1,
            'authorization_epoch': 1,
            'device_authorization_epoch': 1,
            'challenge_ref': self.request,
            'owner_device_ref': self.auth,
            'session_binding_ref': self.receipt,
            'issued_at': 100,
            'expires_at': 160,
            'required_revocations': list(REQUIRED_REVOCATIONS),
        })
        self.assertEqual(self.describe_deletion(), expected)
        self.assertEqual(self.describe_deletion(now=159), expected)
        for field in ('account_ref', 'registration_commit_ref', 'revision',
                      'authorization_epoch', 'device_authorization_epoch'):
            with self.subTest(field=field):
                state = self.active()
                state[field] = '55' * 32 if field.endswith('_ref') else state[field] + 1
                self.assertNotEqual(self.describe_deletion(state), expected)
        for field, value in (('challenge_ref', '55' * 32), ('owner_device_ref', '55' * 32),
                             ('session_binding_ref', '55' * 32), ('issued_at', 101),
                             ('expires_at', 159)):
            with self.subTest(field=field):
                self.assertNotEqual(self.describe_deletion(**{field: value}), expected)

    def test_deletion_intent_rejects_pending_and_inexact_time(self):
        for state in (self.pending(), self.recovery_pending()):
            with self.assertRaises(CustodyDenied):
                self.describe_deletion(state)
        for changes in (dict(issued_at=99), dict(issued_at=102), dict(now=160),
                        dict(expires_at=161), dict(now=True)):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.describe_deletion(**changes)

    def test_deletion_intent_rejects_reference_aliases_and_prior_recovery_challenge(self):
        for changes in (dict(challenge_ref=self.account), dict(owner_device_ref=self.receipt),
                        dict(session_binding_ref='0' * 64), dict(challenge_ref='invalid')):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.describe_deletion(**changes)
        recovered = complete_account_recovery(
            self.recovery_pending(), recovery_request_ref=self.request,
            device_event_ref='77' * 32, device_authorization_epoch=2, now=102)
        with self.assertRaises(CustodyDenied):
            self.describe_deletion(recovered, issued_at=102, now=103)

    def recovery_pending(self):
        return begin_account_recovery(
            self.active(), expected_revision=1, expected_epoch=1,
            expected_device_epoch=1, recovery_request_ref=self.request,
            authorization_receipt_ref=self.auth, now=101)

    def test_recovery_fences_access_and_requires_exact_current_epochs(self):
        source = self.active()
        before = copy.deepcopy(source)
        for revision, epoch, device_epoch, now in (
                (2, 1, 1, 101), (1, 2, 1, 101), (1, 1, 2, 101), (1, 1, 1, 99)):
            with self.assertRaises(CustodyDenied):
                begin_account_recovery(source, expected_revision=revision,
                    expected_epoch=epoch, expected_device_epoch=device_epoch,
                    recovery_request_ref=self.request,
                    authorization_receipt_ref=self.auth, now=now)
        with self.assertRaises(CustodyDenied):
            begin_account_recovery(source, expected_revision=1, expected_epoch=1,
                expected_device_epoch=1, recovery_request_ref=self.request,
                authorization_receipt_ref=self.request, now=101)
        self.assertEqual(source, before)

        pending = self.recovery_pending()
        self.assertEqual(pending['status'], 'recovery_pending')
        self.assertEqual((pending['revision'], pending['authorization_epoch'],
                          pending['device_authorization_epoch']), (2, 2, 1))
        with self.assertRaises(CustodyDenied):
            require_active_account_state(pending, account_ref=self.account,
                authorization_epoch=2, device_authorization_epoch=1)
        with self.assertRaises(CustodyDenied):
            begin_account_deletion(pending, expected_revision=2, expected_epoch=2,
                expected_device_epoch=1,
                deletion_request_ref='66' * 32, authorization_receipt_ref=self.auth, now=102)

    def test_recovery_reopens_only_after_same_request_newer_device_event_readback(self):
        pending = self.recovery_pending()
        for request, device_event, device_epoch, now in (
                ('66' * 32, '77' * 32, 2, 102),
                (self.request, '77' * 32, 1, 102),
                (self.request, '77' * 32, 2, 100),
                (self.request, self.auth, 2, 102)):
            with self.assertRaises(CustodyDenied):
                complete_account_recovery(pending, recovery_request_ref=request,
                    device_event_ref=device_event, device_authorization_epoch=device_epoch,
                    now=now)
        active = complete_account_recovery(pending, recovery_request_ref=self.request,
            device_event_ref='77' * 32, device_authorization_epoch=2, now=102)
        self.assertEqual(active['status'], 'active')
        self.assertEqual((active['revision'], active['authorization_epoch'],
                          active['device_authorization_epoch']), (3, 2, 2))
        self.assertEqual(active['last_recovery_device_event_ref'], '77' * 32)
        self.assertIsNone(active['recovery_request_ref'])
        self.assertIsNone(active['recovery_authorization_ref'])
        self.assertEqual(require_active_account_state(active, account_ref=self.account,
            authorization_epoch=2, device_authorization_epoch=2), active)
        for replayed_device_event in ('77' * 32, self.request):
            repeated = begin_account_recovery(active, expected_revision=3, expected_epoch=2,
                expected_device_epoch=2, recovery_request_ref='66' * 32,
                authorization_receipt_ref='55' * 32, now=104)
            with self.assertRaises(CustodyDenied):
                complete_account_recovery(repeated, recovery_request_ref='66' * 32,
                    device_event_ref=replayed_device_event, device_authorization_epoch=3, now=105)
        self.assertEqual(complete_account_recovery(active, recovery_request_ref=self.request,
            device_event_ref='77' * 32, device_authorization_epoch=2, now=103), active)
        for replayed_request in (self.request, '77' * 32):
            with self.assertRaises(CustodyDenied):
                begin_account_recovery(active, expected_revision=3, expected_epoch=2,
                    expected_device_epoch=2, recovery_request_ref=replayed_request,
                    authorization_receipt_ref='55' * 32, now=104)
        for replayed_authorization in (self.request, '77' * 32):
            with self.assertRaises(CustodyDenied):
                begin_account_recovery(active, expected_revision=3, expected_epoch=2,
                    expected_device_epoch=2, recovery_request_ref='66' * 32,
                    authorization_receipt_ref=replayed_authorization, now=104)
        with self.assertRaises(CustodyDenied):
            complete_account_recovery(active, recovery_request_ref='66' * 32,
                device_event_ref='77' * 32, device_authorization_epoch=2, now=103)

    def test_active_state_requires_exact_current_epoch(self):
        state = self.active()
        self.assertEqual(require_active_account_state(state, account_ref=self.account,
            authorization_epoch=1, device_authorization_epoch=1), state)
        with self.assertRaises(CustodyDenied):
            require_active_account_state(state, account_ref=self.account,
                authorization_epoch=2, device_authorization_epoch=1)
        with self.assertRaises(CustodyDenied):
            require_active_account_state(state, account_ref=self.account,
                authorization_epoch=1, device_authorization_epoch=2)
        with self.assertRaises(CustodyDenied):
            require_active_account_state(state, account_ref='55' * 32,
                authorization_epoch=1, device_authorization_epoch=1)
        with self.assertRaises(CustodyDenied):
            new_active_account_state(account_ref=self.account,
                registration_commit_ref=None, device_authorization_epoch=1, now=100)
        with self.assertRaises(CustodyDenied):
            new_active_account_state(account_ref=self.account,
                registration_commit_ref=self.registration_commit,
                device_authorization_epoch=0, now=100)

    def test_begin_deletion_fences_access_and_advances_epoch_once(self):
        state = self.pending()
        self.assertEqual(state['status'], 'deletion_pending')
        self.assertEqual((state['revision'], state['authorization_epoch']), (2, 2))
        self.assertEqual(state['required_revocations'], list(REQUIRED_REVOCATIONS))
        with self.assertRaises(CustodyDenied):
            require_active_account_state(state, account_ref=self.account,
                authorization_epoch=2, device_authorization_epoch=1)
        with self.assertRaises(CustodyDenied):
            begin_account_deletion(state, expected_revision=2, expected_epoch=2,
                expected_device_epoch=1,
                deletion_request_ref='66' * 32, authorization_receipt_ref=self.auth, now=102)
        with self.assertRaises(CustodyDenied):
            begin_account_deletion(self.active(), expected_revision=1, expected_epoch=1,
                expected_device_epoch=1,
                deletion_request_ref=self.request, authorization_receipt_ref=self.request, now=101)
        with self.assertRaises(CustodyDenied):
            begin_account_deletion(self.active(), expected_revision=1, expected_epoch=1,
                expected_device_epoch=2, deletion_request_ref=self.request,
                authorization_receipt_ref=self.auth, now=101)

    def test_stale_or_reversed_deletion_request_is_denied_without_mutating_input(self):
        source = self.active()
        before = copy.deepcopy(source)
        for revision, epoch, now in ((2, 1, 101), (1, 2, 101), (1, 1, 99)):
            with self.assertRaises(CustodyDenied):
                begin_account_deletion(source, expected_revision=revision, expected_epoch=epoch,
                    expected_device_epoch=1,
                    deletion_request_ref=self.request, authorization_receipt_ref=self.auth, now=now)
        self.assertEqual(source, before)

    def test_each_revocation_requires_exact_request_and_known_domain(self):
        state = self.pending()
        with self.assertRaises(CustodyDenied):
            record_account_revocation(state, deletion_request_ref='66' * 32,
                domain=REQUIRED_REVOCATIONS[0], receipt_ref=self.receipt, now=102)
        with self.assertRaises(CustodyDenied):
            record_account_revocation(state, deletion_request_ref=self.request,
                domain='unknown', receipt_ref=self.receipt, now=102)
        state = record_account_revocation(state, deletion_request_ref=self.request,
            domain=REQUIRED_REVOCATIONS[0], receipt_ref=self.receipt, now=102)
        with self.assertRaises(CustodyDenied):
            record_account_revocation(state, deletion_request_ref=self.request,
                domain=REQUIRED_REVOCATIONS[1], receipt_ref=self.receipt, now=103)

        class HostileDomain(str):
            def __eq__(self, other):
                raise AssertionError('hostile comparison must not run')
            __hash__ = str.__hash__

        with self.assertRaises(CustodyDenied):
            record_account_revocation(state, deletion_request_ref=self.request,
                domain=HostileDomain('account_sessions'), receipt_ref=self.receipt, now=102)

    def test_receipts_are_idempotent_but_conflicting_replay_denies(self):
        state = self.pending()
        state = record_account_revocation(state, deletion_request_ref=self.request,
            domain=REQUIRED_REVOCATIONS[0], receipt_ref=self.receipt, now=102)
        self.assertEqual(record_account_revocation(state, deletion_request_ref=self.request,
            domain=REQUIRED_REVOCATIONS[0], receipt_ref=self.receipt, now=103), state)
        with self.assertRaises(CustodyDenied):
            record_account_revocation(state, deletion_request_ref=self.request,
                domain=REQUIRED_REVOCATIONS[0], receipt_ref='55' * 32, now=103)

    def test_deletion_cannot_complete_until_every_domain_receipt_is_present(self):
        state = self.pending()
        with self.assertRaises(CustodyDenied):
            complete_account_deletion(state, deletion_request_ref=self.request,
                final_readback_ref='77' * 32, now=102)
        for index, domain in enumerate(REQUIRED_REVOCATIONS, start=1):
            state = record_account_revocation(state, deletion_request_ref=self.request,
                domain=domain, receipt_ref=f'{index:064x}', now=101 + index)
        with self.assertRaises(CustodyDenied):
            complete_account_deletion(state, deletion_request_ref=self.request,
                final_readback_ref=f'{1:064x}', now=110)
        deleted = complete_account_deletion(state, deletion_request_ref=self.request,
            final_readback_ref='77' * 32, now=110)
        self.assertEqual(deleted['status'], 'deleted')
        self.assertEqual(deleted['authorization_epoch'], 2)
        self.assertEqual(len(deleted['tombstone_ref']), 64)
        with self.assertRaises(CustodyDenied):
            require_active_account_state(deleted, account_ref=self.account,
                authorization_epoch=2, device_authorization_epoch=8)

    def test_malformed_state_and_counter_overflow_deny(self):
        bad = self.active(); bad['status'] = 'unknown'
        with self.assertRaises(CustodyDenied):
            require_active_account_state(bad, account_ref=self.account, authorization_epoch=1,
                                         device_authorization_epoch=1)
        aliased_recovery = self.active()
        aliased_recovery['last_recovery_device_event_ref'] = self.request
        aliased_recovery['last_recovery_request_ref'] = self.request
        with self.assertRaises(CustodyDenied):
            require_active_account_state(aliased_recovery, account_ref=self.account,
                authorization_epoch=1, device_authorization_epoch=1)
        completed = complete_account_recovery(self.recovery_pending(),
            recovery_request_ref=self.request, device_event_ref='77' * 32,
            device_authorization_epoch=2, now=102)
        for field, reused in (('recovery_request_ref', self.request),
                              ('recovery_authorization_ref', '77' * 32)):
            aliased_pending = begin_account_recovery(completed, expected_revision=3,
                expected_epoch=2, expected_device_epoch=2,
                recovery_request_ref='66' * 32, authorization_receipt_ref='55' * 32, now=104)
            aliased_pending[field] = reused
            with self.assertRaises(CustodyDenied):
                require_active_account_state(aliased_pending, account_ref=self.account,
                    authorization_epoch=3, device_authorization_epoch=2)
        duplicate = self.pending()
        duplicate['revocation_receipts'] = {
            REQUIRED_REVOCATIONS[0]: self.receipt,
            REQUIRED_REVOCATIONS[1]: self.receipt,
        }
        with self.assertRaises(CustodyDenied):
            complete_account_deletion(duplicate, deletion_request_ref=self.request,
                final_readback_ref='77' * 32, now=102)
        exhausted = self.active(); exhausted['revision'] = 2**63 - 1
        with self.assertRaises(CustodyDenied):
            begin_account_deletion(exhausted, expected_revision=2**63 - 1, expected_epoch=1,
                expected_device_epoch=1,
                deletion_request_ref=self.request, authorization_receipt_ref=self.auth, now=101)


if __name__ == '__main__':
    unittest.main()
