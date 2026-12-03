"""Public-data tests for the deny-first legacy lifecycle reconciliation helper."""
import copy
import unittest

from imortal_custody.account_lifecycle_migration import (
    new_migration_pending_state,
    reconcile_migration_pending_state,
)
from imortal_custody.account_lifecycle_state import require_active_account_state
from imortal_custody.common import CustodyDenied


class AccountLifecycleMigrationTests(unittest.TestCase):
    _MISSING = object()
    account = '11' * 32
    request = '22' * 32
    commit = '33' * 32
    device_event = '44' * 32
    current_device_epoch = 7

    def pending(self):
        return new_migration_pending_state(account_ref=self.account,
            device_authorization_epoch=self.current_device_epoch, now=100)

    def reconcile(self, state=_MISSING, **changes):
        args = dict(expected_revision=1, expected_authorization_epoch=1,
                    reconciliation_request_ref=self.request,
                    profile_commit_ref=self.commit,
                    device_event_ref=self.device_event,
                    device_authorization_epoch=8, now=101)
        args.update(changes)
        if state is self._MISSING:
            state = self.pending()
        return reconcile_migration_pending_state(state, **args)

    def test_legacy_state_is_nonactive_and_reconciles_to_epoch_bound_state(self):
        pending = self.pending()
        self.assertEqual(pending['status'], 'migration_pending')
        before = copy.deepcopy(pending)
        active = self.reconcile(pending)
        self.assertEqual(pending, before)
        self.assertEqual(active['status'], 'active')
        self.assertEqual((active['revision'], active['authorization_epoch'],
                          active['device_authorization_epoch']), (2, 2, 8))
        self.assertEqual(active['registration_commit_ref'], self.commit)
        self.assertEqual(require_active_account_state(
            active, account_ref=self.account, authorization_epoch=2,
            device_authorization_epoch=8), active)

    def test_stale_counters_and_reversed_time_deny(self):
        for changes in (
                {'expected_revision': 2},
                {'expected_authorization_epoch': 2},
                {'device_authorization_epoch': self.current_device_epoch},
                {'device_authorization_epoch': self.current_device_epoch - 1},
                {'now': 99}):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.reconcile(**changes)

    def test_operation_and_evidence_references_must_be_distinct(self):
        for changes in (
                {'profile_commit_ref': self.request},
                {'device_event_ref': self.request},
                {'device_event_ref': self.commit},
                {'reconciliation_request_ref': self.account}):
            with self.subTest(changes=changes), self.assertRaises(CustodyDenied):
                self.reconcile(**changes)

    def test_malformed_state_denies(self):
        for bad in (
                None,
                {**self.pending(), 'status': 'active'},
                {**self.pending(), 'unexpected': True},
                {**self.pending(), 'account_ref': 'not-a-reference'},
                {**self.pending(), 'revision': True}):
            with self.subTest(bad=bad), self.assertRaises(CustodyDenied):
                self.reconcile(bad)

    def test_counter_exhaustion_denies_before_state_transition(self):
        state = self.pending()
        state['revision'] = 2**63 - 1
        with self.assertRaisesRegex(CustodyDenied,
                                    '^ACCOUNT_LIFECYCLE_COUNTER_EXHAUSTED$'):
            self.reconcile(state, expected_revision=2**63 - 1)
        state = self.pending()
        state['authorization_epoch'] = 2**63 - 1
        with self.assertRaisesRegex(CustodyDenied,
                                    '^ACCOUNT_LIFECYCLE_COUNTER_EXHAUSTED$'):
            self.reconcile(state, expected_authorization_epoch=2**63 - 1)


if __name__ == '__main__':
    unittest.main()
