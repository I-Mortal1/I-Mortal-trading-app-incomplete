"""Public driver doubles for the v3 lifecycle read boundary."""
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from imortal_custody.account_lifecycle_postgres import (
    AccountDeletionPostgresFinalizer,
    AccountDeletionPostgresRevocationRecorder,
    AccountDeletionRevocation,
    AccountLifecyclePostgresReader,
    AccountLifecycleSnapshot,
    bind_account_deletion_revocation,
    describe_account_deletion_completion,
    describe_account_deletion_start,
)
from imortal_custody.account_lifecycle_state import (
    REQUIRED_REVOCATIONS, describe_account_deletion, new_active_account_state,
)
from imortal_custody.common import CustodyDenied, digest


class Driver:
    def __init__(self, rows, *, status=0, commit_fails=False):
        self.rows = rows
        self.info = SimpleNamespace(transaction_status=status)
        self.commit_fails = commit_fails
        self.calls = []

    @contextmanager
    def transaction(self):
        self.info.transaction_status = 2
        try:
            yield
            if self.commit_fails:
                raise OSError('internal driver details')
        finally:
            self.info.transaction_status = 0

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        return self

    def fetchmany(self, limit):
        if limit != 2:
            raise ValueError('unexpected row limit')
        return self.rows


class DeletionDriver(Driver):
    def __init__(self, lifecycle, revocations, **kwargs):
        super().__init__(lifecycle, **kwargs)
        self.revocations = revocations

    def fetchmany(self, limit):
        if 'read_deletion_v3' in self.calls[-1][0]:
            if limit != len(REQUIRED_REVOCATIONS) + 1:
                raise ValueError('unexpected deletion row limit')
            return self.revocations
        return super().fetchmany(limit)


class AccountLifecyclePostgresReaderTests(unittest.TestCase):
    account = '11' * 32
    commit = '22' * 32
    expected = AccountLifecycleSnapshot(account, 'active', 4, 3, 2, 100, commit, None, None)
    row = (bytes.fromhex(account), 'active', 4, 3, 2, 100, bytes.fromhex(commit), None, None)

    def test_committed_projection_matches_independent_expectation(self):
        driver = Driver([self.row])
        reader = AccountLifecyclePostgresReader(connection=driver)
        self.assertEqual(reader.read_current(expected=self.expected), self.expected)
        self.assertIn('READ ONLY', driver.calls[0][0])
        self.assertEqual(driver.calls[1][1], (self.account,))
        self.assertEqual(driver.calls[2][1], (bytes.fromhex(self.account),))

    def test_missing_duplicate_stale_and_malformed_rows_deny(self):
        cases = (
            [], [self.row, self.row], [self.row[:4] + (1,) + self.row[5:]],
            [self.row[:2] + (True,) + self.row[3:]], [list(self.row)],
            [(bytes(32), *self.row[1:])],
        )
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_LIFECYCLE_READ_DENIED$'):
                AccountLifecyclePostgresReader(connection=Driver(rows)).read_current(expected=self.expected)

    def test_ambient_transaction_denies_before_sql(self):
        driver = Driver([self.row], status=2)
        with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_LIFECYCLE_READ_DENIED$'):
            AccountLifecyclePostgresReader(connection=driver).read_current(expected=self.expected)
        self.assertEqual(driver.calls, [])

    def test_commit_failure_denies_with_fixed_code(self):
        driver = Driver([self.row], commit_fails=True)
        with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_LIFECYCLE_READ_DENIED$'):
            AccountLifecyclePostgresReader(connection=driver).read_current(expected=self.expected)


class AccountDeletionPostgresReaderTests(unittest.TestCase):
    operation = '33' * 32
    request = '44' * 32
    authorization = '55' * 32
    final = '66' * 32
    tombstone = '77' * 32
    domains = sorted(REQUIRED_REVOCATIONS)
    pending = AccountLifecycleSnapshot('11' * 32, 'deletion_pending', 5, 4, 3,
                                      100, '22' * 32, operation, None)

    def fixture(self, *, terminal=False, **kwargs):
        state = (replace(self.pending, status='deleted', revision=6, updated_at=120,
                         tombstone_ref=self.tombstone) if terminal else self.pending)
        ref = lambda value: bytes.fromhex(value) if value is not None else None
        lifecycle = (ref(state.account_ref), state.status, state.revision, state.authorization_epoch,
                     state.device_authorization_epoch, state.updated_at, ref(state.registration_commit_ref),
                     ref(state.current_operation_ref), ref(state.tombstone_ref))
        final = self.final if terminal else None
        header = (*lifecycle[1:5], ref(self.authorization), ref(final), ref(state.tombstone_ref))
        rows = [(*header, domain, bytes([160 + i]) * 32, bytes([100 + i]) * 32, 110 + i)
                for i, domain in enumerate(self.domains)]
        if not terminal:
            rows[-1] = (*rows[-1][:8], None, None, None)
        return DeletionDriver([lifecycle], rows, **kwargs), dict(
            expected=state, request_ref=self.request, authorization_receipt_ref=self.authorization,
            final_readback_ref=final,
        )

    def test_partial_and_terminal_rows_use_one_scoped_read_only_snapshot(self):
        for terminal in (False, True):
            with self.subTest(terminal=terminal):
                driver, expected = self.fixture(terminal=terminal)
                rows = AccountLifecyclePostgresReader(connection=driver).read_deletion(**expected)
                self.assertEqual([row.domain for row in rows], self.domains)
                self.assertEqual(sum(row.receipt_ref is not None for row in rows), 7 if terminal else 6)
                self.assertEqual(rows[0], AccountDeletionRevocation(self.domains[0], 'a0' * 32, '64' * 32, 110))
                self.assertIn('REPEATABLE READ READ ONLY', driver.calls[0][0])
                self.assertEqual(driver.calls[1][1], (self.pending.account_ref,))
                self.assertEqual(driver.calls[-1][1],
                                 tuple(map(bytes.fromhex, (self.pending.account_ref, self.operation, self.request))))

    def test_rejects_mismatched_lifecycle_before_reading_revocations(self):
        driver, expected = self.fixture()
        driver.rows[0] = (*driver.rows[0][:5], 101, *driver.rows[0][6:])
        with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_DELETION_READ_DENIED$'):
            AccountLifecyclePostgresReader(connection=driver).read_deletion(**expected)
        self.assertEqual(len(driver.calls), 3)

    def test_rejects_substituted_metadata_duplicate_and_missing_receipts(self):
        for column, value in ((2, True), (4, b'5' * 32), (5, b'6' * 32), (6, b'7' * 32),
                              (7, self.domains[1]), (8, bytes([161]) * 32), (9, None), (10, 121)):
            with self.subTest(column=column):
                driver, expected = self.fixture(terminal=True)
                row = driver.revocations[0]
                driver.revocations[0] = (*row[:column], value, *row[column + 1:])
                with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_DELETION_READ_DENIED$'):
                    AccountLifecyclePostgresReader(connection=driver).read_deletion(**expected)
        driver, expected = self.fixture()
        driver.revocations.pop()
        with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_DELETION_READ_DENIED$'):
            AccountLifecyclePostgresReader(connection=driver).read_deletion(**expected)

    def test_rejects_invalid_expected_refs_and_failed_transaction(self):
        driver, expected = self.fixture()
        expected['request_ref'] = self.operation
        with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_DELETION_READ_DENIED$'):
            AccountLifecyclePostgresReader(connection=driver).read_deletion(**expected)
        self.assertEqual(driver.calls, [])
        driver, expected = self.fixture(commit_fails=True)
        with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_DELETION_READ_DENIED$'):
            AccountLifecyclePostgresReader(connection=driver).read_deletion(**expected)


class AccountDeletionWritePlanTests(unittest.TestCase):
    def fixture(self, *, revision=4, epoch=3):
        state = new_active_account_state(account_ref='11' * 32, registration_commit_ref='22' * 32,
                                         device_authorization_epoch=2, now=100)
        state.update(revision=revision, authorization_epoch=epoch)
        expected = AccountLifecycleSnapshot('11' * 32, 'active', revision, epoch, 2, 100,
                                            '22' * 32, None, None)
        binding = dict(challenge_ref='33' * 32, owner_device_ref='44' * 32,
                       session_binding_ref='55' * 32, issued_at=101, expires_at=160)
        request = describe_account_deletion(state, **binding, now=102)
        return dict(state=state, expected=expected, **binding, request_ref=request,
                    authorization_receipt_ref='66' * 32, write_at=102)

    def test_derives_exact_pending_snapshot_and_stable_operation(self):
        inputs = self.fixture()
        plan = describe_account_deletion_start(**inputs)
        operation = digest({'protocol': 'imortal-account-deletion-operation-v1',
                            'account_ref': '11' * 32, 'request_ref': inputs['request_ref']})
        self.assertEqual(plan.request_ref, inputs['request_ref'])
        self.assertEqual(plan.authorization_receipt_ref, '66' * 32)
        self.assertEqual(plan.expected_active, inputs['expected'])
        self.assertEqual(plan.expected_pending, AccountLifecycleSnapshot(
            '11' * 32, 'deletion_pending', 5, 4, 2, 102, '22' * 32, operation, None,
        ))
        self.assertEqual(describe_account_deletion_start(**inputs), plan)
        self.assertEqual(inputs['state']['status'], 'active')

    def test_denies_substituted_request_device_session_and_state(self):
        inputs = self.fixture()
        for changes in (dict(request_ref='77' * 32), dict(owner_device_ref='77' * 32),
                        dict(session_binding_ref='77' * 32),
                        dict(expected=replace(inputs['expected'], device_authorization_epoch=3)),
                        dict(authorization_receipt_ref=inputs['challenge_ref'])):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_DELETION_START_BINDING_DENIED$'):
                    describe_account_deletion_start(**(inputs | changes))

    def test_denies_expired_or_exhausted_plan(self):
        cases = (self.fixture() | {'write_at': 160}, self.fixture(revision=2**63 - 2),
                 self.fixture(epoch=2**63 - 1))
        for inputs in cases:
            with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_DELETION_START_BINDING_DENIED$'):
                describe_account_deletion_start(**inputs)


class AccountDeletionRevocationBindingTests(unittest.TestCase):
    def fixture(self):
        state = AccountDeletionPostgresReaderTests.pending
        return dict(pending=state, request_ref='44' * 32, authorization_receipt_ref='55' * 32,
                    domain='cex_connections', receipt_ref='66' * 32, scope_digest='77' * 32,
                    evidence_digest='88' * 32, observed_at=104, record_at=108)

    def test_exact_canonical_receipt(self):
        inputs = self.fixture()
        state = inputs.pop('pending')
        expected = digest(dict(
            protocol='imortal-account-deletion-revocation-receipt-v1',
            account_ref=state.account_ref, registration_commit_ref=state.registration_commit_ref,
            operation_ref=state.current_operation_ref, lifecycle_revision=state.revision,
            authorization_epoch=state.authorization_epoch, device_authorization_epoch=state.device_authorization_epoch,
            deletion_started_at=state.updated_at, **inputs,
        ))
        self.assertEqual(bind_account_deletion_revocation(pending=state, **inputs),
                         AccountDeletionRevocation('cex_connections', '66' * 32, expected, 108))

    def test_substituted_domain_scope_evidence_and_epochs_change_binding(self):
        inputs = self.fixture()
        expected = bind_account_deletion_revocation(**inputs).receipt_digest
        changes = (
            dict(domain='dex_connections'), dict(scope_digest='ab' * 32),
            dict(evidence_digest='ab' * 32), dict(request_ref='ab' * 32),
            dict(authorization_receipt_ref='ab' * 32), dict(record_at=109),
            dict(pending=replace(inputs['pending'], current_operation_ref='ab' * 32)),
            dict(pending=replace(inputs['pending'], authorization_epoch=7)),
        )
        for change in changes:
            with self.subTest(change=change):
                self.assertNotEqual(bind_account_deletion_revocation(**(inputs | change)).receipt_digest,
                                    expected)

    def test_denies_nonpending_malformed_or_aliased_evidence(self):
        inputs = self.fixture()
        active = AccountLifecyclePostgresReaderTests.expected
        for changes in (dict(pending=active), dict(domain='unknown'), dict(observed_at=99),
                        dict(observed_at=109), dict(record_at=True), dict(evidence_digest='0' * 64),
                        dict(receipt_ref=inputs['request_ref']), dict(scope_digest=inputs['evidence_digest'])):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(CustodyDenied, '^ACCOUNT_DELETION_REVOCATION_BINDING_DENIED$'):
                    bind_account_deletion_revocation(**(inputs | changes))


class AccountDeletionCompletionTests(unittest.TestCase):
    def fixture(self):
        pending = AccountDeletionPostgresReaderTests.pending
        receipts = tuple(AccountDeletionRevocation(domain, bytes([160 + index]).hex() * 32,
                                                   bytes([180 + index]).hex() * 32, 110 + index)
                         for index, domain in enumerate(REQUIRED_REVOCATIONS))
        return dict(pending=pending, request_ref='44' * 32, authorization_receipt_ref='55' * 32,
                    independent_readback_ref='66' * 32, observed_revocations=receipts,
                    verified_revocations=receipts, completed_at=120)

    def test_derives_terminal_snapshot_independent_of_receipt_order(self):
        inputs = self.fixture()
        plan = describe_account_deletion_completion(**inputs)
        reordered = inputs | {'observed_revocations': tuple(reversed(inputs['observed_revocations']))}
        self.assertEqual(describe_account_deletion_completion(**reordered), plan)
        self.assertEqual(plan.expected_deleted, replace(
            inputs['pending'], status='deleted', revision=6, updated_at=120,
            tombstone_ref=digest(dict(protocol='imortal-account-deletion-sql-tombstone-v1',
                                      account_ref=inputs['pending'].account_ref,
                                      operation_ref=inputs['pending'].current_operation_ref,
                                      final_readback_ref=plan.final_readback_ref)),
        ))
        alternate = describe_account_deletion_completion(**(inputs | {'independent_readback_ref': '77' * 32}))
        self.assertNotEqual(alternate.final_readback_ref, plan.final_readback_ref)

    def test_rejects_missing_partial_or_substituted_receipts(self):
        inputs = self.fixture()
        first, *rest = inputs['observed_revocations']
        for rows in (tuple(rest), (first, first, *rest[1:]),
                     (replace(first, receipt_ref=None), *rest),
                     (replace(first, receipt_digest='88' * 32), *rest),
                     (replace(first, completed_at=111), *rest)):
            with self.subTest(rows=rows), self.assertRaisesRegex(CustodyDenied,
                                                                'ACCOUNT_DELETION_COMPLETION_BINDING_DENIED'):
                describe_account_deletion_completion(**(inputs | {'observed_revocations': rows}))

    def test_rejects_aliased_evidence_and_unavailable_completion_time(self):
        inputs = self.fixture()
        for changes in (dict(independent_readback_ref=inputs['request_ref']),
                        dict(completed_at=115), dict(completed_at=True),
                        dict(pending=replace(inputs['pending'], revision=2**63 - 1))):
            with self.subTest(changes=changes), self.assertRaisesRegex(CustodyDenied,
                                                                      'ACCOUNT_DELETION_COMPLETION_BINDING_DENIED'):
                describe_account_deletion_completion(**(inputs | changes))


class FinalizeDriver(Driver):
    row = (True,)

    def fetchone(self):
        return self.row


class AccountDeletionRecorderTests(unittest.TestCase):
    def setUp(self):
        binding = AccountDeletionRevocationBindingTests().fixture()
        self.receipt = bind_account_deletion_revocation(**binding)
        self.args = binding | dict(issued_at=107, expires_at=150)
        self.empty = (AccountDeletionRevocation(self.receipt.domain, None, None, None),)
        self.reader = AccountLifecyclePostgresReader(connection=Driver([]))
        self.driver = FinalizeDriver([])
        self.readback = self.enterContext(patch.object(AccountLifecyclePostgresReader, 'read_deletion'))

    def recorder(self, **changes):
        ports = dict(connection=self.driver, reader=self.reader, trusted_clock=lambda: 108,
                     revalidate=lambda **context: context['receipt'] == self.receipt)
        return AccountDeletionPostgresRevocationRecorder(**(ports | changes))

    def test_exact_record_and_readback(self):
        self.readback.side_effect = (self.empty, (self.receipt,))
        operation = self.recorder()
        self.assertEqual(operation.record(**self.args), self.receipt)
        self.assertEqual(self.driver.calls[-1][1], (
            bytes.fromhex(self.args['pending'].account_ref),
            bytes.fromhex(self.args['pending'].current_operation_ref), self.receipt.domain,
            bytes.fromhex(self.receipt.receipt_ref), bytes.fromhex(self.receipt.receipt_digest), 108,
        ))
        self.assertEqual(self.readback.call_count, 2)
        with self.assertRaisesRegex(CustodyDenied, 'ACCOUNT_DELETION_REVOCATION_RECORDER_UNAVAILABLE'):
            operation.record(**self.args)

    def test_refused_authority_or_recorded_domain_has_no_write(self):
        self.readback.return_value = self.empty
        with self.assertRaises(CustodyDenied):
            self.recorder(revalidate=lambda **_: False).record(**self.args)
        self.readback.return_value = (self.receipt,)
        with self.assertRaises(CustodyDenied):
            self.recorder(revalidate=lambda **_: self.fail('unexpected revalidation')).record(**self.args)
        self.assertEqual(self.driver.calls, [])

    def test_substituted_readback_withholds_success(self):
        self.readback.side_effect = (
            self.empty, (replace(self.receipt, receipt_digest='af' * 32),),
        )
        with self.assertRaisesRegex(CustodyDenied, 'ACCOUNT_DELETION_REVOCATION_DENIED_OR_UNCERTAIN'):
            self.recorder().record(**self.args)
        self.assertEqual(self.readback.call_count, 2)


class AccountDeletionFinalizerTests(unittest.TestCase):
    def setUp(self):
        self.args = AccountDeletionCompletionTests().fixture()
        self.plan = describe_account_deletion_completion(**self.args)
        self.observed = self.args.pop('observed_revocations')
        self.args.update(issued_at=119, expires_at=150)
        self.driver = FinalizeDriver([])
        self.reader = AccountLifecyclePostgresReader(connection=Driver([]))
        self.readback = self.enterContext(patch.object(AccountLifecyclePostgresReader, 'read_deletion',
                                                       return_value=self.observed))

    def finalizer(self, **changes):
        ports = dict(connection=self.driver, reader=self.reader, revalidate=lambda **context:
                     context['plan'] == self.plan, trusted_clock=lambda: 120)
        return AccountDeletionPostgresFinalizer(**(ports | changes))

    def test_exact_write_and_separate_terminal_readback(self):
        finalizer = self.finalizer()
        deleted = finalizer.finalize(**self.args)
        self.assertEqual(deleted, self.plan.expected_deleted)
        self.assertEqual(self.driver.calls[-1][1], (
            bytes.fromhex(deleted.account_ref), bytes.fromhex(deleted.current_operation_ref),
            bytes.fromhex(self.plan.final_readback_ref), bytes.fromhex(deleted.tombstone_ref), 120,
        ))
        self.assertIsNone(self.readback.call_args_list[0].kwargs['final_readback_ref'])
        self.assertEqual(self.readback.call_args_list[-1].kwargs['expected'], deleted)
        self.assertEqual(self.readback.call_count, 2)
        with self.assertRaisesRegex(CustodyDenied, 'ACCOUNT_DELETION_FINALIZER_UNAVAILABLE'):
            finalizer.finalize(**self.args)

    def test_refused_authority_or_expired_window_has_no_write(self):
        for port in (dict(revalidate=lambda **_: False), dict(trusted_clock=lambda: 150)):
            with self.subTest(port=port), self.assertRaises(CustodyDenied):
                self.finalizer(**port).finalize(**self.args)
        self.assertEqual(self.driver.calls, [])

    def test_incomplete_receipts_have_no_write_or_authorization_callback(self):
        self.readback.return_value = self.observed[:-1]
        with self.assertRaisesRegex(CustodyDenied, 'ACCOUNT_DELETION_FINALIZATION_DENIED_OR_UNCERTAIN'):
            self.finalizer(revalidate=lambda **_: self.fail('unexpected revalidation')).finalize(**self.args)
        self.assertEqual(self.driver.calls, [])

    def test_bad_ack_lost_commit_or_inexact_terminal_readback_deny(self):
        for row, commit_fails, final_rows, read_calls in (
            ((1,), False, self.observed, 1),
            ((True,), True, self.observed, 1),
            ((True,), False, self.observed[:-1], 2),
        ):
            with self.subTest(row=row, commit_fails=commit_fails):
                self.readback.reset_mock()
                self.readback.side_effect = (self.observed, final_rows)
                self.driver.row = row
                self.driver.commit_fails = commit_fails
                with self.assertRaisesRegex(CustodyDenied, 'ACCOUNT_DELETION_FINALIZATION_DENIED_OR_UNCERTAIN'):
                    self.finalizer().finalize(**self.args)
                self.assertEqual(self.readback.call_count, read_calls)
