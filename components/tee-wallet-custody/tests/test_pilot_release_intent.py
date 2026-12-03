import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS
from operator_pilot_release.pilot_release_intent import (
    _DIGEST_FIELDS, match_pilot_release_intent, pilot_release_execution_slot,
    pilot_release_intent_digest,
    match_pilot_release_journal_binding,
    match_pilot_release_approvals,
    pilot_release_approval_message,
    pilot_release_journal_window,
)
from operator_pilot_release.pilot_release_signatures import verify_pilot_release_signatures


class Tests(unittest.TestCase):
    def test_relocated_verifier_still_rejects_missing_keys(self):
        with self.assertRaisesRegex(CustodyDenied, '^PILOT_RELEASE_SIGNATURE_DENIED$'):
            verify_pilot_release_signatures('1' * 64, pinned_keys=(), signatures=())

    def test_journal_window_never_rounds_deadline_up(self):
        now, ttl = pilot_release_journal_window(now_ms=1999, expires_at_ms=61998)
        self.assertEqual((now, ttl), (1, 60))
        self.assertLessEqual((now + ttl) * 1000, 61998)
        for current, expiry in ((61000, 61998), (61998, 61998), (1000, 61001), (True, 1000)):
            with self.subTest(current=current, expiry=expiry), self.assertRaises(CustodyDenied):
                pilot_release_journal_window(now_ms=current, expires_at_ms=expiry)

    def test_dual_approval_payload_has_one_canonical_encoding(self):
        task_digest = 'a' * 64
        self.assertEqual(
            pilot_release_approval_message(task_digest),
            b'{"protocol":"imortal-pilot-release-dual-approval-v1","task_sha256":"'
            + b'a' * 64 + b'"}',
        )
        for invalid in (b'a' * 64, 'A' * 64, 'a' * 63, True):
            with self.assertRaisesRegex(CustodyDenied, '^PILOT_RELEASE_INTENT_DENIED$'):
                pilot_release_approval_message(invalid)

    def test_two_verified_approvals_must_match_the_same_task(self):
        task = {**dict.fromkeys(_DIGEST_FIELDS, '1'*64),
                'issued_at_ms': 1000, 'expires_at_ms': 61000}
        approved = pilot_release_intent_digest(task, now_ms=1000)
        signers = ('2'*64, '3'*64)
        consent = task['operator_consent_digest']
        first = (signers[0], approved, consent, 61001)
        second = (signers[1], approved, consent, 61000)
        self.assertEqual(match_pilot_release_approvals(
            task, expected_signers=signers, verified_approvals=(first, second), now_ms=1000,
        ), (approved, pilot_release_execution_slot(consent)))
        checks = dict(expected_signers=signers, verified_approvals=(first, second))
        self.assertEqual(match_pilot_release_approvals(task, now_ms=60999, **checks)[0], approved)
        with self.assertRaisesRegex(CustodyDenied, '^PILOT_RELEASE_INTENT_DENIED$'):
            match_pilot_release_approvals(task, now_ms=61000, **checks)
        with self.assertRaisesRegex(CustodyDenied, '^PILOT_RELEASE_INTENT_DENIED$'):
            pilot_release_intent_digest({**task, 'expires_at_ms': 61001}, now_ms=1000)
        for records in (
            (first,), (first, first), (second, first),
            (first, ('4'*64, approved, consent, 61000)),
            (first, (signers[1], '4'*64, consent, 61000)),
            (first, (signers[1], approved, '4'*64, 61000)),
            (first, (signers[1], approved, consent, 60999)),
        ):
            with self.subTest(records=records), self.assertRaisesRegex(
                CustodyDenied, '^PILOT_RELEASE_INTENT_DENIED$',
            ):
                match_pilot_release_approvals(
                    task, expected_signers=signers, verified_approvals=records, now_ms=1000,
                )

    def test_journal_denies_second_task_under_same_consent_after_reopen(self):
        class Anchor:
            def __init__(self):
                self.head = {'sequence': 0, 'head': GENESIS}

            def read(self, stream):
                return dict(self.head)

            def compare_and_swap(self, stream, previous, current):
                if previous != self.head:
                    return False
                self.head = dict(current)
                return True

        task = {**dict.fromkeys(_DIGEST_FIELDS, '1'*64),
                'issued_at_ms': 1000, 'expires_at_ms': 61000}
        retry = {**task, 'task_public_key_digest': '2'*64, 'nonce': '3'*64}
        first_digest, retry_digest = (
            pilot_release_intent_digest(value, now_ms=1000) for value in (task, retry)
        )
        bindings = dict(now_ms=1000, authorization_deadline_ms=61000,
                        approved_consent_digest=task['operator_consent_digest'])
        first_digest, slot = match_pilot_release_journal_binding(
            task, approved_digest=first_digest, **bindings,
        )
        retry_digest, retry_slot = match_pilot_release_journal_binding(
            retry, approved_digest=retry_digest, **bindings,
        )
        self.assertEqual(slot, retry_slot)
        signers = ('7' * 64, '8' * 64)
        consent = bindings['approved_consent_digest']
        deadline = bindings['authorization_deadline_ms']
        first_digest, slot = match_pilot_release_approvals(
            task, expected_signers=signers, now_ms=1000,
            verified_approvals=tuple((signer, first_digest, consent, deadline) for signer in signers),
        )
        retry_digest, retry_slot = match_pilot_release_approvals(
            retry, expected_signers=signers, now_ms=1000,
            verified_approvals=tuple((signer, retry_digest, consent, deadline) for signer in signers),
        )
        with self.assertRaisesRegex(CustodyDenied, '^PILOT_RELEASE_INTENT_DENIED$'):
            match_pilot_release_journal_binding(
                task, approved_digest=first_digest,
                **{**bindings, 'approved_consent_digest': '6'*64},
            )
        for state in ('signing', 'signed', 'uncertain'):
            with self.subTest(state=state), TemporaryDirectory() as folder:
                path = Path(folder) / 'release-fixture.db'
                options = dict(stream='4'*64, anchor=Anchor())
                journal = AuthorizationJournal(path, bootstrap=True, **options)
                try:
                    now, ttl = pilot_release_journal_window(now_ms=1000, expires_at_ms=61000)
                    first = journal.issue(first_digest, now=now, ttl=ttl, execution_slot=slot)
                    second = journal.issue(retry_digest, now=now, ttl=ttl, execution_slot=retry_slot)
                    rounded_now, rounded_ttl = pilot_release_journal_window(
                        now_ms=1999, expires_at_ms=61998,
                    )
                    expiring_digest = '9' * 64
                    expiring = journal.issue(expiring_digest, now=rounded_now, ttl=rounded_ttl)
                    journal.consume(first['request_id'], first_digest, now=2)
                    if state != 'signing':
                        journal.finish(first['request_id'], signature_digest='5'*64 if state == 'signed' else None)
                finally:
                    journal.close()
                journal = AuthorizationJournal(path, **options)
                try:
                    self.assertEqual(journal.current(first['request_id'])['state'], state)
                    with self.assertRaisesRegex(CustodyDenied, '^EXECUTION_NONCE_ALREADY_RESERVED$'):
                        journal.consume(second['request_id'], retry_digest, now=3)
                    self.assertEqual(journal.current(second['request_id'])['state'], 'issued')
                    self.assertEqual(journal.current(expiring['request_id'])['expires_at'], 61)
                    with self.assertRaisesRegex(CustodyDenied, '^AUTHORIZATION_NOT_CURRENT$'):
                        journal.consume(expiring['request_id'], expiring_digest, now=61)
                finally:
                    journal.close()

    def test_execution_slot_stays_fixed_when_task_key_or_nonce_changes(self):
        task = {**dict.fromkeys(_DIGEST_FIELDS, '1'*64),
                'issued_at_ms': 1000, 'expires_at_ms': 61000}
        retry = {**task, 'task_public_key_digest': '2'*64, 'nonce': '3'*64}
        self.assertNotEqual(pilot_release_intent_digest(task, now_ms=1000),
                            pilot_release_intent_digest(retry, now_ms=1000))
        slot = pilot_release_execution_slot(task['operator_consent_digest'])
        self.assertEqual(slot, pilot_release_execution_slot(retry['operator_consent_digest']))
        self.assertNotEqual(slot, pilot_release_execution_slot('4'*64))
        with self.assertRaises(CustodyDenied):
            pilot_release_execution_slot(True)

    def test_exact_approval_and_earliest_deadline(self):
        task = {**dict.fromkeys(_DIGEST_FIELDS, '1'*64),
                'issued_at_ms': 1000, 'expires_at_ms': 61000}
        approved = pilot_release_intent_digest(task, now_ms=1000)
        checks = dict(approved_digest=approved, now_ms=1000, authorization_deadline_ms=61000)
        self.assertEqual(match_pilot_release_intent(task, **checks), approved)
        for invalid in ({**task, 'unexpected': None}, {**task, **dict.fromkeys(range(2048))}):
            with self.assertRaisesRegex(CustodyDenied, '^PILOT_RELEASE_INTENT_DENIED$'):
                match_pilot_release_intent(invalid, **checks)
        for field in _DIGEST_FIELDS:
            with self.subTest(field=field), self.assertRaises(CustodyDenied):
                match_pilot_release_intent({**task, field: '2'*64}, **checks)
        for change in (dict(authorization_deadline_ms=60999), dict(authorization_deadline_ms=True),
                       dict(now_ms=61000), dict(approved_digest='2'*64), dict(approved_digest=True)):
            with self.subTest(change=change), self.assertRaises(CustodyDenied):
                match_pilot_release_intent(task, **{**checks, **change})
