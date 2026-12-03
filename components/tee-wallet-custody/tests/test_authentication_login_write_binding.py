"""Public initial-session write binding cases without a writer or authority."""
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
from unittest import TestCase

from imortal_custody.authentication_login_currentness import CheckedInitialLoginCurrentness
from imortal_custody.authentication_login_evidence import CheckedInitialLoginEvidence
from imortal_custody.authentication_login_possession import CheckedInitialLoginProof
from imortal_custody.authentication_login_write_binding import describe_initial_login_session_write
from imortal_custody.common import CustodyDenied, digest
import test_authentication_login_currentness as currentness_fixture


class SessionWriteBindingTests(TestCase):
    def setUp(self):
        fixture = currentness_fixture.InitialLoginCurrentnessTests()
        fixture.setUp()
        self.key, self.login = fixture.key, fixture.challenge
        transcript = json.loads(fixture.request)['transcript_sha256']
        self.evidence = CheckedInitialLoginEvidence(
            CheckedInitialLoginProof(transcript, self.key['key_fingerprint']),
            CheckedInitialLoginCurrentness(hashlib.sha256(fixture.request).hexdigest(), transcript, 1006),
        )
        self.plan = {'protocol': 'imortal-session-write-v1', 'session_ref': self.login['subject']['session_ref'],
                     'intent_ref': '31' * 32, 'state_digest': '32' * 32, 'previous_digest': None}
        self.operation = {'request_id': '33' * 32, 'nonce': '34' * 32, 'issued_at': 1000, 'expires_at': 1008,
                          'scope': {'subject': deepcopy(self.login['subject']), 'operation': 'record.write',
                                    'resource_digest': digest(self.plan), 'workload_digest': self.login['workload_digest'],
                                    'policy_digest': self.login['policy_digest'], 'policy_revision': 1, 'grant_revision': 1}}

    def describe(self, **changes):
        args = {'evidence': self.evidence, 'key_record': self.key, 'login_challenge': self.login,
                'write_plan': self.plan, 'operation_challenge': self.operation, 'now': 1001}
        return describe_initial_login_session_write(**(args | changes))

    def bind_plan(self, plan):
        self.operation['scope']['resource_digest'] = digest(plan)
        return self.describe(write_plan=plan)

    def test_journal_plan_binding_is_immutable_and_expires_with_currentness(self):
        checked = self.describe()
        self.assertEqual(checked, self.describe())
        self.assertEqual(checked.plan_sha256, digest(self.plan))
        self.assertEqual(checked.operation_request_id, self.operation['request_id'])
        self.assertEqual(checked.expires_at, 1006)
        with self.assertRaises(FrozenInstanceError):
            checked.expires_at = 1008

    def test_sql_plan_binds_its_subject_and_full_resource_digest(self):
        plan = self.plan | {'protocol': 'imortal-sql-session-write-v1', 'subject_digest': digest(self.login['subject']),
                            'scope': {'tenant_ref': '00000000-0000-0000-0000-000000000001',
                                      'record_ref': '00000000-0000-0000-0000-000000000002',
                                      'key_ref': '00000000-0000-0000-0000-000000000003',
                                      'revision': 1, 'purpose': 'profile'},
                            'account_commit_digest': '35' * 32, 'account_revision': 1,
                            'policy_digest': '36' * 32, 'maximum_sessions': 5}
        self.assertEqual(self.bind_plan(plan).plan_sha256, digest(plan))
        with self.assertRaises(CustodyDenied):
            self.describe(write_plan=plan | {'maximum_sessions': 6})
        with self.assertRaises(CustodyDenied):
            self.bind_plan(plan | {'subject_digest': 'aa' * 32})

    def test_plan_substitution_and_successor_are_denied(self):
        with self.assertRaises(CustodyDenied):
            self.describe(write_plan=self.plan | {'state_digest': 'ab' * 32})
        for change in ({'previous_digest': 'ab' * 32}, {'session_ref': 'ab' * 32}, {'extra': True}):
            with self.subTest(change=change), self.assertRaises(CustodyDenied):
                self.bind_plan(self.plan | change)

    def test_operation_scope_substitutions_are_denied(self):
        scopes = ({'subject': self.login['subject'] | {'grant_ref': 'ab' * 32}},
                  {'operation': 'record.read'}, {'workload_digest': 'ab' * 32},
                  {'policy_digest': 'ab' * 32}, {'policy_revision': True}, {'grant_revision': 2})
        for change in scopes:
            operation = self.operation | {'scope': self.operation['scope'] | change}
            with self.subTest(change=change), self.assertRaises(CustodyDenied):
                self.describe(operation_challenge=operation)

    def test_operation_nonce_must_differ_and_is_included_in_binding(self):
        original = self.describe()
        changed = self.describe(operation_challenge=self.operation | {'nonce': 'aa' * 32})
        self.assertNotEqual(changed.binding_sha256, original.binding_sha256)
        with self.assertRaises(CustodyDenied):
            self.describe(operation_challenge=self.operation | {'nonce': self.login['nonce']})

    def test_closest_deadline_expires_at_exact_boundary(self):
        operation = self.operation | {'expires_at': 1003}
        self.assertEqual(self.describe(operation_challenge=operation).expires_at, 1003)
        for now, candidate in ((1003, operation), (1006, self.operation), (1030, self.operation)):
            with self.subTest(now=now), self.assertRaises(CustodyDenied):
                self.describe(now=now, operation_challenge=candidate)

    def test_transcript_and_device_key_substitution_are_denied(self):
        for proof in (replace(self.evidence.proof, transcript_sha256='ab' * 32),
                      replace(self.evidence.proof, authentication_key_fingerprint='ab' * 32)):
            with self.subTest(proof=proof), self.assertRaises(CustodyDenied):
                self.describe(evidence=replace(self.evidence, proof=proof))
        with self.assertRaises(CustodyDenied):
            self.describe(login_challenge=self.login | {'credential_revision': 2})
