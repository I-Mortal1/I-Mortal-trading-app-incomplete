"""Synthetic enrollment providers; genuine software root signatures, no signup/keys."""
import copy
import shutil
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock
import test_operation_boundary as fixture
from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied, canonical, digest
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.private_records import PrivateRecordCodec, RecordScope
from imortal_custody.record_cipher import AttestedRecordCipher
from imortal_custody.registration_lifecycle import RegistrationLifecycle


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        fixture.OperationTests.setUp(self)
        self.root = Path(self.tmp.name)
        self.anchor.enroll('8'*64, {'sequence': 0, 'head': GENESIS})
        self.registration = AuthorizationJournal(self.root/'registration', stream='8'*64,
                                                 anchor=self.anchor, bootstrap=True)
        self.scope_ids = [str(uuid.uuid4()) for _ in range(3)]
        self.record_authorizer = Mock(); self.record_authorizer.authorize.return_value = True
        release = Mock(); release.release_record_dek.return_value = b'x'*32
        self.codec = PrivateRecordCodec(authorizer=self.record_authorizer,
                                       cipher=AttestedRecordCipher(release_authority=release))
        self.evidence = Mock(); self.evidence.verify.return_value = True
        self.service = self.service_for(self.registration)
        self.counter = 0

    def service_for(self, journal):
        return RegistrationLifecycle(journal=journal, authority=self.authority, codec=self.codec,
            resolve_scope=lambda account, revision: RecordScope(*self.scope_ids, revision, 'profile'),
            evidence_verifier=self.evidence, clock=lambda: self.now)

    def tearDown(self):
        self.registration.close(); fixture.OperationTests.tearDown(self)

    def prepare(self, action, revision, evidence=None):
        self.counter += 1
        if evidence is None:
            evidence = {} if action == 'read' else {'proof_ref': 'SYNTHETIC PRIVATE EMAIL/DEVICE EVIDENCE'}
        plan = self.service.describe(subject=self.subject, registration_ref='7'*64, action=action,
                    revision=revision, evidence_digest=digest(evidence), intent_ref=digest({'intent': self.counter}))
        challenge = self.authority.issue(subject=self.subject,
            operation='record.read' if action == 'read' else 'record.write', resource_digest=digest(plan),
            workload_digest='2'*64, policy_revision=1, grant_revision=1)
        receipt = fixture.OperationTests.receipt(self, challenge)
        receipt['payload'].update(committed_at=self.now, expires_at=self.now+100)
        receipt['signature'] = b64(self.key.sign(canonical(receipt['payload'])))
        return dict(plan=plan, challenge=challenge, root_receipt=receipt, evidence=evidence)

    def step(self, action, revision):
        return self.service.apply(**self.prepare(action, revision))

    def test_ordered_lifecycle_restart_and_no_plaintext_proof(self):
        for revision, action, status in [(1, 'begin', 'pending-email'), (2, 'verify-email', 'email-verified'),
                (3, 'verify-device', 'device-verified'), (4, 'confirm-wallet', 'wallet-confirmed')]:
            result = self.step(action, revision)
            self.assertEqual(result['status'], status)
            self.assertFalse(result['can_transact'])
            self.assertFalse(result['wallet_owner_key_server_generated'])
        self.registration.close()
        self.registration = AuthorizationJournal(self.root/'registration', stream='8'*64, anchor=self.anchor)
        self.service = self.service_for(self.registration)
        self.assertEqual(self.step('read', 4)['status'], 'wallet-confirmed')
        for path in self.root.glob('registration*'):
            self.assertNotIn(b'SYNTHETIC PRIVATE EMAIL/DEVICE EVIDENCE', path.read_bytes())

    def test_cannot_skip_email_or_device_or_reuse_revision(self):
        self.step('begin', 1)
        for action, revision in [('verify-device', 2), ('confirm-wallet', 2), ('verify-email', 1), ('begin', 2)]:
            with self.assertRaises(CustodyDenied): self.step(action, revision)
        self.assertEqual(self.step('read', 1)['status'], 'pending-email')

    def test_missing_or_rejected_real_verifier_never_advances(self):
        self.service.evidence = None
        with self.assertRaises(CustodyDenied): self.step('begin', 1)
        self.service.evidence = self.evidence; self.evidence.verify.return_value = False
        with self.assertRaises(CustodyDenied): self.step('begin', 1)
        self.assertIsNone(self.registration.current(self.service.slot(self.subject['account_ref'])))

    def test_forged_root_and_changed_evidence_rejected_before_provider(self):
        for mutate in [lambda kw: kw['root_receipt'].update(signature='x'*86),
                       lambda kw: kw['evidence'].update(proof_ref='CHANGED')]:
            request = self.prepare('begin', 1); mutate(request)
            with self.assertRaises(CustodyDenied): self.service.apply(**request)
        self.evidence.verify.assert_not_called()

    def test_revocation_during_verification_does_not_write(self):
        def revoke(**kw):
            self.current = False
            return True
        self.evidence.verify.side_effect = revoke
        with self.assertRaises(CustodyDenied): self.step('begin', 1)
        self.assertIsNone(self.registration.current(self.service.slot(self.subject['account_ref'])))

    def test_expiry_during_verification_does_not_write(self):
        def expire(**kw):
            self.now += 200
            return True
        self.evidence.verify.side_effect = expire
        with self.assertRaises(CustodyDenied): self.step('begin', 1)
        self.assertIsNone(self.registration.current(self.service.slot(self.subject['account_ref'])))

    def test_anchor_ambiguity_denies_and_does_not_retry(self):
        request = self.prepare('begin', 1)
        real = self.anchor.compare_and_swap
        def fail_registration(stream, *args):
            return False if stream == '8'*64 else real(stream, *args)
        self.anchor.compare_and_swap = fail_registration
        with self.assertRaises(CustodyDenied): self.service.apply(**request)
        self.anchor.compare_and_swap = real
        with self.assertRaises(CustodyDenied): self.step('read', 1)
        self.assertEqual(self.evidence.verify.call_count, 1)

    def test_old_database_snapshot_cannot_restore_enrollment(self):
        self.step('begin', 1)
        self.registration.db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        shutil.copyfile(self.root/'registration', self.root/'snapshot')
        self.step('verify-email', 2); self.registration.close()
        shutil.copyfile(self.root/'snapshot', self.root/'registration')
        with self.assertRaises(CustodyDenied):
            AuthorizationJournal(self.root/'registration', stream='8'*64, anchor=self.anchor)

    def test_same_request_never_verifies_twice(self):
        request = self.prepare('begin', 1)
        self.service.apply(**request)
        with self.assertRaises(CustodyDenied): self.service.apply(**request)
        self.assertEqual(self.evidence.verify.call_count, 1)

    def test_device_identity_cannot_change_and_disabled_is_terminal(self):
        self.step('begin', 1)
        original = copy.deepcopy(self.subject)
        self.subject['device_ref'] = '1'*64
        with self.assertRaises(CustodyDenied): self.step('verify-email', 2)
        self.subject = original
        self.assertEqual(self.step('disable', 2)['status'], 'disabled')
        with self.assertRaises(CustodyDenied): self.step('verify-email', 3)
        self.assertEqual(self.step('read', 2)['status'], 'disabled')

    def test_profile_scope_switch_and_record_revocation_denied(self):
        self.step('begin', 1)
        self.scope_ids[0] = str(uuid.uuid4())
        with self.assertRaises(CustodyDenied): self.step('verify-email', 2)
        self.record_authorizer.authorize.return_value = False
        with self.assertRaises(CustodyDenied): self.step('read', 1)

    def test_commit_failure_never_publishes_registration(self):
        original = self.authority.finish
        def fail_commit(operation, **kwargs):
            if kwargs.get('result_digest') is not None:
                raise RuntimeError('synthetic independent commit outage')
            return original(operation, **kwargs)
        self.authority.finish = fail_commit
        with self.assertRaises(CustodyDenied): self.step('begin', 1)
        self.authority.finish = original
        with self.assertRaises(CustodyDenied): self.step('read', 1)

    def test_revocation_after_durable_commit_withholds_success(self):
        original = self.authority.finish
        def revoke_after_commit(operation, **kwargs):
            result = original(operation, **kwargs)
            if kwargs.get('result_digest') is not None:
                self.current = False
            return result
        self.authority.finish = revoke_after_commit
        with self.assertRaises(CustodyDenied): self.step('begin', 1)
        self.authority.finish = original
        with self.assertRaises(CustodyDenied): self.step('read', 1)

    def test_read_requires_exact_revision_no_evidence_and_current_root(self):
        self.step('begin', 1)
        for request in [self.prepare('read', 2), self.prepare('read', 1, {'extra': 'not allowed'})]:
            with self.assertRaises(CustodyDenied): self.service.apply(**request)
        request = self.prepare('read', 1)
        self.current = False
        with self.assertRaises(CustodyDenied): self.service.apply(**request)

    def test_owner_keys_and_raw_credentials_are_not_registration_evidence(self):
        for field in ('privateKey', 'seed', 'mnemonic', 'password', 'refresh_token'):
            request = self.prepare('begin', 1, {'nested': [{field: 'synthetic forbidden value'}]})
            with self.assertRaises(CustodyDenied): self.service.apply(**request)
        self.evidence.verify.assert_not_called()
        self.assertIsNone(self.registration.current(self.service.slot(self.subject['account_ref'])))

    def test_clock_rollback_never_advances(self):
        self.step('begin', 1)
        self.now -= 1
        with self.assertRaises(CustodyDenied): self.step('verify-email', 2)


if __name__ == '__main__': unittest.main()
