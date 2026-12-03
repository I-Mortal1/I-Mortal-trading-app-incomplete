"""Real root/TPM/channel software signatures; SNP hardware worker is mocked."""
import copy
import unittest
import uuid
from unittest.mock import patch
import test_registration_tee as tee
import test_operation_boundary as root_fixture
from imortal_custody.common import CustodyDenied, canonical, digest
from imortal_custody.checkpoint import b64
from imortal_custody.private_records import RecordScope
from imortal_custody.titan_email import HOST, PORT, NO_REPLY
from imortal_custody.titan_authority import ProtectedTitanRootAuthorization, describe, actor_policy_digest, ACTIONS


class Tests(unittest.TestCase):
    make_gate=tee.TeeTests.make_gate
    def collect(self,**kwargs):
        token=tee.TeeTests.collect(self,**kwargs)
        enrollment=token['workload_proof']['enrollment']
        enrollment['payload'].update(issued_at=self.now-1,expires_at=self.now+100)
        enrollment['signature']=b64(self.bootstrap.sign(canonical(enrollment['payload'])))
        return token
    @classmethod
    def setUpClass(cls):tee.TeeTests.setUpClass.__func__(cls)
    def setUp(self):
        tee.TeeTests.setUp(self)
        self.scope=RecordScope(*(str(uuid.uuid4()) for _ in range(3)),1,'connection')
        self.request=dict(credential_ref='a'*64,host=HOST,port=PORT,sender=NO_REPLY,purpose='verification-mailbox')
        self.operator_subject=copy.deepcopy(self.subject)
        self.service_subject={k:'8'*64 for k in self.subject}
        self.actors=dict(enroll=digest(self.operator_subject),revoke=digest(self.operator_subject),release=digest(self.service_subject))
        from pathlib import Path
        import test_titan_enrollment as mailbox
        from imortal_custody.journal import AuthorizationJournal
        from imortal_custody.private_records import PrivateRecordCodec
        from imortal_custody.record_cipher import AttestedRecordCipher
        from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
        from imortal_custody.titan_admission import ProtectedTitanMailboxAdmission
        root=Path(self.tmp.name)
        data=AuthorizationJournal(root/'mail-data',stream='4'*64,anchor=mailbox.Anchor(),bootstrap=True)
        self.mail_registry=AuthorizationJournal(root/'mail-registry',stream='5'*64,anchor=mailbox.Anchor(),bootstrap=True)
        admissions=AuthorizationJournal(root/'mail-admission',stream='6'*64,anchor=mailbox.Anchor(),bootstrap=True)
        for journal in (data,self.mail_registry,admissions):self.addCleanup(journal.close)
        data_authority=mailbox.Authority()
        self.mail_records=AnchoredPrivateRecordRepository(journal=data,codec=PrivateRecordCodec(authorizer=data_authority,
            cipher=AttestedRecordCipher(release_authority=data_authority)))
        self.mail_admission=ProtectedTitanMailboxAdmission(records=self.mail_records,registry_journal=self.mail_registry,
            journal=admissions,root_journal=self.journal)
    def tearDown(self):tee.TeeTests.tearDown(self)
    def prepare(self,action='enroll',intent_ref=None,admission_digest=None):
        self.subject=copy.deepcopy(self.service_subject if action=='release' else self.operator_subject)
        self.gate=self.make_gate()
        if intent_ref is None:intent_ref=uuid.uuid4().hex*2
        policy=actor_policy_digest(self.gate.policy,self.actors)
        self.plan=describe(request=self.request,scope=self.scope,action=action,intent_ref=intent_ref,actor_policy=policy,admission_digest=admission_digest)
        self.challenge=self.gate.issue(subject=self.subject,operation=ACTIONS[action],resource_digest=digest(self.plan),
            workload_digest='c'*64,policy_revision=1,grant_revision=1)
        self.receipt=root_fixture.OperationTests.receipt(self,self.challenge)
        self.receipt['payload']['workload_digest']='c'*64
        self.receipt['payload'].update(committed_at=self.now,expires_at=self.now+100)
        self.receipt['signature']=b64(self.key.sign(canonical(self.receipt['payload'])))
        return dict(authority=self.gate,actors=self.actors,actor_policy=policy,plan=self.plan,
                    challenge=self.challenge,root_receipt=self.receipt,admission=self.mail_admission)
    def authorize(self,service,**changes):
        args=dict(request=self.request,scope=self.scope,operation=self.plan['action']);args.update(changes)
        return service.authorize_mailbox(**args)
    def test_current_exact_enrollment(self):
        service=ProtectedTitanRootAuthorization(**self.prepare())
        self.assertTrue(self.authorize(service))
        self.assertEqual(self.journal.current(self.challenge['request_id'])['state'],'signing')
    def test_service_release_identity_separated(self):
        self.enroll_fixture()
        service=ProtectedTitanRootAuthorization(**self.prepare('release'))
        self.assertTrue(self.authorize(service))
        with self.assertRaises(CustodyDenied):self.authorize(service,operation='enroll')
    def test_same_operator_and_service_pin_denied(self):
        self.actors['release']=self.actors['enroll']
        with self.assertRaises(ValueError):actor_policy_digest(self.gate.policy,self.actors)
    def test_foreign_actor_denied_before_consumption(self):
        args=self.prepare();args['actors']={**self.actors,'enroll':'7'*64}
        args['actor_policy']=actor_policy_digest(self.gate.policy,args['actors'])
        with self.assertRaises(CustodyDenied):ProtectedTitanRootAuthorization(**args)
        self.assertEqual(self.journal.current(self.challenge['request_id'])['state'],'issued')
    def test_unsigned_root_denied(self):
        args=self.prepare();args['root_receipt']=copy.deepcopy(self.receipt)
        args['root_receipt']['signature']=b64(b'x'*64)
        with self.assertRaises(CustodyDenied):ProtectedTitanRootAuthorization(**args)
    def test_scope_or_request_mismatch_denied(self):
        service=ProtectedTitanRootAuthorization(**self.prepare())
        wrong=RecordScope(self.scope.tenant_ref,self.scope.record_ref,self.scope.key_ref,2,'connection')
        for changes in (dict(scope=wrong),dict(request={**self.request,'credential_ref':'6'*64}),dict(operation='wallet.sign')):
            with self.assertRaises(CustodyDenied):self.authorize(service,**changes)
    def test_revoked_root_and_workload_deny(self):
        service=ProtectedTitanRootAuthorization(**self.prepare())
        self.current=False
        with self.assertRaises(CustodyDenied):self.authorize(service)
        self.current=True;self.trusted=False
        with self.assertRaises(CustodyDenied):self.authorize(service)
    def test_channel_change_deny(self):
        service=ProtectedTitanRootAuthorization(**self.prepare())
        self.channel.current_spki_digest.return_value='0'*64
        with self.assertRaises(CustodyDenied):self.authorize(service)
    def test_missing_hardware_verification_deny(self):
        args=self.prepare();self.native.stop()
        with self.assertRaises(CustodyDenied):ProtectedTitanRootAuthorization(**args)
    def test_expiry_deny(self):
        service=ProtectedTitanRootAuthorization(**self.prepare());self.now=1120
        with self.assertRaises(CustodyDenied):self.authorize(service)
    def test_finish_and_replay_deny(self):
        args=self.prepare('revoke');service=ProtectedTitanRootAuthorization(**args);service.finish()
        self.assertEqual(self.journal.current(self.challenge['request_id'])['state'],'signed')
        with self.assertRaises(CustodyDenied):self.authorize(service)
        args['authority']=self.make_gate()
        with self.assertRaises(CustodyDenied):ProtectedTitanRootAuthorization(**args)
    def test_abort_remains_denied_after_revocation(self):
        service=ProtectedTitanRootAuthorization(**self.prepare());self.trusted=False;service.abort()
        self.assertEqual(self.journal.current(self.challenge['request_id'])['state'],'uncertain')
        with self.assertRaises(CustodyDenied):self.authorize(service)
    def test_changed_profile_denied(self):
        service=ProtectedTitanRootAuthorization(**self.prepare());service._actors['enroll']='4'*64
        with self.assertRaises(CustodyDenied):self.authorize(service)
    def test_scope_rebinding_denied(self):
        service=ProtectedTitanRootAuthorization(**self.prepare())
        wrong=RecordScope(self.scope.tenant_ref,self.scope.record_ref,self.scope.key_ref,2,'connection')
        service._scope=wrong
        with self.assertRaises(CustodyDenied):self.authorize(service,scope=wrong)
    def test_new_plan_hash_cannot_replace_consumed_resource(self):
        service=ProtectedTitanRootAuthorization(**self.prepare())
        service._plan['intent_ref']='5'*64;service._plan_hash=digest(service._plan)
        with self.assertRaises(CustodyDenied):self.authorize(service)
    def enroll_fixture(self):
        from imortal_custody.titan_enrollment import ProtectedTitanMailboxRegistry
        service=ProtectedTitanRootAuthorization(**self.prepare())
        registry=ProtectedTitanMailboxRegistry(journal=self.mail_registry,records=self.mail_records,authority=service)
        registry.enroll(credential_ref=self.request['credential_ref'],scope=self.scope,
            password=bytearray(b'synthetic-root-bound-mailbox'),authorize=lambda:None)
        return service,service.finish()
    def test_root_enrollment_then_independent_release_grant(self):
        from imortal_custody.titan_enrollment import ProtectedTitanMailboxRegistry
        from imortal_custody.titan_credentials import ProtectedTitanCredentials
        service,commit=self.enroll_fixture()
        self.assertEqual(commit,service.completion_evidence)
        release=ProtectedTitanRootAuthorization(**self.prepare('release'))
        registry=ProtectedTitanMailboxRegistry(journal=self.mail_registry,records=self.mail_records,authority=release)
        value=ProtectedTitanCredentials(records=self.mail_records,registry=registry).release_smtp_password(
            **self.request,authorize=lambda:None)
        self.assertEqual(value,b'synthetic-root-bound-mailbox');value[:]=b'\0'*len(value)
        release.finish();self.assertFalse(registry.mailbox_is_current(self.request))
    def staged_fixture(self):
        from imortal_custody.titan_enrollment import ProtectedTitanMailboxRegistry
        service=ProtectedTitanRootAuthorization(**self.prepare())
        registry=ProtectedTitanMailboxRegistry(journal=self.mail_registry,records=self.mail_records,authority=service)
        password=bytearray(b'synthetic-interrupted')
        registry.enroll(credential_ref=self.request['credential_ref'],scope=self.scope,password=password,authorize=lambda:None)
        self.assertFalse(any(password))
        return service
    def interrupted_fixture(self):
        service=self.staged_fixture()
        with patch.object(self.mail_admission.journal.anchor,'read',side_effect=RuntimeError('synthetic outage')):
            with self.assertRaises(CustodyDenied):service.finish()
        commit=service.completion_evidence
        self.assertEqual(self.journal.current(commit['root_request_id'])['state'],'signed')
        return service,commit
    def test_raw_registry_cannot_release_before_root_completion(self):
        self.staged_fixture()
        with self.assertRaises(CustodyDenied):ProtectedTitanRootAuthorization(**self.prepare('release'))
    def test_finish_without_encrypted_enrollment_denied(self):
        service=ProtectedTitanRootAuthorization(**self.prepare())
        with self.assertRaises(CustodyDenied):service.finish()
        self.assertEqual(self.journal.current(self.challenge['request_id'])['state'],'uncertain')
    def test_interrupted_publication_requires_fresh_exact_grant(self):
        old,commit=self.interrupted_fixture()
        with self.assertRaises(CustodyDenied):ProtectedTitanRootAuthorization(**self.prepare('release'))
        with self.assertRaises(CustodyDenied):old.reconcile(commit)
        self.now=1120  # The original enrollment receipt has expired.
        service=ProtectedTitanRootAuthorization(**self.prepare(admission_digest=digest(commit)))
        with self.assertRaises(CustodyDenied):self.authorize(service)
        self.assertTrue(service.reconcile(commit))
        release=ProtectedTitanRootAuthorization(**self.prepare('release'))
        self.assertTrue(self.authorize(release))
        # Explicit fresh reconciliation is idempotent; consumed grants are not.
        retry=ProtectedTitanRootAuthorization(**self.prepare(admission_digest=digest(commit)))
        self.assertTrue(retry.reconcile(commit))
    def test_reconcile_wrong_commit_or_plain_enrollment_grant_denied(self):
        _,commit=self.interrupted_fixture()
        service=ProtectedTitanRootAuthorization(**self.prepare(admission_digest='0'*64))
        with self.assertRaises(CustodyDenied):service.reconcile(commit)
        service=ProtectedTitanRootAuthorization(**self.prepare())
        with self.assertRaises(CustodyDenied):service.reconcile(commit)
        with self.assertRaises(CustodyDenied):ProtectedTitanRootAuthorization(**self.prepare('release'))
    def test_reconciliation_cannot_reenroll_or_finish_as_enrollment(self):
        _,commit=self.interrupted_fixture()
        service=ProtectedTitanRootAuthorization(**self.prepare(admission_digest=digest(commit)))
        with self.assertRaises(CustodyDenied):self.authorize(service)
        with self.assertRaises(CustodyDenied):service.finish()
    def test_revoked_enrollment_cannot_be_reconciled(self):
        from imortal_custody.titan_enrollment import ProtectedTitanMailboxRegistry
        _,commit=self.interrupted_fixture()
        revoker=ProtectedTitanRootAuthorization(**self.prepare('revoke'))
        registry=ProtectedTitanMailboxRegistry(journal=self.mail_registry,records=self.mail_records,authority=revoker)
        registry.revoke(request=self.request,authorize=lambda:None);revoker.finish()
        service=ProtectedTitanRootAuthorization(**self.prepare(admission_digest=digest(commit)))
        with self.assertRaises(CustodyDenied):service.reconcile(commit)
    def test_changed_admission_dependency_denies(self):
        service=ProtectedTitanRootAuthorization(**self.prepare())
        service._admission.validate=lambda **kw:True
        with self.assertRaises(CustodyDenied):self.authorize(service)
    def test_missing_admission_is_not_legacy_fallback(self):
        args=self.prepare();args['admission']=None
        with self.assertRaises(CustodyDenied):ProtectedTitanRootAuthorization(**args)
    def test_legacy_plan_rejected(self):
        args=self.prepare();args['plan']['protocol']='imortal-mail-root-plan-v1'
        args['plan'].pop('admission_digest')
        with self.assertRaises(CustodyDenied):ProtectedTitanRootAuthorization(**args)
    def test_completion_evidence_is_defensively_copied(self):
        service,commit=self.enroll_fixture();copy=service.completion_evidence
        copy['snapshot'].clear()
        self.assertEqual(service.completion_evidence,commit)


if __name__=='__main__':unittest.main()
