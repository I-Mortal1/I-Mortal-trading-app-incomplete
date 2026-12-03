"""Encrypted original operation persistence, synthetic external hardware/trust providers."""
import copy,hashlib,secrets,unittest,uuid
from pathlib import Path
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.private_records import RecordScope
from shared_recovery_operations import ProtectedSharedRecoveryOperationStore as Store
from test_shared_recovery_store import SharedStoreTests
from test_shared_recovery_authorization import ref

class SharedOperationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):SharedStoreTests.setUpClass()
    def setUp(self):
        self.t=SharedStoreTests();self.t.setUp();self.addCleanup(self.t.doCleanups)
        self.grant=self.t.grant;self.operation=copy.deepcopy(self.t.f.gate._operation)
        self.allowed=True;self.access_allowed=True;self.workload_allowed=True;self.issuer_allowed=True;self.effect=None;self.scope_revision=1;self.pubs=0
        self.stream=ref('operation-metadata');self.path=Path(self.t.f.r.tmp.name)/'operation-metadata';self.t.f.r.anchor.enroll(self.stream,{'sequence':0,'head':GENESIS})
        self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.t.f.r.anchor,bootstrap=True);self.addCleanup(lambda:self.journal.close())
        f=self.t.f
        self.options=dict(journal=self.journal,publication_authority=f.r.make_gate(),reserved_streams=(f.gate.journal.stream,f.journal.stream,f.s.journal.stream,f.r.registry.journal.stream,self.t.journal.stream),codec=f.r.providers.codec,resolve_scope=self.scope,issuer_journal=f.journal,root_authority=f.gate._authority,issuer_spki=f.k.der,issuer_fingerprint=f.pin,workload_digest='c'*64,require_reference_access=self.access,require_current_workload=self.workload,require_current_issuer=self.issuer,maximum_lifetime_seconds=60)
        self.store=Store(**self.options)
    def scope(self,*,evidence_ref,revision):return RecordScope(str(uuid.UUID(self.t.f.s.subject['account_ref'][:32])),str(uuid.uuid5(uuid.NAMESPACE_URL,'original-operation:'+evidence_ref)),str(uuid.UUID('8'*32)),self.scope_revision,'connection')
    def authorize(self):
        if not self.allowed:raise RuntimeError('PRIVATE_CALLER')
    def access(self,**kw):
        kw['authorize']()
        if not self.access_allowed or kw['evidence_ref']!=self.grant['payload']['grant_ref']:raise RuntimeError('PRIVATE_ACCESS')
        if self.effect:self.effect()
    def issuer(self,**kw):
        kw['authorize']()
        if not self.issuer_allowed:raise RuntimeError('PRIVATE_ISSUER')
    def workload(self,**kw):
        kw['authorize']()
        if not self.workload_allowed:raise RuntimeError('PRIVATE_WORKLOAD')
        expected=digest({'payload':self.grant['payload'],'signature_sha256':hashlib.sha256(self.grant['signature']).hexdigest()})
        self.assertIs(self.t.f.gate.revalidate_completed(kw['operation'],result_digest=expected),True)
    def publish(self,grant=None,operation=None):
        if self.pubs:self.store=Store(**{**self.options,'publication_authority':self.t.f.r.make_gate()})
        self.pubs+=1;grant=self.grant if grant is None else grant;operation=self.operation if operation is None else operation
        plan=self.store.describe(grant=grant,operation=operation,intent_ref=secrets.token_hex(32));ch,rc=self.t.f.r.root(self.store.authority,plan)
        return self.store.publish(grant=grant,operation=operation,intent_ref=plan['intent_ref'],challenge=ch,root_receipt=rc)
    def read(self,ref_=None):return self.store.read_operation(evidence_ref=ref_ or self.grant['payload']['grant_ref'],authorize=self.authorize)
    def test_original_operation_encrypted_and_verified(self):
        self.assertFalse(self.publish()['can_transact']);self.assertEqual(self.read(),self.operation)
        raw=str(self.journal._current()[2]);self.assertNotIn('root_receipt',raw);self.assertNotIn(self.grant['payload']['helper_account_ref'],raw);self.assertIn('ciphertext',raw)
    def test_reopen_preserves_original(self):
        self.publish();self.journal.close();self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.t.f.r.anchor);self.options['journal']=self.journal;self.store=Store(**self.options);self.assertEqual(self.read(),self.operation)
    def test_immutable_even_with_new_root_approval(self):
        self.publish()
        with self.assertRaises(CustodyDenied):self.publish()
        self.assertEqual(self.read(),self.operation)
    def test_return_copy_cannot_change_original(self):
        self.publish();value=self.read();value['resource_digest']='0'*64;self.assertEqual(self.read(),self.operation)
    def test_missing_record(self):
        with self.assertRaises(CustodyDenied):self.read()
    def test_wrong_reference(self):
        self.publish()
        with self.assertRaises(CustodyDenied):self.read(ref('wrong'))
    def test_access_required_before_decryption(self):
        self.publish();self.access_allowed=False
        with self.assertRaises(CustodyDenied):self.read()
    def test_boolean_access_denied(self):
        self.store=Store(**{**self.options,'require_reference_access':lambda **kw:True})
        with self.assertRaises(CustodyDenied):self.publish()
    def test_boolean_caller_denied(self):
        self.publish()
        with self.assertRaises(CustodyDenied):self.store.read_operation(evidence_ref=self.grant['payload']['grant_ref'],authorize=lambda:True)
    def test_secret_operation_field_denied(self):
        op=copy.deepcopy(self.operation);op['encrypted_private_key']='NEVER_STORE'
        with self.assertRaises(CustodyDenied):self.publish(operation=op)
        self.assertEqual(self.journal._current()[2],{})
    def test_wrong_root_plan_denied(self):
        op=copy.deepcopy(self.operation);op['resource_digest']='0'*64
        with self.assertRaises(CustodyDenied):self.publish(operation=op)
    def test_wrong_signature_denied(self):
        grant=copy.deepcopy(self.grant);grant['signature']=b'x'*64
        with self.assertRaises(CustodyDenied):self.publish(grant=grant)
    def test_expired_original_root_denied(self):
        self.publish();self.t.f.r.now+=121
        with self.assertRaises(CustodyDenied):self.read()
    def test_revoked_issuer_denied(self):
        self.publish();self.issuer_allowed=False
        with self.assertRaises(CustodyDenied):self.read()
    def test_revoked_workload_denied(self):
        self.publish();self.workload_allowed=False
        with self.assertRaises(CustodyDenied):self.read()
    def test_provider_substitution_denied(self):
        self.publish();self.store.access=lambda **kw:None
        with self.assertRaises(CustodyDenied):self.read()
    def test_cipher_substitution_denied(self):
        self.publish();codec=self.store.codec;old=codec.cipher
        try:
            codec.cipher=object()
            with self.assertRaises(CustodyDenied):self.read()
        finally:codec.cipher=old
    def test_invalid_scope(self):
        self.scope_revision=2
        with self.assertRaises(CustodyDenied):self.publish()
    def test_tampered_journal_denied(self):
        self.publish();self.journal.db.execute("UPDATE events SET payload='{}'")
        with self.assertRaises(CustodyDenied):self.read()
    def test_anchor_uncertainty_denied(self):
        old=self.journal.anchor
        class Broken:
            def read(_,stream):return old.read(stream)
            def compare_and_swap(_,stream,a,b):return False
        self.journal.anchor=Broken()
        with self.assertRaises(CustodyDenied):self.publish()
        with self.assertRaises(CustodyDenied):self.read()
    def test_lost_reply_before_root_completion_stays_unreadable(self):
        def fail():
            if self.journal.current(self.store.slot(self.grant['payload']['grant_ref'])) is not None:raise RuntimeError('PRIVATE_LOST_REPLY')
        self.effect=fail
        with self.assertRaises(CustodyDenied):self.publish()
        self.effect=None
        with self.assertRaises(CustodyDenied):self.read()
        with self.assertRaises(CustodyDenied):self.publish()
    def test_abort_during_read(self):
        self.publish();self.effect=lambda:setattr(self,'allowed',False)
        with self.assertRaises(CustodyDenied):self.read()
    def test_reserved_stream_cannot_alias(self):
        with self.assertRaises(CustodyDenied):Store(**{**self.options,'reserved_streams':(*self.options['reserved_streams'],self.stream)})
    def test_durable_metadata_drives_grant_store_and_consumer(self):
        from shared_recovery_commit import ProtectedSharedRecoveryCommitVerifier
        from shared_recovery_store import ProtectedSharedRecoveryGrantStore
        from shared_recovery_authorization import ProtectedSharedRecoveryAuthorization
        self.publish();f=self.t.f
        verifier=ProtectedSharedRecoveryCommitVerifier(issuer_journal=f.journal,root_authority=f.gate._authority,issuer_spki=f.k.der,issuer_fingerprint=f.pin,workload_digest='c'*64,read_operation=self.store.read_operation,require_current_workload=self.workload,require_current_issuer=self.issuer,maximum_lifetime_seconds=60)
        self.t.store=ProtectedSharedRecoveryGrantStore(**{**self.t.options,'require_issued_grant':verifier});self.t.publish();self.assertEqual(self.t.read(),self.grant)
        s=f.s;consumer=ProtectedSharedRecoveryAuthorization(**{**s.options,'issuer_spki':f.k.der,'issuer_fingerprint':f.pin,'read_grant':self.t.store.read_grant})
        self.assertFalse(consumer.consume(**s.args)['session_issued'])
        with self.assertRaises(CustodyDenied):consumer.consume(**s.args)
    def workflow(self,mode='ok'):
        from test_shared_recovery_issuer import SharedIssuerTests
        from shared_recovery_operations import ProtectedSharedRecoveryIssuanceWorkflow
        f=SharedIssuerTests();f.setUp();self.addCleanup(f.doCleanups)
        stream=ref('workflow-operation-metadata');f.r.anchor.enroll(stream,{'sequence':0,'head':GENESIS})
        journal=AuthorizationJournal(Path(f.r.tmp.name)/'workflow-metadata',stream=stream,anchor=f.r.anchor,bootstrap=True);self.addCleanup(journal.close)
        def scope(**kw):return RecordScope(str(uuid.UUID(f.s.subject['account_ref'][:32])),str(uuid.uuid5(uuid.NAMESPACE_URL,'workflow-operation:'+kw['evidence_ref'])),str(uuid.UUID('8'*32)),1,'connection')
        def access(**kw):
            kw['authorize']()
            if kw['evidence_ref']!=f.p['grant_ref']:raise ValueError()
            if mode=='lost' and journal.current(Store.slot(f.p['grant_ref'])) is not None:raise RuntimeError('PRIVATE_LOST_REPLY')
        def workload(**kw):
            kw['authorize']();row=f.gate.journal.current(kw['operation']['request_id'])
            if f.gate.revalidate_completed(kw['operation'],result_digest=row['signature_digest']) is not True:raise ValueError()
        store=Store(journal=journal,publication_authority=f.r.make_gate(),reserved_streams=(f.gate.journal.stream,f.journal.stream,f.s.journal.stream,f.r.registry.journal.stream,f.r.members.stream),codec=f.r.providers.codec,resolve_scope=scope,issuer_journal=f.journal,root_authority=f.gate._authority,issuer_spki=f.k.der,issuer_fingerprint=f.pin,workload_digest='c'*64,require_reference_access=access,require_current_workload=workload,require_current_issuer=f.s.issuer,maximum_lifetime_seconds=60)
        plan={'protocol':'imortal-shared-recovery-issue-v1','payload':f.p};ch,rc=f.r.root(f.gate,plan);args=dict(payload=f.p,challenge=ch,root_receipt=rc)
        def prepare(**kw):
            kw['authorize']()
            if mode=='missing':return None
            if mode=='reenter':
                with self.assertRaisesRegex(CustodyDenied,'IN_PROGRESS'):workflow.issue(**args)
            intent=secrets.token_hex(32);p=store.describe(grant=kw['grant'],operation=kw['operation'],intent_ref=intent);c,r=f.r.root(store.authority,p)
            return {'intent_ref':intent,'challenge':c,'root_receipt':r}
        workflow=ProtectedSharedRecoveryIssuanceWorkflow(issuer=f.service,store=store,prepare_publication=prepare,require_caller=(lambda:True) if mode=='boolean' else lambda:None)
        return f,workflow,store,args
    def test_workflow_overlapping_threads_denied_before_signing(self):
        import threading
        from shared_recovery_operations import ProtectedSharedRecoveryIssuanceWorkflow
        f,old,store,args=self.workflow();errors=[];nested=[False]
        def caller():
            if nested[0]:return
            nested[0]=True
            def attempt():
                try:workflow.issue(**args)
                except CustodyDenied as error:errors.append(str(error))
            worker=threading.Thread(target=attempt);worker.start();worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(f.k.calls,[])
        workflow=ProtectedSharedRecoveryIssuanceWorkflow(issuer=old.issuer,store=store,
            prepare_publication=old.prepare,require_caller=caller)
        workflow.issue(**args)
        self.assertEqual(errors,['SHARED_ISSUANCE_WORKFLOW_IN_PROGRESS'])
        self.assertEqual([call[1] for call in f.k.calls],['metadata','sign'])

    def test_workflow_callback_provider_substitution_denied_before_dispatch(self):
        from shared_recovery_operations import ProtectedSharedRecoveryIssuanceWorkflow
        f,old,store,args=self.workflow();calls=[]
        class Trap:
            def apply(self,**kwargs):calls.append('unexpected-dispatch')
        def caller():workflow.issuer=Trap()
        workflow=ProtectedSharedRecoveryIssuanceWorkflow(issuer=old.issuer,store=store,
            prepare_publication=old.prepare,require_caller=caller)
        with self.assertRaisesRegex(CustodyDenied,'^SHARED_ISSUANCE_WORKFLOW_DENIED_OR_UNCERTAIN$'):
            workflow.issue(**args)
        self.assertEqual(calls,[]);self.assertEqual(f.k.calls,[])
        self.assertEqual(store.journal._current()[2],{})

    def test_workflow_admission_substitution_denied_before_signing(self):
        import threading
        f,workflow,store,args=self.workflow();workflow._admission=threading.Lock()
        with self.assertRaisesRegex(CustodyDenied,'^SHARED_ISSUANCE_WORKFLOW_DENIED_OR_UNCERTAIN$'):
            workflow.issue(**args)
        self.assertEqual(f.k.calls,[])
        self.assertEqual(store.journal._current()[2],{})

    def test_workflow_automatically_persists_before_return(self):
        f,workflow,store,args=self.workflow();grant=workflow.issue(**args);op=store.read_operation(evidence_ref=grant['payload']['grant_ref'],authorize=lambda:None)
        self.assertEqual(op['resource_digest'],digest({'protocol':'imortal-shared-recovery-issue-v1','payload':grant['payload']}));self.assertEqual([v[1] for v in f.k.calls],['metadata','sign'])
    def test_workflow_failed_publication_never_retries_signing(self):
        f,workflow,store,args=self.workflow('missing')
        with self.assertRaises(CustodyDenied):workflow.issue(**args)
        self.assertTrue(f.spent())
        with self.assertRaises(CustodyDenied):workflow.issue(**args)
        self.assertEqual([v[1] for v in f.k.calls],['metadata','sign'])
    def test_workflow_uncertain_publication_unreadable(self):
        f,workflow,store,args=self.workflow('lost')
        with self.assertRaises(CustodyDenied):workflow.issue(**args)
        with self.assertRaises(CustodyDenied):store.read_operation(evidence_ref=f.p['grant_ref'],authorize=lambda:None)
        self.assertTrue(f.spent())
    def test_workflow_reentrant_call_denied(self):
        f,workflow,store,args=self.workflow('reenter');workflow.issue(**args);self.assertEqual([v[1] for v in f.k.calls],['metadata','sign'])
    def test_workflow_boolean_caller_denied_before_signing(self):
        f,workflow,store,args=self.workflow('boolean')
        with self.assertRaises(CustodyDenied):workflow.issue(**args)
        self.assertEqual(f.k.calls,[])
    def test_issuer_descriptor_does_not_accept_changed_signature(self):
        f,workflow,store,args=self.workflow();grant=workflow.issue(**args);grant['signature']=b'x'*64
        with self.assertRaises(CustodyDenied):f.service.committed_operation(grant=grant,authorize=lambda:None)
