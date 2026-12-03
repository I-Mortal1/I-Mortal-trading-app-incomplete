"""Actual software issuance/root records; external TEE and trust providers synthetic."""
import copy,unittest
from imortal_custody.common import CustodyDenied
from shared_recovery_commit import ProtectedSharedRecoveryCommitVerifier as Verifier
from test_shared_recovery_issuer import SharedIssuerTests

class SharedCommitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):SharedIssuerTests.setUpClass()
    def setUp(self):
        self.f=SharedIssuerTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.grant=self.f.issue();self.op=copy.deepcopy(self.f.gate._operation);self.allowed=True;self.workload_allowed=True;self.issuer_allowed=True;self.effect=None
        self.options=dict(issuer_journal=self.f.journal,root_authority=self.f.gate._authority,issuer_spki=self.f.k.der,issuer_fingerprint=self.f.pin,workload_digest='c'*64,read_operation=self.read,require_current_workload=self.workload,require_current_issuer=self.issuer,maximum_lifetime_seconds=60)
        self.verifier=Verifier(**self.options)
    def authorize(self):
        if not self.allowed:raise RuntimeError('PRIVATE_CALLER_SENTINEL')
    def read(self,**kw):kw['authorize']();return copy.deepcopy(self.op)
    def workload(self,**kw):
        kw['authorize']()
        if not self.workload_allowed:raise RuntimeError('PRIVATE_WORKLOAD_SENTINEL')
        if self.effect:self.effect()
    def issuer(self,**kw):
        kw['authorize']();self.assertEqual(kw['purpose'],'shared-account-recovery-authorization')
        if not self.issuer_allowed:raise RuntimeError('PRIVATE_ISSUER_SENTINEL')
    def verify(self,grant=None,**kw):return self.verifier(grant=self.grant if grant is None else grant,authorize=kw.get('authorize',self.authorize))
    def deny(self,**kw):
        with self.assertRaisesRegex(CustodyDenied,'^SHARED_ISSUANCE_COMMIT_DENIED_OR_UNCERTAIN$'):self.verify(**kw)
    def test_committed_grant_verified_without_new_authority(self):self.assertIsNone(self.verify())
    def test_root_signature_required(self):self.op['root_receipt']['signature']='x'*86;self.deny()
    def test_wrong_root_result(self):self.grant['signature']=b'x'*64;self.deny()
    def test_wrong_plan(self):self.op['resource_digest']='0'*64;self.deny()
    def test_wrong_workload(self):self.verifier=Verifier(**{**self.options,'workload_digest':'0'*64});self.deny()
    def test_wrong_subject(self):self.op['scope']['subject']['device_ref']='0'*64;self.deny()
    def test_extra_operation_field(self):self.op['encrypted_key']='DO_NOT_DISPLAY';self.deny()
    def test_extra_grant_field(self):self.grant['encrypted_key']='DO_NOT_DISPLAY';self.deny()
    def test_wrong_grant_id(self):self.grant['payload']['grant_ref']='0'*64;self.deny()
    def test_expired_grant(self):self.f.s.now+=60;self.f.r.now=self.f.s.now;self.deny()
    def test_expired_root(self):self.f.r.now+=121;self.deny()
    def test_current_issuer_revoked(self):self.issuer_allowed=False;self.deny()
    def test_workload_revoked(self):self.workload_allowed=False;self.deny()
    def test_caller_revoked(self):self.allowed=False;self.deny()
    def test_boolean_caller(self):self.deny(authorize=lambda:True)
    def test_boolean_workload(self):self.verifier=Verifier(**{**self.options,'require_current_workload':lambda **kw:True});self.deny()
    def test_boolean_issuer(self):self.verifier=Verifier(**{**self.options,'require_current_issuer':lambda **kw:True});self.deny()
    def test_provider_substitution(self):self.verifier.read=lambda **kw:self.op;self.deny()
    def test_root_provider_substitution(self):self.f.gate._authority.root.is_current=lambda *_:True;self.deny()
    def test_operation_changes_during_workload_check(self):self.effect=lambda:self.op.update(resource_digest='0'*64);self.deny()
    def test_revoked_during_workload_check(self):self.effect=lambda:setattr(self,'allowed',False);self.deny()
    def test_boolean_revision(self):self.op['scope']['grant_revision']=True;self.deny()
    def test_same_stream_denied(self):
        with self.assertRaises(CustodyDenied):Verifier(**{**self.options,'issuer_journal':self.f.gate.journal})
    def test_bad_key_pin(self):
        with self.assertRaises(CustodyDenied):Verifier(**{**self.options,'issuer_fingerprint':'0'*64})
    def test_not_only_a_signed_grant(self):
        self.f.journal.db.execute("DELETE FROM events")
        self.deny()
    def test_anchored_root_uncertain_record_denied(self):
        journal=self.f.gate.journal;opid=self.op['request_id']
        journal._append(lambda rows:{**rows[opid],'state':'uncertain','signature_digest':None})
        self.deny()
    def test_anchored_factor_binding_change_denied(self):
        slot=self.f.service.slot('grant',self.grant['payload']['grant_ref'])
        self.f.journal._append(lambda rows:{**rows[slot],'factor_slot':'0'*64})
        self.deny()
    def test_lifetime_policy_enforced(self):self.verifier=Verifier(**{**self.options,'maximum_lifetime_seconds':59});self.deny()
    def test_clock_rollback_during_workload_check(self):self.effect=lambda:setattr(self.f.r,'now',self.f.r.now-1);self.deny()
    def test_store_and_consumer_use_real_commit_verifier(self):
        from test_shared_recovery_store import SharedStoreTests
        from shared_recovery_store import ProtectedSharedRecoveryGrantStore
        from shared_recovery_authorization import ProtectedSharedRecoveryAuthorization
        from imortal_custody.common import digest
        import hashlib
        t=SharedStoreTests();t.setUp();self.addCleanup(t.doCleanups)
        def read(**kw):kw['authorize']();return copy.deepcopy(t.f.gate._operation)
        def workload(**kw):
            kw['authorize']()
            expected=digest({'payload':t.grant['payload'],'signature_sha256':hashlib.sha256(t.grant['signature']).hexdigest()})
            self.assertIs(t.f.gate.revalidate_completed(kw['operation'],result_digest=expected),True)
        verifier=Verifier(issuer_journal=t.f.journal,root_authority=t.f.gate._authority,issuer_spki=t.f.k.der,issuer_fingerprint=t.f.pin,workload_digest='c'*64,read_operation=read,require_current_workload=workload,require_current_issuer=t.f.s.issuer,maximum_lifetime_seconds=60)
        t.store=ProtectedSharedRecoveryGrantStore(**{**t.options,'require_issued_grant':verifier});t.publish();self.assertEqual(t.read(),t.grant)
        s=t.f.s;consumer=ProtectedSharedRecoveryAuthorization(**{**s.options,'issuer_spki':t.f.k.der,'issuer_fingerprint':t.f.pin,'read_grant':t.store.read_grant})
        self.assertFalse(consumer.consume(**s.args)['can_transact'])
        with self.assertRaises(CustodyDenied):consumer.consume(**s.args)
