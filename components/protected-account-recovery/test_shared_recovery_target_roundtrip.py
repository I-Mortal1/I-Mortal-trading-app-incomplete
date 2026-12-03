"""Full protected software path; hardware, mail, wallet and HSM are synthetic."""
import copy
import unittest
from imortal_custody.common import CustodyDenied
from shared_recovery_authorization import ProtectedSharedRecoveryAuthorization
from shared_recovery_target import ProtectedSharedRecoveryTarget as Target
from test_shared_recovery_target import SharedTargetTests
from test_shared_recovery_delivery import DeliveryTests

class SharedTargetRoundtripTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):SharedTargetTests.setUpClass()

    def setUp(self):
        t=SharedTargetTests();t.setUp();self.addCleanup(t.doCleanups);self.t=t
        d=DeliveryTests();d.setUp();self.addCleanup(d.doCleanups);self.d=d
        # Share the exact current protected relationship/factor fixture across
        # issuer and consumer, retaining separate journals and account state.
        for name in ('target','registration','replacement','rel','emails','now','pending','payload','subject'):
            if hasattr(t.s,name):setattr(d.f.s,name,copy.deepcopy(getattr(t.s,name)))
        t.s=d.f.s

    def fresh_request_services(self):
        # Production composition entry point, using synthetic protected providers.
        from shared_recovery_delivery import compose_bound_shared_recovery_request
        d=self.d;f=d.f;old=d.metadata;g=d.grants
        f.gate=f.r.make_gate();metadata_authority=f.r.make_gate();grant_authority=f.r.make_gate()
        def approve(**kw):
            kw['authorize']()
            authority={'operation':metadata_authority,'grant':grant_authority}[kw['phase']]
            challenge,receipt=f.r.root(authority,kw['plan'])
            return dict(challenge=challenge,root_receipt=receipt)
        delivery=compose_bound_shared_recovery_request(subject=copy.deepcopy(f.s.subject),current_subject=lambda:copy.deepcopy(f.s.subject),issuer_options={**f.options,'authority':f.gate},
            operation_options=dict(journal=old.journal,publication_authority=metadata_authority,
                reserved_streams=(f.gate.journal.stream,f.journal.stream,f.s.journal.stream,f.r.registry.journal.stream,f.r.members.stream),
                codec=old.codec,resolve_scope=old.scope,require_reference_access=old.access,require_current_workload=old.current_workload),
            grant_options=dict(journal=g.journal,authority=grant_authority,
                reserved_streams=(f.gate.journal.stream,f.journal.stream,f.s.journal.stream,old.journal.stream),
                codec=g.codec,resolve_scope=g.scope,require_grant_access=g.access),
            require_caller=d.caller,approve_publication=approve)
        d.delivery=delivery;d.issuance=delivery.issuance;d.metadata=delivery.issuance.store;d.grants=delivery.grants
        f.service=delivery.issuance.issuer

    def prepare(self,action='request-recovery',revision=2,pending=None):
        t,d=self.t,self.d
        service,args=t.operation(action,revision,pending)
        d.f.p.clear();d.f.p.update(copy.deepcopy(t.s.payload));d.f.p['issuer_fingerprint']=d.f.pin
        d.f.r.now=t.r.now
        self.fresh_request_services()
        ch,rc=d.f.r.root(d.f.gate,{'protocol':'imortal-shared-recovery-issue-v1','payload':d.f.p})
        d.args=dict(payload=d.f.p,challenge=ch,root_receipt=rc)
        consumer=ProtectedSharedRecoveryAuthorization(**{**t.s.options,'issuer_spki':d.f.k.der,
            'issuer_fingerprint':d.f.pin,'read_grant':d.grants.read_grant})
        service=Target(accounts=service.accounts,authorization=consumer,current_target_binding=t.current_binding,
            require_wallet_recovery=t.wallet,require_current_shared_authority=t.current_shared)
        return service,args

    def request(self):
        service,args=self.prepare();ready=self.d.deliver();result=service.apply(**args)
        return service,args,ready,result

    def test_delivered_grant_commits_pending_without_unlock(self):
        service,args,ready,result=self.request()
        self.assertEqual(ready['evidence_ref'],args['plan']['evidence_ref'])
        self.assertTrue(result['recovery_pending']);self.assertFalse(result['session_issued']);self.assertFalse(result['funds_unlock_authorized'])
        self.assertEqual([call[1] for call in self.d.f.k.calls],['metadata','sign'])
        with self.assertRaises(CustodyDenied):service.apply(**args)

    def test_complete_path_without_original_key_revokes_original(self):
        service,args,_,_=self.request();pending=args['plan']['pending']
        del self.t.r.keys[self.t.r.original]
        self.t.r.now=self.t.s.now=pending['not_before']
        service,args=self.prepare('complete-recovery',3,pending)
        self.d.deliver();result=service.apply(**args)
        _,record=service.accounts._load(self.t.target_account)
        self.assertEqual(record['owner_device_ref'],self.t.r.replacement)
        self.assertEqual(record['devices'][self.t.r.original]['status'],'revoked')
        self.assertEqual(record['authorization_epoch'],2)
        self.assertNotIn(self.t.s.subject['device_ref'],record['devices'])
        self.assertFalse(result['can_transact']);self.assertFalse(result['funds_unlock_authorized'])
        old={**self.t.s.subject,'account_ref':self.t.target_account,'device_ref':self.t.r.original}
        self.assertIsNone(service.accounts.verified_for_login(subject=old,registration_ref='7'*64,authorize=lambda:None))
        self.assertEqual([call[1] for call in self.d.f.k.calls],['metadata','sign','metadata','sign'])

    def test_helper_revoked_after_delivery_cannot_commit(self):
        service,args=self.prepare();self.d.deliver();self.t.s.helper_allowed=False
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.assertEqual(self.t.r.members._current()[0],1)

    def test_target_email_changed_after_delivery_cannot_commit(self):
        service,args=self.prepare();self.d.deliver();self.t.s.emails[self.t.target_account]['revision']+=1
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.assertEqual(self.t.r.members._current()[0],1)

    def test_wallet_uncertainty_spends_grant_without_account_commit(self):
        service,args=self.prepare();self.d.deliver();self.t.wallet_mode='lost'
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.assertIsNotNone(self.t.s.journal.current(service.authorization.slot('grant',args['plan']['evidence_ref'])))
        self.assertEqual(self.t.r.members._current()[0],1)
        self.t.wallet_mode='ok'
        with self.assertRaises(CustodyDenied):service.apply(**args)

    def test_lost_delivery_reply_reconciles_without_second_signature(self):
        service,args=self.prepare();self.d.mode='lost-reply'
        with self.assertRaises(CustodyDenied):self.d.deliver()
        self.d.mode='ok'
        status=self.d.delivery.status(evidence_ref=args['plan']['evidence_ref'])
        self.assertTrue(status['operation_and_grant_stored']);self.assertFalse(status['can_transact'])
        self.assertTrue(service.apply(**args)['recovery_pending'])
        self.assertEqual([call[1] for call in self.d.f.k.calls],['metadata','sign'])

    def test_lost_account_commit_reply_cannot_be_replayed(self):
        service,args=self.prepare();self.d.deliver();original=self.t.r.members._append
        def lost(make):original(make);raise RuntimeError('SYNTHETIC_LOST_ACCOUNT_REPLY')
        self.t.r.members._append=lost
        with self.assertRaises(CustodyDenied):service.apply(**args)
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.assertEqual([call[1] for call in self.d.f.k.calls],['metadata','sign'])
        with self.assertRaises(CustodyDenied):service.accounts._load(self.t.target_account)

if __name__=='__main__':unittest.main()
