"""Signed software root/workload/channel proofs; native SNP worker is mocked."""
import copy
import unittest
import uuid
from dataclasses import replace
import test_registration_tee as tee
import test_operation_boundary as roots
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.checkpoint import b64
from imortal_custody.private_records import RecordScope
from imortal_custody.uniswap_credentials import ORIGIN,PURPOSE
from imortal_custody.uniswap_enrollment_authority import ProtectedUniswapEnrollmentAuthorization,describe


class Tests(unittest.TestCase):
    make_gate=tee.TeeTests.make_gate
    collect=tee.TeeTests.collect
    @classmethod
    def setUpClass(cls): tee.TeeTests.setUpClass.__func__(cls)
    def setUp(self):
        tee.TeeTests.setUp(self)
        self.scope=RecordScope(*(str(uuid.uuid4()) for _ in range(3)),1,'connection')
        self.request=dict(enrollment_ref='d'*64,credential_ref='e'*64,origin=ORIGIN,purpose=PURPOSE)
    def tearDown(self): tee.TeeTests.tearDown(self)
    def prepare(self):
        plan=describe(request=self.request,scope=self.scope,intent_ref='f'*64,
                      operator_digest=digest(self.subject),root_policy=self.gate.policy)
        challenge=self.gate.issue(subject=self.subject,operation='record.write',resource_digest=digest(plan),
                    workload_digest='c'*64,policy_revision=1,grant_revision=1)
        receipt=roots.OperationTests.receipt(self,challenge)
        receipt['payload']['workload_digest']='c'*64
        receipt['signature']=b64(self.key.sign(canonical(receipt['payload'])))
        return dict(authority=self.gate,operator_digest=digest(self.subject),plan=plan,
                    challenge=challenge,root_receipt=receipt)
    def test_describe_request_never_invokes_active_comparison(self):
        touched=[]
        class Poison:
            def __eq__(self,other):touched.append('eq');return False
            def __deepcopy__(self,memo):touched.append('copy');return 'bad'
        with self.assertRaises(CustodyDenied):
            describe(request={**self.request,'origin':Poison()},scope=self.scope,intent_ref='f'*64,
                     operator_digest=digest(self.subject),root_policy=self.gate.policy)
        self.assertEqual(touched,[])

    def test_root_receipt_copy_hook_denies_before_consumption(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append(True);return {}
        args=self.prepare();args['root_receipt']={'payload':Poison()}
        with self.assertRaises(CustodyDenied):ProtectedUniswapEnrollmentAuthorization(**args)
        self.assertEqual(touched,[]);self.assertIsNone(self.gate._operation)

    def authorize(self,service,**changes):
        return service.authorize_quote_credential(**dict(request=self.request,scope=self.scope,
                                                        operation='stage',**changes))
    def test_exact_grant_revalidated_and_abort_burns_it(self):
        args=self.prepare();service=ProtectedUniswapEnrollmentAuthorization(**args)
        self.assertTrue(self.authorize(service));service.abort()
        self.assertEqual(self.journal.current(args['challenge']['request_id'])['state'],'uncertain')
        with self.assertRaises(CustodyDenied): self.authorize(service)
        args['authority']=self.make_gate()
        with self.assertRaises(CustodyDenied): ProtectedUniswapEnrollmentAuthorization(**args)
    def test_unsigned_root_and_wrong_actor_denied(self):
        args=self.prepare();bad=copy.deepcopy(args['root_receipt']);bad['signature']=b64(b'x'*64)
        with self.assertRaises(CustodyDenied):
            ProtectedUniswapEnrollmentAuthorization(**{**args,'root_receipt':bad})
        with self.assertRaises(CustodyDenied):
            ProtectedUniswapEnrollmentAuthorization(**{**args,'operator_digest':'0'*64})
    def test_request_scope_and_action_substitution_denied(self):
        service=ProtectedUniswapEnrollmentAuthorization(**self.prepare())
        for request,scope,operation in (({**self.request,'credential_ref':'0'*64},self.scope,'stage'),
                (self.request,replace(self.scope,revision=2),'stage'),
                (self.request,self.scope,'publish'),(self.request,self.scope,'release')):
            with self.assertRaises(CustodyDenied):
                service.authorize_quote_credential(request=request,scope=scope,operation=operation)
        service.abort()
    def test_root_or_workload_revocation_denied(self):
        service=ProtectedUniswapEnrollmentAuthorization(**self.prepare())
        self.current=False
        with self.assertRaises(CustodyDenied): self.authorize(service)
        self.current=True;self.trusted=False
        with self.assertRaises(CustodyDenied): self.authorize(service)
        service.abort()
    def test_channel_change_denies_and_wipes_input_before_stager(self):
        service=ProtectedUniswapEnrollmentAuthorization(**self.prepare())
        self.channel.current_spki_digest.return_value='0'*64
        key=bytearray(b'synthetic-uniswap-only')
        with self.assertRaises(CustodyDenied): service.stage_input(stager=object(),api_key=key)
        self.assertFalse(any(key))
    def test_expiry_and_plan_mutation_denied(self):
        service=ProtectedUniswapEnrollmentAuthorization(**self.prepare())
        service._plan['intent_ref']='0'*64
        with self.assertRaises(CustodyDenied): self.authorize(service)
        service._plan['intent_ref']='f'*64;self.now=1100
        with self.assertRaises(CustodyDenied): self.authorize(service)
        service.abort()
    def test_extra_input_plan_fields_cannot_grant_authority(self):
        args=self.prepare();args['plan']['approved']=True
        with self.assertRaises(CustodyDenied): ProtectedUniswapEnrollmentAuthorization(**args)
        self.assertEqual(self.journal.current(args['challenge']['request_id'])['state'],'issued')
    def test_foreign_thread_cannot_use_grant(self):
        import threading
        service=ProtectedUniswapEnrollmentAuthorization(**self.prepare());denied=[]
        def invoke():
            try: self.authorize(service)
            except CustodyDenied: denied.append(True)
        thread=threading.Thread(target=invoke);thread.start();thread.join(timeout=5)
        self.assertFalse(thread.is_alive());self.assertEqual(denied,[True]);service.abort()
    def test_integrated_inactive_staging_and_root_completion(self):
        import test_uniswap_credential_registry as registry_fixtures
        from imortal_custody.uniswap_enrollment import ProtectedUniswapCredentialStager
        from imortal_custody.journal import AuthorizationJournal,GENESIS
        from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
        f=registry_fixtures.Tests();f.setUp();self.addCleanup(f.tearDown)
        # The standalone record fixture uses the same stream name as the root
        # fixture. Give the integrated composition a separate data stream.
        f.f.anchor.enroll('8'*64,dict(sequence=0,head=GENESIS))
        f.f.journal.close()
        f.f.journal=AuthorizationJournal(f.f.root/'input-data',stream='8'*64,anchor=f.f.anchor,bootstrap=True)
        f.f.repo=AnchoredPrivateRecordRepository(journal=f.f.journal,codec=f.f.codec)
        f.registry=f.make_registry()
        self.scope=f.f.scope;self.request={**f.request,'enrollment_ref':f.args['enrollment_ref']}
        f.reserve()
        service=ProtectedUniswapEnrollmentAuthorization(**self.prepare())
        f.authority=service;registry=f.make_registry()
        stager=ProtectedUniswapCredentialStager(records=f.f.repo,registry=registry)
        key=bytearray(b'synthetic-uniswap-only')
        result=service.stage_input(stager=stager,api_key=key)
        self.assertFalse(any(key));self.assertTrue(result['staged']);self.assertFalse(result['activated'])
        self.assertFalse(registry.quote_credential_is_current(f.request))
        with self.assertRaises(CustodyDenied): service.stage_input(stager=stager,api_key=bytearray(b'synthetic-replay'))


if __name__=='__main__':unittest.main()
