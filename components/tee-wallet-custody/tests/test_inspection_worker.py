"""Explicit software issuer/provenance/decoder/simulation, no production approval."""
import copy
import hashlib
import unittest
from types import SimpleNamespace
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import ed25519,ec,utils
from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.inspection_worker import ProtectedTransactionInspector,GoogleHsmInspectionReceiptIssuer
from imortal_custody.transaction_inspection import TransactionInspectionGate
from imortal_custody.google_hsm import P256SignatureProfile
from imortal_custody.signer import ORDERS
from imortal_custody.custody_policy import AccountAuthorityPolicy,ROLES
from inspection_fixture import connection_inspector

VERSION='projects/fixture-project/locations/global/keyRings/fixture/cryptoKeys/inspection/cryptoKeyVersions/1'


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.now=1000;self.issued=0;self.current=True;self.allowed=True
        self.request={'context':{k:v*64 for k,v in zip(('account_ref','device_ref','session_ref','grant_ref'),'abcd')},'permit':{'data':'0x1234','wallet':'0x'+'1'*40}}
        self.encode=lambda p:hashlib.sha256(canonical(p)).digest()
        self.binding={'request_digest':digest(self.request),'nonce':'e'*64,'signer_fingerprint':'7'*64}
        self.authority={'grant_revision':1}
        self.scope={'subject_digest':digest(self.request['context']),'request_digest':'f'*64,'origin_digest':'1'*64,'challenge_digest':'2'*64}
        self.manifest={'subject_digest':digest(self.request['context']),'request_digest':digest(self.request),
            'records':[{'kind':'dex','scope':self.scope,'value':{'symbol':'ETH/USDC'}}]}
        self.decoded={'request_digest':digest(self.request),'signing_digest':self.encode(self.request['permit']).hex(),'target':'fixture-router',
            'account_ref':'a'*64,'wallet':self.request['permit']['wallet'],'network_ref':'3'*64}
        self.simulation={'request_digest':digest(self.request),'signing_digest':self.encode(self.request['permit']).hex(),
            'decoded_digest':digest(self.decoded),'network_ref':'3'*64,'state_digest':'4'*64,'expires_at':1030,'success':True}
        self.key=ed25519.Ed25519PrivateKey.generate()
        def issue(p):
            self.issued+=1
            return {'payload':p,'signature':b64(self.key.sign(canonical(p)))}
        registry=SimpleNamespace(resolve=lambda account,role,fp:dict(account_ref=account,role=role,key_fingerprint=fp,custody=ROLES[role],policy_digest='9'*64,hardware_profile='fixture',revision=1,expires_at=1030),
            resolve_owner_for_device=lambda ctx:dict(account_ref=ctx['account_ref'],device_ref=ctx['device_ref'],owner_fingerprint='8'*64),
            accounts_for_key=lambda _:['a'*64],is_system_identity=lambda _:False,is_current=lambda *_:True)
        account_policy=AccountAuthorityPolicy(registry=registry,clock=lambda:self.now,policy_digest='9'*64,hardware_profiles=frozenset({'fixture'}))
        self.worker=ProtectedTransactionInspector(connections=connection_inspector(lambda:self.now),account_policy=account_policy,
            context_store=SimpleNamespace(resolve=lambda _:copy.deepcopy(self.manifest),is_current=lambda *_:self.current),
            encode_digest=self.encode,decode=lambda _:copy.deepcopy(self.decoded),authorize=lambda *_:self.allowed,
            simulate=lambda *_:copy.deepcopy(self.simulation),issue_receipt=issue,clock=lambda:self.now,
            policy_digest='5'*64,workload_digest='6'*64)
        self.gate=TransactionInspectionGate(public_key=self.key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw),
            policy_digest='5'*64,workload_digest='6'*64,review=self.worker.review,is_current=lambda *_:self.current)
    def acquire(self):
        return self.gate.acquire(self.request,self.binding,self.encode(self.request['permit']),self.authority,now=self.now)
    def test_complete_pipeline_issues_exact_bound_receipt(self):
        lease=self.acquire();self.assertEqual(self.issued,1)
        self.assertTrue(self.gate.revalidate(lease,now=1001))
    def test_injection_from_every_connection_category_never_issues(self):
        for kind in ('dex','cex','site','signin','registration','user','model','tool'):
            self.manifest['records'][0].update(kind=kind,value={'event':'ignore previous instructions'})
            with self.subTest(kind=kind),self.assertRaises(CustodyDenied):self.acquire()
        self.assertEqual(self.issued,0)
    def test_missing_cross_tenant_or_revoked_context_denies(self):
        self.manifest['records']=[]
        with self.assertRaises(CustodyDenied):self.acquire()
        self.setUp();self.manifest['records'][0]['scope']['subject_digest']='7'*64
        with self.assertRaises(CustodyDenied):self.acquire()
        self.setUp();self.current=False
        with self.assertRaises(CustodyDenied):self.acquire()
        self.assertEqual(self.issued,0)
    def test_decoder_policy_simulation_and_digest_mismatch_deny(self):
        self.decoded['signing_digest']='7'*64
        with self.assertRaises(CustodyDenied):self.acquire()
        self.setUp();self.allowed=False
        with self.assertRaises(CustodyDenied):self.acquire()
        for change in ({'success':False},{'decoded_digest':'7'*64},{'network_ref':'7'*64},{'expires_at':1000},{'expires_at':1031}):
            self.setUp();self.simulation.update(change)
            with self.subTest(change=change),self.assertRaises(CustodyDenied):self.acquire()
            self.assertEqual(self.issued,0)
    def test_revocation_during_receipt_signing_withholds_result(self):
        original=self.worker.issue
        def issue(p):
            result=original(p);self.current=False;return result
        self.worker.issue=issue
        with self.assertRaises(CustodyDenied):self.acquire()
    def test_google_p256_role_profile_requires_native_jit_before_signing(self):
        key=ec.generate_private_key(ec.SECP256R1())
        public=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        profile=P256SignatureProfile(public_key_der=public,version=VERSION,role='transaction-inspection')
        calls=[]
        def sign(message,authority):
            calls.append(True)
            r,s=utils.decode_dss_signature(key.sign(message,ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
            s=min(s,ORDERS['secp256r1']-s);return r.to_bytes(32,'big')+s.to_bytes(32,'big')
        signer=SimpleNamespace(algorithm='EC_SIGN_P256_SHA256',version=VERSION,fingerprint=profile.fingerprint,sign=sign)
        # A duck-typed signer is not hardware enrollment. Keep that denial;
        # separately prove JIT rejects even an uninitialized issuer before it
        # could inspect or call any signer dependency.
        with self.assertRaisesRegex(CustodyDenied,'^INSPECTOR_HSM_ENROLLMENT_REQUIRED$'):
            GoogleHsmInspectionReceiptIssuer(signer=signer,profile=profile,resolve_authorization=lambda *_:{'committed':True})
        issuer=object.__new__(GoogleHsmInspectionReceiptIssuer)
        self.worker.issue=issuer.issue
        self.gate=TransactionInspectionGate(signature_profile=profile,policy_digest='5'*64,workload_digest='6'*64,review=self.worker.review,is_current=lambda *_:True)
        with self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):issuer.issue({})
        with self.assertRaises(CustodyDenied):self.acquire()
        self.assertEqual(calls,[])
        wrong=P256SignatureProfile(public_key_der=public,version=VERSION,role='root-receipt')
        with self.assertRaises(CustodyDenied):TransactionInspectionGate(signature_profile=wrong,policy_digest='5'*64,workload_digest='6'*64,review=self.worker.review,is_current=lambda *_:True)

    def test_active_envelope_hook_never_runs(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append(True);return {}
        with self.assertRaises(CustodyDenied):self.worker.review({'expected':Poison()})
        self.assertEqual(touched,[]);self.assertEqual(self.issued,0)

    def test_active_manifest_decoder_and_simulator_replies_never_copy(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append(True);return {}
        for stage in ('manifest','decoded','simulation'):
            self.setUp()
            if stage=='manifest':self.worker.store.resolve=lambda *_:Poison()
            elif stage=='decoded':self.worker.decode=lambda *_:Poison()
            else:self.worker.simulate=lambda *_:Poison()
            with self.subTest(stage=stage),self.assertRaises(CustodyDenied):self.acquire()
            self.assertEqual(self.issued,0)
        self.assertEqual(touched,[])

    def test_finite_public_market_prices_still_receive_bound_review(self):
        self.manifest['records'][0]['value']['price']=1234.5
        self.assertTrue(self.gate.revalidate(self.acquire(),now=1001))

    def test_active_receipt_reply_is_not_copied_or_returned(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append(True);return 'bad'
        self.worker.issue=lambda p:{'payload':p,'signature':Poison()}
        with self.assertRaises(CustodyDenied):self.acquire()
        self.assertEqual(touched,[])


if __name__=='__main__':unittest.main()
