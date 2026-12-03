"""I_Mortal isolated public inspection class fixture; no keys/signing/providers."""
import ast,hashlib,json,threading,unittest
from pathlib import Path
from types import SimpleNamespace,MethodType
ROOT=Path(__file__).resolve().parents[3]
class Denied(Exception):pass
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def snapshot(value):return json.loads(canonical(value))
def digest(value):return hashlib.sha256(canonical(value)).hexdigest()
def hex_digest(value):
    if type(value) is not str or len(value)!=64 or any(c not in '0123456789abcdef' for c in value):raise ValueError()
    return value
class Policy:
    def verify_context(self,*args):pass
class Connections:
    def __init__(self,state):self.state=state;self.calls=0
    def inspect(self,**kwargs):kwargs['authorize']();return 'public-lease'
    def revalidate(self,*args,**kwargs):
        kwargs['authorize']();self.calls+=1
        if self.calls==1:self.state.now=self.state.advance
    def revalidate_deadline(self,*args,**kwargs):
        self.revalidate(*args,**kwargs)
        return self.state.deadlines[min(self.calls-1,len(self.state.deadlines)-1)]
class Tests(unittest.TestCase):
    def fixture(self,advance,source=None):
        source=source or ROOT/'components/tee-wallet-custody/imortal_custody/inspection_worker.py'
        node=next(n for n in ast.parse(source.read_text()).body if isinstance(n,ast.ClassDef) and n.name=='ProtectedTransactionInspector')
        namespace=dict(threading=threading,MethodType=MethodType,CustodyDenied=Denied,canonical=canonical,digest=digest,
            hex_digest=hex_digest,snapshot_inspection_json=snapshot,ProtectedConnectionInspector=Connections,AccountAuthorityPolicy=Policy)
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<I_Mortal-public-inspection-fixture>','exec'),namespace)
        state=SimpleNamespace(now=1000,advance=advance,issued=[],deadlines=[1030])
        request={'context':dict(zip(('account_ref','device_ref','session_ref','grant_ref'),(c*64 for c in 'abcd'))),'permit':{'wallet':'public-wallet'}}
        binding={'request_digest':digest(request),'signer_fingerprint':'e'*64};authority={};encoded=b'1'*32
        expected={'protocol':'imortal-transaction-inspection-v2','custody_binding_digest':digest(binding),
            'request_digest':digest(request),'signing_digest':encoded.hex(),'root_authority_digest':digest(authority),
            'inspection_policy_digest':'5'*64,'inspector_workload_digest':'6'*64}
        envelope=dict(expected=expected,request=request,binding=binding,authority=authority)
        manifest={'request_digest':digest(request),'subject_digest':digest(request['context']),
            'records':[{'kind':'public-fixture','scope':{'subject_digest':digest(request['context'])},'value':{}}]}
        decoded={'request_digest':digest(request),'signing_digest':encoded.hex(),'account_ref':request['context']['account_ref'],
            'wallet':'public-wallet','network_ref':'3'*64}
        simulation={'request_digest':digest(request),'signing_digest':encoded.hex(),'decoded_digest':digest(decoded),
            'network_ref':'3'*64,'state_digest':'4'*64,'expires_at':1030,'success':True}
        def issue(payload):state.issued.append(payload);return {'payload':payload,'signature':'PUBLIC-NONCRYPTOGRAPHIC-FIXTURE'}
        worker=namespace['ProtectedTransactionInspector'](connections=Connections(state),account_policy=Policy(),
            context_store=SimpleNamespace(resolve=lambda _:manifest,is_current=lambda *_:True),encode_digest=lambda _:encoded,
            decode=lambda _:decoded,authorize=lambda *_:True,simulate=lambda *_:simulation,issue_receipt=issue,
            clock=lambda:state.now,policy_digest='5'*64,workload_digest='6'*64)
        return worker,envelope,state
    def test_exact_expiry_denies_before_issuer(self):
        worker,envelope,state=self.fixture(1030)
        with self.assertRaises(Denied):worker.review(envelope)
        self.assertEqual(state.issued,[])
    def test_past_expiry_denies_before_issuer(self):
        worker,envelope,state=self.fixture(1031)
        with self.assertRaises(Denied):worker.review(envelope)
        self.assertEqual(state.issued,[])
    def test_remaining_second_preserves_legitimate_result(self):
        worker,envelope,state=self.fixture(1029);result=worker.review(envelope)
        self.assertEqual(len(state.issued),1);self.assertEqual(result['payload']['expires_at'],1030)
        self.assertEqual(result['payload']['issued_at'],1029)
    def test_unchanged_clock_preserves_legitimate_result(self):
        worker,envelope,state=self.fixture(1000);result=worker.review(envelope)
        self.assertEqual(len(state.issued),1);self.assertEqual(result['payload']['issued_at'],1000)
    def test_connection_deadline_shortens_receipt(self):
        worker,envelope,state=self.fixture(1000);state.deadlines=[1005]
        result=worker.review(envelope)
        self.assertEqual(len(state.issued),1);self.assertEqual(result['payload']['expires_at'],1005)
    def test_earliest_of_multiple_connections_limits_receipt(self):
        worker,envelope,state=self.fixture(1000);state.deadlines=[1010,1005]
        manifest=worker.store.resolve(None);manifest['records'].append(snapshot(manifest['records'][0]))
        result=worker.review(envelope)
        self.assertEqual(result['payload']['expires_at'],1005)
    def test_expired_connection_deadline_denies_before_issuer(self):
        worker,envelope,state=self.fixture(1000);state.deadlines=[1000]
        with self.assertRaises(Denied):worker.review(envelope)
        self.assertEqual(state.issued,[])
    def test_invalid_connection_deadline_denies_before_issuer(self):
        for value in (True,None,'1030',1030.0):
            worker,envelope,state=self.fixture(1000);state.deadlines=[value]
            with self.subTest(value=value),self.assertRaises(Denied):worker.review(envelope)
            self.assertEqual(state.issued,[])
    def test_clock_rollback_denies_before_issuer(self):
        worker,envelope,state=self.fixture(999)
        with self.assertRaises(Denied):worker.review(envelope)
        self.assertEqual(state.issued,[])
    def test_decoder_cannot_replace_authorization_dependency(self):
        worker,envelope,state=self.fixture(1000);original=worker.decode
        worker.authorize=lambda *_:False
        def decode(request):
            worker.authorize=lambda *_:True
            return original(request)
        worker.decode=decode
        with self.assertRaises(Denied):worker.review(envelope)
        self.assertEqual(state.issued,[])
    def test_simulator_cannot_replace_policy_or_issuer(self):
        for field in ('policy','workload','issue','clock'):
            worker,envelope,state=self.fixture(1000);original=worker.simulate
            def simulate(request,decoded):
                setattr(worker,field,'7'*64 if field in ('policy','workload') else lambda *_:None)
                return original(request,decoded)
            worker.simulate=simulate
            with self.subTest(field=field),self.assertRaises(Denied):worker.review(envelope)
            self.assertEqual(state.issued,[])
    def test_store_cannot_replace_its_currentness_method(self):
        worker,envelope,state=self.fixture(1000);original=worker.store.resolve
        def resolve(value):
            worker.store.is_current=lambda *_:True
            return original(value)
        worker.store.resolve=resolve
        with self.assertRaises(Denied):worker.review(envelope)
        self.assertEqual(state.issued,[])
    def test_issuer_dependency_mutation_withholds_result(self):
        worker,envelope,state=self.fixture(1000);original=worker.issue
        def issue(payload):
            result=original(payload);worker.store.is_current=lambda *_:True;return result
        worker.issue=issue
        with self.assertRaises(Denied):worker.review(envelope)
        self.assertEqual(len(state.issued),1)
if __name__=='__main__':unittest.main()
