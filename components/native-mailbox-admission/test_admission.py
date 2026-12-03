"""I_Mortal public metadata/denial tests; no software signing or key creation."""
from pathlib import Path
import base64,importlib.util,json,sys,unittest
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'components/tee-wallet-custody'))
spec=importlib.util.spec_from_file_location('I_Mortal_native_mailbox',Path(__file__).with_name('admission.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
from imortal_custody.common import CustodyDenied,canonical
from imortal_custody.google_hsm import P256SignatureProfile
PUBLIC=json.loads((ROOT/'deployment/google-hsm/public-enrollment.candidate.json').read_text())['keys']['release']

class Transport:
    def __init__(self):self.calls=0
    def exchange(self,request):self.calls+=1;raise AssertionError('No transport expected')
class Poison:
    calls=0
    def __deepcopy__(self,memo):Poison.calls+=1;raise AssertionError()
    def __eq__(self,other):Poison.calls+=1;raise AssertionError()
class ForeignScope(dict):
    def __deepcopy__(self,memo):Poison.calls+=1;raise AssertionError()

class Tests(unittest.TestCase):
    def setUp(self):
        self.transport=Transport()
        self.profile=P256SignatureProfile(public_key_der=bytes.fromhex(PUBLIC['publicSpkiDerHex']),version=PUBLIC['version'],role='release')
        self.scope={k:('a'*64) for k in ('native_grant_ref','info_digest','plan_digest','root_request_digest','operator_digest')}
        self.scope.update({k:1 for k in ('native_pid','native_uid','creator_pid','creator_uid','worker_pid','worker_uid')})
        self.scope.update(purpose='verification-mailbox',action='enroll')
    def build(self,**changes):
        args=dict(transport=self.transport,signature_profile=self.profile,clock=lambda:100,minimum_revision=1,expected_scope=self.scope)
        return m.SignedNativeMailboxAdmission(**{**args,**changes})
    def wire(self):
        return dict(payload=dict(protocol='imortal-native-mailbox-admission-receipt-v1',nonce='a'*64,request_digest='b'*64,revision=1,issued_at=100,expires_at=110,approved=True),signature=base64.urlsafe_b64encode(bytes(64)).decode().rstrip('='))
    def test_public_profile_only(self):
        a=self.build();a._profile()
        self.assertEqual(self.profile.fingerprint,PUBLIC['publicSpkiSha256'])
        self.assertFalse(hasattr(a,'sign'));self.assertEqual(self.transport.calls,0)
    def test_scope_requires_every_exact_field(self):
        for name in self.scope:
            with self.subTest(name=name),self.assertRaises(CustodyDenied):self.build(expected_scope={k:v for k,v in self.scope.items() if k!=name})
        with self.assertRaises(CustodyDenied):self.build(expected_scope={**self.scope,'extra':False})
    def test_digest_and_identity_types(self):
        for name,value in self.scope.items():
            if name in ('purpose','action'):continue
            values=(None,True,'A'*64,'0'*64,Poison()) if type(value)is str else (None,True,-1,2**31,'1')
            for changed in values:
                with self.subTest(name=name,value=type(changed).__name__),self.assertRaises(CustodyDenied):self.build(expected_scope={**self.scope,name:changed})
    def test_mailbox_purpose_and_enroll_only(self):
        for name,value in [('purpose','uniswap-api-key'),('purpose','imap'),('action','release'),('action','read-inbox')]:
            with self.subTest(name=name,value=value),self.assertRaises(CustodyDenied):self.build(expected_scope={**self.scope,name:value})
    def test_foreign_scope_hooks_not_invoked(self):
        Poison.calls=0
        for value in (ForeignScope(self.scope),{**self.scope,'purpose':Poison()},{**self.scope,'action':Poison()}):
            with self.assertRaises(CustodyDenied):self.build(expected_scope=value)
        self.assertEqual(Poison.calls,0)
    def test_revision_and_role_required(self):
        for value in (None,True,0,-1,2**63):
            with self.subTest(value=value),self.assertRaises(CustodyDenied):self.build(minimum_revision=value)
        profile=P256SignatureProfile(public_key_der=bytes.fromhex(PUBLIC['publicSpkiDerHex']),version=PUBLIC['version'],role='checkpoint')
        with self.assertRaises(CustodyDenied):self.build(signature_profile=profile)
    def test_generic_or_absent_channel_denied_before_transport(self):
        for value in (None,True,{},object()):
            with self.subTest(kind=type(value).__name__),self.assertRaises(CustodyDenied):self.build().authorize_current(channel=value)
        self.assertEqual(self.transport.calls,0)
    def test_scope_or_lock_substitution_denied(self):
        a=self.build();a.scope['plan_digest']='c'*64
        with self.assertRaises(CustodyDenied):a.authorize_current(channel=None)
        a=self.build();a._lock=object()
        with self.assertRaises(CustodyDenied):a.authorize_current(channel=None)
        self.assertEqual(self.transport.calls,0)
    def test_busy_has_no_queue(self):
        a=self.build();a._lock.acquire()
        try:
            with self.assertRaisesRegex(CustodyDenied,'NATIVE_MAILBOX_ADMISSION_BUSY'):a.authorize_current(channel=None)
        finally:a._lock.release()
        self.assertEqual(self.transport.calls,0)
    def test_bad_clock_denied(self):
        for value in (None,True,-1,2**63,float('nan')):
            with self.subTest(value=type(value).__name__),self.assertRaises(CustodyDenied):self.build(clock=lambda:value).authorize_current(channel=None)
        self.assertEqual(self.transport.calls,0)
    def test_schema_success_is_not_signature_success(self):
        wire=self.wire();payload,signature=m._decode_receipt(wire)
        self.assertTrue(payload['approved']);self.assertEqual(len(signature),64)
        with self.assertRaises(Exception):self.profile.verify(signature,canonical(payload))
        self.assertEqual(self.transport.calls,0)
    def test_receipt_fields_and_types(self):
        for name in self.wire()['payload']:
            wire=self.wire();del wire['payload'][name]
            with self.subTest(missing=name),self.assertRaises(CustodyDenied):m._decode_receipt(wire)
        for name,value in [('protocol','imortal-native-uniswap-admission-receipt-v1'),('nonce','A'*64),('nonce',Poison()),('request_digest',None),('revision',True),('revision',0),('issued_at',1.0),('expires_at',2**63),('approved',1),('approved','true')]:
            wire=self.wire();wire['payload'][name]=value
            with self.subTest(name=name,value=type(value).__name__),self.assertRaises(CustodyDenied):m._decode_receipt(wire)
    def test_signature_shape_and_foreign_payload_denied(self):
        for signature in ('','A'*85,'A'*87,'!'*86,'A'*86+'='):
            wire=self.wire();wire['signature']=signature
            with self.subTest(length=len(signature)),self.assertRaises(CustodyDenied):m._decode_receipt(wire)
        for value in (None,[],ForeignScope(self.wire()['payload']),Poison()):
            wire=self.wire();wire['payload']=value
            with self.assertRaises(CustodyDenied):m._decode_receipt(wire)
    def test_receipt_does_not_invoke_foreign_hooks(self):
        Poison.calls=0
        values=[ForeignScope(self.wire()),{'payload':Poison(),'signature':'A'*86}]
        for field in ('protocol','nonce','revision','approved'):
            wire=self.wire();wire['payload'][field]=Poison();values.append(wire)
        for wire in values:
            with self.assertRaises(CustodyDenied):m._decode_receipt(wire)
        self.assertEqual(Poison.calls,0)

if __name__=='__main__':unittest.main(verbosity=2)
