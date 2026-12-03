"""Software protected-engine fixtures; no hardware, secrets service or live keys."""
import ast,base64,copy,hashlib,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.tee_ed25519 import TeeEd25519Vault,ProtectedEd25519Engine

def engine_fixture(*,allowed=lambda:True,on_sign=None):
    receipt=Ed25519PrivateKey.generate();keys={};calls=[]
    def enroll(op):
        key=Ed25519PrivateKey.generate();ref=hashlib.sha256(canonical(op)).hexdigest();keys[ref]=key
        payload={'protocol':'imortal-native-ed25519-enrollment-receipt-v2','operation_digest':digest(op),'engine_binding':'e'*64,'engine_key_ref':ref,'public_key':key.public_key().public_bytes_raw().hex()}
        calls.append(('enroll',copy.deepcopy(op)))
        return {'payload':payload,'signature':base64.b64encode(receipt.sign(canonical(payload))).decode(),'possession_signature':base64.b64encode(key.sign(canonical(op))).decode()}
    def sign(op,message):
        calls.append(('sign',copy.deepcopy(op)))
        signature=keys[op['engine_key_ref']].sign(message)
        if on_sign:on_sign()
        return signature
    engine=ProtectedEd25519Engine(binding_digest='e'*64,receipt_public_key=receipt.public_key().public_bytes_raw(),enroll=enroll,sign=sign,current=lambda _:allowed())
    return engine,calls

class TeeEd25519Tests(unittest.TestCase):
 def setUp(self):
  self.scope={'protocol':'imortal-tee-solana-key-v1','account_ref':'a'*64,'device_ref':'b'*64,'key_ref':'c'*64,'network_ref':'d'*64,'revision':1}
  self.message=b'fixture decoded Solana message';self.allowed=True;self.tee=True;self.mode='';outer=self
  class Root:
   envelope=None;enrollment_hash=None;reserved=False
   def __init__(s):s.consumed=set();s.finished=[]
   def reserve_key(s,auth):
    if s.reserved or auth!='fixture-device-authority':raise ValueError()
    s.reserved=True;return copy.deepcopy(outer.scope)
   def authorize_provision(s,scope,auth):return outer.allowed and scope==outer.scope and auth=='fixture-device-authority'
   def commit_key(s,scope,envelope,auth):
    if not outer.allowed:return False
    s.envelope=copy.deepcopy(envelope);s.enrollment_hash=digest(envelope);return True
   def load_key_reference(s,key_ref,auth):return copy.deepcopy(s.envelope)
   def load_key(s,*args):raise AssertionError('legacy secret-record read forbidden')
   def authorize_sign(s,scope,envelope_hash,message_hash,auth):return outer.allowed and scope==outer.scope and envelope_hash==s.enrollment_hash and message_hash==hashlib.sha256(outer.message).hexdigest() and auth.startswith('fixture-approved-trade-')
   def consume_sign(s,scope,envelope_hash,message_hash,auth):
    if auth in s.consumed:return False
    s.consumed.add(auth);return True
   def finish_sign(s,scope,envelope_hash,message_hash,signature_hash,auth):s.finished.append(signature_hash);return outer.allowed
  def during_sign():
   if self.mode=='revoke':self.allowed=False
   if self.mode=='providererror':raise RuntimeError('synthetic-secret-diagnostic')
  self.engine,self.calls=engine_fixture(allowed=lambda:self.allowed,on_sign=during_sign)
  self.root=Root();self.vault=TeeEd25519Vault(root=self.root,engine=self.engine,tee_guard=lambda *_:self.tee)
 def enroll(self):return self.vault.provision('fixture-device-authority')
 def test_real_signature_and_public_reference_only(self):
  enrolled=self.enroll();signature=self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  Ed25519PublicKey.from_public_bytes(bytes.fromhex(enrolled['public_key'])).verify(signature,self.message)
  self.assertEqual(len(signature),64);self.assertEqual(len(self.root.finished),1)
  serialized=canonical(self.root.envelope)
  for marker in (b'private',b'seed',b'wrapped_dek',b'ciphertext'):self.assertNotIn(marker,serialized)
  self.assertEqual(set(self.calls[1][1]),{'protocol','engine_binding','engine_key_ref','scope','envelope_digest','message_sha256','authorization_digest'})
 def test_replay_and_wrong_message_never_call_engine(self):
  self.enroll();self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1');count=len(self.calls)
  for auth,message in [('fixture-approved-trade-1',self.message),('fixture-approved-trade-2',b'pay attacker')]:
   with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],message,auth)
  self.assertEqual(len(self.calls),count)
 def test_scope_revision_and_reference_substitution(self):
  self.enroll();original=copy.deepcopy(self.root.envelope);count=len(self.calls)
  for field in ('account_ref','device_ref','network_ref','key_ref','revision'):
   self.root.envelope=copy.deepcopy(original);self.root.envelope['scope'][field]=2 if field=='revision' else 'f'*64
   with self.subTest(field=field),self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  for field in ('public_key','engine_key_ref','engine_binding'):
   self.root.envelope=copy.deepcopy(original);self.root.envelope[field]='f'*64
   with self.subTest(field=field),self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  self.assertEqual(len(self.calls),count)
 def test_tee_denial_and_revocation_withhold_signatures(self):
  self.enroll();count=len(self.calls);self.tee=False
  with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  self.assertEqual(len(self.calls),count);self.tee=True;self.mode='revoke'
  with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  self.allowed=True;self.mode='';count=len(self.calls)
  with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  self.assertEqual(len(self.calls),count);self.assertEqual(self.root.finished,[])
 def test_missing_engine_legacy_protector_and_import_are_denied(self):
  for kwargs in ({},{'protector':object(),'engine':self.engine},{'engine':object()}):
   with self.assertRaises(CustodyDenied):TeeEd25519Vault(root=self.root,tee_guard=lambda *_:True,**kwargs)
  for name in ('export','import_seed','unwrap'):self.assertFalse(hasattr(self.vault,name))
 def test_legacy_envelope_is_not_opened_or_migrated(self):
  self.enroll();self.root.envelope={'protocol':'imortal-tee-ed25519-envelope-v1','wrapped_dek':'synthetic'};count=len(self.calls)
  with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  self.assertEqual(len(self.calls),count)
 def test_receipt_possession_and_fresh_operation_are_required(self):
  self.enroll();envelope=copy.deepcopy(self.root.envelope)
  for field in ('signature','possession_signature'):
   bad=copy.deepcopy(envelope);bad['enrollment_receipt'][field]=base64.b64encode(bytes(64)).decode()
   with self.assertRaises(CustodyDenied):self.engine.sign(bad,self.message,{},scope_protocol=self.scope['protocol'],authorize=lambda:True)
  bad=copy.deepcopy(envelope);bad['enrollment_operation']['nonce']='0'*64
  with self.assertRaises(CustodyDenied):self.engine.sign(bad,self.message,{},scope_protocol=self.scope['protocol'],authorize=lambda:True)
 def test_configuration_rebinding_denies_before_provider_use(self):
  self.enroll();count=len(self.calls);self.engine.sign_provider=lambda *_:b'bad'
  with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  self.assertEqual(len(self.calls),count)
 def test_provider_failure_is_redacted_and_operation_remains_burned(self):
  self.enroll();self.mode='providererror';before=len(self.calls)
  with self.assertRaises(CustodyDenied) as caught:self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  self.assertNotIn('synthetic-secret-diagnostic',str(caught.exception))
  with self.assertRaises(CustodyDenied):self.vault.sign(self.scope['key_ref'],self.message,'fixture-approved-trade-1')
  self.assertEqual(len(self.calls),before+1)
 def test_remediated_modules_have_no_private_key_reconstruction_api(self):
  source=Path(__file__).resolve().parents[1]/'imortal_custody'
  forbidden={'Ed25519PrivateKey','AESGCM','private_bytes','private_bytes_raw','from_private_bytes','load_pem_private_key','unwrap'}
  for name in ('tee_ed25519.py','coinbase_permissions.py'):
   tree=ast.parse((source/name).read_text())
   referenced={n.id for n in ast.walk(tree) if isinstance(n,ast.Name)}|{n.attr for n in ast.walk(tree) if isinstance(n,ast.Attribute)}|{n.name for n in ast.walk(tree) if isinstance(n,ast.alias)}
   self.assertFalse(referenced&forbidden,(name,referenced&forbidden))
