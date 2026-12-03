"""RAM-only fake KMS exercises actual GoogleHsmDigestSigner composition."""
import base64
import copy
import hashlib
import threading
import unittest
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from imortal_custody.common import CustodyDenied
from imortal_custody.google_hsm import crc32c
from guarded_hsm import ExecutionHsmSigner

VERSION='projects/project-fixture-000/locations/us-central1/keyRings/fixture/cryptoKeys/execution/cryptoKeyVersions/1'
class GuardedHsmTests(unittest.TestCase):
 def setUp(self):
  self.key=ec.generate_private_key(ec.SECP256R1());self.der=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
  self.fp=hashlib.sha256(self.der).hexdigest();self.now=1000;self.ticks=1.0;self.calls=[];self.claims=0;self.spent=set();self.change=None;self.allowed=True;self.registry_current=True;self.accounts=['a'*64];self.system=False;self.claim_change=None;self.approve_change=None
  self.record=dict(account_ref='a'*64,role='gateway',key_fingerprint=self.fp,key_version=VERSION,algorithm='EC_SIGN_P256_SHA256',policy_digest='c'*64,roles=['gateway'],owner_fingerprints=['b'*64],custody='scoped-tee-hsm',hardware_profile='fixture-hardware',non_exportable=True,imported=False,revision=1,expires_at=1030)
  self.auth=dict(account_ref='a'*64,role='gateway',action='send',policy_digest='c'*64,key_fingerprint=self.fp,key_version=VERSION,signing_digest='d'*64,grant_ref='e'*64,wallet_ref='f'*64,network_ref='1'*64,inspection_receipt_digest='2'*64,request_ref='3'*64)
  outer=self
  class Registry:
   def resolve_execution_key(_,account,fp):return copy.deepcopy(outer.record)
   def is_current_execution_key(_,record,now):return outer.registry_current
   def accounts_for_key(_,fp):return copy.deepcopy(outer.accounts)
   def is_system_identity(_,fp):return outer.system
  class Transport:
   def exchange(_,version,operation,body=None):
    outer.calls.append(operation)
    if operation=='metadata':result=dict(name=version,state='ENABLED',protectionLevel='HSM',algorithm='EC_SIGN_P256_SHA256')
    else:
     digest=base64.b64decode(body['digest']['sha256']);assert body['digestCrc32c']==str(crc32c(digest))
     signature=outer.key.sign(digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
     result=dict(name=version,protectionLevel='HSM',verifiedDigestCrc32c=True,signature=base64.b64encode(signature).decode(),signatureCrc32c=str(crc32c(signature)))
    if outer.change:outer.change(operation,result)
    return result
  def authorize(*args):
   if self.approve_change:self.approve_change()
   return self.allowed
  def claim(account,fp,auth,digest):
   self.claims+=1;ref=(account,fp,auth['request_ref'])
   if ref in self.spent:return False
   self.spent.add(ref)
   if self.claim_change:return self.claim_change()
   return True
  self.config=dict(transport=Transport(),version=VERSION,algorithm='EC_SIGN_P256_SHA256',public_key_der=self.der,account_ref='a'*64,role='gateway',policy_digest='c'*64,registry=Registry(),clock=lambda:self.now,monotonic=lambda:self.ticks,hardware_profiles=frozenset({'fixture-hardware'}),authorize=authorize,claim_signing=claim)
  self.signer=ExecutionHsmSigner(**self.config)
 def sign(self):return self.signer.sign(bytes.fromhex('d'*64),self.auth)
 def denied(self):
  with self.assertRaisesRegex(CustodyDenied,'^EXECUTION_SIGNING_DENIED_OR_UNCERTAIN$'):self.sign()
 def test_valid_actual_adapter_roundtrip(self):
  signature=self.sign();self.assertEqual(self.calls,['metadata','sign']);self.assertEqual(self.claims,1)
  r,s=int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big');self.key.public_key().verify(utils.encode_dss_signature(r,s),bytes.fromhex('d'*64),ec.ECDSA(utils.Prehashed(hashes.SHA256())))
 def test_agent_role_cannot_use_manual_hsm(self):
  self.config['role']='agent'
  with self.assertRaises(CustodyDenied):ExecutionHsmSigner(**self.config)
  self.assertEqual(self.calls,[]);self.assertEqual(self.claims,0)
 def test_all_manual_actions(self):
  for action in ('swap','sell','send','buy'):
   with self.subTest(action=action):self.setUp();self.auth['action']=action;self.assertEqual(len(self.sign()),64)
 def test_agent_or_unknown_action_denied_before_claim(self):
  for action in ('agent-trade','agent-swap','withdraw-anything'):
   with self.subTest(action=action):self.setUp();self.auth['action']=action;self.denied();self.assertEqual(self.calls,[]);self.assertEqual(self.claims,0)
 def test_invalid_role_records_no_kms_or_claim(self):
  cases=[{'owner_fingerprints':['SELF']},{'owner_fingerprints':[]},{'owner_fingerprints':['b'*64,'b'*64]},{'owner_fingerprints':['0'*64]},{'roles':['owner','agent']},{'roles':['gateway','agent']},{'account_ref':'4'*64},{'key_fingerprint':'5'*64},{'key_version':VERSION+'0'},{'algorithm':'EC_SIGN_SECP256K1_SHA256'},{'custody':'registered-device-only'},{'hardware_profile':'software'},{'non_exportable':False},{'imported':True},{'revision':True},{'expires_at':1000}]
  for change in cases:
   with self.subTest(field=next(iter(change))):
    self.setUp();change=copy.deepcopy(change)
    if change.get('owner_fingerprints')==['SELF']:change['owner_fingerprints']=[self.fp]
    self.record.update(change);self.denied();self.assertEqual(self.calls,[]);self.assertEqual(self.claims,0)
 def test_registry_revoked_cross_account_system_no_kms(self):
  for field,value in [('registry_current',False),('accounts',['a'*64,'b'*64]),('system',True)]:
   with self.subTest(field=field):self.setUp();setattr(self,field,value);self.denied();self.assertEqual(self.calls,[])
 def test_revoke_during_metadata_stops_private_operation(self):
  self.change=lambda op,result:setattr(self,'registry_current',False) if op=='metadata' else None
  self.denied();self.assertEqual(self.calls,['metadata']);self.assertEqual(self.claims,1)
 def test_owner_alias_during_metadata_stops_private_operation(self):
  self.change=lambda op,result:self.record.update(owner_fingerprints=[self.fp]) if op=='metadata' else None
  self.denied();self.assertEqual(self.calls,['metadata'])
 def test_revoke_after_sign_withholds_output(self):
  self.change=lambda op,result:setattr(self,'registry_current',False) if op=='sign' else None
  self.denied();self.assertEqual(self.calls,['metadata','sign'])
 def test_role_changes_during_approval_stops_claim(self):
  self.approve_change=lambda:self.record.update(owner_fingerprints=[self.fp]);self.denied();self.assertEqual(self.claims,0);self.assertEqual(self.calls,[])
 def test_role_changes_during_claim_stops_kms(self):
  def changed():self.record['owner_fingerprints']=[self.fp];return True
  self.claim_change=changed;self.denied();self.assertEqual(self.claims,1);self.assertEqual(self.calls,[])
 def test_uncertain_claim_spent_no_retry_refund(self):
  def uncertain():raise ValueError('private detail')
  self.claim_change=uncertain;self.denied();self.claim_change=None;self.denied();self.assertEqual(self.calls,[]);self.assertEqual(self.claims,2);self.assertEqual(len(self.spent),1)
 def test_replay_denied_before_second_kms(self):
  self.sign();self.denied();self.assertEqual(self.calls,['metadata','sign']);self.assertEqual(self.claims,2)
 def test_provider_software_imported_or_invalid_output(self):
  for phase,field,value in [('metadata','protectionLevel','SOFTWARE'),('metadata','importJob','job'),('metadata','state','DISABLED'),('sign','signatureCrc32c','0')]:
   with self.subTest(field=field):
    self.setUp();self.change=lambda op,result:result.update({field:value}) if op==phase else None;self.denied();self.assertEqual(self.claims,1)
 def test_context_substitution_and_unknown_fields(self):
  for key,value in [('account_ref','4'*64),('role','owner'),('key_version',VERSION+'0'),('signing_digest','5'*64),('private_key','not-permitted')]:
   with self.subTest(field=key):self.setUp();self.auth[key]=value;self.denied();self.assertEqual(self.calls,[]);self.assertEqual(self.claims,0)
 def test_approval_denied_no_claim(self):
  self.allowed=False;self.denied();self.assertEqual(self.claims,0)
 def test_approval_not_exact_true(self):
  self.config['authorize']=lambda *_:1;self.signer=ExecutionHsmSigner(**self.config);self.denied();self.assertEqual(self.claims,0)
 def test_monotonic_timeout_during_metadata_no_sign(self):
  self.change=lambda op,result:setattr(self,'ticks',7.0) if op=='metadata' else None;self.denied();self.assertEqual(self.calls,['metadata'])
 def test_monotonic_nonfinite_or_boolean_denied(self):
  for value in [float('nan'),float('inf'),True,-1]:
   with self.subTest(value=str(value)):self.setUp();self.ticks=value;self.denied();self.assertEqual(self.calls,[])
 def test_trusted_time_rollback_across_calls(self):
  self.sign();self.auth['request_ref']='4'*64;self.now=999;self.denied();self.assertEqual(self.calls,['metadata','sign'])
 def test_concurrent_call_denied_without_second_claim(self):
  entered=threading.Event();release=threading.Event();errors=[]
  def approval(*_):entered.set();release.wait(3);return True
  self.config['authorize']=approval;self.signer=ExecutionHsmSigner(**self.config)
  def run():
   try:self.sign()
   except Exception as error:errors.append(type(error))
  worker=threading.Thread(target=run);worker.start()
  try:self.assertTrue(entered.wait(1));self.denied();self.assertEqual(self.claims,0)
  finally:release.set();worker.join(3)
  self.assertFalse(worker.is_alive());self.assertEqual(errors,[]);self.assertEqual(self.calls,['metadata','sign'])
 def test_constructor_denies_missing_proof_ports_and_owner_role(self):
  for field,value in [('role','owner'),('registry',None),('authorize',None),('claim_signing',None),('hardware_profiles',frozenset()),('public_key_der',b'private-key-marker')]:
   with self.subTest(field=field):
    config=dict(self.config);config[field]=value
    with self.assertRaisesRegex(CustodyDenied,'^EXECUTION_SIGNING_ENROLLMENT_REQUIRED$'):ExecutionHsmSigner(**config)
 def test_authorization_objects_not_deepcopied_or_executed(self):
  touched=[]
  class Object:
   def __deepcopy__(self,memo):touched.append(True);raise ValueError('object hook must not execute')
  self.auth['role']=Object();self.denied();self.assertEqual(touched,[]);self.assertEqual(self.calls,[]);self.assertEqual(self.claims,0)

if __name__=='__main__':unittest.main()
