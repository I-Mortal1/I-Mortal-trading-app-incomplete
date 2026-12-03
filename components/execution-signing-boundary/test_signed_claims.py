"""Dual signed receipts with RAM-only synthetic authorities, not durable services."""
import copy
import hashlib
import json
import threading
import unittest
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from imortal_custody.common import CustodyDenied,canonical
from guarded_hsm import ExecutionHsmSigner
from signed_claims import SignedExecutionClaimClient,ORDER
import test_guarded_hsm as fixture

class SignedClaimTests(unittest.TestCase):
 def setUp(self):
  self.f=fixture.GuardedHsmTests();self.f.setUp();self.keys=[ec.generate_private_key(ec.SECP256R1()) for _ in range(2)];self.calls=0;self.revision=0;self.head='0'*64;self.spent=set();self.mode='valid';self.saved=None;self.change=None;self.nonces=[]
  self.stream=hashlib.sha256(canonical(dict(protocol='imortal-execution-claim-stream-v2',account_ref='a'*64,key_fingerprint=self.f.fp,key_version=fixture.VERSION,role='gateway',policy_digest='c'*64,client_binding_digest='6'*64))).hexdigest()
  self.config=dict(account_ref='a'*64,key_fingerprint=self.f.fp,key_version=fixture.VERSION,role='gateway',policy_digest='c'*64,client_binding_digest='6'*64,
   claim_public_der=self.der(0),checkpoint_public_der=self.der(1),claim_epoch=4,checkpoint_epoch=5,minimum_revision=1,exchange=self.exchange,clock=lambda:self.f.now,monotonic=lambda:self.f.ticks)
  self.client=SignedExecutionClaimClient(**self.config)
 def der(self,index):return self.keys[index].public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
 def signature(self,index,domain,payload):
  raw=self.keys[index].sign(domain+canonical(payload),ec.ECDSA(hashes.SHA256()));r,s=utils.decode_dss_signature(raw);s=min(s,ORDER-s);return (r.to_bytes(32,'big')+s.to_bytes(32,'big')).hex()
 def exchange(self,wire):
  self.calls+=1;request=json.loads(wire);self.nonces.append(request['nonce'])
  if self.mode=='transport-error':raise ValueError('private service detail')
  if self.mode=='replay' and self.saved is not None:return self.saved
  context=request['authorization'];reference=context['request_ref'];duplicate=reference in self.spent;self.spent.add(reference)
  self.revision+=1;operation=hashlib.sha256(canonical(dict(protocol='imortal-execution-claim-operation-v2',authorization=context))).hexdigest()
  entry=dict(protocol='imortal-execution-claim-checkpoint-entry-v2',stream_ref=self.stream,revision=self.revision,previous=self.head,operation_digest=operation)
  head=hashlib.sha256(canonical(entry)).hexdigest();checkpoint=dict(stream_ref=self.stream,revision=self.revision,previous=self.head,head=head,operation_digest=operation);self.head=head
  payload=dict(protocol='imortal-execution-signing-claim-receipt-v2',request_digest=hashlib.sha256(wire).hexdigest(),status='already-consumed' if duplicate else 'committed',claim_epoch=4,checkpoint_epoch=5,issued_at=1000,expires_at=1010,checkpoint=checkpoint)
  mode=self.mode
  if mode=='wrong-request':payload['request_digest']='7'*64
  if mode=='wrong-epoch':payload['claim_epoch']=6
  if mode=='bool-epoch':payload['claim_epoch']=True
  if mode=='wrong-checkpoint-epoch':payload['checkpoint_epoch']=6
  if mode=='wrong-stream':checkpoint['stream_ref']='7'*64
  if mode=='wrong-operation':checkpoint['operation_digest']='7'*64
  if mode=='wrong-head':checkpoint['head']='7'*64
  if mode=='reversed-revision':checkpoint['revision']=0
  if mode=='bool-revision':checkpoint['revision']=True
  if mode=='revision-gap' and self.revision>1:checkpoint['revision']+=1
  if mode=='previous-fork' and self.revision>1:
   checkpoint['previous']='7'*64;entry.update(previous='7'*64);checkpoint['head']=hashlib.sha256(canonical(entry)).hexdigest()
  if mode=='future':payload['issued_at']=1001
  if mode=='expired':payload.update(issued_at=990,expires_at=1000)
  if mode=='old':payload['issued_at']=994
  if mode=='long-lived':payload['expires_at']=1020
  if mode=='unknown-field':payload['accept_any']=True
  if self.change:self.change()
  envelope=dict(payload=payload,claim_signature=self.signature(0,b'I-MORTAL:EXECUTION-CLAIM:V2\0',payload),checkpoint_signature=self.signature(1,b'I-MORTAL:EXECUTION-CLAIM-CHECKPOINT:V2\0',payload))
  if mode=='bad-claim-signature':envelope['claim_signature']='00'*64
  if mode=='bad-checkpoint-signature':envelope['checkpoint_signature']='00'*64
  if mode=='same-signer':envelope['checkpoint_signature']=self.signature(0,b'I-MORTAL:EXECUTION-CLAIM-CHECKPOINT:V2\0',payload)
  if mode=='swapped-domain':envelope['checkpoint_signature']=self.signature(1,b'I-MORTAL:EXECUTION-CLAIM:V2\0',payload)
  if mode=='high-s':
   raw=bytes.fromhex(envelope['claim_signature']);s=ORDER-int.from_bytes(raw[32:],'big');envelope['claim_signature']=(raw[:32]+s.to_bytes(32,'big')).hex()
  result=canonical(envelope)
  if mode=='noncanonical':result=json.dumps(envelope,indent=2).encode()
  if mode=='duplicate-field':result=result[:-1]+b',"payload":{}}'
  if mode=='oversize':result=b'x'*16385
  self.saved=result;return result
 def claim(self):return self.client('a'*64,self.f.fp,self.f.auth,bytes.fromhex('d'*64))
 def denied(self):
  with self.assertRaisesRegex(CustodyDenied,'^SIGNED_EXECUTION_CLAIM_DENIED_OR_UNCERTAIN$'):self.claim()
 def test_valid_dual_receipt_and_next_entry(self):
  self.assertIs(self.claim(),True);self.f.auth['request_ref']='4'*64;self.assertIs(self.claim(),True);self.assertNotEqual(self.nonces[0],self.nonces[1]);self.assertEqual(self.calls,2)
 def test_invalid_receipts(self):
  for mode in ['wrong-request','wrong-epoch','bool-epoch','wrong-checkpoint-epoch','wrong-stream','wrong-operation','wrong-head','reversed-revision','bool-revision','future','expired','old','long-lived','unknown-field','bad-claim-signature','bad-checkpoint-signature','same-signer','swapped-domain','high-s','noncanonical','duplicate-field','oversize','transport-error']:
   with self.subTest(mode=mode):self.setUp();self.mode=mode;self.denied();self.assertEqual(self.calls,1);self.denied();self.assertEqual(self.calls,1)
 def test_local_repeat_never_retransmits(self):
  self.claim();self.denied();self.assertEqual(self.calls,1)
 def test_restart_requires_service_dedup(self):
  self.claim();self.client=SignedExecutionClaimClient(**self.config);self.denied();self.assertEqual(self.calls,2)
 def test_replayed_signed_response_rejected_by_nonce(self):
  self.mode='replay';self.claim();self.f.auth['request_ref']='4'*64;self.denied();self.assertEqual(self.calls,2)
 def test_checkpoint_gap_or_fork_denied(self):
  for mode in ['revision-gap','previous-fork']:
   with self.subTest(mode=mode):self.setUp();self.mode=mode;self.claim();self.f.auth['request_ref']='4'*64;self.denied()
 def test_late_and_clock_rollback_receipts_denied(self):
  for field,value in [('ticks',7.0),('now',999)]:
   with self.subTest(field=field):self.setUp();self.change=lambda:setattr(self.f,field,value);self.denied()
 def test_context_substitution_never_sends(self):
  for field,value in [('account_ref','7'*64),('signing_digest','7'*64),('role','owner'),('key_version',fixture.VERSION+'0'),('private_key','not-permitted')]:
   with self.subTest(field=field):self.setUp();self.f.auth[field]=value;self.denied();self.assertEqual(self.calls,0)
 def test_same_authority_keys_or_missing_ports_denied(self):
  for field,value in [('checkpoint_public_der',self.der(0)),('claim_public_der',b'private-key-marker'),('checkpoint_public_der',1),('key_version',fixture.VERSION.rsplit('/',1)[0]+'/latest'),('claim_epoch',True),('minimum_revision',0),('exchange',None),('clock',None)]:
   with self.subTest(field=field):
    config=dict(self.config);config[field]=value
    with self.assertRaisesRegex(CustodyDenied,'^SIGNED_EXECUTION_CLAIM_ENROLLMENT_REQUIRED$'):SignedExecutionClaimClient(**config)
 def test_signed_client_connected_to_existing_hsm_wrapper(self):
  self.f.config['claim_signing']=self.client;self.f.signer=ExecutionHsmSigner(**self.f.config);self.assertEqual(len(self.f.sign()),64);self.assertEqual(self.calls,1);self.assertEqual(self.f.calls,['metadata','sign'])
 def test_bad_witness_stops_hsm_before_metadata(self):
  self.mode='bad-checkpoint-signature';self.f.config['claim_signing']=self.client;self.f.signer=ExecutionHsmSigner(**self.f.config)
  self.f.denied();self.assertEqual(self.f.calls,[]);self.assertEqual(self.calls,1)
 def test_uncertain_exchange_no_retry_in_same_client(self):
  self.mode='transport-error';self.denied();self.mode='valid';self.denied();self.assertEqual(self.calls,1)
 def test_concurrent_call_denied_without_second_exchange(self):
  entered=threading.Event();release=threading.Event();errors=[];original=self.exchange
  def exchange(wire):entered.set();release.wait(3);return original(wire)
  self.config['exchange']=exchange;self.client=SignedExecutionClaimClient(**self.config)
  def run():
   try:self.claim()
   except Exception as error:errors.append(type(error))
  worker=threading.Thread(target=run);worker.start()
  try:self.assertTrue(entered.wait(1));self.denied()
  finally:release.set();worker.join(3)
  self.assertFalse(worker.is_alive());self.assertEqual(errors,[]);self.assertEqual(self.calls,1)

if __name__=='__main__':unittest.main()
