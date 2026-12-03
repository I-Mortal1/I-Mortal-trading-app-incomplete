"""I_Mortal REAL public verification, not authority/device acceptance.

Frozen SEC1 public recovery fixtures have message-specific verification keys.
No private key/scalar, signing nonce or signing operation is used. Only wall
time is frozen to each receipt's original time; cryptographic checks are real.
"""
import hashlib,json,unittest
from pathlib import Path
from unittest.mock import patch
from imortal_custody import authentication_snapshot_signatures as m
from imortal_custody.common import CustodyDenied

FIXTURE=Path(__file__).with_name('fixtures')/'I_Mortal-authentication-v2-public-vectors.json'
PIN='a64a842eb03ae9110f86f0cc5c03df86bc8def48feaf90fafe71d275e39c8bd7'
wire=lambda value:json.dumps(value,sort_keys=True,separators=(',',':')).encode()
digest=lambda raw:hashlib.sha256(raw).hexdigest()

class Tests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  raw=FIXTURE.read_bytes()
  if len(raw)>32768 or digest(raw)!=PIN:raise AssertionError('PUBLIC_FIXTURE_CHANGED')
  document=json.loads(raw)
  if document['trust_enrollment'] is not False or document['private_key_material'] is not False:raise AssertionError('PUBLIC_FIXTURE_SCOPE_REQUIRED')
  cls.vectors=document['vectors']
  if len(cls.vectors)!=5 or {r['platform'] for r in cls.vectors}!={'windows','linux','android','ios','macos'}:raise AssertionError('FIVE_PLATFORM_FIXTURES_REQUIRED')
 def cases(self):
  for row in self.vectors:
   args=list(map(bytes.fromhex,row['args_hex']))
   yield row['platform'],args,int(json.loads(args[2])['issued_at'])
 def deny(self,args,now):
  with patch.object(m.time,'time',return_value=now):
   with self.assertRaisesRegex(CustodyDenied,'^AUTHENTICATION_SNAPSHOT_SIGNATURES_DENIED$'):m.check_authentication_snapshot_signatures(*args)
 def test_real_dual_signature_positive_for_all_five_platform_records(self):
  for platform,args,now in self.cases():
   with self.subTest(platform=platform),patch.object(m.time,'time',return_value=now):
    result=m.check_authentication_snapshot_signatures(*args)
    self.assertEqual(result.review.snapshot['platform'],platform)
    self.assertEqual(result.kind,'signature-checked-authentication-snapshot-not-enrollment-authority')
    self.assertFalse(hasattr(result,'can_sign'));self.assertFalse(hasattr(result,'enrolled'))
 def test_swapped_authority_pins_reject_real_signatures(self):
  for _,args,now in self.cases():args[4],args[5]=args[5],args[4];self.deny(args,now)
 def test_rehashed_request_tampering_rejects(self):
  for _,args,now in self.cases():
   args[3]=wire({**json.loads(args[3]),'nonce':'7'*64})
   args[2]=wire({**json.loads(args[2]),'request_digest':digest(args[3])})
   self.deny(args,now)
 def test_rehashed_snapshot_revision_tampering_rejects(self):
  for _,args,now in self.cases():
   args[1]=wire({**json.loads(args[1]),'registry_revision':'2'})
   args[2]=wire({**json.loads(args[2]),'snapshot_digest':digest(args[1])})
   self.deny(args,now)
 def test_well_formed_modified_signature_rejects(self):
  for _,args,now in self.cases():
   envelope=json.loads(args[2]);signature=envelope['registry_signature']
   envelope['registry_signature']=format(int(signature[:64],16)+1,'064x')+signature[64:]
   args[2]=wire(envelope);self.deny(args,now)
 def test_changed_valid_receipt_times_without_new_signature_reject(self):
  for _,args,now in self.cases():
   envelope=json.loads(args[2]);envelope['issued_at']=str(now+1)
   args[2]=wire(envelope);self.deny(args,now+1)
 def test_frozen_receipts_are_not_accepted_after_expiry(self):
  for _,args,now in self.cases():self.deny(args,now+20)

if __name__=='__main__':unittest.main()
