"""I_Mortal public-only V2 binding parity; no device or authority acceptance."""
import unittest
from test_I_Mortal_authentication_enrollment_candidate import BASE,wire
from imortal_custody.authentication_binding_review import review_authentication_binding as review
from imortal_custody.common import CustodyDenied

STATE={**{k:BASE[k] for k in ('tenant','account','device','key_version','original_fingerprint','authentication_fingerprint','authority_epoch','scope')},
 'platform':'windows','protocol':'imortal-authentication-binding-snapshot-v2','registry_revision':'1','status':'active',
 'agent_fingerprint':'2'*64,'manual_fingerprint':'3'*64,'transaction_approval_fingerprint':'4'*64}

class Tests(unittest.TestCase):
 def deny(self,state):
  with self.assertRaisesRegex(CustodyDenied,'^AUTHENTICATION_BINDING_REVIEW_DENIED$'):review(wire(BASE),wire(state))
 def test_all_five_platforms_remain_unverified_and_immutable(self):
  for platform in ('windows','linux','android','ios','macos'):
   result=review(wire(BASE),wire({**STATE,'platform':platform}))
   self.assertEqual(result.kind,'unverified-authentication-binding-review')
   with self.assertRaises(TypeError):result.snapshot['status']='revoked'
   self.assertFalse(hasattr(result,'can_sign'));self.assertFalse(hasattr(result,'verified'))
 def test_every_binding_must_match(self):
  for name in ('tenant','account','device','key_version','original_fingerprint','authentication_fingerprint','authority_epoch','scope'):
   self.deny({**STATE,name:'5'*64 if name.endswith('fingerprint') else 'other'})
 def test_all_role_fingerprints_distinct(self):
  roles=('original_fingerprint','authentication_fingerprint','manual_fingerprint','agent_fingerprint','transaction_approval_fingerprint')
  for a in roles:
   for b in roles:
    if a!=b:self.deny({**STATE,a:STATE[b]})
 def test_revoked_pending_and_browser_platform_deny(self):
  for status in ('revoked','pending','deleted','ACTIVE',''):self.deny({**STATE,'status':status})
  for platform in ('browser','web','WINDOWS','unknown'):self.deny({**STATE,'platform':platform})
 def test_unknown_fields_and_invalid_epochs_deny(self):
  for key in ('hardwareVerified','private_key','command','verified','canSign'):self.deny({**STATE,key:'public forbidden fixture'})
  for key in ('registry_revision','authority_epoch'):
   for value in ('0','01','-1','9007199254740992',True,1):self.deny({**STATE,key:value})
 def test_unassigned_trading_roles_allow_comparison_only(self):
  state={**STATE,**{k:'unassigned' for k in ('agent_fingerprint','manual_fingerprint','transaction_approval_fingerprint')}}
  self.assertEqual(review(wire(BASE),wire(state)).snapshot['manual_fingerprint'],'unassigned')
  for name in ('original_fingerprint','authentication_fingerprint'):self.deny({**state,name:'unassigned'})
 def test_missing_zero_and_null_role_fingerprints_deny(self):
  for key in ('agent_fingerprint','manual_fingerprint','transaction_approval_fingerprint'):
   self.deny({k:v for k,v in STATE.items() if k!=key})
   for value in ('',None,'0'*64):self.deny({**STATE,key:value})
 def test_noncanonical_and_nonbyte_inputs_deny(self):
  for c,s in ((BASE,wire(STATE)),(wire(BASE),STATE),(wire(BASE),b' '+wire(STATE)),
              (wire(BASE),b'{"account":"other",'+wire(STATE)[1:]),(wire(BASE),b'x'*4097)):
   with self.assertRaises(CustodyDenied):review(c,s)

if __name__=='__main__':unittest.main()
